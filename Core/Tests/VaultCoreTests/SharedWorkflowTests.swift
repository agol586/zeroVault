import CryptoKit
import LocalAuthentication
import XCTest
import os
@testable import VaultCore

final class SharedWorkflowTests: XCTestCase {
    private let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    private let directoryKey = SymmetricKey(size: .bits256)
    private let password = "synthetic shared workflow password"
    private let objects = PublicationObjects()
    private let id = UUID()
    private let identities = OSAllocatedUnfairLock(initialState: [UUID: SharedDeviceIdentity]())

    override func tearDownWithError() throws {
        if FileManager.default.fileExists(atPath: directory.path) { try FileManager.default.removeItem(at: directory) }
    }

    private func store(_ name: String, beforeRead: @escaping @Sendable () throws -> Void = {}) throws -> VaultStore {
        let identities = identities
        let keys = SharedIdentityStore(insert: { identity in identities.withLock { $0[identity.deviceID] = identity } },
                                       read: { id, _ in
                                           try beforeRead()
                                           return try identities.withLock { try XCTUnwrap($0[id]) }
                                       },
                                       discard: { id in identities.withLock { $0[id] = nil } })
        return try VaultStore(directory: directory.appendingPathComponent(name), directoryKey: directoryKey, sharedIdentityStore: keys)
    }

    private func connection(_ owner: Bool, vault: UUID? = nil, cloud: PublicationObjects? = nil, location: String = "synthetic/zone/owner",
                            limit: SyncBatchLimit = .standard,
                            validation: SyncAccountValidation = .unrestricted) -> SharedVaultConnection {
        let id = vault ?? id
        let ref = SharedVaultRef(id: id, location: owner ? "private/zone" : "shared/zone", writable: owner)
        return SharedVaultConnection(ref: ref, account: owner ? "synthetic-owner" : "synthetic-viewer", pairingLocation: location,
                                     channel: SharedVaultChannel(store: cloud ?? objects, vault: id, limit: limit, epochFloor: 0,
                                                                 writable: owner, location: ref.location), validation: validation)
    }

    private func prepare() async throws -> (VaultStore, Session, SharedRegistration) {
        let owner = try store("owner")
        let session = try await owner.createAndUnlock(name: "Owner Personal", password: password)
        let first = try await owner.prepareSharedOwner(session, connection: connection(true))
        XCTAssertTrue(first.pending)
        XCTAssertTrue(first.members.isEmpty)
        try await owner.retrySharedPublication(session, connection: connection(true))
        return (owner, session, first)
    }

    func testViewerRetainsTheDirectoryVerifiedAtRegistration() async throws {
        let location = "synthetic/zone/owner"
        let admin = SharedAdminKey(vaultID: id, pairingLocation: location)
        let genesisPath = SyncObjectPath.external(id: SharedDirectory.objectID(seq: 1)).path
        func cloud() throws -> PublicationObjects {
            let first = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity()).directory
            return PublicationObjects(objects: [genesisPath: try first.encoded()])
        }
        let original = try connection(false, cloud: cloud(), location: location)
        let viewer = try store("viewer")
        let session = try await viewer.createAndUnlock(name: "Viewer Personal", password: password)
        _ = try await viewer.joinSharedViewer(session, connection: original, inviteText: SharedPairing.encode(admin.invite),
                                              code: SharedPairing.checkCode(admin.invite))
        try await viewer.clearSharedViewerCache(session, id: id)
        let other = try connection(false, cloud: cloud(), location: location)
        do {
            _ = try await viewer.refreshSharedViewer(session, connection: other)
            XCTFail("The Viewer must retain the first directory verified when joining")
        } catch SharedVaultError.directoryFork {}
        let access = try await viewer.refreshSharedViewer(session, connection: original)
        XCTAssertEqual(access, .pendingApproval)
    }

    func testPersistedOwnerViewerRotationAndRetirement() async throws {
        let (owner, ownerSession, first) = try await prepare()
        let remote = connection(true)
        let shared = connection(false)
        let viewer = try store("viewer")
        let viewerSession = try await viewer.createAndUnlock(name: "Viewer Personal", password: password)
        let invite = try SharedPairing.encode(first.invite)
        let code = SharedPairing.checkCode(first.invite)
        do {
            _ = try await viewer.joinSharedViewer(viewerSession, connection: connection(false, location: "different-zone"),
                                                  inviteText: invite, code: code)
            XCTFail("A pairing code for another location cannot register this device")
        } catch SharedVaultError.pairing {}
        let member = try await viewer.joinSharedViewer(viewerSession, connection: shared, inviteText: invite, code: code)
        let offline = try await viewer.localSharedViewerCacheIDs(viewerSession)
        XCTAssertEqual(offline, [id])
        let pending = try await viewer.refreshSharedViewer(viewerSession, connection: shared)
        XCTAssertEqual(pending, .pendingApproval)
        do {
            try await viewer.removeSharedViewer(viewerSession, connection: shared, deviceID: first.device.deviceID)
            XCTFail("Viewer cannot change the directory")
        } catch SharedVaultError.roleDenied {}
        // The server stores approval, but the first Owner process never receives its acknowledgement.
        await objects.loseNextResponse()
        do {
            try await owner.approveSharedViewer(ownerSession, connection: remote,
                                                deviceText: SharedPairing.encode(member.device), code: SharedPairing.checkCode(member.device))
            XCTFail("Expected interrupted approval")
        } catch VaultSyncError.interrupted {}
        let before = try await owner.sharedRegistrations(ownerSession)
        XCTAssertEqual(before.first?.members, [first.device.deviceID])
        XCTAssertEqual(before.first?.pending, true)
        await owner.lockAll()
        let restarted = try store("owner")
        let resumed = try await restarted.unlock(ownerSession.box, password: password)
        try await restarted.retrySharedPublication(resumed, connection: remote)
        let after = try await restarted.sharedRegistrations(resumed)
        XCTAssertEqual(Set(after[0].members), [first.device.deviceID, member.device.deviceID])
        XCTAssertFalse(after[0].pending)
        let approvalWrites = await objects.writes
        XCTAssertEqual(approvalWrites, 2)

        let personalItem = UUID()
        let personal = Entry(kind: .sharedNote, title: "Synthetic shared note", secret: "Initial text")
        try await restarted.save(personal, item: personalItem, parents: [], session: resumed)
        let all = try await restarted.heads(resumed)
        let source = try XCTUnwrap(all.first { $0.item == personalItem })
        XCTAssertEqual(all.map(\.item), [personalItem])
        let contents = try await restarted.contents(resumed)
        XCTAssertEqual(contents.heads.map(\.item), [personalItem])
        let key = try await restarted.key(resumed)
        let file = await restarted.url(resumed.box.name)
        let history = try await restarted.history(Database(file), resumed.box, key)
        let admin = try XCTUnwrap(history.heads().first { SharedAdminKey.isReserved($0.value) })
        do {
            try await restarted.save(nil, item: admin.item, parents: [admin.id], session: resumed)
            XCTFail("Managed entries reject personal edits and deletion")
        } catch VaultError.invalid {}
        do {
            try await restarted.copySharedNote(resumed, connection: remote, revisionID: admin.id)
            XCTFail("The administration entry cannot be copied")
        } catch SharedVaultError.entryNotShareable {}
        try await restarted.copySharedNote(resumed, connection: remote, revisionID: source.id)
        try await restarted.save(Entry(kind: .sharedNote, title: personal.title, secret: "Personal edit"),
                                 item: personalItem, parents: [source.id], session: resumed)
        guard case .available(let revisions) = try await viewer.refreshSharedViewer(viewerSession, connection: shared) else {
            return XCTFail("Approved Viewer should open the note")
        }
        XCTAssertEqual(revisions.map { $0.value?.secret }, ["Initial text"])
        XCTAssertNotEqual(revisions.first?.item, personalItem)
        try await restarted.removeSharedViewer(resumed, connection: remote, deviceID: member.device.deviceID)
        let removed = try await viewer.refreshSharedViewer(viewerSession, connection: shared)
        XCTAssertEqual(removed, .removed)
        try await viewer.clearSharedViewerCache(viewerSession, id: id)
        let stillRemoved = try await viewer.refreshSharedViewer(viewerSession, connection: shared)
        XCTAssertEqual(stillRemoved, .removed)

        let account = SharedVaultAccount(account: remote.account, validation: remote.validation)
        do {
            try await restarted.setSharedRetirement(resumed, connection: connection(true, location: "another-owner-location"), to: .pending)
            XCTFail("A different pairing location cannot change the retirement state")
        } catch VaultSyncError.account {}
        try await restarted.setSharedRetirement(resumed, connection: remote, to: .pending)
        do {
            try await restarted.retrySharedPublication(resumed, connection: remote)
            XCTFail("A pending stop pauses every publication")
        } catch VaultSyncError.disabled {}
        try await restarted.setSharedRetirement(resumed, id: id, account: account, to: .active)
        try await restarted.setSharedRetirement(resumed, connection: remote, to: .pending)
        try await restarted.setSharedRetirement(resumed, id: id, account: account, to: .retired)
        do {
            try await restarted.setSharedRetirement(resumed, connection: remote, to: .active)
            XCTFail("A retired vault cannot be reopened for publication")
        } catch VaultSyncError.disabled {}
    }

    func testRemovalWhileViewerAuthenticatesIsVisibleOnTheSameRefresh() async throws {
        let (owner, session, first) = try await prepare()
        let prompt = expectation(description: "Viewer is waiting for authentication")
        let resume = DispatchSemaphore(value: 0)
        defer { resume.signal() }
        let viewer = try store("viewer") {
            prompt.fulfill()
            guard resume.wait(timeout: .now() + 10) == .success else { throw VaultSyncError.interrupted }
        }
        let local = try await viewer.createAndUnlock(name: "Viewer", password: password)
        let link = connection(false)
        let registration = try await viewer.joinSharedViewer(local, connection: link,
            inviteText: SharedPairing.encode(first.invite), code: SharedPairing.checkCode(first.invite))
        try await owner.approveSharedViewer(session, connection: connection(true),
            deviceText: SharedPairing.encode(registration.device), code: SharedPairing.checkCode(registration.device))
        let opening = Task { try await viewer.refreshSharedViewer(local, connection: link) }
        await fulfillment(of: [prompt], timeout: 4)
        try await owner.removeSharedViewer(session, connection: connection(true), deviceID: registration.device.deviceID)
        resume.signal()
        let access = try await opening.value
        XCTAssertEqual(access, .removed)
    }

    func testLockDropsAllViewerKeysHeldDuringOnlineVerification() throws {
        let gate = SharedSessionGate()
        let first = try gate.holdReader(SharedDeviceIdentity())
        let second = try gate.holdReader(SharedDeviceIdentity())
        gate.invalidate()
        XCTAssertNil(gate.takeReader(first))
        XCTAssertNil(gate.takeReader(second))
        XCTAssertThrowsError(try gate.holdReader(SharedDeviceIdentity()))
    }

    func testFullOrdinaryBudgetLeavesOwnerAbleToRemoveAndRetry() async throws {
        let (owner, session, registration) = try await prepare()
        let remote = connection(true, limit: .init(recordBytes: 16_384, batchBytes: 65_536, count: 4))
        let viewer = SharedDeviceIdentity().publicKeys
        try await owner.approveSharedViewer(session, connection: remote, deviceText: SharedPairing.encode(viewer),
                                            code: SharedPairing.checkCode(viewer))
        let another = SharedDeviceIdentity().publicKeys
        do {
            try await owner.approveSharedViewer(session, connection: remote, deviceText: SharedPairing.encode(another),
                                                code: SharedPairing.checkCode(another))
            XCTFail("A third ordinary publication would consume the removal reserve")
        } catch VaultSyncError.sizeLimit {}
        let atLimit = try await owner.sharedRegistrations(session)
        XCTAssertFalse(atLimit[0].pending)
        let full = connection(true, limit: .init(recordBytes: 16_384, batchBytes: 65_536, count: 2))
        do {
            try await owner.removeSharedViewer(session, connection: full, deviceID: viewer.deviceID)
            XCTFail("A full vault must direct the Owner to stop the cloud share")
        } catch SharedVaultError.removalCapacity {}
        let retained = try await owner.sharedRegistrations(session)
        XCTAssertTrue(retained[0].members.contains(viewer.deviceID))
        XCTAssertFalse(retained[0].pending)
        await objects.loseNextResponse()
        do {
            try await owner.removeSharedViewer(session, connection: remote, deviceID: viewer.deviceID)
            XCTFail("An unacknowledged removal must remain pending")
        } catch VaultSyncError.interrupted {}
        try await owner.retrySharedPublication(session, connection: remote)
        let complete = try await owner.sharedRegistrations(session)
        XCTAssertEqual(complete[0].members, [registration.device.deviceID])
        XCTAssertFalse(complete[0].pending)
        let writes = await objects.writes
        XCTAssertEqual(writes, 3)
    }

    func testLockDuringPreparedPublicationKeepsPendingBytes() async throws {
        let (owner, session, _) = try await prepare()
        let member = SharedDeviceIdentity().publicKeys
        let remote = connection(true)
        let signal = await objects.pauseNextCreate()
        let publishing = Task {
            try await owner.approveSharedViewer(session, connection: remote, deviceText: SharedPairing.encode(member),
                                                code: SharedPairing.checkCode(member))
        }
        for await _ in signal { break }
        await owner.lockAll()
        await objects.releaseCreate()
        do {
            try await publishing.value
            XCTFail("A locked session cannot continue the upload")
        } catch VaultError.locked {}
        let writes = await objects.writes
        XCTAssertEqual(writes, 1)
        let fresh = try await owner.unlock(session.box, password: password)
        let pending = try await owner.sharedRegistrations(fresh)
        XCTAssertTrue(pending[0].pending)
        try await owner.retrySharedPublication(fresh, connection: remote)
        let done = try await owner.sharedRegistrations(fresh)
        XCTAssertTrue(done[0].members.contains(member.deviceID))
        XCTAssertFalse(done[0].pending)
    }

    func testLostRemovalResponseKeepsOtherViewerReadingAcrossEpochs() async throws {
        let (owner, session, first) = try await prepare()
        let remote = connection(true)
        let inviteText = try SharedPairing.encode(first.invite)
        let shared = connection(false)
        var viewers = [(VaultStore, Session, UUID)]()
        for name in ["Synthetic A", "Synthetic B"] {
            let viewer = try store(name)
            let local = try await viewer.createAndUnlock(name: name, password: password)
            let registration = try await viewer.joinSharedViewer(local, connection: shared, inviteText: inviteText,
                                                                  code: SharedPairing.checkCode(first.invite))
            try await owner.approveSharedViewer(session, connection: remote, deviceText: SharedPairing.encode(registration.device),
                                                code: SharedPairing.checkCode(registration.device))
            viewers.append((viewer, local, registration.device.deviceID))
        }
        func publish(_ title: String, from owner: VaultStore, session: Session) async throws {
            let item = UUID()
            try await owner.save(Entry(kind: .sharedNote, title: title, secret: "Synthetic"), item: item, parents: [], session: session)
            let heads = try await owner.heads(session)
            let source = try XCTUnwrap(heads.first { $0.item == item })
            try await owner.copySharedNote(session, connection: remote, revisionID: source.id)
        }
        try await publish("Before removal", from: owner, session: session)
        for (viewer, local, _) in viewers {
            guard case .available(let notes) = try await viewer.refreshSharedViewer(local, connection: shared) else {
                return XCTFail("Both approved viewers should see the first note")
            }
            XCTAssertEqual(notes.compactMap { $0.value?.title }, ["Before removal"])
        }
        let (removed, removedSession, removedID) = viewers[0]
        await objects.loseNextResponse()
        do {
            try await owner.removeSharedViewer(session, connection: remote, deviceID: removedID)
            XCTFail("Expected a lost removal response")
        } catch VaultSyncError.interrupted {}
        let writes = await objects.writes
        await owner.lockAll()
        let resumed = try store("owner")
        let unlocked = try await resumed.unlock(session.box, password: password)
        try await resumed.retrySharedPublication(unlocked, connection: remote)
        let confirmedWrites = await objects.writes
        XCTAssertEqual(writes, confirmedWrites)
        try await publish("After removal", from: resumed, session: unlocked)
        let removedAccess = try await removed.refreshSharedViewer(removedSession, connection: shared)
        XCTAssertEqual(removedAccess, .removed)
        let (retained, retainedSession, _) = viewers[1]
        guard case .available(let notes) = try await retained.refreshSharedViewer(retainedSession, connection: shared) else {
            return XCTFail("The remaining viewer should read across the rotation")
        }
        XCTAssertEqual(notes.compactMap { $0.value?.title }.sorted(), ["After removal", "Before removal"])
    }

    func testConflictedAdminCannotPublishAndDeletedAdminCannotRecreateOwner() async throws {
        let (owner, session, _) = try await prepare()
        let db = try await Database(owner.url(session.box.name))
        let key = try await owner.key(session)
        let graph = try await owner.history(db, session.box, key)
        let admin = try XCTUnwrap(graph.heads().first { SharedAdminKey.isReserved($0.value) })
        let keep = Revision(id: UUID(), item: admin.item, parents: [admin.id], value: admin.value)
        let deleted = Revision(id: UUID(), item: admin.item, parents: [admin.id], value: nil)
        for head in [keep, deleted] {
            try await owner.appendMockRevision(head, in: db, box: session.box, key: key)
        }
        let member = SharedDeviceIdentity().publicKeys
        do {
            try await owner.approveSharedViewer(session, connection: connection(true),
                                                deviceText: SharedPairing.encode(member), code: SharedPairing.checkCode(member))
            XCTFail("The publishing device must stop when its administration item forks")
        } catch SharedVaultError.notOwner {}
        let writes = await objects.writes
        XCTAssertEqual(writes, 1)
        let tombstone = Revision(id: UUID(), item: admin.item, parents: [keep.id, deleted.id], value: nil)
        try await owner.appendMockRevision(tombstone, in: db, box: session.box, key: key)
        let backup = try await owner.export(session, password: password, authorization: .masterPassword(password))
        let replacement = try store("replacement")
        let preview = try await replacement.inspect(backup, password: password)
        let box = try await replacement.restore(preview, newPassword: password)
        let restored = try await replacement.unlock(box, password: password)
        do {
            _ = try await replacement.prepareSharedOwner(restored, connection: connection(true))
            XCTFail("A tombstoned management record still reserves the original vault ID")
        } catch SharedVaultError.notOwner {}
    }

    func testAccountChangeDuringKeyRegistrationRollsBackPrivateKeyAndPersonalRevision() async throws {
        let valid = OSAllocatedUnfairLock(initialState: true)
        let validation = SyncAccountValidation { commit in
            try valid.withLockUnchecked {
                guard $0 else { throw VaultSyncError.account }
                try commit()
            }
        }
        let keys = identities
        let identityStore = SharedIdentityStore(insert: { identity in
            keys.withLock { $0[identity.deviceID] = identity }
            valid.withLock { $0 = false }
        }, read: { _, _ in throw VaultError.keychain }, discard: { id in keys.withLock { $0[id] = nil } })
        let owner = try VaultStore(directory: directory, directoryKey: directoryKey, sharedIdentityStore: identityStore)
        let session = try await owner.createAndUnlock(name: "Synthetic", password: password)
        do {
            _ = try await owner.prepareSharedOwner(session, connection: connection(true, validation: validation))
            XCTFail("An account change cannot commit a device registration")
        } catch VaultSyncError.account {}
        XCTAssertTrue(keys.withLock { $0.isEmpty })
        let registrations = try await owner.sharedRegistrations(session)
        XCTAssertTrue(registrations.isEmpty)
        let key = try await owner.key(session)
        let file = await owner.url(session.box.name)
        let history = try await owner.history(Database(file), session.box, key)
        XCTAssertTrue(history.byID.isEmpty)
    }

    func testRestoredAdminIdentifiesOnlyUnregisteredUnconflictedOwnerForRevocation() async throws {
        let (owner, session, first) = try await prepare()
        let existing = try await owner.recoverableSharedOwnerIDs(session)
        XCTAssertTrue(existing.isEmpty)
        let backup = try await owner.export(session, password: password, authorization: .masterPassword(password))
        let restored = try store("replacement")
        let preview = try await restored.inspect(backup, password: password)
        let box = try await restored.restore(preview, newPassword: password)
        let reopened = try await restored.unlock(box, password: password)
        let candidates = try await restored.recoverableSharedOwnerIDs(reopened)
        XCTAssertEqual(candidates, [id])
        let invite = try await restored.recoverableSharedOwnerInvite(reopened, id: id)
        XCTAssertEqual(invite, first.invite)
        XCTAssertEqual(invite.pairingLocation, connection(true).pairingLocation)
        let registration = try await restored.sharedRegistrations(reopened)
        XCTAssertTrue(registration.isEmpty)
        do {
            _ = try await restored.prepareSharedOwner(reopened, connection: connection(true))
            XCTFail("A restored admin has no publishing device for the old vault")
        } catch SharedVaultError.notOwner {}
        let key = try await restored.key(reopened)
        let file = await restored.url(box.name)
        let db = try Database(file)
        let history = try await restored.history(db, box, key)
        let admin = try XCTUnwrap(history.heads().first)
        for value in [admin.value, nil] {
            let version = Revision(id: UUID(), item: admin.item, parents: [admin.id], value: value)
            try await restored.appendMockRevision(version, in: db, box: box, key: key)
        }
        let conflicted = try await restored.recoverableSharedOwnerIDs(reopened)
        XCTAssertTrue(conflicted.isEmpty)
        do {
            _ = try await restored.recoverableSharedOwnerInvite(reopened, id: id)
            XCTFail("A forked administration item cannot establish the intended share")
        } catch SharedVaultError.notOwner {}
    }

    func testDamagedOwnerProgressIsIsolatedAndStillAllowsRetirement() async throws {
        let (owner, session, _) = try await prepare()
        let directory = directory.appendingPathComponent("owner")
        let sidecar = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .first { $0.pathExtension == "shared" })
        try Database(sidecar).put("owner", Data("synthetic damaged progress".utf8))
        let another = UUID()
        let healthy = connection(true, vault: another, cloud: PublicationObjects())
        _ = try await owner.prepareSharedOwner(session, connection: healthy)
        try await owner.retrySharedPublication(session, connection: healthy)
        let summaries = try await owner.sharedRegistrations(session)
        let damaged = try XCTUnwrap(summaries.first { $0.id == id })
        XCTAssertTrue(damaged.progressUnavailable)
        XCTAssertTrue(damaged.pending)
        XCTAssertTrue(damaged.members.isEmpty)
        let intact = try XCTUnwrap(summaries.first { $0.id == another })
        XCTAssertFalse(intact.progressUnavailable)
        XCTAssertFalse(intact.pending)
        XCTAssertEqual(intact.members, [intact.device.deviceID])
        do {
            try await owner.retrySharedPublication(session, connection: connection(true))
            XCTFail("A corrupt ledger cannot confirm a write")
        } catch { XCTAssertFalse(error is CancellationError) }
        // Deleting a ledger must not turn an existing registration into a blank one.
        try Database(sidecar).remove("owner")
        do {
            try await owner.retrySharedPublication(session, connection: connection(true))
            XCTFail("A missing ledger cannot restart an old zone from genesis")
        } catch VaultError.io {}
        let writes = await objects.writes
        XCTAssertEqual(writes, 1)
        try await owner.setSharedRetirement(session, connection: connection(true), to: .pending)
        try await owner.setSharedRetirement(session, connection: connection(true), to: .retired)
        let final = try await owner.sharedRegistrations(session)
        XCTAssertEqual(final.first { $0.id == id }?.retirement, .retired)
    }

    func testZoneCreationReservationSurvivesRestartAndCommitsWithOwnerRegistration() async throws {
        let owner = try store("draft-owner")
        let session = try await owner.createAndUnlock(name: "Synthetic draft", password: password)
        let account = SharedVaultAccount(account: connection(true).account, validation: .unrestricted)
        let other = SharedVaultAccount(account: "synthetic-elsewhere", validation: .unrestricted)
        async let first = owner.sharedCreationID(session, account: account)
        async let second = owner.sharedCreationID(session, account: account)
        let (draft, same) = try await (first, second)
        XCTAssertEqual(draft, same)
        let elsewhere = try await owner.sharedCreationID(session, account: other)
        XCTAssertNotEqual(draft, elsewhere)
        let file = await owner.url(session.box.name)
        let data = try XCTUnwrap(Database(file).localBlob("shared_creation"))
        XCTAssertNil(data.range(of: Data(account.account.utf8)))
        XCTAssertNil(data.range(of: Data(draft.uuidString.utf8)))
        await owner.lockAll()
        let restarted = try store("draft-owner")
        let current = try await restarted.unlock(session.box, password: password)
        do {
            _ = try await restarted.prepareSharedOwner(current, connection: connection(true))
            XCTFail("A stale competing zone must not consume the active reservation")
        } catch VaultError.changed {}
        let retained = try await restarted.sharedCreationID(current, account: account)
        XCTAssertEqual(retained, draft)
        _ = try await restarted.prepareSharedOwner(current, connection: connection(true, vault: draft))
        let next = try await restarted.sharedCreationID(current, account: account)
        let otherDraft = try await restarted.sharedCreationID(current, account: other)
        XCTAssertNotEqual(next, draft)
        XCTAssertEqual(otherDraft, elsewhere)
    }
}
