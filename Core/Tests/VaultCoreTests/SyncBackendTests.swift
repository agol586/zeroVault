import XCTest
import CryptoKit
import CloudKit
import os
@testable import VaultCore

private let pw = "Synthetic fixture pw passphrase"

/// In-memory immutable-manifest backend; `failNext` simulates an interrupted round.
private final class FakeBackend: SyncBackend, @unchecked Sendable {
    let kind = SyncBackendKind.googleDrive
    let capabilities = SyncBackendCapabilities(pushNotifications: false, incrementalCursor: false,
                                               immutableManifests: true, externalObjects: true, limit: .standard)
    var namespace = "synthetic-account"
    var graph = ManifestGraph()
    var revisions: [UUID: Data] = [:]
    var failNext: Error?
    var accountGeneration = UUID()
    var changeAccountAfterExchange = false
    var vaultID: UUID?

    func probeNamespace() async throws -> SyncNamespace { SyncNamespace(kind: kind, id: namespace) }
    func remoteManifests() async throws -> RemoteManifests {
        var result = RemoteManifests()
        if let vaultID { try await result.load(vaultID) { try self.graph.heads() } }
        return result
    }

    func fetchVault(id: UUID) async throws -> SyncDelta {
        guard id == vaultID else { throw VaultSyncError.missing }
        return SyncDelta(records: revisions)
    }
    func accountValidator() -> SyncAccountValidation {
        let generation = accountGeneration
        return SyncAccountValidation { [self] publish in
            guard accountGeneration == generation else { throw VaultSyncError.account }
            try publish()
        }
    }
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta {
        SyncDelta(records: revisions, checkpoint: Data([9]))
    }
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit,
                  validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        let resolution = try await resolve(try graph.heads())
        if let publish = resolution.publish { try graph.insert(publish) }
        try await validate()
        if let failure = failNext { failNext = nil; throw failure }
        revisions.merge(offer.pending) { old, _ in old }
        vaultID = offer.box.id
        if changeAccountAfterExchange { accountGeneration = UUID() }
        return SyncExchangeResult(delta: SyncDelta(records: revisions, acknowledged: Set(offer.pending.keys), checkpoint: Data([1])),
                                  manifest: resolution.selected)
    }
}

final class SyncBackendTests: XCTestCase {
    private func device(provider: ProviderStore? = nil) throws -> VaultStore {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256), provider: provider)
    }

    func testSoftwarePasskeyRegistersOfflineAndSyncsToAnotherDevice() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let provider = try ProviderStore(file: root.appendingPathComponent("provider"), catalogKey: .init(size: .bits256),
                                         supportsEnvelope: { _ in true })
        let source = try device(provider: provider)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: source)
        let session = try await source.createAndUnlock(name: "Mock Vault", password: pw)
        let box = session.box, rp = "mock.example", handle = Data([1])
        let projection = SymmetricKey(size: .bits256)
        let legacyEnvelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        try await source.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: legacyEnvelope))
        #if os(macOS)
        let legacyAvailability = try provider.passkeyRegistrationAvailability()
        XCTAssertTrue(legacyAvailability.boxes.isEmpty)
        XCTAssertTrue(legacyAvailability.needsDeviceReauthorization)
        #endif

        let envelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data(),
                                      allowsDevicePassword: true)
        try await source.refreshPublishedCredentials(session, fresh: ProviderEnrollment(key: projection, device: envelope, replacing: legacyEnvelope))
        let availability = try provider.passkeyRegistrationAvailability()
        XCTAssertEqual(availability.boxes, [box])
        XCTAssertFalse(availability.needsDeviceReauthorization)

        // Registration succeeds immediately for a local-only vault without enabling cloud sync.
        let reply = try provider.register(box: box, rp: rp, user: "mock", handle: handle, excluding: [], algorithm: .es256,
                                          response: { ($0.credentialID, try $0.attestation()) }, unlock: { _ in projection })
        let rpHash = Data(SHA256.hash(data: Data(rp.utf8)))
        let start = try XCTUnwrap(reply.1.range(of: rpHash)?.lowerBound)
        XCTAssertEqual(reply.1[start + 32], 0x5d)
        let identity = try XCTUnwrap(provider.identities().first { $0.credentialID == reply.0 })
        let assertion = try provider.assertion(identity, unlock: { _ in projection }) { key in
            try key.assertion(rp: rp, clientDataHash: Data(repeating: 0, count: 32), context: nil)
        }
        XCTAssertEqual(assertion.authData[32], 0x1d)

        // Host imports the pending passkey and can later sync and restore it on another device.
        try await source.refreshPublishedCredentials(session)
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        XCTAssertNotNil(backend.revisions[identity.revision])
        let restored = try device()
        let inbound = SyncCoordinator(backend: backend, store: restored)
        let recovered = try await inbound.download(vaultID: box.id, password: pw)
        let recoveredSession = try await restored.unlock(recovered, password: pw)
        let heads = try await restored.heads(recoveredSession)
        let entry = try XCTUnwrap(heads.first { $0.id == identity.revision }?.value)
        XCTAssertEqual(try VaultPasskey(entry: entry).credentialID, reply.0)
    }

    func testObjectPathsRoundTripAndRejectMalformedNames() throws {
        let id = UUID(), hash = Data(SHA256.hash(data: Data("synthetic".utf8)))
        for object in [SyncObjectPath.manifest(hash: hash), .revision(epoch: 0, id: id), .revision(epoch: 7, id: id), .external(id: "members-1")] {
            XCTAssertEqual(SyncObjectPath(path: object.path), object)
        }

        XCTAssertEqual(SyncObjectPath.revision(epoch: 0, id: id).path, "e/0/r/" + id.uuidString)
        for bad in ["manifests/zz.json", "manifests/ab.json", "e/01/r/" + id.uuidString, "e/0/r/" + id.uuidString.lowercased(),
                    "ext/../x", "ext/", "other/x", "manifests/" + hash.hexString.uppercased() + ".json"] {
            XCTAssertNil(SyncObjectPath(path: bad), bad)
        }
    }

    func testImportWithLocalNamePreservesRemoteIdentityAndSubsequentSync() async throws {
        let source = try device(), target = try device()
        let backend = FakeBackend()
        let outbound = SyncCoordinator(backend: backend, store: source)
        let inbound = SyncCoordinator(backend: backend, store: target)
        let original = try await source.createAndUnlock(name: "Mock Vault", password: pw)
        let unrelated = try await target.createAndUnlock(name: original.box.name, password: pw)
        let item = UUID()
        try await source.save(Entry(kind: .secret, title: "Mock item", secret: "mock"), item: item, parents: [], session: original)
        try await outbound.synchronize(original, enable: true, passwordChoice: .automatic)
        let discovery = try await inbound.discoverVaults(password: pw)
        XCTAssertEqual(discovery.matches.first?.nameConflict, true)
        do {
            _ = try await inbound.download(vaultID: original.box.id, password: pw, localName: " mock VAULT ")
            XCTFail("Accepted a conflicting local name")
        } catch VaultError.duplicate {}
        let before = try await target.list()
        XCTAssertEqual(before, [unrelated.box])

        let imported = try await inbound.download(vaultID: original.box.id, password: pw, localName: "Mock Vault (Cloud)")
        XCTAssertEqual(imported.id, original.box.id)
        XCTAssertEqual(imported.name, "Mock Vault (Cloud)")
        do {
            _ = try await inbound.download(vaultID: original.box.id, password: pw, localName: "Another Name")
            XCTFail("Imported a second copy with the same ID")
        } catch VaultError.duplicate {}
        let local = try await target.unlock(imported, password: pw)
        let initial = try await target.heads(local)
        let parent = try XCTUnwrap(initial.first?.id)
        XCTAssertEqual(initial.first?.item, item)
        try await target.save(Entry(kind: .secret, title: "Mock update", secret: "mock"), item: item, parents: [parent], session: local)
        let newPassword = "Mock changed cloud vault password"
        try await target.changePassword(local, current: pw, new: newPassword)
        try await inbound.synchronize(local, enable: false, passwordChoice: .automatic)
        try await outbound.synchronize(original, enable: false, passwordChoice: .automatic)
        let heads = try await source.heads(original)
        XCTAssertEqual(heads.first?.value?.title, "Mock update")
        let manifest = try XCTUnwrap(try backend.graph.heads().first)
        let key = try await target.key(local)
        XCTAssertEqual(try manifest.verify(id: imported.id, key: key), original.box)
        let reopened = try await source.unlock(original.box, password: newPassword)
        let backup = try await source.export(reopened, password: pw, authorization: .masterPassword(newPassword))
        let preview = try await target.inspect(backup, password: pw)
        XCTAssertEqual(preview.route, .merge(imported))
    }

    func testErrorKindsAreBackendNeutral() {
        XCTAssertEqual(SyncErrorKind(error: CKError(.networkFailure)), .retryable)
        XCTAssertEqual(SyncErrorKind(error: CKError(.notAuthenticated)), .auth)
        XCTAssertEqual(SyncErrorKind(error: CKError(.quotaExceeded)), .quota)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.signedOut), .auth)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.interrupted), .retryable)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.sizeLimit), .quota)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.record), .permanent)
        XCTAssertEqual(SyncErrorKind(error: URLError(.networkConnectionLost)), .retryable)
        XCTAssertEqual(SyncErrorKind(error: URLError(.userAuthenticationRequired)), .auth)
    }

    func testStaleBoxCannotReadOrPauseSameNameSync() async throws {
        let original = try device()
        let stale = try await original.createAndUnlock(name: "Mock", password: pw).box
        let store = try device()
        let session = try await store.createAndUnlock(name: stale.name, password: pw)
        XCTAssertNotEqual(stale.id, session.box.id)
        try await store.enableSync(session, account: "mock")
        let before = try await store.syncSummary(session.box)
        XCTAssertEqual(before?.enabled, true)
        do {
            _ = try await store.syncSummary(stale)
            XCTFail("Read a different vault's sync settings")
        } catch VaultError.invalid {}
        do {
            try await store.pauseSync(stale)
            XCTFail("Paused a different vault")
        } catch VaultError.invalid {}
        let after = try await store.syncSummary(session.box)
        XCTAssertEqual(after, before)
    }

    func testIncompleteLocalHistoryCannotReachBackend() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        let db = try Database(await store.url(session.box.name))
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "First", secret: "mock"), item: item, parents: [], session: session)
        let heads = try await store.heads(session)
        let parent = try XCTUnwrap(heads.first?.id)
        try await store.save(Entry(kind: .secret, title: "Second", secret: "mock"), item: item, parents: [parent], session: session)
        let baseline = try db.cloudState()
        let original = try db.read(parent.uuidString)
        try db.remove(parent.uuidString)
        do {
            try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
            XCTFail("Accepted a child without a parent")
        } catch VaultError.invalid {}
        XCTAssertTrue(backend.revisions.isEmpty, "Uploaded an orphan before checking the local graph")
        XCTAssertEqual(try db.cloudState(), baseline)

        try db.put(parent.uuidString, original)
        try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
        XCTAssertEqual(backend.revisions.count, 2)
        XCTAssertEqual(backend.revisions[parent], original)
    }

    func testMissingDownloadedDeletionBlocksExportAndUploadUntilRestored() async throws {
        let source = try device(), receiver = try device()
        let a = try await source.createAndUnlock(name: "Mock", password: pw)
        let item = UUID()
        try await source.save(Entry(kind: .secret, title: "Previous", secret: "mock"), item: item, parents: [], session: a)
        try await source.enableSync(a, account: "mock")
        let initial = try await source.offer(a, account: "mock")
        let root = try XCTUnwrap(initial.order.first)
        let box = try await receiver.importCloudBox(id: a.box.id, name: a.box.name, password: pw,
            manifest: initial.manifest, delta: SyncDelta(records: initial.pending), account: "mock")
        let b = try await receiver.unlock(box, password: pw)
        try await source.save(nil, item: item, parents: [root], session: a)
        let update = try await source.offer(a, account: "mock")
        let deletion = try XCTUnwrap(update.order.first { $0 != root })
        let bytes = try XCTUnwrap(update.pending[deletion])
        let offer = try await receiver.offer(b, account: "mock")
        try await receiver.commit(SyncDelta(records: [deletion: bytes]), manifest: update.manifest, offer: offer, session: b)
        let db = try Database(await receiver.url(box.name))
        XCTAssertEqual(try db.read(deletion.uuidString), bytes)
        let progress = try db.cloudState()
        try db.remove(deletion.uuidString)
        let partial = try await receiver.contents(b)
        XCTAssertTrue(partial.heads.isEmpty)
        XCTAssertEqual(partial.unreadableRevisions, 2)
        do {
            _ = try await receiver.offer(b, account: "mock")
            XCTFail("Offered a deleted entry")
        } catch VaultError.invalid {}
        do {
            _ = try await receiver.export(b, password: pw, authorization: .masterPassword(pw))
            XCTFail("Exported a deleted entry")
        } catch VaultError.invalid {}
        XCTAssertEqual(try db.cloudState(), progress)
        try db.put(deletion.uuidString, bytes)
        let recovered = try await receiver.heads(b)
        XCTAssertEqual(recovered.map(\.id), [deletion])
        let retry = try await receiver.offer(b, account: "mock")
        XCTAssertTrue(retry.pending.isEmpty)
    }

    func testConfirmedTipLossSurvivesPauseAndCannotBeForgottenByRemovingOrChangingBackend() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "Previous", secret: "mock"), item: item, parents: [], session: session)
        let roots = try await store.heads(session)
        let root = try XCTUnwrap(roots.first)
        let db = try Database(await store.url(session.box.name))
        let prior = try XCTUnwrap(db.localBlob("revision_inventory"))
        try await store.save(nil, item: item, parents: [root.id], session: session)
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        let tip = try XCTUnwrap(offer.order.last)
        let bytes = try XCTUnwrap(offer.pending[tip])
        try await store.commit(SyncDelta(acknowledged: Set(offer.pending.keys)), manifest: offer.manifest,
                               offer: offer, session: session)
        let current = try XCTUnwrap(db.localBlob("revision_inventory"))
        try db.transaction {
            try db.remove(tip.uuidString)
            try db.setLocalBlob("revision_inventory", prior)
        }

        let partial = try await store.contents(session)
        XCTAssertTrue(partial.heads.isEmpty)
        XCTAssertEqual(partial.unreadableRevisions, 2)
        do { _ = try await store.versions(of: item, session: session); XCTFail("Exposed a deleted item") }
        catch VaultError.invalid {}
        do { _ = try await store.offer(session, account: "mock"); XCTFail("Offered incomplete history") }
        catch VaultError.invalid {}
        try await store.pauseSync(session.box)
        let snapshot = try await store.syncSummary(session.box)
        let paused = try XCTUnwrap(snapshot)
        let progress = try db.cloudState()
        let inventory = CloudCopyInventory(objects: ["mock": "1"], hasControlObjects: false)
        do {
            _ = try await store.deleteCloudCopy(session, reviewed: paused, password: pw, expected: inventory,
                                               account: "mock", validateAccount: .unrestricted, inspect: { inventory }) { _ in
                XCTFail("Requested deletion with incomplete local history")
            }
            XCTFail("Forgot missing deletion")
        } catch VaultError.invalid {}
        XCTAssertEqual(try db.cloudState(), progress)
        try db.transaction {
            try db.put(tip.uuidString, bytes)
            try db.setLocalBlob("revision_inventory", current)
        }
        let url = await store.url(session.box.name)
        let requested = OSAllocatedUnfairLock(initialState: false)
        do {
            _ = try await store.deleteCloudCopy(session, reviewed: paused, password: pw, expected: inventory,
                                               account: "mock", validateAccount: .unrestricted, inspect: {
                requested.withLock { $0 } ? CloudCopyInventory(objects: [:], hasControlObjects: false) : inventory
            }) { _ in
                requested.withLock { $0 = true }
                try Database(url).remove(tip.uuidString)
            }
            XCTFail("Cleared progress after losing local data during the request")
        } catch VaultError.invalid {}
        XCTAssertTrue(requested.withLock { $0 })
        let pending = try await store.syncSummary(session.box)
        XCTAssertEqual(pending?.removalPending, true)
        try db.put(tip.uuidString, bytes)
        let recovered = try await store.recoverCloudCopy(session, reviewed: XCTUnwrap(pending), account: "mock",
                                                         validateAccount: .unrestricted) {
            CloudCopyInventory(objects: [:], hasControlObjects: false)
        }
        XCTAssertEqual(recovered, .removed)
        try await store.enableSync(session, account: "mock")
        let after = try await store.offer(session, account: "mock")
        XCTAssertTrue(after.pending.keys.contains(tip))
        let restored = try await store.heads(session)
        XCTAssertEqual(restored.map(\.id), [tip])
    }

    func testReenableAfterCloudRemovalPreservesAuthenticatedUnavailableItems() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "DefaultVault", password: pw)
        let note = Entry(kind: .secret, title: "Local", secret: "mock")
        try await store.save(note, item: UUID(), parents: [], session: session)
        try await store.enableSync(session, account: "mock")
        let db = try Database(await store.url(session.box.name))
        let (name, bytes) = try await store.mockOpaqueDeviceRevision(session)
        let id = try XCTUnwrap(UUID(uuidString: name))
        try await store.appendMockCiphertext(name, bytes, session: session)
        try await store.pauseSync(session.box)
        let snapshot = try await store.syncSummary(session.box)
        let empty = CloudCopyInventory(objects: [:], hasControlObjects: false)
        _ = try await store.deleteCloudCopy(session, reviewed: XCTUnwrap(snapshot), password: pw, expected: empty,
                                           account: "mock", validateAccount: .unrestricted, inspect: { empty }) { _ in
            XCTFail("Issued a delete against an empty inventory")
        }
        XCTAssertNil(try db.cloudState())
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        XCTAssertEqual(offer.pending[id], bytes)
        XCTAssertEqual(offer.state.itemCount, 1)
        let delta = SyncDelta(records: offer.pending, acknowledged: Set(offer.pending.keys))
        try await store.commit(delta, manifest: offer.manifest, offer: offer, session: session)
        let next = try await store.offer(session, account: "mock")
        XCTAssertTrue(next.pending.isEmpty)
        XCTAssertEqual(try db.read(name), bytes)
        let other = try device()
        let box = try await other.importCloudBox(id: session.box.id, name: session.box.name, password: pw,
                                       manifest: offer.manifest, delta: delta, account: "mock")
        let opened = try await other.unlock(box, password: pw)
        let contents = try await other.contents(opened)
        XCTAssertEqual(contents.heads.compactMap(\.value), [note])
        XCTAssertEqual(contents.unreadableRevisions, 1)
    }

    func testHiddenHistoryCanResumeAcrossSyncAndBackupMerge() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        let db = try Database(await store.url(session.box.name))
        let item = UUID()
        let (firstName, firstBytes) = try await store.mockOpaqueDeviceRevision(session, item: item)
        let first = try XCTUnwrap(UUID(uuidString: firstName))
        let (nextName, nextBytes) = try await store.mockOpaqueDeviceRevision(session, item: item, parents: [first])
        let next = try XCTUnwrap(UUID(uuidString: nextName))
        try await store.enableSync(session, account: "mock")
        func receive(_ records: [UUID: Data]) async throws {
            let offer = try await store.offer(session, account: "mock")
            try await store.commit(SyncDelta(records: records), manifest: offer.manifest, offer: offer, session: session)
        }
        try await receive([first: firstBytes])
        let partial = try await store.export(session, password: pw, authorization: .masterPassword(pw))
        try await receive([next: nextBytes])
        try await receive([first: firstBytes, next: nextBytes])
        XCTAssertEqual(try db.read(nextName), nextBytes)
        let full = try await store.export(session, password: pw, authorization: .masterPassword(pw))
        let other = try device()
        let preview = try await other.inspect(partial, password: pw)
        let box = try await other.restore(preview, newPassword: pw)
        let recovered = try await other.unlock(box, password: pw)
        let merge = try await other.inspect(full, password: pw)
        XCTAssertEqual(merge.route, .merge(box))
        XCTAssertEqual(merge.addedRevisions, 1)
        XCTAssertEqual(merge.unavailableRevisions, 1)
        XCTAssertEqual(merge.incomingDeletions, 0)
        _ = try await other.restore(merge)
        let contents = try await other.contents(recovered)
        XCTAssertTrue(contents.heads.isEmpty)
        XCTAssertEqual(contents.unavailableRevisions, 2)
    }

    func testFirstImportRejectsKeyReplacementWithinOneBatch() async throws {
        let source = try device()
        let session = try await source.createAndUnlock(name: "Mock", password: pw)
        let item = UUID()
        let original = try Entry(kind: .ssh, title: "Mock", secret: SSHIdentity.generate(.ed25519))
        let changed = try Entry(kind: .ssh, title: "Mock", secret: SSHIdentity.generate(.ed25519))
        try await source.save(original, item: item, parents: [], session: session)
        try await source.enableSync(session, account: "mock")
        let offer = try await source.offer(session, account: "mock")
        let parent = try XCTUnwrap(offer.order.first)
        let db = try Database(await source.url(session.box.name))
        let replacement = Revision(id: UUID(), item: item, parents: [parent], value: changed)
        try await source.appendMockRevision(replacement, in: db, box: session.box, key: source.key(session))
        var records = offer.pending
        records[replacement.id] = try db.read(replacement.id.uuidString)
        let target = try device()
        do {
            _ = try await target.importCloudBox(id: session.box.id, name: session.box.name, password: pw,
                                                manifest: offer.manifest, delta: SyncDelta(records: records), account: "mock")
            XCTFail("Imported a replacement key under the same item ID")
        } catch VaultError.immutablePrivateKey {}
        let boxes = try await target.list()
        XCTAssertTrue(boxes.isEmpty)
        let contents = try await source.contents(session)
        XCTAssertTrue(contents.heads.isEmpty)
        XCTAssertEqual(contents.unreadableRevisions, 2)
    }

    func testUnavailableHistoryCannotReplaceOrReviveAnExistingEntry() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        let db = try Database(await store.url(session.box.name))
        let item = UUID()
        let note = Entry(kind: .secret, title: "Visible", secret: "mock")
        try await store.save(note, item: item, parents: [], session: session)
        let heads = try await store.heads(session)
        let parent = try XCTUnwrap(heads.first)
        let (name, bytes) = try await store.mockOpaqueDeviceRevision(session, item: item, parents: [parent.id])
        let id = try XCTUnwrap(UUID(uuidString: name))
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        let other = Revision(id: UUID(), item: UUID(), parents: [], value: Entry(kind: .secret, title: "Other", secret: "mock"))
        let key = try await store.key(session)
        let otherBytes = try Cipher.seal(JSONEncoder().encode(other), key: key,
                                         domain: "revision/1/\(session.box.id.uuidString)/\(other.id.uuidString)")
        try await store.commit(SyncDelta(records: [id: bytes, other.id: otherBytes], checkpoint: Data([2])),
                               manifest: offer.manifest, offer: offer, session: session)
        let progress = try await store.syncState(session.box)
        let visible = try await store.heads(session)
        XCTAssertEqual(progress?.hasDeferredRevisions, true)
        XCTAssertEqual(progress?.checkpoint, offer.state.checkpoint)
        XCTAssertEqual(progress?.confirmed, [other.id])
        XCTAssertEqual(Set(visible.map(\.id)), [parent.id, other.id])
        XCTAssertNil(try db.optional(name))

        // On disk the newer revision must still shadow its parent, even if it cannot be displayed.
        try await store.appendMockCiphertext(name, bytes, session: session)
        let contents = try await store.contents(session)
        XCTAssertEqual(contents.unavailableRevisions, 1)
        XCTAssertEqual(contents.heads.map(\.id), [other.id])
        do {
            try await store.save(note, item: item, parents: [], session: session)
            XCTFail("Replaced a hidden item")
        } catch VaultError.version {}
        let newItem = UUID()
        try await store.save(note, item: newItem, parents: [], session: session)
        let remaining = try await store.heads(session)
        XCTAssertEqual(Set(remaining.map(\.item)), [newItem, other.item])
        XCTAssertEqual(try db.read(name), bytes)
    }

    func testUnsupportedSyncFormatsReportOriginAndKeepProgressForRetry() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        func run() async throws {
            try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
        }
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        let db = try Database(await store.url(session.box.name))
        let baseline = try db.cloudState()
        let future = Data(#"{"version":99}"#.utf8)
        XCTAssertThrowsError(try CloudManifest.decode(future)) { XCTAssertEqual($0 as? VaultError, .version) }
        backend.failNext = VaultError.version
        do { try await run(); XCTFail("Accepted an unsupported manifest") }
        catch SyncFormatIssue.remoteManifest {}
        XCTAssertEqual(try db.cloudState(), baseline)
        try await run()
        XCTAssertNotEqual(try db.cloudState(), baseline)
    }

    func testLocalRemovalPreviewChecksConfirmedNameAndMasterEnvelope() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock current name", password: pw)
        let initial = try await store.localRemovalPreview(session)
        XCTAssertFalse(initial.syncEnabled)
        XCTAssertTrue(initial.hasUnconfirmedChanges)
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: offer.manifest, offer: offer, session: session)
        let confirmed = try await store.localRemovalPreview(session)
        XCTAssertFalse(confirmed.hasUnconfirmedChanges)

        let db = try Database(await store.url(session.box.name))
        let sync = try XCTUnwrap(db.cloudState())
        var old = try JSONDecoder().decode(SyncState.self, from: sync)
        // Mock a previous confirmed name with the same UUID, history and password envelope.
        old.confirmedMetadata = try CloudManifest.metadataVersion(Box(id: session.box.id, name: "Mock previous name"),
                                                                  master: offer.manifest.master)
        try db.setCloudState(JSONEncoder().encode(old))
        let renamed = try await store.localRemovalPreview(session)
        XCTAssertTrue(renamed.hasUnconfirmedChanges)
        try db.setCloudState(sync)
        try await store.changePassword(session, current: pw, new: "mock replacement passphrase")
        let changedPassword = try await store.localRemovalPreview(session)
        XCTAssertTrue(changedPassword.hasUnconfirmedChanges)
        XCTAssertTrue(changedPassword.syncEnabled)
    }

    func testCloudCopyRemovalChecksOriginalBindingBeforeSnapshotAndRecovery() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "DefaultVault", password: pw)
        let note = Entry(kind: .secret, title: "Local", secret: "mock")
        try await store.save(note, item: UUID(), parents: [], session: session)
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        try await store.commit(SyncDelta(acknowledged: Set(offer.pending.keys), checkpoint: Data([42])),
                               manifest: offer.manifest, offer: offer, session: session)
        func summary() async throws -> VaultSyncSummary {
            let snapshot = try await store.syncSummary(session.box)
            return try XCTUnwrap(snapshot)
        }
        let inventory = CloudCopyInventory(objects: ["mock-record": "1"], hasControlObjects: false)
        func reject(_ snapshot: VaultSyncSummary, password: String = pw, account: String = "mock") async {
            do {
                _ = try await store.deleteCloudCopy(session, reviewed: snapshot, password: password, expected: inventory,
                                                   account: account, validateAccount: .unrestricted, inspect: { inventory }) { _ in
                    XCTFail("Unauthorized deletion reached CloudKit")
                }
                XCTFail("Removal should be rejected")
            } catch {}
        }
        try await store.pauseSync(session.box)
        let stale = try await summary()
        try await store.pauseSync(session.box)
        await reject(stale)
        try await store.enableSync(session, account: "mock")
        let enabled = try await summary()
        await reject(enabled, account: "other")
        await reject(enabled, password: "wrong")
        let db = try Database(await store.url(session.box.name))
        let original = try db.cloudState()
        let revisions = try await store.heads(session)
        do {
            _ = try await store.deleteCloudCopy(session, reviewed: enabled, password: pw, expected: inventory,
                                               account: "mock", validateAccount: .unrestricted, inspect: { inventory }) { _ in
                do { try await store.enableSync(session, account: "mock"); XCTFail("Re-enabled during removal") }
                catch VaultError.changed {}
                throw CKError(.networkFailure)
            }
            XCTFail("Unconfirmed deletion cleared the local binding")
        } catch let error as CKError { XCTAssertEqual(error.code, .networkFailure) }
        let pending = try await summary()
        XCTAssertTrue(pending.removalPending)
        XCTAssertFalse(pending.enabled)
        let before = try JSONDecoder().decode(SyncState.self, from: XCTUnwrap(original))
        let saved = try JSONDecoder().decode(SyncState.self, from: XCTUnwrap(db.cloudState()))
        XCTAssertEqual(saved.checkpoint, before.checkpoint)
        XCTAssertEqual(saved.removalSnapshot, inventory.objects)
        await reject(enabled)
        await reject(pending, account: "other")
        do { try await store.enableSync(session, account: "mock"); XCTFail("Recreated an uncertain zone") }
        catch VaultSyncError.interrupted {}
        let account = FakeBackend()
        do {
            _ = try await store.recoverCloudCopy(session, reviewed: pending, account: "mock",
                                                validateAccount: account.accountValidator()) {
                account.accountGeneration = UUID()
                return CloudCopyInventory(objects: [:], hasControlObjects: false)
            }
            XCTFail("The account changed before local commit")
        } catch VaultSyncError.account {}
        let retry = try await summary()
        XCTAssertEqual(retry, pending)
        let residual = try await store.recoverCloudCopy(session, reviewed: pending, account: "mock",
                                                       validateAccount: .unrestricted) { inventory }
        XCTAssertEqual(residual, .remaining)
        let emptied = OSAllocatedUnfairLock(initialState: false)
        let result = try await store.deleteCloudCopy(session, reviewed: pending, password: pw, expected: inventory,
                                                    account: "mock", validateAccount: .unrestricted, inspect: {
            emptied.withLock { $0 } ? CloudCopyInventory(objects: [:], hasControlObjects: false) : inventory
        }) { targets in
            XCTAssertEqual(targets, inventory.objects)
            emptied.withLock { $0 = true }
        }
        XCTAssertEqual(result, .removed)
        XCTAssertNil(try db.cloudState())
        await reject(enabled)
        let preserved = try await store.heads(session)
        XCTAssertEqual(preserved, revisions)
        try await store.enableSync(session, account: "mock")
        let fresh = try await store.offer(session, account: "mock")
        XCTAssertNil(fresh.state.checkpoint)
        XCTAssertTrue(fresh.state.confirmed.isEmpty)
        XCTAssertEqual(fresh.pending, offer.pending)
    }

    func testCloudCopyRemovalKeepsPausedStateWhenLockedBeforeReply() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let key = SymmetricKey(size: .bits256)
        let store = try VaultStore(directory: root, directoryKey: key)
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        try await store.enableSync(session, account: "mock")
        try await store.pauseSync(session.box)
        let snapshot = try await store.syncSummary(session.box)
        let paused = try XCTUnwrap(snapshot)
        let db = try Database(await store.url(session.box.name))
        let before = try db.cloudState()
        let inventory = CloudCopyInventory(objects: ["mock": "1"], hasControlObjects: false)
        do {
            _ = try await store.deleteCloudCopy(session, reviewed: paused, password: pw, expected: inventory, account: "mock",
                                               validateAccount: .unrestricted, inspect: { inventory }) { _ in
                await store.lockAll()
            }
            XCTFail("A late reply cleared the binding after lock")
        } catch VaultError.locked {}
        XCTAssertNotEqual(try db.cloudState(), before)
        let restarted = try VaultStore(directory: root, directoryKey: key)
        let reopened = try await restarted.unlock(session.box, password: pw)
        let pending = try await restarted.syncSummary(session.box)
        do { try await restarted.enableSync(reopened, account: "mock"); XCTFail("Recreated after restart") }
        catch VaultSyncError.interrupted {}
        XCTAssertEqual(pending?.removalPending, true)
        let reconciled = try await restarted.recoverCloudCopy(reopened, reviewed: XCTUnwrap(pending), account: "mock",
                                                              validateAccount: .unrestricted) {
            CloudCopyInventory(objects: [:], hasControlObjects: false)
        }
        XCTAssertEqual(reconciled, .removed)
        XCTAssertNil(try db.cloudState())
    }

    func testUnsupportedRemoteMasterCannotReplaceLocalUnlock() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        let key = try await store.key(session)
        let db = try Database(await store.url(session.box.name))
        let header = try db.read("header")
        let progress = try db.cloudState()
        let encoded = try JSONEncoder().encode(offer.manifest.master)
        for (field, replacement) in [("version", 99 as Any), ("salt", ""), ("sealed", "")] {
            var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
            fields[field] = replacement
            let master = try JSONDecoder().decode(Envelope.self, from: JSONSerialization.data(withJSONObject: fields))
            // The metadata authenticates even though this client cannot use the proposed envelope.
            let remote = try CloudManifest(box: session.box, master: master, key: key)
            do {
                try await store.commit(SyncDelta(), manifest: remote, offer: offer, session: session)
                XCTFail("Replaced the local master with an unusable envelope")
            } catch let error as VaultError {
                XCTAssertEqual(error, field == "version" ? .version : .invalid)
            }
            XCTAssertTrue(try db.read("header") == header)
            XCTAssertEqual(try db.cloudState(), progress)
        }
        await store.lockAll()
        _ = try await store.unlock(session.box, password: pw)
    }

    func testVersionOneManifestStaysByteCompatibleAndAddressable() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成清单", password: pw)
        try await store.enableSync(session, account: "a")
        let offer = try await store.offer(session, account: "a")
        let bytes = try offer.manifest.encoded()
        XCTAssertNil(bytes.range(of: Data("parents".utf8)))
        XCTAssertEqual(offer.manifest.version, 1)
        let decoded = try CloudManifest.decode(bytes, hash: offer.manifest.hash())
        let key = try await store.key(session)
        XCTAssertEqual(try decoded.verify(id: session.box.id, key: key), session.box)
        XCTAssertThrowsError(try CloudManifest.decode(bytes, hash: Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try CloudManifest.decode(Data(repeating: 0x20, count: CloudManifest.maxBytes + 1), hash: Data()))
    }

    func testImmutableManifestAuthenticatesParentsAndGraphFindsHeads() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成清单", password: pw)
        try await store.enableSync(session, account: "a")
        let offer = try await store.offer(session, account: "a")
        let key = try await store.key(session)
        let root = try CloudManifest(box: session.box, master: offer.manifest.master, key: key, parents: [])
        let child = try CloudManifest(box: session.box, master: offer.manifest.master, key: key, parents: [root.hash()])
        XCTAssertEqual(try child.verify(id: session.box.id, key: key), session.box)

        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(child)) as? [String: Any])
        json["parents"] = [String]()
        let forged = try JSONDecoder().decode(CloudManifest.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertThrowsError(try forged.verify(id: session.box.id, key: key))

        var graph = ManifestGraph()
        try graph.insert(offer.manifest) // legacy single manifest
        try graph.insert(root)
        XCTAssertEqual(try graph.heads().count, 2, "unrelated roots are concurrent")
        var linear = ManifestGraph()
        try linear.insert(root)
        try linear.insert(child)
        XCTAssertEqual(try linear.heads().map { try $0.hash() }, [try child.hash()])
        var dangling = ManifestGraph()
        try dangling.insert(child)
        XCTAssertThrowsError(try dangling.heads()) { guard case VaultSyncError.record = $0 else { return XCTFail("\($0)") } }
    }

    func testConcurrentPasswordHeadsRequireChoiceAndMergeOnResolve() async throws {
        let a = try device(), b = try device()
        let sa = try await a.createAndUnlock(name: "合成冲突", password: pw)
        try await a.enableSync(sa, account: "n")
        let base = try await a.offer(sa, account: "n")
        let delta = SyncDelta(checkpoint: Data([1]))
        try await a.commit(delta, manifest: base.manifest, offer: base, session: sa)
        let box = try await b.importCloudBox(id: sa.box.id, name: "合成冲突", password: pw, manifest: base.manifest, delta: delta, account: "n")
        let sb = try await b.unlock(box, password: pw)
        let key = try await a.key(sa)
        let root = try CloudManifest(box: sa.box, master: base.manifest.master, key: key, parents: [])
        try await a.changePassword(sa, current: pw, new: "Synthetic fixture a passphrase")
        try await b.changePassword(sb, current: pw, new: "Synthetic fixture b passphrase")
        let offerA = try await a.offer(sa, account: "n"), offerB = try await b.offer(sb, account: "n")
        let rootHash = try root.hash()
        let headA = try CloudManifest(box: sa.box, master: offerA.manifest.master, key: key, parents: [rootHash])
        let headB = try CloudManifest(box: sa.box, master: offerB.manifest.master, key: key, parents: [rootHash])
        var graph = ManifestGraph()
        for m in [root, headA, headB] { try graph.insert(m) }
        let heads = try graph.heads()
        XCTAssertEqual(heads.count, 2)

        func conflict(_ remote: [CloudManifest], choice: PasswordChoice = .automatic) async throws -> SyncPasswordConflict {
            do {
                _ = try await a.resolve(remote, offer: offerA, session: sa, choice: choice, immutable: true)
                XCTFail("Accepted an ambiguous or stale choice")
                throw VaultError.invalid
            } catch VaultSyncError.passwords(let review) { return review }
        }
        let review = try await conflict(heads)
        XCTAssertTrue(review.canUseCloud)
        XCTAssertEqual(SyncErrorKind(error: VaultSyncError.passwords(review)), .conflict)
        let local = try await a.resolve(heads, offer: offerA, session: sa, choice: .local(review), immutable: true)
        XCTAssertEqual(local.action, .upload)
        let publish = try XCTUnwrap(local.publish)
        XCTAssertEqual(Set(publish.parents ?? []), Set(try heads.map { try $0.hash() }))
        XCTAssertEqual(try CloudManifest.digest(publish.master), try CloudManifest.digest(offerA.manifest.master))

        let cloud = try await a.resolve(heads, offer: offerA, session: sa, choice: .cloud(review), immutable: true)
        XCTAssertEqual(cloud.action, .download)
        XCTAssertEqual(try CloudManifest.digest(cloud.selected.master), try CloudManifest.digest(offerB.manifest.master))
        XCTAssertNotNil(cloud.publish)

        // A concurrent branch retaining the baseline is not a new cloud password.
        let unchanged = try CloudManifest(box: sa.box, master: base.manifest.master, key: key, parents: [rootHash])
        do {
            _ = try await a.resolve([unchanged], offer: offerA, session: sa, choice: .cloud(review), immutable: true)
            XCTFail("A stale cloud choice started uploading the local password")
        } catch VaultError.changed {}
        let withBaseline = try await a.resolve([headB, unchanged], offer: offerA, session: sa, choice: .cloud(review), immutable: true)
        XCTAssertEqual(try CloudManifest.digest(withBaseline.selected.master), try CloudManifest.digest(headB.master))

        let c = try device()
        let third = try await c.importCloudBox(id: box.id, name: box.name, password: pw, manifest: base.manifest, delta: delta, account: "n")
        let sc = try await c.unlock(third, password: pw)
        try await c.changePassword(sc, current: pw, new: "mock third vault password")
        let offerC = try await c.offer(sc, account: "n")
        let headC = try CloudManifest(box: sa.box, master: offerC.manifest.master, key: key, parents: [rootHash])
        let multiple = try await conflict([headB, headC], choice: .cloud(review))
        XCTAssertFalse(multiple.canUseCloud)
        let reversed = try await conflict([headC, headB], choice: .cloud(multiple))
        XCTAssertEqual(multiple, reversed)
        let changed = try await conflict([headC], choice: .local(review))
        XCTAssertNotEqual(review, changed)
        let retry = try await a.resolve([headC], offer: offerA, session: sa, choice: .cloud(changed), immutable: true)
        XCTAssertEqual(try CloudManifest.digest(retry.selected.master), try CloudManifest.digest(headC.master))
        let keep = try await a.resolve([headC, headB], offer: offerA, session: sa, choice: .local(multiple), immutable: true)
        XCTAssertEqual(keep.action, .upload)

        // The merge manifest converges every device to one head.
        try graph.insert(publish)
        XCTAssertEqual(try graph.heads().count, 1)
        let single = try graph.heads()
        let reviewB: SyncPasswordConflict
        do {
            _ = try await b.resolve(single, offer: offerB, session: sb, choice: .automatic, immutable: true)
            XCTFail("b's local password change was overwritten")
            return
        } catch VaultSyncError.passwords(let conflict) { reviewB = conflict }
        let accepted = try await b.resolve(single, offer: offerB, session: sb, choice: .cloud(reviewB), immutable: true)
        XCTAssertEqual(accepted.action, .download)
        XCTAssertNil(accepted.publish)
        try await b.commit(delta, manifest: accepted.selected, offer: offerB, session: sb)
        await b.lock(box)
        _ = try await b.unlock(box, password: "Synthetic fixture a passphrase")
    }

    func testStaleRemoteIsReplacedAndLegacyManifestIsKept() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成旧版", password: pw)
        try await store.enableSync(session, account: "n")
        let first = try await store.offer(session, account: "n")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: first.manifest, offer: first, session: session)
        let same = try await store.offer(session, account: "n")
        let keep = try await store.resolve([first.manifest], offer: same, session: session, choice: .automatic, immutable: false)
        XCTAssertEqual(keep.action, .keep)
        XCTAssertNil(keep.publish)
        try await store.changePassword(session, current: pw, new: "Synthetic fixture next passphrase")
        let changed = try await store.offer(session, account: "n")
        let upload = try await store.resolve([first.manifest], offer: changed, session: session, choice: .automatic, immutable: false)
        XCTAssertEqual(upload.action, .upload)
        XCTAssertNil(upload.publish, "legacy backends overwrite the version 1 record")
        let immutable = try await store.resolve([first.manifest], offer: changed, session: session, choice: .automatic, immutable: true)
        XCTAssertEqual(immutable.publish?.version, 2)
        XCTAssertEqual(immutable.publish?.parents, [try first.manifest.hash()])
    }

    func testCoordinatorCommitsAndKeepsProgressAfterInterruption() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成协调", password: pw)
        try await store.save(Entry(kind: .secret, title: "合成条目", secret: "synthetic"), item: UUID(), parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)

        backend.failNext = VaultSyncError.interrupted
        do {
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            XCTFail("Interrupted round committed")
        } catch VaultSyncError.interrupted {}
        var state = try await store.syncState(session.box)
        XCTAssertNil(state?.checkpoint)
        XCTAssertTrue(state?.confirmed.isEmpty == true)

        try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
        state = try await store.syncState(session.box)
        XCTAssertEqual(state?.confirmed.count, 1)
        XCTAssertEqual(state?.account, "synthetic-account")
        XCTAssertEqual(try backend.graph.heads().count, 1)

        backend.namespace = "other-account"
        do {
            try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
            XCTFail("Account switch accepted")
        } catch VaultSyncError.account {}
    }

    func testReturningToTheSameAccountDoesNotCommitAnOldRound() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成账号切换", password: pw)
        try await store.save(Entry(kind: .secret, title: "合成", secret: "synthetic"), item: UUID(), parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        backend.changeAccountAfterExchange = true

        do {
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            XCTFail("An old round committed after an account change")
        } catch VaultSyncError.account {}
        let state = try await store.syncState(session.box)
        XCTAssertNil(state?.checkpoint)
        XCTAssertTrue(state?.confirmed.isEmpty == true)
    }

    func testAccountGateEnclosesSQLiteCommitAndCloudImportPublication() async throws {
        let source = try device(), destination = try device()
        let session = try await source.createAndUnlock(name: "Synthetic publication gate", password: pw)
        try await source.enableSync(session, account: "synthetic")
        let offer = try await source.offer(session, account: "synthetic")
        let sourceFile = await source.url(session.box.name)
        let destinationFile = await destination.url(session.box.name)
        let cursor = Data([7])
        let delta = SyncDelta(checkpoint: cursor)
        let commitChecks = OSAllocatedUnfairLock(initialState: [Data?]())
        let commitGate = SyncAccountValidation { publish in
            try publish()
            let bytes = try XCTUnwrap(Database(sourceFile).cloudState())
            let state = try JSONDecoder().decode(SyncState.self, from: bytes)
            commitChecks.withLock { $0.append(state.checkpoint) }
        }
        try await source.commit(delta, manifest: offer.manifest, offer: offer, session: session, validateAccount: commitGate)
        XCTAssertEqual(commitChecks.withLock { $0 }, [nil, Optional(cursor)])

        let importChecks = OSAllocatedUnfairLock(initialState: [Bool]())
        let importGate = SyncAccountValidation { publish in
            try publish()
            importChecks.withLock { $0.append(FileManager.default.fileExists(atPath: destinationFile.path)) }
        }
        _ = try await destination.importCloudBox(id: session.box.id, name: session.box.name, password: pw,
                                                 manifest: offer.manifest, delta: delta, account: "synthetic",
                                                 validateAccount: importGate)
        XCTAssertEqual(importChecks.withLock { $0 }, [false, false, true])
    }

    func testCloudKitAccountNotificationBeforeSQLiteCommitRollsBackThenAllowsFreshRound() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成账号通知", password: pw)
        try await store.enableSync(session, account: "fixture")
        let offer = try await store.offer(session, account: "fixture")
        let generation = CloudVaultSync.accountValidator()
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let changeBeforeCommit = SyncAccountValidation { publish in
            let committing = calls.withLock { $0 += 1; return $0 == 2 }
            if committing { NotificationCenter.default.post(name: .CKAccountChanged, object: nil) }
            try generation(publish)
        }
        let delta = SyncDelta(checkpoint: Data([1]))
        do {
            try await store.commit(delta, manifest: offer.manifest, offer: offer, session: session, validateAccount: changeBeforeCommit)
            XCTFail("An old CloudKit generation advanced the cursor")
        } catch VaultSyncError.account {}
        let after = try await store.syncState(session.box)
        XCTAssertEqual(after, offer.state)
        let retry = try await store.offer(session, account: "fixture")
        try await store.commit(delta, manifest: retry.manifest, offer: retry, session: session, validateAccount: CloudVaultSync.accountValidator())
        let committed = try await store.syncState(session.box)
        XCTAssertEqual(committed?.checkpoint, delta.checkpoint)
    }

    func testCloudKitBatchesRespectHistoryDespiteReorderedCallbacks() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "Mock", password: pw)
        let item = UUID()
        let db = try Database(await store.url(session.box.name))
        let key = try await store.key(session)
        var ids = [UUID]()
        for _ in 0..<101 {
            let revision = Revision(id: UUID(), item: item, parents: Set(ids.suffix(1)),
                                    value: Entry(kind: .secret, title: "Mock", secret: "mock"))
            try await store.appendMockRevision(revision, in: db, box: session.box, key: key)
            ids.append(revision.id)
        }
        try await store.enableSync(session, account: "mock")
        let offer = try await store.offer(session, account: "mock")
        XCTAssertEqual(offer.order, ids)
        let zone = CKRecordZone.ID(zoneName: "mock-zone")
        let round = try RevisionExchange(zone: zone, offer: offer, limit: .standard, validate: {})
        let changes = ids.reversed().map {
            CKSyncEngine.PendingRecordZoneChange.saveRecord(.init(recordName: $0.uuidString, zoneID: zone))
        }
        let first = try await round.recordsToSave(changes)
        XCTAssertEqual(first.map { $0.recordID.recordName }, ids.prefix(100).map(\.uuidString))
        let last = try await round.recordsToSave(Array(changes.prefix(1)))
        XCTAssertEqual(last.map { $0.recordID.recordName }, ids.suffix(1).map(\.uuidString))
    }

    func testCloudKitSkipsManifestPublicationWhenConfirmedRevisionIsMissing() async throws {
        let zone = CKRecordZone.ID(zoneName: "synthetic-zone")
        let revisionID = UUID()
        var state = SyncState(account: "synthetic")
        state.confirmed = [revisionID]
        let sends = OSAllocatedUnfairLock(initialState: 0)
        let publish: @Sendable () async throws -> Void = { sends.withLock { $0 += 1 } }
        let missing = try RevisionExchange(zone: zone, state: state, limit: .standard, validate: {})
        do {
            try await missing.prepareToSend(fullSnapshot: true, beforeSending: publish)
            XCTFail("Published a manifest over incomplete remote history")
        } catch VaultSyncError.remoteDataLost {}
        XCTAssertEqual(sends.withLock { $0 }, 0)

        let complete = try RevisionExchange(zone: zone, initialRecords: [revisionID: Data([1])],
                                            state: state, limit: .standard, validate: {})
        try await complete.prepareToSend(fullSnapshot: true, beforeSending: publish)
        XCTAssertEqual(sends.withLock { $0 }, 1)
    }

    func testConfirmedRemoteLossPausesWithoutDiscardingLocalHistoryOrCursor() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成云端丢失", password: pw)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "合成", secret: "synthetic"), item: item, parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        let saved = try await store.syncState(session.box)

        backend.failNext = VaultSyncError.remoteDataLost
        do {
            try await sync.synchronize(session, enable: false, passwordChoice: .automatic)
            XCTFail("Missing remote data was accepted")
        } catch VaultSyncError.remoteDataLost {}
        let after = try await store.syncState(session.box)
        let local = try await store.heads(session)
        XCTAssertEqual(after?.checkpoint, saved?.checkpoint)
        XCTAssertEqual(after?.confirmed, saved?.confirmed)
        XCTAssertEqual(after?.account, saved?.account)
        XCTAssertEqual(after?.enabled, false)
        XCTAssertEqual(after?.remoteMissing, true)
        XCTAssertEqual(local.map(\.item), [item])
        do {
            try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
            XCTFail("The old binding was re-enabled")
        } catch VaultSyncError.remoteDataLost {}
    }

    func testLocalSyncSummaryCountsLiveItemsAndRetainsTheLastSyncTime() async throws {
        let store = try device()
        let session = try await store.createAndUnlock(name: "合成同步摘要", password: pw)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "合成", secret: "synthetic"), item: item, parents: [], session: session)
        let backend = FakeBackend()
        let sync = SyncCoordinator(backend: backend, store: store)
        try await sync.synchronize(session, enable: true, passwordChoice: .automatic)
        let shown = try await store.syncSummary(session.box)
        XCTAssertEqual(shown?.itemCount, 1)
        XCTAssertNotNil(shown?.lastSyncedAt)

        let heads = try await store.heads(session)
        try await store.save(nil, item: item, parents: Set(heads.map(\.id)), session: session)
        let updated = try await store.syncSummary(session.box)
        XCTAssertEqual(updated?.itemCount, 0)
        XCTAssertEqual(updated?.lastSyncedAt, shown?.lastSyncedAt)
        XCTAssertNotNil(updated?.lastModifiedAt)
    }
}

private actor MockICloudImport: SyncBackend {
    let kind = SyncBackendKind.cloudKit
    let capabilities = SyncBackendCapabilities(pushNotifications: true, incrementalCursor: true,
                                               immutableManifests: false, externalObjects: false, limit: .standard)
    let offers: [SyncOffer]
    var account = "mock"
    enum Fault { case offline, switchAccount, cancel, corrupt }
    let fault: Fault?

    init(_ offers: [SyncOffer], fault: Fault? = nil) {
        self.offers = offers
        self.fault = fault
    }

    func probeNamespace() async throws -> SyncNamespace { SyncNamespace(kind: kind, id: account) }
    func remoteManifests() async throws -> RemoteManifests {
        var remote = RemoteManifests()
        for offer in offers { try await remote.load(offer.box.id) { [offer.manifest] } }
        return remote
    }
    func fetchVault(id: UUID) async throws -> SyncDelta {
        let offer = try XCTUnwrap(offers.first { $0.box.id == id })
        var records = offer.pending
        switch fault {
        case .offline: throw URLError(.notConnectedToInternet)
        case .switchAccount: account = "other"
        case .cancel: withUnsafeCurrentTask { $0?.cancel() }
        case .corrupt: records[try XCTUnwrap(offer.order.first)] = Data()
        case nil: break
        }
        return SyncDelta(records: records)
    }
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta {
        try await validate()
        var delta = try await fetchVault(id: box.id)
        delta.checkpoint = Data([2])
        return delta
    }
    var exchanges = 0
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit, validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        exchanges += 1
        try await validate()
        let remote = try XCTUnwrap(offers.first { $0.box.id == offer.box.id })
        let manifest = try await resolve([remote.manifest])
        let delta = try await CloudKitBackend.recoveringExpiredCursor(offer.inbox?.checkpoint ?? offer.state.checkpoint) { cursor in
            if cursor != nil { throw CKError(.changeTokenExpired) }
            return SyncDelta(records: remote.pending, checkpoint: Data([3]))
        }
        return SyncExchangeResult(delta: delta, manifest: manifest.selected)
    }
}

extension SyncBackendTests {
    func testICloudImportBeforeUnlockSelectsOnlyVerifiedUUIDAndPreservesOtherSessions() async throws {
        var offers: [SyncOffer] = []
        for title in ["Mock first", "Mock second"] {
            let source = try device()
            let session = try await source.createAndUnlock(name: "Mock shared name", password: pw)
            try await source.save(Entry(kind: .secret, title: title, secret: "mock"), item: UUID(), parents: [], session: session)
            try await source.enableSync(session, account: "mock")
            offers.append(try await source.offer(session, account: "mock"))
        }
        let destination = try device()
        let sync = SyncCoordinator(backend: MockICloudImport(offers), store: destination)
        let catalog = try await sync.remoteVaultCatalog()
        XCTAssertEqual(Set(catalog.readableIDs), Set(offers.map { $0.box.id }))
        let matches = try await sync.discoverVaults(password: pw)
        XCTAssertEqual(Set(matches.matches.map(\.id)), Set(catalog.readableIDs))
        let empty = try await destination.list()
        XCTAssertTrue(empty.isEmpty)
        let target = offers[1].box
        let existing = try await destination.createAndUnlock(name: "Mock existing", password: pw)
        do {
            _ = try await sync.download(vaultID: target.id, password: "wrong mock")
            XCTFail("Wrong password was accepted")
        } catch VaultError.authentication {}
        for fault in [MockICloudImport.Fault.offline, .switchAccount, .cancel, .corrupt] {
            let client = SyncCoordinator(backend: MockICloudImport(offers, fault: fault), store: destination)
            let task = Task { try await client.download(vaultID: target.id, password: pw) }
            do {
                _ = try await task.value
                XCTFail("Unexpected import: \(fault)")
            } catch {}
            let local = try await destination.list()
            XCTAssertEqual(local, [existing.box])
            _ = try await destination.heads(existing)
        }
        let box = try await sync.download(vaultID: target.id, password: pw)
        XCTAssertEqual(box, target)
        _ = try await destination.heads(existing)
        let selected = try await destination.unlock(box, password: pw)
        let titles = try await destination.heads(selected).compactMap(\.value?.title)
        XCTAssertEqual(titles, ["Mock second"])
    }
}

extension SyncBackendTests {
    func testLockedCloudPushIsolationRestartAndExpiredCursor() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let key = SymmetricKey(size: .bits256)
        let store = try VaultStore(directory: directory, directoryKey: key)
        let source = try device()
        let active = try await source.createAndUnlock(name: "Mock A", password: pw)
        try await source.enableSync(active, account: "mock")
        let empty = try await source.offer(active, account: "mock")
        let box = try await store.importCloudBox(id: active.box.id, name: active.box.name, password: pw,
                                                manifest: empty.manifest, delta: SyncDelta(checkpoint: Data([1])), account: "mock")
        let other = try await store.createAndUnlock(name: "Mock B", password: pw)
        try await store.enableSync(other, account: "mock")
        await store.lockAll()
        try await source.save(Entry(kind: .secret, title: "Mock update", secret: "mock"), item: UUID(), parents: [], session: active)
        let update = try await source.offer(active, account: "mock")
        let before = try await store.syncState(box)
        let changed = SyncCoordinator(backend: MockICloudImport([update], fault: .switchAccount), store: store)
        do { _ = try await changed.receivePush(boxID: box.id); XCTFail() } catch VaultSyncError.account {}
        let noUpdates = try await store.pendingCloudUpdates(account: "mock")
        XCTAssertTrue(noUpdates.isEmpty)

        let backend = MockICloudImport([update])
        let coordinator = SyncCoordinator(backend: backend, store: store)
        let unknown = try await coordinator.receivePush(boxID: UUID())
        XCTAssertFalse(unknown)
        for _ in 0..<2 {
            let received = try await coordinator.receivePush(boxID: box.id)
            XCTAssertTrue(received)
        }
        let exchanges = await backend.exchanges
        XCTAssertEqual(exchanges, 0)
        let restarted = try VaultStore(directory: directory, directoryKey: key)
        let updates = try await restarted.pendingCloudUpdates(account: "mock")
        let otherUpdates = try await restarted.pendingCloudUpdates(account: "other")
        XCTAssertEqual(updates, [box.id])
        XCTAssertTrue(otherUpdates.isEmpty)
        let untrusted = try await restarted.syncState(box)
        XCTAssertEqual(untrusted, before)
        let unlocked = try await restarted.unlock(box, password: pw)
        let staged = try await restarted.offer(unlocked, account: "mock")
        XCTAssertEqual(staged.inbox?.records, update.pending)
        XCTAssertEqual(staged.state.checkpoint, Data([1]))
        let resumed = SyncCoordinator(backend: backend, store: restarted)
        try await resumed.synchronize(unlocked, enable: false, passwordChoice: .automatic)
        let verified = try await restarted.offer(unlocked, account: "mock")
        XCTAssertEqual(verified.state.confirmed, Set(update.pending.keys))
        XCTAssertEqual(verified.state.checkpoint, Data([3]))
        XCTAssertNil(verified.inbox)
        let cleared = try await restarted.pendingCloudUpdates(account: "mock")
        XCTAssertTrue(cleared.isEmpty)
    }

    func testLockedCloudInboxWriteFailureRecoversFromTrustedCursorWithoutPush() async throws {
        let store = try device()
        let active = try await store.createAndUnlock(name: "Mock disk failure", password: pw)
        try await store.enableSync(active, account: "mock")
        let initial = try await store.offer(active, account: "mock")
        try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: initial.manifest, offer: initial, session: active)
        try await store.save(Entry(kind: .secret, title: "Mock update", secret: "mock"), item: UUID(), parents: [], session: active)
        let offer = try await store.offer(active, account: "mock")
        await store.lockAll()
        let file = await store.url(active.box.name)
        let db = try Database(file)
        try db.execute("CREATE TRIGGER mock_failure BEFORE INSERT ON objects WHEN NEW.id='cloud-inbox' BEGIN SELECT RAISE(ABORT, 'mock'); END")
        let coordinator = SyncCoordinator(backend: MockICloudImport([offer]), store: store)
        do { _ = try await coordinator.receivePush(boxID: active.box.id); XCTFail() } catch VaultError.io {}
        try db.execute("DROP TRIGGER mock_failure")
        let checks = OSAllocatedUnfairLock(initialState: 0)
        let outOfSpace = SyncAccountValidation { publish in
            let atCommit = checks.withLock { $0 += 1; return $0 == 2 }
            if atCommit { throw CocoaError(.fileWriteOutOfSpace) }
            try publish()
        }
        do {
            let delta = SyncDelta(records: offer.pending, checkpoint: Data([2]))
            try await store.stageIncoming(delta, box: active.box, state: offer.state, validateAccount: outOfSpace)
            XCTFail()
        } catch CocoaError.fileWriteOutOfSpace {}
        let pending = try await store.pendingCloudUpdates(account: "mock")
        XCTAssertTrue(pending.isEmpty)
        let unlocked = try await store.unlock(active.box, password: pw)
        let restored = try await store.offer(unlocked, account: "mock")
        XCTAssertEqual(restored.state, offer.state)
        XCTAssertNil(restored.inbox)
        try await coordinator.synchronize(unlocked, enable: false, passwordChoice: .automatic)
        let final = try await store.offer(unlocked, account: "mock")
        XCTAssertEqual(final.state.confirmed, Set(offer.pending.keys))
        XCTAssertEqual(final.state.checkpoint, Data([3]))
    }

    func testCloudPushRequiresKnownEnvironmentAndCanonicalZone() throws {
        let id = UUID()
        XCTAssertEqual(CloudKitBackend.boxID(zoneName: "ZeroVault1-" + id.uuidString), id)
        XCTAssertNil(CloudKitBackend.boxID(zoneName: "ZeroVault2-" + id.uuidString))
        XCTAssertNil(CloudKitBackend.boxID(zoneName: "ZeroVault1-" + id.uuidString + "/other"))
        let production = try CloudKitBackend.namespaceContainer("iCloud.mock", environment: "Production")
        let development = try CloudKitBackend.namespaceContainer("iCloud.mock", environment: "Development")
        XCTAssertNotEqual(production, development)
        XCTAssertThrowsError(try CloudKitBackend.namespaceContainer("iCloud.mock", environment: ""))
    }
}
