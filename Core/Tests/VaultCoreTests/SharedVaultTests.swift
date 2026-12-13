import CryptoKit
import XCTest
import LocalAuthentication
@testable import VaultCore

private actor Objects: SharedObjectStore {
    var objects: [String: Data] = [:]
    var order: [String] = []
    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool) {
        let from = checkpoint.flatMap { String(data: $0, encoding: .utf8) }.flatMap(Int.init) ?? 0
        let entries = order[from...].compactMap { name in
            SyncObjectPath(path: name).map { SharedObjectEntry(path: $0, size: objects[name]!.count, handle: name) }
        }
        return (entries, Data(String(order.count).utf8), checkpoint == nil)
    }
    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data { objects[entry.handle]! }
    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry? {
        objects[path.path].map { SharedObjectEntry(path: path, size: $0.count, handle: path.path) }
    }
    func create(_ path: SyncObjectPath, data: Data, validating session: SyncAccountValidation) async throws {
        try session()
        objects[path.path] = data
        order.append(path.path)
    }
}

final class SharedVaultTests: XCTestCase {
    private let password = "A synthetic shared vault phrase"
    private let vaultID = UUID()

    private func note(_ title: String, parents: Set<UUID> = [], id: UUID = UUID(), item: UUID = UUID()) -> Revision {
        Revision(id: id, item: item, parents: parents, value: Entry(kind: .note, title: title, secret: "synthetic"))
    }
    private func hardwareKey() -> Entry {
        let point = P256.Signing.PrivateKey().publicKey.x963Representation
        let fields: [String: Any] = ["sealed": Data([1]).base64EncodedString(), "publicPoint": point.base64EncodedString()]
        let secret = "sep-p256:" + ((try? JSONSerialization.data(withJSONObject: fields)) ?? Data()).base64EncodedString()
        return Entry(kind: .ssh, title: "Synthetic SEP", secret: secret)
    }
    private func directories(_ pull: SharedPull) throws -> [SharedDirectory] {
        try pull.external.filter { $0.key.hasPrefix("dir-") }.map { try SharedDirectory.decode($0.value) }
    }
    private func publish(_ directory: SharedDirectory, _ channel: SharedVaultChannel) async throws {
        let seq = try JSONDecoder().decode(SharedDirectoryPayload.self, from: directory.payload).seq
        try await channel.publish(.external(id: SharedDirectory.objectID(seq: seq)), directory.encoded())
    }
    private func channel(_ store: SharedObjectStore, floor: UInt32 = 0) -> SharedVaultChannel {
        SharedVaultChannel(store: store, vault: vaultID, limit: .standard, epochFloor: floor, writable: true)
    }

    func testBackedUpAdminKeyRestoresOnlyTheOriginalOwnerDevice() async throws {
        let source = try VaultStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString),
                                    directoryKey: SymmetricKey(size: .bits256))
        let session = try await source.createAndUnlock(name: "Personal", password: password)
        let admin = SharedAdminKey(vaultID: vaultID)
        // A personal revision written by the previous shared-admin codec must still survive backup.
        let legacy = Revision(id: UUID(), item: UUID(), parents: [], value: admin.entry(vaultName: "Team"))
        let sourceKey = try await source.key(session)
        let sourceURL = await source.url(session.box.name)
        try await source.encodeRevision(legacy, in: Database(sourceURL), box: session.box, key: sourceKey)
        let originalDevice = SharedDeviceIdentity()
        var (originalOwner, first) = try SharedVaultOwner.create(admin: admin, device: originalDevice)
        let firstViewer = SharedDeviceIdentity()
        let approved = try originalOwner.add(firstViewer.publicKeys)

        let backup = try await source.export(session, password: password, authorization: .masterPassword(password))
        let target = try VaultStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString),
                                    directoryKey: SymmetricKey(size: .bits256))
        let preview = try await target.inspect(backup, password: password)
        let box = try await target.restore(preview, newPassword: password)
        let restored = try await target.unlock(box, password: password)
        let contents = try await target.contents(restored)
        XCTAssertTrue(contents.heads.isEmpty)
        let unbound = try await target.recoverableSharedOwnerIDs(restored)
        XCTAssertTrue(unbound.isEmpty)
        let targetKey = try await target.key(restored)
        let targetURL = await target.url(box.name)
        let recoveredHistory = try await target.history(Database(targetURL), box, targetKey)
        let recovered = try XCTUnwrap(SharedAdminKey.find(vaultID, in: recoveredHistory.heads().compactMap(\.value)))
        XCTAssertEqual(recovered.ownerFingerprint, admin.ownerFingerprint)

        let chain = [first, approved]
        let newDevice = SharedDeviceIdentity()
        let replacementKeys = SharedDeviceIdentity(deviceID: originalDevice.deviceID)
        for device in [newDevice, replacementKeys, firstViewer] {
            XCTAssertThrowsError(try SharedVaultOwner.recover(admin: recovered, device: device, directories: chain)) {
                XCTAssertEqual($0 as? SharedVaultError, .notOwner)
            }
        }

        let restoredIdentity = try SharedDeviceIdentity(archive: originalDevice.archive())
        var owner = try SharedVaultOwner.recover(admin: recovered, device: restoredIdentity, directories: chain)
        XCTAssertEqual(owner.seq, 2)
        let viewer = SharedDeviceIdentity()
        let added = try owner.add(viewer.publicKeys)
        var member = SharedVaultMember(invite: admin.invite, device: viewer)
        try member.accept(chain + [added])
        XCTAssertEqual(member.role, .viewer)
    }

    func testRecoveryRecipientIsReservedDuringDeviceRegistration() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let reserved = SharedDeviceIdentity(deviceID: SharedDirectoryRules.nilDevice)
        XCTAssertThrowsError(try SharedVaultOwner.create(admin: admin, device: reserved)) {
            XCTAssertEqual($0 as? SharedVaultError, .directoryInvalid)
        }
        let device = SharedDeviceIdentity()
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: device)
        XCTAssertThrowsError(try owner.add(reserved.publicKeys)) {
            XCTAssertEqual($0 as? SharedVaultError, .directoryInvalid)
        }
        XCTAssertEqual(owner.seq, 1)
        let added = try owner.add(SharedDeviceIdentity().publicKeys)
        let recovered = try SharedVaultOwner.recover(admin: admin, device: device, directories: [first, added])
        XCTAssertEqual(recovered.memberIDs, owner.memberIDs)
    }

    func testViewerPinsFingerprintReadsAndCannotWrite() async throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let ownerDevice = SharedDeviceIdentity()
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: ownerDevice)
        let viewerDevice = SharedDeviceIdentity()
        let added = try owner.add(viewerDevice.publicKeys)
        let revision = note("Synthetic")
        let sealed = try owner.seal(revision)

        let store = Objects()
        let shared = channel(store)
        try await publish(first, shared)
        try await publish(added, shared)
        try await shared.publish(.revision(epoch: sealed.epoch, id: revision.id), sealed.data)

        let pull = try await shared.pull(since: nil)
        var member = SharedVaultMember(invite: admin.invite, device: viewerDevice)
        try member.accept(try directories(pull))
        let opened = try member.open(try XCTUnwrap(pull.revisions[SyncRevisionRef(epoch: 0, id: revision.id)]), epoch: 0, id: revision.id)
        XCTAssertEqual(opened, revision)
        XCTAssertThrowsError(try member.requireWritable()) { XCTAssertEqual($0 as? SharedVaultError, .roleDenied) }

        // A Viewer-authored revision is refused by everyone.
        let forged = note("Forged")
        var viewerOnly = SharedVaultMember(invite: admin.invite, device: viewerDevice)
        try viewerOnly.accept([first, added])
        let forgedData = try SharedRevisionCodec.seal(forged, vault: vaultID, epoch: 0, key: try XCTUnwrap(viewerOnly.keyring).key(0), author: viewerDevice)
        XCTAssertThrowsError(try owner.open(forgedData, epoch: 0, id: forged.id)) { XCTAssertEqual($0 as? SharedVaultError, .roleDenied) }

        // A wrong pinned fingerprint refuses the directory.
        let impostor = SharedInvite(vaultID: vaultID, ownerFingerprint: Data(repeating: 9, count: 32))
        var wrong = SharedVaultMember(invite: impostor, device: viewerDevice)
        XCTAssertThrowsError(try wrong.accept([first, added])) { XCTAssertEqual($0 as? SharedVaultError, .untrustedOwner) }
    }

    func testDirectoryRollbackForkAndBrokenChainAreRejected() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let second = try owner.add(SharedDeviceIdentity().publicKeys)
        let third = try owner.add(SharedDeviceIdentity().publicKeys)

        var trust = SharedTrust(invite: admin.invite)
        try trust.accept([first, second, third])
        XCTAssertEqual(trust.seq, 3)
        XCTAssertThrowsError(try trust.accept([first, second])) { XCTAssertEqual($0 as? SharedVaultError, .directoryRollback) }

        // Same sequence number, different content: a fork from a second Owner device with a stale chain.
        var (fork, _) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let forkedSecond = try fork.add(SharedDeviceIdentity().publicKeys)
        XCTAssertThrowsError(try trust.accept([forkedSecond])) { XCTAssertNotNil($0 as? SharedVaultError) }

        var fresh = SharedTrust(invite: admin.invite)
        XCTAssertThrowsError(try fresh.accept([first, third])) { XCTAssertEqual($0 as? SharedVaultError, .directoryChain) }
    }

    func testHardwareKeysAreBlockedInSharedVault() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let (owner, _) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let device = hardwareKey()
        XCTAssertTrue(device.isDeviceBound)
        let revision = Revision(id: UUID(), item: UUID(), parents: [], value: device)
        XCTAssertThrowsError(try owner.seal(revision)) { XCTAssertEqual($0 as? SharedVaultError, .hardwareKey) }
        XCTAssertThrowsError(try SharedVaultPolicy.requireShareable(device))
        XCTAssertNoThrow(try SharedVaultPolicy.requireShareable(Entry(kind: .note, title: "Plain", secret: "x")))
    }

    func testOwnerCopiesOnlyNoteTitleAndBodyIntoIndependentHistory() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let (owner, _) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        var personal = Entry(kind: .note, title: "Synthetic note", username: "private metadata", secret: "Synthetic body")
        personal.service = "example.com"
        personal.tags = ["Personal"]
        personal.isFavorite = true

        let first = try owner.copyNote(personal)
        let second = try owner.copyNote(personal)
        XCTAssertEqual(first.value, Entry(kind: .note, title: personal.title, secret: personal.secret))
        XCTAssertTrue(first.parents.isEmpty)
        XCTAssertNotEqual(first.id, second.id)
        XCTAssertNotEqual(first.item, second.item)

        for kind in Entry.Kind.allCases where kind != .note {
            let entry = Entry(kind: kind, title: "Other entry", secret: "Synthetic")
            XCTAssertThrowsError(try owner.copyNote(entry)) {
                XCTAssertEqual($0 as? SharedVaultError, .entryNotShareable)
            }
        }
        XCTAssertThrowsError(try owner.copyNote(admin.entry(vaultName: "Team"))) {
            XCTAssertEqual($0 as? SharedVaultError, .entryNotShareable)
        }
        XCTAssertThrowsError(try owner.copyNote(hardwareKey())) {
            XCTAssertEqual($0 as? SharedVaultError, .hardwareKey)
        }
    }

    func testRemovingMemberAdvancesEpochAndLocksThemOut() async throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let ownerDevice = SharedDeviceIdentity()
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: ownerDevice)
        let leaving = SharedDeviceIdentity(), staying = SharedDeviceIdentity()
        let addedLeaving = try owner.add(leaving.publicKeys)
        let addedStaying = try owner.add(staying.publicKeys)
        let old = note("Old entry")
        let oldSealed = try owner.seal(old)

        let store = Objects()
        let early = channel(store)
        for directory in [first, addedLeaving, addedStaying] { try await publish(directory, early) }
        try await early.publish(.revision(epoch: 0, id: old.id), oldSealed.data)

        let publication = try owner.remove([leaving.deviceID])
        XCTAssertEqual(owner.epoch, 1)
        XCTAssertEqual(publication.report.epoch, 1)
        XCTAssertEqual(publication.report.removed, [leaving.deviceID])
        XCTAssertTrue(publication.report.notice.contains("无法撤回"))
        XCTAssertFalse(publication.directory.wraps.contains { $0.device == leaving.deviceID })
        let rotated = channel(store, floor: 1)
        try await publish(publication.directory, rotated)
        let afterRotation = try await rotated.pull(since: nil)
        XCTAssertEqual(afterRotation.external.count, 4)
        XCTAssertEqual(afterRotation.revisions, [SyncRevisionRef(epoch: 0, id: old.id): oldSealed.data])

        // A stale epoch-0 write is refused after rotation.
        do {
            try await rotated.publish(.revision(epoch: 0, id: UUID()), Data([1]))
            XCTFail("Old epoch must be closed")
        } catch {}

        let new = note("New revision", parents: [old.id], item: old.item)
        let newSealed = try owner.seal(new)
        XCTAssertEqual(newSealed.epoch, 1)
        try await rotated.publish(.revision(epoch: newSealed.epoch, id: new.id), newSealed.data)
        let pull = try await rotated.pull(since: nil)
        let newObject = try XCTUnwrap(pull.revisions[SyncRevisionRef(epoch: 1, id: new.id)])

        var remaining = SharedVaultMember(invite: admin.invite, device: staying)
        try remaining.accept(try directories(pull))
        XCTAssertEqual(remaining.epoch, 1)
        XCTAssertEqual(try remaining.open(oldSealed.data, epoch: 0, id: old.id), old)
        XCTAssertEqual(try remaining.open(newObject, epoch: 1, id: new.id), new)

        // The old authorization only opens old ciphertext.
        var removed = SharedVaultMember(invite: admin.invite, device: leaving)
        try removed.accept([first, addedLeaving, addedStaying])
        XCTAssertEqual(try removed.open(oldSealed.data, epoch: 0, id: old.id), old)
        XCTAssertThrowsError(try removed.open(newObject, epoch: 1, id: new.id))
        XCTAssertThrowsError(try removed.accept(try directories(pull))) { XCTAssertEqual($0 as? SharedVaultError, .notMember) }
        XCTAssertThrowsError(try removed.open(newObject, epoch: 1, id: new.id))
    }

    func testOwnerCannotRemoveSelfOrAddSecondOwner() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let device = SharedDeviceIdentity()
        var (owner, _) = try SharedVaultOwner.create(admin: admin, device: device)
        XCTAssertThrowsError(try owner.remove([device.deviceID])) { XCTAssertEqual($0 as? SharedVaultError, .lastOwner) }
        XCTAssertThrowsError(try owner.add(SharedDeviceIdentity().publicKeys, role: .owner)) { XCTAssertEqual($0 as? SharedVaultError, .roleUnavailable) }
    }

    func testUnknownDirectoryVersionIsRejected() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let (_, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        var payload = try XCTUnwrap(JSONSerialization.jsonObject(with: first.payload) as? [String: Any])
        payload["version"] = 2
        let bumped = SharedDirectory(payload: try JSONSerialization.data(withJSONObject: payload), signature: first.signature, wraps: first.wraps)
        var trust = SharedTrust(invite: admin.invite)
        XCTAssertThrowsError(try trust.accept([bumped])) { XCTAssertEqual($0 as? VaultError, .version) }
    }

    func testEditorWritesButCannotDeleteAndBranchesAndRollbackWork() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let editorDevice = SharedDeviceIdentity()
        let added = try owner.add(editorDevice.publicKeys, role: .editor)
        var editor = SharedVaultMember(invite: admin.invite, device: editorDevice)
        try editor.accept([first, added])
        XCTAssertEqual(editor.role, .editor)

        // Editor creates and edits; the Owner verifies the author signature.
        let item = UUID()
        let created = note("Created", item: item)
        let createdData = try editor.seal(created)
        XCTAssertEqual(try owner.open(createdData.data, epoch: 0, id: created.id), created)
        let ownerEdit = note("Owner edit", parents: [created.id], item: item)
        let editorEdit = note("Editor edit", parents: [created.id], item: item)
        XCTAssertEqual(try owner.open(try editor.seal(editorEdit).data, epoch: 0, id: editorEdit.id), editorEdit)
        let ownerData = try owner.seal(ownerEdit)

        // Deleting is refused by the Editor client and by every verifier, even for a hand-forged object.
        let tombstone = Revision(id: UUID(), item: item, parents: [created.id], value: nil)
        XCTAssertThrowsError(try editor.seal(tombstone)) { XCTAssertEqual($0 as? SharedVaultError, .roleDenied) }
        var viewerLike = SharedVaultMember(invite: admin.invite, device: editorDevice)
        try viewerLike.accept([first, added])
        let forged = try SharedRevisionCodec.seal(tombstone, vault: vaultID, epoch: 0, key: try XCTUnwrap(viewerLike.keyring).key(0), author: editorDevice)
        XCTAssertThrowsError(try owner.open(forged, epoch: 0, id: tombstone.id)) { XCTAssertEqual($0 as? SharedVaultError, .roleDenied) }
        XCTAssertThrowsError(try editor.open(forged, epoch: 0, id: tombstone.id)) { XCTAssertEqual($0 as? SharedVaultError, .roleDenied) }
        let ownerDelete = Revision(id: UUID(), item: item, parents: [created.id], value: nil)
        XCTAssertNoThrow(try owner.open(owner.seal(ownerDelete).data, epoch: 0, id: ownerDelete.id))

        // Concurrent edits stay as two heads; rollback merges them onto the original content.
        var history = History()
        for revision in [created, editorEdit, ownerEdit] { _ = try history.insert(revision) }
        XCTAssertEqual(Set(history.heads().map(\.id)), [editorEdit.id, ownerEdit.id])
        _ = ownerData
        let restored = try SharedHistory.rollback(to: created, heads: history.heads())
        XCTAssertEqual(restored.parents, [editorEdit.id, ownerEdit.id])
        XCTAssertEqual(restored.value?.title, "Created")
        XCTAssertEqual(try editor.open(try editor.seal(restored).data, epoch: 0, id: restored.id), restored)
        _ = try history.insert(restored)
        XCTAssertEqual(history.heads().map(\.id), [restored.id])
        XCTAssertThrowsError(try SharedHistory.rollback(to: tombstone, heads: history.heads()))
    }

    func testPairingRejectsWrongPurposeOrAmbiguousPayloadWithValidChecksum() throws {
        struct Fixture: Encodable {
            let kind: String
            let invite: SharedInvite?
            let device: SharedDevicePublicKeys?

            func text() throws -> String {
                let body = try JSONEncoder().encode(self)
                let check = Data(SHA256.hash(data: body).prefix(4)).hexString
                return "zvshare1:" + body.base64EncodedString() + "." + check
            }
        }
        let invite = SharedAdminKey(vaultID: vaultID).invite
        let device = SharedDeviceIdentity().publicKeys
        let wrongKind = try Fixture(kind: "device", invite: invite, device: nil).text()
        let mixed = try Fixture(kind: "device", invite: invite, device: device).text()
        XCTAssertThrowsError(try SharedPairing.acceptInvite(wrongKind, code: SharedPairing.checkCode(invite)))
        XCTAssertThrowsError(try SharedPairing.acceptDevice(mixed, code: SharedPairing.checkCode(device)))
        XCTAssertThrowsError(try SharedPairing.acceptInvite(mixed, code: SharedPairing.checkCode(invite)))
    }

    func testQRPairingEncodesVerifiesAndRejectsTamperingForInviteAndDevice() throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        let text = try SharedPairing.encode(admin.invite)
        XCTAssertNotNil(SharedPairing.qrPNG(text))
        let code = SharedPairing.checkCode(admin.invite)
        XCTAssertEqual(try SharedPairing.acceptInvite(text, code: code.uppercased()), admin.invite)
        XCTAssertEqual(try SharedPairing.acceptInvite(" " + text + "\n", code: code), admin.invite)
        XCTAssertThrowsError(try SharedPairing.acceptInvite(text, code: "0000 0000 0000 0000 0000")) { XCTAssertEqual($0 as? SharedVaultError, .codeMismatch) }
        var bytes = Array(text.utf8)
        bytes[12] = bytes[12] == UInt8(ascii: "A") ? UInt8(ascii: "B") : UInt8(ascii: "A")
        XCTAssertThrowsError(try SharedPairing.acceptInvite(String(decoding: bytes, as: UTF8.self), code: code)) { XCTAssertEqual($0 as? SharedVaultError, .pairing) }
        // A device QR is not an invite.
        let device = SharedDeviceIdentity().publicKeys
        let deviceText = try SharedPairing.encode(device)
        XCTAssertThrowsError(try SharedPairing.acceptInvite(deviceText, code: code)) { XCTAssertEqual($0 as? SharedVaultError, .pairing) }

        // Scan flow: Viewer pins Owner, Owner adds the scanned device, and the new device can read.
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let identity = SharedDeviceIdentity()
        let scanned = try SharedPairing.acceptDevice(try SharedPairing.encode(identity.publicKeys), code: SharedPairing.checkCode(identity.publicKeys))
        XCTAssertThrowsError(try SharedPairing.acceptDevice(deviceText, code: SharedPairing.checkCode(identity.publicKeys))) { XCTAssertEqual($0 as? SharedVaultError, .codeMismatch) }
        let added = try owner.add(scanned)
        let pinned = try SharedPairing.acceptInvite(text, code: code)
        var member = SharedVaultMember(invite: pinned, device: identity)
        try member.accept([first, added])
        XCTAssertEqual(member.role, .viewer)
    }

    func testSharedCredentialsReachAutoFillAndClearOnLockOrRemoval() async throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let identity = SharedDeviceIdentity()
        let added = try owner.add(identity.publicKeys)
        var member = SharedVaultMember(invite: admin.invite, device: identity)
        try member.accept([first, added])

        var login = Entry(kind: .login, title: "Synthetic site", username: "alice", secret: "synthetic-secret")
        login.service = "Example.com"
        let heads = [Revision(id: UUID(), item: UUID(), parents: [], value: login), note("Not a credential")]
        let autofill = SharedAutoFill()
        try await autofill.load(vault: vaultID, name: "Team", heads: heads, member: member)
        let listed = await autofill.identities()
        XCTAssertEqual(listed.map(\.domain), ["example.com"])
        let value = try await autofill.value(try XCTUnwrap(listed.first))
        XCTAssertEqual(value.secret, "synthetic-secret")

        // Locking clears it.
        await autofill.clear()
        let afterLock = await autofill.identities()
        XCTAssertTrue(afterLock.isEmpty)

        // Removal: the removed device's next load fails and leaves nothing behind.
        try await autofill.load(vault: vaultID, name: "Team", heads: heads, member: member)
        let publication = try owner.remove([identity.deviceID])
        do { try member.accept([first, added, publication.directory]); XCTFail("removed") } catch {}
        do { try await autofill.load(vault: vaultID, name: "Team", heads: heads, member: member); XCTFail("removed") }
        catch { XCTAssertEqual(error as? SharedVaultError, .notMember) }
        let afterRemoval = await autofill.identities()
        XCTAssertTrue(afterRemoval.isEmpty)
    }

    func testSharedAutoFillReachesProviderStoreAcrossInstancesAndClears() async throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let identity = SharedDeviceIdentity()
        let added = try owner.add(identity.publicKeys)
        var member = SharedVaultMember(invite: admin.invite, device: identity)
        try member.accept([first, added])
        var login = Entry(kind: .login, title: "Synthetic site", username: "alice", secret: "synthetic-secret")
        login.service = "Example.com"
        let autofill = SharedAutoFill()
        try await autofill.load(vault: vaultID, name: "Team", heads: [Revision(id: UUID(), item: UUID(), parents: [], value: login)], member: member)

        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file); try? FileManager.default.removeItem(at: file.appendingPathExtension("shared")) }
        let catalog = SymmetricKey(size: .bits256)
        let host = try ProviderStore(file: file, catalogKey: catalog)
        try await autofill.publish(to: host, vault: vaultID, name: "Team")

        let ext = try ProviderStore(file: file, catalogKey: catalog)
        let listed = try ext.identities()
        XCTAssertEqual(listed.map(\.domain), ["example.com"])
        XCTAssertEqual(try ext.value(try XCTUnwrap(listed.first), context: LAContext()).secret, "synthetic-secret")
        XCTAssertNil(try? Data(contentsOf: file.appendingPathExtension("shared")).range(of: Data("synthetic-secret".utf8)))
        XCTAssertThrowsError(try ProviderStore(file: file, catalogKey: SymmetricKey(size: .bits256)).identities())

        try await autofill.clear(from: host)
        XCTAssertTrue(try ext.identities().isEmpty)
        XCTAssertThrowsError(try ext.value(try XCTUnwrap(listed.first), context: LAContext()))
    }

    func testRemovedEditorHistoryStaysVerifiableButNewEpochWritesAreRejected() async throws {
        let admin = SharedAdminKey(vaultID: vaultID)
        var (owner, first) = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity())
        let editorDevice = SharedDeviceIdentity(), viewerDevice = SharedDeviceIdentity()
        let addedEditor = try owner.add(editorDevice.publicKeys, role: .editor)
        let addedViewer = try owner.add(viewerDevice.publicKeys)
        var editor = SharedVaultMember(invite: admin.invite, device: editorDevice)
        try editor.accept([first, addedEditor, addedViewer])

        let item = UUID()
        let created = note("By editor", item: item)
        let edited = note("Edited by editor", parents: [created.id], item: item)
        let objects = [try editor.seal(created), try editor.seal(edited)]
        let publication = try owner.remove([editorDevice.deviceID])
        XCTAssertEqual(owner.epoch, 1)

        var viewer = SharedVaultMember(invite: admin.invite, device: viewerDevice)
        try viewer.accept([first, addedEditor, addedViewer, publication.directory])
        var history = History()
        for (revision, object) in zip([created, edited], objects) {
            _ = try history.insert(try viewer.open(object.data, epoch: 0, id: revision.id))
        }
        XCTAssertEqual(history.heads().map(\.id), [edited.id])

        // A late write signed by the removed editor in the new epoch is refused.
        let late = note("Late", parents: [edited.id], item: item)
        let forged = try SharedRevisionCodec.seal(late, vault: vaultID, epoch: 1, key: try XCTUnwrap(viewer.keyring).key(1), author: editorDevice)
        XCTAssertThrowsError(try viewer.open(forged, epoch: 1, id: late.id)) { XCTAssertEqual($0 as? SharedVaultError, .notMember) }
        XCTAssertThrowsError(try owner.open(forged, epoch: 1, id: late.id)) { XCTAssertEqual($0 as? SharedVaultError, .notMember) }
        XCTAssertThrowsError(try editor.accept([first, addedEditor, addedViewer, publication.directory]))
        XCTAssertThrowsError(try editor.seal(late))
    }
}
