import XCTest
import CryptoKit
import LocalAuthentication
@testable import VaultCore

final class VaultStoreTests: XCTestCase {
    #if DEBUG
    func testDebugSamplesCoverAllKindsAndAppendOnlyToDefaultVault() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let personal = try await store.createAndUnlock(name: "Personal", password: "synthetic-personal-passphrase")
        try await store.save(note, item: UUID(), parents: [], session: personal)
        let original = try await store.heads(personal)

        let first = try await store.generateDebugSamples()
        XCTAssertEqual(first.box.name, "DefaultVault")
        let sample = try await store.unlock(first.box, password: VaultStore.debugSamplePassword)
        let firstHeads = try await store.heads(sample)
        let entries = firstHeads.compactMap(\.value)
        XCTAssertEqual(entries.count, first.count)
        let groups = Dictionary(grouping: entries, by: \.kind)
        for kind in Entry.Kind.allCases {
            XCTAssertTrue((2...5).contains(groups[kind]?.count ?? 0), kind.rawValue)
        }
        for entry in entries {
            switch entry.kind {
            case .ssh: _ = try SSHIdentity(entry.secret)
            case .sshPublic: _ = try SSHPublicIdentity(entry.secret)
            case .passkey: _ = try VaultPasskey(entry: entry)
            case .environment: _ = try EnvironmentSet.parse(entry.secret)
            case .login:
                if let otp = entry.otp { _ = try TimeCode(otp) }
            case .seed:
                _ = try Mnemonic.validate(entry.secret)
                XCTAssertFalse(entry.hasWalletRecoveryVerification)
                if entry.walletAddresses != nil { _ = try entry.checkedWalletAddresses() }
            default: break
            }
        }

        let second = try await store.generateDebugSamples()
        XCTAssertEqual(first.box, second.box)
        let updated = try await store.heads(sample)
        XCTAssertEqual(updated.count, first.count + second.count)
        XCTAssertTrue(Set(firstHeads.map(\.id)).isSubset(of: Set(updated.map(\.id))))
        let personalHeads = try await store.heads(personal)
        XCTAssertEqual(personalHeads, original)
    }

    func testDebugSamplesPreserveUnrelatedVaultWithReservedName() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "defaultvault", password: VaultStore.debugSamplePassword)
        await expect(.duplicate) { _ = try await store.generateDebugSamples() }
        let heads = try await store.heads(session)
        XCTAssertTrue(heads.isEmpty)
    }
    #endif

    func testV1DeviceEnvelopeWritesAlgorithmAndPreservesUnsupportedIdentifier() throws {
        let original = DeviceEnvelope(version: 1, boxID: UUID(), protectedKey: Data([1]), peer: Data([2]), wrapped: Data([3]))
        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(DeviceEnvelope.self, from: encoded)
        XCTAssertEqual(decoded, original)
        XCTAssertEqual(decoded.algorithm, .p256)

        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(object.removeValue(forKey: "algorithm") as? String, "p256")
        let untagged = try JSONSerialization.data(withJSONObject: object)
        XCTAssertThrowsError(try JSONDecoder().decode(DeviceEnvelope.self, from: untagged))

        object["algorithm"] = "unsupported-test-algorithm"
        let unsupported = try JSONSerialization.data(withJSONObject: object)
        let preserved = try JSONDecoder().decode(DeviceEnvelope.self, from: unsupported)
        XCTAssertNil(preserved.algorithm)
        let roundTrip = try JSONSerialization.jsonObject(with: JSONEncoder().encode(preserved)) as? [String: Any]
        XCTAssertEqual(roundTrip?["algorithm"] as? String, "unsupported-test-algorithm")
        let box = Box(id: preserved.boxID, name: "Synthetic fixture")
        XCTAssertThrowsError(try preserved.unwrap(for: box, context: LAContext(), purpose: .biometricUnlock)) { error in
            XCTAssertEqual(error as? VaultError, .unsupportedAlgorithm)
        }
    }

    private let label = "部署交接"
    private let note = Entry(kind: .secret, title: "部署交接", secret: "SYNTHETIC-NOTE-43")
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }
    private func expect(_ error: VaultError, _ operation: () async throws -> Void,
                        file: StaticString = #filePath, line: UInt = #line) async {
        do { try await operation(); XCTFail("Expected \(error)", file: file, line: line) }
        catch let received as VaultError { XCTAssertEqual(received, error, file: file, line: line) }
        catch { XCTFail("Unexpected error \(error)", file: file, line: line) }
    }
    func testNewPassphrasePolicyPreservesLegacyUnlockAndRestoreRetry() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        for weak in ["x", "passwordpassword", "aaaaaaaaaaaaaaaa"] {
            await expect(.weakPassword) { _ = try await store.create(name: "Rejected", password: weak) }
        }

        let box = Box(id: UUID(), name: "Legacy password")
        let key = SymmetricKey(size: .bits256)
        let legacyPassword = "old"
        let domain = await store.masterDomain(box)
        let envelope = try Envelope(key.withUnsafeBytes { Data($0) }, password: legacyPassword, domain: domain)
        try await store.publish(box, password: legacyPassword, key: key, revisions: [], importedMaster: envelope)
        let session = try await store.unlock(box, password: legacyPassword)
        await expect(.weakPassword) { try await store.changePassword(session, current: legacyPassword, new: "x") }
        await expect(.weakPassword) {
            _ = try await store.export(session, password: "x", authorization: .masterPassword(legacyPassword))
        }

        let backupPassword = "Synthetic fixture export passphrase"
        let backup = try await store.export(session, password: backupPassword, authorization: .masterPassword(legacyPassword))
        let target = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let preview = try await target.inspect(backup, password: backupPassword)
        await expect(.weakPassword) { _ = try await target.restore(preview, newPassword: "x") }
        let newPassword = "Synthetic fixture recovery passphrase"
        let restored = try await target.restore(preview, newPassword: newPassword)
        _ = try await target.unlock(restored, password: newPassword)
        try await store.changePassword(session, current: legacyPassword, new: newPassword)
        _ = try await store.unlock(box, password: newPassword)
    }

    func testDisablingBiometricsRevokesPendingAuthorization() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Authorization", password: "Synthetic fixture authorization passphrase")
        let context = await store.context(for: session.box, reason: "Synthetic lock fixture")
        let initial = await store.isCurrentContext(context, for: session.box)
        XCTAssertTrue(initial)
        try await store.disableBiometrics(session)
        let revoked = await store.isCurrentContext(context, for: session.box)
        XCTAssertFalse(revoked)
        _ = try await store.heads(session)
    }

    func testDeviceAuthorizationPersistsLocallyAndStaysOutOfSyncAndBackup() async throws {
        let directory = try directory()
        let directoryKey = SymmetricKey(size: .bits256)
        let password = "Synthetic device envelope fixture passphrase"
        let store = try VaultStore(directory: directory, directoryKey: directoryKey)
        let session = try await store.createAndUnlock(name: "Device fixture", password: password)
        let box = session.box
        let envelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([1]), peer: Data([2]), wrapped: Data([3]))
        try await store.saveDeviceEnvelope(envelope, for: box)

        let reopened = try VaultStore(directory: directory, directoryKey: directoryKey)
        let saved = try await reopened.readDeviceEnvelope(box)
        XCTAssertEqual(saved?.wrapped, envelope.wrapped)
        XCTAssertEqual(saved?.boxID, box.id)
        let active = try await reopened.unlock(box, password: password)
        try await reopened.enableSync(active, account: "fixture")
        let sync = try await reopened.offer(active, account: "fixture")
        XCTAssertTrue(sync.pending.isEmpty)

        let backup = try await reopened.export(active, password: password, authorization: .masterPassword(password))
        let archive = try JSONDecoder().decode(Envelope.self, from: backup).open(password: password, domain: "zvbackup/1")
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: archive) as? [String: Any])
        // The V1 backup must not acquire local authorization or directory-key fields, even if restore ignores them.
        XCTAssertEqual(Set(fields.keys), ["version", "exportedAt", "box", "vek", "revisions"])
        let restoredStore = try VaultStore(directory: self.directory(), directoryKey: .init(size: .bits256))
        let preview = try await restoredStore.inspect(backup, password: password)
        let restored = try await restoredStore.restore(preview, newPassword: password)
        let restoredDatabase = try await Database(restoredStore.url(restored.name))
        XCTAssertNil(try restoredDatabase.deviceAuthorization())

        try await reopened.disableBiometrics(active)
        let disabled = try await store.readDeviceEnvelope(box)
        XCTAssertNil(disabled)
        let database = try await Database(store.url(box.name))
        let marker = try XCTUnwrap(database.deviceAuthorization())
        var damaged = marker
        damaged[damaged.startIndex] ^= 1
        try database.setDeviceAuthorization(damaged)
        await expect(.authentication) { _ = try await store.readDeviceEnvelope(box) }
    }

    func testPrivateKeysAreImmutableAcrossEditsDeletionHistoryAndReplay() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "合成箱", password: "Synthetic fixture fixture passphrase")
        let ssh = try Entry(kind: .ssh, title: "SSH", secret: SSHIdentity.generate(.ed25519))
        let replacement = try Entry(kind: .ssh, title: "other", secret: SSHIdentity.generate(.ed25519))
        let passkey = try VaultPasskey(rp: "example.test", userHandle: Data([1])).entry(user: "fixture")
        let otherPasskey = try VaultPasskey(rp: "example.test", userHandle: Data([1])).entry(user: "other")
        for (original, other) in [(ssh, replacement), (passkey, otherPasskey)] {
            let item = UUID()
            try await store.save(original, item: item, parents: [], session: session)
            let roots = try await store.heads(session)
            let root = try XCTUnwrap(roots.first { $0.item == item })
            await expect(.immutablePrivateKey) { try await store.save(other, item: item, parents: [root.id], session: session) }
            await expect(.immutablePrivateKey) { try await store.save(self.note, item: item, parents: [root.id], session: session) }
            var renamed = original
            renamed.title = "重命名"
            try await store.save(renamed, item: item, parents: [root.id], session: session)
            let edits = try await store.heads(session)
            let edit = try XCTUnwrap(edits.first { $0.item == item })
            try await store.save(nil, item: item, parents: [edit.id], session: session)
            let tombstones = try await store.heads(session)
            let deleted = try XCTUnwrap(tombstones.first { $0.item == item })
            await expect(.immutablePrivateKey) { try await store.save(other, item: item, parents: [deleted.id], session: session) }
            try await store.restoreVersion(root.id, of: item, currentHeads: [deleted.id], session: session)
            let restored = try await store.heads(session)
            XCTAssertTrue(restored.contains { $0.item == item && $0.value == original })
        }

        // Build a mock archive with a valid envelope but inconsistent credential history.
        let password = "Mock backup passphrase"
        let baseline = try await store.export(session, password: password, authorization: .masterPassword("Synthetic fixture fixture passphrase"))
        let heads = try await store.heads(session)
        let parent = try XCTUnwrap(heads.first { $0.value?.kind == .ssh })
        let changed = Revision(id: UUID(), item: parent.item, parents: [parent.id], value: replacement)
        let clear = try JSONDecoder().decode(Envelope.self, from: baseline).open(password: password, domain: "zvbackup/1")
        var archive = try XCTUnwrap(JSONSerialization.jsonObject(with: clear) as? [String: Any])
        var revisions = try XCTUnwrap(archive["revisions"] as? [Any])
        revisions.append(try JSONSerialization.jsonObject(with: JSONEncoder().encode(changed)))
        archive["revisions"] = revisions
        let envelope = try Envelope(JSONSerialization.data(withJSONObject: archive), password: password, domain: "zvbackup/1")
        let invalid = try JSONEncoder().encode(envelope)
        await expect(.immutablePrivateKey) { _ = try await store.inspect(invalid, password: password) }
        await expect(.immutablePrivateKey) { _ = try await store.inspect(invalid, password: password, asCopy: true) }
        let db = try Database(directory(), create: true)
        try await store.appendMockRevision(changed, in: db, box: session.box, key: store.key(session))
        try await store.enableSync(session, account: "fixture")
        let offer = try await store.offer(session, account: "fixture")
        let delta = try SyncDelta(records: [changed.id: db.read(changed.id.uuidString)], checkpoint: Data([3]))
        await expect(.immutablePrivateKey) { try await store.commit(delta, manifest: offer.manifest, offer: offer, session: session) }
        let after = try await store.offer(session, account: "fixture")
        XCTAssertEqual(after.state, offer.state)
        let final = try await store.heads(session)
        XCTAssertTrue(final.contains(parent))
    }

    func testNamesHistoryAndKnownVector() throws {
        XCTAssertEqual(VaultName.key(" Résumé "), VaultName.key("re\u{301}sume\u{301}"))
        for invalid in ["  ", "a/b", "a\\b", "x\ny"] { XCTAssertThrowsError(try VaultName.display(invalid)) }
        let hash = try Cipher.derive("password", salt: Data("somesalt".utf8), memory: 256, rounds: 2, lanes: 2)
        XCTAssertEqual(hash.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() },
                       "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037")
        let id = UUID(), item = UUID()
        var h = History()
        try h.insert(Revision(id: id, item: item, parents: [id], value: nil))
        XCTAssertThrowsError(try h.validate())
        XCTAssertThrowsError(try h.insert(Revision(id: id, item: item, parents: [], value: nil)))
    }
    func testDefaultDerivationAndParameterLimits() throws {
        let start = ContinuousClock.now
        let key = try Cipher.derive("synthetic-fixture", salt: Data(repeating: 7, count: 16))
        print("Argon2id v1 (64 MiB, t=3, p=4):", start.duration(to: .now))
        XCTAssertEqual(key.bitCount, 256)
        let envelope = try Envelope(Data([123]), password: "fixture", domain: "fixture")
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(envelope)) as? [String: Any])
        var params = try XCTUnwrap(object["parameters"] as? [String: Any])
        params["memoryKiB"] = 4294967295
        object["parameters"] = params
        let changed = try JSONDecoder().decode(Envelope.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertThrowsError(try changed.open(password: "fixture", domain: "fixture")) { XCTAssertEqual($0 as? VaultError, .invalid) }
    }
    func testRestartLockPasswordAndCiphertext() async throws {
        let folder = try directory()
        let catalog = SymmetricKey(size: .bits256)
        let source = try VaultStore(directory: folder, directoryKey: catalog)
        let session = try await source.createAndUnlock(name: " Work ", password: "Synthetic fixture p1 passphrase")
        let box = session.box
        await expect(.duplicate) { _ = try await source.create(name: "WORK", password: "Synthetic fixture p2 passphrase") }
        let item = UUID()
        try await source.save(note, item: item, parents: [], session: session)
        let file = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)
        XCTAssertFalse(file.lastPathComponent.contains("Work"))
        XCTAssertNil(try Data(contentsOf: file).range(of: Data(note.secret.utf8)))
        let heads = try await source.heads(session)
        let revisionID = try XCTUnwrap(heads.first?.id.uuidString)
        let db = try Database(file)
        let original = try db.read(revisionID)
        try await source.changePassword(session, current: "Synthetic fixture p1 passphrase", new: "Synthetic fixture p3 passphrase")
        XCTAssertEqual(try db.read(revisionID), original)
        await source.lockAll()
        await expect(.locked) { _ = try await source.heads(session) }
        await expect(.locked) { try await source.save(nil, item: item, parents: [], session: session) }
        let reopened = try VaultStore(directory: folder, directoryKey: catalog)
        let boxes = try await reopened.list()
        XCTAssertEqual(boxes, [box])
        await expect(.authentication) { _ = try await reopened.unlock(box, password: "Synthetic fixture p1 passphrase") }
        let fresh = try await reopened.unlock(box, password: "Synthetic fixture p3 passphrase")
        let values = try await reopened.heads(fresh)
        XCTAssertEqual(values.first?.value, note)
        XCTAssertThrowsError(try db.transaction {
            try db.put(revisionID, Data([0]))
            throw VaultError.changed
        })
        XCTAssertEqual(try db.read(revisionID), original)
        let healthy = UUID()
        try await reopened.save(Entry(kind: .secret, title: "完整条目", secret: "test"), item: healthy, parents: [], session: fresh)
        try await reopened.save(note, item: item, parents: Set(values.map(\.id)), session: fresh)
        var damaged = original; damaged[damaged.startIndex] ^= 1
        try db.put(revisionID, damaged)
        await expect(.authentication) { _ = try await reopened.heads(fresh) }
        let partial = try await reopened.contents(fresh)
        XCTAssertEqual(partial.unreadableRevisions, 2)
        XCTAssertEqual(partial.heads.compactMap(\.value).map(\.title), ["完整条目"])
        let versions = try await reopened.versions(of: healthy, session: fresh)
        XCTAssertEqual(versions.map(\.title), ["完整条目"])
        await expect(.invalid) { _ = try await reopened.versions(of: item, session: fresh) }
    }
    func testDamagedOrMissingTipCannotExposeAnEarlierCredential() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock vault master passphrase")
        let db = try Database(await store.url(session.box.name))
        let healthy = UUID()
        try await store.save(note, item: healthy, parents: [], session: session)
        for replacement in [Entry(kind: .secret, title: "Updated", secret: "mock"), nil] {
            let item = UUID()
            try await store.save(note, item: item, parents: [], session: session)
            let roots = try await store.heads(session)
            let root = try XCTUnwrap(roots.first { $0.item == item })
            try await store.save(replacement, item: item, parents: [root.id], session: session)
            let heads = try await store.heads(session)
            let tip = try XCTUnwrap(heads.first { $0.item == item }).id.uuidString
            let original = try db.read(tip)
            for missing in [false, true] {
                if missing { try db.remove(tip) } else { try db.put(tip, Data([0xff])) }
                let partial = try await store.contents(session)
                XCTAssertFalse(partial.heads.contains { $0.item == item })
                XCTAssertTrue(partial.heads.contains { $0.item == healthy })
                XCTAssertEqual(partial.unreadableRevisions, 2)
                await expect(.invalid) { _ = try await store.versions(of: item, session: session) }
                if missing { await expect(.invalid) { _ = try await store.heads(session) } }
                try db.put(tip, original)
                let restored = try await store.contents(session)
                XCTAssertEqual(restored.heads.sorted { $0.id.uuidString < $1.id.uuidString }, heads)
                XCTAssertEqual(restored.unreadableRevisions, 0)
            }
        }
    }
    func testOfflineInventoryRejectsLossDamageAndSubstitutionUntilRestored() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock vault master passphrase")
        let other = try await store.create(name: "Other", password: "Mock vault master passphrase")
        let db = try Database(await store.url(session.box.name))
        let otherDB = try Database(await store.url(other.name))
        let item = UUID()
        try await store.save(note, item: item, parents: [], session: session)
        let roots = try await store.heads(session)
        let root = try XCTUnwrap(roots.first)
        let previous = try XCTUnwrap(db.localBlob("revision_inventory"))
        try await store.save(nil, item: item, parents: [root.id], session: session)
        let tips = try await store.heads(session)
        let tip = try XCTUnwrap(tips.first)
        let original = try XCTUnwrap(db.localBlob("revision_inventory"))
        let ciphertext = try db.read(tip.id.uuidString)
        let foreign = try XCTUnwrap(otherDB.localBlob("revision_inventory"))
        for replacement in [foreign, Data([0xff]), previous, nil] {
            if let replacement {
                try db.setLocalBlob("revision_inventory", replacement)
            } else {
                try db.execute("DELETE FROM revision_inventory")
                try db.remove(tip.id.uuidString)
            }
            let partial = try await store.contents(session)
            XCTAssertTrue(partial.heads.isEmpty)
            XCTAssertGreaterThan(partial.unreadableRevisions, 0)
            do { _ = try await store.versions(of: item, session: session); XCTFail("Exposed old secret") }
            catch is VaultError {}
            do { try await store.save(note, item: UUID(), parents: [], session: session); XCTFail("Overwrote inventory") }
            catch is VaultError {}
            XCTAssertEqual(try db.localBlob("revision_inventory"), replacement)
        }
        try db.setLocalBlob("revision_inventory", original)
        try db.put(tip.id.uuidString, ciphertext)
        let restored = try await store.heads(session)
        XCTAssertEqual(restored, tips)
    }

    func testIndependentCopyFromLockedSourceUsesFreshIdentityAndFullHistory() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await store.createAndUnlock(name: "Work", password: "Synthetic fixture original passphrase")
        let item = UUID()
        try await store.save(note, item: item, parents: [], session: source)
        let roots = try await store.heads(source)
        let root = try XCTUnwrap(roots.first)
        try await store.save(nil, item: item, parents: [root.id], session: source)
        let originalKey = try await store.key(source)
        let originalHistory = try await store.versions(of: item, session: source)
        let archive = try await store.export(source, password: "Synthetic fixture archive passphrase", authorization: .masterPassword("Synthetic fixture original passphrase"))
        await store.lockAll()
        let locked = try await store.inspect(archive, password: "Synthetic fixture archive passphrase")
        XCTAssertEqual(locked.route, .unlock(source.box))
        let copy = try await store.previewIndependentCopy(insteadOf: locked)
        XCTAssertEqual(copy.route, .independent)
        XCTAssertEqual(copy.addedRevisions, 2)
        await expect(.changed) { _ = try await store.restore(locked) }
        await expect(.copyName) { _ = try await store.restore(copy, alias: " work ", newPassword: "Synthetic fixture new passphrase") }
        _ = try await store.create(name: "Occupied", password: "Synthetic fixture other passphrase")
        await expect(.duplicate) { _ = try await store.restore(copy, alias: "occupied", newPassword: "Synthetic fixture new passphrase") }
        let box = try await store.restore(copy, alias: "Recovered", newPassword: "Synthetic fixture new passphrase")
        XCTAssertNotEqual(box.id, source.box.id)
        let opened = try await store.unlock(box, password: "Synthetic fixture new passphrase")
        let copyKey = try await store.key(opened)
        XCTAssertNotEqual(copyKey, originalKey)
        let copyHistory = try await store.versions(of: item, session: opened)
        XCTAssertEqual(copyHistory.map(\.id), originalHistory.map(\.id))
        XCTAssertEqual(copyHistory.map(\.isDeleted), originalHistory.map(\.isDeleted))
        let replay = try await store.inspect(archive, password: "Synthetic fixture archive passphrase")
        XCTAssertEqual(replay.route, .unlock(source.box))
        let merge = try await store.unlockForRestore(replay, password: "Synthetic fixture original passphrase")
        XCTAssertEqual(merge.route, .merge(source.box))
        let independent = try await store.previewIndependentCopy(insteadOf: merge)
        await expect(.changed) { _ = try await store.restore(merge) }
        await store.cancelRestore(merge)
        await expect(.changed) { _ = try await store.recheckRestore(merge) }
        let stillPending = try await store.recheckRestore(independent)
        XCTAssertEqual(stillPending, independent)
        await store.cancelRestore(independent)
        await expect(.changed) { _ = try await store.recheckRestore(independent) }
        let afterCancel = try await store.inspect(archive, password: "Synthetic fixture archive passphrase")
        XCTAssertEqual(afterCancel.route, .unlock(source.box))
        let stillOpen = try await store.heads(opened)
        XCTAssertEqual(stillOpen.count, 1)
    }

    func testPasswordConfirmationUsesTheSameBytesAsUnlock() async throws {
        let composed = "mock passphrase caf\u{e9}"
        let decomposed = "mock passphrase cafe\u{301}"
        XCTAssertEqual(composed, decomposed)
        XCTAssertFalse(VaultPasswordPolicy.matches(composed, confirmation: decomposed))
        XCTAssertTrue(VaultPasswordPolicy.matches(composed, confirmation: composed))
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: composed)
        await store.lock(session.box)
        await expect(.authentication) { _ = try await store.unlock(session.box, password: decomposed) }
        _ = try await store.unlock(session.box, password: composed)
        var first = HardwareInventory()
        first.recovery = composed
        var second = first
        second.recovery = decomposed
        XCTAssertNotEqual(first, second)
    }

    func testTagsSurviveBackupAndConflictingReplaysAreRejected() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "合成标签库", password: "Synthetic fixture fixture passphrase")
        var entry = note
        entry.tags = [" 工程 ", "Release", "release", "", "工程"]
        XCTAssertEqual(entry.tags, ["工程", "Release"])
        XCTAssertTrue(entry.hasTag("RELEASE"))
        entry.isFavorite = true
        try await store.save(entry, item: UUID(), parents: [], session: session)
        let heads = try await store.heads(session)
        let current = try XCTUnwrap(heads.first)
        var stripped = entry
        stripped.tags = []
        let replay = Revision(id: current.id, item: current.item, parents: current.parents, value: stripped, createdAt: current.createdAt)
        for (first, other) in [(current, replay), (replay, current)] {
            var graph = History()
            XCTAssertTrue(try graph.insert(first))
            XCTAssertFalse(try graph.insert(first))
            XCTAssertThrowsError(try graph.insert(other))
            XCTAssertEqual(graph.byID[current.id], first)
        }

        let backup = try await store.export(session, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture fixture passphrase"))
        let target = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let plan = try await target.inspect(backup, password: "Synthetic fixture backup passphrase")
        let box = try await target.restore(plan, newPassword: "Synthetic fixture other passphrase")
        let opened = try await target.unlock(box, password: "Synthetic fixture other passphrase")
        let restored = try await target.heads(opened)
        XCTAssertEqual(restored, [current])
        entry.tags = []
        try await target.save(entry, item: current.item, parents: [current.id], session: opened)
        let cleared = try await target.heads(opened)
        XCTAssertEqual(cleared.first?.value?.tags, [])
    }

    func testIndependentCopyAfterLocalAuthenticationDamage() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await store.createAndUnlock(name: "Damaged", password: "Synthetic fixture original passphrase")
        try await store.save(note, item: UUID(), parents: [], session: source)
        let revisions = try await store.heads(source)
        let id = try XCTUnwrap(revisions.first?.id.uuidString)
        let archive = try await store.export(source, password: "Synthetic fixture archive passphrase", authorization: .masterPassword("Synthetic fixture original passphrase"))
        let db = try await Database(store.url(source.box.name))
        let damaged = Data([0x42])
        try db.put(id, damaged)
        await expect(.authentication) { _ = try await store.inspect(archive, password: "Synthetic fixture archive passphrase") }
        await expect(.authentication) { _ = try await store.inspect(archive, password: "wrong", asCopy: true) }
        await expect(.changed) { _ = try await store.preview() }
        await store.lockAll()
        let locked = try await store.inspect(archive, password: "Synthetic fixture archive passphrase")
        await expect(.authentication) { _ = try await store.unlockForRestore(locked, password: "Synthetic fixture original passphrase") }
        let afterFailure = try await store.preview()
        XCTAssertEqual(afterFailure.route, .unlock(source.box))
        let plan = try await store.inspect(archive, password: "Synthetic fixture archive passphrase", asCopy: true)
        let copy = try await store.restore(plan, alias: "Recovered", newPassword: "Synthetic fixture new passphrase")
        XCTAssertEqual(try db.read(id), damaged)
        let session = try await store.unlock(copy, password: "Synthetic fixture new passphrase")
        let recovered = try await store.heads(session)
        XCTAssertEqual(recovered, revisions)
    }

    func testFreshExportAuthorizationAndConflictingArchiveCannotOverwriteLocalData() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "fixture", password: "Synthetic fixture master passphrase")
        var entry = note
        entry.isFavorite = true
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        let original = try await store.heads(session)
        await expect(.authentication) { _ = try await store.export(session, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture backup passphrase")) }
        let snapshot = try await store.export(session, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture master passphrase"))
        let envelope = try JSONDecoder().decode(Envelope.self, from: snapshot)
        let clear = try envelope.open(password: "Synthetic fixture backup passphrase", domain: "zvbackup/1")
        var archive = try XCTUnwrap(JSONSerialization.jsonObject(with: clear) as? [String:Any])
        var revisions = try XCTUnwrap(archive["revisions"] as? [[String:Any]])
        var stripped = try XCTUnwrap(revisions[0]["value"] as? [String:Any])
        XCTAssertEqual(stripped.removeValue(forKey: "favorite") as? Bool, true)
        revisions[0]["value"] = stripped
        revisions[0].removeValue(forKey: "createdAt")
        archive["revisions"] = revisions
        let altered = try Envelope(JSONSerialization.data(withJSONObject: archive), password: "mock backup passphrase", domain: "zvbackup/1")
        let data = try JSONEncoder().encode(altered)
        await expect(.invalid) { _ = try await store.inspect(data, password: "mock backup passphrase") }
        let retained = try await store.heads(session)
        XCTAssertEqual(retained, original)
        let replay = try await store.inspect(snapshot, password: "Synthetic fixture backup passphrase")
        XCTAssertFalse(replay.hasChanges)
        XCTAssertEqual(replay.existingRevisions, 1)
        let newDevice = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let preview = try await newDevice.inspect(snapshot, password: "Synthetic fixture backup passphrase")
        let box = try await newDevice.restore(preview, newPassword: "Synthetic fixture new passphrase")
        let local = try await newDevice.unlock(box, password: "Synthetic fixture new passphrase")
        let extra = UUID()
        try await newDevice.save(note, item: extra, parents: [], session: local)
        let returned = try await newDevice.export(local, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture new passphrase"))
        let merge = try await store.inspect(returned, password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(merge.changes.map(\.id), [extra])
        XCTAssertEqual(merge.addedRevisions, 1)
        _ = try await store.restore(merge)
        let merged = try await store.heads(session)
        XCTAssertEqual(merged.filter { $0.item == item }, original)
        XCTAssertEqual(merged.filter { $0.item == extra }.first?.value, note)
        await store.lockAll()
        await expect(.locked) { _ = try await store.export(session, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture master passphrase")) }
    }
    func testResolvedConcurrentDeletionsKeepOriginalTitle() async throws {
        let a = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let b = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await a.createAndUnlock(name: "History", password: "Synthetic fixture pw passphrase")
        let item = UUID()
        try await a.save(note, item: item, parents: [], session: source)
        let root = try await a.heads(source)
        let base = try await a.export(source, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture pw passphrase"))
        let initial = try await b.inspect(base, password: "Synthetic fixture backup passphrase")
        let targetBox = try await b.restore(initial, newPassword: "Synthetic fixture pw passphrase")
        let target = try await b.unlock(targetBox, password: "Synthetic fixture pw passphrase")
        let parents = Set(root.map(\.id))
        try await a.save(nil, item: item, parents: parents, session: source)
        try await b.save(nil, item: item, parents: parents, session: target)
        let branch = try await b.export(target, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture pw passphrase"))
        let merge = try await a.inspect(branch, password: "Synthetic fixture backup passphrase")
        _ = try await a.restore(merge)
        let tips = try await a.heads(source)
        XCTAssertEqual(tips.count, 2)
        try await a.save(nil, item: item, parents: Set(tips.map(\.id)), session: source)
        let contents = try await a.contents(source)
        XCTAssertEqual(contents.deletedTitles[item], note.title)
        let versions = try await a.versions(of: item, session: source)
        XCTAssertEqual(versions.filter(\.isDeleted).map(\.title), Array(repeating: note.title, count: 3))
        let resolved = try await a.export(source, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture pw passphrase"))
        let preview = try await b.inspect(resolved, password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(preview.changes.map(\.title), [note.title])
        XCTAssertEqual(preview.changes.map(\.kind), [.deleted])
    }
    func testKeepingDeletionRequiresTheSelectedCurrentConflictBranch() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "History", password: "mock history passphrase")
        let item = UUID()
        try await store.save(note, item: item, parents: [], session: session)
        let roots = try await store.heads(session)
        let root = try XCTUnwrap(roots.first)
        try await store.save(nil, item: item, parents: [root.id], session: session)
        let deleted = try await store.heads(session)
        let tombstone = try XCTUnwrap(deleted.first)
        await expect(.invalid) {
            try await store.restoreVersion(tombstone.id, of: item, currentHeads: [tombstone.id],
                                           keepingDeletion: true, session: session)
        }
        let db = try Database(await store.url(session.box.name))
        let branch = Revision(id: UUID(), item: item, parents: [root.id], value: note, createdAt: .now)
        try await store.appendMockRevision(branch, in: db, box: session.box, key: store.key(session))
        let heads: Set<UUID> = [branch.id, tombstone.id]
        await expect(.invalid) {
            try await store.restoreVersion(branch.id, of: item, currentHeads: heads, keepingDeletion: true, session: session)
        }
        await expect(.changed) {
            try await store.restoreVersion(tombstone.id, of: item, currentHeads: [tombstone.id, root.id],
                                           keepingDeletion: true, session: session)
        }
        try await store.restoreVersion(tombstone.id, of: item, currentHeads: heads, keepingDeletion: true, session: session)
        let resolved = try await store.heads(session)
        XCTAssertEqual(resolved.count, 1)
        XCTAssertEqual(resolved.first?.parents, heads)
        XCTAssertNil(resolved.first?.value)
        let versions = try await store.versions(of: item, session: session)
        XCTAssertEqual(versions.count, 4)
    }

    func testEnvironmentHistoryReportsRestrictionsForEachRevision() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "History", password: "Mock history test passphrase")
        let item = UUID()
        var entry = Entry(kind: .environment, title: "Mock", secret: "TOKEN=mock")
        try await store.save(entry, item: item, parents: [], session: session)
        let initial = try await store.versions(of: item, session: session)
        let original = try XCTUnwrap(initial.first)
        XCTAssertEqual(original.environmentRestrictions, [])
        entry.tags = ["production", "mock-private-tag"]
        try await store.save(entry, item: item, parents: [original.id], session: session)
        let rows = try await store.versions(of: item, session: session)
        XCTAssertEqual(rows.map(\.environmentRestrictions), [[.highRisk], []])
        try await store.restoreVersion(original.id, of: item, currentHeads: [rows[0].id], session: session)
        let restored = try await store.versions(of: item, session: session)
        XCTAssertEqual(restored.map(\.environmentRestrictions), [[], [.highRisk], []])
    }

    func testVersionHistoryRecoversDeletionAndRejectsStaleSelection() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let s = try await store.createAndUnlock(name: "History", password: "Synthetic fixture test passphrase")
        let item = UUID()
        try await store.save(note, item: item, parents: [], session: s)
        let roots = try await store.versions(of: item, session: s)
        let original = try XCTUnwrap(roots.first)
        try await store.save(nil, item: item, parents: [original.id], session: s)
        let rows = try await store.versions(of: item, session: s)
        XCTAssertEqual(rows.count, 2)
        XCTAssertTrue(rows[0].isHead && rows[0].isDeleted)
        XCTAssertEqual(rows[0].parents, [original.id])
        XCTAssertNotNil(rows[0].createdAt)
        let contents = try await store.contents(s)
        XCTAssertEqual(contents.deletedTitles[item], note.title)
        await expect(.changed) { try await store.restoreVersion(original.id, of: item, currentHeads: [original.id], session: s) }
        await expect(.invalid) { try await store.restoreVersion(original.id, of: UUID(), currentHeads: [rows[0].id], session: s) }
        try await store.restoreVersion(original.id, of: item, currentHeads: [rows[0].id], session: s)
        let restored = try await store.heads(s)
        XCTAssertEqual(restored.first?.value, note)
        XCTAssertEqual(restored.first?.parents, [rows[0].id])
        let history = try await store.versions(of: item, session: s)
        XCTAssertEqual(history.count, 3)
        await store.lockAll()
        await expect(.locked) { _ = try await store.versions(of: item, session: s) }
    }

    func testLateDismissalCannotCancelNewRestoreOrItsTemporaryUnlock() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let password = "mock source vault passphrase"
        let backup = "mock independent backup passphrase"
        let session = try await store.createAndUnlock(name: "Mock", password: password)
        try await store.save(note, item: UUID(), parents: [], session: session)
        let data = try await store.export(session, password: backup, authorization: .masterPassword(password))
        await store.lockAll()
        let old = try await store.inspect(data, password: backup)
        let next = try await store.inspect(data, password: backup)
        let merge = try await store.unlockForRestore(next, password: password)
        await store.cancelRestore(old)
        await expect(.changed) { _ = try await store.recheckRestore(old) }
        let current = try await store.recheckRestore(merge)
        XCTAssertEqual(current, merge)
        XCTAssertEqual(current.route, .merge(session.box))
        await store.cancelRestore(merge)
        let retry = try await store.inspect(data, password: backup)
        XCTAssertEqual(retry.route, .unlock(session.box))
    }

    func testIndependentPreviewDropsSourceKey() async throws {
        let box = Box(id: UUID(), name: "Mock")
        let key = SymmetricKey(size: .bits256)
        let password = "mock archive passphrase"
        let bytes = try BackupArchive.seal(box: box, key: key, history: History(), exportedAt: .now, password: password)
        let original = try BackupArchive.open(bytes, password: password, asCopy: false)
        XCTAssertEqual(original.sourceKey?.temporaryKey(), key)
        XCTAssertNil(original.independentCopy().sourceKey)
        XCTAssertNil(try BackupArchive.open(bytes, password: password, asCopy: true).sourceKey)
        XCTAssertThrowsError(try SessionKey(SymmetricKey(size: .bits128)))
    }

    func testMergeWriteFailurePreservesTargetAndAllowsRetry() async throws {
        let a = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let b = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await a.createAndUnlock(name: "Retry", password: "Synthetic fixture pw passphrase")
        let empty = try await a.export(source, password: "Synthetic fixture b passphrase", authorization: .masterPassword("Synthetic fixture pw passphrase"))
        let initial = try await b.inspect(empty, password: "Synthetic fixture b passphrase")
        let box = try await b.restore(initial, newPassword: "Synthetic fixture other passphrase")
        let target = try await b.unlock(box, password: "Synthetic fixture other passphrase")
        for _ in 0..<2 { try await a.save(note, item: UUID(), parents: [], session: source) }
        let archive = try await a.export(source, password: "Synthetic fixture b passphrase", authorization: .masterPassword("Synthetic fixture pw passphrase"))
        let before = try await b.inspect(archive, password: "Synthetic fixture b passphrase")
        let db = try Database(await b.url(box.name))
        try db.execute("""
            CREATE TRIGGER partial_write BEFORE INSERT ON objects
            WHEN length(NEW.id) = 36 AND (SELECT count(*) FROM objects WHERE length(id) = 36) = 1
            BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;
            """)
        await expect(.io) { _ = try await b.restore(before) }
        let after = try await b.heads(target)
        XCTAssertTrue(after.isEmpty)
        let retry = try await b.preview()
        XCTAssertEqual(retry, before)
        try db.execute("DROP TRIGGER partial_write")
        let original = try db.localBlob("revision_inventory")
        try db.execute("""
            CREATE TRIGGER inventory_failure BEFORE INSERT ON revision_inventory
            BEGIN SELECT RAISE(ABORT, 'mock inventory failure'); END;
            """)
        await expect(.io) { _ = try await b.restore(retry) }
        XCTAssertEqual(try db.localBlob("revision_inventory"), original)
        let rolledBack = try await b.heads(target)
        XCTAssertTrue(rolledBack.isEmpty)
        try db.execute("DROP TRIGGER inventory_failure")
        _ = try await b.restore(retry)
        let restored = try await b.heads(target)
        XCTAssertEqual(restored.count, 2)
    }

    func testBackupBranchesAndAtomicPreview() async throws {
        let exportTime = try XCTUnwrap(DateComponents(calendar: Calendar(identifier: .gregorian), timeZone: .current,
                                                     year: 2026, month: 12, day: 6, hour: 15, minute: 30,
                                                     second: 45, nanosecond: 125_000_000).date)
        let devices = try (0..<3).map { _ in
            try VaultStore(directory: directory(), directoryKey: SymmetricKey(size: .bits256), now: { exportTime })
        }
        let a = devices[0], b = devices[1], c = devices[2]
        let box = try await a.create(name: "工作", password: "Synthetic fixture alpha passphrase")
        let sa = try await a.unlock(box, password: "Synthetic fixture alpha passphrase")
        let item = UUID()
        try await a.save(note, item: item, parents: [], session: sa)
        let heads = try await a.heads(sa)
        let parent = try XCTUnwrap(heads.first?.id)
        let file = try await a.exportFile(sa, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture alpha passphrase"))
        let base = file.data
        XCTAssertNil(base.range(of: Data(label.utf8)))
        await expect(.authentication) { _ = try await b.inspect(base, password: "wrong") }
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: base) as? [String: Any])
        encoded["version"] = 999
        let unknown = try JSONSerialization.data(withJSONObject: encoded)
        await expect(.version) { _ = try await b.inspect(unknown, password: "Synthetic fixture backup passphrase") }
        encoded["version"] = 1
        var sealed = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(encoded["sealed"] as? String)))
        sealed[sealed.startIndex] ^= 1
        encoded["sealed"] = sealed.base64EncodedString()
        let corrupt = try JSONSerialization.data(withJSONObject: encoded)
        await expect(.authentication) { _ = try await b.inspect(corrupt, password: "Synthetic fixture backup passphrase") }
        let untouched = try await b.list()
        XCTAssertTrue(untouched.isEmpty)
        let media = try directory()
        try FileManager.default.createDirectory(at: media, withIntermediateDirectories: true)
        let originalFile = media.appendingPathComponent(file.filename)
        let renamed = media.appendingPathComponent("renamed.zvbackup")
        try base.write(to: originalFile, options: .atomic)
        try FileManager.default.moveItem(at: originalFile, to: renamed)
        let first = try await b.inspect(Data(contentsOf: renamed), password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(first.route, .new)
        XCTAssertEqual(first.exportedAt, exportTime)
        XCTAssertEqual(file.filename, "工作-20261206_153045.zvbackup")
        XCTAssertEqual(first.sourceID, box.id)
        XCTAssertEqual(first.changes.map(\.title), [label])
        XCTAssertEqual(first.changes.map(\.kind), [.added])
        let copy = try await b.restore(first, newPassword: "Synthetic fixture beta passphrase")
        XCTAssertEqual(copy, box)
        let sb = try await b.unlock(copy, password: "Synthetic fixture beta passphrase")
        try await b.save(nil, item: item, parents: [parent], session: sb)
        let edit = Entry(kind: .secret, title: label, secret: "other")
        try await a.save(edit, item: item, parents: [parent], session: sa)
        let updated = try await a.export(sa, password: "Synthetic fixture backup passphrase", authorization: .masterPassword("Synthetic fixture alpha passphrase"))
        await b.lockAll()
        let blocked = try await b.inspect(updated, password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(blocked.route, .unlock(copy))
        XCTAssertTrue(blocked.changes.isEmpty)
        await expect(.locked) { _ = try await b.restore(blocked) }
        _ = try await b.unlockForRestore(blocked, password: "Synthetic fixture beta passphrase")
        await b.cancelRestore(blocked)
        let afterCancel = try await b.inspect(updated, password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(afterCancel.route, .unlock(copy))
        let current = try await b.unlock(copy, password: "Synthetic fixture beta passphrase")
        let plan = try await b.preview()
        XCTAssertEqual(plan.conflicts, 1)
        XCTAssertEqual(plan.changes.map(\.kind), [.conflict])
        try await b.save(note, item: UUID(), parents: [], session: current)
        await expect(.changed) { _ = try await b.restore(plan) }
        _ = try await b.restore(b.preview())
        let repeatPlan = try await b.inspect(updated, password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(repeatPlan.addedRevisions, 0)
        XCTAssertTrue(repeatPlan.changes.isEmpty)
        _ = try await b.restore(repeatPlan)
        let branches = try await b.heads(current).filter { $0.item == item }
        XCTAssertEqual(branches.count, 2)
        XCTAssertTrue(branches.contains { $0.value == nil })
        try await b.save(edit, item: item, parents: Set(branches.map(\.id)), session: current)
        let resolved = try await b.heads(current).filter { $0.item == item }
        XCTAssertEqual(resolved.count, 1)
        _ = try await c.create(name: "工作", password: "Synthetic fixture local passphrase")
        let foreign = try await c.inspect(base, password: "Synthetic fixture backup passphrase")
        XCTAssertEqual(foreign.route, .independent)
        await expect(.duplicate) { _ = try await c.restore(foreign, alias: "工作", newPassword: "Synthetic fixture p passphrase") }
        let independent = try await c.restore(foreign, alias: "归档", newPassword: "Synthetic fixture p passphrase")
        XCTAssertNotEqual(independent.id, box.id)
        XCTAssertEqual(independent.name, "归档")
    }
}

extension VaultStoreTests {
    func testCancelledMergePreservesTargetPreviewAndCanRetry() async throws {
        let source = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let target = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let password = "mock source master passphrase"
        let backupPassword = "mock archive passphrase"
        let session = try await source.createAndUnlock(name: "mock", password: password)
        let original = try await source.export(session, password: backupPassword, authorization: .masterPassword(password))
        let initial = try await target.inspect(original, password: backupPassword)
        let box = try await target.restore(initial, newPassword: password)
        let local = try await target.unlock(box, password: password)
        try await source.save(note, item: UUID(), parents: [], session: session)
        let updated = try await source.export(session, password: backupPassword, authorization: .masterPassword(password))
        let preview = try await target.inspect(updated, password: backupPassword)
        XCTAssertEqual(preview.route, .merge(box))
        let cancelled = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await target.restore(preview)
        }
        do { _ = try await cancelled.value; XCTFail("Cancelled merge committed") }
        catch is CancellationError {}
        let beforeRetry = try await target.heads(local)
        XCTAssertTrue(beforeRetry.isEmpty)
        let retry = try await target.recheckRestore(preview)
        XCTAssertEqual(retry, preview)
        _ = try await target.restore(retry)
        let restored = try await target.heads(local)
        XCTAssertEqual(restored.compactMap(\.value), [note])
    }
}

extension VaultStoreTests {
    func testCancellationAfterFirstMergeWriteRollsBackSQLiteAndRetries() async throws {
        let box = Box(id: UUID(), name: "mock")
        var history = History()
        for _ in 0..<2 {
            try history.insert(Revision(id: UUID(), item: UUID(), parents: [], value: note))
        }
        let archive = PendingRestore(box: box, exportedAt: nil, history: history, sourceKey: nil)
        let plan = try archive.plan(.merge(box))
        let root = try directory()
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let db = try Database(root.appendingPathComponent("mock.sqlite"), create: true)
        try db.put("original", Data([1]))
        let cancelled = Task {
            try db.transaction {
                try plan.applyMerge { revision in
                    try db.put(revision.id.uuidString, Data([2]))
                    withUnsafeCurrentTask { $0?.cancel() }
                }
            }
        }
        do { _ = try await cancelled.value; XCTFail("Partial merge committed") }
        catch is CancellationError {}
        XCTAssertEqual(try db.read("original"), Data([1]))
        for revision in plan.revisions { XCTAssertNil(try db.optional(revision.id.uuidString)) }
        let changed = try db.transaction {
            try plan.applyMerge { try db.put($0.id.uuidString, Data([2])) }
        }
        XCTAssertEqual(changed, Set(plan.preview.changes.map(\.id)))
        XCTAssertEqual(changed.count, 2)
    }
}

extension VaultStoreTests {
    func testCancelledBackupSelectionKeepsCurrentTemporaryUnlock() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let password = "mock vault master passphrase"
        let backup = "mock archive recovery passphrase"
        let session = try await store.createAndUnlock(name: "mock", password: password)
        let data = try await store.export(session, password: backup, authorization: .masterPassword(password))
        await store.lockAll()
        let initial = try await store.inspect(data, password: backup)
        let merge = try await store.unlockForRestore(initial, password: password)
        for selectingCopy in [true, false] {
            let cancelled = Task {
                withUnsafeCurrentTask { $0?.cancel() }
                if selectingCopy { return try await store.previewIndependentCopy(insteadOf: merge) }
                return try await store.inspect(data, password: backup)
            }
            do { _ = try await cancelled.value; XCTFail("Cancelled selection replaced the current preview") }
            catch is CancellationError {}
            let current = try await store.recheckRestore(merge)
            XCTAssertEqual(current, merge)
        }
        let copy = try await store.previewIndependentCopy(insteadOf: merge)
        XCTAssertEqual(copy.route, .independent)
        let reopened = try await store.inspect(data, password: backup)
        XCTAssertEqual(reopened.route, .unlock(session.box))
    }
}

extension VaultStoreTests {
    func testFullDatabaseRollsBackMergeAndPreservesPreviousSnapshot() throws {
        let root = try directory()
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let url = root.appendingPathComponent("mock.sqlite")
        let db = try Database(url, create: true)
        let original = Data("mock-original".utf8)
        try db.put("original", original)
        try db.setLocalBlob("cli_audit", original)

        var history = History()
        for _ in 0..<2 {
            try history.insert(Revision(id: UUID(), item: UUID(), parents: [], value: note))
        }
        let pending = PendingRestore(box: Box(id: UUID(), name: "mock"), exportedAt: nil, history: history, sourceKey: nil)
        let plan = try pending.plan(.merge(pending.box))
        let first = try XCTUnwrap(plan.revisions.first?.id.uuidString)
        let last = try XCTUnwrap(plan.revisions.last?.id.uuidString)
        let large = Data(repeating: 1, count: 256 * 1024)
        var writes = 0
        func merge() throws -> Set<UUID> {
            try db.transaction {
                try plan.applyMerge { revision in
                    let id = revision.id.uuidString
                    try db.put(id, id == first ? original : large)
                    writes += 1
                }
            }
        }
        // SQLite clamps the limit to the current page count. Only the large row needs another page.
        try db.execute("PRAGMA max_page_count = 1")
        XCTAssertThrowsError(try merge()) { XCTAssertEqual(($0 as? CocoaError)?.code, .fileWriteOutOfSpace) }
        XCTAssertEqual(writes, 1)
        XCTAssertThrowsError(try db.setLocalBlob("cli_audit", large)) {
            XCTAssertEqual(($0 as? CocoaError)?.code, .fileWriteOutOfSpace)
        }
        let reopened = try Database(url)
        XCTAssertNil(try reopened.optional(first))
        XCTAssertNil(try reopened.optional(last))
        XCTAssertEqual(try reopened.read("original"), original)
        XCTAssertEqual(try reopened.localBlob("cli_audit"), original)

        try db.execute("PRAGMA max_page_count = 1024")
        XCTAssertEqual(try merge().count, 2)
        XCTAssertEqual(try reopened.read(first), original)
        XCTAssertEqual(try reopened.read(last), large)
        try db.setLocalBlob("cli_audit", large)
        XCTAssertEqual(try reopened.localBlob("cli_audit"), large)
    }
}

extension VaultStoreTests {
    func testParallelBoxesIsolateRevisionsAndStaleSessions() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let password = "mock parallel session passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let bBox = try await store.create(name: "Mock B", password: password)
        let b = try await store.unlock(bBox, password: password)
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "same", secret: "mock A"), item: item, parents: [], session: a)
        try await store.save(Entry(kind: .secret, title: "same", secret: "mock B"), item: item, parents: [], session: b)
        let first = try await store.heads(a)
        let second = try await store.heads(b)
        XCTAssertEqual(first.first?.value?.secret, "mock A")
        XCTAssertEqual(second.first?.value?.secret, "mock B")
        let parent = try XCTUnwrap(first.first?.id)
        await expect(.changed) { try await store.save(nil, item: item, parents: [parent], session: b) }

        let fresh = try await store.unlock(a.box, password: password)
        await store.endSession(a)
        await expect(.locked) { _ = try await store.heads(a) }
        await expect(.locked) { try await store.save(nil, item: item, parents: [parent], session: a) }
        let current = try await store.heads(fresh)
        XCTAssertEqual(current, first)
        await store.endSession(fresh)
        await expect(.locked) { _ = try await store.heads(fresh) }
        let remaining = try await store.heads(b)
        XCTAssertEqual(remaining, second)
    }

    func testParallelBoxesQuarantineDuplicateCatalogIdentities() async throws {
        let directoryKey = SymmetricKey(size: .bits256)
        let store = try VaultStore(directory: directory(), directoryKey: directoryKey)
        let password = "mock ambiguous catalog passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let bBox = try await store.create(name: "Mock B", password: password)
        let b = try await store.unlock(bBox, password: password)
        let duplicate = Box(id: a.box.id, name: "Mock duplicate")
        let external = try VaultStore(directory: directory(), directoryKey: directoryKey)
        try await external.publish(duplicate, password: password, key: .init(size: .bits256), revisions: [])
        let target = await store.url(duplicate.name)
        try FileManager.default.copyItem(at: await external.url(duplicate.name), to: target)

        let scan = try await store.catalog()
        XCTAssertEqual(scan.boxes, [bBox])
        XCTAssertEqual(scan.unreadableFiles.count, 2)
        await expect(.locked) { _ = try await store.heads(a) }
        await expect(.invalid) { _ = try await store.list() }
        for box in [a.box, duplicate] {
            await expect(.invalid) { _ = try await store.unlock(box, password: password) }
        }
        try FileManager.default.removeItem(at: target)
        let fresh = try await store.unlock(a.box, password: password)
        _ = try await store.heads(fresh)
        _ = try await store.heads(b)
    }
}

extension VaultStoreTests {
    func testCreatingAndRecoveringOnlyRetiresTheChosenSession() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let password = "mock multi vault passphrase"
        let backup = "mock multi archive passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let b = try await store.createAndUnlock(name: "Mock B", password: password)
        try await store.save(note, item: UUID(), parents: [], session: b)
        let original = try await store.heads(b)
        let c = try await store.createAndUnlock(name: "Mock C", password: password)
        let archive = try await store.export(a, password: backup, authorization: .masterPassword(password))
        let preview = try await store.inspect(archive, password: backup)
        XCTAssertEqual(preview.route, .merge(a.box))
        await store.lock(c.box)
        let updated = try await store.recheckRestore(preview)
        XCTAssertEqual(updated, preview)
        _ = try await store.restore(updated)
        try await store.changePassword(a, current: password, new: "mock replacement passphrase")
        await store.endSession(a)
        await expect(.locked) { _ = try await store.heads(a) }
        let temporary = try await store.inspect(archive, password: backup)
        let merge = try await store.unlockForRestore(temporary, password: "mock replacement passphrase")
        let copy = try await store.previewIndependentCopy(insteadOf: merge)
        let restored = try await store.restore(copy, alias: "Mock copy", newPassword: password)
        XCTAssertNotEqual(restored.id, a.box.id)
        _ = try await store.list()
        let after = try await store.heads(b)
        XCTAssertEqual(after, original)
        let next = try await store.inspect(archive, password: backup)
        await store.lockAll()
        await expect(.changed) { _ = try await store.recheckRestore(next) }
    }

    func testReplacingIdenticalFileRevokesOnlyItsOwnSession() async throws {
        let store = try VaultStore(directory: directory(), directoryKey: .init(size: .bits256))
        let password = "mock file identity passphrase"
        let a = try await store.createAndUnlock(name: "Mock A", password: password)
        let b = try await store.createAndUnlock(name: "Mock B", password: password)
        let url = await store.url(a.box.name)
        try Data(contentsOf: url).write(to: url, options: .atomic)
        await expect(.locked) { _ = try await store.heads(a) }
        let fresh = try await store.unlock(a.box, password: password)
        try Data(contentsOf: url).write(to: url, options: .atomic)
        _ = try await store.catalog()
        XCTAssertTrue(fresh.isExpired)
        await expect(.locked) { try await store.save(self.note, item: UUID(), parents: [], session: fresh) }
        try await store.save(note, item: UUID(), parents: [], session: b)
        _ = try await store.createAndUnlock(name: "Mock C", password: password, replacing: b)
        await expect(.locked) { _ = try await store.heads(b) }
    }
}
