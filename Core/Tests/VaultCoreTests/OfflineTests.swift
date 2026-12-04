import XCTest
import CryptoKit
@testable import VaultCore

final class OfflineTests: XCTestCase {
    private let label = "部署交接"
    private let note = Entry(kind: .note, title: "部署交接", secret: "SYNTHETIC-NOTE-43")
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
    func testDisablingBiometricsRevokesPendingAuthorization() async throws {
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Authorization", password: "Synthetic fixture authorization passphrase")
        let context = await store.context(for: session.box)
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
        let store = try OfflineStore(directory: directory, directoryKey: directoryKey)
        let session = try await store.createAndUnlock(name: "Device fixture", password: password)
        let box = session.box
        let envelope = DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data([1]), peer: Data([2]), wrapped: Data([3]))
        try await store.saveDeviceEnvelope(envelope, for: box)

        let reopened = try OfflineStore(directory: directory, directoryKey: directoryKey)
        let saved = try await reopened.readDeviceEnvelope(box)
        XCTAssertEqual(saved?.wrapped, envelope.wrapped)
        XCTAssertEqual(saved?.boxID, box.id)
        let active = try await reopened.unlock(box, password: password)
        try await reopened.enableSync(active, account: "fixture")
        let sync = try await reopened.offer(active, account: "fixture")
        XCTAssertTrue(sync.pending.isEmpty)

        let backup = try await reopened.export(active, password: password, authorization: .masterPassword(password))
        let restoredStore = try OfflineStore(directory: self.directory(), directoryKey: .init(size: .bits256))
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
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "合成箱", password: "fixture")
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

        // Model a previously released writer that allowed replacing an SSH key.
        let baseline = try await store.export(session, password: "backup", authorization: .masterPassword("fixture"))
        let old = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let preview = try await old.inspect(baseline, password: "backup")
        let box = try await old.restore(preview, newPassword: "old")
        let local = try await old.unlock(box, password: "old")
        let heads = try await old.heads(local)
        let parent = try XCTUnwrap(heads.first { $0.value?.kind == .ssh })
        let changed = Revision(id: UUID(), item: parent.item, parents: [parent.id], value: replacement)
        let db = try await Database(old.url(box.name))
        try await old.encodeRevision(changed, in: db, box: box, key: old.key(local))
        let archive = try await old.export(local, password: "backup", authorization: .masterPassword("old"))
        await expect(.immutablePrivateKey) { _ = try await store.inspect(archive, password: "backup") }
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
        let source = try OfflineStore(directory: folder, directoryKey: catalog)
        let session = try await source.createAndUnlock(name: " Work ", password: "p1")
        let box = session.box
        await expect(.duplicate) { _ = try await source.create(name: "WORK", password: "p2") }
        let item = UUID()
        try await source.save(note, item: item, parents: [], session: session)
        let file = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)
        XCTAssertFalse(file.lastPathComponent.contains("Work"))
        XCTAssertNil(try Data(contentsOf: file).range(of: Data(note.secret.utf8)))
        let heads = try await source.heads(session)
        let revisionID = try XCTUnwrap(heads.first?.id.uuidString)
        let db = try Database(file)
        let original = try db.read(revisionID)
        try await source.changePassword(session, current: "p1", new: "p3")
        XCTAssertEqual(try db.read(revisionID), original)
        await source.lockAll()
        await expect(.locked) { _ = try await source.heads(session) }
        await expect(.locked) { try await source.save(nil, item: item, parents: [], session: session) }
        let reopened = try OfflineStore(directory: folder, directoryKey: catalog)
        let boxes = try await reopened.list()
        XCTAssertEqual(boxes, [box])
        await expect(.authentication) { _ = try await reopened.unlock(box, password: "p1") }
        let fresh = try await reopened.unlock(box, password: "p3")
        let values = try await reopened.heads(fresh)
        XCTAssertEqual(values.first?.value, note)
        XCTAssertThrowsError(try db.transaction {
            try db.put(revisionID, Data([0]))
            throw VaultError.changed
        })
        XCTAssertEqual(try db.read(revisionID), original)
        let healthy = UUID()
        try await reopened.save(Entry(kind: .note, title: "完整条目", secret: "test"), item: healthy, parents: [], session: fresh)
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
    func testIndependentCopyFromLockedSourceUsesFreshIdentityAndFullHistory() async throws {
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await store.createAndUnlock(name: "Work", password: "original")
        let item = UUID()
        try await store.save(note, item: item, parents: [], session: source)
        let roots = try await store.heads(source)
        let root = try XCTUnwrap(roots.first)
        try await store.save(nil, item: item, parents: [root.id], session: source)
        let originalKey = try await store.key(source)
        let originalHistory = try await store.versions(of: item, session: source)
        let archive = try await store.export(source, password: "archive", authorization: .masterPassword("original"))
        await store.lockAll()
        let locked = try await store.inspect(archive, password: "archive")
        XCTAssertEqual(locked.route, .unlock(source.box))
        let copy = try await store.previewIndependentCopy(insteadOf: locked)
        XCTAssertEqual(copy.route, .independent)
        XCTAssertEqual(copy.addedRevisions, 2)
        await expect(.changed) { _ = try await store.restore(locked) }
        await expect(.copyName) { _ = try await store.restore(copy, alias: " work ", newPassword: "new") }
        _ = try await store.create(name: "Occupied", password: "other")
        await expect(.duplicate) { _ = try await store.restore(copy, alias: "occupied", newPassword: "new") }
        let box = try await store.restore(copy, alias: "Recovered", newPassword: "new")
        XCTAssertNotEqual(box.id, source.box.id)
        let opened = try await store.unlock(box, password: "new")
        let copyKey = try await store.key(opened)
        XCTAssertNotEqual(copyKey, originalKey)
        let copyHistory = try await store.versions(of: item, session: opened)
        XCTAssertEqual(copyHistory.map(\.id), originalHistory.map(\.id))
        XCTAssertEqual(copyHistory.map(\.isDeleted), originalHistory.map(\.isDeleted))
        let replay = try await store.inspect(archive, password: "archive")
        XCTAssertEqual(replay.route, .unlock(source.box))
        let merge = try await store.unlockForRestore(replay, password: "original")
        XCTAssertEqual(merge.route, .merge(source.box))
        _ = try await store.previewIndependentCopy(insteadOf: merge)
        await expect(.changed) { _ = try await store.restore(merge) }
        await store.cancelRestore()
        let afterCancel = try await store.inspect(archive, password: "archive")
        XCTAssertEqual(afterCancel.route, .unlock(source.box))
        let stillOpen = try await store.heads(opened)
        XCTAssertEqual(stillOpen.count, 1)
    }

    func testTagsSurviveBackupAndReplaysFromOlderWriters() async throws {
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "合成标签库", password: "fixture")
        var entry = note
        entry.tags = [" 工程 ", "Release", "release", "", "工程"]
        XCTAssertEqual(entry.tags, ["工程", "Release"])
        XCTAssertTrue(entry.hasTag("RELEASE"))
        entry.isFavorite = true
        try await store.save(entry, item: UUID(), parents: [], session: session)
        let heads = try await store.heads(session)
        let current = try XCTUnwrap(heads.first)
        var olderEntry = entry
        olderEntry.tags = []
        func replay(_ value: Entry) -> Revision {
            Revision(id: current.id, item: current.item, parents: current.parents, value: value, createdAt: current.createdAt)
        }
        let older = replay(olderEntry)
        var graph = History()
        XCTAssertTrue(try graph.insert(older))
        XCTAssertTrue(try graph.insert(current))
        XCTAssertFalse(try graph.insert(older))
        olderEntry.tags = ["另一个分组"]
        XCTAssertThrowsError(try graph.insert(replay(olderEntry)))

        let backup = try await store.export(session, password: "backup", authorization: .masterPassword("fixture"))
        let target = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let plan = try await target.inspect(backup, password: "backup")
        let box = try await target.restore(plan, newPassword: "other")
        let opened = try await target.unlock(box, password: "other")
        let restored = try await target.heads(opened)
        XCTAssertEqual(restored, [current])
        entry.tags = []
        try await target.save(entry, item: current.item, parents: [current.id], session: opened)
        let cleared = try await target.heads(opened)
        XCTAssertEqual(cleared.first?.value?.tags, [])
    }

    func testIndependentCopyAfterLocalAuthenticationDamage() async throws {
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await store.createAndUnlock(name: "Damaged", password: "original")
        try await store.save(note, item: UUID(), parents: [], session: source)
        let revisions = try await store.heads(source)
        let id = try XCTUnwrap(revisions.first?.id.uuidString)
        let archive = try await store.export(source, password: "archive", authorization: .masterPassword("original"))
        let db = try await Database(store.url(source.box.name))
        let damaged = Data([0x42])
        try db.put(id, damaged)
        await expect(.authentication) { _ = try await store.inspect(archive, password: "archive") }
        await expect(.authentication) { _ = try await store.inspect(archive, password: "wrong", asCopy: true) }
        await expect(.changed) { _ = try await store.preview() }
        await store.lockAll()
        let locked = try await store.inspect(archive, password: "archive")
        await expect(.authentication) { _ = try await store.unlockForRestore(locked, password: "original") }
        let afterFailure = try await store.preview()
        XCTAssertEqual(afterFailure.route, .unlock(source.box))
        let plan = try await store.inspect(archive, password: "archive", asCopy: true)
        let copy = try await store.restore(plan, alias: "Recovered", newPassword: "new")
        XCTAssertEqual(try db.read(id), damaged)
        let session = try await store.unlock(copy, password: "new")
        let recovered = try await store.heads(session)
        XCTAssertEqual(recovered, revisions)
    }

    func testFreshExportAuthorizationAndLegacyArchive() async throws {
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "fixture", password: "master")
        var entry = note
        entry.isFavorite = true
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        let original = try await store.heads(session)
        await expect(.authentication) { _ = try await store.export(session, password: "backup", authorization: .masterPassword("backup")) }
        let snapshot = try await store.export(session, password: "backup", authorization: .masterPassword("master"))
        let envelope = try JSONDecoder().decode(Envelope.self, from: snapshot)
        let clear = try envelope.open(password: "backup", domain: "zvbackup/1")
        var archive = try XCTUnwrap(JSONSerialization.jsonObject(with: clear) as? [String:Any])
        var revisions = try XCTUnwrap(archive["revisions"] as? [[String:Any]])
        var oldEntry = try XCTUnwrap(revisions[0]["value"] as? [String:Any])
        XCTAssertEqual(oldEntry.removeValue(forKey: "favorite") as? Bool, true)
        revisions[0]["value"] = oldEntry
        revisions[0].removeValue(forKey: "createdAt")
        archive["revisions"] = revisions
        archive.removeValue(forKey: "exportedAt")
        let legacy = try Envelope(JSONSerialization.data(withJSONObject: archive), password: "backup", domain: "zvbackup/1")
        let newDevice = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let preview = try await newDevice.inspect(JSONEncoder().encode(legacy), password: "backup")
        XCTAssertNil(preview.exportedAt)
        let box = try await newDevice.restore(preview, newPassword: "new")
        let local = try await newDevice.unlock(box, password: "new")
        let heads = try await newDevice.heads(local)
        XCTAssertEqual(heads.first?.value, note)
        XCTAssertNil(heads.first?.createdAt)
        let extra = UUID()
        try await newDevice.save(note, item: extra, parents: [], session: local)
        let returned = try await newDevice.export(local, password: "backup", authorization: .masterPassword("new"))
        let merge = try await store.inspect(returned, password: "backup")
        XCTAssertEqual(merge.changes.map(\.id), [extra])
        XCTAssertEqual(merge.enrichedRevisions, 0)
        _ = try await store.restore(merge)
        let merged = try await store.heads(session)
        XCTAssertEqual(merged.filter { $0.item == item }, original)
        XCTAssertEqual(merged.filter { $0.item == extra }.first?.value, note)

        let enrichment = try await newDevice.inspect(snapshot, password: "backup")
        XCTAssertEqual(enrichment.addedRevisions, 0)
        XCTAssertEqual(enrichment.enrichedRevisions, 1)
        XCTAssertTrue(enrichment.hasChanges)
        _ = try await newDevice.restore(enrichment)
        let enriched = try await newDevice.heads(local)
        XCTAssertEqual(enriched.filter { $0.item == item }, original)
        let replay = try await newDevice.inspect(snapshot, password: "backup")
        XCTAssertFalse(replay.hasChanges)
        await store.lockAll()
        await expect(.locked) { _ = try await store.export(session, password: "backup", authorization: .masterPassword("master")) }
    }
    func testResolvedConcurrentDeletionsKeepOriginalTitle() async throws {
        let a = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let b = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await a.createAndUnlock(name: "History", password: "pw")
        let item = UUID()
        try await a.save(note, item: item, parents: [], session: source)
        let root = try await a.heads(source)
        let base = try await a.export(source, password: "backup", authorization: .masterPassword("pw"))
        let initial = try await b.inspect(base, password: "backup")
        let targetBox = try await b.restore(initial, newPassword: "pw")
        let target = try await b.unlock(targetBox, password: "pw")
        let parents = Set(root.map(\.id))
        try await a.save(nil, item: item, parents: parents, session: source)
        try await b.save(nil, item: item, parents: parents, session: target)
        let branch = try await b.export(target, password: "backup", authorization: .masterPassword("pw"))
        let merge = try await a.inspect(branch, password: "backup")
        _ = try await a.restore(merge)
        let tips = try await a.heads(source)
        XCTAssertEqual(tips.count, 2)
        try await a.save(nil, item: item, parents: Set(tips.map(\.id)), session: source)
        let contents = try await a.contents(source)
        XCTAssertEqual(contents.deletedTitles[item], note.title)
        let versions = try await a.versions(of: item, session: source)
        XCTAssertEqual(versions.filter(\.isDeleted).map(\.title), Array(repeating: note.title, count: 3))
        let resolved = try await a.export(source, password: "backup", authorization: .masterPassword("pw"))
        let preview = try await b.inspect(resolved, password: "backup")
        XCTAssertEqual(preview.changes.map(\.title), [note.title])
        XCTAssertEqual(preview.changes.map(\.kind), [.deleted])
    }
    func testVersionHistoryRecoversDeletionAndRejectsStaleSelection() async throws {
        let store = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let s = try await store.createAndUnlock(name: "History", password: "test")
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

    #if os(macOS)
    func testMergeWriteFailurePreservesTargetAndAllowsRetry() async throws {
        let a = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let b = try OfflineStore(directory: directory(), directoryKey: .init(size: .bits256))
        let source = try await a.createAndUnlock(name: "Retry", password: "pw")
        let empty = try await a.export(source, password: "b", authorization: .masterPassword("pw"))
        let initial = try await b.inspect(empty, password: "b")
        let box = try await b.restore(initial, newPassword: "other")
        let target = try await b.unlock(box, password: "other")
        for _ in 0..<2 { try await a.save(note, item: UUID(), parents: [], session: source) }
        let archive = try await a.export(source, password: "b", authorization: .masterPassword("pw"))
        let before = try await b.inspect(archive, password: "b")
        let db = await b.url(box.name)
        func sql(_ statement: String) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/sqlite3"); p.arguments = [db.path, statement]
            try p.run(); p.waitUntilExit()
            XCTAssertEqual(p.terminationStatus, 0)
        }
        try sql("""
            CREATE TRIGGER partial_write BEFORE INSERT ON objects
            WHEN length(NEW.id) = 36 AND (SELECT count(*) FROM objects WHERE length(id) = 36) = 1
            BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;
            """)
        await expect(.io) { _ = try await b.restore(before) }
        let after = try await b.heads(target)
        XCTAssertTrue(after.isEmpty)
        let retry = try await b.preview()
        XCTAssertEqual(retry, before)
        try sql("DROP TRIGGER partial_write")
        _ = try await b.restore(retry)
        let restored = try await b.heads(target)
        XCTAssertEqual(restored.count, 2)
    }
    #endif

    func testBackupBranchesAndAtomicPreview() async throws {
        let devices = try (0..<3).map { _ in try OfflineStore(directory: directory(), directoryKey: SymmetricKey(size: .bits256)) }
        let a = devices[0], b = devices[1], c = devices[2]
        let box = try await a.create(name: "工作", password: "alpha")
        let sa = try await a.unlock(box, password: "alpha")
        let item = UUID()
        try await a.save(note, item: item, parents: [], session: sa)
        let heads = try await a.heads(sa)
        let parent = try XCTUnwrap(heads.first?.id)
        let base = try await a.export(sa, password: "backup", authorization: .masterPassword("alpha"))
        XCTAssertNil(base.range(of: Data(label.utf8)))
        await expect(.authentication) { _ = try await b.inspect(base, password: "wrong") }
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: base) as? [String: Any])
        encoded["version"] = 999
        let unknown = try JSONSerialization.data(withJSONObject: encoded)
        await expect(.version) { _ = try await b.inspect(unknown, password: "backup") }
        encoded["version"] = 1
        var sealed = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(encoded["sealed"] as? String)))
        sealed[sealed.startIndex] ^= 1
        encoded["sealed"] = sealed.base64EncodedString()
        let corrupt = try JSONSerialization.data(withJSONObject: encoded)
        await expect(.authentication) { _ = try await b.inspect(corrupt, password: "backup") }
        let untouched = try await b.list()
        XCTAssertTrue(untouched.isEmpty)
        let media = try directory()
        try FileManager.default.createDirectory(at: media, withIntermediateDirectories: true)
        let originalFile = media.appendingPathComponent("工作.zvbackup")
        let renamed = media.appendingPathComponent("renamed.zvbackup")
        try base.write(to: originalFile, options: .atomic)
        try FileManager.default.moveItem(at: originalFile, to: renamed)
        let first = try await b.inspect(Data(contentsOf: renamed), password: "backup")
        XCTAssertEqual(first.route, .new)
        XCTAssertNotNil(first.exportedAt)
        XCTAssertEqual(first.sourceID, box.id)
        XCTAssertEqual(first.changes.map(\.title), [label])
        XCTAssertEqual(first.changes.map(\.kind), [.added])
        let copy = try await b.restore(first, newPassword: "beta")
        XCTAssertEqual(copy, box)
        let sb = try await b.unlock(copy, password: "beta")
        try await b.save(nil, item: item, parents: [parent], session: sb)
        let edit = Entry(kind: .note, title: label, secret: "other")
        try await a.save(edit, item: item, parents: [parent], session: sa)
        let updated = try await a.export(sa, password: "backup", authorization: .masterPassword("alpha"))
        await b.lockAll()
        let blocked = try await b.inspect(updated, password: "backup")
        XCTAssertEqual(blocked.route, .unlock(copy))
        XCTAssertTrue(blocked.changes.isEmpty)
        await expect(.locked) { _ = try await b.restore(blocked) }
        _ = try await b.unlockForRestore(blocked, password: "beta")
        await b.cancelRestore()
        let afterCancel = try await b.inspect(updated, password: "backup")
        XCTAssertEqual(afterCancel.route, .unlock(copy))
        let current = try await b.unlock(copy, password: "beta")
        let plan = try await b.preview()
        XCTAssertEqual(plan.conflicts, 1)
        XCTAssertEqual(plan.changes.map(\.kind), [.conflict])
        try await b.save(note, item: UUID(), parents: [], session: current)
        await expect(.changed) { _ = try await b.restore(plan) }
        _ = try await b.restore(b.preview())
        let repeatPlan = try await b.inspect(updated, password: "backup")
        XCTAssertEqual(repeatPlan.addedRevisions, 0)
        XCTAssertTrue(repeatPlan.changes.isEmpty)
        _ = try await b.restore(repeatPlan)
        let branches = try await b.heads(current).filter { $0.item == item }
        XCTAssertEqual(branches.count, 2)
        XCTAssertTrue(branches.contains { $0.value == nil })
        try await b.save(edit, item: item, parents: Set(branches.map(\.id)), session: current)
        let resolved = try await b.heads(current).filter { $0.item == item }
        XCTAssertEqual(resolved.count, 1)
        _ = try await c.create(name: "工作", password: "local")
        let foreign = try await c.inspect(base, password: "backup")
        XCTAssertEqual(foreign.route, .independent)
        await expect(.duplicate) { _ = try await c.restore(foreign, alias: "工作", newPassword: "p") }
        let independent = try await c.restore(foreign, alias: "归档", newPassword: "p")
        XCTAssertNotEqual(independent.id, box.id)
        XCTAssertEqual(independent.name, "归档")
    }
}
