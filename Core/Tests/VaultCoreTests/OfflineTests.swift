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
        try await reopened.save(Entry(kind: .note, title: "完整条目", secret: "test"), item: UUID(), parents: [], session: fresh)
        var damaged = original; damaged[damaged.startIndex] ^= 1
        try db.put(revisionID, damaged)
        await expect(.authentication) { _ = try await reopened.heads(fresh) }
        let partial = try await reopened.contents(fresh)
        XCTAssertEqual(partial.unreadableRevisions, 1)
        XCTAssertEqual(partial.heads.compactMap(\.value).map(\.title), ["完整条目"])
    }
    func testBackupBranchesAndAtomicPreview() async throws {
        let devices = try (0..<3).map { _ in try OfflineStore(directory: directory(), directoryKey: SymmetricKey(size: .bits256)) }
        let a = devices[0], b = devices[1], c = devices[2]
        let box = try await a.create(name: "工作", password: "alpha")
        let sa = try await a.unlock(box, password: "alpha")
        let item = UUID()
        try await a.save(note, item: item, parents: [], session: sa)
        let heads = try await a.heads(sa)
        let parent = try XCTUnwrap(heads.first?.id)
        let base = try await a.export(sa, password: "backup")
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
        let copy = try await b.restore(first, newPassword: "beta")
        XCTAssertEqual(copy, box)
        let sb = try await b.unlock(copy, password: "beta")
        try await b.save(nil, item: item, parents: [parent], session: sb)
        let edit = Entry(kind: .note, title: label, secret: "other")
        try await a.save(edit, item: item, parents: [parent], session: sa)
        let updated = try await a.export(sa, password: "backup")
        await b.lockAll()
        let blocked = try await b.inspect(updated, password: "backup")
        XCTAssertEqual(blocked.route, .unlock(copy))
        await expect(.locked) { _ = try await b.restore(blocked) }
        _ = try await b.unlockForRestore(blocked, password: "beta")
        await b.cancelRestore()
        let afterCancel = try await b.inspect(updated, password: "backup")
        XCTAssertEqual(afterCancel.route, .unlock(copy))
        let current = try await b.unlock(copy, password: "beta")
        let plan = try await b.preview()
        XCTAssertEqual(plan.conflicts, 1)
        try await b.save(note, item: UUID(), parents: [], session: current)
        await expect(.changed) { _ = try await b.restore(plan) }
        _ = try await b.restore(b.preview())
        let repeatPlan = try await b.inspect(updated, password: "backup")
        XCTAssertEqual(repeatPlan.addedRevisions, 0)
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
