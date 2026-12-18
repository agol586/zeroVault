#if os(macOS)
import CryptoKit
import Darwin
import XCTest
@testable import VaultCore

private let interruptedExit: Int32 = 86

final class BackupInterruptionTests: XCTestCase {
    private let password = "Mock backup interruption passphrase"
    private let directoryKey = SymmetricKey(data: Data(repeating: 42, count: 32))

    func testInterruptedMergeRecoversAndRetries() async throws {
        let marker = "ZV_MOCK_INTERRUPTED_MERGE"
        let environment = ProcessInfo.processInfo.environment
        let id = try environment[marker].map { try XCTUnwrap(UUID(uuidString: $0)) } ?? UUID()
        let files = FileManager.default
        let root = files.temporaryDirectory.appendingPathComponent(id.uuidString)
        let target = root.appendingPathComponent("target")
        let backup = root.appendingPathComponent("mock.zvbackup")
        if environment[marker] != nil {
            let store = try VaultStore(directory: target, directoryKey: directoryKey)
            let archive = try BackupArchive.open(Data(contentsOf: backup), password: password, asCopy: false)
            let session = try await store.unlock(archive.box, password: password)
            try await store.interruptMerge(archive, session: session)
            return XCTFail("Expected the writer to exit during the merge")
        }

        try files.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: root) }
        let source = try VaultStore(directory: root.appendingPathComponent("source"), directoryKey: directoryKey)
        let session = try await source.createAndUnlock(name: "Mock", password: password)
        try await source.save(Entry(kind: .secret, title: "Original", secret: "mock"),
                              item: UUID(), parents: [], session: session)
        let original = try await source.heads(session)
        let store = try VaultStore(directory: target, directoryKey: directoryKey)
        let database = await store.url(session.box.name)
        try files.copyItem(at: await source.url(session.box.name), to: database)
        func databaseSize() throws -> UInt64 {
            let attributes = try files.attributesOfItem(atPath: database.path)
            return try XCTUnwrap(attributes[.size] as? NSNumber).uint64Value
        }
        let size = try databaseSize()
        for title in ["First", "Second"] {
            let note = Entry(kind: .secret, title: title, secret: String(repeating: "mock", count: 1024 * 1024))
            try await source.save(note, item: UUID(), parents: [], session: session)
        }
        let data = try await source.export(session, password: password, authorization: .masterPassword(password))
        try data.write(to: backup, options: .atomic)

        let writer = Process()
        writer.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        writer.arguments = ["xctest", "-XCTest", "VaultCoreTests.BackupInterruptionTests/testInterruptedMergeRecoversAndRetries",
                            Bundle(for: Self.self).bundlePath]
        writer.environment = [marker: id.uuidString, "TMPDIR": files.temporaryDirectory.path]
        writer.standardOutput = FileHandle.nullDevice
        writer.standardError = FileHandle.nullDevice
        try writer.run()
        writer.waitUntilExit()
        guard writer.terminationReason == .exit, writer.terminationStatus == interruptedExit else {
            return XCTFail("Unexpected writer exit \(writer.terminationStatus)")
        }
        XCTAssertTrue(files.fileExists(atPath: database.path + "-journal"))
        XCTAssertGreaterThan(try databaseSize(), size)
        let reopened = try await store.unlock(session.box, password: password)
        let recovered = try await store.heads(reopened)
        XCTAssertEqual(recovered, original)
        XCTAssertEqual(try databaseSize(), size)
        let intact = try Data(contentsOf: backup)
        XCTAssertEqual(intact, data)
        let preview = try await store.inspect(intact, password: password)
        XCTAssertEqual(preview.addedRevisions, 2)
        _ = try await store.restore(preview)
        let expected = try await source.heads(session)
        let restored = try await store.heads(reopened)
        XCTAssertTrue(restored.count == expected.count && expected.allSatisfy(restored.contains))
    }
}

private extension VaultStore {
    func interruptMerge(_ archive: PendingRestore, session: Session) throws {
        let box = session.box
        let key = try key(session)
        let db = try Database(url(box.name))
        // Force a spill even when the system SQLite defaults to a large page cache.
        try db.execute("PRAGMA cache_size = 1; PRAGMA cache_spill = 1")
        try db.transaction {
            let plan = try archive.plan(.merge(box), local: history(db, box, key))
            _ = try plan.applyMerge { revision in
                try encodeRevision(revision, in: db, box: box, key: key)
                Darwin._exit(interruptedExit) // Skip SQLite close and Swift rollback in the isolated writer.
            }
        }
    }
}
#endif
