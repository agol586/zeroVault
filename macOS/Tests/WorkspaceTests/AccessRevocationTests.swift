import CryptoKit
import os
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class AccessRevocationTests: XCTestCase {
    func testPauseConfirmationRejectsSameCountReplacementInAnotherVault() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "mock access passphrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "mock access passphrase")
        func connect(_ active: Session) async throws -> MCPPairing {
            let host = CLIHost(session: { active }, unlock: { _ in throw VaultError.locked }, approve: { _ in .pairStatus })
            let lease = RunRequest(vault: active.box.name, cwd: "/tmp/mock", op: "lease", source: "mcp",
                                   lease: UUID().uuidString, project: MCPProject(directoryID: "123", services: [], keys: ["deploy"]))
            return try await store.pairMCP(lease, pid: 42, host: host)
        }
        let first = try await connect(a)
        let old = try await connect(b)
        let before = try await store.mcpPauseScope(a)
        XCTAssertEqual(before.connectionCount, 2)
        try await store.revokeMCP(old.id, session: b)
        let fresh = try await connect(b)
        let stale = try await store.pauseConfirmed(before, session: a)
        XCTAssertFalse(stale)
        let statusA = try await store.mcpStatus(a)
        let statusB = try await store.mcpStatus(b)
        XCTAssertEqual(statusA.connections, [first.info])
        XCTAssertEqual(statusB.connections, [fresh.info])
        let after = try await store.mcpPauseScope(a)
        XCTAssertEqual(before.connectionCount, after.connectionCount)
        XCTAssertNotEqual(before, after)
        let paused = try await store.pauseConfirmed(after, session: a)
        XCTAssertTrue(paused)
        for session in [a,b] {
            let status = try await store.mcpStatus(session)
            XCTAssertTrue(status.paused)
            XCTAssertTrue(status.connections.isEmpty)
        }
    }

    func testSingleAndBulkConfirmationCanRetryAfterPartialRuleFailure() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let key = OSAllocatedUnfairLock(initialState: SymmetricKey(size: .bits256))
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in true },
            unwrap: { _, _, _, _ in key.withLock { $0 } }, supportsEnvelope: { _, _ in true })
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256), deviceUnlock: device)
        let session = try await store.createAndUnlock(name: "Mock A", password: "mock access passphrase")
        let activeKey = try await store.key(session)
        key.withLock { $0 = activeKey }
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        try await store.save(Entry(kind: .environment, title: "dev", secret: "TOKEN=mock-value"),
                             item: UUID(), parents: [], session: session)
        let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked },
                           approve: { $0.cwd == "/tmp/mock" ? .always : .session })
        for path in ["/tmp/mock", "/tmp/another"] {
            let request = RunRequest(vault: session.box.name, set: "dev", argv: ["/usr/bin/git", "--version"],
                                     cwd: path, directoryID: String(repeating: "a", count: 32), vars: ["TOKEN"])
            _ = try await store.releaseEnvironment(request, host: host)
        }
        var access = AccessState()
        access.updateGrants(try await store.grantSnapshot(session))
        access.mcp = try await store.mcpStatus(session)
        let temporary = try XCTUnwrap(access.currentGrants.first { $0.expires != nil })
        let scope = access.scope()
        let url = await store.url(session.box.name)
        try Database(url).execute("""
            CREATE TRIGGER mock_fail BEFORE INSERT ON cli_rules BEGIN
                SELECT RAISE(ABORT, 'mock rule failure');
            END;
            """)
        let model = makeWorkspace()
        do {
            _ = try await model.revokeBoxAccess(scope, session: session, store: store)
            XCTFail("Expected partial revocation")
        } catch AccessRevocationError.ruleRemovalFailed {}
        let stale = try await store.revokeConfirmed(temporary, session: session)
        XCTAssertFalse(stale)
        access.updateGrants(try await store.grantSnapshot(session))
        XCTAssertEqual(access.currentGrants.count, 1)
        XCTAssertNil(access.currentGrants.first?.expires)
        try Database(url).execute("DROP TRIGGER mock_fail")
        let retry = try await model.revokeBoxAccess(access.scope(), session: session, store: store)
        XCTAssertTrue(retry)
        let remaining = try await store.activeGrants(session)
        XCTAssertTrue(remaining.isEmpty)
    }
}
