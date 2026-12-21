import CryptoKit
import XCTest
@testable import VaultCore

final class MCPPairIsolationTests: XCTestCase {
    private func host(_ sessions: [Session]) -> CLIHost {
        var host = CLIHost(session: { XCTFail("Unexpected UI selection lookup"); return nil },
                           unlock: { _ in XCTFail("Unexpected unlock"); throw VaultError.locked },
                           approve: { _ in .pairStatus })
        let generation = UUID()
        host.resolve = { box in (sessions.first { $0.box == box }, generation) }
        return host
    }

    private func lease(_ session: Session, name: String) -> RunRequest {
        let project = MCPProject(directoryID: name, services: [], keys: [],
                                 credentials: ["shared": ["TOKEN"], name: ["TOKEN"]])
        return RunRequest(vault: session.box.name, cwd: "/private/tmp/" + name, op: "lease",
                          source: "mcp", lease: UUID().uuidString, project: project)
    }

    private func describe(_ pair: MCPPairing, vault: String? = nil) -> RunRequest {
        RunRequest(vault: vault ?? pair.session.box.name, cwd: pair.info.directory, op: "describe",
                   source: "mcp", lease: pair.lease.uuidString, project: pair.info.project)
    }

    private func assertRetired(_ pair: MCPPairing, in store: VaultStore) async throws {
        do {
            _ = try await store.pairedMCP(describe(pair), pid: pair.info.pid)
            XCTFail("Retired lease accepted")
        } catch CLIError.refused {}
    }

    func testTwoProjectsListOnlyPairedMetadataAndLockIndependently() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "mock passphrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "mock passphrase")
        let shared = UUID()
        for (session, project) in [(a, "alpha"), (b, "beta")] {
            for title in ["shared", project, "hidden"] {
                let entry = Entry(kind: .environment, title: title, secret: "TOKEN=mock-\(project)\nPRIVATE=mock-secret")
                try await store.save(entry, item: title == "shared" ? shared : UUID(), parents: [], session: session)
            }
        }
        let client = host([a, b])
        let first = lease(a, name: "alpha"), second = lease(b, name: "beta")
        async let firstPair = store.pairMCP(first, pid: 42, host: client)
        async let secondPair = store.pairMCP(second, pid: 42, host: client)
        let (left, right) = try await (firstPair, secondPair)
        let mixed = MCPPairing(info: left.info, session: b, lease: left.lease, deadline: left.deadline)
        let accepted = await store.isActiveMCP(mixed)
        XCTAssertFalse(accepted, "Pairing identity from A accepted in session B")
        for (connection, name) in [(left, "alpha"), (right, "beta")] {
            let pair = try await store.pairedMCP(describe(connection), pid: 42)
            let session = pair.session
            let caps = try await store.describeCapabilities(vault: session.box.name, set: nil, source: "mcp",
                                                            cwd: pair.info.directory, connection: pair, host: client)
            XCTAssertEqual(caps.sets.map(\.name), [name, "shared"])
            XCTAssertTrue(caps.sets.allSatisfy { $0.variables.isEmpty })
            XCTAssertTrue(caps.services.isEmpty && caps.sshKeys.isEmpty)
            let status = try await store.mcpStatus(session)
            XCTAssertEqual(status.connections, [pair.info])
            let audit = try await store.cliAudit(session)
            XCTAssertEqual(audit.map { $0.trace?.connectionID }, [pair.id, pair.id])
        }
        try await store.revokeMCP(right.id, session: a)
        await store.lock(a.box)
        _ = try await store.unlock(a.box, password: "mock passphrase")
        try await assertRetired(left, in: store)
        let active = try await store.pairedMCP(describe(right), pid: 42)
        XCTAssertEqual(active, right)
        try await store.revokeMCP(right.id, session: b)
        try await assertRetired(right, in: store)
    }

    func testScopeChangesDisconnectAndPauseRequireFreshPairing() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "mock passphrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "mock passphrase")
        let client = host([a, b])
        let first = lease(a, name: "alpha"), second = lease(b, name: "beta")
        let right = try await store.pairMCP(second, pid: 42, host: client)
        for target in [b.box.name, ""] {
            let left = try await store.pairMCP(first, pid: 42, host: client)
            do {
                _ = try await store.pairedMCP(describe(left, vault: target), pid: 42)
                XCTFail("Changed target accepted")
            } catch CLIError.refused {}
            try await assertRetired(left, in: store)
        }
        let disconnected = try await store.pairMCP(first, pid: 42, host: client)
        await store.endCLILease(disconnected)
        try await assertRetired(disconnected, in: store)
        let left = try await store.pairMCP(first, pid: 42, host: client)
        await store.endCLILease(disconnected)
        let current = try await store.pairedMCP(describe(left), pid: 42)
        XCTAssertEqual(current, left)
        try await store.setAgentsPaused(true, session: a)
        await store.stopDeveloperAccess()
        for request in [first, second] {
            do {
                _ = try await store.pairMCP(request, pid: 42, host: client)
                XCTFail("Restart bypassed global pause")
            } catch CLIError.refused {}
        }
        try await store.setAgentsPaused(false, session: b)
        for pair in [left, right] {
            try await assertRetired(pair, in: store)
            let audit = try await store.cliAudit(pair.session)
            XCTAssertTrue(audit.contains { $0.result == .paused && $0.trace?.connectionID == pair.id })
        }
        let replacement = try await store.pairMCP(second, pid: 42, host: client)
        XCTAssertNotEqual(replacement.id, right.id)
    }
}
