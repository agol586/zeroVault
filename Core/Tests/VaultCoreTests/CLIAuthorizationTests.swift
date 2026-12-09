import XCTest
import CryptoKit
@testable import VaultCore

final class CLIAuthorizationTests: XCTestCase {
    private final class Script: @unchecked Sendable {
        private let lock = NSLock()
        private var decisions: [CLIApprovalDecision]
        private(set) var approvals: [CLIApprovalRequest] = []
        private(set) var unlocks = 0
        var current: Session?
        var onApprove: (@Sendable () async throws -> Void)?
        var relock: (@Sendable () async throws -> Session)?

        init(_ decisions: [CLIApprovalDecision], current: Session?) { self.decisions = decisions; self.current = current }

        var host: CLIHost {
            CLIHost(session: { [self] in lock.withLock { current } },
                    unlock: { [self] _ in
                        lock.withLock { unlocks += 1 }
                        guard let relock else { throw VaultError.locked }
                        let session = try await relock()
                        lock.withLock { current = session }
                        return session
                    },
                    approve: { [self] request in
                        lock.withLock { approvals.append(request) }
                        try await onApprove?()
                        return lock.withLock { decisions.isEmpty ? .deny : decisions.removeFirst() }
                    })
        }
        func push(_ more: CLIApprovalDecision...) { lock.withLock { decisions += more } }
    }

    private struct Fixture {
        let root: URL
        let store: VaultStore
        let session: Session
        let item: UUID
        let password: String
        let prompts: Prompts
    }
    private final class Prompts: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        var value: Int { lock.withLock { count } }
        func bump() { lock.withLock { count += 1 } }
    }

    private func fixture(tags: [String] = []) async throws -> Fixture {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let vek = ProtectedVEK()
        let prompts = Prompts()
        let operations = DeviceUnlockOperations(evaluate: { _, _, _ in prompts.bump(); return true },
                                                wrap: { box, _, _, _, _ in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        }, unwrap: { _, _, _, _ in vek.value })
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256), deviceUnlock: operations)
        let password = "Synthetic fixture CLI passphrase"
        let session = try await store.createAndUnlock(name: "合成箱", password: password)
        vek.value = try await store.key(session)
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(), peer: Data(), wrapped: Data()),
                                           for: session.box)
        var entry = Entry(kind: .environment, title: "dev", secret: "API_TOKEN=synthetic-token-a\nDB_PASSWORD=synthetic-token-b\n")
        entry.tags = tags
        let item = UUID()
        try await store.save(entry, item: item, parents: [], session: session)
        return Fixture(root: root, store: store, session: session, item: item, password: password, prompts: prompts)
    }

    private final class ProtectedVEK: @unchecked Sendable {
        var value = SymmetricKey(size: .bits256)
    }

    private func request(vars: [String]? = ["API_TOKEN"], cwd: String = "/private/tmp/project") -> RunRequest {
        RunRequest(vault: "合成箱", set: "dev", argv: ["/usr/bin/env", "--secret-flag=synthetic-arg"], cwd: cwd, vars: vars)
    }

    func testSubsetReleaseOnceAuditsWithoutSecrets() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .once], current: f.session)
        let first = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(first, ["API_TOKEN": "synthetic-token-a"])
        _ = try await f.store.releaseEnvironment(request(vars: nil), host: script.host)
        XCTAssertEqual(script.approvals.count, 2, "Once must prompt every time")
        XCTAssertEqual(script.approvals[0].variables, ["API_TOKEN"])
        XCTAssertEqual(script.approvals[1].variables, ["API_TOKEN", "DB_PASSWORD"])

        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.map(\.result), [.released, .released])
        XCTAssertEqual(events.map(\.tier), [.once, .once])
        XCTAssertEqual(events[1].variables, ["API_TOKEN"])
        XCTAssertEqual(events[1].argv0, "/usr/bin/env")
        XCTAssertEqual(events[1].cwd, "/private/tmp/project")
        XCTAssertEqual(events[1].box, f.session.box.id)
        XCTAssertEqual(events[1].item, f.item)
        let log = String(decoding: try JSONEncoder().encode(events), as: UTF8.self)
        XCTAssertFalse(log.contains("synthetic-token") || log.contains("synthetic-arg"))

        do {
            _ = try await f.store.releaseEnvironment(request(vars: ["MISSING"]), host: script.host)
            XCTFail("Released a variable outside the set")
        } catch AssetError.environment {}
    }

    func testSessionGrantIsBoundToDirectoryVariablesAndLock() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 1)
        let v1 = try await f.store.cliAudit(f.session)
        XCTAssertEqual(v1.map(\.tier), [.session, .session])

        script.push(.once, .once)
        _ = try await f.store.releaseEnvironment(request(cwd: "/private/tmp/other"), host: script.host)
        _ = try await f.store.releaseEnvironment(request(vars: ["API_TOKEN", "DB_PASSWORD"]), host: script.host)
        XCTAssertEqual(script.approvals.count, 3)

        await f.store.lockAll()
        let reopened = try await f.store.unlock(f.session.box, password: f.password)
        script.current = reopened
        script.push(.once)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 4, "A locked box must deactivate the session grant")
    }

    func testAlwaysRuleIsStrictRevocableAndNeedsUnlockedBox() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let rules = try await f.store.cliRules(f.session)
        let rule = try XCTUnwrap(rules.first)
        XCTAssertEqual(rule.cwd, "/private/tmp/project")
        XCTAssertEqual(rule.variables, ["API_TOKEN"])
        XCTAssertTrue(rule.interpreter, "env is an interpreter-like launcher")

        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 1)
        let v2 = try await f.store.cliAudit(f.session)
        XCTAssertEqual(v2.map(\.tier), [.always, .always])

        script.push(.deny, .deny)
        for strict in [request(cwd: "/private/tmp/other"), request(vars: nil)] {
            do { _ = try await f.store.releaseEnvironment(strict, host: script.host); XCTFail("Rule was too broad") }
            catch CLIError.refused {}
        }
        XCTAssertEqual(script.approvals.count, 3)

        // A locked box is unlocked first and then always prompts, even with a matching rule.
        await f.store.lockAll()
        script.current = nil
        script.relock = { [f] in try await f.store.unlock(f.session.box, password: f.password) }
        script.push(.once)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.unlocks, 1)
        XCTAssertEqual(script.approvals.count, 4)
        XCTAssertTrue(script.approvals[3].afterUnlock)

        let current = try XCTUnwrap(script.current)
        try await f.store.revokeCLIRule(rule.id, session: current)
        let v3 = try await f.store.cliRules(current)
        XCTAssertTrue(v3.isEmpty)
        script.push(.deny)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Revoked rule still applied") }
        catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 5)
    }

    func testHighRiskEntriesNeverGetStandingAuthorization() async throws {
        let f = try await fixture(tags: ["Production"])
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always], current: f.session)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Always granted to a production entry") }
        catch CLIError.refused {}
        XCTAssertTrue(script.approvals[0].highRisk)
        XCTAssertFalse(script.approvals[0].allowsAlways)
        let v4 = try await f.store.cliRules(f.session)
        XCTAssertTrue(v4.isEmpty)
        let v5 = try await f.store.cliAudit(f.session)
        XCTAssertEqual(v5.map(\.result), [.denied])
    }

    func testRuleIsIgnoredAfterEntryBecomesHighRisk() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        var entry = Entry(kind: .environment, title: "dev", secret: "API_TOKEN=synthetic-token-a\nDB_PASSWORD=synthetic-token-b\n")
        entry.tags = ["high-risk"]
        let head = try await f.store.heads(f.session).first { $0.item == f.item }
        try await f.store.save(entry, item: f.item, parents: [XCTUnwrap(head).id], session: f.session)
        script.push(.deny)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Stale rule released a high-risk entry") }
        catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 2)
    }

    func testRevisionChangedDuringApprovalIsRefusedAndAudited() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        script.onApprove = { [f] in
            let head = try await f.store.heads(f.session).first { $0.item == f.item }
            try await f.store.save(Entry(kind: .environment, title: "dev", secret: "API_TOKEN=synthetic-token-c\n"),
                                   item: f.item, parents: [XCTUnwrap(head).id], session: f.session)
        }
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Released a stale revision") }
        catch VaultError.changed {}
        let v6 = try await f.store.cliAudit(f.session)
        XCTAssertEqual(v6.map(\.result), [.changed])
    }

    func testLockDuringApprovalReleasesNothing() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        script.onApprove = { [f] in await f.store.lockAll() }
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Released after lock") }
        catch VaultError.locked {}
    }

    func testAuditFailureFailsClosed() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let db = try Database(await f.store.url(f.session.box.name))
        try db.setLocalBlob("cli_audit", Data([1, 2, 3]))
        let script = Script([.once], current: f.session)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Released without an audit record") }
        catch {}
    }

    func testAuditIsBounded() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script(Array(repeating: .deny, count: VaultStore.cliAuditLimit + 5), current: f.session)
        for _ in 0..<(VaultStore.cliAuditLimit + 5) { _ = try? await f.store.releaseEnvironment(request(), host: script.host) }
        let v7 = try await f.store.cliAudit(f.session)
        XCTAssertEqual(v7.count, VaultStore.cliAuditLimit)
    }

    private func mcp(_ lease: UUID?, vars: [String]? = ["API_TOKEN"], ssh: String? = nil) -> RunRequest {
        RunRequest(vault: "合成箱", set: "dev", argv: ["/usr/bin/env"], cwd: "/private/tmp/project", vars: vars,
                   source: "mcp", lease: lease?.uuidString, sshKey: ssh)
    }

    func testMCPSessionGrantLivesAndDiesWithLease() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session], current: f.session)
        let lease = UUID()
        await f.store.beginCLILease(lease)
        _ = try await f.store.releaseEnvironment(mcp(lease), host: script.host)
        _ = try await f.store.releaseEnvironment(mcp(lease), host: script.host)
        XCTAssertEqual(script.approvals.count, 1)
        XCTAssertEqual(script.approvals[0].source, "mcp")
        // A CLI request must not ride on the MCP grant.
        script.push(.once)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 2)
        // The agent exiting deactivates the grant.
        await f.store.endCLILease(lease)
        script.push(.once)
        _ = try await f.store.releaseEnvironment(mcp(lease), host: script.host)
        XCTAssertEqual(script.approvals.count, 3)
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.first?.tier, .once, "No live lease: Session degrades to Once")
        XCTAssertEqual(events.first?.source, "mcp")
    }

    func testMCPAlwaysRuleDoesNotApplyToCLI() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(mcp(nil), host: script.host)
        _ = try await f.store.releaseEnvironment(mcp(nil), host: script.host)
        XCTAssertEqual(script.approvals.count, 1)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 2)
    }

    func testDescribeReturnsNamesOnly() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([], current: f.session)
        var ssh = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        ssh.sshComment = "synthetic-note"
        try await f.store.save(ssh, item: UUID(), parents: [], session: f.session)
        let caps = try await f.store.describeCapabilities(vault: "合成箱", set: nil, host: script.host)
        XCTAssertEqual(caps.sets, [.init(name: "dev", variables: ["API_TOKEN", "DB_PASSWORD"])])
        XCTAssertEqual(caps.sshKeys.map(\.name), ["deploy"])
        XCTAssertTrue(script.approvals.isEmpty)
        let json = String(decoding: try JSONEncoder().encode(caps), as: UTF8.self)
        XCTAssertFalse(json.contains("synthetic-token") || json.contains("synthetic-note"))
        let none = try await f.store.describeCapabilities(vault: "合成箱", set: "absent", host: script.host)
        XCTAssertTrue(none.sets.isEmpty)
    }

    func testSSHScopeResolvesOnlyTheNamedKey() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([], current: f.session)
        for name in ["deploy", "other"] {
            try await f.store.save(Entry(kind: .ssh, title: name, secret: try SSHIdentity.generate(.ed25519)),
                                   item: UUID(), parents: [], session: f.session)
        }
        let blobs = try await f.store.prepareSSHScope(RunRequest(vault: "合成箱", sshKey: "deploy"), host: script.host)
        XCTAssertEqual(blobs.count, 1)
        do { _ = try await f.store.prepareSSHScope(RunRequest(vault: "合成箱", sshKey: "missing"), host: script.host); XCTFail() }
        catch AssetError.environment {}
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.map(\.source), ["zv_ssh", "zv_ssh"].reversed())
        XCTAssertEqual(events.map(\.result), [.failed, .released])
    }

    #if os(macOS)
    func testAgentScopeFiltersIdentitiesAndSignatures() throws {
        let a = Data("blob-a".utf8), b = Data("blob-b".utf8)
        let allowed: Set<Data> = [a]
        var listing = Data([12, 0, 0, 0, 2])
        for blob in [a, b] { listing.append(SSHWire.field(blob)); listing.append(SSHWire.field(Data("c".utf8))) }
        var reader = SSHReader(data: SSHAgentScope.filter(listing, allowed: allowed))
        XCTAssertEqual(try reader.take(1).first, 12)
        XCTAssertEqual(try reader.word(), 1)
        XCTAssertEqual(try reader.field(), a)
        func sign(_ blob: Data) -> Data { Data([13]) + SSHWire.field(blob) + SSHWire.field(Data()) + Data([0, 0, 0, 0]) }
        XCTAssertTrue(SSHAgentScope.permits(sign(a), allowed: allowed))
        XCTAssertFalse(SSHAgentScope.permits(sign(b), allowed: allowed))
        XCTAssertFalse(SSHAgentScope.permits(Data([17]), allowed: allowed), "Key management must stay closed")
    }
    #endif
}
