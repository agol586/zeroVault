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

    func testWireRequiresExplicitSourceAndOperation() throws {
        let data = try JSONEncoder().encode(request())
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        for field in ["version", "source", "op"] {
            var incomplete = object
            incomplete.removeValue(forKey: field)
            let bytes = try JSONSerialization.data(withJSONObject: incomplete)
            XCTAssertThrowsError(try JSONDecoder().decode(RunRequest.self, from: bytes))
        }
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

    func testRotationRequiresFreshCLIStandingApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always], current: f.session)
        do {
            let req = request()
            _ = try await f.store.releaseEnvironment(req, host: script.host)
            _ = try await f.store.releaseEnvironment(req, host: script.host)
        }
        XCTAssertEqual(script.approvals.count, 1)

        let heads = try await f.store.heads(f.session)
        let old = try XCTUnwrap(heads.first)
        let rotated = Entry(kind: .environment, title: "dev", secret: "API_TOKEN=synthetic-rotated")
        try await f.store.save(rotated, item: f.item, parents: [old.id], session: f.session)
        do {
            let req = request()
            do {
                _ = try await f.store.releaseEnvironment(req, host: script.host)
                XCTFail("Previous approval released a new revision")
            } catch CLIError.refused {}
        }
        XCTAssertEqual(script.approvals.count, 2)
        script.push(.always)
        for _ in 0..<2 {
            let result = try await f.store.releaseEnvironment(request(), host: script.host)
            XCTAssertEqual(result, ["API_TOKEN": "synthetic-rotated"])
        }
        XCTAssertEqual(script.approvals.count, 3)
    }

    func testRevisionChangedDuringApprovalIsRefusedAndAudited() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always], current: f.session)
        script.onApprove = { [f] in
            let head = try await f.store.heads(f.session).first { $0.item == f.item }
            try await f.store.save(Entry(kind: .environment, title: "dev", secret: "API_TOKEN=synthetic-token-c\n"),
                                   item: f.item, parents: [XCTUnwrap(head).id], session: f.session)
        }
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Released a stale revision") }
        catch VaultError.changed {}
        let rules = try await f.store.cliRules(f.session)
        XCTAssertTrue(rules.isEmpty)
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

    private let lease = UUID()
    private let project = MCPProject(directoryID: "123", services: ["gh"], keys: ["deploy"])

    private func describe(_ declaration: MCPProject? = nil, op: String = "describe") -> RunRequest {
        RunRequest(vault: "合成箱", cwd: "/private/tmp/project", op: op,
                   source: "mcp", lease: lease.uuidString, project: declaration ?? project)
    }

    func testFailedPairingLeavesNoLeaseAndAllowsImmediateRetry() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.deny, .pairStatus], current: f.session)
        let req = describe(op: "lease")
        let timeout = CLIHost(session: { f.session }, unlock: { _ in throw VaultError.locked },
                              approve: { _ in throw CLIError.timedOut })
        let wrongVault = RunRequest(vault: "其他箱", cwd: req.cwd, op: "lease", source: "mcp",
                                    lease: lease.uuidString, project: project)
        for (candidate, host) in [(req, script.host), (req, timeout), (wrongVault, script.host)] {
            do { _ = try await f.store.pairMCP(candidate, pid: 42, host: host); XCTFail() }
            catch CLIError.refused {} catch CLIError.timedOut {} catch AssetError.environment {}
            let connections = try await f.store.activeMCPConnections(f.session)
            XCTAssertTrue(connections.isEmpty)
            do { _ = try await f.store.pairedMCP(describe(), pid: 42); XCTFail() } catch CLIError.refused {}
        }
        let approved = try await f.store.pairMCP(req, pid: 42, host: script.host)
        let active = try await f.store.pairedMCP(describe(), pid: 42)
        XCTAssertEqual(active.id, approved.id)
    }

    func testLockedProjectIdentifiesRequestBeforePairingAndLimitsMetadata() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let req = describe(op: "lease")
        let host = CLIHost(session: { nil }, unlock: { request in
            XCTAssertEqual(request.source, "mcp_pair")
            XCTAssertEqual(request.argv0, "pair")
            XCTAssertEqual(request.cwd, req.cwd)
            return f.session
        }, approve: { request in
            XCTAssertTrue(request.afterUnlock)
            XCTAssertEqual(request.bridgePID, 42)
            XCTAssertEqual(request.project, req.project)
            return .pairStatus
        })
        let pair = try await f.store.pairMCP(req, pid: 42, host: host)
        let caps = try await f.store.describeCapabilities(vault: req.vault, set: nil, source: "mcp",
            cwd: req.cwd, connection: pair, host: Script([], current: f.session).host)
        XCTAssertTrue(caps.sets.isEmpty)
        await f.store.lockAll()
        let active = await f.store.isActiveMCP(pair)
        XCTAssertFalse(active)
    }

    func testPairedSSHRequiresSingleUseAndChecksRevocation() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: UUID(), parents: [], session: f.session)
        let script = Script([.pairStatus, .session, .once, .once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let req = RunRequest(vault: "合成箱", argv: ["/usr/bin/git", "--version"], cwd: describe().cwd,
                             op: "ssh", source: "mcp", lease: lease.uuidString, sshKey: "deploy", project: project)
        do { _ = try await f.store.prepareSSHScope(req, host: script.host); XCTFail() } catch CLIError.refused {}
        let blobs = try await f.store.prepareSSHScope(req, host: script.host)
        XCTAssertEqual(blobs.count, 1)
        script.onApprove = { try await f.store.revokeMCP(pair.id, session: f.session) }
        do { _ = try await f.store.prepareSSHScope(req, host: script.host); XCTFail() } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.last?.connection, pair)
    }

    func testPairBindsBridgeAndDeclarationAndPauseEndsLease() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.pairStatus], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        XCTAssertFalse(pair.returnsOutput)
        let changed = MCPProject(directoryID: "123", services: ["gh", "extra"], keys: [])
        for (req, pid) in [(describe(), Int32(43)), (describe(changed), Int32(42))] {
            do { _ = try await f.store.pairedMCP(req, pid: pid); XCTFail() } catch CLIError.refused {}
        }
        let plain = RunRequest(vault: "合成箱", set: "dev", argv: ["/usr/bin/env"], source: "mcp")
        do { _ = try await f.store.releaseEnvironment(plain, host: script.host); XCTFail() } catch {}
        try await f.store.setAgentsPaused(true, session: f.session)
        do { _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host); XCTFail() } catch CLIError.refused {}
        try await f.store.setAgentsPaused(false, session: f.session)
        do { _ = try await f.store.pairedMCP(describe(), pid: 42); XCTFail() } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 1)
    }

    func testRevokeDuringApprovalStopsHTTP() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let pairs = try await f.store.activeMCPConnections(f.session)
        let pair = try XCTUnwrap(pairs.first)
        let script = Script([.once], current: f.session)
        script.onApprove = { try await f.store.revokeMCP(pair.id, session: f.session) }
        let wire = Wire()
        do { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport); XCTFail() }
        catch CLIError.refused {}
        XCTAssertTrue(wire.requests.isEmpty)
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
        let blobs = try await f.store.prepareSSHScope(RunRequest(vault: "合成箱", op: "ssh", sshKey: "deploy"), host: script.host)
        XCTAssertEqual(blobs.count, 1)
        do { _ = try await f.store.prepareSSHScope(RunRequest(vault: "合成箱", op: "ssh", sshKey: "missing"), host: script.host); XCTFail() }
        catch AssetError.environment {}
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.map(\.source), ["zv_ssh", "zv_ssh"].reversed())
        XCTAssertEqual(events.map(\.result), [.failed, .released])
    }

    // MARK: HTTP proxy

    private final class Wire: @unchecked Sendable {
        private let lock = NSLock()
        private(set) var requests: [URLRequest] = []
        var status = 200, location: String?, body = "ok", addresses = ["140.82.112.3"]
        var transport: HTTPTransport {
            HTTPTransport(resolve: { [self] _ in lock.withLock { addresses } },
                          send: { [self] request, _ in
                lock.withLock { requests.append(request) }
                var headers = ["Content-Type": "text/plain", "Set-Cookie": "s=1"]
                if let location { headers["Location"] = location }
                let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: headers)!
                return (response, Data(lock.withLock { body }.utf8), false)
            })
        }
    }

    private func service(_ f: Fixture, tags: [String] = [], decision: CLIApprovalDecision = .pairOutput, rate: Int = 2) async throws {
        var entry = Entry(kind: .environment, title: "gh", secret: """
            TOKEN=synthetic-http-token
            ZV_HTTP_BASE=https://api.example.com
            ZV_HTTP_AUTH=Authorization: Bearer {TOKEN}
            ZV_HTTP_ALLOW=GET /repos/a, GET /repos/*, POST /issues
            ZV_HTTP_RATE=\(rate)

            """)
        entry.tags = tags
        try await f.store.save(entry, item: UUID(), parents: [], session: f.session)
        _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: Script([decision], current: f.session).host)
    }

    private func call(_ method: String = "GET", _ path: String = "/repos/a", headers: [String:String]? = nil) -> RunRequest {
        RunRequest(vault: "合成箱", cwd: "/private/tmp/project", op: "http", source: "mcp", lease: lease.uuidString,
                   http: HTTPCall(service: "gh", method: method, path: path, query: path == "/repos/a" ? nil : ["q": "synthetic-query"], headers: headers), project: project)
    }

    func testHTTPInjectsCredentialRedactsAndAuditsWithoutSecrets() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let wire = Wire()
        wire.body = "echo synthetic-http-token"
        let script = Script([.once], current: f.session)
        let path = "/repos/" + String(repeating: "a", count: 520) + "/fixture"
        let reply = try await f.store.performHTTP(call("GET", path), host: script.host, transport: wire.transport)
        XCTAssertEqual(wire.requests[0].value(forHTTPHeaderField: "Authorization"), "Bearer synthetic-http-token")
        XCTAssertEqual(wire.requests[0].url?.host, "api.example.com")
        XCTAssertEqual(reply.body, "echo [REDACTED:TOKEN]")
        XCTAssertNil(reply.headers["Set-Cookie"])
        XCTAssertEqual(script.approvals[0].source, "mcp_http")
        XCTAssertEqual(script.approvals[0].http, "GET https://api.example.com" + path)
        let json = String(decoding: try JSONEncoder().encode(try await f.store.cliAudit(f.session)), as: UTF8.self)
        XCTAssertFalse(json.contains("synthetic-http-token") || json.contains("synthetic-query") || json.contains("Bearer"))
    }

    private final class EchoProtocol: URLProtocol, @unchecked Sendable {
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            guard let url = request.url, url.host == "api.example.com", url.path == "/repos/echo",
                  request.httpMethod == "GET",
                  let nonce = request.value(forHTTPHeaderField: "X-Acceptance"),
                  let auth = request.value(forHTTPHeaderField: "Authorization"), auth == "Bearer synthetic-http-token",
                  let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                                                 headerFields: ["Content-Type": "text/plain"]) else {
                client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data("\(nonce)\n\(auth)".utf8))
            client?.urlProtocolDidFinishLoading(self)
        }

        override func stopLoading() {}
    }

    func testApprovedHTTPRoundTripRedactsEchoedCredential() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let nonce = UUID().uuidString
        let script = Script([.once], current: f.session)
        var transport = HTTPTransport.live(protocolClasses: [EchoProtocol.self])
        // URLSession delivers this fixture in-process. DNS is also local to this test.
        transport.resolve = { _ in ["203.0.113.10"] }
        let reply = try await f.store.performHTTP(call("GET", "/repos/echo", headers: ["X-Acceptance": nonce]),
                                                 host: script.host, transport: transport)
        XCTAssertEqual(reply.status, 200)
        XCTAssertEqual(reply.body, "\(nonce)\n[REDACTED:AUTH]")
        XCTAssertEqual(reply.redacted, 1)
        XCTAssertFalse(reply.truncated)
        XCTAssertEqual(script.approvals.map(\.source), ["mcp_http"])
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertEqual(audit.first?.result, .released)
    }

    func testHTTPRejectsUnsafeRequests() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let wire = Wire()
        let script = Script([.once, .once, .once, .once, .once, .once], current: f.session)
        for bad in [call("DELETE", "/repos/a"), call("GET", "/admin"), call("GET", "/repos/../admin"),
                    call("GET", "/repos/a", headers: ["Host": "evil.test"]),
                    call("GET", "/repos/a", headers: ["authorization": "Bearer x"])] {
            do { _ = try await f.store.performHTTP(bad, host: script.host, transport: wire.transport); XCTFail() } catch {}
        }
        wire.addresses = ["10.0.0.5"]
        do { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport); XCTFail() } catch {}
        XCTAssertTrue(wire.requests.isEmpty)
        wire.addresses = ["140.82.112.3"]
        wire.status = 302; wire.location = "https://evil.test/x"
        do { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport); XCTFail() } catch {}
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.first?.result, .denied)
    }

    func testStatusOnlyAndRepeatReadBoundaries() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f, decision: .pairStatus, rate: 30)
        let wire = Wire()
        wire.body = "synthetic-business-data"
        let script = Script([.session], current: f.session)
        let reply = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport)
        XCTAssertEqual(reply.status, 200)
        XCTAssertTrue(reply.headers.isEmpty && reply.body.isEmpty)
        for _ in 1..<10 { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport) }
        XCTAssertEqual(script.approvals.count, 1)
        do { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport); XCTFail() }
        catch CLIError.refused {}
        XCTAssertEqual(wire.requests.count, 10)
        XCTAssertEqual(script.approvals.count, 2)
    }

    func testRepeatReadDoesNotCoverParametersOrWrites() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f, rate: 30)
        let wire = Wire()
        let script = Script([.session, .session, .session, .always], current: f.session)
        _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport)
        let query = RunRequest(vault: "合成箱", cwd: describe().cwd, op: "http", source: "mcp",
            lease: lease.uuidString, http: HTTPCall(service: "gh", method: "GET", path: "/repos/a", query: ["q": "test"]), project: project)
        for req in [query, call("POST", "/issues"), call("GET", "/repos/b")] {
            do { _ = try await f.store.performHTTP(req, host: script.host, transport: wire.transport); XCTFail() }
            catch CLIError.refused {}
        }
        XCTAssertEqual(wire.requests.count, 1)
        XCTAssertEqual(script.approvals.map(\.allowsSession), [true, false, false, false])
    }

    func testRevokeWhileHTTPInFlightDiscardsLateResponse() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let pairs = try await f.store.activeMCPConnections(f.session)
        let pair = try XCTUnwrap(pairs.first)
        let script = Script([.once], current: f.session)
        let wire = Wire()
        var transport = wire.transport
        transport.send = { request, limit in
            try await f.store.revokeMCP(pair.id, session: f.session)
            try Task.checkCancellation()
            XCTFail("Transfer was not cancelled")
            return try await wire.transport.send(request, limit)
        }
        do { _ = try await f.store.performHTTP(call(), host: script.host, transport: transport); XCTFail() }
        catch is CancellationError {}
    }

    func testHTTPRateLimit() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let wire = Wire()
        let script = Script([.session], current: f.session)
        for _ in 0..<2 { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport) }
        do { _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport); XCTFail() }
        catch CLIError.rateLimited {}
        XCTAssertEqual(script.approvals.count, 1, "Session grant covers the repeat calls")
    }

    func testHTTPDoesNotSendRotatedCredentialUnderOldApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let wire = Wire()
        let script = Script([.session], current: f.session)
        _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport)
        let heads = try await f.store.heads(f.session)
        let old = try XCTUnwrap(heads.first { $0.value?.title == "gh" })
        var entry = try XCTUnwrap(old.value)
        entry.secret = entry.secret.replacingOccurrences(of: "synthetic-http-token", with: "synthetic-rotated")
        try await f.store.save(entry, item: old.item, parents: [old.id], session: f.session)
        do {
            _ = try await f.store.performHTTP(call(), host: script.host, transport: wire.transport)
            XCTFail("HTTP used a rotated credential without approval")
        } catch CLIError.refused {}
        XCTAssertEqual(wire.requests.count, 1)
        XCTAssertEqual(script.approvals.count, 2)
    }

    func testHTTPOnlyEntryRefusesPlaintextDelivery() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f, tags: [Entry.httpOnlyTag])
        let script = Script([.once], current: f.session)
        let plain = RunRequest(vault: "合成箱", set: "gh", argv: ["/usr/bin/env"], cwd: "/private/tmp/project", vars: ["TOKEN"])
        do { _ = try await f.store.releaseEnvironment(plain, host: script.host); XCTFail() } catch CLIError.httpOnly {}
        XCTAssertTrue(script.approvals.isEmpty)
        let caps = try await f.store.describeCapabilities(vault: "合成箱", set: nil, host: script.host)
        XCTAssertFalse(caps.sets.contains { $0.name == "gh" })
        XCTAssertEqual(caps.services.map(\.name), ["gh"])
    }

    func testPlaintextReleaseNeverIncludesHTTPConfig() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await service(f)
        let script = Script([.once], current: f.session)
        let plain = RunRequest(vault: "合成箱", set: "gh", argv: ["/usr/bin/env"], cwd: "/private/tmp/project", vars: nil)
        let values = try await f.store.releaseEnvironment(plain, host: script.host)
        XCTAssertEqual(values.keys.sorted(), ["TOKEN"])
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
