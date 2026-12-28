import XCTest
import CryptoKit
import LocalAuthentication
import os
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
        let reason = OSAllocatedUnfairLock(initialState: "")
        private var count = 0
        var value: Int { lock.withLock { count } }
        func bump() { lock.withLock { count += 1 } }
    }

    private func fixture(tags: [String] = [], directoryKey: SymmetricKey = .init(size: .bits256),
                         localizeAuthentication: (@Sendable (String) -> String)? = nil,
                         sessionClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
                         verify: @escaping @Sendable () throws -> Void = {},
                         now: @escaping @Sendable () -> Date = { Date() }) async throws -> Fixture {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let vek = ProtectedVEK()
        let prompts = Prompts()
        let operations = DeviceUnlockOperations(evaluate: { _, _, _ in prompts.bump(); return true },
                                                wrap: { box, _, _, _, _ in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: Data())
        }, unwrap: { _, _, context, _ in
            prompts.reason.withLock { $0 = context.localizedReason }
            try verify()
            return vek.value
        })
        let store = try VaultStore(directory: root, directoryKey: directoryKey, deviceUnlock: operations, now: now,
                                   sessionClock: sessionClock, localizeAuthentication: localizeAuthentication)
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

    private func request(vars: [String]? = ["API_TOKEN"], cwd: String = "/private/tmp/project",
                         directoryID: String? = String(repeating: "a", count: 32)) -> RunRequest {
        RunRequest(vault: "合成箱", set: "dev", argv: ["/usr/bin/env", "--secret-flag=synthetic-arg"], cwd: cwd, directoryID: directoryID, vars: vars)
    }

    func testEmptyGrantListSkipsHistoryButStillChecksSessionAndRuleIntegrity() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let db = try Database(await f.store.url(f.session.box.name))
        // An unreadable mock revision makes a full history scan observable.
        try db.put(UUID().uuidString, Data([1]))
        do { _ = try await f.store.activeGrants(f.session); XCTFail("Unverified grant") } catch {}
        let grantID = try XCTUnwrap(script.approvals.first?.id)
        try await f.store.revokeGrant(grantID, session: f.session)
        let empty = try await f.store.activeGrants(f.session)
        XCTAssertTrue(empty.isEmpty)
        try db.setLocalBlob("cli_rules", Data([2]))
        do { _ = try await f.store.activeGrants(f.session); XCTFail("Unreadable rules") } catch {}
        await f.store.endSession(f.session)
        do { _ = try await f.store.activeGrants(f.session); XCTFail() } catch VaultError.locked {}
    }

    func testOutputModeIsBoundToApprovalRuleSessionAndHistory() async throws {
        for tier in [CLIApprovalDecision.session, .always] {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let script = Script([tier, .deny], current: f.session)
            var masked = request()
            masked.redact = true
            _ = try await f.store.releaseEnvironment(masked, host: script.host)
            _ = try await f.store.releaseEnvironment(masked, host: script.host)
            do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() }
            catch CLIError.refused {}
            XCTAssertEqual(script.approvals.map(\.redact), [true, false])
            let history = try await f.store.cliAudit(f.session)
            XCTAssertEqual(history.map { $0.trace?.redact }, [false, true, true])
            let grants = try await f.store.activeGrants(f.session)
            XCTAssertEqual(grants.first?.redact, true)
        }
    }

    func testCLIDevicePromptShortensLongExecutableWithoutArguments() async throws {
        let f = try await fixture(localizeAuthentication: { "mock-system " + $0 })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        let name = "mock-executable-" + String(repeating: "x", count: 48) + "-release-cli"
        let req = RunRequest(vault: f.session.box.name, set: "dev", argv: ["/mock/" + name, "--mock-arg"],
                             directoryID: String(repeating: "a", count: 32))
        _ = try await f.store.releaseEnvironment(req, host: script.host)
        XCTAssertEqual(f.prompts.reason.withLock { $0 }, "mock-system 确认向已批准的 CLI 命令「mock-executable-…-release-cli」提供环境变量")
        XCTAssertEqual(script.approvals.first?.argv, req.argv)
    }

    func testSubsetReleaseOnceAuditsWithoutSecrets() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .once], current: f.session)
        let first = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(first, ["API_TOKEN": "synthetic-token-a"])
        _ = try await f.store.releaseEnvironment(request(vars: nil), host: script.host)
        XCTAssertEqual(script.approvals.count, 2, "Once must prompt every time")
        XCTAssertEqual(f.prompts.reason.withLock { $0 }, "确认向已批准的 CLI 命令「env」提供环境变量")
        XCTAssertTrue(script.approvals[0].requestPreview?.contains("env") == true)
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

    func testRevokeOneGrantDoesNotAffectReplacementOrStandingRule() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session, .always, .session], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        _ = try await f.store.releaseEnvironment(request(cwd: "/private/tmp/second"), host: script.host)
        let initial = try await f.store.activeGrants(f.session)
        XCTAssertEqual(initial.count, 2)
        let sessionGrant = try XCTUnwrap(initial.first { $0.expires != nil })
        let standing = try XCTUnwrap(initial.first { $0.expires == nil })
        XCTAssertEqual(sessionGrant.item, f.item)
        XCTAssertEqual(sessionGrant.scope, ["API_TOKEN"])
        XCTAssertEqual(sessionGrant.originalCommand, "/usr/bin/env")
        XCTAssertEqual(standing.originalCommand, "/usr/bin/env")
        try await f.store.revokeGrant(sessionGrant.id, session: f.session)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.first?.trace?.grantID, sessionGrant.id)
        XCTAssertEqual(history.first?.item, sessionGrant.item)
        XCTAssertEqual(history.first?.result, .revoked)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        try await f.store.revokeGrant(sessionGrant.id, session: f.session)
        let after = try await f.store.activeGrants(f.session)
        XCTAssertEqual(after.count, 2)
        XCTAssertFalse(after.contains(sessionGrant))
        XCTAssertTrue(after.contains(standing))
        XCTAssertEqual(script.approvals.count, 3)
        try await f.store.revokeGrant(standing.id, session: f.session)
        let revoked = try await f.store.cliAudit(f.session).first
        XCTAssertEqual(revoked?.trace?.grantID, standing.id)
        XCTAssertEqual(revoked?.item, standing.item)
        let remaining = try await f.store.activeGrants(f.session)
        XCTAssertEqual(remaining.count, 1)
        XCTAssertNotNil(remaining.first?.expires)
        try await f.store.revokeAllCLIAuthorizations(f.session)
        let bulk = try await f.store.cliAudit(f.session).first
        XCTAssertEqual(bulk?.result, .revoked)
        XCTAssertNil(bulk?.item)
        XCTAssertNil(bulk?.trace?.grantID)
        let empty = try await f.store.activeGrants(f.session)
        XCTAssertTrue(empty.isEmpty)
        await f.store.endSession(f.session)
        do { _ = try await f.store.activeGrants(f.session); XCTFail() } catch VaultError.locked {}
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
        XCTAssertEqual(v1.map { $0.trace?.decision }, [.sessionReuse, .approved])
        XCTAssertEqual(v1.first?.trace?.grantID, script.approvals.first?.id)
        XCTAssertEqual(v1.last?.id, script.approvals.first?.id)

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
        XCTAssertEqual(v2.map { $0.trace?.decision }, [.ruleReuse, .approved])
        XCTAssertEqual(v2.first?.trace?.grantID, rule.id)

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
        XCTAssertTrue(script.approvals[3].hasMatchingGrant)
        XCTAssertFalse(script.approvals[3].allowsSession)
        XCTAssertFalse(script.approvals[3].allowsAlways)

        let current = try XCTUnwrap(script.current)
        try await f.store.revokeCLIRule(rule.id, session: current)
        let revoked = try await f.store.cliAudit(current).first
        XCTAssertEqual(revoked?.trace?.decision, .revoked)
        XCTAssertEqual(revoked?.trace?.grantID, rule.id)
        let v3 = try await f.store.cliRules(current)
        XCTAssertTrue(v3.isEmpty)
        script.push(.deny)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Revoked rule still applied") }
        catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 5)
    }

    func testBothGrantTiersBindVariableDeliveryAndAuditOnlyNames() async throws {
        for tier in [CLIApprovalDecision.session, .always] {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let script = Script([tier], current: f.session)
            var pipe = request(vars: nil)
            pipe.delivery = CLIEnvironmentDelivery(files: ["TOKEN_FILE": "API_TOKEN"])
            for _ in 0..<2 {
                let values = try await f.store.releaseEnvironment(pipe, host: script.host)
                XCTAssertEqual(Array(values.keys), ["API_TOKEN"])
            }
            XCTAssertEqual(script.approvals.count, 1)
            let scope = ["--file-var TOKEN_FILE=API_TOKEN"]
            XCTAssertEqual(script.approvals.first?.variables, scope)
            let grants = try await f.store.activeGrants(f.session)
            XCTAssertEqual(grants.first?.scope, scope)
            var renamed = request()
            renamed.delivery = CLIEnvironmentDelivery(renames: ["API_TOKEN": "TOKEN_FILE"])
            var otherPipe = pipe
            otherPipe.delivery = CLIEnvironmentDelivery(files: ["OTHER": "API_TOKEN"])
            var clean = pipe
            clean.delivery?.clean = true
            for changed in [request(), renamed, otherPipe, clean] {
                do {
                    _ = try await f.store.releaseEnvironment(changed, host: script.host)
                    XCTFail("Delivery change bypassed approval")
                } catch CLIError.refused {}
            }
            XCTAssertEqual(script.approvals.count, 5)
            let events = try await f.store.cliAudit(f.session)
            XCTAssertEqual(events.first?.variables, ["--clean-env"] + scope)
            XCTAssertFalse(String(decoding: try JSONEncoder().encode(events), as: UTF8.self).contains("synthetic-token"))
        }
    }

    func testDeliveryFieldRoundTripUsesOnlyNames() {
        for field: CLIDeliveryField in [.clean, .environment(source: "KEY", target: "KEY"),
                                        .environment(source: "KEY", target: "AUTH"),
                                        .pipe(source: "KEY", target: "KEY_FILE")] {
            XCTAssertEqual(CLIDeliveryField(field.canonical), field)
        }
        XCTAssertEqual(CLIDeliveryField("--file-var KEY_FILE=TOKEN"), .pipe(source: "TOKEN", target: "KEY_FILE"))
        for invalid in ["KEY=mock-value", "--file-var =TOKEN", "--map KEY=", "--map KEY=A=B", "--other A=B", ""] {
            XCTAssertNil(CLIDeliveryField(invalid))
        }
    }

    func testDeliveryValidatesWholeSetBeforeApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        do {
            _ = try await f.store.releaseEnvironment(request(vars: []), host: script.host)
            XCTFail("An explicit empty selection must never request the whole set")
        } catch AssetError.environment {}
        var invalid = request(vars: nil)
        invalid.delivery = CLIEnvironmentDelivery(renames: ["API_TOKEN": "DB_PASSWORD"])
        do {
            _ = try await f.store.releaseEnvironment(invalid, host: script.host)
            XCTFail("Conflicting target was accepted")
        } catch AssetError.environment {}
        invalid.delivery = nil
        do {
            _ = try await f.store.releaseEnvironment(invalid, host: script.host)
            XCTFail("Missing delivery information was accepted")
        } catch CLIError.refused {}
        XCTAssertTrue(script.approvals.isEmpty)
        var valid = request()
        valid.delivery = CLIEnvironmentDelivery(renames: ["API_TOKEN": "TOKEN"], files: ["DB_FILE": "DB_PASSWORD"])
        let values = try await f.store.releaseEnvironment(valid, host: script.host)
        XCTAssertEqual(values.keys.sorted(), ["API_TOKEN", "DB_PASSWORD"])
        XCTAssertEqual(script.approvals.first?.variables, ["--file-var DB_FILE=DB_PASSWORD", "--map API_TOKEN=TOKEN"])
    }

    func testCLIReleaseRejectsRevokedGrantEvenAfterReplacement() async throws {
        for tier in [CLIApprovalDecision.session, .always] {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let script = Script([tier, tier], current: f.session)
            let first = try await f.store.prepareCLIRelease(request(), host: script.host)
            let reused = try await f.store.prepareCLIRelease(request(), host: script.host)
            XCTAssertEqual(reused.attempt.trace.grantID, first.attempt.id)
            try await f.store.revokeGrant(first.attempt.id, session: f.session)
            let replacement = try await f.store.prepareCLIRelease(request(), host: script.host)
            for pending in [first, reused] {
                do {
                    try await f.store.validateCLIRelease(pending, set: "dev")
                    XCTFail("A replacement grant authorized a pending reply")
                } catch CLIError.refused {}
                let audit = try await f.store.cliAudit(f.session)
                XCTAssertEqual(audit.first { $0.id == pending.attempt.id }?.result, .denied)
            }
            try await f.store.validateCLIRelease(replacement, set: "dev")
        }
    }

    func testCLIReleaseRejectsExpiredGrantAfterSocketPreparation() async throws {
        let clock = OSAllocatedUnfairLock(initialState: Date())
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session], current: f.session)
        let release = try await f.store.prepareCLIRelease(request(), host: script.host)
        clock.withLock { $0.addTimeInterval(VaultStore.cliSessionTTL + 1) }
        do {
            try await f.store.validateCLIRelease(release, set: "dev")
            XCTFail("Expired grant authorized delivery")
        } catch CLIError.refused {}
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertTrue(audit.contains { $0.result == .expired && $0.trace?.grantID == release.attempt.id })
    }

    #if os(macOS)
    func testCombinedCLISocketSetupFailureCorrectsOriginalAudit() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        // agent.sock fits in sun_path, but the longer scoped socket name does not.
        let directory = f.root.appendingPathComponent(String(repeating: "s", count: 90 - f.root.path.utf8.count))
        let sockets = try DeveloperSockets(directory: directory, store: f.store, session: f.session)
        defer { sockets.stop() }
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        let req = RunRequest(vault: f.session.box.name, set: "dev", argv: ["/usr/bin/git"], cwd: "/mock",
                             directoryID: String(repeating: "b", count: 32), sshKey: "deploy")
        let release = try await f.store.prepareCLIRelease(req, host: Script([.once], current: f.session).host)
        do {
            try await sockets.sendCLIRelease(release, set: req.set, fd: -1, pid: getpid())
            XCTFail("Scoped socket unexpectedly fit")
        } catch VaultError.io {}
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertEqual(audit.filter { $0.id == release.attempt.id }.map(\.result), [.failed])
    }

    func testCombinedCLIReplyOverLimitCorrectsAuditAndClosesSocket() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let directory = f.root.appendingPathComponent("s")
        let sockets = try DeveloperSockets(directory: directory, store: f.store, session: f.session)
        defer { sockets.stop() }
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        // The values alone fit, but the scoped socket path exceeds the reply limit.
        let entry = Entry(kind: .environment, title: "large", secret: "TOKEN=" + String(repeating: "x", count: 1_048_576 - 48))
        try await f.store.save(entry, item: UUID(), parents: [], session: f.session)
        let req = RunRequest(vault: f.session.box.name, set: entry.title, argv: ["/usr/bin/git"], cwd: "/mock",
                             directoryID: String(repeating: "b", count: 32), sshKey: key.title)
        let release = try await f.store.prepareCLIRelease(req, host: Script([.once], current: f.session).host)
        do {
            try await sockets.sendCLIRelease(release, set: req.set, fd: -1, pid: getpid())
            XCTFail("Oversized payload accepted")
        } catch AssetError.environment {}
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertEqual(audit.filter { $0.id == release.attempt.id }.map(\.result), [.failed])
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        XCTAssertFalse(files.contains { $0.hasPrefix("s-") })
    }
    #endif

    func testCLICombinedReleasePinsSessionAndBothRevisions() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        let item = UUID()
        try await f.store.save(key, item: item, parents: [], session: f.session)
        let script = Script([.session, .once], current: f.session)
        let req = RunRequest(vault: f.session.box.name, set: "dev", argv: ["/usr/bin/git"], cwd: "/mock",
                             directoryID: String(repeating: "b", count: 32), sshKey: "deploy")
        let first = try await f.store.prepareCLIRelease(req, host: script.host)
        let scoped = try XCTUnwrap(first.ssh)
        XCTAssertEqual(scoped.session, first.session)
        XCTAssertEqual(scoped.environmentRevisions["dev"], first.revision)
        try await f.store.validateCLIRelease(first, set: "dev")
        _ = try await f.store.prepareCLIRelease(req, host: script.host)
        XCTAssertEqual(script.approvals.count, 1)
        try await f.store.save(key, item: item, parents: [scoped.revision], session: f.session)
        do { try await f.store.validateCLIRelease(first, set: "dev"); XCTFail("stale key") }
        catch VaultError.changed {}
        let fresh = try await f.store.prepareCLIRelease(req, host: script.host)
        XCTAssertEqual(script.approvals.count, 2)
        try await f.store.save(nil, item: f.item, parents: [fresh.revision], session: f.session)
        do { try await f.store.validateCLIRelease(fresh, set: "dev"); XCTFail("stale set") }
        catch VaultError.changed {}
    }

    func testCLICombinedReleaseDoesNotBorrowAnotherVaultKey() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let b = try await f.store.createAndUnlock(name: "Mock B", password: f.password)
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(key, item: UUID(), parents: [], session: b)
        let script = Script([.once], current: nil)
        var host = script.host
        let generation = UUID()
        host.resolve = { ($0 == b.box ? b : f.session, generation) }
        let req = RunRequest(vault: f.session.box.name, set: "dev", argv: ["/usr/bin/git"], cwd: "/mock",
                             directoryID: String(repeating: "c", count: 32), sshKey: "deploy")
        do { _ = try await f.store.prepareCLIRelease(req, host: host); XCTFail("mixed vaults") }
        catch AssetError.environment {}
        XCTAssertTrue(script.approvals.isEmpty)
        let scope = try await f.store.prepareSSHScope(RunRequest(vault: b.box.name, op: "ssh", sshKey: "deploy"), host: host)
        await f.store.lock(f.session.box)
        let current = try await f.store.matchesSSHScope(scope)
        XCTAssertTrue(current)
    }

    func testScopedSSHReservesDestinationsBeforeApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        func run(_ executable: String, _ delivery: CLIEnvironmentDelivery) async throws -> [String: String] {
            var req = RunRequest(vault: f.session.box.name, set: "dev", argv: [executable],
                                 directoryID: String(repeating: "a", count: 32), sshKey: "deploy")
            req.delivery = delivery
            return try await f.store.releaseEnvironment(req, host: script.host)
        }
        for target in ["SSH_AUTH_SOCK", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT"] {
            for delivery in [CLIEnvironmentDelivery(renames: ["API_TOKEN": target]),
                             CLIEnvironmentDelivery(files: [target: "API_TOKEN"])] {
                do {
                    _ = try await run("/usr/bin/git", delivery)
                    XCTFail("Released a variable reserved for SSH")
                } catch AssetError.environment {}
            }
        }
        XCTAssertTrue(script.approvals.isEmpty)
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        let values = try await run("/usr/bin/true", CLIEnvironmentDelivery(renames: ["API_TOKEN": "GIT_SSH_VARIANT"]))
        XCTAssertEqual(values.count, 2)
        XCTAssertEqual(script.approvals.count, 1)
    }

    func testBothGrantTiersRequireExactPathAndDirectoryIdentity() async throws {
        for tier in [CLIApprovalDecision.session, .always] {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let script = Script([tier, .deny, .deny], current: f.session)
            let original = request(cwd: "/tmp/café")
            _ = try await f.store.releaseEnvironment(original, host: script.host)
            _ = try await f.store.releaseEnvironment(original, host: script.host)
            for changed in [request(cwd: "/tmp/cafe\u{301}"),
                            request(cwd: original.cwd, directoryID: String(repeating: "b", count: 32))] {
                do {
                    _ = try await f.store.releaseEnvironment(changed, host: script.host)
                    XCTFail("Reused grant outside the approved directory")
                } catch CLIError.refused {}
            }
            XCTAssertEqual(script.approvals.count, 3)
            XCTAssertEqual(script.approvals.last?.directoryID, String(repeating: "b", count: 32))
            let grants = try await f.store.activeGrants(f.session)
            XCTAssertEqual(grants.map(\.directoryID), [original.directoryID])
            let events = try await f.store.cliAudit(f.session)
            XCTAssertEqual(events.first?.trace?.directoryID, script.approvals.last?.directoryID)
        }
    }

    func testMissingOrMalformedDirectoryIdentityCannotPrompt() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        try Data([0]).write(to: f.root.appendingPathComponent("mock-unreadable.sqlite"))
        for id in [nil, "", "abc", String(repeating: "g", count: 32)] {
            do {
                _ = try await f.store.releaseEnvironment(request(directoryID: id), host: script.host)
                XCTFail("Accepted invalid directory identity")
            } catch CLIError.refused {}
        }
        XCTAssertTrue(script.approvals.isEmpty)
        let rejected = try await f.store.cliAudit(f.session)
        XCTAssertEqual(rejected.map(\.result), Array(repeating: .denied, count: 4))
        XCTAssertTrue(rejected.allSatisfy { $0.trace?.decision == nil })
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

    func testInvalidSelectionDoesNotCopyUntrustedValuesIntoActivity() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([], current: f.session)
        for name in ["API_TOKEN=mock-value", "MOCK_UNKNOWN_NAME"] {
            do {
                _ = try await f.store.releaseEnvironment(request(vars: [name]), host: script.host)
                XCTFail("Invalid selection accepted")
            } catch AssetError.environment {}
        }
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.count, 2)
        XCTAssertTrue(events.allSatisfy { $0.variables.isEmpty && $0.trace?.decision == nil })
        XCTAssertTrue(script.approvals.isEmpty)
    }

    func testOversizedDevicePromptStopsBeforeApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session], current: f.session)
        let req = RunRequest(vault: f.session.box.name, set: "dev",
                             argv: ["/usr/bin/env", String(repeating: "测", count: 700)],
                             directoryID: String(repeating: "b", count: 32))
        do {
            _ = try await f.store.releaseEnvironment(req, host: script.host)
            XCTFail("Oversized prompt accepted")
        } catch AssetError.environment {}
        XCTAssertTrue(script.approvals.isEmpty)
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.map(\.result), [.failed])
        XCTAssertNil(events.first?.trace?.decision)
        XCTAssertNil(events.first?.trace?.grantID)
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
        XCTAssertEqual(v6.first?.trace?.decision, .approved)
        XCTAssertNil(v6.first?.trace?.grantID)
    }

    func testConcurrentIdenticalRequestsNeverShareOneApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let first = Script([.once], current: f.session)
        let second = Script([.deny], current: f.session)
        let sameRequest = request()
        first.onApprove = {
            do {
                _ = try await f.store.releaseEnvironment(sameRequest, host: second.host)
                XCTFail("A concurrent request bypassed its decision")
            } catch CLIError.refused {}
        }
        _ = try await f.store.releaseEnvironment(sameRequest, host: first.host)
        let records = try await f.store.cliAudit(f.session)
        XCTAssertEqual(records.map(\.result), [.released, .denied])
        XCTAssertEqual(records.map(\.id), [try XCTUnwrap(first.approvals.first?.id), try XCTUnwrap(second.approvals.first?.id)])
        XCTAssertNotEqual(records.first?.id, records.last?.id)
        XCTAssertTrue(records.allSatisfy { $0.trace?.grantID == nil })
    }

    func testUnlockCannotLayerAnotherGrantOverStandingRule() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always, .session, .always], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let original = try XCTUnwrap(script.approvals.first?.id)
        script.relock = { try await f.store.unlock(f.session.box, password: f.password) }
        for _ in 0..<2 {
            await f.store.lockAll()
            script.current = nil
            do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() }
            catch CLIError.refused {}
            let current = try XCTUnwrap(script.current)
            let grants = try await f.store.activeGrants(current)
            XCTAssertEqual(grants.map(\.id), [original])
            XCTAssertEqual(script.approvals.last?.hasMatchingGrant, true)
        }
    }

    func testOverlappingApprovalsPublishOnlyOneRevocableGrantPerScope() async throws {
        for firstTier in [CLIApprovalDecision.session, .always] {
            for secondTier in [CLIApprovalDecision.session, .always] {
                let f = try await fixture()
                defer { try? FileManager.default.removeItem(at: f.root) }
                let first = Script([firstTier], current: f.session)
                let second = Script([secondTier], current: f.session)
                let same = request()
                first.onApprove = { _ = try await f.store.releaseEnvironment(same, host: second.host) }
                do { _ = try await f.store.releaseEnvironment(same, host: first.host); XCTFail() }
                catch VaultError.changed {}
                let id = try XCTUnwrap(second.approvals.first?.id)
                let grants = try await f.store.activeGrants(f.session)
                XCTAssertEqual(grants.map(\.id), [id])
                let logs = try await f.store.cliAudit(f.session)
                XCTAssertEqual(logs.map(\.result), [.changed, .released])
                XCTAssertNil(logs.first?.trace?.grantID)
                try await f.store.revokeGrant(id, session: f.session)
                do { _ = try await f.store.releaseEnvironment(same, host: second.host); XCTFail() }
                catch CLIError.refused {}
                XCTAssertEqual(second.approvals.count, 2)
            }
        }
    }

    func testRevokeAllInvalidatesPendingApprovalsButAllowsFreshRequests() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .session, .always, .once], current: f.session)
        script.onApprove = { try await f.store.revokeAllCLIAuthorizations(f.session) }
        for _ in 0..<3 {
            do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() }
            catch CLIError.refused {}
        }
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertTrue(grants.isEmpty)
        let attempts = try await f.store.cliAudit(f.session).filter { $0.source == "zv" }
        XCTAssertEqual(attempts.count, 3)
        XCTAssertTrue(attempts.allSatisfy { $0.trace?.decision == .approved && $0.trace?.grantID == nil })
        script.onApprove = nil
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 4)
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
        do {
            _ = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, host: script.host)
            XCTFail("Returned metadata without an audit record")
        } catch {}
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Released without an audit record") }
        catch {}
        XCTAssertTrue(script.approvals.isEmpty)
    }

    func testPartialRevocationAuditsFailureAndRetryClearsRemainingRule() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always, .session, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        _ = try await f.store.releaseEnvironment(request(cwd: "/tmp/mock"), host: script.host)
        _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let path = await f.store.url(f.session.box.name)
        try Database(path).execute("""
            CREATE TRIGGER fail_remove BEFORE INSERT ON cli_rules BEGIN
                SELECT RAISE(ABORT, 'mock rule failure');
            END;
            """)
        do { try await f.store.revokeAllCLIAuthorizations(f.session); XCTFail() }
        catch AccessRevocationError.ruleRemovalFailed {}
        let remaining = try await f.store.activeGrants(f.session)
        XCTAssertEqual(remaining.count, 1)
        let rule = try XCTUnwrap(remaining.first)
        XCTAssertNil(rule.expires)
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertTrue(status.connections.isEmpty)
        do { try await f.store.revokeGrant(rule.id, session: f.session); XCTFail() }
        catch AccessRevocationError.ruleRemovalFailed {}
        let failed = try await f.store.cliAudit(f.session).prefix(2)
        XCTAssertEqual(failed.map(\.result), [.failed, .failed])
        XCTAssertTrue(failed.allSatisfy { $0.source == "zv_revoke" && $0.trace?.decision == nil })
        XCTAssertEqual(failed.first?.trace?.grantID, rule.id)
        XCTAssertNil(failed.last?.trace?.grantID)
        try Database(path).execute("DROP TRIGGER fail_remove")
        try await f.store.revokeAllCLIAuthorizations(f.session)
        let after = try await f.store.activeGrants(f.session)
        XCTAssertTrue(after.isEmpty)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.prefix(3).map(\.result), [.revoked, .failed, .failed])
    }

    func testAuditFailureCannotUndoRevocation() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always, .session, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        _ = try await f.store.releaseEnvironment(request(cwd: "/tmp/mock"), host: script.host)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertEqual(grants.count, 2)
        let db = try Database(await f.store.url(f.session.box.name))
        let damaged = Data([0, 1, 2])
        try db.setLocalBlob("cli_audit", damaged)
        for grant in grants {
            do { try await f.store.revokeGrant(grant.id, session: f.session); XCTFail() }
            catch AccessRevocationError.auditFailed {}
        }
        do { try await f.store.revokeMCP(pair.id, session: f.session); XCTFail() }
        catch AccessRevocationError.auditFailed {}
        let remaining = try await f.store.activeGrants(f.session)
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertTrue(remaining.isEmpty)
        XCTAssertTrue(status.connections.isEmpty)
        XCTAssertEqual(try db.localBlob("cli_audit"), damaged)
    }

    func testFinalAuditWriteFailureDoesNotLeaveReusableAccess() async throws {
        for tier in [CLIApprovalDecision.session, .always] {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let path = await f.store.url(f.session.box.name)
            let script = Script([tier, .deny], current: f.session)
            script.onApprove = {
                // Allow the approval checkpoint, then fail the final release write.
                try Database(path).execute("""
                    CREATE TABLE checkpoint (id INTEGER);
                    CREATE TRIGGER fail_release BEFORE INSERT ON cli_audit BEGIN
                        SELECT RAISE(ABORT, 'mock audit failure') WHERE EXISTS(SELECT 1 FROM checkpoint);
                        INSERT INTO checkpoint VALUES (1);
                    END;
                    """)
            }
            do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() }
            catch VaultError.io {}
            let checkpoint = try await f.store.cliAudit(f.session).first
            XCTAssertEqual(checkpoint?.trace?.decision, .approved)
            XCTAssertEqual(checkpoint?.result, .unfinished)
            XCTAssertNil(checkpoint?.trace?.grantID)
            try Database(path).execute("DROP TRIGGER fail_release")
            script.onApprove = nil
            let grants = try await f.store.activeGrants(f.session)
            XCTAssertTrue(grants.isEmpty)
            do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Bypassed fresh approval") }
            catch CLIError.refused {}
            XCTAssertEqual(script.approvals.count, 2)
        }
    }

    func testUnfinishedAuditSurvivesReopenWithoutGrantingAccess() async throws {
        let key = SymmetricKey(size: .bits256)
        let f = try await fixture(directoryKey: key)
        defer { try? FileManager.default.removeItem(at: f.root) }
        let url = await f.store.url(f.session.box.name)
        let snapshot = f.root.appendingPathComponent("pending.bin")
        let script = Script([], current: f.session)
        script.onApprove = {
            let pending = try XCTUnwrap(Database(url).localBlob("cli_audit"))
            try pending.write(to: snapshot)
            throw CLIError.timedOut
        }
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() }
        catch CLIError.timedOut {}
        let ended = try await f.store.cliAudit(f.session)
        XCTAssertEqual(ended.map(\.result), [.timedOut])
        await f.store.lockAll()
        // Restore the encrypted checkpoint exactly as it was while approval was on screen.
        try Database(url).setLocalBlob("cli_audit", Data(contentsOf: snapshot))
        let reopened = try VaultStore(directory: f.root, directoryKey: key)
        let session = try await reopened.unlock(f.session.box, password: f.password)
        let pending = try await reopened.cliAudit(session)
        XCTAssertEqual(pending.map(\.result), [.unfinished])
        XCTAssertNil(pending.first?.trace?.decision)
        XCTAssertEqual(pending.first?.id, ended.first?.id)
        let retry = Script([.deny], current: session)
        do { _ = try await reopened.releaseEnvironment(request(), host: retry.host); XCTFail() }
        catch CLIError.refused {}
        XCTAssertEqual(retry.approvals.count, 1)
        XCTAssertNotEqual(retry.approvals.first?.id, pending.first?.id)
        let records = try await reopened.cliAudit(session)
        XCTAssertEqual(records.map(\.result), [.denied, .unfinished])
    }

    func testRuleCanBeTracedAndRevokedAfterOriginalApprovalLeavesAudit() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let original = try XCTUnwrap(script.approvals.first?.id)
        for _ in 0..<VaultStore.cliAuditLimit {
            _ = try await f.store.releaseEnvironment(request(), host: script.host)
        }
        let retained = try await f.store.cliAudit(f.session)
        XCTAssertEqual(retained.count, VaultStore.cliAuditLimit)
        XCTAssertEqual(Set(retained.map(\.id)).count, retained.count)
        XCTAssertTrue(retained.allSatisfy {
            $0.id != original && $0.trace?.grantID == original && $0.trace?.decision == .ruleReuse
        })
        XCTAssertEqual(script.approvals.count, 1)
        try await f.store.revokeGrant(original, session: f.session)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail("Reused revoked rule") }
        catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 2)
        let latest = try await f.store.cliAudit(f.session)
        XCTAssertEqual(latest.count, VaultStore.cliAuditLimit)
        XCTAssertEqual(latest.prefix(2).map(\.result), [.denied, .revoked])
        XCTAssertEqual(latest.dropFirst().first?.trace?.grantID, original)
    }

    private let lease = UUID()
    private let project = MCPProject(directoryID: "123", keys: ["deploy"])

    private func describe(_ declaration: MCPProject? = nil, op: String = "describe") -> RunRequest {
        RunRequest(vault: "合成箱", cwd: "/private/tmp/project", op: op,
                   source: "mcp", lease: lease.uuidString, project: declaration ?? project)
    }

    func testFailedPairingLeavesNoLeaseAndAllowsImmediateRetry() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.deny, .once], current: f.session)
        let req = describe(op: "lease")
        let timeout = CLIHost(session: { f.session }, unlock: { _ in throw VaultError.locked },
                              approve: { _ in throw CLIError.timedOut })
        let wrongVault = RunRequest(vault: "其他箱", cwd: req.cwd, op: "lease", source: "mcp",
                                    lease: lease.uuidString, project: project)
        for (candidate, host) in [(req, script.host), (req, timeout), (wrongVault, script.host)] {
            do { _ = try await f.store.pairMCP(candidate, pid: 42, host: host); XCTFail() }
            catch CLIError.refused {} catch CLIError.timedOut {} catch AssetError.environment {}
            let connections = try await f.store.mcpStatus(f.session).connections
            XCTAssertTrue(connections.isEmpty)
            do { _ = try await f.store.pairedMCP(describe(), pid: 42); XCTFail() } catch CLIError.refused {}
        }
        let approved = try await f.store.pairMCP(req, pid: 42, host: script.host)
        let active = try await f.store.pairedMCP(describe(), pid: 42)
        XCTAssertEqual(active.id, approved.id)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.first?.trace?.connectionID, active.id)
        XCTAssertTrue(history.contains { $0.result == .denied })
        XCTAssertTrue(history.contains { $0.result == .timedOut })
        XCTAssertTrue(history.dropFirst().allSatisfy { $0.trace?.connectionID == nil })
        XCTAssertTrue(history.allSatisfy { $0.trace?.bridgePID == 42 })
    }

    func testMCPCatalogLimitsNamesAndBindsEnvironment() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let host = Script([.once], current: f.session).host
        var declaration = MCPProject(directoryID: "123", keys: [],
                                     credentials: ["dev": ["API_TOKEN"]], clean: true)
        let pair = try await f.store.pairMCP(describe(declaration, op: "lease"), pid: 42, host: host)
        func catalog() async throws -> CLICapabilities {
            try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, source: "mcp",
                cwd: pair.info.directory, connection: pair, host: host)
        }
        let result = try await catalog()
        XCTAssertEqual(result.sets, [.init(name: "dev", variables: [])])
        let duplicate = Entry(kind: .environment, title: "dev", secret: "API_TOKEN=mock")
        try await f.store.save(duplicate, item: UUID(), parents: [], session: f.session)
        let ambiguous = try await catalog()
        XCTAssertTrue(ambiguous.sets.isEmpty)
        declaration.clean = false
        do {
            _ = try await f.store.pairedMCP(describe(declaration), pid: 42)
            XCTFail("Changed environment reused the pairing")
        } catch CLIError.refused {}
        for invalid in [[], ["A", "A"], ["bad name"]] {
            declaration.credentials = ["dev": invalid]
            XCTAssertFalse(declaration.valid)
        }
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
            return .once
        })
        let pair = try await f.store.pairMCP(req, pid: 42, host: host)
        let caps = try await f.store.describeCapabilities(vault: req.vault, set: nil, source: "mcp",
            cwd: req.cwd, connection: pair, host: Script([], current: f.session).host)
        XCTAssertTrue(caps.sets.isEmpty)
        let script = Script([], current: f.session)
        do {
            _ = try await f.store.describeCapabilities(vault: req.vault, set: nil, source: "mcp",
                cwd: "/tmp/other", connection: pair, host: script.host)
            XCTFail("Listed capabilities outside the paired directory")
        } catch CLIError.refused {}
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.map(\.source), ["mcp_describe", "mcp_describe", "mcp_pair"])
        XCTAssertEqual(history.map(\.result), [.denied, .released, .released])
        XCTAssertEqual(history.map { $0.trace?.decision }, [nil, .scope, .approved])
        XCTAssertTrue(history.allSatisfy { $0.trace?.connectionID == pair.id })
        XCTAssertTrue(history.prefix(2).allSatisfy { $0.variables.isEmpty })
        XCTAssertTrue(history.allSatisfy { $0.trace?.bridgePID == pair.info.pid })
        XCTAssertEqual(history.first?.cwd, "/tmp/other")
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(history), as: UTF8.self).contains(pair.lease.uuidString))
        await f.store.lockAll()
        let active = await f.store.isActiveMCP(pair)
        XCTAssertFalse(active)
    }

    func testCapabilityDirectoryMustMatchPairingBytes() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        let req = RunRequest(vault: f.session.box.name, cwd: "/tmp/caf\u{e9}", op: "lease", source: "mcp",
                             lease: lease.uuidString, project: project)
        let pair = try await f.store.pairMCP(req, pid: 42, host: script.host)
        let other = "/tmp/cafe\u{301}"
        XCTAssertEqual(other, pair.info.directory)
        do {
            _ = try await f.store.describeCapabilities(vault: req.vault, set: nil, source: "mcp",
                                                       cwd: other, connection: pair, host: script.host)
            XCTFail()
        } catch CLIError.refused {}
        let records = try await f.store.cliAudit(f.session)
        let denied = try XCTUnwrap(records.first)
        XCTAssertEqual(denied.result, .denied)
        XCTAssertTrue(denied.cwd.utf8.elementsEqual(other.utf8))
    }

    func testCapabilityQueryCannotAttributeAnotherVaultToPairedBridge() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let other = try await f.store.createAndUnlock(name: "Other", password: "mock passphrase")
        do {
            _ = try await f.store.describeCapabilities(vault: other.box.name, set: nil, source: "mcp",
                                                       cwd: pair.info.directory, connection: pair, host: script.host)
            XCTFail()
        } catch CLIError.refused {}
        let records = try await f.store.cliAudit(other)
        XCTAssertEqual(records.first?.result, .denied)
        XCTAssertNil(records.first?.trace?.bridgePID)
        XCTAssertNil(records.first?.trace?.connectionID)
    }

    func testPairedSSHRequiresSingleUseAndChecksRevocation() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: UUID(), parents: [], session: f.session)
        let script = Script([.once, .session, .once, .once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let req = RunRequest(vault: "合成箱", argv: ["/usr/bin/git", "--version"], cwd: describe().cwd,
                             op: "ssh", source: "mcp", lease: lease.uuidString, sshKey: "deploy", project: project)
        let first = try await f.store.prepareSSHScope(req, connection: pair, host: script.host)
        XCTAssertTrue(first.selection.pairingApproved)
        do { _ = try await f.store.prepareSSHScope(req, connection: pair, host: script.host); XCTFail() } catch CLIError.refused {}
        let scope = try await f.store.prepareSSHScope(req, connection: pair, host: script.host)
        XCTAssertEqual(scope.blobs.count, 1)
        script.onApprove = { try await f.store.revokeMCP(pair.id, session: f.session) }
        do { _ = try await f.store.prepareSSHScope(req, connection: pair, host: script.host); XCTFail() } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.last?.connection, pair.info)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertTrue(history.allSatisfy { $0.trace?.bridgePID == pair.info.pid })
        let scopes = history.filter { $0.source == "mcp_ssh" }
        XCTAssertEqual(scopes.count, 4)
        let keys = try await f.store.heads(f.session)
        let fingerprint = try XCTUnwrap(VaultStore.sshAgentIdentities(keys).first?.fingerprint)
        XCTAssertTrue(scopes.allSatisfy { $0.trace?.sshFingerprint == fingerprint })
    }

    func testPairBindsBridgeAndDeclarationAndPauseEndsLease() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let changed = MCPProject(directoryID: "123", keys: ["mock-unapproved-key"])
        for (req, pid) in [(describe(), Int32(43)), (describe(changed), Int32(42))] {
            do { _ = try await f.store.pairedMCP(req, pid: pid); XCTFail() } catch CLIError.refused {}
        }
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.map(\.result), [.denied, .released])
        XCTAssertEqual(history.first?.trace?.connectionID, pair.id)
        XCTAssertEqual(history.first?.variables, ["scope-changed"])
        XCTAssertNil(history.first?.trace?.decision)
        let encoded = String(decoding: try JSONEncoder().encode(history), as: UTF8.self)
        XCTAssertFalse(encoded.contains("mock-unapproved-service") || encoded.contains(pair.lease.uuidString))
        let plain = RunRequest(vault: "合成箱", set: "dev", argv: ["/usr/bin/env"], source: "mcp")
        do { _ = try await f.store.releaseEnvironment(plain, host: script.host); XCTFail() } catch {}
        try await f.store.setAgentsPaused(true, session: f.session)
        do { _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host); XCTFail() } catch CLIError.refused {}
        try await f.store.setAgentsPaused(false, session: f.session)
        do { _ = try await f.store.pairedMCP(describe(), pid: 42); XCTFail() } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 1)
    }

    func testObservedCLIExpirationCannotBeUndoneByMovingClockBack() async throws {
        let start = Date()
        let clock = OSAllocatedUnfairLock(initialState: start)
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session, .deny], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let initial = try await f.store.activeGrants(f.session)
        let deadline = try XCTUnwrap(initial.first?.expires)
        clock.withLock { $0 = deadline }
        let expired = try await f.store.activeGrants(f.session)
        XCTAssertTrue(expired.isEmpty)
        clock.withLock { $0 = start }
        let afterRollback = try await f.store.activeGrants(f.session)
        XCTAssertTrue(afterRollback.isEmpty)
        do {
            _ = try await f.store.releaseEnvironment(request(), host: script.host)
            XCTFail("Expired grant must require a new approval")
        } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 2)
    }

    func testUnreadableRulesPreserveRevocationButCannotAuthorizeDelivery() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always, .session], current: f.session)
        let standing = request(cwd: "/tmp/mock")
        _ = try await f.store.releaseEnvironment(standing, host: script.host)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let grants = try await f.store.activeGrants(f.session)
        let temporary = try XCTUnwrap(grants.first { $0.expires != nil })
        let db = try Database(await f.store.url(f.session.box.name))
        let rules = try XCTUnwrap(db.localBlob("cli_rules"))
        try db.setLocalBlob("cli_rules", Data([1]))
        let partial = try await f.store.grantSnapshot(f.session)
        XCTAssertTrue(partial.rulesUnavailable)
        XCTAssertEqual(partial.grants, [temporary])
        for attempt in [standing, request()] {
            do {
                _ = try await f.store.releaseEnvironment(attempt, host: script.host)
                XCTFail("A management snapshot must never authorize delivery")
            } catch {}
        }
        XCTAssertEqual(script.approvals.count, 2)
        try await f.store.revokeGrant(temporary.id, session: f.session)
        let revoked = try await f.store.grantSnapshot(f.session)
        XCTAssertTrue(revoked.rulesUnavailable)
        XCTAssertTrue(revoked.grants.isEmpty)
        let event = try await f.store.cliAudit(f.session).first
        XCTAssertEqual(event?.result, .revoked)
        XCTAssertEqual(event?.trace?.grantID, temporary.id)
        try db.setLocalBlob("cli_rules", rules)
        let recovered = try await f.store.grantSnapshot(f.session)
        XCTAssertFalse(recovered.rulesUnavailable)
        XCTAssertEqual(recovered.grants, grants.filter { $0.expires == nil })
    }

    func testAccessExpirySurvivesUnreadableRulesAndClockRollback() async throws {
        let start = Date()
        let clock = OSAllocatedUnfairLock(initialState: start)
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.always, .session, .once, .deny], current: f.session)
        _ = try await f.store.releaseEnvironment(request(cwd: "/tmp/mock"), host: script.host)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let initial = try await f.store.activeGrants(f.session)
        let temporary = try XCTUnwrap(initial.first { $0.expires != nil })
        let deadline = try XCTUnwrap(temporary.expires)
        let db = try Database(await f.store.url(f.session.box.name))
        let rules = try XCTUnwrap(db.localBlob("cli_rules"))
        try db.setLocalBlob("cli_rules", Data([1]))
        let partial = try await f.store.mcpStatus(f.session)
        XCTAssertTrue(partial.savedPairingsUnavailable)
        XCTAssertEqual(partial.connections, [pair.info])
        clock.withLock { $0 = deadline }
        do {
            _ = try await f.store.activeGrants(f.session)
            XCTFail("Access must report unreadable rules")
        } catch {}
        clock.withLock { $0 = start }
        try db.setLocalBlob("cli_rules", rules)
        let remaining = try await f.store.activeGrants(f.session)
        XCTAssertEqual(remaining.map(\.id), initial.filter { $0.expires == nil }.map(\.id))
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertFalse(status.savedPairingsUnavailable)
        XCTAssertEqual(status.connections, [pair.info])
        let events = try await f.store.cliAudit(f.session).filter { $0.result == .expired }
        XCTAssertEqual(events.compactMap { $0.trace?.grantID }, [temporary.id])
        XCTAssertTrue(events.compactMap { $0.trace?.connectionID }.isEmpty)
        do {
            _ = try await f.store.releaseEnvironment(request(), host: script.host)
            XCTFail("Resuming after a failed refresh must require a new approval")
        } catch CLIError.refused {}
    }

    func testActivityAndStaleRevocationObserveEachCLIExpiryOnce() async throws {
        let start = Date()
        let clock = OSAllocatedUnfairLock(initialState: start)
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session, .session, .session], current: f.session)
        for name in ["first", "second", "third"] {
            _ = try await f.store.releaseEnvironment(request(cwd: "/tmp/" + name), host: script.host)
        }
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertEqual(grants.count, 3)
        let stale = try XCTUnwrap(grants.first)
        let deadline = try XCTUnwrap(stale.expires)
        clock.withLock { $0 = deadline }
        try await f.store.revokeGrant(stale.id, session: f.session)
        let history = try await f.store.cliAudit(f.session)
        let expired = history.filter { $0.result == .expired }
        XCTAssertEqual(expired.count, 3)
        XCTAssertTrue(expired.allSatisfy { $0.item == f.item })
        XCTAssertEqual(Set(expired.compactMap { $0.trace?.grantID }), Set(grants.map(\.id)))
        XCTAssertTrue(expired.allSatisfy { $0.source == "zv_session_expired" && $0.trace?.decision == nil })
        XCTAssertFalse(history.contains { $0.result == .revoked })
        clock.withLock { $0 = start }
        let remaining = try await f.store.activeGrants(f.session)
        XCTAssertTrue(remaining.isEmpty)
        let refreshed = try await f.store.cliAudit(f.session)
        XCTAssertEqual(refreshed, history)
    }

    func testActivityExpirySurvivesAuditDamageAndClockRollback() async throws {
        let start = Date()
        let clock = OSAllocatedUnfairLock(initialState: start)
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let db = try Database(await f.store.url(f.session.box.name))
        let damaged = Data([0, 1, 2])
        try db.setLocalBlob("cli_audit", damaged)
        clock.withLock { $0 = $0.addingTimeInterval(86400) }
        do {
            _ = try await f.store.cliAudit(f.session)
            XCTFail("Unreadable activity should report a failure")
        } catch {}
        clock.withLock { $0 = start }
        let grants = try await f.store.activeGrants(f.session)
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertTrue(grants.isEmpty)
        XCTAssertEqual(status.connections, [pair.info])
        XCTAssertEqual(try db.localBlob("cli_audit"), damaged)
    }

    func testMCPRevocationAndPauseAfterDayStillActOnPairing() async throws {
        for pause in [false, true] {
            let clock = OSAllocatedUnfairLock(initialState: Date())
            let f = try await fixture(now: { clock.withLock { $0 } })
            defer { try? FileManager.default.removeItem(at: f.root) }
            let script = Script([.once], current: f.session)
            let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
            clock.withLock { $0 = $0.addingTimeInterval(86400) }
            if pause { try await f.store.setAgentsPaused(true, session: f.session) }
            else { try await f.store.revokeMCP(pair.id, session: f.session) }
            let history = try await f.store.cliAudit(f.session)
            XCTAssertEqual(history.map(\.result), [pause ? .paused : .revoked, .released])
            XCTAssertEqual(history.first?.trace?.connectionID, pair.id)
        }
    }

    func testMCPHasNoFixedExpiryAndDisconnectIsTerminal() async throws {
        let start = Date()
        let clock = OSAllocatedUnfairLock(initialState: start)
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        clock.withLock { $0 = $0.addingTimeInterval(86400) }
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertEqual(status.connections, [pair.info])
        clock.withLock { $0 = start }
        try await f.store.revokeMCP(pair.id, session: f.session)
        let active = await f.store.isActiveMCP(pair)
        XCTAssertFalse(active)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.filter { $0.trace?.connectionID == pair.id && $0.result == .revoked }.count, 1)
        let replacement = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        await f.store.endCLILease(pair)
        let refreshed = try await f.store.mcpStatus(f.session)
        XCTAssertEqual(refreshed.connections, [replacement.info])
    }

    func testGlobalPauseContinuesAuditingOtherVaultsAfterOneFailure() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let other = try await f.store.createAndUnlock(name: "Mock other", password: f.password)
        let current = try await f.store.unlock(f.session.box, password: f.password)
        for session in [current, other] {
            let request = RunRequest(vault: session.box.name, cwd: "/private/tmp/project", op: "lease",
                                     source: "mcp", lease: UUID().uuidString, project: project)
            let script = Script([.once], current: session)
            _ = try await f.store.pairMCP(request, pid: 42, host: script.host)
        }
        let pairs = await Array(f.store.mcpPairs.values)
        XCTAssertEqual(pairs.count, 2)
        let damaged = try XCTUnwrap(pairs.first)
        let healthy = try XCTUnwrap(pairs.last)
        let db = try Database(await f.store.url(damaged.session.box.name))
        try db.setLocalBlob("cli_audit", Data([1, 2, 3]))
        do {
            try await f.store.setAgentsPaused(true, session: current)
            XCTFail("A partial audit failure must be reported")
        } catch AccessRevocationError.auditFailed {}
        let paused = try await f.store.mcpStatus(current).paused
        XCTAssertTrue(paused)
        let history = try await f.store.cliAudit(healthy.session)
        XCTAssertEqual(history.first?.result, .paused)
        XCTAssertEqual(history.first?.trace?.connectionID, healthy.id)
        try await f.store.setAgentsPaused(false, session: current)
        for session in [current, other] {
            let pairs = try await f.store.mcpStatus(session).connections
            XCTAssertTrue(pairs.isEmpty)
        }
    }

    func testPendingPairingRespectsVaultScopeAndGlobalPause() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let other = try await f.store.createAndUnlock(name: "Other", password: f.password)
        let session = try await f.store.unlock(f.session.box, password: f.password)
        let script = Script(Array(repeating: .once, count: 4), current: session)
        script.onApprove = { try await f.store.revokeAllCLIAuthorizations(other) }
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        try await f.store.revokeMCP(pair.id, session: session)
        for global in [false, true] {
            script.onApprove = {
                if global {
                    try await f.store.setAgentsPaused(true, session: other)
                    try await f.store.setAgentsPaused(false, session: other)
                } else {
                    try await f.store.revokeAllCLIAuthorizations(session)
                }
            }
            do { _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host); XCTFail() }
            catch CLIError.refused {}
        }
        script.onApprove = nil
        _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        XCTAssertEqual(script.approvals.count, 4)
    }

    func testPauseAuditsActiveConnectionWithoutLease() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        try await f.store.setAgentsPaused(true, session: f.session)
        let history = try await f.store.cliAudit(f.session).filter { $0.trace?.connectionID == pair.id }
        XCTAssertEqual(history.map { $0.trace?.decision }, [.paused, .approved])
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(history), as: UTF8.self).contains(pair.lease.uuidString))
        XCTAssertEqual(history.map(\.result), [.paused, .released])
        do { _ = try await f.store.pairedMCP(describe(), pid: 42); XCTFail() } catch CLIError.refused {}
    }

    func testReusedLeaseCannotRedirectPendingOperationsToNewPairing() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: UUID(), parents: [], session: f.session)
        let original = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: Script([.once], current: f.session).host)
        let retry = describe(op: "lease")
        let bridge = Script([.once, .once], current: f.session)
        let interrupted = CLIHost(session: {
            await f.store.endCLILease(original)
            do { _ = try await f.store.pairMCP(retry, pid: 43, host: bridge.host) }
            catch { XCTFail("Mock reconnect failed") }
            return f.session
        }, unlock: { _ in XCTFail("A paired request cannot unlock"); throw VaultError.locked },
           approve: { _ in XCTFail("Stale approval"); return .once })
        let ssh = RunRequest(vault: retry.vault, argv: ["/usr/bin/git", "--version"], cwd: retry.cwd,
                             op: "ssh", source: "mcp", lease: retry.lease, sshKey: "deploy", project: project)
        do { _ = try await f.store.prepareSSHScope(ssh, connection: original, host: interrupted); XCTFail() }
        catch CLIError.refused {}
        let denied = try await f.store.cliAudit(f.session).filter { $0.result == .denied }
        XCTAssertEqual(denied.map(\.source), ["mcp_ssh"])
        XCTAssertTrue(denied.allSatisfy { $0.trace?.connectionID == original.id && $0.trace?.bridgePID == 42 })
        let replacement = try await f.store.pairedMCP(ssh, pid: 43)
        XCTAssertNotEqual(original.id, replacement.id)
        XCTAssertEqual(original.lease, replacement.lease)
        let first = try await f.store.prepareSSHScope(ssh, connection: replacement, host: bridge.host)
        XCTAssertEqual(first.selection.connectionID, replacement.id)
        XCTAssertTrue(first.selection.pairingApproved)
        _ = try await f.store.prepareSSHScope(ssh, connection: replacement, host: bridge.host)
        XCTAssertEqual(bridge.approvals.last?.connection?.id, replacement.id)
    }

    func testPairedOperationsNeverTriggerUnlockWhenHostSessionDisappears() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: Script([.once], current: f.session).host)
        let locked = Script([], current: nil)
        do {
            _ = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, source: "mcp",
                                                       cwd: pair.info.directory, connection: pair, host: locked.host)
            XCTFail()
        } catch CLIError.refused {}
        XCTAssertEqual(locked.unlocks, 0)
        XCTAssertTrue(locked.approvals.isEmpty)
    }

    func testEnvironmentMetadataSkipsMalformedSetsAndKeepsLiteralValues() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let malformed = Entry(kind: .environment, title: "broken", secret: "A=first\nA=second")
        try await f.store.save(malformed, item: UUID(), parents: [], session: f.session)
        let script = Script([], current: f.session)
        let list = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, host: script.host)
        XCTAssertEqual(list.sets.map(\.name), ["dev"])
        let request = RunRequest(vault: f.session.box.name, set: "broken", argv: ["/usr/bin/env"], cwd: "/private/tmp/project", directoryID: String(repeating: "a", count: 32), vars: nil)
        do { _ = try await f.store.releaseEnvironment(request, host: script.host); XCTFail("Released malformed set") }
        catch AssetError.environment {}
        XCTAssertTrue(script.approvals.isEmpty)
        let literal = "\u{301}mock=a=b  "
        let values = try EnvironmentSet.parse("# comment\r\nA=\(literal)\r\n_B=")
        XCTAssertTrue(try XCTUnwrap(values["A"]).utf8.elementsEqual(literal.utf8))
        XCTAssertEqual(values["_B"], "")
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
        XCTAssertFalse(json.contains("synthetic-token") || json.contains("synthetic-note") || json.contains("SHA256:"))
        let none = try await f.store.describeCapabilities(vault: "合成箱", set: "absent", host: script.host)
        XCTAssertTrue(none.sets.isEmpty)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.map(\.source), ["zv_describe", "zv_describe"])
        XCTAssertTrue(history.allSatisfy { $0.trace?.decision == .scope && $0.variables.isEmpty })
        let encoded = String(decoding: try JSONEncoder().encode(history), as: UTF8.self)
        XCTAssertFalse(encoded.contains("API_TOKEN") || encoded.contains("synthetic-token") || encoded.contains("deploy"))
    }

    func testSSHScopeResolvesOnlyTheNamedKey() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([], current: f.session)
        for name in ["deploy", "other"] {
            try await f.store.save(Entry(kind: .ssh, title: name, secret: try SSHIdentity.generate(.ed25519)),
                                   item: UUID(), parents: [], session: f.session)
        }
        let scope = try await f.store.prepareSSHScope(RunRequest(vault: "合成箱", op: "ssh", sshKey: "deploy"), host: script.host)
        XCTAssertEqual(scope.blobs.count, 1)
        do { _ = try await f.store.prepareSSHScope(RunRequest(vault: "合成箱", op: "ssh", sshKey: "missing"), host: script.host); XCTFail() }
        catch AssetError.environment {}
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.map(\.source), ["zv_ssh", "zv_ssh"].reversed())
        XCTAssertEqual(events.map(\.result), [.failed, .released])
        XCTAssertNil(events.first?.trace?.sshFingerprint)
        XCTAssertNotNil(events.last?.trace?.sshFingerprint)
        XCTAssertTrue(events.allSatisfy { $0.trace?.bridgePID == nil })
    }

    func testApprovalPreviewsEscapeFormattingWithoutChangingDeliveryOrAudit() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let connection = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: Script([.once], current: f.session).host)
        let script = Script([.once, .once, .once], current: f.session)
        let value = "mock-private-参数\u{202e}ABC\u{2028}\u{e0001}\\u202E\n"
        let cli = RunRequest(vault: f.session.box.name, set: "dev", argv: ["/usr/bin/env", value],
                             directoryID: String(repeating: "b", count: 32))
        _ = try await f.store.releaseEnvironment(cli, host: script.host)
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: UUID(), parents: [], session: f.session)
        let ssh = RunRequest(vault: f.session.box.name, argv: ["/usr/bin/git", value], cwd: connection.info.directory,
                             op: "ssh", source: "mcp", lease: lease.uuidString, sshKey: "deploy", project: project)
        _ = try await f.store.prepareSSHScope(ssh, connection: connection, host: script.host)
        XCTAssertEqual(script.approvals.map(\.source), ["zv", "mcp_ssh"])
        for request in script.approvals {
            let preview = try XCTUnwrap(request.requestPreview)
            XCTAssertNil(preview.rangeOfCharacter(from: .init(charactersIn: "\u{202E}\u{2028}\u{E0001}")))
            XCTAssertTrue(preview.contains("参数"))
            let bytes = Data(preview.utf8)
            XCTAssertEqual(try JSONDecoder().decode([String].self, from: bytes), request.argv)
        }
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(audit), as: UTF8.self).contains("mock-private"))
    }

    #if os(macOS)
    func testAgentScopeFiltersIdentitiesAndSignatures() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        var entry = Entry(kind: .ssh, title: "mock", secret: try SSHIdentity.generate(.ed25519))
        entry.sshComment = "mock-private"
        let item = UUID()
        try await f.store.save(entry, item: item, parents: [], session: f.session)
        let request = RunRequest(vault: f.session.box.name, op: "ssh", sshKey: entry.title)
        let scope = try await f.store.prepareSSHScope(request, host: Script([], current: f.session).host)
        let key = try SSHIdentity(entry.secret).publicBlob
        let unexpected: @Sendable () async throws -> Data = { XCTFail("Unexpected signature request"); return Data() }
        let listing = try await f.store.scopedAgentReply(Data([11]), scope: scope, sign: unexpected)
        XCTAssertEqual(listing, Data([12]) + SSHWire.word(1) + SSHWire.field(key) + SSHWire.text(""))
        func sign(_ blob: Data) -> Data { Data([13]) + SSHWire.field(blob) + SSHWire.field(Data()) + SSHWire.word(0) }
        for denied in [sign(Data("other".utf8)), Data([17]), Data([11, 0])] {
            do { _ = try await f.store.scopedAgentReply(denied, scope: scope, sign: unexpected); XCTFail() }
            catch AssetError.key {}
        }
        let response = try await f.store.scopedAgentReply(sign(key), scope: scope) { Data([14]) }
        XCTAssertEqual(response, Data([14]))
        let original = entry
        do {
            _ = try await f.store.scopedAgentReply(sign(key), scope: scope) {
                var renamed = original
                renamed.title = "other"
                try await f.store.save(renamed, item: item, parents: [scope.revision], session: f.session)
                return Data([14])
            }
            XCTFail("Delivered after rename")
        } catch VaultError.changed {}
        do { _ = try await f.store.scopedAgentReply(Data([11]), scope: scope, sign: unexpected); XCTFail() }
        catch VaultError.changed {}
    }
    #endif

    func testAccessAuditRecoveryRequiresUnchangedDamageAndCommitsAtomically() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let path = await f.store.url(f.session.box.name)
        let db = try Database(path)
        let script = Script([.always, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let rules = try XCTUnwrap(db.localBlob("cli_rules"))
        let damaged = Data([0xAB, 0xCD])
        try db.setLocalBlob("cli_audit", damaged)
        guard case let .damaged(preview) = try await f.store.cliAuditHistory(f.session) else {
            return XCTFail("Missing repair preview")
        }
        func recover(_ password: String) async throws {
            try await f.store.recoverAuditHistory(preview, session: f.session, password: password)
        }
        do { try await recover("wrong"); XCTFail("Wrong password") } catch VaultError.authentication {}
        try db.setLocalBlob("cli_audit", Data())
        guard case .damaged = try await f.store.cliAuditHistory(f.session) else {
            return XCTFail("An empty blob is not an empty history")
        }
        do { try await recover(f.password); XCTFail("Stale preview") } catch VaultError.changed {}
        XCTAssertFalse(try db.hasArchivedAudit(.access))
        try db.setLocalBlob("cli_audit", damaged)
        try db.execute("CREATE TRIGGER fail_reset BEFORE INSERT ON cli_audit BEGIN SELECT RAISE(ABORT,'mock'); END;")
        do { try await recover(f.password); XCTFail("Expected rollback") } catch VaultError.io {}
        XCTAssertFalse(try db.hasArchivedAudit(.access))
        XCTAssertEqual(try db.auditData(.access), damaged)
        try db.execute("DROP TRIGGER fail_reset")
        try await recover(f.password)
        XCTAssertEqual(try db.localBlob("cli_rules"), rules)
        XCTAssertFalse(try db.hasArchivedAudit(.ssh))
        XCTAssertNil(try db.auditData(.ssh))
        let fresh = try await f.store.cliAuditHistory(f.session)
        XCTAssertEqual(fresh, .available(events: [], hasArchivedHistory: true))
        _ = try await f.store.releaseEnvironment(request(cwd: "/tmp/mock"), host: script.host)
        let events = try await f.store.cliAudit(f.session)
        XCTAssertFalse(events.isEmpty)
    }
}

extension CLIAuthorizationTests {
    func testFullApprovalQueueLeavesNoDecisionGrantOrPairAndAllowsRetry() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let host = CLIHost(session: { f.session }, unlock: { _ in throw VaultError.locked },
                           approve: { _ in throw ApprovalError.queueFull })
        do { _ = try await f.store.releaseEnvironment(request(), host: host); XCTFail() }
        catch ApprovalError.queueFull {}
        let req = describe(op: "lease")
        do { _ = try await f.store.pairMCP(req, pid: 42, host: host); XCTFail() }
        catch ApprovalError.queueFull {}
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.count, 2)
        XCTAssertEqual(Set(events.map(\.source)), ["zv", "mcp_pair"])
        for event in events {
            XCTAssertEqual(event.result, .queueFull)
            let trace = try XCTUnwrap(event.trace)
            XCTAssertNil(trace.decision)
            XCTAssertNil(trace.decided)
            XCTAssertNil(trace.connectionID)
            XCTAssertNil(trace.grantID)
        }
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertTrue(grants.isEmpty)
        let connections = try await f.store.mcpStatus(f.session).connections
        XCTAssertTrue(connections.isEmpty)
        let retry = Script([.once, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: retry.host)
        _ = try await f.store.pairMCP(req, pid: 42, host: retry.host)
        XCTAssertEqual(retry.approvals.count, 2)
    }
}

extension CLIAuthorizationTests {
    func testMCPUnlockOnlyAttributesExplicitRejectionToUser() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let cases: [(Error, CLIAuditEvent.Result, AccessTrace.Decision?)] = [
            (ApprovalError.denied, .denied, .denied),
            (CLIError.refused, .denied, nil),
            (CancellationError(), .cancelled, nil),
            (CLIError.timedOut, .timedOut, nil),
            (ApprovalError.queueFull, .queueFull, nil)
        ]
        for (index, sample) in cases.enumerated() {
            let (failure, result, decision) = sample
            let host = CLIHost(session: { nil }, unlock: { _ in throw failure }, approve: { _ in
                XCTFail("Failed unlock must not reach pairing approval")
                return .deny
            })
            let pid = Int32(100 + index)
            do { _ = try await f.store.pairMCP(describe(op: "lease"), pid: pid, host: host); XCTFail() }
            catch { XCTAssertEqual(CLIAuditEvent.Result(error: error), result) }
            let events = try await f.store.cliAudit(f.session)
            let event = try XCTUnwrap(events.first { $0.trace?.bridgePID == pid })
            XCTAssertEqual(event.result, result)
            XCTAssertEqual(event.trace?.decision, decision)
            XCTAssertEqual(event.trace?.decided != nil, decision != nil)
            XCTAssertNil(event.trace?.connectionID)
        }
        let connections = try await f.store.mcpStatus(f.session).connections
        XCTAssertTrue(connections.isEmpty)
    }
}

extension CLIAuthorizationTests {
    func testLockedPairingRecordsOneAttemptBeforeUnlockEvenWithDamagedNeighbor() async throws {
        let key = SymmetricKey(size: .bits256)
        let f = try await fixture(directoryKey: key)
        defer { try? FileManager.default.removeItem(at: f.root) }
        try Data([0]).write(to: f.root.appendingPathComponent("mock-unreadable.sqlite"))
        await f.store.lockAll()
        let pendingID = OSAllocatedUnfairLock<UUID?>(initialState: nil)
        let script = Script([], current: nil)
        script.relock = {
            let reopened = try VaultStore(directory: f.root, directoryKey: key)
            let session = try await reopened.unlock(f.session.box, password: f.password)
            let events = try await reopened.cliAudit(session)
            XCTAssertEqual(events.map(\.result), [.unfinished])
            let pending = try XCTUnwrap(events.first)
            XCTAssertEqual(pending.source, "mcp_pair")
            XCTAssertEqual(pending.trace?.bridgePID, 42)
            XCTAssertNil(pending.trace?.decision)
            XCTAssertNil(pending.trace?.connectionID)
            pendingID.withLock { $0 = pending.id }
            let connections = try await reopened.mcpStatus(session).connections
            XCTAssertTrue(connections.isEmpty)
            await reopened.lockAll()
            throw ApprovalError.denied
        }
        do { _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host); XCTFail() }
        catch CLIError.refused {}
        XCTAssertEqual(script.unlocks, 1)
        XCTAssertTrue(script.approvals.isEmpty)
        let session = try await f.store.unlock(f.session.box, password: f.password)
        let events = try await f.store.cliAudit(session)
        XCTAssertEqual(events.map(\.result), [.denied])
        XCTAssertEqual(events.first?.trace?.decision, .denied)
        XCTAssertEqual(events.first?.id, pendingID.withLock { $0 })
    }

    func testUnreadableAccessAuditStopsBeforeCLIUnlockAndPreservesDamage() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        await f.store.lockAll()
        let db = try Database(await f.store.url(f.session.box.name))
        let damage = Data([1, 2, 3])
        try db.setLocalBlob("cli_audit", damage)
        let script = Script([], current: nil)
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() } catch {}
        XCTAssertEqual(script.unlocks, 0)
        XCTAssertTrue(script.approvals.isEmpty)
        XCTAssertEqual(try db.localBlob("cli_audit"), damage)
    }
}

extension CLIAuthorizationTests {
    func testUnlockCannotRetargetPendingRequestToNewBoxWithSameName() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let file = await f.store.url(f.session.box.name)
        await f.store.lockAll()
        let script = Script([], current: nil)
        script.relock = {
            try FileManager.default.moveItem(at: file, to: f.root.appendingPathComponent("mock-old-box"))
            return try await f.store.createAndUnlock(name: f.session.box.name, password: f.password)
        }
        do {
            _ = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, host: script.host)
            XCTFail("Request followed a different vault with the same name")
        } catch VaultError.changed {}
        let replacement = try XCTUnwrap(script.current)
        XCTAssertNotEqual(replacement.box.id, f.session.box.id)
        let records = try await f.store.cliAudit(replacement)
        XCTAssertTrue(records.isEmpty)
    }
}

extension CLIAuthorizationTests {
    func testInvalidScopeNamesCannotPromptForUnlock() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        await f.store.lockAll()
        let script = Script([], current: nil)
        let vault = f.session.box.name
        for name in ["  ", "mock\nallow", "mock\u{202E}", "mock\u{2028}", "mock\u{2029}", String(repeating: "界", count: 86)] {
            let run = RunRequest(vault: vault, set: name, argv: ["/usr/bin/env"], directoryID: request().directoryID)
            let ssh = RunRequest(vault: vault, op: "ssh", sshKey: name)
            do { _ = try await f.store.releaseEnvironment(run, host: script.host); XCTFail() } catch CLIError.refused {}
            do { _ = try await f.store.describeCapabilities(vault: vault, set: name, host: script.host); XCTFail() } catch CLIError.refused {}
            do { _ = try await f.store.prepareSSHScope(ssh, host: script.host); XCTFail() } catch AssetError.environment {}
        }
        XCTAssertEqual(script.unlocks, 0)
        XCTAssertTrue(script.approvals.isEmpty)
        XCTAssertTrue(AgentPolicy.scopeName(String(repeating: "界", count: 85) + "a"))
    }
}

extension CLIAuthorizationTests {
    func testDuplicateDuringApprovalStopsDeliveryAndGrant() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session], current: f.session)
        script.onApprove = {
            let duplicate = Entry(kind: .environment, title: "dev", secret: "MOCK=value")
            try await f.store.save(duplicate, item: UUID(), parents: [], session: f.session)
        }
        do { _ = try await f.store.releaseEnvironment(request(), host: script.host); XCTFail() }
        catch VaultError.changed {}
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertTrue(grants.isEmpty)
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertEqual(audit.count, 1)
        XCTAssertNotEqual(audit.first?.result, .released)
        XCTAssertNil(audit.first?.trace?.grantID)
        let caps = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, host: script.host)
        XCTAssertTrue(caps.sets.isEmpty)
    }

    func testCapabilityNamesAreUniqueWithinEachKind() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([], current: f.session)
        for name in ["dev", "duplicate", "duplicate", "mock\u{202e}"] {
            let key = Entry(kind: .ssh, title: name, secret: try SSHIdentity.generate(.ed25519))
            try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        }
        let caps = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, host: script.host)
        XCTAssertEqual(caps.sets.map(\.name), ["dev"])
        XCTAssertEqual(caps.sshKeys.map(\.name), ["dev"])
        let ssh = RunRequest(vault: f.session.box.name, op: "ssh", sshKey: "duplicate")
        do { _ = try await f.store.prepareSSHScope(ssh, host: script.host); XCTFail() }
        catch AssetError.environment {}
        XCTAssertTrue(script.approvals.isEmpty)
    }
}

extension CLIAuthorizationTests {
    func testDuplicateKeyDuringMCPApprovalCannotIssueScope() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        let script = Script([.once, .once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        _ = try await f.store.prepareSSHScope(mockSSHRequest("first", lease: lease), connection: pair, host: script.host)
        script.onApprove = {
            try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        }
        let req = RunRequest(vault: f.session.box.name, argv: ["/usr/bin/git", "--version"], cwd: pair.info.directory,
                             op: "ssh", source: "mcp", lease: lease.uuidString, sshKey: "deploy", project: project)
        do { _ = try await f.store.prepareSSHScope(req, connection: pair, host: script.host); XCTFail() }
        catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 2)
        let history = try await f.store.cliAudit(f.session)
        XCTAssertEqual(history.first?.result, .denied)
    }
}

extension CLIAuthorizationTests {
    func testSSHCapabilitiesAndScopeAgreeOnInvalidAndRepeatedPublicKeys() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let secret = try SSHIdentity.generate(.ed25519)
        for (name, value) in [("mock-invalid", "invalid"), ("deploy", secret), ("alias", secret),
                              ("other", try SSHIdentity.generate(.ed25519))] {
            try await f.store.save(Entry(kind: .ssh, title: name, secret: value), item: UUID(), parents: [], session: f.session)
        }
        let script = Script([], current: f.session)
        let caps = try await f.store.describeCapabilities(vault: f.session.box.name, set: nil, host: script.host)
        XCTAssertEqual(caps.sshKeys.map(\.name), ["other"])
        for name in ["mock-invalid", "deploy", "alias"] {
            let req = RunRequest(vault: f.session.box.name, op: "ssh", sshKey: name)
            do { _ = try await f.store.prepareSSHScope(req, host: script.host); XCTFail() }
            catch AssetError.environment {}
        }
        let req = RunRequest(vault: f.session.box.name, op: "ssh", sshKey: "other")
        let scope = try await f.store.prepareSSHScope(req, host: script.host)
        XCTAssertEqual(scope.blobs.count, 1)
        XCTAssertTrue(script.approvals.isEmpty)
    }
}

extension CLIAuthorizationTests {
    func testSSHScopeCannotFollowReimportOrReunlock() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let entry = Entry(kind: .ssh, title: "mock", secret: try SSHIdentity.generate(.ed25519))
        let item = UUID()
        try await f.store.save(entry, item: item, parents: [], session: f.session)
        let request = RunRequest(vault: f.session.box.name, op: "ssh", sshKey: entry.title)
        let host = Script([], current: f.session).host
        let old = try await f.store.prepareSSHScope(request, host: host)
        try await f.store.save(nil, item: item, parents: [old.revision], session: f.session)
        try await f.store.save(entry, item: UUID(), parents: [], session: f.session)
        let replacement = try await f.store.prepareSSHScope(request, host: host)
        XCTAssertEqual(replacement.blobs, old.blobs)
        XCTAssertNotEqual(replacement.item, old.item)
        do { _ = try await f.store.scopedAgentReply(Data([11]), scope: old) { Data() }; XCTFail() }
        catch VaultError.changed {}
        await f.store.lock(f.session.box)
        let reopened = try await f.store.unlock(f.session.box, password: f.password)
        do { _ = try await f.store.scopedAgentReply(Data([11]), scope: replacement) { Data() }; XCTFail() }
        catch CLIError.refused {}
        let fresh = try await f.store.prepareSSHScope(request, host: Script([], current: reopened).host)
        let result = try await f.store.scopedAgentReply(Data([11]), scope: fresh) { Data() }
        XCTAssertEqual(result.first, 12)
    }
}

extension CLIAuthorizationTests {
    func testScopedSignatureRequiresLivePairAfterUnrelatedEdit() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let entry = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(entry, item: UUID(), parents: [], session: f.session)
        let script = Script([.once, .once], current: f.session)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let request = RunRequest(vault: f.session.box.name, argv: ["/usr/bin/git", "--version"], cwd: pair.info.directory,
                                 op: "ssh", source: "mcp", lease: lease.uuidString, sshKey: entry.title, project: project)
        let scope = try await f.store.prepareSSHScope(request, connection: pair, host: script.host)
        XCTAssertNotNil(script.approvals.last?.pairingKeys["deploy"])
        let other = Entry(kind: .ssh, title: "other", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(other, item: UUID(), parents: [], session: f.session)
        let key = try XCTUnwrap(scope.blobs.first)
        let listing = try await f.store.scopedAgentReply(Data([11]), scope: scope) { XCTFail(); return Data() }
        XCTAssertEqual(listing, Data([12]) + SSHWire.word(1) + SSHWire.field(key) + SSHWire.text(""))
        let packet = Data([13]) + SSHWire.field(key) + SSHWire.field(Data([1])) + SSHWire.word(0)
        do {
            _ = try await f.store.scopedAgentReply(packet, scope: scope) {
                try await f.store.revokeMCP(pair.id, session: f.session)
                return Data([14])
            }
            XCTFail("Revoked pairing received a signature")
        } catch CLIError.refused {}
        let active = await f.store.isActiveSSHScope(scope)
        XCTAssertFalse(active)
    }
}

extension CLIAuthorizationTests {
    private func commandPair(_ f: Fixture, script: Script, sets: [String: [String]] = ["dev": ["API_TOKEN"]],
                             ssh: Bool = false) async throws -> (MCPPairing, RunRequest) {
        let declaration = MCPProject(directoryID: "123", keys: ssh ? ["deploy"] : [],
                                     credentials: sets, clean: false)
        let pair = try await f.store.pairMCP(describe(declaration, op: "lease"), pid: 42, host: script.host)
        var command = RunRequest(vault: f.session.box.name, argv: ["/usr/bin/git", "--version"],
                                 cwd: pair.info.directory, op: "execute", source: "mcp", lease: lease.uuidString,
                                 sshKey: ssh ? "deploy" : nil, project: declaration)
        command.execution = MCPExecution(sets: sets.keys.sorted(), environment: ["API_TOKEN=mock-inherited"],
                                         identity: String(repeating: "a", count: 64))
        return (pair, command)
    }

    private var commandSuccess: MCPCommandResult {
        MCPCommandResult(exitCode: 0, outputWithheld: true, error: nil)
    }

    func testMCPCommandSingleUseRequiresFreshApprovalAndAuditsOnlyNames() async throws {
        let f = try await fixture(localizeAuthentication: { "mock-system " + $0 })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .once, .deny], current: f.session)
        let (pair, command) = try await commandPair(f, script: script)
        var permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        XCTAssertEqual(f.prompts.reason.withLock { $0 }, "mock-system 确认 MCP 执行已批准的命令「git」")
        XCTAssertEqual(script.approvals.last?.argv, ["/usr/bin/git", "--version"])
        XCTAssertEqual(try XCTUnwrap(permit.input).values.keys.sorted(), ["API_TOKEN"])
        XCTAssertEqual(script.approvals.last?.overriddenVariables, ["API_TOKEN"])
        XCTAssertEqual(permit.input?.output, false)
        var payload = try permit.takePayload(socket: nil)
        payload.resetBytes(in: payload.indices)
        XCTAssertNil(permit.input)
        XCTAssertThrowsError(try permit.takePayload(socket: nil))
        let checkpoint = try await f.store.cliAudit(f.session).first
        XCTAssertEqual(checkpoint?.result, .unfinished)
        try await f.store.finishMCPCommand(permit, result: commandSuccess)
        do {
            _ = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
            XCTFail("A single approval authorized a second command")
        } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 3)
        let events = try await f.store.cliAudit(f.session).filter { $0.source == "mcp_run" }
        XCTAssertEqual(events.count, 2)
        let finished = try XCTUnwrap(events.first { $0.id == checkpoint?.id })
        XCTAssertEqual(finished.trace?.exitCode, 0)
        XCTAssertEqual(finished.result, .released)
        XCTAssertEqual(finished.variables, ["API_TOKEN"])
        let encoded = try JSONEncoder().encode(events)
        for marker in ["mock-inherited", "synthetic-token-a", "synthetic-token-b"] {
            XCTAssertNil(encoded.range(of: Data(marker.utf8)))
        }
    }

    func testMCPCommandAuditFailureBlocksPermitAndFinalReply() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .once, .once], current: f.session)
        let (pair, command) = try await commandPair(f, script: script)
        let url = await f.store.url(f.session.box.name)
        let trigger = "CREATE TRIGGER fail_mcp BEFORE INSERT ON cli_audit BEGIN SELECT RAISE(ABORT, 'mock audit failure'); END;"
        script.onApprove = { try Database(url).execute(trigger) }
        do {
            _ = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
            XCTFail("Issued a permit after audit failure")
        } catch VaultError.io {}
        try Database(url).execute("DROP TRIGGER fail_mcp")
        script.onApprove = nil
        let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        try Database(url).execute(trigger)
        do {
            try await f.store.finishMCPCommand(permit, result: commandSuccess)
            XCTFail("Confirmed a command whose result could not be audited")
        } catch VaultError.io {}
        try Database(url).execute("DROP TRIGGER fail_mcp")
        let checkpoint = try await f.store.cliAudit(f.session).first
        XCTAssertEqual(checkpoint?.result, .unfinished)
        XCTAssertNil(checkpoint?.trace?.exitCode)
    }

    func testMCPCommandCancellationDuringApprovalKeepsPairButRequiresRetry() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .once, .once], current: f.session)
        let (pair, command) = try await commandPair(f, script: script)
        script.onApprove = { withUnsafeCurrentTask { $0?.cancel() } }
        let task = Task { try await f.store.prepareMCPCommand(command, pair: pair, host: script.host) }
        do { _ = try await task.value; XCTFail("Cancelled command was approved") }
        catch is CancellationError {}
        script.onApprove = nil
        let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        XCTAssertEqual(script.approvals.count, 3)
        try await f.store.finishMCPCommand(permit, result: commandSuccess)
    }

    func testMCPCommandLateSuccessRejectedAfterConnectionOrSessionEnds() async throws {
        enum Change: CaseIterable { case disconnect, lock, switchVault, replaceSession }
        for change in Change.allCases {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let script = Script([.once, .once], current: f.session)
            let (pair, command) = try await commandPair(f, script: script)
            let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
            switch change {
            case .disconnect: try await f.store.revokeMCP(pair.id, session: f.session)
            case .lock: await f.store.lockAll()
            case .switchVault:
                await f.store.lock(f.session.box)
                let other = try await f.store.createAndUnlock(name: "mock-other", password: f.password)
                script.current = other
            case .replaceSession: script.current = try await f.store.unlock(f.session.box, password: f.password)
            }
            let active = await f.store.commandIsActive(permit)
            XCTAssertFalse(active, "\(change)")
            do {
                try await f.store.finishMCPCommand(permit, result: commandSuccess)
                XCTFail("Accepted late success after \(change)")
            } catch CLIError.refused {}
        }
    }
}

extension CLIAuthorizationTests {
    func testMCPCommandRechecksEverySetAndSelectedKeyBeforeAndAfterApproval() async throws {
        for rotateKey in [false, true] {
            for duringApproval in [false, true] {
                let f = try await fixture()
                defer { try? FileManager.default.removeItem(at: f.root) }
                let regionID = UUID(), keyID = UUID()
                let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
                try await f.store.save(key, item: keyID, parents: [], session: f.session)
                let region = Entry(kind: .environment, title: "region", secret: "REGION=mock-west")
                try await f.store.save(region, item: regionID, parents: [], session: f.session)
                let script = Script([.once, .once], current: f.session)
                let sets = ["dev": ["API_TOKEN"], "region": ["REGION"]]
                let (pair, command) = try await commandPair(f, script: script, sets: sets, ssh: true)
                let rotate: @Sendable () async throws -> Void = {
                    let item = rotateKey ? keyID : regionID
                    let head = try await f.store.heads(f.session).first { $0.item == item }
                    // SSH private key material is immutable. Renaming changes the selected revision.
                    let replacement = rotateKey
                        ? Entry(kind: .ssh, title: "renamed", secret: key.secret)
                        : Entry(kind: .environment, title: "region", secret: "REGION=mock-east")
                    try await f.store.save(replacement, item: item, parents: [XCTUnwrap(head).id], session: f.session)
                }
                if duringApproval {
                    script.onApprove = rotate
                    do {
                        _ = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
                        XCTFail("Stale combined scope issued a permit")
                    } catch VaultError.changed {}
                } else {
                    let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
                    XCTAssertEqual(permit.input?.values.keys.sorted(), ["API_TOKEN", "REGION"])
                    let scoped = try XCTUnwrap(permit.ssh)
                    XCTAssertEqual(scoped.item, keyID)
                    XCTAssertEqual(scoped.blobs, [try SSHIdentity(key.secret).publicBlob])
                    XCTAssertEqual(scoped.pair?.id, pair.id)
                    try await rotate()
                    let active = await f.store.commandIsActive(permit)
                    XCTAssertFalse(active)
                    do {
                        try await f.store.finishMCPCommand(permit, result: commandSuccess)
                        XCTFail("Stale combined scope returned a result")
                    } catch CLIError.refused {}
                }
                XCTAssertEqual(script.approvals.count, 2)
                XCTAssertEqual(script.approvals.last?.selectedSets, sets)
                XCTAssertNotNil(script.approvals.last?.keyFingerprint)
            }
        }
    }

    func testMCPCommandInvalidCombinationNeverRequestsApproval() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let other = Entry(kind: .environment, title: "other", secret: "API_TOKEN=mock-other")
        try await f.store.save(other, item: UUID(), parents: [], session: f.session)
        let script = Script([.once], current: f.session)
        let (pair, command) = try await commandPair(f, script: script,
            sets: ["dev": ["API_TOKEN"], "other": ["API_TOKEN"]])
        for selection in [["dev", "dev"], ["dev", "other"], ["dev", "missing"]] {
            var modified = command
            modified.execution = MCPExecution(sets: selection, environment: [], identity: String(repeating: "a", count: 64))
            do {
                _ = try await f.store.prepareMCPCommand(modified, pair: pair, host: script.host)
                XCTFail("Invalid command obtained partial access")
            } catch CLIError.refused {} catch AssetError.environment {}
        }
        XCTAssertEqual(script.approvals.count, 1)
    }
}

extension CLIAuthorizationTests {
    func testMCPCommandGrantMatchesExactRequestExpiresAndRevokesInFlight() async throws {
        let start = Date()
        let clock = OSAllocatedUnfairLock(initialState: start)
        let f = try await fixture(now: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .session, .deny, .deny, .session], current: f.session)
        let (pair, command) = try await commandPair(f, script: script)
        let first = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        try await f.store.finishMCPCommand(first, result: commandSuccess)
        clock.withLock { $0 = start.addingTimeInterval(599) }
        let reused = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        XCTAssertEqual(reused.attempt.trace.grantID, first.attempt.id)
        XCTAssertEqual(reused.attempt.trace.decision, .sessionReuse)
        XCTAssertEqual(script.approvals.count, 2)
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertEqual(grants.first?.expires, start.addingTimeInterval(600))
        for changeIdentity in [true, false] {
            var other = RunRequest(vault: command.vault, argv: changeIdentity ? command.argv : command.argv + ["extra"],
                                   cwd: command.cwd, op: "execute", source: "mcp", lease: lease.uuidString, project: command.project)
            other.execution = changeIdentity ? MCPExecution(sets: ["dev"], environment: ["API_TOKEN=mock-inherited"],
                identity: String(repeating: "b", count: 64)) : command.execution
            do {
                _ = try await f.store.prepareMCPCommand(other, pair: pair, host: script.host)
                XCTFail("Changed command reused a grant")
            } catch CLIError.refused {}
        }
        clock.withLock { $0 = start.addingTimeInterval(600) }
        let active = await f.store.commandIsActive(reused)
        XCTAssertFalse(active)
        clock.withLock { $0 = start.addingTimeInterval(590) }
        let resurrected = await f.store.commandIsActive(reused)
        XCTAssertFalse(resurrected)
        let expired = try await f.store.cliAudit(f.session).filter { $0.source == "mcp_session_expired" }
        XCTAssertEqual(expired.map { $0.trace?.grantID }, [first.attempt.id])
        XCTAssertEqual(expired.first?.trace?.connectionID, pair.id)
        let fresh = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        try await f.store.revokeGrant(fresh.attempt.id, session: f.session)
        do {
            try await f.store.finishMCPCommand(fresh, result: commandSuccess)
            XCTFail("Revoked grant accepted a late response")
        } catch CLIError.refused {}
    }

    func testMCPCommandOutputRequiresOneTimeConsentAndNeverEntersAudit() async throws {
        let f = try await fixture(tags: ["production"])
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.once, .session, .once, .onceOutput], current: f.session)
        let (pair, command) = try await commandPair(f, script: script)
        do {
            _ = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
            XCTFail("High-risk session")
        } catch CLIError.refused {}
        let status = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        var result = MCPCommandResult(exitCode: 7, outputWithheld: false, error: nil,
                                      stdout: "mock-body", stderr: "", truncated: false)
        do {
            try await f.store.finishMCPCommand(status, result: result)
            XCTFail("Unapproved output")
        } catch CLIError.refused {}
        let approved = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        XCTAssertEqual(approved.input?.output, true)
        try await f.store.finishMCPCommand(approved, result: result)
        let events = try await f.store.cliAudit(f.session)
        XCTAssertEqual(events.first?.trace?.returnsOutput, true)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(events), as: UTF8.self).contains("mock-body"))
        result.stderr = String(repeating: "x", count: 65537)
        XCTAssertFalse(result.valid)
    }
}

extension CLIAuthorizationTests {
    func testMCPCommandBindingIncludesScopeAndByteExactArguments() throws {
        let revision = UUID(), key = UUID(), connection = UUID()
        func binding(argv: [String] = ["git", "é"], identity: String = "a", clean: Bool = false,
                     directory: String = "123", path: String = "/mock", variable: String = "API_TOKEN",
                     sets: [String] = ["dev"], lease: UUID? = nil, keyID: UUID? = nil, revisionID: UUID? = nil) throws -> MCPCommandBinding {
            let project = MCPProject(directoryID: directory, keys: ["deploy"],
                                     credentials: ["dev": [variable]], clean: clean)
            var request = RunRequest(vault: "mock", argv: argv, cwd: path, op: "execute", source: "mcp",
                                     lease: (lease ?? connection).uuidString, sshKey: "deploy", project: project)
            request.execution = MCPExecution(sets: sets, environment: ["REGION=mock"], identity: String(repeating: identity, count: 64))
            return try MCPCommandBinding(request, revisions: ["dev": revisionID ?? revision], keyRevision: keyID ?? key)
        }
        let exact = try binding()
        XCTAssertEqual(try binding(), exact)
        for changed in try [binding(argv: ["git", "e\u{301}"]), binding(argv: ["é", "git"]),
                            binding(identity: "b"), binding(clean: true), binding(directory: "456"), binding(path: "/other"),
                            binding(variable: "ALT"), binding(sets: ["other"]), binding(lease: UUID()),
                            binding(keyID: UUID()), binding(revisionID: UUID())] {
            XCTAssertNotEqual(changed, exact)
        }
        for path in ["/bin/sh", "/usr/bin/awk", "/usr/bin/perl5.34", "/usr/bin/ruby2.6"] {
            XCTAssertTrue(VaultStore.isInterpreter(path))
        }
        XCTAssertFalse(MCPCommandBinding.isSystemBinary("/mock/custom-script"))
    }
}

extension CLIAuthorizationTests {
    func testSyncAndRestoreRevokeOnlyChangedAccessAndReportTitlesAfterCommit() async throws {
        for useRestore in [false, true] {
            let f = try await fixture()
            let mirrorRoot = f.root.appendingPathComponent("mock-mirror")
            defer { try? FileManager.default.removeItem(at: f.root) }
            let sshItem = UUID()
            try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: SSHIdentity.generate(.ed25519)),
                                   item: sshItem, parents: [], session: f.session)
            let otherItem = UUID()
            try await f.store.save(Entry(kind: .environment, title: "other", secret: "API_TOKEN=mock"),
                                   item: otherItem, parents: [], session: f.session)
            let script = Script([.session, .session, .once, .session], current: f.session)
            _ = try await f.store.releaseEnvironment(request(), host: script.host)
            let otherRequest = RunRequest(vault: f.session.box.name, set: "other", argv: ["/usr/bin/env"],
                                          cwd: "/private/tmp/project", directoryID: String(repeating: "a", count: 32), vars: ["API_TOKEN"])
            _ = try await f.store.releaseEnvironment(otherRequest, host: script.host)
            let (pair, command) = try await commandPair(f, script: script)
            let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
            let ssh = try await f.store.prepareSSHScope(RunRequest(vault: f.session.box.name, op: "ssh", sshKey: "deploy"),
                                                        host: script.host)
            try await f.store.beginSSHSelection(ssh)
            try await f.store.enableSync(f.session, account: "mock")
            let initial = try await f.store.offer(f.session, account: "mock")
            let mirror = try VaultStore(directory: mirrorRoot, directoryKey: .init(size: .bits256))
            let box = try await mirror.importCloudBox(id: f.session.box.id, name: f.session.box.name, password: f.password,
                                                      manifest: initial.manifest, delta: SyncDelta(records: initial.pending), account: "mock")
            let session = try await mirror.unlock(box, password: f.password)
            let heads = try await mirror.heads(session)
            let dev = try XCTUnwrap(heads.first { $0.item == f.item })
            let key = try XCTUnwrap(heads.first { $0.item == sshItem })
            try await mirror.save(Entry(kind: .environment, title: "dev", secret: "API_TOKEN=mock-updated"),
                                  item: dev.item, parents: [dev.id], session: session)
            try await mirror.save(nil, item: key.item, parents: [key.id], session: session)
            let titles: [String]
            if useRestore {
                let backup = try await mirror.export(session, password: f.password, authorization: .masterPassword(f.password))
                let preview = try await f.store.inspect(backup, password: f.password)
                XCTAssertEqual(preview.route, .merge(f.session.box))
                titles = try await f.store.restoreWithAccessNotice(preview).revokedTitles
            } else {
                let update = try await mirror.offer(session, account: "mock")
                do {
                    try await f.store.commit(SyncDelta(records: update.pending, acknowledged: [UUID()]),
                                             manifest: update.manifest, offer: initial, session: f.session)
                    XCTFail("Accepted invalid acknowledgement")
                } catch VaultError.invalid {}
                let before = await f.store.takeRevisionAccessNotice(for: f.session)
                let stillActive = await f.store.commandIsActive(permit)
                XCTAssertTrue(before.isEmpty)
                XCTAssertTrue(stillActive)
                try await f.store.commit(SyncDelta(records: update.pending), manifest: update.manifest, offer: initial, session: f.session)
                titles = await f.store.takeRevisionAccessNotice(for: f.session)
                let after = await f.store.takeRevisionAccessNotice(for: f.session)
                XCTAssertTrue(after.isEmpty)
            }
            XCTAssertEqual(titles, ["deploy", "dev"])
            let grants = try await f.store.activeGrants(f.session)
            let sshActive = await f.store.isActiveSSHScope(ssh)
            let commandActive = await f.store.commandIsActive(permit)
            let paired = await f.store.isActiveMCP(pair)
            XCTAssertEqual(grants.map(\.title), ["other"])
            XCTAssertFalse(sshActive)
            XCTAssertFalse(commandActive)
            XCTAssertTrue(paired)
        }
    }

    func testMCPCommandGrantRevokedDuringScopedSignatureDoesNotReleaseIt() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await f.store.save(key, item: UUID(), parents: [], session: f.session)
        let region = Entry(kind: .environment, title: "region", secret: "REGION=mock")
        try await f.store.save(region, item: UUID(), parents: [], session: f.session)
        let script = Script([.once, .session], current: f.session)
        let (pair, command) = try await commandPair(f, script: script, sets: ["dev": ["API_TOKEN"], "region": ["REGION"]], ssh: true)
        let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        let scope = try XCTUnwrap(permit.ssh)
        let grants = try await f.store.activeGrants(f.session)
        XCTAssertEqual(grants.first?.title, "dev · region")
        XCTAssertEqual(grants.first?.commandPreview, try AccessJSON.approval(command.argv))
        let packet = Data([13]) + SSHWire.field(try XCTUnwrap(scope.blobs.first)) + SSHWire.field(Data([1])) + SSHWire.word(0)
        do {
            _ = try await f.store.scopedAgentReply(packet, scope: scope) {
                try await f.store.revokeGrant(permit.attempt.id, session: f.session)
                return Data([14])
            }
            XCTFail("Returned a signature after revocation")
        } catch CLIError.refused {}
        let paired = await f.store.isActiveMCP(pair)
        let active = await f.store.isActiveSSHScope(scope)
        XCTAssertTrue(paired)
        XCTAssertFalse(active)
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(audit), as: UTF8.self).contains("--version"))
    }

    func testMCPCommandEnvironmentBoundary() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let entry = Entry(kind: .environment, title: "reserved", secret: "PATH=mock")
        try await f.store.save(entry, item: UUID(), parents: [], session: f.session)
        let heads = try await f.store.heads(f.session)
        let revision = try XCTUnwrap(heads.first { $0.value?.title == entry.title })
        XCTAssertThrowsError(try VaultStore.cliProjectDeclaration(for: revision, vault: "mock", heads: heads, mcp: true))
        let script = Script([.once, .once], current: f.session)
        let (pair, initial) = try await commandPair(f, script: script)
        var command = initial
        command.execution = MCPExecution(sets: ["dev"], environment: ["API_TOKEN=\u{301}mock"], identity: String(repeating: "a", count: 64))
        _ = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        XCTAssertEqual(script.approvals.last?.overriddenVariables, ["API_TOKEN"])
    }
}

extension CLIAuthorizationTests {
    func testStoppingDeveloperAccessRetiresTransientGrantsAndPairs() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session, .once, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        await f.store.stopDeveloperAccess()
        let grants = try await f.store.activeGrants(f.session)
        let connections = try await f.store.mcpStatus(f.session).connections
        XCTAssertTrue(grants.isEmpty)
        XCTAssertTrue(connections.isEmpty)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 3)
    }
}

extension CLIAuthorizationTests {
    func testSessionTimeoutNotRenewedByGrantReuseOrMCPConnectionChecks() async throws {
        let clock = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        let f = try await fixture(sessionClock: { clock.withLock { $0 } })
        defer { try? FileManager.default.removeItem(at: f.root) }
        let script = Script([.session, .once], current: f.session)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        clock.withLock { $0 += .seconds(299) }
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 2)
        let connected = await f.store.isActiveMCP(pair)
        XCTAssertTrue(connected)
        clock.withLock { $0 += .seconds(1) }
        let expired = await f.store.isActiveMCP(pair)
        XCTAssertFalse(expired)
        let grants = await f.store.cliGrants[f.session]
        XCTAssertNil(grants)
        let reopened = try await f.store.unlock(f.session.box, password: f.password)
        script.current = reopened
        script.push(.once)
        _ = try await f.store.releaseEnvironment(request(), host: script.host)
        XCTAssertEqual(script.approvals.count, 3)
    }
}

extension CLIAuthorizationTests {
    func testMCPCommandTwoProjectsKeepKeyAndEnvironmentInTheirOwnVault() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let a = try await f.store.createAndUnlock(name: "Mock A", password: f.password)
        let b = f.session
        let item = UUID()
        var key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        key.tags = ["high-risk"]
        try await f.store.save(key, item: item, parents: [], session: a)
        try await f.store.save(Entry(kind: .environment, title: "dev", secret: "API_TOKEN=mock-a"),
                               item: f.item, parents: [], session: a)

        let script = Script([.once, .once, .once], current: a)
        var host = script.host
        let generation = UUID()
        host.resolve = { ($0 == a.box ? a : b, generation) }
        let projectA = MCPProject(directoryID: "456", keys: ["deploy"])
        let leaseA = UUID().uuidString
        let start = RunRequest(vault: a.box.name, cwd: "/private/tmp/mock-a", op: "lease",
                               source: "mcp", lease: leaseA, project: projectA)
        let pairA = try await f.store.pairMCP(start, pid: 42, host: host)
        let argv = ["/usr/bin/git", "--version"]
        let ssh = RunRequest(vault: a.box.name, argv: argv, cwd: start.cwd, op: "ssh",
                             source: "mcp", lease: leaseA, sshKey: "deploy", project: projectA)
        let scopeA = try await f.store.prepareSSHScope(ssh, connection: pairA, host: host)
        XCTAssertEqual(script.approvals.last?.highRisk, true)

        let projectB = MCPProject(directoryID: String(repeating: "b", count: 32), keys: ["deploy"],
                                  credentials: ["dev": ["API_TOKEN"]], clean: true)
        let pairB = try await f.store.pairMCP(describe(projectB, op: "lease"), pid: 42, host: host)
        func command(key: String?) -> RunRequest {
            var request = RunRequest(vault: b.box.name, argv: argv, cwd: pairB.info.directory,
                                     op: "execute", source: "mcp", lease: lease.uuidString, sshKey: key, project: projectB)
            request.execution = MCPExecution(sets: ["dev"], environment: [], identity: String(repeating: "a", count: 64))
            return request
        }
        let both = command(key: "deploy")
        for pair in [pairA, pairB] {
            do {
                _ = try await f.store.prepareMCPCommand(both, pair: pair, host: host)
                XCTFail("Mixed project or missing local key")
            } catch CLIError.refused {}
        }
        XCTAssertEqual(script.approvals.count, 3)
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: item, parents: [], session: b)
        // A CLI session grant on B cannot authorize the same MCP command.
        let cli = RunRequest(vault: b.box.name, set: "dev", argv: argv, cwd: pairB.info.directory,
                             directoryID: projectB.directoryID, vars: ["API_TOKEN"])
        script.push(.session, .deny, .once, .session)
        _ = try await f.store.prepareCLIRelease(cli, host: host)
        do {
            _ = try await f.store.prepareMCPCommand(command(key: nil), pair: pairB, host: host)
            XCTFail("Reused CLI grant")
        } catch CLIError.refused {}
        let injection = try await f.store.prepareMCPCommand(command(key: nil), pair: pairB, host: host)
        XCTAssertNil(injection.ssh)
        XCTAssertEqual(injection.input?.values, ["API_TOKEN": "synthetic-token-a"])
        XCTAssertEqual(injection.input?.clean, true)
        try await f.store.finishMCPCommand(injection, result: commandSuccess)
        let permit = try await f.store.prepareMCPCommand(both, pair: pairB, host: host)
        let scopeB = try XCTUnwrap(permit.ssh)
        XCTAssertEqual(scopeB.session, b)
        XCTAssertNotEqual(scopeB.blobs, scopeA.blobs)
        XCTAssertEqual(permit.input?.values, injection.input?.values)
        XCTAssertEqual(permit.input?.output, false)
        await f.store.lock(a.box)
        let activeA = await f.store.isActiveSSHScope(scopeA)
        XCTAssertFalse(activeA)
        try await f.store.finishMCPCommand(permit, result: commandSuccess)
        let reused = try await f.store.prepareMCPCommand(both, pair: pairB, host: host)
        XCTAssertEqual(reused.attempt.trace.grantID, permit.attempt.id)
        XCTAssertEqual(script.approvals.count, 7)
        try await f.store.finishMCPCommand(reused, result: commandSuccess)
    }
}

extension CLIAuthorizationTests {
    /// Build a second encrypted store from the initial upload. Only the transport is mock.
    private func remoteChange(_ f: Fixture, item: UUID, value: Entry?) async throws -> @Sendable () async throws -> Void {
        let session = f.session
        try await f.store.enableSync(session, account: "mock")
        let initial = try await f.store.offer(session, account: "mock")
        let remote = try VaultStore(directory: f.root.appendingPathComponent("remote"), directoryKey: .init(size: .bits256))
        let box = try await remote.importCloudBox(id: session.box.id, name: session.box.name, password: f.password,
                                                  manifest: initial.manifest, delta: SyncDelta(records: initial.pending), account: "mock")
        let other = try await remote.unlock(box, password: f.password)
        let parents = try await remote.heads(other).filter { $0.item == item }.map(\.id)
        try await remote.save(value, item: item, parents: Set(parents), session: other)
        let update = try await remote.offer(other, account: "mock")
        let store = f.store
        return {
            let offer = try await store.offer(session, account: "mock")
            try await store.commit(SyncDelta(records: update.pending), manifest: update.manifest, offer: offer, session: session)
        }
    }

    func testRemoteReplacementDuringApprovalAndConflictBeforeCLIDelivery() async throws {
        for conflict in [false, true] {
            let f = try await fixture()
            defer { try? FileManager.default.removeItem(at: f.root) }
            let commit = try await remoteChange(f, item: f.item,
                value: Entry(kind: .environment, title: "dev", secret: "API_TOKEN=mock-remote"))
            let script = Script([.session], current: f.session)
            if conflict {
                let heads = try await f.store.heads(f.session)
                try await f.store.save(Entry(kind: .environment, title: "dev", secret: "API_TOKEN=mock-local"),
                                       item: f.item, parents: Set(heads.map(\.id)), session: f.session)
                let release = try await f.store.prepareCLIRelease(request(), host: script.host)
                try await commit()
                let conflicts = try await f.store.heads(f.session)
                XCTAssertEqual(conflicts.count, 2)
                do {
                    try await f.store.validateCLIRelease(release, set: "dev")
                    XCTFail("Released a conflicting revision")
                } catch VaultError.changed {}
            } else {
                script.onApprove = commit
                do {
                    _ = try await f.store.prepareCLIRelease(request(), host: script.host)
                    XCTFail("Approved a replaced revision")
                } catch VaultError.changed {}
            }
            let active = try await f.store.activeGrants(f.session)
            XCTAssertTrue(active.isEmpty)
            let audit = try await f.store.cliAudit(f.session)
            let text = String(decoding: try JSONEncoder().encode(audit), as: UTF8.self)
            XCTAssertEqual(audit.first?.result, .changed)
            for marker in ["synthetic-token-a", "mock-local", "mock-remote"] { XCTAssertFalse(text.contains(marker)) }
        }
    }

    func testRemoteDeletionDuringSigningInvalidatesOnlyOriginalVaultAndDropsCommandResult() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        let b = try await f.store.createAndUnlock(name: "Mock B", password: f.password)
        let item = UUID()
        for session in [f.session, b] {
            let key = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
            try await f.store.save(key, item: item, parents: [], session: session)
        }
        let commit = try await remoteChange(f, item: item, value: nil)
        let script = Script([.once, .session], current: f.session)
        let (pair, command) = try await commandPair(f, script: script, ssh: true)
        let permit = try await f.store.prepareMCPCommand(command, pair: pair, host: script.host)
        let scope = try XCTUnwrap(permit.ssh)
        let other = try await f.store.prepareSSHScope(RunRequest(vault: b.box.name, op: "ssh", sshKey: "deploy"),
                                                       host: Script([], current: b).host)
        let epoch = await f.store.checkedSSHScope(other)
        XCTAssertNotNil(epoch)
        let packet = Data([13]) + SSHWire.field(try XCTUnwrap(scope.blobs.first)) + SSHWire.field(Data([1])) + SSHWire.word(0)
        do {
            _ = try await f.store.scopedAgentReply(packet, scope: scope) {
                let signature = Data([14])
                try await commit()
                return signature
            }
            XCTFail("Returned a signature after remote deletion")
        } catch CLIError.refused {}
        let stale = await f.store.checkedSSHScope(scope, since: epoch)
        let live = await f.store.checkedSSHScope(other, since: epoch)
        XCTAssertNil(stale)
        XCTAssertNotNil(live)
        let running = await f.store.commandAuthorized(permit)
        XCTAssertFalse(running)
        do {
            try await f.store.finishMCPCommand(permit, result: commandSuccess)
            XCTFail("Accepted late success")
        } catch CLIError.refused {}
        let audit = try await f.store.cliAudit(f.session)
        XCTAssertEqual(audit.first { $0.id == scope.selectionID }?.result, .unfinished)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(audit), as: UTF8.self).contains("synthetic-token-a"))
    }
}

extension CLIAuthorizationTests {
    private func mockSSHRequest(_ command: String, lease id: UUID) -> RunRequest {
        RunRequest(vault: "合成箱", argv: ["/usr/bin/ssh", "mock.invalid", command], cwd: describe().cwd,
                   op: "ssh", source: "mcp", lease: id.uuidString, sshKey: "deploy", project: project)
    }

    func testAlwaysPairingReopensWithoutPromptsAndDisconnectRevokesEveryLease() async throws {
        let key = SymmetricKey(size: .bits256)
        let f = try await fixture(directoryKey: key)
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: UUID(), parents: [], session: f.session)
        let script = Script([.always], current: f.session)
        var host = script.host
        host.pairingClient = { "mock.app (MOCKTEAM)" }
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: host)
        XCTAssertTrue(pair.info.isSaved)
        let identities = try await VaultStore.sshAgentIdentities(f.store.heads(f.session), includeComments: false)
        for (index, command) in ["one", "two"].enumerated() {
            let scope = try await f.store.prepareSSHScope(mockSSHRequest(command, lease: lease), connection: pair, host: host)
            XCTAssertTrue(scope.selection.pairingApproved)
            let blob = try XCTUnwrap(scope.blobs.first)
            let prefix = SSHWire.text(command) + Data([50]) + SSHWire.text("mock") + SSHWire.text("ssh-connection")
            let login = prefix + SSHWire.text("publickey") + Data([1]) + SSHWire.text("ssh-ed25519") + SSHWire.field(blob)
            let packet = Data([13]) + SSHWire.field(blob) + SSHWire.field(login) + SSHWire.word(0)
            let reply = try await f.store.scopedAgentReply(packet, scope: scope) {
                try await f.store.agentApprovedReply(packet, box: f.session.box, identities: identities,
                                                     peer: "mock.ssh", revealComments: false, selection: scope.selection) { request in
                    XCTAssertTrue(request.selection?.pairingApproved == true)
                    XCTAssertNotNil(request.purpose)
                    return SSHApprovalAuthorization(session: f.session, parallel: true, deadline: .now + .seconds(45))
                }
            }
            XCTAssertEqual(reply.first, 14)
            XCTAssertEqual(f.prompts.value, index + 1)
        }
        XCTAssertEqual(script.approvals.count, 1)
        XCTAssertNotNil(script.approvals.first?.pairingKeys["deploy"])
        await f.store.lock(f.session.box)
        let reopened = try VaultStore(directory: f.root, directoryKey: key, now: { Date().addingTimeInterval(86400) })
        let session = try await reopened.unlock(f.session.box, password: f.password)
        script.current = session
        let offline = try await reopened.mcpStatus(session)
        XCTAssertEqual(offline.connections.map(\.offline), [true])
        let first = try await reopened.pairMCP(describe(op: "lease"), pid: 43, host: host)
        let next = UUID()
        let req = RunRequest(vault: session.box.name, cwd: describe().cwd, op: "lease", source: "mcp",
                             lease: next.uuidString, project: project)
        let second = try await reopened.pairMCP(req, pid: 44, host: host)
        let selected = try await reopened.prepareSSHScope(mockSSHRequest("three", lease: next), connection: second, host: host)
        XCTAssertTrue(selected.selection.pairingApproved)
        XCTAssertEqual(script.approvals.count, 1)
        let stale = AccessRevocationScope(grants: [], connections: [first.id], rulesUnavailable: false)
        let changed = try await reopened.revokeConfirmed(stale, connection: first.id, session: session)
        XCTAssertFalse(changed)
        let snapshot = AccessRevocationScope(grants: [], connections: [first.id, second.id], rulesUnavailable: false)
        let revoked = try await reopened.revokeConfirmed(snapshot, connection: first.id, session: session)
        XCTAssertTrue(revoked)
        let active = await reopened.isActiveSSHScope(selected)
        XCTAssertFalse(active)
        let status = try await reopened.mcpStatus(session)
        XCTAssertTrue(status.connections.isEmpty)
        do {
            _ = try await reopened.pairMCP(req, pid: 44, host: host)
            XCTFail("Disconnect must prevent silent reconnect")
        } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.count, 2)
    }

    func testOnceConsumesOneSelectionAndCannotPersistWithoutVerifiedClient() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        try await f.store.save(Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519)),
                               item: UUID(), parents: [], session: f.session)
        let script = Script([.always, .once, .deny], current: f.session)
        do {
            _ = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
            XCTFail("An unverified app must not acquire persistent trust")
        } catch CLIError.refused {}
        let pair = try await f.store.pairMCP(describe(op: "lease"), pid: 42, host: script.host)
        let first = try await f.store.prepareSSHScope(mockSSHRequest("one", lease: lease), connection: pair, host: script.host)
        XCTAssertTrue(first.selection.pairingApproved)
        do {
            _ = try await f.store.prepareSSHScope(mockSSHRequest("two", lease: lease), connection: pair, host: script.host)
            XCTFail("Only one key selection was approved")
        } catch CLIError.refused {}
        XCTAssertEqual(script.approvals.map(\.source), ["mcp_pair", "mcp_pair", "mcp_ssh"])
        await f.store.endCLILease(pair)
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertTrue(status.connections.isEmpty)
    }

    func testPersistentPairRequiresSameClientProjectAndKeyRevision() async throws {
        let f = try await fixture()
        defer { try? FileManager.default.removeItem(at: f.root) }
        var entry = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        let item = UUID()
        try await f.store.save(entry, item: item, parents: [], session: f.session)
        let script = Script([.always], current: f.session)
        var host = script.host
        host.pairingClient = { "mock.app (MOCKTEAM)" }
        let req = describe(op: "lease")
        let pair = try await f.store.pairMCP(req, pid: 42, host: host)
        await f.store.endCLILease(pair)
        var other = host
        other.pairingClient = { "mock.other (MOCKTEAM)" }
        let changed = MCPProject(directoryID: "456", keys: ["deploy"])
        for (request, caller) in [(req, other), (describe(changed, op: "lease"), host)] {
            do { _ = try await f.store.pairMCP(request, pid: 42, host: caller); XCTFail() }
            catch CLIError.refused {}
        }
        let previous = try await f.store.heads(f.session).first { $0.item == item }
        entry.tags = ["production"]
        try await f.store.save(entry, item: item, parents: [try XCTUnwrap(previous).id], session: f.session)
        do { _ = try await f.store.pairMCP(req, pid: 42, host: host); XCTFail() }
        catch CLIError.refused {}
        XCTAssertEqual(script.approvals.last?.pairingKeys, [:])
        let saved = try XCTUnwrap(pair.info.trustID)
        try await f.store.revokeMCP(saved, session: f.session)
        let status = try await f.store.mcpStatus(f.session)
        XCTAssertTrue(status.connections.isEmpty)
    }
}
