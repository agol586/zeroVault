import AppKit
import CryptoKit
import LocalAuthentication
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class ActivityTests: XCTestCase {
    private func access(_ source: String, id: UUID = UUID(), box: UUID = UUID(), time: Date = .distantPast,
                        result: CLIAuditEvent.Result = .released, action: String = "pair-status") -> CLIAuditEvent {
        CLIAuditEvent(id: id, time: time, source: source, result: result, tier: nil, box: box,
                      item: nil, variables: [action], argv0: "fixture", cwd: "/tmp/demo")
    }

    func testRequestLinksRejectAnotherVaultAndChannelWithSameEventID() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "mock activity passphrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "mock activity passphrase")
        let id = UUID()
        let first = access("zv", id: id, box: a.box.id, result: .denied)
        try await store.recordCLI(first, box: a.box)
        do {
            try await store.recordCLI(first, box: b.box)
            XCTFail("A foreign event must not be written")
        } catch VaultError.invalid {}
        try await store.recordCLI(access("zv", id: id, box: b.box.id, result: .unfinished), box: b.box)
        let link = ApprovalActivity(box: a.box.id, source: .cli, event: id)
        let logA = await ActivitySnapshot.read(store, session: a)
        let logB = await ActivitySnapshot.read(store, session: b)
        XCTAssertEqual(logA.filtered(source: nil, outcome: nil, scope: .request(link)).map(\.outcome), [.denied])
        XCTAssertTrue(logB.filtered(source: nil, outcome: nil, scope: .request(link)).isEmpty)
        for channel in [ActivitySource.mcp, .ssh] {
            let other = ApprovalActivity(box: a.box.id, source: channel, event: id)
            XCTAssertTrue(logA.filtered(source: nil, outcome: nil, scope: .request(other)).isEmpty)
        }
        await store.lock(a.box)
        let stale = await ActivitySnapshot.read(store, session: a)
        XCTAssertTrue(stale.records.isEmpty)
        let remaining = try await store.cliAudit(b)
        XCTAssertEqual(remaining.map(\.result), [.unfinished])
    }

    func testApprovalActivityReturnAndOriginExpiry() async throws {
        let suite = UUID().uuidString
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(suite)
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        let model = makeWorkspace()
        defer {
            model.stopSockets()
            model.lock()
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root.appendingPathComponent("data"), directoryKey: .init(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "mock activity passphrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "mock activity passphrase")
        let item = UUID()
        for session in [a,b] {
            try await store.save(Entry(kind: .environment, title: "demo", secret: "KEY=mock-sensitive"),
                                 item: item, parents: [], session: session)
        }
        defaults.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        model.enableMultiVaultTesting(defaults: defaults)
        model.ready = true
        model.store = store
        model.boxes = [a.box,b.box]
        model.selected = a.box
        model.session = a
        XCTAssertTrue(model.retainBackgroundSession(b))
        model.startSockets(directory: root.appendingPathComponent("agent"))
        let host = try XCTUnwrap(model.sockets?.cli)
        let request = RunRequest(vault: b.box.name, set: "demo", argv: ["/usr/bin/env"], cwd: "/tmp",
                                 directoryID: String(repeating: "a", count: 32))
        let client = Task { try await store.releaseEnvironment(request, host: host) }
        defer { client.cancel() }
        func waitUntil(_ predicate: () -> Bool) async throws {
            let limit = ContinuousClock.now + .seconds(8)
            while !predicate() && ContinuousClock.now < limit { try await Task.sleep(for: .milliseconds(10)) }
            XCTAssertTrue(predicate())
        }
        try await waitUntil { model.cliPrompt != nil }
        let prompt = try XCTUnwrap(model.cliPrompt)
        let link = try XCTUnwrap(model.approvalLink(prompt.id))
        XCTAssertEqual(link.box, b.box.id)
        let deadline = model.approvalDeadlines[prompt.id]
        for expire in [false,true] {
            model.visitActivity(link, from: a)
            try await waitUntil { model.session == b }
            let page = try XCTUnwrap(model.activityDestination(for: b))
            XCTAssertEqual(page.current.activity.selection, link.rowID)
            let snapshot = await ActivitySnapshot.read(store, session: b)
            XCTAssertEqual(snapshot.filtered(source: nil, outcome: nil, scope: page.current.activity.scope).count, 1)
            if expire { model.lockSession(a) }
            model.returnFromActivity(link)
            try await waitUntil { !model.busy }
            XCTAssertEqual(model.selected, a.box)
            if expire {
                XCTAssertNil(model.session)
                XCTAssertTrue(model.heads.isEmpty)
                XCTAssertNil(model.activityTrip)
            } else {
                XCTAssertEqual(model.session, a)
                XCTAssertEqual(model.activityDestination(for: a)?.current.access.returningRequest, link)
            }
            XCTAssertEqual(model.approvalDeadlines[prompt.id], deadline)
        }
        model.answerCLI(prompt, .deny)
        do { _ = try await client.value; XCTFail("Denied command received credentials") }
        catch CLIError.refused {}
        let events = try await store.cliAudit(b)
        XCTAssertEqual(events.first?.id, link.event)
        XCTAssertEqual(events.first?.result, .denied)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(events), as: UTF8.self).contains("mock-sensitive"))
    }

    func testInboxAndActivityUseTheSameOperationWithoutRequestDetails() {
        defer { L10n.setOverride(.system) }
        let box = Box(id: UUID(), name: "Mock")
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            for source in ["zv", "mcp_pair", "mcp_http", "mcp_ssh", "mcp_run"] {
                var request = CLIApprovalRequest(id: UUID(), box: box, set: "private-name", item: UUID(),
                    variables: ["PRIVATE_VAR"], argv: ["/private/command"], cwd: "/private/path",
                    highRisk: false, interpreter: false, source: source, sshKey: nil, http: nil, afterUnlock: false)
                if source == "mcp_pair" { request.bridgePID = 42 }
                let summary = CLIPrompt.approve(request).inboxSummary
                let row = ActivityRecord.access(access(source, result: .unfinished))
                XCTAssertEqual(summary.title, row.source.rawValue + " · " + row.title)
                XCTAssertFalse(summary.title.contains(source))
                let reference = "#" + request.id.uuidString.prefix(8) + " · Mock"
                XCTAssertEqual(summary.subtitle, reference + (source == "mcp_pair" ? " · PID 42" : ""))
                let unlock = CLIUnlockRequest(id: request.id, source: source, vault: box.name, set: "private-name",
                                              argv0: "private-command", cwd: "/private/path")
                let locked = CLIPrompt.unlock(unlock, UUID()).inboxSummary
                XCTAssertEqual(locked.title, row.source.rawValue + " · " + L("解锁"))
                XCTAssertEqual(locked.subtitle, reference)
            }
        }
    }

    func testUnlockExplainsWhatTheRequestCanDoBeforeFurtherApproval() throws {
        defer { L10n.setOverride(nil) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            for (source, zh, en) in [
                ("mcp_pair", "只有你批准后，客户端才能配对", "pair only after you approve"),
                ("zv_describe", "无法读取凭证内容", "Credential values stay hidden"),
                ("zv_ssh", "每次签名仍需单独批准", "Each signature still needs separate approval"),
                ("zv", "只有你批准后，程序才能读取变量值", "read variable values only after you approve")
            ] {
                let request = CLIUnlockRequest(id: UUID(), source: source, vault: "Mock", set: "",
                                               argv0: "mock-command", cwd: "/tmp/mock")
                let explanation = try XCTUnwrap(request.unlockExplanation)
                XCTAssertTrue(explanation.contains(language == .en ? en : zh), source)
            }
        }
    }

    func testCLIDeliverySummaryKeepsSourceAndDestinationInOrder() {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let mixed = CLIDeliveryPresentation(["--clean-env", "--map A=TOKEN", "--file-var KEY_FILE=B", "C"])
            XCTAssertEqual(mixed.rows.map(\.value), ["A → TOKEN, C", "B → KEY_FILE", L("仅基础环境")])
            XCTAssertEqual(mixed.rows.map(\.label), language == .en
                ? ["Environment variables (2)", "Variables with pipe paths (1)", "Environment mode"]
                : ["环境变量（2 个）", "管道路径变量（1 个）", "环境模式"])
            XCTAssertEqual(mixed.scopeLabels, mixed.rows.prefix(2).map(\.label).joined(separator: " · "))
            let pipe = CLIDeliveryPresentation(["--file-var KEY_FILE=B"])
            XCTAssertEqual(pipe.rows.map(\.value), ["B → KEY_FILE", L("父进程环境")])
            for summary in [mixed, pipe] {
                XCTAssertTrue(summary.rows.last?.value.contains(language == .en ? "override" : "覆盖") == true)
            }
            XCTAssertEqual(pipe.scopeLabels, pipe.rows.first?.label)
            XCTAssertFalse(pipe.summary.contains("--file-var"))
            let invalid = CLIDeliveryPresentation(["TOKEN=mock-private-value"])
            XCTAssertEqual(invalid.scopeLabels, L("未记录"))
            XCTAssertFalse(invalid.summary.contains("mock-private-value"))
            let large = CLIDeliveryPresentation((0..<256).map { "NAME_\($0)" })
            XCTAssertTrue(large.rows.first?.value.contains("NAME_255") == true)
            XCTAssertTrue(large.summary.contains("…"))
            XCTAssertTrue(large.summary.contains("256"))
        }
    }

    func testSigningHistoryAndSpokenSummaryDistinguishPurposeFromOutcome() {
        defer { L10n.setOverride(.system) }
        let cases: [(SSHRequestPurpose.Category?, String, String)] = [
            (.login, "SSH 登录", "SSH Login"), (.git, "Git 签名", "Git Signing"),
            (.sshsig, "SSHSIG 签名", "SSHSIG Signing"), (nil, "SSH 签名 · 用途未知", "SSH signing · Unknown purpose")
        ]
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            for (purpose, zh, en) in cases {
                let event = SSHSigningEvent(id: UUID(), item: UUID(), process: "mock", time: .now, result: .refused,
                                            requestID: "mock", fingerprint: "mock", keyAlgorithm: "Ed25519",
                                            enclavePolicy: nil, usedCertificate: false, purpose: purpose)
                let record = ActivityRecord.signature(event)
                XCTAssertEqual(record.title, language == .en ? en : zh)
                XCTAssertEqual(record.title, event.purposeLabel)
                XCTAssertTrue(record.spokenSummary.contains(record.title))
                XCTAssertEqual(record.outcome, .denied)
            }
        }
    }

    func testCapabilityDisclosureDistinguishesCLIFromPairedMCP() throws {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let cli = try XCTUnwrap(access("zv_describe").resultExplanation)
            let mcp = try XCTUnwrap(access("mcp_describe").resultExplanation)
            XCTAssertTrue(cli.contains(language == .en ? "Only names" : "仅返回名称"))
            XCTAssertTrue(mcp.contains(language == .en ? "environment sets" : "环境变量集"))
            XCTAssertTrue(mcp.contains(language == .en ? "SSH keys" : "SSH 密钥"))
            XCTAssertNil(access("mcp_describe", result: .denied).resultExplanation)
        }
    }

    func testMCPCommandSeparatesApprovalFromDeliveryAndExit() {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            var trace = AccessTrace(started: .now)
            trace.decide(.approved, at: .now)
            for code in [0, 23] {
                trace.exitCode = code
                trace.returnsOutput = code == 0
                trace.outputWithheld = code != 0
                var event = access("mcp_run", result: code == 0 ? .released : .failed)
                event.trace = trace
                let row = ActivityRecord.access(event)
                XCTAssertEqual(row.title, language == .en ? "Run Command" : "运行命令")
                XCTAssertEqual(row.decisionLabel, L("已批准"))
                XCTAssertEqual(row.result, (language == .en ? "Exit code " : "退出码 ") + String(code))
                XCTAssertEqual(row.outcome, code == 0 ? .allowed : .failed)
                XCTAssertEqual(event.commandOutputMode, code == 0 ? L("返回脱敏输出") : L("仅返回退出状态"))
                XCTAssertFalse(event.resultExplanation?.contains("HTTP") ?? true)
            }
            trace.returnsOutput = true
            var withheld = access("mcp_run", result: .failed)
            withheld.trace = trace
            XCTAssertEqual(withheld.commandOutputMode, L("未能返回脱敏输出，仅返回退出状态"))
            trace.exitCode = nil
            trace.outputWithheld = nil
            for result in [CLIAuditEvent.Result.unfinished, .revoked, .cancelled] {
                var interrupted = access("mcp_run", result: result)
                interrupted.trace = trace
                XCTAssertEqual(interrupted.commandOutputMode, L("已允许脱敏输出，回传结果未记录"))
                XCTAssertTrue(interrupted.resultExplanation?.contains(language == .en ? "before retrying" : "重试前") == true)
                XCTAssertNotEqual(ActivityRecord.access(interrupted).outcome, .allowed)
            }
            let expired = ActivityRecord.access(access("mcp_session_expired", result: .expired))
            XCTAssertEqual(expired.source, .mcp)
            XCTAssertEqual(expired.outcome, .expired)
            XCTAssertEqual(expired.title, language == .en ? "MCP command access expired" : "MCP 命令授权已到期")
            let failed = ActivityRecord.access(access("mcp_run", result: .failed))
            XCTAssertEqual(failed.result, L("命令未启动"))
        }
    }

    func testActivityMergeAndIntersection() {
        let id = UUID()
        let ssh = SSHSigningEvent(id: id, item: UUID(), process: "ssh-add", time: .now, result: .systemCancelled,
                                  requestID: "test", fingerprint: "SHA256:fixture", keyAlgorithm: "Ed25519",
                                  enclavePolicy: nil, usedCertificate: false, purpose: .git)
        let cli = access("zv", id: id, result: .denied)
        let mcp = access("mcp_pair", id: id)
        let snapshot = ActivitySnapshot(ssh: [ssh, ssh], access: [mcp, cli, cli])
        XCTAssertEqual(snapshot.records.map(\.source), [.ssh, .cli, .mcp])
        XCTAssertEqual(snapshot.filtered(source: nil, outcome: nil, scope: .item(ssh.item, "Mock")).map(\.source), [.ssh])
        XCTAssertEqual(snapshot.filtered(source: .cli, outcome: .denied).count, 1)
        XCTAssertTrue(snapshot.filtered(source: .mcp, outcome: .denied).isEmpty)
        XCTAssertEqual(snapshot.filtered(source: nil, outcome: .cancelled).first?.result, ssh.result.sshLabel)
        XCTAssertEqual(snapshot.filtered(source: .mcp, outcome: nil).first?.title, mcp.pairAction)
        XCTAssertEqual(ActivityRecord.access(access("mcp_http")).title, L("HTTP 请求"))
        let query = ActivityRecord.access(access("mcp_describe", result: .denied))
        XCTAssertEqual(query.title, L("查看项目能力"))
        XCTAssertEqual(query.context, "/tmp/demo")
        XCTAssertEqual(query.outcome, .denied)
        XCTAssertEqual(ActivityRecord.access(access("zv_describe")).title, L("查看可用名称"))
        XCTAssertEqual(ActivityRecord.access(access("zv_ssh")).source, .cli)
        XCTAssertEqual(ActivityRecord.access(access("mcp_ssh")).source, .mcp)
        XCTAssertEqual(ActivityRecord.access(access("mcp_pair", result: .timedOut)).outcome, .timeout)
        XCTAssertEqual(ActivityRecord.access(access("mcp_pair", result: .denied, action: "scope-changed")).title,
                       L("配对范围已变更，连接已结束"))
        let expired = access("mcp_pair", result: .expired, action: "expired")
        let expiration = ActivityRecord.access(expired)
        XCTAssertEqual(expiration.title, L("MCP 配对已到期"))
        XCTAssertEqual(expiration.result, L("已到期"))
        let cliExpired = access("zv_session_expired", result: .expired)
        let history = ActivitySnapshot(ssh: [], access: [expired, cli, cliExpired])
        let expiredCLI = history.filtered(source: .cli, outcome: .expired)
        XCTAssertEqual(expiredCLI.map(\.title), [L("CLI 会话授权已到期")])
        XCTAssertEqual(history.filtered(source: .mcp, outcome: .expired).map(\.id), [expiration.id])
        XCTAssertTrue(history.filtered(source: .mcp, outcome: .denied).isEmpty)
        XCTAssertEqual(ActivityRecord.access(access("mcp_pair", result: .denied)).title, L("配对"))
        XCTAssertEqual(ActivitySnapshot(ssh: [ssh], access: nil).records.first?.source, .ssh)
    }

    func testActivityScopesUseStableIdentityAndIntersectWithFilters() {
        let item = UUID(), grant = UUID(), connection = UUID()
        func event(_ connection: UUID?, _ granted: UUID, _ result: CLIAuditEvent.Result) -> CLIAuditEvent {
            var trace = AccessTrace(started: .now)
            trace.connectionID = connection
            trace.grantID = granted
            return CLIAuditEvent(id: UUID(), time: .now, source: connection == nil ? "zv" : "mcp_http",
                                 trace: trace, result: result, tier: nil, box: UUID(), item: item, variables: [],
                                 argv0: "mock", cwd: "/tmp/mock")
        }
        let first = event(connection, grant, .released)
        let revoked = event(connection, grant, .revoked)
        let sameProject = event(UUID(), grant, .released)
        let differentGrant = event(connection, UUID(), .released)
        let cli = event(nil, grant, .released)
        let rows = ActivitySnapshot(ssh: [], access: [first, revoked, sameProject, differentGrant, cli, access("mcp_pair")])
        let scope = ActivityScope.grant(grant, connection: connection)
        XCTAssertEqual(Set(rows.filtered(source: nil, outcome: nil, scope: scope).map(\.eventID)), [first.id, revoked.id])
        XCTAssertEqual(rows.filtered(source: .mcp, outcome: .revoked, scope: scope).map(\.eventID), [revoked.id])
        XCTAssertEqual(rows.filtered(source: nil, outcome: nil, scope: .connection(connection)).count, 3)
        XCTAssertEqual(rows.filtered(source: .cli, outcome: nil, scope: .item(item, "Mock")).map(\.eventID), [cli.id])
        XCTAssertTrue(rows.filtered(source: nil, outcome: nil, scope: .item(UUID(), "Mock")).isEmpty)
    }

    func testNestedActivityLinksRestoreEachScopeWithoutReplayingDecisions() {
        let grant = UUID(), connection = UUID()
        var nav = DesktopNavigation(.activity)
        nav.current.activity = ActivityNavigation(source: .mcp, outcome: .allowed, selection: "mock-original")
        nav.openAccess(.grant(grant))
        nav.openActivity(.grant(grant, connection: connection))
        XCTAssertNil(nav.current.activity.selection)
        XCTAssertNil(nav.current.activity.outcome)
        XCTAssertNil(nav.current.activity.source)
        nav.current.activity.selection = "mock-related"
        nav.current.cleared = true
        nav.openAccess(.connection(connection))
        nav.back()
        XCTAssertEqual(nav.current.activity.scope, .grant(grant, connection: connection))
        XCTAssertEqual(nav.current.activity.selection, "mock-related")
        XCTAssertTrue(nav.current.cleared)
        nav.back()
        XCTAssertEqual(nav.current.destination, .access(.grant(grant)))
        XCTAssertFalse(nav.current.cleared)
        nav.back()
        XCTAssertEqual(nav.current.destination, .activity)
        XCTAssertNil(nav.current.activity.scope)
        XCTAssertEqual(nav.current.activity.selection, "mock-original")
        XCTAssertEqual(nav.current.activity.source, .mcp)
        XCTAssertEqual(nav.current.activity.outcome, .allowed)
    }

    func testAccessReturnRestoresOnlyTheOriginatingCardAndDetails() {
        let grant = UUID(), connection = UUID()
        let card = ActivityScope.grant(grant, connection: connection)
        var nav = DesktopNavigation(.activity)
        nav.current.activity.selection = "mock-record"
        nav.current.activity.details.technical = true
        nav.openAccess(.grant(grant))
        nav.current.access.expanded.insert(card)
        nav.openConnection(connection, from: grant)
        XCTAssertEqual(nav.current.destination, .access(.connection(connection)))
        XCTAssertTrue(nav.current.access.expanded.isEmpty)
        nav.openActivity(.connection(connection))
        nav.back()
        XCTAssertEqual(nav.current.access.returningTo, .connection(connection))
        nav.back()
        XCTAssertEqual(nav.current.access.expanded, [card])
        XCTAssertEqual(nav.current.access.returningTo, card)
        nav.back()
        XCTAssertTrue(nav.current.activity.details.technical)
        nav.current.activity.selection = "mock-other"
        XCTAssertFalse(nav.current.activity.details.technical)
    }

    func testSidebarLeavesLinkedPagesAndKeepsMainActivitySelection() {
        let item = UUID()
        var nav = DesktopNavigation(.activity)
        nav.current.activity.selection = "mock-original"
        nav.select(.vault)
        nav.openAccess(.item(item, "Mock", false))
        nav.current.cleared = true
        nav.openActivity(.connection(UUID()))
        nav.back()
        XCTAssertTrue(nav.current.cleared)
        nav.back()
        XCTAssertEqual(nav.current.destination, .vault)
        nav.openActivity(.item(item, "Mock"))
        nav.current.activity.selection = "mock-item"
        nav.select(.activity)
        nav.back()
        XCTAssertEqual(nav.current.destination, .activity)
        XCTAssertEqual(nav.current.activity.selection, "mock-original")
        XCTAssertNil(nav.current.activity.scope)
        nav.select(.activity, source: .ssh)
        XCTAssertEqual(nav.current.activity.source, .ssh)
        XCTAssertNil(nav.current.activity.selection)
    }

    func testRetentionNoticeTracksEachLogBeforeFiltering() {
        let ssh = (0..<VaultStore.sshAuditLimit).map { _ in
            SSHSigningEvent(id: UUID(), item: UUID(), process: "mock", time: .now, result: .refused,
                            requestID: "mock", fingerprint: "mock", keyAlgorithm: "Ed25519",
                            enclavePolicy: nil, usedCertificate: false, purpose: .git)
        }
        let shared = (0..<VaultStore.cliAuditLimit).map { access($0.isMultiple(of: 2) ? "zv" : "mcp_http") }
        let full = ActivitySnapshot(ssh: ssh, access: shared)
        let partial = ActivitySnapshot(ssh: Array(ssh.dropFirst()), access: Array(shared.dropFirst()))
        XCTAssertNil(partial.retentionNotice(for: nil))
        XCTAssertNil(ActivitySnapshot(ssh: nil, access: shared).retentionNotice(for: .ssh))
        XCTAssertNil(ActivitySnapshot(ssh: ssh, access: nil).retentionNotice(for: .mcp))
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let signing = language == .en ? "Only the latest 100 SSH signing records are kept." : "SSH 仅保留最近 100 条签名记录。"
            let access = language == .en ? "Only the latest 200 CLI and MCP events are kept across both sources." : "CLI 和 MCP 合计保留最近 200 条记录。"
            XCTAssertEqual(full.retentionNotice(for: nil), signing + "\n" + access)
            XCTAssertEqual(full.retentionNotice(for: .ssh), signing)
            XCTAssertEqual(full.retentionNotice(for: .cli), access)
            XCTAssertEqual(full.retentionNotice(for: .mcp), access)
        }
    }

    func testOriginalRequestRequiresMatchingBoxSourceAndConnection() {
        let id = UUID(), box = UUID(), connection = UUID()
        var trace = AccessTrace(started: .now)
        trace.decide(.approved, at: .now, grant: id)
        trace.connectionID = connection
        var original = access("mcp_http", id: id, box: box)
        original.trace = trace
        let history = ActivitySnapshot(ssh: [], access: [original])
        func lookup(_ source: String, _ vault: UUID, _ pair: UUID) -> UUID? {
            var event = access(source, box: vault, result: .revoked)
            var end = AccessTrace(started: .now)
            end.decide(.revoked, at: .now, grant: id)
            end.connectionID = pair
            event.trace = end
            return history.links(for: .access(event)).original?.id
        }
        XCTAssertEqual(lookup("mcp_revoke", box, connection), id)
        XCTAssertNil(lookup("mcp_revoke", UUID(), connection))
        XCTAssertNil(lookup("mcp_revoke", box, UUID()))
        XCTAssertNil(lookup("zv_revoke", box, connection))
    }

    func testActivityKeepsDecisionSeparateFromExecution() {
        var trace = AccessTrace(started: .now)
        trace.decide(.sessionReuse, at: .now, grant: UUID())
        trace.httpStatus = 403
        var http = access("mcp_http")
        http.trace = trace
        let row = ActivityRecord.access(http)
        XCTAssertEqual(row.decisionLabel, L("复用会话授权"))
        XCTAssertEqual(row.result, "HTTP 403")
        XCTAssertEqual(row.outcome, .failed)
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            XCTAssertEqual(row.spokenSummary, "MCP · " + L("HTTP 请求") + " · " + L("复用会话授权") + " · HTTP 403")
            let denied = ActivityRecord.access(access("zv", result: .denied))
            XCTAssertEqual(denied.spokenSummary, "CLI · " + L("环境变量授权") + " · " + L("已拒绝"))
        }
        XCTAssertEqual(ActivityRecord.access(access("zv", result: .unfinished)).outcome, .unfinished)
        XCTAssertEqual(ActivityRecord.access(access("zv_revoke", result: .revoked)).outcome, .revoked)
        XCTAssertEqual(ActivityRecord.access(access("mcp_pair", result: .paused)).outcome, .revoked)
        XCTAssertEqual(ActivityRecord.access(access("zv")).decisionLabel, L("未记录"))
    }

    func testBlockedAfterApprovalIsNotPresentedAsUserDenial() throws {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            for decision in [AccessTrace.Decision.approved, .sessionReuse] {
                var trace = AccessTrace(started: .now)
                trace.decide(decision, at: .now)
                var event = access("mcp_http", result: .denied)
                event.trace = trace
                let blocked = ActivityRecord.access(event)
                XCTAssertEqual(blocked.outcome, .failed)
                XCTAssertEqual(blocked.result, language == .en ? "Authorization recheck failed" : "授权复核未通过")
                XCTAssertNil(event.resultExplanation)
                trace.httpStatus = 302
                event.trace = trace
                let withheld = ActivityRecord.access(event)
                XCTAssertEqual(withheld.rowDecision, blocked.rowDecision)
                XCTAssertEqual(withheld.result, language == .en ? "Response withheld from client" : "未向客户端返回响应")
                XCTAssertTrue(try XCTUnwrap(event.resultExplanation).contains(language == .en ? "before retrying" : "重试前"))
                let list = ActivitySnapshot(ssh: [], access: [event, access("mcp_http", result: .denied)])
                XCTAssertEqual(list.filtered(source: .mcp, outcome: .failed).map(\.id), [withheld.id])
                XCTAssertEqual(list.filtered(source: .mcp, outcome: .denied).count, 1)
            }
        }
    }

    func testDenialUsesDecisionTimeAndDoesNotHideLaterInterruption() {
        let start = Date(timeIntervalSince1970: 1_000)
        let deniedAt = start.addingTimeInterval(4)
        var trace = AccessTrace(started: start)
        trace.decide(.denied, at: deniedAt)
        for result in [CLIAuditEvent.Result.denied, .cancelled, .unfinished] {
            var event = access("mcp_pair", time: start.addingTimeInterval(8), result: result)
            event.trace = trace
            let row = ActivityRecord.access(event)
            XCTAssertEqual(row.decisionStep.time, deniedAt)
            XCTAssertEqual(row.decisionStep.label, L("申请被拒，未放行"))
            XCTAssertEqual(row.showsExecutionResult, result == .cancelled)
        }
        let policy = ActivityRecord.access(access("zv", result: .httpOnly))
        XCTAssertEqual(policy.decisionStep.label, L("未记录"))
        XCTAssertNil(policy.decisionStep.time)
        XCTAssertTrue(policy.showsExecutionResult)
    }

    func testCLIAndMCPAuthenticationFailuresMatchSSHAndKeepTheDecision() {
        defer { L10n.setOverride(.system) }
        let cases: [(LAError.Code, ActivityOutcome)] = [
            (.userCancel, .cancelled), (.systemCancel, .cancelled), (.appCancel, .cancelled),
            (.biometryNotAvailable, .failed), (.biometryNotEnrolled, .failed), (.biometryLockout, .failed),
            (.authenticationFailed, .failed)
        ]
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            for (code, expected) in cases {
                let error = LAError(code)
                let result = CLIAuditEvent.Result(error: error)
                for source in ["zv", "mcp_http"] {
                    var event = access(source, result: result)
                    var trace = AccessTrace(started: .now)
                    trace.decide(.approved, at: .now)
                    event.trace = trace
                    let row = ActivityRecord.access(event)
                    XCTAssertEqual(row.outcome, expected)
                    XCTAssertEqual(row.result, SSHSigningEvent.Result(error: error).sshLabel)
                    XCTAssertEqual(row.rowDecision, L("已批准"))
                    XCTAssertTrue(row.spokenSummary.contains(row.result))
                    if [.biometryNotAvailable, .biometryNotEnrolled, .biometryLockout].contains(code) {
                        XCTAssertNotNil(event.resultExplanation)
                    }
                }
            }
            let missing = access("zv", result: .init(error: VaultError.deviceRequired))
            XCTAssertEqual(ActivityRecord.access(missing).result, L("本箱未启用生物识别"))
            XCTAssertNotNil(missing.resultExplanation)
        }
    }

    func testHTTPTimeoutAndPolicyDenialsShowDifferentRecoveryActions() throws {
        defer { L10n.setOverride(.system) }
        var timeout = access("mcp_http", result: .httpTimedOut)
        var trace = AccessTrace(started: .now)
        trace.decide(.approved, at: .now)
        timeout.trace = trace
        let rate = access("mcp_http", result: .rateLimited)
        let restricted = access("zv", result: .httpOnly)
        let snapshot = ActivitySnapshot(ssh: [], access: [timeout, rate, restricted])
        XCTAssertEqual(snapshot.filtered(source: .mcp, outcome: .timeout).map(\.eventID), [timeout.id])
        XCTAssertEqual(snapshot.filtered(source: .mcp, outcome: .denied).map(\.eventID), [rate.id])
        XCTAssertEqual(snapshot.filtered(source: .cli, outcome: .denied).map(\.eventID), [restricted.id])
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let row = ActivityRecord.access(timeout)
            XCTAssertEqual(row.rowDecision, L("已批准"))
            XCTAssertEqual(row.result, language == .en ? "HTTP request timed out" : "HTTP 请求超时")
            XCTAssertTrue(try XCTUnwrap(timeout.resultExplanation).contains(language == .en ? "before retrying" : "重试前"))
            XCTAssertEqual(ActivityRecord.access(rate).result, language == .en ? "Rate limit reached" : "已达请求频率上限")
            XCTAssertEqual(ActivityRecord.access(restricted).result, L("仅限 HTTP 代理"))
            let approvalTimeout = access("mcp_http", result: .timedOut)
            XCTAssertEqual(ActivityRecord.access(approvalTimeout).result, language == .en ? "Approval timed out" : "审批超时")
            XCTAssertNil(approvalTimeout.resultExplanation)
        }
    }

    func testFailedRuleRemovalIsNotPresentedAsACompletedRevocation() {
        var event = access("zv_revoke", result: .failed)
        let bulk = ActivityRecord.access(event)
        XCTAssertEqual(bulk.outcome, .failed)
        XCTAssertEqual(bulk.result, L("未能清除全部长期规则"))
        let snapshot = ActivitySnapshot(ssh: [], access: [event])
        XCTAssertTrue(snapshot.links(for: bulk).reviewAccess)
        XCTAssertTrue(AccessTarget.overview.fromActivity)
        XCTAssertNil(AccessTarget.overview.filter)
        XCTAssertFalse(snapshot.links(for: .access(access("zv_revoke", result: .revoked))).reviewAccess)
        var trace = AccessTrace(started: .now)
        trace.grantID = UUID()
        event.trace = trace
        let single = ActivityRecord.access(event)
        XCTAssertEqual(single.outcome, .failed)
        XCTAssertEqual(single.result, L("未能撤销长期规则"))
        XCTAssertEqual(single.trace?.grantID, trace.grantID)
        XCTAssertNil(single.rowDecision)
        XCTAssertFalse(snapshot.links(for: single).reviewAccess)
    }

    private func recordDenial(_ store: VaultStore, _ session: Session) async throws {
        try await store.save(Entry(kind: .environment, title: "demo", secret: "KEY=fixture-only"),
                             item: UUID(), parents: [], session: session)
        try await deny(store, session)
    }

    private func deny(_ store: VaultStore, _ session: Session) async throws {
        let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .deny })
        let request = RunRequest(vault: session.box.name, set: "demo", argv: ["/usr/bin/env"], cwd: "/tmp", directoryID: String(repeating: "a", count: 32))
        do {
            _ = try await store.releaseEnvironment(request, host: host)
            XCTFail("The request should have been denied")
        } catch CLIError.refused {}
    }

    func testActivityReadFailureIsolatedAndLockedSessionCannotRead() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "Demo", password: "Synthetic test passphrase")
        let empty = await ActivitySnapshot.read(store, session: session)
        XCTAssertFalse(empty.sshFailed || empty.accessFailed)
        XCTAssertTrue(empty.records.isEmpty)
        try await recordDenial(store, session)
        let db = try Database(await store.url(session.box.name))
        try db.setLocalBlob("ssh_audit", Data([0, 1]))
        let partial = await ActivitySnapshot.read(store, session: session)
        XCTAssertTrue(partial.sshFailed)
        XCTAssertFalse(partial.accessFailed)
        XCTAssertEqual(partial.records.map(\.outcome), [.denied])
        XCTAssertEqual(partial.readWarning(for: nil), L("暂时无法读取签名历史"))
        XCTAssertNil(partial.readWarning(for: .cli))
        XCTAssertNil(partial.readWarning(for: .mcp))
        XCTAssertEqual(Set(partial.damage.keys), [.ssh])
        let skipped = await ActivitySnapshot.read(store, session: session, readSSH: false, previousDamage: partial.damage)
        XCTAssertEqual(skipped.damage, partial.damage)
        try db.setLocalBlob("cli_audit", Data([2, 3]))
        let both = await ActivitySnapshot.read(store, session: session)
        XCTAssertEqual(Set(both.damage.keys), [.ssh, .access])
        XCTAssertEqual(both.visibleLogs(for: .ssh), [.ssh])
        XCTAssertEqual(both.visibleLogs(for: .cli), [.access])
        XCTAssertEqual(both.visibleLogs(for: .mcp), [.access])
        let preview = try XCTUnwrap(both.damage[.access])
        try await store.recoverAuditHistory(preview, session: session, password: "Synthetic test passphrase")
        let repaired = await ActivitySnapshot.read(store, session: session, previousDamage: both.damage)
        XCTAssertEqual(repaired.damage, partial.damage)
        XCTAssertEqual(repaired.archived, [.access])
        XCTAssertFalse(repaired.accessFailed)
        XCTAssertTrue(repaired.records.isEmpty)
        let accessUnavailable = ActivitySnapshot(ssh: [], access: nil)
        XCTAssertNil(accessUnavailable.readWarning(for: .ssh))
        XCTAssertEqual(accessUnavailable.readWarning(for: .cli), L("无法读取 CLI 与 MCP 活动"))
        XCTAssertEqual(accessUnavailable.readWarning(for: .mcp), L("无法读取 CLI 与 MCP 活动"))
        let other = try await store.createAndUnlock(name: "Other", password: "Synthetic test passphrase")
        let separate = await ActivitySnapshot.read(store, session: other)
        XCTAssertTrue(separate.records.isEmpty)
        XCTAssertFalse(separate.sshFailed || separate.accessFailed)
        await store.endSession(session)
        let locked = await ActivitySnapshot.read(store, session: session)
        XCTAssertTrue(locked.records.isEmpty)
        XCTAssertTrue(locked.sshFailed && locked.accessFailed)
        XCTAssertEqual(locked.readWarning(for: nil), L("无法读取活动记录"))
        XCTAssertEqual(locked.readWarning(for: .ssh), L("暂时无法读取签名历史"))
    }

    private func render(_ host: NSView, language: AppLanguage, variable: String) throws {
        let image = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: image)
        let data = try XCTUnwrap(image.representation(using: .png, properties: [:]))
        XCTAssertGreaterThan(data.count, 4096)
        if let path = ProcessInfo.processInfo.environment[variable] {
            try data.write(to: URL(fileURLWithPath: path.replacingOccurrences(of: "{lang}", with: language.rawValue)))
        }
    }

    private func preferences(_ language: AppLanguage) -> UserDefaults {
        let suite = UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defaults.set(language.rawValue, forKey: AppLanguage.storageKey)
        addTeardownBlock { UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite) }
        return defaults
    }

    private func performShortcut(_ window: NSWindow, key: String, code: UInt16, modifiers: NSEvent.ModifierFlags = .command) throws -> Bool {
        let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: modifiers,
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
            characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: code))
        return window.performKeyEquivalent(with: event)
    }

    private func shortcut(_ window: NSWindow, key: String, code: UInt16, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertTrue(try performShortcut(window, key: key, code: code), file: file, line: line)
    }

    private func moveSelection(_ window: NSWindow, up: Bool) throws {
        let key = String((up ? KeyEquivalent.upArrow : .downArrow).character)
        let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [.function, .numericPad],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
            characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: up ? 126 : 125))
        window.firstResponder?.keyDown(with: event)
    }

    private func activityList(_ view: NSView) -> NSTableView? {
        if let table = view as? NSTableView, table.numberOfRows > 0 { return table }
        for child in view.subviews {
            if let table = activityList(child) { return table }
        }
        return nil
    }

    func testActivityShortcutOpensOnlyTheMostSpecificCurrentAccess() throws {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 560),
                              styleMask: .borderless, backing: .buffered, defer: false)
        defer { window.contentView = nil }
        let grant = UUID(), connection = UUID()
        let failed = access("zv_revoke", result: .failed)
        let row = ActivityRecord.access(failed)
        let recovery = ActivitySnapshot(ssh: [], access: [failed]).links(for: row)
        let mcp = ActivityRecord.access(access("mcp_http"))
        let cases: [(ActivityRecord, ActivityLinks, AccessTarget)] = [
            (row, recovery, .overview),
            (mcp, ActivityLinks(grant: grant, connection: connection), .grant(grant)),
            (mcp, ActivityLinks(connection: connection), .connection(connection))
        ]
        for (record, links, expected) in cases {
            var opened: [AccessTarget] = []
            window.contentView = NSHostingView(rootView: ActivityDetail(row: record, links: links, manage: { opened.append($0) }))
            window.displayIfNeeded()
            window.layoutIfNeeded()
            try shortcut(window, key: "\r", code: 36)
            XCTAssertEqual(opened, [expected])
        }
    }

    func testDamagedSSHHistoryDoesNotDelayCLIActivity() async throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "Demo", password: "mock activity passphrase")
        try await recordDenial(store, session)
        let db = try Database(await store.url(session.box.name))
        try db.setLocalBlob("ssh_audit", Data([0, 1]))
        let model = makeWorkspace()
        model.store = store
        model.session = session
        defer { model.lock() }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1024, height: 560),
                              styleMask: .borderless, backing: .buffered, defer: false)
        defer { window.contentView = nil }
        let host = NSHostingView(rootView: ActivityWorkspace(model: model, session: session, bottomMargin: 0,
            state: .constant(ActivityNavigation(source: .cli)), cleared: .constant(false),
            back: {}, manage: { _ in }, history: { _ in }) { Text("Vault") })
        window.contentView = host
        window.displayIfNeeded()
        func waitForRows(_ count: Int) async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(8))
            repeat {
                try await Task.sleep(for: .milliseconds(50))
                host.layoutSubtreeIfNeeded()
                if activityList(host)?.numberOfRows == count { return }
            } while ContinuousClock.now < deadline
            XCTFail("Expected \(count) CLI records while SSH history is unavailable")
        }
        try await waitForRows(1)
        try await deny(store, session)
        try await waitForRows(2)
        try await deny(store, session)
        try shortcut(window, key: "r", code: 15)
        try await waitForRows(3)
    }

    func testActivityRequestOrderIsIndependentOfCompletionTime() {
        let start = Date.now
        var earlier = access("zv", time: start.addingTimeInterval(10))
        earlier.trace = AccessTrace(started: start)
        let later = access("mcp_pair", time: start.addingTimeInterval(5))
        let rows = ActivitySnapshot(ssh: [], access: [earlier, later]).records
        XCTAssertEqual(rows.map(\.eventID), [later.id, earlier.id])
        XCTAssertEqual(rows.last?.logTime, start)
        XCTAssertEqual(rows.last?.time, earlier.time)
    }

    func testActivityRefreshDoesNotTransferSelectionToAnotherSourceOrRow() {
        let id = UUID()
        let original = ActivityRecord.access(access("zv", id: id))
        let other = ActivityRecord.access(access("mcp_pair", id: id))
        var state = ActivityNavigation()
        state.reconcile([original], initial: true)
        XCTAssertEqual(state.selection, original.id)
        state.reconcile([other, original], initial: false)
        XCTAssertEqual(state.selection, original.id)
        state.reconcile([other], initial: false)
        XCTAssertNil(state.selection)
        state.reconcile([other], initial: false)
        XCTAssertNil(state.selection)
    }

    func testActivityTableHidesOnlyTheReferenceAtNarrowWidth() async throws {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 490, height: 320),
                              styleMask: .borderless, backing: .buffered, defer: false)
        defer { window.contentView = nil }
        let rows = [ActivityRecord.access(access("zv", time: .now))]
        for compact in [true, false] {
            window.setContentSize(NSSize(width: compact ? 490 : 760, height: 320))
            let host = NSHostingView(rootView: ActivityLogTable(rows: rows, selection: .constant(rows[0].id), compact: compact))
            window.contentView = host
            window.displayIfNeeded()
            let table = try await loadedActivityList(host)
            XCTAssertEqual(table.numberOfColumns, compact ? 4 : 5)
            XCTAssertNotNil(table.headerView)
            let last = table.rect(ofColumn: table.numberOfColumns - 1)
            XCTAssertTrue(table.visibleRect.intersects(last), "Last column should be visible at \(host.bounds.width)")
        }
    }

    func testReturnToActivityRestoresAnOffscreenSelection() async throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "Demo", password: "mock activity passphrase")
        try await recordDenial(store, session)
        for _ in 1..<15 { try await deny(store, session) }
        let snapshot = await ActivitySnapshot.read(store, session: session)
        let selected = try XCTUnwrap(snapshot.records.last)
        let model = makeWorkspace()
        model.store = store
        model.session = session
        defer { model.lock() }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1024, height: 560),
                              styleMask: .borderless, backing: .buffered, defer: false)
        defer { window.contentView = nil }
        var state = ActivityNavigation(source: .cli, outcome: .denied, selection: selected.id)
        let view = ActivityWorkspace(model: model, session: session, bottomMargin: 0,
            state: Binding(get: { state }, set: { state = $0 }), cleared: .constant(false),
            back: {}, manage: { _ in }, history: { _ in }) { Text("Vault") }
        let host = NSHostingView(rootView: view)
        for target in [AccessTarget.overview, .grant(UUID())] {
            let access = AccessWorkspace(model: model, session: session, target: target, cleared: .constant(false),
                back: { window.contentView = host }, setup: {}, history: { _ in })
            window.contentView = NSHostingView(rootView: access)
            window.displayIfNeeded()
            window.layoutIfNeeded()
            try shortcut(window, key: "[", code: 33)
            XCTAssertTrue(window.contentView === host)
        }
        window.displayIfNeeded()
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        repeat {
            try await Task.sleep(for: .milliseconds(25))
            host.layoutSubtreeIfNeeded()
            if let table = activityList(host), table.selectedRow == 14,
               table.visibleRect.intersects(table.rect(ofRow: 14)), window.firstResponder === table { break }
        } while ContinuousClock.now < deadline
        let table = try XCTUnwrap(activityList(host))
        XCTAssertEqual(table.selectedRow, 14)
        XCTAssertTrue(table.visibleRect.intersects(table.rect(ofRow: 14)))
        XCTAssertTrue(window.firstResponder === table)
        try moveSelection(window, up: true)
        XCTAssertEqual(table.selectedRow, 13)
        XCTAssertEqual(state.selection, snapshot.records.dropLast().last?.id)
    }

    func testActivityWorkspaceRendersAndClearsOnLock() async throws {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            try await checkActivityWorkspaceRendersAndClearsOnLock(language)
        }
    }

    private func loadedActivityList(_ host: NSView) async throws -> NSTableView {
        let deadline = ContinuousClock.now + .seconds(3)
        while activityList(host)?.selectedRow != 0, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(25))
            host.layoutSubtreeIfNeeded()
        }
        let list = try XCTUnwrap(activityList(host))
        XCTAssertEqual(list.selectedRow, 0)
        return list
    }

    private func checkActivityWorkspaceRendersAndClearsOnLock(_ language: AppLanguage) async throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "Demo", password: "Synthetic test passphrase")
        try await recordDenial(store, session)
        try await deny(store, session)
        let model = accessModel(store, session)
        let view = VaultWindow(model: model, initialDestination: .activity, languageStore: preferences(language))
        let host = NSHostingView(rootView: view.environment(\.scenePhase, .active))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1024, height: 630),
                              styleMask: .borderless, backing: .buffered, defer: false)
        window.contentView = host
        defer { window.contentView = nil }
        window.displayIfNeeded()
        host.layoutSubtreeIfNeeded()
        let list = try await loadedActivityList(host)
        var ancestor: NSView? = list
        while let view = ancestor, (view as? NSSplitView)?.isVertical != false {
            ancestor = view.superview
        }
        let split = try XCTUnwrap(ancestor as? NSSplitView)
        XCTAssertEqual(split.arrangedSubviews.count, 2)
        let initialHeight = split.arrangedSubviews[0].frame.height
        split.setPosition(initialHeight - 32, ofDividerAt: 0)
        host.layoutSubtreeIfNeeded()
        XCTAssertLessThan(split.arrangedSubviews[0].frame.height, initialHeight)
        XCTAssertEqual(list.accessibilityRows()?.count, 2)
        XCTAssertTrue(window.makeFirstResponder(list))
        for row in [1, 0] {
            try moveSelection(window, up: row == 0)
            XCTAssertEqual(list.selectedRow, row)
            XCTAssertEqual(list.accessibilitySelectedRows()?.count, 1)
        }
        XCTAssertEqual(L("活动记录"), language == .en ? "Activity" : "活动记录")
        try shortcut(window, key: "r", code: 15)
        XCTAssertFalse(window.isVisible)
        try render(host, language: language, variable: "ZV_ACTIVITY_SNAPSHOT")
        try moveSelection(window, up: false)
        try await Task.sleep(for: .milliseconds(80))
        for (key, code) in [("2", UInt16(19)), ("1", 18), ("3", 20)] {
            try shortcut(window, key: key, code: code)
            try await Task.sleep(for: .milliseconds(150))
            host.layoutSubtreeIfNeeded()
            XCTAssertEqual(model.session, session)
            if key != "3" { XCTAssertNil(activityList(host)) }
        }
        let returned = ContinuousClock.now + .seconds(3)
        while activityList(host)?.selectedRow != 1, ContinuousClock.now < returned {
            try await Task.sleep(for: .milliseconds(25))
            host.layoutSubtreeIfNeeded()
        }
        XCTAssertEqual(activityList(host)?.selectedRow, 1)
        // A transient interruption (e.g. system authentication) must not end
        // the session. Backgrounding must clear it even after reactivation.
        for phase in [ScenePhase.inactive, .background, .active] {
            host.rootView = view.environment(\.scenePhase, phase)
            host.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(150))
            host.layoutSubtreeIfNeeded()
            if phase == .inactive {
                XCTAssertEqual(model.session, session)
            } else {
                XCTAssertNil(model.session)
                XCTAssertNil(activityList(host))
            }
        }
    }

    private func pairedProject() async throws -> (VaultStore, Session, RunRequest, MCPPairing) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Demo", password: "mock passphrase")
        let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .pairStatus })
        let request = RunRequest(vault: "Demo", cwd: "/tmp/mock-project", op: "lease", source: "mcp",
                                 lease: UUID().uuidString, project: MCPProject(directoryID: "123", services: ["demo"], keys: []))
        let pair = try await store.pairMCP(request, pid: 42, host: host)
        return (store, session, request, pair)
    }

    func testPausingMCPOnlyDismissesMatchingRequests() async throws {
        let (store, session, request, pair) = try await pairedProject()
        var approval = CLIApprovalRequest(id: UUID(), box: session.box, set: "demo", item: UUID(), variables: [],
                                          argv: [], cwd: request.cwd, highRisk: false, interpreter: false,
                                          source: "mcp_http", sshKey: nil, http: nil, afterUnlock: false)
        approval.connection = pair.info
        let prompt = CLIPrompt.approve(approval)
        XCTAssertTrue(prompt.affectedByMCPRevocation(connectionID: pair.id))
        XCTAssertTrue(prompt.affectedByMCPRevocation(connectionID: nil))
        XCTAssertFalse(prompt.affectedByMCPRevocation(connectionID: UUID()))
        for source in ["mcp_pair", "zv"] {
            let unlock = CLIUnlockRequest(id: UUID(), source: source, vault: "Demo", set: "", argv0: "", cwd: request.cwd)
            let pending = CLIPrompt.unlock(unlock, UUID())
            XCTAssertEqual(pending.affectedByMCPRevocation(connectionID: nil), source == "mcp_pair")
            XCTAssertFalse(pending.affectedByMCPRevocation(connectionID: pair.id))
        }
        let before = await ActivitySnapshot.read(store, session: session)
        let pairing = try XCTUnwrap(before.records.first { $0.trace?.connectionID == pair.id })
        XCTAssertEqual(before.links(for: pairing).connection, pair.id)
        try await store.setAgentsPaused(true, session: session)
        let paused = await ActivitySnapshot.read(store, session: session)
        XCTAssertNil(paused.links(for: pairing).connection)
        let status = try await store.mcpStatus(session)
        XCTAssertTrue(status.paused)
        XCTAssertTrue(status.connections.isEmpty)
    }

    func testExpiredCLIGrantIsHiddenEvenWhenTheStoreHasNotRefreshed() {
        let grant = ActiveGrant(id: UUID(), item: UUID(), title: "Mock", scope: ["KEY"], location: "/tmp/mock",
                                directoryID: nil, sshKey: nil, expires: .distantPast, connection: nil,
                                remainingReads: nil, originalCommand: nil, redact: nil)
        let state = AccessState(grants: [grant])
        XCTAssertTrue(state.currentGrants.isEmpty)
        XCTAssertFalse(state.canRevokeAll)
        XCTAssertNil(state.nextExpiry)
        var event = access("zv", id: grant.id)
        var trace = AccessTrace(started: .distantPast)
        trace.decide(.approved, at: .distantPast, grant: grant.id)
        event.trace = trace
        var history = ActivitySnapshot(ssh: [], access: [event])
        history.updateLinks(state)
        XCTAssertEqual(history.records.count, 1)
        XCTAssertNil(history.links(for: .access(event)).grant)
    }

    func testAccessRefreshFiresAtDeadlineWithoutWaitingForPoll() async throws {
        _ = NSApplication.shared
        let refreshed = expectation(description: "Refresh at grant expiry")
        let deadline = Date.now.addingTimeInterval(0.3)
        let initial = UUID()
        let refresh = Binding(get: { initial }, set: { value in
            XCTAssertNotEqual(value, initial)
            XCTAssertGreaterThanOrEqual(Date.now, deadline)
            refreshed.fulfill()
        })
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 320, height: 160),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = NSHostingView(rootView: Text("Mock").modifier(RefreshAccessOnExpiry(expiry: deadline, refresh: refresh)))
        defer { window.contentView = nil }
        window.displayIfNeeded()
        await fulfillment(of: [refreshed], timeout: 3)
    }

    func testGrantListAndActivityDropDisconnectedPermissionsBeforeNextGrantRefresh() async throws {
        let (store, session, request, pair) = try await pairedProject()
        func grant(_ connection: MCPConnectionInfo?, expires: Date?) -> ActiveGrant {
            ActiveGrant(id: UUID(), item: UUID(), title: "Mock", scope: ["KEY"], location: request.cwd,
                        directoryID: nil, sshKey: nil, expires: expires, connection: connection,
                        remainingReads: nil, originalCommand: nil, redact: nil)
        }
        let expiry = pair.info.expires.addingTimeInterval(-60)
        let http = grant(pair.info, expires: expiry)
        let cli = grant(nil, expires: nil)
        var event = access("mcp_http", box: session.box.id)
        var trace = AccessTrace(started: .now)
        trace.decide(.sessionReuse, at: .now, grant: http.id)
        trace.connectionID = pair.id
        event.trace = trace
        let row = ActivityRecord.access(event)
        var history = ActivitySnapshot(ssh: [], access: [event])
        var state = AccessState(grants: [http, cli])
        XCTAssertEqual(state.currentGrants, [cli])
        state.mcp = try await store.mcpStatus(session)
        history.updateLinks(state)
        XCTAssertEqual(state.currentGrants, [http, cli])
        XCTAssertEqual(history.links(for: row).grant, http.id)
        XCTAssertEqual(history.links(for: row).connection, pair.id)
        XCTAssertEqual(history.nextExpiry, expiry)
        XCTAssertEqual(history.links(for: row, at: expiry.addingTimeInterval(-1)).grant, http.id)
        XCTAssertNil(history.links(for: row, at: expiry).grant)
        XCTAssertEqual(history.links(for: row, at: expiry).connection, pair.id)
        XCTAssertNil(history.links(for: row, at: pair.info.expires).grant)
        XCTAssertNil(history.links(for: row, at: pair.info.expires).connection)

        trace.connectionID = UUID()
        event.trace = trace
        XCTAssertNil(history.links(for: .access(event)).grant)
        state.connectionFailed = true
        history.updateLinks(state)
        XCTAssertTrue(history.connectionFailed)
        XCTAssertEqual(state.currentGrants, [cli])
        XCTAssertNil(state.nextExpiry)
        XCTAssertNil(history.links(for: row).grant)
        XCTAssertNil(history.links(for: row).connection)
        state.connectionFailed = false

        try await store.revokeMCP(pair.id, session: session)
        state.mcp = try await store.mcpStatus(session)
        history.updateLinks(state)
        XCTAssertEqual(state.currentGrants, [cli])
        XCTAssertNil(history.links(for: row).grant)
        XCTAssertNil(history.links(for: row).connection)
        XCTAssertTrue(state.canRevokeAll)
        state.grants = [http]
        XCTAssertFalse(state.canRevokeAll)

        let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .pairStatus })
        let replacement = try await store.pairMCP(request, pid: pair.info.pid, host: host)
        XCTAssertNotEqual(replacement.id, pair.id)
        state.mcp = try await store.mcpStatus(session)
        history.updateLinks(state)
        XCTAssertTrue(state.canRevokeAll)
        XCTAssertTrue(state.currentGrants.isEmpty)
        XCTAssertNil(history.links(for: row).grant)
        XCTAssertNil(history.links(for: row).connection)
        XCTAssertEqual(history.records.map(\.id), [row.id])
    }

    func testMCPCommandRevocationShowsScopeWithoutDisconnectOrHTTPOutput() async throws {
        let (_, _, _, pair) = try await pairedProject()
        for clean in [false, true] {
            let grant = ActiveGrant(id: UUID(), item: UUID(), title: "Mock", scope: clean ? ["TOKEN", "--clean-env"] : ["TOKEN"],
                                    location: pair.info.directory, directoryID: nil, sshKey: nil,
                                    expires: pair.info.expires, connection: pair.info, remainingReads: nil,
                                    originalCommand: "/usr/bin/true", commandPreview: #"["/usr/bin/true","mock arg"]"#, redact: false)
            let summary = grant.revocationSummary
            XCTAssertTrue(summary.contains(#""mock arg""#))
            XCTAssertTrue(summary.contains("/usr/bin/true"))
            XCTAssertTrue(summary.contains("TOKEN"))
            XCTAssertTrue(summary.contains(L(clean ? "仅基础环境" : "父进程环境")))
            XCTAssertTrue(summary.contains(pair.info.displayName))
            XCTAssertTrue(summary.contains(L("仅返回退出状态")))
            XCTAssertTrue(summary.contains(L("撤销本条授权后保留 MCP 连接。")))
            XCTAssertFalse(summary.contains(pair.lease.uuidString))
            XCTAssertFalse(summary.contains("--clean-env"))
            XCTAssertFalse(summary.contains(L("原样输出")))
            XCTAssertFalse(summary.contains("HTTP"))
        }
    }

    func testBulkRevocationRejectsStaleScope() async throws {
        let (store, session, request, pair) = try await pairedProject()
        var access = AccessState()
        access.updateGrants(try await store.grantSnapshot(session))
        access.mcp = try await store.mcpStatus(session)
        let original = access.scope()
        let client = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .pairStatus })
        let other = RunRequest(vault: session.box.name, cwd: request.cwd, op: "lease", source: "mcp",
                               lease: UUID().uuidString, project: request.project)
        let second = try await store.pairMCP(other, pid: 43, host: client)
        let stale = try await store.revokeConfirmed(original, connection: nil, session: session)
        XCTAssertFalse(stale)
        let connected = try await store.mcpStatus(session)
        XCTAssertEqual(Set(connected.connections.map(\.id)), [pair.id, second.id])
        let disconnected = try await store.revokeConfirmed(access.scope(for: pair.id), connection: pair.id, session: session)
        XCTAssertTrue(disconnected)
        let staleAgain = try await store.revokeConfirmed(original, connection: nil, session: session)
        XCTAssertFalse(staleAgain)
        access.mcp = try await store.mcpStatus(session)
        XCTAssertEqual(access.currentConnections.map(\.id), [second.id])
        let cleared = try await store.revokeConfirmed(access.scope(), connection: nil, session: session)
        XCTAssertTrue(cleared)
        access.mcp = try await store.mcpStatus(session)
        XCTAssertTrue(access.isEmpty)
        access.connectionFailed = true
        XCTAssertFalse(access.isEmpty)
    }

    func testConnectionRevokeButtonPresentsConfirmation() async throws {
        _ = NSApplication.shared
        let (store, session, request, pair) = try await pairedProject()
        let client = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .pairStatus })
        let other = RunRequest(vault: session.box.name, cwd: request.cwd, op: "lease", source: "mcp",
                               lease: UUID().uuidString, project: request.project)
        let retainedPair = try await store.pairMCP(other, pid: 43, host: client)
        let model = accessModel(store, session)
        let view = AccessWorkspace(model: model, session: session, target: .connection(pair.id), cleared: .constant(false),
                                   back: {}, setup: {}, history: { _ in })
        let host = NSHostingView(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 740),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.alphaValue = 0
        window.ignoresMouseEvents = true
        window.contentView = host
        window.orderFront(nil)
        defer {
            if let sheet = window.attachedSheet { window.endSheet(sheet) }
            window.orderOut(nil)
            window.contentView = nil
        }
        func button(_ title: String, in view: NSView) -> NSButton? {
            if let button = view as? NSButton, button.title == title { return button }
            for child in view.subviews {
                if let match = button(title, in: child) { return match }
            }
            return nil
        }
        func respond(_ title: String) async throws {
            let deadline = ContinuousClock.now + .seconds(5)
            while !(try performShortcut(window, key: "r", code: 15, modifiers: [.command, .option])) {
                guard ContinuousClock.now < deadline else { return XCTFail("Revoke button unavailable") }
                try await Task.sleep(for: .milliseconds(30))
            }
            while window.attachedSheet == nil, ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(30))
            }
            let sheet = try XCTUnwrap(window.attachedSheet?.contentView)
            let action = try XCTUnwrap(button(title, in: sheet))
            action.performClick(nil)
            while window.attachedSheet != nil, ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(30))
            }
            XCTAssertNil(window.attachedSheet)
        }

        try await respond(L("取消"))
        let retained = try await store.mcpStatus(session)
        XCTAssertEqual(Set(retained.connections.map(\.id)), [pair.id, retainedPair.id])
        try await respond(L("断开"))
        let deadline = ContinuousClock.now + .seconds(3)
        while try await store.mcpStatus(session).connections.count == 2, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }
        let status = try await store.mcpStatus(session)
        XCTAssertEqual(status.connections.map(\.id), [retainedPair.id])
        let event = try await store.cliAudit(session).first
        XCTAssertEqual(event?.trace?.decision, .revoked)
        XCTAssertEqual(event?.trace?.connectionID, pair.id)
    }

    func testPairedProjectAloneCanBeRevokedWithoutExposingLease() async throws {
        let (store, session, request, pair) = try await pairedProject()
        var access = AccessState()
        access.grants = try await store.activeGrants(session)
        XCTAssertFalse(access.canRevokeAll)
        access.mcp = try await store.mcpStatus(session)
        XCTAssertTrue(access.canRevokeAll)
        let summary = pair.info.revocationSummary
        XCTAssertTrue(summary.contains("PID 42"))
        XCTAssertTrue(summary.contains(request.cwd))
        XCTAssertTrue(summary.contains(pair.id.uuidString.prefix(8)))
        XCTAssertFalse(summary.contains(pair.lease.uuidString))
        try await store.revokeAllCLIAuthorizations(session)
        access.mcp = try await store.mcpStatus(session)
        XCTAssertFalse(access.canRevokeAll)
        let history = try await store.cliAudit(session)
        XCTAssertEqual(history.first?.trace?.decision, .revoked)
    }

    func testAccessWorkspaceRendersAndFiltersByStableIdentity() async throws {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.en, .zhHans] {
            try await checkAccessWorkspaceRendersAndFiltersByStableIdentity(language)
        }
    }

    private func makeAccessSession() async throws -> (VaultStore, Session) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in true }, wrap: { box, key, _, _, _ in
            DeviceEnvelope(version: 1, boxID: box.id, protectedKey: Data(), peer: Data(), wrapped: key.withUnsafeBytes { Data($0) })
        }, unwrap: { envelope, _, _, _ in SymmetricKey(data: envelope.wrapped) }, supportsEnvelope: { _, _ in true })
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256), deviceUnlock: device)
        let session = try await store.createAndUnlock(name: "Demo", password: "Mock test passphrase")
        let key = try await store.key(session)
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: key.withUnsafeBytes { Data($0) }), for: session.box)
        return (store, session)
    }

    private func accessModel(_ store: VaultStore, _ session: Session) -> VaultWorkspace {
        let model = makeWorkspace()
        model.store = store
        model.selected = session.box
        model.boxes = [session.box]
        model.session = session
        model.ready = true
        return model
    }

    func testHTTPGrantsIdentifySeparateClientsInTheSameProject() async throws {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.zhHans, .en] {
            try await checkHTTPGrants(language)
        }
    }

    private func checkHTTPGrants(_ language: AppLanguage) async throws {
        L10n.setOverride(language)
        let (store, session) = try await makeAccessSession()
        let entry = Entry(kind: .environment, title: "demo", secret: """
            TOKEN=mock-private-value
            ZV_HTTP_BASE=https://api.example.com
            ZV_HTTP_AUTH=Authorization: Bearer {TOKEN}
            ZV_HTTP_ALLOW=GET /items
            """)
        try await store.save(entry, item: UUID(), parents: [], session: session)
        let transport = HTTPTransport(resolve: { _ in ["93.184.216.34"] }, send: { request, _ in
            let url = try XCTUnwrap(request.url)
            let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
            return (response, Data(), false)
        })
        let project = MCPProject(directoryID: "123", services: ["demo"], keys: [])
        func connect(pid: Int32, output: Bool) async throws -> MCPPairing {
            let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { prompt in
                if prompt.source == "mcp_pair" { return output ? .pairOutput : .pairStatus }
                return .session
            })
            let lease = UUID().uuidString
            let request = RunRequest(vault: "Demo", cwd: "/tmp/mock-project", op: "lease",
                                     source: "mcp", lease: lease, project: project)
            let pair = try await store.pairMCP(request, pid: pid, host: host)
            let call = RunRequest(vault: request.vault, cwd: request.cwd, op: "http", source: "mcp", lease: lease,
                                  http: HTTPCall(service: "demo", method: "GET", path: "/items"), project: project)
            _ = try await store.performHTTP(call, connection: pair, host: host, transport: transport)
            return pair
        }
        let limited = try await connect(pid: 42, output: false)
        let full = try await connect(pid: 43, output: true)
        let grants = try await store.activeGrants(session)
        XCTAssertEqual(grants.count, 2)
        let first = try XCTUnwrap(grants.first { $0.connection == limited.info })
        let second = try XCTUnwrap(grants.first { $0.connection == full.info })
        XCTAssertEqual(first.item, second.item)
        _ = NSApplication.shared
        let model = accessModel(store, session)
        defer { model.lock() }
        for (grant, pair, other) in [(first, limited, full), (second, full, limited)] {
            XCTAssertTrue(pair.info.displayName.contains(pair.info.process))
            XCTAssertTrue(pair.info.displayName.contains(ApprovalReference.short(pair.id)))
            XCTAssertFalse(pair.info.displayName.contains(pair.lease.uuidString))
            let message = grant.revocationSummary
            XCTAssertTrue(message.contains("PID " + String(pair.info.pid)))
            XCTAssertTrue(message.contains(pair.info.directory))
            XCTAssertTrue(message.contains(pair.info.returnsOutput ? L("允许回传脱敏 HTTP 响应") : L("仅回传状态")))
            XCTAssertTrue(message.contains(pair.id.uuidString.prefix(8)))
            XCTAssertFalse(message.contains(other.info.process))
            XCTAssertFalse(message.contains(other.info.responseScope))
            XCTAssertFalse(message.contains(pair.lease.uuidString))
            XCTAssertFalse(message.contains("mock-private-value"))
        }
        let appearance = NSAppearance(named: .darkAqua)
        // Dismissing any VaultWindow locks the shared session.
        var accessWindows = [NSWindow]()
        defer { for window in accessWindows { window.contentView = nil } }
        for (target, snapshot) in [(AccessTarget.grant(second.id), "ZV_HTTP_ACCESS_SNAPSHOT"),
                                   (.connection(full.id), "ZV_CONNECTION_SNAPSHOT")] {
            let view = VaultWindow(model: model, initialDestination: .access(target), languageStore: preferences(language))
            let host = NSHostingView(rootView: view.environment(\.scenePhase, .active))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 920, height: 650),
                                  styleMask: .borderless, backing: .buffered, defer: false)
            window.appearance = appearance
            window.contentView = host
            accessWindows.append(window)
            window.displayIfNeeded()
            try await Task.sleep(for: .milliseconds(300))
            host.layoutSubtreeIfNeeded()
            XCTAssertFalse(window.isVisible)
            XCTAssertEqual(model.session, session)
            try render(host, language: language, variable: snapshot)
            guard target == .grant(second.id) else { continue }
            let history = await ActivitySnapshot.read(store, session: session)
            func invoke(_ key: String, _ code: UInt16, _ modifiers: NSEvent.ModifierFlags = .command) async throws {
                let deadline = ContinuousClock.now + .seconds(4)
                repeat {
                    try await Task.sleep(for: .milliseconds(40))
                    host.layoutSubtreeIfNeeded()
                    if try performShortcut(window, key: key, code: code, modifiers: modifiers) {
                        try await Task.sleep(for: .milliseconds(250))
                        return
                    }
                } while ContinuousClock.now < deadline
                XCTFail("Missing keyboard action \(code)")
            }
            try await invoke("i", 34)
            try await invoke("k", 40, [.command, .option])
            try await invoke("\r", 36)
            let connectionRows = try await loadedActivityList(host)
            XCTAssertEqual(connectionRows.numberOfRows, history.filtered(source: nil, outcome: nil, scope: .connection(full.id)).count)
            try await invoke("[", 33)
            try await invoke("[", 33)
            try await invoke("\r", 36)
            let grantRows = try await loadedActivityList(host)
            XCTAssertEqual(grantRows.numberOfRows, history.filtered(source: nil, outcome: nil, scope: .grant(second.id, connection: full.id)).count)
            try await invoke("[", 33)
            try await invoke("i", 34)
            XCTAssertNil(activityList(host))
        }
        let historyView = VaultWindow(model: model, initialDestination: .activity, languageStore: preferences(language))
        let historyHost = NSHostingView(rootView: historyView.environment(\.scenePhase, .active))
        let historyWindow = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1024, height: 630),
                                     styleMask: .borderless, backing: .buffered, defer: false)
        historyWindow.appearance = appearance
        historyWindow.contentView = historyHost
        defer { historyWindow.contentView = nil }
        historyWindow.displayIfNeeded()
        let list = try await loadedActivityList(historyHost)
        XCTAssertEqual(list.numberOfRows, 4)
        try render(historyHost, language: language, variable: "ZV_HTTP_ACTIVITY_SNAPSHOT")
        XCTAssertEqual(model.session, session)
        try await store.revokeGrant(first.id, session: session)
        let remaining = try await store.activeGrants(session)
        XCTAssertEqual(remaining, [second])
        let history = await ActivitySnapshot.read(store, session: session)
        let removed = try XCTUnwrap(history.filtered(source: .mcp, outcome: .revoked).first)
        XCTAssertEqual(removed.trace?.grantID, first.id)
        XCTAssertNil(history.links(for: removed).grant)
        XCTAssertEqual(history.links(for: removed).connection, limited.id)
    }

    private func checkAccessWorkspaceRendersAndFiltersByStableIdentity(_ language: AppLanguage) async throws {
        _ = NSApplication.shared
        let (store, session) = try await makeAccessSession()
        let item = UUID()
        try await store.save(Entry(kind: .environment, title: "Demo API", secret: "KEY=fixture-only\nTOKEN=mock-token"),
                             item: item, parents: [], session: session)
        let client = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .session })
        var request = RunRequest(vault: session.box.name, set: "Demo API", argv: ["/usr/bin/env"], cwd: "/tmp/demo",
                                 directoryID: String(repeating: "a", count: 32), vars: ["KEY"])
        request.delivery = CLIEnvironmentDelivery(renames: ["KEY": "API_KEY"], files: ["TOKEN_FILE": "TOKEN"], clean: true)
        _ = try await store.releaseEnvironment(request, host: client)
        var redacted = request
        redacted.redact = true
        _ = try await store.releaseEnvironment(redacted, host: client)
        let grants = try await store.activeGrants(session)
        XCTAssertEqual(grants.count, 2)
        let grant = try XCTUnwrap(grants.first { $0.redact == false })
        let other = try XCTUnwrap(grants.first { $0.redact == true })
        XCTAssertTrue(AccessTarget.item(item, "Renamed", false).matches(grant))
        XCTAssertFalse(AccessTarget.item(UUID(), grant.title, false).matches(grant))
        XCTAssertTrue(AccessTarget.grant(grant.id).matches(grant))
        XCTAssertFalse(AccessTarget.connection(grant.id).matches(grant))
        let model = accessModel(store, session)
        let host = NSHostingView(rootView: VaultWindow(model: model, initialDestination: .access(nil), languageStore: preferences(language)).environment(\.scenePhase, .active))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 960, height: 650),
                              styleMask: .borderless, backing: .buffered, defer: false)
        window.contentView = host
        defer { window.contentView = nil }
        window.displayIfNeeded()
        try await Task.sleep(for: .milliseconds(300))
        host.layoutSubtreeIfNeeded()
        XCTAssertFalse(window.isVisible)
        XCTAssertFalse(try performShortcut(window, key: "r", code: 15, modifiers: [.option, .command]))
        XCTAssertNil(window.attachedSheet)
        XCTAssertEqual(L("访问管理"), language == .en ? "Access" : "访问管理")
        XCTAssertEqual(L("核对当前权限"), language == .en ? "Review Current Access" : "查看当前权限")
        let bulk = ActivityRecord.access(access("zv_revoke", box: session.box.id, result: .failed))
        let recovery = ActivityDetail(row: bulk, links: ActivitySnapshot(ssh: [], access: []).links(for: bulk),
                                      manage: { _ in XCTFail("Rendering history cannot change access") })
        let detailHost = NSHostingController(rootView: recovery.frame(width: 300, height: 460))
        detailHost.view.layoutSubtreeIfNeeded()
        XCTAssertLessThanOrEqual(detailHost.view.fittingSize.width, 301)
        XCTAssertTrue(grant.revocationSummary.contains(L("原样输出")))
        XCTAssertTrue(other.revocationSummary.contains(L("尝试脱敏")))
        XCTAssertFalse(other.revocationSummary.contains("fixture-only"))
        XCTAssertFalse(other.revocationSummary.contains("mock-token"))
        XCTAssertTrue(other.revocationSummary.contains("KEY → API_KEY"))
        XCTAssertTrue(other.revocationSummary.contains("TOKEN → TOKEN_FILE"))
        XCTAssertTrue(grant.revocationSummary.contains(grant.id.uuidString.prefix(8)))
        try shortcut(window, key: "r", code: 15)
        try render(host, language: language, variable: "ZV_ACCESS_SNAPSHOT")
        _ = try await store.releaseEnvironment(request, host: client)
        let active = await ActivitySnapshot.read(store, session: session)
        let reuse = try XCTUnwrap(active.records.first { $0.trace?.decision == .sessionReuse })
        XCTAssertEqual(active.links(for: reuse).grant, grant.id)
        XCTAssertEqual(active.links(for: reuse).original?.id, grant.id)
        let activity = NSHostingView(rootView: VaultWindow(model: model, initialDestination: .activity,
            languageStore: preferences(language)).environment(\.scenePhase, .active))
        let activityWindow = NSWindow(contentRect: window.frame, styleMask: .borderless, backing: .buffered, defer: false)
        activityWindow.alphaValue = 0
        defer {
            if let sheet = activityWindow.attachedSheet { activityWindow.endSheet(sheet, returnCode: .cancel) }
            activityWindow.orderOut(nil)
            activityWindow.contentView = nil
        }
        activityWindow.contentView = activity
        activityWindow.displayIfNeeded()
        func waitFor(_ description: String, _ ready: () throws -> Bool) async throws {
            let deadline = ContinuousClock.now + .seconds(4)
            repeat {
                try await Task.sleep(for: .milliseconds(25))
                activity.layoutSubtreeIfNeeded()
                if try ready() { return }
            } while ContinuousClock.now < deadline
            XCTFail("Timed out waiting for \(description)")
        }
        func waitForSelection(_ row: Int, focused: Bool) async throws {
            try await waitFor("activity row \(row)") {
                guard let table = activityList(activity), table.selectedRow == row else { return false }
                return !focused || activityWindow.firstResponder === table
            }
        }
        func openConfirmation() async throws -> NSWindow {
            try shortcut(activityWindow, key: "\r", code: 36)
            try await waitFor("linked grant") { activityList(activity) == nil }
            try await waitFor("revoke shortcut") {
                try performShortcut(activityWindow, key: "r", code: 15, modifiers: [.option, .command])
            }
            try await waitFor("confirmation") { activityWindow.attachedSheet?.isVisible == true }
            return try XCTUnwrap(activityWindow.attachedSheet)
        }
        XCTAssertEqual(active.records.first?.id, reuse.id)
        try await waitForSelection(0, focused: false)
        try render(activity, language: language, variable: "ZV_REUSE_ACTIVITY_SNAPSHOT")
        let confirmation = try await openConfirmation()
        XCTAssertTrue(try performShortcut(confirmation, key: "\u{1b}", code: 53, modifiers: []))
        try await waitFor("cancel") { activityWindow.attachedSheet == nil }
        let unchanged = try await store.activeGrants(session)
        XCTAssertEqual(Set(unchanged.map(\.id)), Set(grants.map(\.id)))
        // Corrupt only the standing rules before returning to Activity and reopening the grant.
        let db = try Database(await store.url(session.box.name))
        try db.setLocalBlob("cli_rules", Data([0, 1]))
        try shortcut(activityWindow, key: "[", code: 33)
        try await waitForSelection(0, focused: true)
        try moveSelection(activityWindow, up: false)
        try await waitForSelection(1, focused: true)
        try moveSelection(activityWindow, up: true)
        try await waitForSelection(0, focused: true)

        let confirmed = try await openConfirmation()
        func buttons(_ view: NSView) -> [NSButton] {
            if let button = view as? NSButton { return [button] }
            return view.subviews.flatMap(buttons)
        }
        let button = try XCTUnwrap(buttons(try XCTUnwrap(confirmed.contentView)).first { $0.title == L("撤销") })
        button.performClick(nil)
        try await waitFor("revocation") { activityWindow.attachedSheet == nil }
        try shortcut(activityWindow, key: "[", code: 33)
        let after = await ActivitySnapshot.read(store, session: session)
        let retained = try XCTUnwrap(after.records.firstIndex { $0.id == reuse.id })
        try await waitForSelection(retained, focused: true)
        XCTAssertFalse(try performShortcut(activityWindow, key: "\r", code: 36))
        let revoked = try XCTUnwrap(after.filtered(source: .cli, outcome: .revoked).first)
        let itemHistory = after.filtered(source: .cli, outcome: .revoked, scope: .item(item, "Renamed"))
        XCTAssertEqual(itemHistory.map(\.id), [revoked.id])
        let links = after.links(for: revoked)
        XCTAssertNil(links.grant)
        XCTAssertNil(after.links(for: reuse).grant)
        let original = try XCTUnwrap(links.original)
        XCTAssertEqual(original.id, grant.id)
        XCTAssertEqual(original.trace?.redact, false)
        XCTAssertEqual(original.variables, grant.scope)
        let remaining = try XCTUnwrap(after.records.first { $0.eventID == other.id })
        XCTAssertEqual(after.links(for: remaining).grant, other.id)
        XCTAssertNil(after.links(for: remaining).original)
        XCTAssertNil(ActivitySnapshot(ssh: [], access: []).links(for: revoked).original)
        XCTAssertEqual(after.grantIssue, .rules)
        XCTAssertFalse(after.accessFailed)
        var failed = access("zv_revoke", box: session.box.id, result: .failed)
        var trace = AccessTrace(started: .now)
        trace.grantID = other.id
        failed.trace = trace
        XCTAssertEqual(after.links(for: .access(failed)).grant, other.id)
        XCTAssertFalse(after.links(for: .access(failed)).reviewAccess)
        trace.grantID = UUID()
        failed.trace = trace
        XCTAssertTrue(after.links(for: .access(failed)).reviewAccess)
        var partial = AccessState()
        partial.updateGrants(try await store.grantSnapshot(session))
        XCTAssertEqual(partial.grantIssue, .rules)
        XCTAssertEqual(partial.currentGrants, [other])
        partial.updateGrants(nil)
        XCTAssertEqual(partial.grantIssue, .all)
        XCTAssertTrue(partial.currentGrants.isEmpty)
        try await store.revokeAllCLIAuthorizations(session)
        let restored = await ActivitySnapshot.read(store, session: session)
        XCTAssertNil(restored.grantIssue)
        XCTAssertNil(restored.links(for: remaining).grant)
        XCTAssertFalse(restored.links(for: .access(failed)).reviewAccess)
        XCTAssertEqual(restored.links(for: revoked).original?.id, grant.id)
        let detail = NSHostingController(rootView: ActivityDetail(row: revoked, links: links).frame(width: 300, height: 460))
        detail.view.layoutSubtreeIfNeeded()
        XCTAssertLessThanOrEqual(detail.view.fittingSize.width, 301)
        model.lock()
    }

    func testScopedSSHActivityLinksOnlyItsOwnSigningAttempts() async throws {
        defer { L10n.setOverride(.system) }
        let (store, session) = try await makeAccessSession()
        let item = UUID()
        let entry = Entry(kind: .ssh, title: "deploy", secret: try SSHIdentity.generate(.ed25519))
        try await store.save(entry, item: item, parents: [], session: session)
        let host = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked },
                           approve: { $0.source == "mcp_pair" ? .pairStatus : .once })
        let project = MCPProject(directoryID: "mock", services: [], keys: [entry.title])
        let lease = UUID().uuidString
        let request = RunRequest(vault: session.box.name, cwd: "/tmp/mock", op: "lease", source: "mcp",
                                 lease: lease, project: project)
        let pair = try await store.pairMCP(request, pid: 42, host: host)
        let command = RunRequest(vault: session.box.name, argv: ["/usr/bin/git", "--version"], cwd: request.cwd,
                                 op: "ssh", source: "mcp", lease: lease, sshKey: entry.title, project: project)
        let scope = try await store.prepareSSHScope(command, connection: pair, host: host)
        let blob = try XCTUnwrap(scope.blobs.first)
        let packet = Data([13]) + SSHWire.field(blob) + SSHWire.field(Data("mock".utf8)) + SSHWire.word(0)
        let identities = try await VaultStore.sshAgentIdentities(store.heads(session), includeComments: false)
        // Repeated packets and identical keys are deliberately indistinguishable by digest.
        func sign(_ scope: SSHAgentScope, deny: Bool = false) async throws {
            _ = try await store.scopedAgentReply(packet, scope: scope) {
                try await store.agentReply(packet, box: session.box, identities: identities, peer: "mock.ssh",
                                           revealComments: false, selection: scope.selection) { request in
                    XCTAssertEqual(request.selection?.id, scope.selectionID)
                    if deny { throw SSHAgentRequest.End.refused }
                    return session
                }
            }
        }
        try await sign(scope)
        do { try await sign(scope, deny: true); XCTFail("Expected refusal") } catch SSHAgentRequest.End.refused {}
        let next = try await store.prepareSSHScope(command, connection: pair, host: host)
        try await sign(next)
        let cli = try await store.prepareSSHScope(RunRequest(vault: session.box.name, op: "ssh", sshKey: entry.title), host: host)
        try await sign(cli)
        _ = try await store.agentReply(packet, session: session, peer: "mock.ssh")

        let snapshot = await ActivitySnapshot.read(store, session: session)
        let selected = try XCTUnwrap(snapshot.records.first { $0.eventID == scope.selectionID })
        let related = try XCTUnwrap(snapshot.links(for: selected).relatedSSH)
        XCTAssertEqual(related, .sshSelection(scope.selectionID, item: item, connection: pair.id))
        let rows = snapshot.filtered(source: .ssh, outcome: nil, scope: related)
        XCTAssertEqual(rows.map(\.outcome), [.denied, .allowed])
        XCTAssertTrue(rows.allSatisfy { $0.trace?.bridgePID == 42 && snapshot.links(for: $0).connection == pair.id })
        XCTAssertEqual(snapshot.filtered(source: .ssh, outcome: nil, scope: .connection(pair.id)).count, 3)
        XCTAssertEqual(snapshot.filtered(source: nil, outcome: nil, scope: .sshSelection(cli.selectionID, item: item, connection: nil)).count, 2)
        let direct = try XCTUnwrap(snapshot.records.first { $0.source == .ssh && $0.selectionScope == nil })
        XCTAssertNil(snapshot.links(for: direct).connection)
        let signed = try XCTUnwrap(rows.last)
        XCTAssertEqual(snapshot.links(for: signed).relatedSSH, related)
        XCTAssertNil(snapshot.links(for: signed).grant)
        let onlySSH = await ActivitySnapshot.read(store, session: session, readAccess: false)
        XCTAssertEqual(onlySSH.links(for: signed).connection, pair.id)
        try await store.revokeMCP(pair.id, session: session)
        let revoked = await ActivitySnapshot.read(store, session: session)
        XCTAssertNil(revoked.links(for: signed).connection)
        XCTAssertEqual(revoked.filtered(source: nil, outcome: nil, scope: related).count, 3)
        XCTAssertEqual(revoked.links(for: signed).relatedSSH, related)
        let audit = try await store.sshAudit(session)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(audit), as: UTF8.self).contains(lease))
        let index = try XCTUnwrap(revoked.records.firstIndex { $0.id == signed.id })
        try await checkSelectionNavigation(accessModel(store, session), row: index, total: revoked.records.count)
    }

    private func checkSelectionNavigation(_ model: VaultWorkspace, row: Int, total: Int) async throws {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1024, height: 650),
                              styleMask: .borderless, backing: .buffered, defer: false)
        let view = VaultWindow(model: model, initialDestination: .activity, languageStore: preferences(.en))
        let content = NSHostingView(rootView: view.environment(\.scenePhase, .active))
        window.contentView = content
        defer { window.contentView = nil }
        window.displayIfNeeded()
        func waitForList(_ count: Int, selection: Int) async throws -> NSTableView {
            let timeout = ContinuousClock.now + .seconds(4)
            repeat {
                try await Task.sleep(for: .milliseconds(25))
                content.layoutSubtreeIfNeeded()
                if let table = activityList(content), table.numberOfRows == count, table.selectedRow == selection { return table }
            } while ContinuousClock.now < timeout
            return try XCTUnwrap(nil, "Expected \(count) activity rows with row \(selection) selected")
        }
        let list = try await waitForList(total, selection: 0)
        XCTAssertTrue(window.makeFirstResponder(list))
        for next in 0..<row {
            try moveSelection(window, up: false)
            _ = try await waitForList(total, selection: next + 1)
        }
        XCTAssertTrue(try performShortcut(window, key: "\r", code: 36, modifiers: [.command, .shift]))
        _ = try await waitForList(3, selection: 0)
        XCTAssertFalse(try performShortcut(window, key: "\r", code: 36, modifiers: [.command, .shift]))
        try shortcut(window, key: "[", code: 33)
        _ = try await waitForList(total, selection: row)
    }

    func testSSHSelectionDoesNotClaimSigningAndRetainsBridgeContext() throws {
        _ = NSApplication.shared
        defer { L10n.setOverride(.system) }
        var trace = AccessTrace(started: .now)
        trace.bridgePID = 42
        trace.connectionID = UUID()
        trace.sshFingerprint = "SHA256:" + String(repeating: "a", count: 43)
        trace.decide(.approved, at: .now)
        let event = CLIAuditEvent(id: UUID(), time: .now, source: "mcp_ssh", trace: trace, result: .released,
                                  tier: .once, box: UUID(), item: UUID(), variables: [], argv0: "/usr/bin/git", cwd: "/tmp/mock")
        XCTAssertNil(access("mcp_ssh", result: .denied).resultExplanation)
        XCTAssertNil(access("mcp_pair").resultExplanation)
        XCTAssertEqual(ActivityRecord.access(access("mcp_pair")).context, "/tmp/demo")
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let row = ActivityRecord.access(event)
            XCTAssertEqual(row.title, language == .en ? "SSH Key Selection" : "选择 SSH 密钥")
            XCTAssertTrue(try XCTUnwrap(event.resultExplanation).contains(language == .en ? "separate approval" : "另行批准"))
            let host = NSHostingController(rootView: ActivityDetail(row: row)
                .environment(\.locale, language.locale)
                .frame(width: 390, height: 720).background(Color(nsColor: .windowBackgroundColor)))
            let window = NSWindow(contentViewController: host)
            defer { window.contentViewController = nil }
            window.layoutIfNeeded()
            host.view.layoutSubtreeIfNeeded()
            XCTAssertEqual(host.view.fittingSize.width, 390, accuracy: 1)
            if let path = ProcessInfo.processInfo.environment["ZV_SSH_DETAIL_SNAPSHOT"] {
                let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
                host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
                let data = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
                try data.write(to: URL(fileURLWithPath: path.replacingOccurrences(of: "{lang}", with: language.rawValue)))
            }
        }
    }

    func testActivityDetailFitsNarrowWindow() {
        _ = NSApplication.shared
        let event = CLIAuditEvent(id: UUID(), time: .now, source: "zv", result: .denied, tier: .once,
                                  box: UUID(), item: nil, variables: ["FIXTURE"], argv0: "/usr/bin/env",
                                  cwd: String(repeating: "/fixture", count: 150))
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            defer { L10n.setOverride(.system) }
            let host = NSHostingController(rootView: ActivityDetail(row: .access(event)).environment(\.locale, language.locale).frame(width: 300, height: 460))
            let window = NSWindow(contentViewController: host)
            window.layoutIfNeeded()
            XCTAssertEqual(host.view.fittingSize.width, 300, accuracy: 1)
            XCTAssertFalse(window.isVisible)
            window.contentViewController = nil
        }
    }
}

extension ActivityTests {
    func testBusyApprovalQueueIsDistinctFromDenialAcrossChannels() {
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            let cli = CLIAuditEvent.Result(error: ApprovalError.queueFull)
            let ssh = SSHSigningEvent.Result(error: ApprovalError.queueFull)
            XCTAssertEqual(ssh.sshLabel, language == .en ? "Approval queue full" : "审批队列已满")
            for source in ["zv", "mcp_pair", "mcp_http"] {
                let event = access(source, result: cli)
                let row = ActivityRecord.access(event)
                XCTAssertEqual(row.outcome, .failed)
                XCTAssertEqual(row.result, ssh.sshLabel)
                XCTAssertEqual(event.resultExplanation, ssh.sshFailureMessage)
                XCTAssertNil(row.decisionStep.time)
            }
        }
    }
}
