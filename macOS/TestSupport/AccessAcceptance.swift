#if os(macOS) && DEBUG && ZV_ACCESS_ACCEPTANCE
import AppKit
import CryptoKit
import Foundation
@testable import VaultCore

// Separate entry point for scripts/test-signed-access.py. Never load application data,
// accept a vault path, or install the mock decision handler in a normal app.
@main
enum AccessAcceptance {
    enum Failure: Error { case unexpectedState }

    static let pipeScope = ["--clean-env", "--file-var KEY_FILE=PIPE_KEY"]
    static let mixedScope = pipeScope + ["--map DIRECT=TARGET"]

    private actor Decisions {
        private var revoked = false
        private var httpPairs = 0
        private var httpPrompts = 0
        private var httpSends = 0
        private let cancelFirstHTTP: Bool
        init(cancelFirstHTTP: Bool = true) { self.cancelFirstHTTP = cancelFirstHTTP }
        private var onSend: (@Sendable () async throws -> Void)?
        func onNextSend(_ action: @escaping @Sendable () async throws -> Void) { onSend = action }
        func sentHTTP() async throws {
            httpSends += 1
            let action = onSend
            onSend = nil
            try await action?()
        }
        func checkHTTPCounts(pairs: Int, prompts: Int, sends: Int) -> Bool {
            httpPairs == pairs && httpPrompts == prompts && httpSends == sends
        }
        private var approvedDelivery = false
        private enum NextPair { case normal, awaitCancellation, awaitDenial, permitOnce }
        private var nextPair: NextPair = .awaitCancellation
        private(set) var prompts = 0
        func revoke() { revoked = true }
        func permitOnePair() { nextPair = .permitOnce }
        func waitForDenial() { nextPair = .awaitDenial }

        let pending = AsyncStream.makeStream(of: UUID.self)
        let answer = AsyncStream.makeStream(of: Bool.self)

        private func waitForCancellation() async throws -> CLIApprovalDecision {
            report("awaiting-cancel")
            do { try await Task.sleep(for: .seconds(10)) }
            catch is CancellationError {
                report("cancelled")
                throw CancellationError()
            }
            report("missed-cancel")
            return .deny
        }

        func approve(_ request: CLIApprovalRequest) async throws -> CLIApprovalDecision {
            if !request.argv.isEmpty {
                guard let preview = request.requestPreview, !preview.contains("\u{202E}"),
                      try JSONDecoder().decode([String].self, from: Data(preview.utf8)) == request.argv
                else { throw Failure.unexpectedState }
            }
            if !revoked, request.source == "mcp_pair", request.project?.services == ["mock-api"] {
                httpPairs += 1
                return httpPairs == 2 ? .pairOutput : .pairStatus
            }
            if !revoked, request.source == "mcp_http", request.connection?.project.services == ["mock-api"],
               request.set == "mock-api", request.repeatableRead {
                httpPrompts += 1
                if cancelFirstHTTP && httpPrompts == 1 { return try await waitForCancellation() }
                return .session
            }
            if request.source == "mcp_pair", request.project?.keys == ["fixture"] {
                prompts += 1
                switch nextPair {
                case .normal: return revoked ? .deny : .pairStatus
                case .permitOnce:
                    nextPair = .normal
                    return .pairStatus
                case .awaitCancellation:
                    nextPair = .normal
                    return try await waitForCancellation()
                case .awaitDenial:
                    nextPair = .normal
                    report("awaiting-pair")
                    var iterator = answer.stream.makeAsyncIterator()
                    guard await iterator.next() == false else { throw Failure.unexpectedState }
                    return .deny
                }
            }
            if revoked, request.source == "zv", request.argv == ["/usr/bin/touch", "unexpected-execution"] {
                pending.continuation.yield(request.id)
                try await Task.sleep(for: .seconds(30))
                return .deny
            }
            guard !revoked else { return .deny }
            if request.source == "zv", request.variables == ["SAMPLE"],
               request.argv == ["/usr/bin/touch", "stale-launch"] {
                report("awaiting-change")
                var iterator = answer.stream.makeAsyncIterator()
                return await iterator.next() == true ? .once : .deny
            }
            if request.source == "zv", request.set == "mixed", request.redact,
               [pipeScope, mixedScope].contains(request.variables), request.argv.first == "/bin/sh" { return .once }
            if request.source == "mcp_ssh", request.argv.last == "cancel.invalid" {
                return try await waitForCancellation()
            }
            if request.source == "mcp_ssh", request.sshKey == "fixture",
               request.argv.first == "/usr/bin/ssh", request.argv.suffix(4) == ["-G", "-F", "/dev/null", "fixture.invalid"] {
                return .once
            }
            if request.source == "zv", request.variables == ["SAMPLE"], request.redact, !approvedDelivery {
                approvedDelivery = true
                return .session
            }
            return .deny
        }
    }

    private actor TestDevice {
        // Assigned once before any listener starts. Never serialize the vault key.
        private(set) var key = SymmetricKey(size: .bits256)
        func install(_ key: SymmetricKey) { self.key = key }
    }

    private static func report(_ value: String) {
        FileHandle.standardOutput.write(Data((value + "\n").utf8))
    }

    static func main() async throws {
        // Only accept random fixture IDs over the private pipe, never arbitrary paths or real vault keys.
        guard let id = UUID(uuidString: readLine() ?? ""),
              let seed = UUID(uuidString: readLine() ?? "") else { throw Failure.unexpectedState }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("zv-" + id.uuidString.prefix(12))
        let directory = root.appendingPathComponent("data")
        let password = seed.uuidString
        let directoryKey = SymmetricKey(data: SHA256.hash(data: Data(password.utf8)))
        let testDevice = TestDevice()
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in true },
            unwrap: { _, _, _, _ in await testDevice.key }, supportsEnvelope: { _, _ in true })
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let run = RunRequest(vault: "AccessFixture", set: "demo", argv: ["/usr/bin/env"], cwd: "/tmp", directoryID: String(repeating: "a", count: 32))
        let arguments = CommandLine.arguments.dropFirst()
        if arguments == ["--resume"] || arguments == ["--resume-http"] {
            let reopened = try VaultStore(directory: directory, directoryKey: directoryKey, deviceUnlock: device)
            let boxes = try await reopened.list()
            guard boxes.count == 1, let box = boxes.first, box.name == "AccessFixture" else { throw Failure.unexpectedState }
            let fresh = try await reopened.unlock(box, password: password)
            try await testDevice.install(reopened.key(fresh))
            let events = try await reopened.cliAudit(fresh)
            let ssh = try await reopened.sshAudit(fresh)
            guard try await reopened.activeGrants(fresh).isEmpty,
                  try await reopened.mcpStatus(fresh).connections.isEmpty else { throw Failure.unexpectedState }
            let digest = Data(SHA256.hash(data: try encoder.encode(events) + encoder.encode(ssh))).base64EncodedString()
            if arguments == ["--resume-http"] {
                defer { try? FileManager.default.removeItem(at: root) }
                try await verifyHTTPRestart(root, reopened, fresh, history: events, digest: digest)
                return
            }
            // The same scope must reach a fresh decision, even if the previous host exited mid-approval.
            let client = CLIHost(session: { fresh }, unlock: { _ in throw Failure.unexpectedState },
                                 approve: { _ in .deny })
            do {
                _ = try await reopened.releaseEnvironment(run, host: client)
                throw Failure.unexpectedState
            } catch CLIError.refused {}
            guard events.first?.result == .unfinished,
                  try await reopened.cliAudit(fresh).first?.result == .denied else { throw Failure.unexpectedState }
            guard let previous = events.first(where: { $0.source == "mcp_describe" })?.trace?.connectionID else {
                throw Failure.unexpectedState
            }
            try await verifyReconnection(root, reopened, fresh, previous: previous, digest: digest)
            return
        }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        var restarting = false
        defer { if !restarting { try? FileManager.default.removeItem(at: root) } }
        let store = try VaultStore(directory: directory, directoryKey: directoryKey, deviceUnlock: device)
        let session = try await store.createAndUnlock(name: "AccessFixture", password: password)
        try await testDevice.install(store.key(session))
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        try await store.save(Entry(kind: .ssh, title: "fixture", secret: SSHIdentity.generate(.ed25519)),
                             item: UUID(), parents: [], session: session)
        try await store.save(Entry(kind: .environment, title: "demo", secret: "SAMPLE=mock-delivery-marker"),
                             item: UUID(), parents: [], session: session)
        try await store.save(Entry(kind: .environment, title: "mixed",
                                   secret: "DIRECT=mock-delivery-marker\nPIPE_KEY=mock-pipe-marker\nUNSELECTED=mock-unused-marker"),
                             item: UUID(), parents: [], session: session)
        if CommandLine.arguments.dropFirst() == ["--panels"] {
            try await exercisePanels(root, store, session, password: password)
            return
        }
        let policy = Decisions()
        let sockets = try listen(root, store, session, policy)
        defer { sockets.stop() }
        report(root.path)
        for try await command in FileHandle.standardInput.bytes.lines {
            switch command {
            case "http":
                let service = Entry(kind: .environment, title: "mock-api", secret: """
                    TOKEN=mock-http-marker
                    ZV_HTTP_BASE=https://api.example.com
                    ZV_HTTP_AUTH=Authorization: Bearer {TOKEN}
                    ZV_HTTP_ALLOW=GET /items
                    """)
                try await store.save(service, item: UUID(), parents: [], session: session)
                report("ready")
            case "revoke-http":
                let pairs = try await store.mcpStatus(session).connections
                let grants = try await store.activeGrants(session)
                guard pairs.count == 2, grants.count == 2,
                      let limited = pairs.first(where: { !$0.returnsOutput }),
                      let grant = grants.first(where: { $0.connectionID == limited.id })
                else { throw Failure.unexpectedState }
                try await store.revokeGrant(grant.id, session: session)
                report("revoked")
            case "revoke-in-flight":
                try await verifyHTTP(store, session, policy)
                guard let target = try await store.activeGrants(session).first(where: { $0.connection?.returnsOutput == true })
                else { throw Failure.unexpectedState }
                await policy.onNextSend {
                    try await store.revokeGrant(target.id, session: session)
                }
                report("ready")
            case "finish-http":
                try await verifyTransferRevocation(store, session, policy)
                let events = try await store.cliAudit(session)
                let ssh = try await store.sshAudit(session)
                report(Data(SHA256.hash(data: try encoder.encode(events) + encoder.encode(ssh))).base64EncodedString())
                restarting = true
                return
            case "allow-once":
                policy.answer.continuation.yield(true)
                report("allowed")
            case "git-conflict":
                guard let event = try await store.cliAudit(session).first,
                      event.source == "zv", event.argv0 == "/usr/bin/git",
                      event.result == .failed, event.tier == nil else { throw Failure.unexpectedState }
                report("rejected")
            case "check-mcp":
                guard await policy.prompts == 2 else { throw Failure.unexpectedState }
                try await verifyMCP(store, session)
                report("verified")
            case "revoke":
                let pairs = try await store.mcpStatus(session).connections
                let grants = try await store.activeGrants(session)
                guard pairs.count == 1, grants.count == 1 else { throw Failure.unexpectedState }
                await policy.revoke()
                try await store.revokeMCP(pairs[0].id, session: session)
                try await store.revokeGrant(grants[0].id, session: session)
                report("revoked")
            case "prepare-restart":
                let events = try await store.cliAudit(session)
                let ssh = try await store.sshAudit(session)
                guard ssh.map(\.result) == [.signed],
                      ssh.first?.trace?.sshSelectionID == nil, ssh.first?.trace?.connectionID == nil,
                      events.contains(where: { $0.source == "zv_describe" && $0.trace?.decision == .scope && $0.variables.isEmpty }),
                      events.contains(where: { $0.source == "mcp_describe" && $0.trace?.decision == .scope &&
                          $0.trace?.connectionID != nil && $0.variables.isEmpty }),
                      [pipeScope, mixedScope].allSatisfy({ scope in
                          events.contains { $0.source == "zv" && $0.variables == scope && $0.result == .released && $0.tier == .once }
                      }),
                      events.filter({ $0.source == "zv" && ![pipeScope, mixedScope].contains($0.variables) }).map(\.result) == Array(repeating: .denied, count: 5) + [.failed, .released, .released, .released],
                      events.contains(where: { $0.argv0 == "/usr/bin/touch" && $0.tier == .once && $0.result == .released }),
                      events.contains(where: { $0.trace?.decision == .sessionReuse }),
                      events.filter({ $0.source == "mcp_ssh" }).map(\.result) == [.released, .cancelled],
                      events.filter({ $0.result == .revoked }).count == 2,
                      events.contains(where: { $0.source == "mcp_pair" && $0.result == .denied }),
                      try await store.activeGrants(session).isEmpty,
                      try await store.mcpStatus(session).connections.isEmpty,
                      !String(decoding: try JSONEncoder().encode(events), as: UTF8.self).contains("mock-")
                else { throw Failure.unexpectedState }
                await policy.permitOnePair()
                report("ready")
            case "finish":
                let pairs = try await store.mcpStatus(session).connections
                guard pairs.count == 1, let last = try await store.cliAudit(session).first,
                      last.source == "mcp_describe", last.trace?.connectionID == pairs[0].id
                else { throw Failure.unexpectedState }
                // Leave an active session grant at exit. Only its audit entry should survive.
                let client = CLIHost(session: { session }, unlock: { _ in throw VaultError.locked }, approve: { _ in .session })
                _ = try await store.releaseEnvironment(run, host: client)
                guard try await store.activeGrants(session).count == 1 else { throw Failure.unexpectedState }
                await policy.revoke()
                let ssh = try await store.sshAudit(session)
                report("paired")
                var iterator = policy.pending.stream.makeAsyncIterator()
                guard let pendingID = await iterator.next() else { throw Failure.unexpectedState }
                let finalEvents = try await store.cliAudit(session)
                guard finalEvents.first?.id == pendingID, finalEvents.first?.result == .unfinished
                else { throw Failure.unexpectedState }
                report(Data(SHA256.hash(data: try encoder.encode(finalEvents) + encoder.encode(ssh))).base64EncodedString())
                restarting = true
                return
            default: throw Failure.unexpectedState
            }
        }
    }

    /// Run the normal workspace and signed sockets. Keep the test panels off the user's desktop.
    @MainActor
    private static func exercisePanels(_ root: URL, _ store: VaultStore, _ session: Session, password: String) async throws {
        _ = NSApplication.shared
        let board = NSPasteboard.withUniqueName()
        var shown = [NSPanel]()
        let presenter = CLIApprovalPresenter { panel in
            panel.alphaValue = 0
            panel.ignoresMouseEvents = true
            panel.orderFront(nil)
            panel.contentView?.layoutSubtreeIfNeeded()
            shown.append(panel)
        }
        let model = VaultWorkspace(clipboard: board, distributed: NotificationCenter(),
                                   workspace: NotificationCenter(), cliPresenter: presenter)
        defer {
            model.stopSockets()
            model.lock()
            board.releaseGlobally()
        }
        model.store = store
        model.boxes = [session.box]
        model.selected = session.box
        model.session = session
        model.heads = try await store.heads(session)
        model.ready = true
        model.startSockets(directory: root)
        guard model.sockets != nil else { throw Failure.unexpectedState }
        report(root.path)

        func waitUntil(_ ready: () -> Bool) async throws {
            let limit = ContinuousClock.now + .seconds(12)
            while !ready() {
                guard ContinuousClock.now < limit else { throw Failure.unexpectedState }
                try await Task.sleep(for: .milliseconds(10))
            }
        }
        var previous: CLIPrompt?
        func nextPrompt() async throws -> (CLIPrompt, NSPanel) {
            try await waitUntil { model.cliPrompt != nil }
            guard let prompt = model.cliPrompt, model.pendingApprovalCount == 1,
                  let deadline = model.approvalDeadlines[prompt.id], shown.count == 1,
                  let panel = shown.first, panel.isVisible, panel.contentViewController != nil,
                  panel.frame.width > 0, panel.title == L("MCP 请求")
            else { throw Failure.unexpectedState }
            model.showApprovalInbox()
            if let previous { model.answerCLI(previous, .deny) }
            guard shown.count == 2, shown.last === panel, model.cliPrompt?.id == prompt.id,
                  model.approvalDeadlines[prompt.id] == deadline else { throw Failure.unexpectedState }
            shown.removeAll()
            previous = prompt
            return (prompt, panel)
        }

        var ids = Set<UUID>()
        for source in ["mcp_pair", "mcp_ssh"] {
            for cancel in [true, false] {
                let (prompt, panel) = try await nextPrompt()
                guard case .approve(let request) = prompt, request.source == source,
                      request.box == session.box, ids.insert(prompt.eventID).inserted
                else { throw Failure.unexpectedState }
                if cancel {
                    report("awaiting-cancel")
                    try await waitUntil { model.cliPrompt?.id != prompt.id }
                } else if source == "mcp_pair", request.project?.keys == ["fixture"], request.project?.services == [] {
                    model.answerCLI(prompt, .pairStatus)
                } else if source == "mcp_ssh", request.sshKey == "fixture", request.argv.first == "/usr/bin/ssh",
                          request.argv.suffix(4) == ["-G", "-F", "/dev/null", "fixture.invalid"] {
                    model.answerCLI(prompt, .once)
                } else { throw Failure.unexpectedState }
                guard !panel.isVisible, panel.contentViewController == nil,
                      model.approvalDeadlines[prompt.id] == nil,
                      model.pendingApprovalCount == (model.cliPrompt == nil ? 0 : 1)
                else { throw Failure.unexpectedState }
                if cancel { report("cancelled") }
            }
        }
        var commands = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
        guard try await commands.next() == "check-mcp" else { throw Failure.unexpectedState }
        try await verifyMCP(store, session)
        let activity = await ActivitySnapshot.read(store, session: session)
        guard Set(activity.records.filter { $0.source == .mcp && $0.trace?.decision != .scope }.map(\.eventID)) == ids
        else { throw Failure.unexpectedState }
        // Keep the client alive. A new pairing after lock must span a separate unlock card.
        let original = try await store.mcpStatus(session).connections.first?.id
        model.lock()
        guard model.session == nil, model.heads.isEmpty, let original else { throw Failure.unexpectedState }
        report("locked")
        let (unlock, unlockPanel) = try await nextPrompt()
        guard case .unlock(let request, _) = unlock, request.vault == session.box.name,
              request.source == "mcp_pair", !ids.contains(unlock.eventID) else { throw Failure.unexpectedState }
        model.submitCLIUnlock(unlock, password: password, allowMacPassword: false)
        try await waitUntil { model.cliPrompt?.id != unlock.id }
        let (pair, pairPanel) = try await nextPrompt()
        guard case .approve(let approval) = pair, approval.source == "mcp_pair",
              approval.project?.keys == ["fixture"], approval.project?.services == [],
              pair.eventID == unlock.eventID, pair.id != unlock.id, unlockPanel !== pairPanel,
              !unlockPanel.isVisible, unlockPanel.contentViewController == nil,
              model.approvalDeadlines[unlock.id] == nil,
              let fresh = model.session, fresh != session, fresh.box == session.box,
              try await store.activeGrants(fresh).isEmpty, try await store.mcpStatus(fresh).connections.isEmpty
        else { throw Failure.unexpectedState }
        model.answerCLI(pair, .pairStatus)
        guard try await commands.next() == "check-reconnect", !pairPanel.isVisible,
              pairPanel.contentViewController == nil, model.pendingApprovalCount == 0 else { throw Failure.unexpectedState }
        let restored = await ActivitySnapshot.read(store, session: fresh)
        let connections = try await store.mcpStatus(fresh).connections
        let related = restored.records.filter { $0.eventID == pair.eventID }
        guard connections.count == 1, connections[0].id != original, related.count == 1,
              restored.links(for: related[0]).connection == connections[0].id,
              ids.isSubset(of: Set(restored.records.map(\.eventID))),
              restored.records.filter({ $0.trace?.connectionID == original }).allSatisfy({ restored.links(for: $0).connection == nil })
        else { throw Failure.unexpectedState }
        report("verified")
    }

    private static func verifyMCP(_ store: VaultStore, _ session: Session) async throws {
        let pairs = try await store.mcpStatus(session).connections
        let events = try await store.cliAudit(session)
        let attempts = events.filter { $0.source == "mcp_pair" }
        let operations = events.filter { $0.source == "mcp_ssh" }
        guard pairs.count == 1,
              attempts.count == 2, attempts.first?.trace?.connectionID == pairs[0].id,
              attempts.last?.result == .cancelled, attempts.last?.trace?.connectionID == nil,
              operations.map(\.result) == [.released, .cancelled],
              operations.allSatisfy({ $0.trace?.connectionID == pairs[0].id }),
              !String(decoding: try JSONEncoder().encode(events), as: UTF8.self).contains("mock-")
        else { throw Failure.unexpectedState }
    }

    private static func verifyReconnection(_ root: URL, _ reopened: VaultStore, _ fresh: Session,
                                           previous: UUID, digest: String) async throws {
        let policy = Decisions()
        await policy.revoke()
        await policy.waitForDenial()
        let sockets = try listen(root, reopened, fresh, policy)
        defer {
            sockets.stop()
            try? FileManager.default.removeItem(at: root)
        }
        report(digest)
        var commands = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
        guard try await commands.next() == "deny" else { throw Failure.unexpectedState }
        policy.answer.continuation.yield(false)
        guard try await commands.next() == "retry", await policy.prompts == 1,
              try await reopened.mcpStatus(fresh).connections.isEmpty,
              let refusal = try await reopened.cliAudit(fresh).first,
              refusal.source == "mcp_pair", refusal.result == .denied,
              refusal.trace?.connectionID == nil else { throw Failure.unexpectedState }
        await policy.permitOnePair()
        report("retry")
        guard try await commands.next() == "verify" else { throw Failure.unexpectedState }
        let pairs = try await reopened.mcpStatus(fresh).connections
        let recent = try await reopened.cliAudit(fresh).prefix(2)
        guard pairs.count == 1, pairs[0].id != previous, await policy.prompts == 2,
              recent.map(\.source) == ["mcp_describe", "mcp_pair"],
              recent.allSatisfy({ $0.trace?.connectionID == pairs[0].id }),
              try await reopened.activeGrants(fresh).isEmpty else { throw Failure.unexpectedState }
        report("verified")
        await reopened.lockAll()
    }

    private static func verifyHTTP(_ store: VaultStore, _ session: Session, _ policy: Decisions) async throws {
        let events = try await store.cliAudit(session)
        let pairs = try await store.mcpStatus(session).connections
        let grants = try await store.activeGrants(session)
        // Each connection pairs and lists once. Six requests and one revocation complete the audit.
        guard await policy.checkHTTPCounts(pairs: 2, prompts: 4, sends: 5), pairs.count == 2, grants.count == 2,
              events.count == 2 * pairs.count + 6 + 1,
              Set(events.map(\.id)).count == events.count,
              !String(decoding: try JSONEncoder().encode(events), as: UTF8.self).contains("mock-http-marker")
        else { throw Failure.unexpectedState }

        for pair in pairs {
            let linked = events.reversed().filter { $0.trace?.connectionID == pair.id }
            guard linked.filter({ $0.source == "mcp_pair" }).count == 1,
                  linked.filter({ $0.source == "mcp_describe" }).count == 1,
                  let active = grants.first(where: { $0.connection == pair })
            else { throw Failure.unexpectedState }

            let calls = linked.filter { $0.source == "mcp_http" }
            let sent = calls.filter { $0.result == .released }
            let revoked = linked.filter { $0.source == "mcp_revoke" }
            guard calls.allSatisfy({ $0.item == active.item && $0.trace?.returnsOutput == pair.returnsOutput }),
                  sent.allSatisfy({ $0.trace?.httpStatus == 200 }),
                  sent.count >= 2, sent[0].trace?.decision == .approved, sent[0].trace?.grantID == sent[0].id,
                  sent[1].trace?.decision == .sessionReuse, sent[1].trace?.grantID == sent[0].id
            else { throw Failure.unexpectedState }

            if pair.returnsOutput {
                guard calls.count == 2, revoked.isEmpty, active.id == sent[0].id,
                      active.remainingReads == AgentPolicy.readLimit - 2 else { throw Failure.unexpectedState }
            } else {
                guard calls.count == 4, calls.first?.result == .cancelled, calls.first?.trace?.grantID == nil,
                      calls.first?.trace?.httpStatus == nil, revoked.count == 1, revoked[0].result == .revoked,
                      revoked[0].item == active.item, revoked[0].trace?.grantID == sent[0].id,
                      sent.count == 3, sent[2].trace?.decision == .approved, sent[2].trace?.grantID == active.id,
                      active.id == sent[2].id, active.id != sent[0].id,
                      active.remainingReads == AgentPolicy.readLimit - 1 else { throw Failure.unexpectedState }
            }
        }
    }

    private static func verifyTransferRevocation(_ store: VaultStore, _ session: Session, _ policy: Decisions) async throws {
        let recent = try await store.cliAudit(session).prefix(3)
        let grants = try await store.activeGrants(session)
        let pairs = try await store.mcpStatus(session).connections
        guard await policy.checkHTTPCounts(pairs: 2, prompts: 5, sends: 7),
              pairs.count == 2, grants.count == 2, let pair = pairs.first(where: { $0.returnsOutput }),
              let grant = grants.first(where: { $0.connectionID == pair.id }),
              recent.allSatisfy({ $0.trace?.connectionID == pair.id }),
              let retry = recent.first, retry.id == grant.id, retry.result == .released,
              retry.trace?.decision == .approved, retry.trace?.grantID == grant.id,
              let cancelled = recent.first(where: { $0.source == "mcp_http" && $0.result == .cancelled }),
              cancelled.trace?.decision == .sessionReuse, cancelled.trace?.httpStatus == nil,
              let prior = cancelled.trace?.grantID, prior != grant.id,
              recent.contains(where: { $0.result == .revoked && $0.trace?.grantID == prior })
        else { throw Failure.unexpectedState }
    }

    private static func verifyHTTPRestart(_ root: URL, _ store: VaultStore, _ session: Session,
                                          history: [CLIAuditEvent], digest: String) async throws {
        let policy = Decisions(cancelFirstHTTP: false)
        let sockets = try listen(root, store, session, policy)
        defer { sockets.stop() }
        report(digest)
        var commands = FileHandle.standardInput.bytes.lines.makeAsyncIterator()
        guard try await commands.next() == "verify",
              await policy.checkHTTPCounts(pairs: 1, prompts: 1, sends: 2) else { throw Failure.unexpectedState }
        let connections = try await store.mcpStatus(session).connections
        let grants = try await store.activeGrants(session)
        let activity = await ActivitySnapshot.read(store, session: session)
        let previous = Set(history.map(\.id))
        let current = activity.records.filter { !previous.contains($0.eventID) }
        guard connections.count == 1, let pair = connections.first, !pair.returnsOutput,
              grants.count == 1, let grant = grants.first, grant.connectionID == pair.id,
              grant.remainingReads == AgentPolicy.readLimit - 2,
              activity.records.count == previous.count + 3, current.count == 3,
              current.allSatisfy({ activity.links(for: $0).connection == pair.id }),
              let approved = current.first(where: { $0.eventID == grant.id }),
              approved.trace?.decision == .approved, activity.links(for: approved).grant == grant.id,
              let reuse = current.first(where: { $0.trace?.decision == .sessionReuse }),
              activity.links(for: reuse).original?.id == grant.id, activity.links(for: reuse).grant == grant.id
        else { throw Failure.unexpectedState }
        for row in activity.records where previous.contains(row.eventID) {
            let links = activity.links(for: row)
            guard links.grant == nil, links.connection == nil else { throw Failure.unexpectedState }
        }
        report("verified")
    }

    private static func listen(_ root: URL, _ store: VaultStore, _ session: Session,
                               _ policy: Decisions) throws -> DeveloperSockets {
        let transport = HTTPTransport(resolve: { _ in ["93.184.216.34"] }, send: { request, _ in
            guard let url = request.url, url.absoluteString == "https://api.example.com/items",
                  request.httpMethod == "GET", let auth = request.value(forHTTPHeaderField: "Authorization"),
                  auth == "Bearer mock-http-marker",
                  let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil,
                      headerFields: ["Content-Type": "text/plain", "Set-Cookie": auth])
            else { throw Failure.unexpectedState }
            // Deliberately return the upstream response even when the grant was revoked during the send.
            try await policy.sentHTTP()
            return (response, Data("echo \(auth) and mock-http-marker".utf8), false)
        })
        return try DeveloperSockets(directory: root, trustedCLIHashes: BundledCLIIdentity.cdHashes, store: store,
            sshReply: { packet, peer in try await store.agentReply(packet, session: session, peer: peer.identifier, selection: peer.selection) },
            cli: CLIHost(session: { session }, unlock: { _ in throw VaultError.locked },
                         approve: { request in try await policy.approve(request) }), httpTransport: transport)
    }
}
#endif
