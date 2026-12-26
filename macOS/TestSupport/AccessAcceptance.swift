#if os(macOS) && DEBUG && ZV_ACCESS_ACCEPTANCE
import AppKit
import SwiftUI
import CryptoKit
import Foundation
@testable import VaultCore

// Separate entry point for scripts/test-signed-access.py. Never load application data,
// accept a vault path, or install the mock decision handler in a normal app.
@main
enum AccessAcceptance {
    enum Failure: Error { case unexpectedState, paletteFocus, paletteKey, paletteInsertion, paletteRemoval, paletteReselection }

    static let pipeScope = ["--clean-env", "--file-var KEY_FILE=PIPE_KEY"]
    static let mixedScope = pipeScope + ["--map DIRECT=TARGET"]

    private actor Decisions {
        private var revoked = false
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

        private var grantedCommand = false
        private var outputRequests = 0

        func approve(_ request: CLIApprovalRequest) async throws -> CLIApprovalDecision {
            if !request.argv.isEmpty {
                guard let preview = request.requestPreview, !preview.contains("\u{202E}"),
                      try JSONDecoder().decode([String].self, from: Data(preview.utf8)) == request.argv
                else { throw Failure.unexpectedState }
            }
            if request.source == "mcp_run", request.connection?.project.clean == true,
               request.variables == ["--clean-env", "SAMPLE"], request.overriddenVariables.isEmpty,
               request.set == "demo", request.argv.first == "/bin/sh" { return .once }
            if !revoked, request.source == "mcp_run", request.overriddenVariables == ["SAMPLE"] {
                if request.selectedSets == ["demo": ["SAMPLE"], "mixed": ["DIRECT"]],
                   request.argv.first == "/bin/sh", !request.allowsSession {
                    if request.argv.last?.contains("printf") == true {
                        outputRequests += 1
                        return outputRequests == 1 ? .once : .onceOutput
                    }
                    return .once
                }
                if request.set == "demo", request.sshKey == "fixture", request.keyFingerprint != nil,
                   request.argv.first == "/usr/bin/git" { return .once }
                if request.set == "demo", request.argv == ["/usr/bin/true"], request.allowsSession, !grantedCommand {
                    grantedCommand = true
                    return .session
                }
            }
            if !revoked, request.source == "mcp_run", request.set == "demo",
               request.variables == ["SAMPLE"], request.overriddenVariables == ["SAMPLE"],
               ["/bin/sh", "/usr/bin/awk"].contains(request.argv.first ?? "") {
                return .once
            }
            if request.source == "mcp_pair", request.project?.keys == ["fixture"] {
                prompts += 1
                switch nextPair {
                case .normal: return revoked ? .deny : .once
                case .permitOnce:
                    nextPair = .normal
                    return .once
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

    #if ZV_WINDOW_REVIEW
    // A visible SwiftUI window needs AppKit's event loop on the main thread.
    @MainActor
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        let delegate = ReviewDelegate()
        app.delegate = delegate
        Task {
            do {
                try await runFixture()
                exit(EXIT_SUCCESS)
            } catch {
                FileHandle.standardError.write(Data("Signed review failed: \(type(of: error))\n".utf8))
                exit(EXIT_FAILURE)
            }
        }
        withExtendedLifetime(delegate) { app.run() }
    }
    #else
    static func main() async throws {
        try await runFixture()
    }
    #endif

    private static func runFixture() async throws {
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
        if arguments == ["--resume"] {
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
        if arguments == ["--palette"] {
            try await exercisePalette(store, session)
            report("palette-verified")
            return
        }
        try await testDevice.install(store.key(session))
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        // Keep the explicit selection prompt for cancellation and refusal exercises.
        var fixtureKey = try Entry(kind: .ssh, title: "fixture", secret: SSHIdentity.generate(.ed25519))
        fixtureKey.tags = ["high-risk"]
        try await store.save(fixtureKey, item: UUID(), parents: [], session: session)
        try await store.save(Entry(kind: .environment, title: "demo", secret: "SAMPLE=mock-delivery-marker"),
                             item: UUID(), parents: [], session: session)
        try await store.save(Entry(kind: .environment, title: "mixed",
                                   secret: "DIRECT=mock-delivery-marker\nPIPE_KEY=mock-pipe-marker\nUNSELECTED=mock-unused-marker"),
                             item: UUID(), parents: [], session: session)
        if arguments == ["--panels"] || arguments == ["--panels", "--system-sleep"] {
            try await exercisePanels(root, store, session, password: password, liveSleep: arguments.contains("--system-sleep"))
            return
        }
        let policy = Decisions()
        let sockets = try listen(root, store, session, policy)
        defer { sockets.stop() }
        report(root.path)
        for try await command in FileHandle.standardInput.bytes.lines {
            switch command {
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
            case "revoke-command":
                let grants = try await store.activeGrants(session).filter { $0.connection != nil }
                guard grants.count == 1, let grant = grants.first,
                      let event = try await store.cliAudit(session).first, event.trace?.decision == .sessionReuse,
                      event.trace?.grantID == grant.id else { throw Failure.unexpectedState }
                try await store.revokeGrant(grant.id, session: session)
                report("command-revoked")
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
                      events.filter({ $0.result == .revoked }).count == 3,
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

    // Exercise the production palette without activating the application or posting system input.
    @MainActor
    private static func exercisePalette(_ store: VaultStore, _ session: Session) async throws {
        _ = NSApplication.shared
        let board = NSPasteboard.withUniqueName()
        let model = VaultWorkspace(clipboard: board, distributed: NotificationCenter(), workspace: NotificationCenter())
        defer { model.lock(); board.releaseGlobally() }
        model.store = store
        model.session = session
        let rows = (0..<4).map { index in
            Revision(id: UUID(), item: UUID(), parents: [],
                     value: Entry(kind: .secret, title: "Mock \(index)", secret: "mock"))
        }
        // Submitting a valid choice dismisses the palette. Start each scenario with a fresh window.
        for removeSelection in [false, true] {
            model.heads = Array(rows.dropFirst())
            var selected = [VaultCommandPalette.Action]()
            let palette = VaultCommandPalette(model: model, session: session) { choice in
                if choice.isCurrent(in: model) { selected.append(choice.action) }
            }
            let host = NSHostingView(rootView: palette.environment(\.scenePhase, .active))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 480, height: 420),
                                  styleMask: .borderless, backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.alphaValue = 0
            window.ignoresMouseEvents = true
            window.contentView = host
            defer { window.orderOut(nil); window.contentView = nil }
            window.orderFront(nil)
            func render() async throws {
                host.layoutSubtreeIfNeeded()
                try await Task.sleep(for: .milliseconds(80))
            }
            func search(in view: NSView) -> NSTextField? {
                if let field = view as? NSTextField, field.isEditable { return field }
                for child in view.subviews {
                    if let field = search(in: child) { return field }
                }
                return nil
            }
            try await render()
            guard let field = search(in: host), window.makeFirstResponder(field),
                  let editor = window.firstResponder as? NSTextView else { throw Failure.paletteFocus }
            func down() async throws {
                let key = String(KeyEquivalent.downArrow.character)
                guard let event = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [.function, .numericPad],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
                    characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: 125)
                else { throw Failure.paletteKey }
                window.sendEvent(event)
                try await render()
            }
            func submit() async throws {
                editor.doCommand(by: #selector(NSResponder.insertNewline(_:)))
                try await render()
            }
            editor.insertText("Mock", replacementRange: NSRange(location: 0, length: 0))
            try await render()
            try await down()
            model.heads = rows
            try await render()
            if removeSelection {
                model.heads = rows.filter { $0.item != rows[2].item }
                try await render()
                try await submit()
                model.heads = rows
                try await render()
                try await submit()
                guard selected.isEmpty else { throw Failure.paletteRemoval }
                try await down()
                try await submit()
                guard selected == [.entry(rows[0].item)] else { throw Failure.paletteReselection }
            } else {
                try await submit()
                guard selected == [.entry(rows[2].item)] else { throw Failure.paletteInsertion }
            }
        }
    }

    /// Run the normal workspace and signed sockets. Keep the test panels off the user's desktop.
    @MainActor
    private static func exercisePanels(_ root: URL, _ store: VaultStore, _ session: Session, password: String, liveSleep: Bool) async throws {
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
        let workspaceEvents = liveSleep ? NSWorkspace.shared.notificationCenter : NotificationCenter()
        let model = VaultWorkspace(clipboard: board, distributed: NotificationCenter(),
                                   workspace: workspaceEvents, cliPresenter: presenter)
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
            // Background clients first appear in the approval inbox.
            if shown.isEmpty { model.showApprovalInbox() }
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
                } else if source == "mcp_pair", request.project?.keys == ["fixture"] {
                    model.answerCLI(prompt, .once)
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
              approval.project?.keys == ["fixture"],
              pair.eventID == unlock.eventID, pair.id != unlock.id, unlockPanel !== pairPanel,
              !unlockPanel.isVisible, unlockPanel.contentViewController == nil,
              model.approvalDeadlines[unlock.id] == nil,
              let fresh = model.session, fresh != session, fresh.box == session.box,
              try await store.activeGrants(fresh).isEmpty, try await store.mcpStatus(fresh).connections.isEmpty
        else { throw Failure.unexpectedState }
        model.answerCLI(pair, .once)
        let reconnect = try await commands.next()
        guard reconnect == "check-reconnect" || reconnect == "check-lifecycle", !pairPanel.isVisible,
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
        guard reconnect == "check-lifecycle" else { return }

        // The interactive mode observes real workspace events and never posts to the
        // system notification center. Normal CI uses a private event source.
        let other = try await store.create(name: "OtherFixture", password: password)
        model.boxes.append(other)
        for sleeping in [true, false] {
            let (grant, grantPanel) = try await nextPrompt()
            guard case .approve(let command) = grant, command.source == "mcp_run",
                  command.argv == ["/usr/bin/true"], command.selectedSets == ["demo": ["SAMPLE"]],
                  command.allowsSession, let before = model.session, let prior = command.connection?.id
            else { throw Failure.unexpectedState }
            model.answerCLI(grant, .session)
            let check = try await commands.next()
            guard check == "check-grant" || check == "review-window", !grantPanel.isVisible,
                  try await store.activeGrants(before).map(\.id) == [grant.eventID],
                  model.copySecret("mock-clipboard", session: before),
                  board.string(forType: .string) == "mock-clipboard" else { throw Failure.unexpectedState }

            if check == "review-window" {
                model.clearClipboard()
                try await reviewWindow(model)
                return
            }
            var interruptedID: UUID?
            if sleeping && liveSleep {
                let events = AsyncStream.makeStream(of: String.self)
                let observers = [NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification].map { name in
                    workspaceEvents.addObserver(forName: name, object: nil, queue: .main) { _ in
                        events.continuation.yield(name.rawValue)
                    }
                }
                defer {
                    for token in observers { workspaceEvents.removeObserver(token) }
                    events.continuation.finish()
                }
                var next = events.stream.makeAsyncIterator()
                report("sleep-ready")
                guard await next.next() == NSWorkspace.willSleepNotification.rawValue,
                      await next.next() == NSWorkspace.didWakeNotification.rawValue else { throw Failure.unexpectedState }
                try await waitUntil { model.session == nil }
            } else {
                report("grant-active")
                let (pending, panel) = try await nextPrompt()
                guard case .approve(let request) = pending, request.source == "mcp_ssh",
                      request.sshKey == "fixture", request.connection?.id == prior else { throw Failure.unexpectedState }
                interruptedID = pending.eventID
                if sleeping {
                    workspaceEvents.post(name: NSWorkspace.willSleepNotification, object: nil)
                } else {
                    model.select(other)
                }
                try await waitUntil { model.session == nil && model.pendingApprovalCount == 0 }
                model.answerCLI(pending, .once)
                guard !panel.isVisible, panel.contentViewController == nil,
                      model.approvalDeadlines[pending.id] == nil else { throw Failure.unexpectedState }
            }
            guard model.heads.isEmpty, model.pendingApprovalCount == 0, board.string(forType: .string) == nil
            else { throw Failure.unexpectedState }
            if sleeping {
                if !liveSleep {
                    report("sleeping")
                    guard try await commands.next() == "wake", model.cliPrompt == nil, shown.isEmpty else {
                        throw Failure.unexpectedState
                    }
                    workspaceEvents.post(name: NSWorkspace.didWakeNotification, object: nil)
                }
            } else {
                guard model.sockets != nil, model.selected == other else { throw Failure.unexpectedState }
                model.unlock(model.unlockSelection, password: password)
                try await waitUntil { !model.busy }
                guard let second = model.session, second.box == other,
                      try await store.mcpStatus(second).connections.isEmpty,
                      try await store.activeGrants(second).isEmpty, try await store.cliAudit(second).isEmpty
                else { throw Failure.unexpectedState }
                model.select(session.box)
            }
            model.unlock(model.unlockSelection, password: password)
            try await waitUntil { !model.busy }
            guard let current = model.session, current.box == session.box, current != before,
                  try await store.activeGrants(current).isEmpty, try await store.mcpStatus(current).connections.isEmpty,
                  let originalGrant = try await store.cliAudit(current).first(where: { $0.id == grant.eventID }),
                  originalGrant.trace?.connectionID == prior, originalGrant.result == .released
            else { throw Failure.unexpectedState }
            if let interruptedID {
                guard let event = try await store.cliAudit(current).first(where: { $0.id == interruptedID }),
                      event.trace?.connectionID == prior, event.result == .cancelled else { throw Failure.unexpectedState }
            }
            guard model.sockets != nil else { throw Failure.unexpectedState }
            report("ready-to-pair")
            let (replacement, newPanel) = try await nextPrompt()
            guard case .approve(let next) = replacement, next.source == "mcp_pair",
                  next.box == session.box, next.project?.keys == ["fixture"], replacement.eventID != interruptedID
            else { throw Failure.unexpectedState }
            model.answerCLI(replacement, .once)
            guard try await commands.next() == "check-pair", !newPanel.isVisible,
                  let active = try await store.mcpStatus(current).connections.first, active.id != prior,
                  model.pendingApprovalCount == 0 else { throw Failure.unexpectedState }
            report("paired")
        }
    }

    @MainActor
    private final class ReviewDelegate: NSObject, NSApplicationDelegate {
        func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
        func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
            sender.keyWindow?.close()
            return .terminateCancel
        }
    }

    /// Keep the signed client alive until the review window closes.
    @MainActor
    private static func reviewWindow(_ model: VaultWorkspace) async throws {
        let app = NSApplication.shared
        let suite = "ZeroVaultAcceptance." + UUID().uuidString
        guard let defaults = UserDefaults(suiteName: suite) else { throw Failure.unexpectedState }
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(AppLanguage.zhHans.rawValue, forKey: AppLanguage.storageKey)
        let view = VaultWindow(model: model, initialDestination: .activity,
                               appearanceStore: defaults, languageStore: defaults,
                               autoFillEnvironmentConfigured: false, autoFillAlgorithms: [])
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 960, height: 720),
                              styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.title = "ZeroVault · mock 验收"
        window.contentView = NSHostingView(rootView: view.environment(\.scenePhase, .active))
        window.center()
        window.makeKeyAndOrderFront(nil)
        app.activate(ignoringOtherApps: true)
        let deadline = ContinuousClock.now + .seconds(480)
        var ready = false
        while window.isVisible && model.session != nil && ContinuousClock.now < deadline {
            if !ready && window.isKeyWindow {
                ready = true
                report("window-visible")
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        window.orderOut(nil)
        window.contentView = nil
        guard ready, ContinuousClock.now < deadline else { throw Failure.unexpectedState }
        report("window-closed")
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

    private static func listen(_ root: URL, _ store: VaultStore, _ session: Session,
                               _ policy: Decisions) throws -> DeveloperSockets {
        return try DeveloperSockets(directory: root, trustedCLIHashes: BundledCLIIdentity.cdHashes, store: store,
            sshReply: { packet, peer in try await store.agentReply(packet, session: session, peer: peer.identifier, selection: peer.selection) },
            cli: CLIHost(session: { session }, unlock: { _ in throw VaultError.locked },
                         approve: { request in try await policy.approve(request) }))
    }
}
#endif
