import AppKit
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MultiVaultApprovalTests: XCTestCase {
    func testInterleavedPairingPreservesTargetDeadlineAndFocus() async throws {
        _ = NSApplication.shared
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let preferences = try XCTUnwrap(UserDefaults(suiteName: root.lastPathComponent))
        let clipboard = NSPasteboard.withUniqueName()
        var shown: [NSPanel] = []
        let model = VaultWorkspace(clipboard: clipboard, distributed: NotificationCenter(), workspace: NotificationCenter(),
                                   cliPresenter: CLIApprovalPresenter { shown.append($0) })
        defer {
            model.stopSockets()
            model.lock()
            clipboard.releaseGlobally()
            preferences.removePersistentDomain(forName: root.lastPathComponent)
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root.appendingPathComponent("store"), directoryKey: .init(size: .bits256))
        let a = try await store.createAndUnlock(name: "Mock A", password: "Mock approvals phrase")
        let b = try await store.createAndUnlock(name: "Mock B", password: "Mock approvals phrase")
        preferences.set(true, forKey: "MultiVault.Sample.KeepUnlocked")
        model.enableMultiVaultTesting(defaults: preferences)
        model.store = store
        model.ready = true
        model.boxes = [a.box, b.box]
        model.selected = a.box
        model.session = a
        XCTAssertTrue(model.retainBackgroundSession(b))
        model.startSockets(directory: root.appendingPathComponent("agent"))
        let host = try XCTUnwrap(model.sockets?.cli)
        let detail = model.detailID
        let activity = model.lastActivity
        func connect(_ box: Box) -> Task<MCPPairing, Error> {
            let project = MCPProject(directoryID: box.id.uuidString, keys: ["mock-key"])
            let lease = RunRequest(vault: box.name, cwd: "/private/tmp/" + box.name, op: "lease", source: "mcp",
                                   lease: UUID().uuidString, project: project)
            return Task { try await store.pairMCP(lease, pid: 42, host: host) }
        }
        func pending(_ box: Box) async throws -> CLIPrompt {
            let limit = ContinuousClock.now + .seconds(5)
            while ContinuousClock.now < limit {
                if let prompt = model.cliPrompts.first(where: { $0.targetBox == box }) { return prompt }
                try await Task.sleep(for: .milliseconds(10))
            }
            throw CLIError.timedOut
        }
        let other = connect(b.box)
        defer { other.cancel() }
        let first = try await pending(b.box)
        let ids = model.approvalIDs
        let deadline = try XCTUnwrap(model.approvalDeadlines[first.id])
        model.showApprovalInbox(matching: ids)
        let panel = try XCTUnwrap(shown.first)
        XCTAssertTrue(panel is ApprovalPanel)
        let local = connect(a.box)
        defer { local.cancel() }
        let second = try await pending(a.box)
        XCTAssertEqual(model.approvalGroups.map(\.id), [b.box.id, a.box.id])
        XCTAssertEqual(model.approvalLink(second.id)?.box, a.box.id)
        XCTAssertEqual(model.approvalLink(first.id)?.box, b.box.id)
        model.focusCLI(second)
        XCTAssertEqual(model.cliPresentedID, first.id)
        XCTAssertEqual(shown.count, 1)
        model.focusCLI(first)
        XCTAssertTrue(panel === shown.last)
        XCTAssertEqual(model.approvalDeadlines[first.id], deadline)
        model.answerCLI(first, .pair)
        model.answerCLI(first, .deny)
        let pair = try await other.value
        XCTAssertEqual(pair.session, b)
        XCTAssertEqual(model.session, a)
        XCTAssertEqual(model.detailID, detail)
        XCTAssertEqual(model.lastActivity, activity)
        XCTAssertNil(model.cliPresentedID)
        model.showApprovalInbox(matching: ids)
        XCTAssertEqual(shown.count, 2)
        model.focusCLI(second, at: try XCTUnwrap(model.approvalDeadlines[second.id]))
        model.answerCLI(second, .pair)
        do { _ = try await local.value; XCTFail("Expired request was approved") }
        catch CLIError.timedOut {}
        XCTAssertTrue(model.approvalGroups.isEmpty)
        XCTAssertTrue(model.approvalDeadlines.isEmpty)
        XCTAssertEqual(shown.count, 2)
    }

    func testApprovalPanelsSizePendingCLIRequestsWithoutCrashing() async throws {
        _ = NSApplication.shared
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        let clipboard = NSPasteboard.withUniqueName()
        var shown: [NSPanel] = []
        let presenter = CLIApprovalPresenter { shown.append($0) }
        let model = VaultWorkspace(clipboard: clipboard, distributed: NotificationCenter(), workspace: NotificationCenter(),
                                   cliPresenter: presenter)
        defer {
            presenter.hide()
            model.stopSockets()
            model.lock()
            clipboard.releaseGlobally()
            try? FileManager.default.removeItem(at: root)
        }
        let store = try VaultStore(directory: root.appendingPathComponent("store"), directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock Box", password: "Mock approvals phrase")
        let environment = Entry(kind: .environment, title: "Mock Vars", secret: "MOCK_TOKEN=mock-value")
        try await store.save(environment, item: UUID(), parents: [], session: session)
        model.store = store
        model.ready = true
        model.boxes = [session.box]
        model.selected = session.box
        model.session = session
        model.startSockets(directory: root.appendingPathComponent("agent"))
        let host = try XCTUnwrap(model.sockets?.cli)

        let runRequest = RunRequest(vault: session.box.name, set: environment.title,
                                    argv: ["/usr/bin/env", "MOCK_TOKEN"], cwd: "/tmp/mock-project",
                                    directoryID: String(repeating: "a", count: 32))
        let pendingRun = Task { try await store.prepareCLIRelease(runRequest, host: host) }
        defer { pendingRun.cancel() }

        let limit = ContinuousClock.now + .seconds(5)
        var livePrompt: CLIPrompt?
        while ContinuousClock.now < limit {
            if let prompt = model.cliPrompts.first(where: { $0.targetBox == session.box }) {
                livePrompt = prompt
                break
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        let prompt = try XCTUnwrap(livePrompt)
        XCTAssertEqual(model.approvalGroups.map(\.id), [session.box.id])
        XCTAssertNotNil(model.approvalDeadlines[prompt.id])

        let compactInbox = ApprovalPanel.make(
            rootView: ApprovalInbox(model: model, expanded: false)
                .disclosureGroupStyle(ClickableDisclosureGroupStyle()),
            styleMask: [.borderless, .nonactivatingPanel]
        )
        defer { compactInbox.orderOut(nil); compactInbox.contentViewController = nil }
        XCTAssertNotNil(compactInbox.contentViewController)
        XCTAssertGreaterThanOrEqual(compactInbox.contentLayoutRect.width, 330)
        XCTAssertGreaterThan(compactInbox.contentLayoutRect.height, 40)

        let expandedInbox = ApprovalPanel.make(
            rootView: ApprovalInbox(model: model, expanded: true)
                .disclosureGroupStyle(ClickableDisclosureGroupStyle()),
            styleMask: [.titled, .closable]
        )
        defer { expandedInbox.orderOut(nil); expandedInbox.contentViewController = nil }
        XCTAssertGreaterThanOrEqual(expandedInbox.contentLayoutRect.width, 450)
        XCTAssertGreaterThan(expandedInbox.contentLayoutRect.height, 100)

        let inbox = ApprovalInboxPresenter()
        defer { inbox.hide() }
        inbox.show(model: model, expanded: false)
        inbox.show(model: model, expanded: true)
        presenter.show(model: model, prompt: prompt)

        let panel = try XCTUnwrap(shown.first)
        XCTAssertTrue(panel is ApprovalPanel)
        XCTAssertGreaterThanOrEqual(panel.contentLayoutRect.width, 500)
        XCTAssertGreaterThan(panel.contentLayoutRect.height, 200)

        model.answerCLI(prompt, .deny)
        do { _ = try await pendingRun.value; XCTFail("Denied request was approved") }
        catch {}
    }
}
