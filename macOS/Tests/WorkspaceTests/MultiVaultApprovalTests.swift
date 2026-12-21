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
            let project = MCPProject(directoryID: box.id.uuidString, services: [], keys: ["mock-key"])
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
        model.answerCLI(first, .pairStatus)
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
        model.answerCLI(second, .pairStatus)
        do { _ = try await local.value; XCTFail("Expired request was approved") }
        catch CLIError.timedOut {}
        XCTAssertTrue(model.approvalGroups.isEmpty)
        XCTAssertTrue(model.approvalDeadlines.isEmpty)
        XCTAssertEqual(shown.count, 2)
    }
}
