import AppKit
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

extension XCTestCase {
    // Host sleep and screen lock must not race mock sessions or touch the user's pasteboard.
    @MainActor
    func makeWorkspace(clipboard: NSPasteboard? = nil,
                       distributed: NotificationCenter = NotificationCenter(),
                       workspace: NotificationCenter = NotificationCenter()) -> VaultWorkspace {
        let board = clipboard ?? .withUniqueName()
        if clipboard == nil {
            addTeardownBlock { @MainActor in board.releaseGlobally() }
        }
        return VaultWorkspace(clipboard: board, distributed: distributed, workspace: workspace)
    }
}

@MainActor
final class DesktopSessionTests: XCTestCase {
    func testDesktopInterruptionsLockAndRevokeSessionsWithoutUnlockingOnReturn() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let distributed = NotificationCenter()
        let workspace = NotificationCenter()
        let model = makeWorkspace(distributed: distributed, workspace: workspace)
        model.store = store
        let password = "Mock desktop passphrase"
        let events: [(NotificationCenter, Notification.Name, Notification.Name)] = [
            (distributed, .init("com.apple.screenIsLocked"), .init("com.apple.screenIsUnlocked")),
            (workspace, NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification),
            (workspace, NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.sessionDidBecomeActiveNotification)
        ]
        for (center, interruption, resume) in events {
            let session = try await store.createAndUnlock(name: UUID().uuidString, password: password)
            model.selected = session.box
            model.session = session
            XCTAssertTrue(model.copySecret("mock", session: session))
            center.post(name: interruption, object: nil)
            center.post(name: resume, object: nil)
            await withCheckedContinuation { done in DispatchQueue.main.async { done.resume() } }
            XCTAssertNil(model.session, interruption.rawValue)
            XCTAssertNil(model.clipboardChange)
            let deadline = SuspendingClock.now + .seconds(3)
            while (try? await store.heads(session)) != nil && SuspendingClock.now < deadline {
                try await Task.sleep(for: .milliseconds(10))
            }
            do {
                _ = try await store.heads(session)
                XCTFail("Desktop interruption left a usable session")
            } catch VaultError.locked {}
        }
    }
}
