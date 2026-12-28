import CryptoKit
import os
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class SensitiveDetailTests: XCTestCase {
    func testSSHPrivateKeyCopyDropsBackgroundApprovalAndAllowsRetry() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let started = expectation(description: "Mock authentication began")
        let gate = AsyncStream<Void>.makeStream()
        defer { gate.continuation.finish() }
        let key = OSAllocatedUnfairLock(initialState: SymmetricKey(size: .bits256))
        let pending = OSAllocatedUnfairLock(initialState: true)
        let device = DeviceUnlockOperations(evaluate: { _, _, _ in true }, unwrap: { _, _, _, _ in
            let first = pending.withLock { value in
                defer { value = false }
                return value
            }
            if first {
                started.fulfill()
                for await _ in gate.stream { break }
            }
            return key.withLock { $0 }
        })
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256), deviceUnlock: device)
        let password = "Mock detail passphrase"
        let session = try await store.createAndUnlock(name: "Mock", password: password)
        let material = try await store.key(session)
        key.withLock { $0 = material }
        try await store.saveDeviceEnvelope(DeviceEnvelope(version: 1, boxID: session.box.id, protectedKey: Data(),
            peer: Data(), wrapped: Data()), for: session.box)
        let item = UUID()
        let entry = try Entry(kind: .ssh, title: "Mock", secret: SSHIdentity.generate(.ed25519))
        try await store.save(entry, item: item, parents: [], session: session)
        let model = makeWorkspace(clipboard: board)
        defer { model.lock() }
        model.store = store
        model.selected = session.box
        model.session = session
        model.heads = try await store.heads(session)
        model.itemID = item
        let revision = try XCTUnwrap(model.heads.first)
        var access = DetailAccess()
        let binding = Binding(get: { access }, set: { access = $0 })
        func settle() async throws {
            let deadline = SuspendingClock.now + .seconds(5)
            while model.busy && SuspendingClock.now < deadline { try await Task.sleep(for: .milliseconds(20)) }
            XCTAssertFalse(model.busy)
            XCTAssertNil(model.error)
        }
        access.transition(to: .active)
        XCTAssertTrue(board.setString("mock-existing", forType: .string))
        let change = board.changeCount
        binding.requestSSHPrivateKey(revision, session: session, model: model, copy: true)
        await fulfillment(of: [started], timeout: 3)
        access.transition(to: .background)
        access.transition(to: .active)
        gate.continuation.finish()
        try await settle()
        XCTAssertEqual(board.changeCount, change)
        XCTAssertNil(model.clipboardChange)
        binding.requestSSHPrivateKey(revision, session: session, model: model, copy: false)
        try await settle()
        XCTAssertTrue(access.visible())
        XCTAssertTrue(access.privateKey != nil)
        access.transition(to: .inactive)
        access.transition(to: .active)
        XCTAssertTrue(access.privateKey == nil)
        XCTAssertEqual(board.changeCount, change)
        binding.requestSSHPrivateKey(revision, session: session, model: model, copy: true)
        try await settle()
        let copied = try XCTUnwrap(board.string(forType: .string))
        XCTAssertTrue(try SSHIdentity(copied).publicBlob == SSHIdentity(entry.secret).publicBlob)
        model.itemID = nil
        XCTAssertNil(board.string(forType: .string))
        XCTAssertEqual(model.clipboardSeconds, 0)
        model.itemID = item
        binding.requestSSHPrivateKey(revision, session: session, model: model, copy: true)
        try await settle()
        XCTAssertNotNil(board.string(forType: .string))
        model.lock()
        XCTAssertTrue(board.string(forType: .string) == nil)
    }

    func testDetailExpirySurvivesWindowResize() async throws {
        _ = NSApplication.shared
        var access = DetailAccess()
        access.transition(to: .active)
        // Start near the end of the normal 20-second window and let the real timer fire.
        access.show(privateKey: "mock", at: .now - .seconds(19))
        let expiry = try XCTUnwrap(access.window)
        let expired = expectation(description: "Preview expired")
        let host = NSHostingView(rootView: Color.clear.onRevealExpiry(expiry) { deadline in
            guard access.window == deadline else { return }
            access.hide()
            expired.fulfill()
        })
        let window = NSWindow(contentRect: .init(x: 0, y: 0, width: 760, height: 600),
                              styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.contentView = host
        window.alphaValue = 0
        window.ignoresMouseEvents = true
        window.orderFront(nil)
        defer { window.orderOut(nil); window.contentView = nil }
        window.layoutIfNeeded()
        window.setContentSize(.init(width: 460, height: 480))
        window.layoutIfNeeded()
        await fulfillment(of: [expired], timeout: 4)
        XCTAssertNil(access.window)
        XCTAssertTrue(access.privateKey == nil)
    }
}
