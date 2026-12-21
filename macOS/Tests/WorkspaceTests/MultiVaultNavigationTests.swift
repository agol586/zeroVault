import AppKit
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MultiVaultNavigationTests: XCTestCase {
    private let password = "Mock multi-vault test password"
    private func fixture() async throws -> (VaultWorkspace, VaultStore, Session, Box, UserDefaults) {
        let id = UUID().uuidString
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(id)
        let preferences = try XCTUnwrap(UserDefaults(suiteName: id))
        addTeardownBlock {
            UserDefaults(suiteName: id)?.removePersistentDomain(forName: id)
            try? FileManager.default.removeItem(at: root)
        }
        let model = makeWorkspace()
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let first = try await store.createAndUnlock(name: "Mock A", password: password)
        let second = try await store.create(name: "Mock B", password: password)
        model.store = store
        model.boxes = [first.box, second]
        model.selected = first.box
        model.session = first
        model.ready = true
        model.enableMultiVaultTesting(defaults: preferences)
        return (model, store, first, second, preferences)
    }

    private func settle(_ model: VaultWorkspace) async throws {
        let limit = ContinuousClock.now + .seconds(12)
        while model.busy && ContinuousClock.now < limit { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(model.busy)
        XCTAssertNil(model.error)
    }

    func testSampleMenuDistinguishesSelectedAndUnlocked() async throws {
        _ = NSApplication.shared
        let (model, _, first, second, _) = try await fixture()
        model.select(second)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        let root = NSHostingMenu(rootView: VaultWindow(model: model).sidebarBoxMenu)
        root.update()
        let menu = try XCTUnwrap(root.items.first?.submenu)
        XCTAssertTrue(menu.items[0].title.contains(first.box.name))
        XCTAssertTrue(menu.items[0].title.contains(L("已解锁 · 剩余 %d 分钟", first.remainingMinutes)))
        XCTAssertFalse(menu.items[0].title.contains(L("正在查看")))
        XCTAssertTrue(menu.items[1].title.contains(L("正在查看")))
        XCTAssertTrue(menu.items[1].title.contains(L("已锁定")))
        XCTAssertNotNil(menu.item(withTitle: L("切换时锁定原箱…")))
    }

    func testDraftCancellationSingleModeAndStaleConfirmation() async throws {
        let (model, _, first, second, _) = try await fixture()
        XCTAssertFalse(model.keepsVaultsUnlocked)
        model.panel = .edit(UUID(), [])
        let draft = model.presentation?.id
        model.select(second)
        XCTAssertEqual(model.presentation?.id, draft)
        XCTAssertEqual(model.session, first)
        XCTAssertNil(model.switchConfirmation)
        model.panel = nil
        model.select(second)
        let cancelled = try XCTUnwrap(model.switchConfirmation)
        model.switchConfirmation = nil
        XCTAssertEqual(model.selected, first.box)
        model.select(second)
        model.resolveSwitch(cancelled, keep: true)
        XCTAssertFalse(model.keepsVaultsUnlocked)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: false)
        XCTAssertTrue(first.isExpired)
        XCTAssertEqual(model.selected, second)
        XCTAssertNil(model.session)
    }

    func testRetainedVaultReloadAndReturnToSingleMode() async throws {
        let (model, store, first, second, preferences) = try await fixture()
        let item = UUID()
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock A"), item: item, parents: [], session: first)
        model.show(try await store.contents(first), session: first)
        model.itemID = item
        model.showingSharedVaults = true
        XCTAssertTrue(model.copySecret("mock A", session: first))
        let epoch = model.epoch
        model.select(second)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        XCTAssertNotEqual(model.epoch, epoch)
        XCTAssertNil(model.itemID)
        XCTAssertNil(model.clipboardChange)
        XCTAssertFalse(model.showingSharedVaults)
        XCTAssertTrue(model.heads.isEmpty)
        XCTAssertTrue(model.keepsVaultsUnlocked)
        XCTAssertGreaterThan(first.remainingMinutes, 0)
        model.unlock(model.unlockSelection, password: password)
        try await settle(model)
        let b = try XCTUnwrap(model.session)
        XCTAssertEqual(model.unlockedSessions.count, 2)
        try await store.save(Entry(kind: .secret, title: "Mock", secret: "mock B"), item: item, parents: [], session: b)
        model.show(try await store.contents(b), session: b)
        model.select(first.box)
        try await settle(model)
        XCTAssertEqual(model.session, first)
        XCTAssertEqual(model.heads.first?.value?.secret, "mock A")
        XCTAssertEqual(model.unlockedSessions[second.id], b)
        model.requestSingleMode()
        let confirmation = try XCTUnwrap(model.switchConfirmation)
        XCTAssertEqual(confirmation.affected, [b])
        model.resolveSwitch(confirmation, keep: false)
        XCTAssertTrue(b.isExpired)
        XCTAssertEqual(b.remainingMinutes, 0)
        XCTAssertEqual(model.session, first)
        _ = try await store.heads(first)
        let reopened = makeWorkspace()
        reopened.enableMultiVaultTesting(defaults: preferences)
        XCTAssertFalse(reopened.keepsVaultsUnlocked)
    }

    func testGlobalLockCancelsPendingReturnAndDiscardsBackground() async throws {
        let (model, store, first, second, _) = try await fixture()
        model.select(second)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        let b = try await store.unlock(second, password: password)
        model.session = b
        model.select(first.box)
        model.lock()
        XCTAssertTrue(model.unlockedSessions.isEmpty)
        XCTAssertNil(model.session)
        XCTAssertTrue(first.isExpired)
        XCTAssertTrue(b.isExpired)
        await Task.yield()
        XCTAssertNil(model.session)
    }
}
