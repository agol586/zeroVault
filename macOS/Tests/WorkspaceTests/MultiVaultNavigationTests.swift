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

    func testManagementSheets() async throws {
        _ = NSApplication.shared
        L10n.setOverride(.zhHans)
        defer { L10n.setOverride(.system) }
        let (model, store, session, _, _) = try await fixture()
        try await store.enableSync(session, account: "mock-account")
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        model.heads = (0..<14).map { index in
            Revision(id: UUID(), item: UUID(), parents: [], value: index < 12 ? Entry(kind: .secret, title: "Mock", secret: "mock") : nil)
        }
        func capture<V: View>(_ view: V, _ name: String) throws {
            let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
            host.appearance = NSAppearance(named: .darkAqua)
            host.setFrameSize(host.fittingSize)
            host.layoutSubtreeIfNeeded()
            XCTAssertLessThanOrEqual(host.bounds.width, 520)
            XCTAssertLessThanOrEqual(host.bounds.height, 650)
            guard let folder = ProcessInfo.processInfo.environment["ZV_MANAGEMENT_SCREENSHOTS"] else { return }
            let image = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: image)
            let png = try XCTUnwrap(image.representation(using: .png, properties: [:]))
            try png.write(to: URL(fileURLWithPath: folder).appendingPathComponent(name + ".png"))
        }
        try capture(VaultWindow(model: model).sidebar.frame(width: 244, height: 590), "sidebar")
        try capture(VaultManagementSheet(model: model, session: session) { _ in }, "manage")
        try capture(LocalVaultChangeSheet(model: model, session: session, removing: false), "rename")
        let review = try await store.localRemovalPreview(session)
        XCTAssertEqual(review.risk, .noConfirmedCopy)
        try capture(LocalVaultChangeSheet(model: model, session: session, removing: true, review: review), "remove")
        try capture(CloudCopyRemovalSheet(model: model, target: try XCTUnwrap(model.cloudCopyTarget)) {}, "cloud")
        let (driveModel, driveStore, driveSession, _, _) = try await fixture()
        try await driveStore.enableSync(driveSession, account: "mock-drive", backend: .googleDrive)
        try await driveStore.pauseSync(driveSession.box)
        await driveModel.refreshCloudDomain(driveSession)
        let target = try XCTUnwrap(driveModel.cloudCopyTarget)
        XCTAssertTrue(driveModel.matchesCloudCopy(target))
        XCTAssertEqual(target.paused.backend, .googleDrive)
        try capture(CloudCopyRemovalSheet(model: driveModel, target: target) {}, "drive")
    }

    func testSampleMenuDistinguishesSelectedAndUnlocked() async throws {
        _ = NSApplication.shared
        let (model, _, first, second, _) = try await fixture()
        model.select(second)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        let root = NSHostingMenu(rootView: VaultWindow(model: model).sidebarBoxMenu)
        root.update()
        let menu = try XCTUnwrap(root.items.first?.submenu)
        let retained = try XCTUnwrap(menu.item(withTitle: first.box.name))
        let selected = try XCTUnwrap(menu.item(withTitle: second.name))
        XCTAssertEqual(retained.state, .off)
        XCTAssertEqual(selected.state, .on)
        XCTAssertNotNil(retained.image)
        XCTAssertNotNil(selected.image)
        XCTAssertNotNil(menu.item(withTitle: L("切换时锁定原箱…")))
        XCTAssertNotNil(menu.item(withTitle: L("管理保险箱…")))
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

    func testLocalManagementLocksOnlyTargetAndRejectsStaleSheet() async throws {
        let (model, store, first, second, _) = try await fixture()
        defer { model.lock() }
        model.select(second)
        model.resolveSwitch(try XCTUnwrap(model.switchConfirmation), keep: true)
        let other = try await store.unlock(second, password: password)
        model.session = other
        do {
            try await model.changeLocalVault(first, change: .remove(try await store.localRemovalPreview(first)), password: password)
            XCTFail("Stale sheet removed the background vault")
        } catch VaultError.changed {}
        try await model.changeLocalVault(other, change: .rename("Mock New"), password: password)
        let renamed = try XCTUnwrap(model.selected)
        XCTAssertEqual(renamed.name, "Mock New")
        XCTAssertEqual(renamed.id, second.id)
        XCTAssertNil(model.session)
        XCTAssertTrue(other.isExpired)
        XCTAssertEqual(model.unlockedSessions[first.box.id], first)
        let active = try await store.unlock(renamed, password: password)
        model.session = active
        try await model.changeLocalVault(active, change: .remove(try await store.localRemovalPreview(active)), password: password)
        XCTAssertNil(model.session)
        XCTAssertNil(model.selected)
        XCTAssertEqual(model.boxes, [first.box])
        XCTAssertEqual(model.unlockedSessions[first.box.id], first)
        XCTAssertFalse(model.busy)
    }

    func testRemoteRenameWaitsForSharedDraftToClose() async throws {
        let (model, store, session, _, _) = try await fixture()
        defer { model.lock() }
        try await store.enableSync(session, account: "mock")
        await model.refreshCloudDomain(session)
        let offer = try await store.offer(session, account: "mock")
        var renamed = Box(id: session.box.id, name: "Mock renamed")
        renamed.nameRevision = 1
        let key = try await store.key(session)
        let manifest = try CloudManifest(box: renamed, master: offer.manifest.master, key: key)
        model.showingSharedVaults = true
        await model.synchronize(session, backend: .cloudKit, manual: true) { _, _, _, _ in
            try await store.commit(SyncDelta(checkpoint: Data([1])), manifest: manifest, offer: offer, session: session)
        }
        XCTAssertTrue(model.showingSharedVaults)
        XCTAssertEqual(model.session, session)
        XCTAssertFalse(session.isExpired)
        model.showingSharedVaults = false
        let deadline = ContinuousClock.now + .seconds(3)
        while model.selected != renamed && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(model.selected, renamed)
        XCTAssertNil(model.session)
        XCTAssertTrue(session.isExpired)
    }

    func testLastCopyWarnings() {
        for risk: VaultStore.LocalRemovalPreview.Risk in [.deleting, .migrating, .missing, .noConfirmedCopy, .unconfirmedChanges] {
            XCTAssertNotNil(LocalVaultChangeSheet.warning(for: risk))
        }
        XCTAssertNil(LocalVaultChangeSheet.warning(for: .synced))
    }

    func testRecycleBinExcludesConflictsAndRestoresAsNewRevision() async throws {
        let (model, store, session, _, _) = try await fixture()
        defer { model.lock() }
        let item = UUID()
        let entry = Entry(kind: .secret, title: "Mock recycle", secret: "mock")
        try await store.save(entry, item: item, parents: [], session: session)
        model.show(try await store.contents(session), session: session)
        let live = try XCTUnwrap(model.heads.first)
        model.deleteEntry(EntryActionTarget(live, session: session))
        try await settle(model)
        XCTAssertEqual(model.deletedCount, 1)
        XCTAssertTrue(model.groups.isEmpty)
        XCTAssertEqual(model.deletedTitles[item], entry.title)
        let pending = try await store.localRemovalPreview(session).unconfirmed
        XCTAssertEqual(pending, 2)
        let deleted = model.heads
        model.heads = deleted + [Revision(id: UUID(), item: item, parents: [live.id], value: nil)]
        XCTAssertEqual(model.deletedCount, 1)
        XCTAssertTrue(model.groups.isEmpty)
        XCTAssertTrue(VaultWorkspace.isDeleted(model.heads))
        model.heads = deleted + [Revision(id: UUID(), item: item, parents: [live.id], value: entry)]
        XCTAssertEqual(model.deletedCount, 0)
        XCTAssertEqual(model.groups.count, 1)
        model.heads = deleted
        model.showHistory(for: item, session: session)
        let target = try XCTUnwrap(model.historyTarget)
        let rows = try await store.versions(of: item, session: session)
        let choice = VersionChoice(try XCTUnwrap(rows.first { $0.id == live.id }), in: rows)
        let saved = try await model.applyVersion(choice, to: target)
        XCTAssertTrue(saved)
        XCTAssertEqual(model.deletedCount, 0)
        XCTAssertEqual(model.heads.first?.value, entry)
        XCTAssertNotEqual(model.heads.first?.id, live.id)
        XCTAssertEqual(model.heads.first?.parents, Set(deleted.map(\.id)))
    }
}
