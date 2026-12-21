import AppKit
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class ServiceSidebarTests: XCTestCase {
    func testServiceButtonsRemainEnabledOnWelcomeAndLockedScreens() async throws {
        _ = NSApplication.shared
        let model = makeWorkspace()
        model.ready = true
        let box = Box(id: UUID(), name: "Mock")
        for selected in [nil, box] {
            model.boxes = selected.map { [$0] } ?? []
            model.selected = selected
            let menu = VaultWindow(model: model).hostedServiceActions()
            menu.update()
            XCTAssertEqual(menu.items.count, 3)
            XCTAssertTrue(menu.items.allSatisfy { $0.isEnabled })
            XCTAssertNil(model.session)
        }
    }

    func testNarrowSidebarLaysOutWithNoVaultAndPendingUpdate() async throws {
        _ = NSApplication.shared
        let model = makeWorkspace()
        model.ready = true
        let box = Box(id: UUID(), name: String(repeating: "Mock", count: 32))
        await model.checkICloudAccount { ("mock", [box.id]) }
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            for selected in [nil, box] {
                model.boxes = selected.map { [$0] } ?? []
                model.selected = selected
                let sidebar = VaultWindow(model: model).hostedSidebar()
                let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 194, height: 450),
                                      styleMask: [.borderless], backing: .buffered, defer: false)
                window.contentView = sidebar
                window.layoutIfNeeded()
                sidebar.layoutSubtreeIfNeeded()
                XCTAssertFalse(window.isVisible)
                XCTAssertEqual(sidebar.fittingSize, NSSize(width: 194, height: 450))
                XCTAssertNotNil(sidebar.bitmapImageRepForCachingDisplay(in: sidebar.bounds))
                window.contentView = nil
            }
        }
    }

    func testServiceMenuActionsAndPrivacyInBothLanguages() async throws {
        _ = NSApplication.shared
        let model = makeWorkspace()
        model.ready = true
        let box = Box(id: UUID(), name: "Mock")
        model.boxes = [box]
        await model.checkICloudAccount { ("mock@example.invalid", [box.id]) }
        defer { L10n.setOverride(.system) }
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            var opened = 0
            let menu = NSHostingMenu(rootView: VaultMenu(model: model, bringForward: { opened += 1 }))
            menu.update()
            let titles = menu.items.map(\.title)
            XCTAssertFalse(titles.joined().contains("mock@example.invalid"))
            XCTAssertTrue(titles.contains(L("已解锁保险箱（%d）", 0)), "\(titles)")
            let targets: [(String, VaultWorkspace.ServicePage)] = [
                (L("本机代理") + " · " + L("未启动"), .agent),
                ("iCloud · " + L("已连接"), .cloud),
                (L("设置…"), .settings)
            ]
            for (title, page) in targets {
                let item = try XCTUnwrap(menu.item(withTitle: title), "\(titles)")
                XCTAssertTrue(item.isEnabled)
                menu.performActionForItem(at: menu.index(of: item))
                XCTAssertEqual(model.servicePage, page)
                model.servicePage = nil
            }
            XCTAssertEqual(opened, 3)
            XCTAssertNil(model.selected)
            XCTAssertNil(model.session)
        }
        await model.checkICloudAccount { throw URLError(.notConnectedToInternet) }
        XCTAssertEqual(model.iCloudServiceStatus, L("离线"))
        XCTAssertTrue(model.canOpenServices)
    }

    func testClosingMainWindowLocksButKeepsServicesUntilQuit() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let distributed = NotificationCenter(), application = NotificationCenter()
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = VaultWorkspace(clipboard: board, distributed: distributed,
                                   workspace: NotificationCenter(), application: application)
        let store = try VaultStore(directory: root.appendingPathComponent("mock"), directoryKey: .init(size: .bits256))
        model.store = store
        model.ready = true
        let session = try await store.createAndUnlock(name: "Mock", password: "mock service menu password")
        model.boxes = [session.box]
        model.selected = session.box
        model.session = session
        await model.checkICloudAccount { ("mock", []) }
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.cloudConnectionStatus, L("本箱未启用同步"))
        XCTAssertEqual(model.iCloudServiceStatus, L("已连接"))
        try await store.enableSync(session, account: "mock")
        try await store.pauseSync(session.box)
        await model.refreshCloudDomain(session)
        XCTAssertEqual(model.cloudConnectionStatus, L("本箱已暂停同步"))
        XCTAssertEqual(model.iCloudServiceStatus, L("已连接"))
        model.startSockets(directory: root.appendingPathComponent("agent"))
        let sockets = try XCTUnwrap(model.sockets)
        defer { sockets.stop() }
        model.openService(.settings)
        model.mainWindowClosed()
        XCTAssertNil(model.servicePage)
        XCTAssertTrue(session.isExpired)
        XCTAssertTrue(model.unlockedSessions.isEmpty)
        XCTAssertTrue(model.sockets === sockets)
        XCTAssertEqual(model.iCloudServiceStatus, L("已连接"))
        model.openService(.cloud)
        XCTAssertEqual(model.servicePage, .cloud)
        distributed.post(name: .init("com.apple.screenIsLocked"), object: nil)
        await withCheckedContinuation { done in DispatchQueue.main.async { done.resume() } }
        XCTAssertNil(model.servicePage)
        model.openService(.agent) { XCTFail("Locked desktop cannot show a service") }
        XCTAssertNil(model.servicePage)
        let menu = NSHostingMenu(rootView: VaultMenu(model: model))
        menu.update()
        XCTAssertEqual(menu.items.filter { !$0.isSeparatorItem }.map(\.title), [L("打开 ZeroVault"), L("退出 ZeroVault")])
        application.post(name: NSApplication.willTerminateNotification, object: nil)
        XCTAssertNil(model.sockets)
        XCTAssertFalse(FileManager.default.fileExists(atPath: sockets.agentURL.path))
    }
}
