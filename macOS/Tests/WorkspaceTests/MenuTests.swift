import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MenuTests: XCTestCase {
    // Build the application's actual menus in memory. Keep the menu alive while invoking its actions.
    @available(macOS 14.4, *)
    private func menu<V: View>(_ view: V) -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: view)
    }

    func testSSHStoragePickerOffersBothChoicesBeforeCheckingAuthorization() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        var hardware = false
        let root = menu(SSHStoragePicker(hardware: Binding(get: { hardware }, set: { hardware = $0 })))
        let choices = try XCTUnwrap(root.items.first?.submenu)
        XCTAssertEqual(choices.items.map(\.title), ["软件密钥", "SEP 硬件密钥"])
        let index = choices.indexOfItem(withTitle: "SEP 硬件密钥")
        let item = try XCTUnwrap(choices.item(withTitle: "SEP 硬件密钥"))
        XCTAssertTrue(item.isEnabled)
        choices.performActionForItem(at: index)
        XCTAssertTrue(hardware)
    }

    func testOperationsAreGroupedAndReflectTheSession() async throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = OfflineWorkspace()
        model.ready = true
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let store = try OfflineStore(directory: url, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Menu fixture", password: "Synthetic workspace menu passphrase")
        for unlocked in [false, true] {
            model.session = unlocked ? session : nil
            let root = menu(OfflineWindow(model: model).operationsMenu)
            XCTAssertEqual(root.items.count, 1)
            let entries = try XCTUnwrap(root.items.first?.submenu)
            let header = try XCTUnwrap(entries.items.firstIndex { $0.title == "备份与恢复" && $0.isSectionHeader })
            let backup = Array(entries.items.dropFirst(header + 1).filter { !$0.isSeparatorItem })
            XCTAssertEqual(backup.map(\.title), ["导出当前箱备份…", "从备份恢复…"])
            XCTAssertEqual(backup.first?.isEnabled, unlocked)
            XCTAssertEqual(backup.last?.isEnabled, true)
            XCTAssertEqual(entries.item(withTitle: "本机解锁设置…")?.isEnabled, unlocked)
            XCTAssertEqual(entries.item(withTitle: "新建保险箱…")?.isEnabled, true)
            if unlocked {
                entries.performActionForItem(at: entries.indexOfItem(withTitle: "导出当前箱备份…"))
                guard case .backup = model.panel else { return XCTFail("Export must open the backup form") }
            }
        }
    }

    func testVaultSwitcherOnlyListsVaultsAndSelectsTheTarget() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = OfflineWorkspace()
        let a = Box(id: UUID(), name: "First"), b = Box(id: UUID(), name: "Second")
        model.boxes = [a, b]
        model.selected = a
        let root = menu(OfflineWindow(model: model).sidebarBoxMenu)
        let choices = try XCTUnwrap(root.items.first?.submenu)
        XCTAssertEqual(choices.items.map(\.title), [a.name, b.name])
        choices.performActionForItem(at: 1)
        XCTAssertEqual(model.selected, b)
    }

    func testAppearanceWorksAtWelcomeAndWhenAllVaultsAreLocked() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let model = OfflineWorkspace()
        let box = Box(id: UUID(), name: "Locked")
        model.ready = true
        for selected in [nil, box] {
            model.selected = selected
            model.boxes = selected == nil ? [] : [box]
            var currentChoice = "跟随系统"
            for (name, value, scheme) in [("深色", "dark", ColorScheme.dark as ColorScheme?), ("浅色", "light", .light), ("跟随系统", "system", nil)] {
                let window = OfflineWindow(model: model, appearanceStore: defaults)
                let root = menu(window.appearanceMenu)
                let choices = try XCTUnwrap(root.items.first?.submenu)
                let items = choices.items.filter { !$0.isSeparatorItem }
                XCTAssertEqual(items.map(\.title), ["跟随系统", "浅色", "深色"])
                XCTAssertEqual(items.filter { $0.state == .on }.map(\.title), [currentChoice])
                let item = try XCTUnwrap(choices.item(withTitle: name))
                XCTAssertNil(item.submenu)
                XCTAssertTrue(item.isEnabled)
                choices.performActionForItem(at: choices.index(of: item))
                XCTAssertEqual(defaults.string(forKey: "workspaceAppearance"), value)
                XCTAssertEqual(OfflineWindow(model: model, appearanceStore: defaults).preferredAppearance, scheme)
                currentChoice = name
            }
        }
    }

    func testQuitIsAvailableWithNoOpenVaultEvenWhenBusy() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = OfflineWorkspace()
        model.busy = true
        var calls = 0
        let root = menu(VaultMenu(model: model, quit: { calls += 1 }))
        let item = try XCTUnwrap(root.item(withTitle: "退出 ZeroVault"))
        XCTAssertTrue(item.isEnabled)
        root.performActionForItem(at: root.index(of: item))
        XCTAssertEqual(calls, 1)
    }
}
