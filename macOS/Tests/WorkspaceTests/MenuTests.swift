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

    func testConflictedRowOffersHistoryWithoutPickingASecretFromOneBranch() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = VaultWorkspace()
        let item = UUID()
        let versions = ["fixture-a", "fixture-b"].map {
            Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .token, title: "Fixture", secret: $0))
        }
        let window = VaultWindow(model: model)
        let single = menu(window.entryContextMenu(group: (item, [versions[0]])))
        XCTAssertNotNil(single.item(withTitle: L("复制 API Token")))
        let conflict = menu(window.entryContextMenu(group: (item, versions)))
        XCTAssertEqual(conflict.items.map(\.title), [L("版本历史…")])
        conflict.performActionForItem(at: 0)
        XCTAssertEqual(model.itemID, item)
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
        let model = VaultWorkspace()
        model.ready = true
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let store = try VaultStore(directory: url, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Menu fixture", password: "Synthetic workspace menu passphrase")
        for unlocked in [false, true] {
            model.session = unlocked ? session : nil
            let root = VaultWindow(model: model).hostedOperationsMenu()
            XCTAssertEqual(root.items.count, 1)
            let entries = try XCTUnwrap(root.items.first?.submenu)
            let header = try XCTUnwrap(entries.items.firstIndex { $0.title == "备份与恢复" && $0.isSectionHeader })
            let backup = Array(entries.items.dropFirst(header + 1).filter { !$0.isSeparatorItem })
            XCTAssertEqual(backup.map(\.title), ["导出当前箱备份…", "从备份恢复…"])
            XCTAssertEqual(backup.first?.isEnabled, unlocked)
            XCTAssertEqual(backup.last?.isEnabled, true)
            XCTAssertEqual(entries.item(withTitle: "本机解锁设置…")?.isEnabled, unlocked)
            XCTAssertEqual(entries.item(withTitle: "新建保险箱…")?.isEnabled, true)
            XCTAssertEqual(entries.item(withTitle: "重新载入保险箱目录")?.isEnabled, true)
            XCTAssertEqual(entries.item(withTitle: "云账号…")?.isEnabled, true)
            XCTAssertEqual(entries.item(withTitle: "从云端添加保险箱…")?.isEnabled, true)
            XCTAssertEqual(entries.item(withTitle: "当前箱同步…")?.isEnabled, unlocked)
            if unlocked {
                entries.performActionForItem(at: entries.indexOfItem(withTitle: "导出当前箱备份…"))
                guard case .backup = model.panel else { return XCTFail("Export must open the backup form") }
            }
        }
    }

    func testVaultSwitcherOnlyListsVaultsAndSelectsTheTarget() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = VaultWorkspace()
        let a = Box(id: UUID(), name: "First"), b = Box(id: UUID(), name: "Second")
        model.boxes = [a, b]
        model.selected = a
        let root = menu(VaultWindow(model: model).sidebarBoxMenu)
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
        let model = VaultWorkspace()
        let box = Box(id: UUID(), name: "Locked")
        model.ready = true
        for selected in [nil, box] {
            model.selected = selected
            model.boxes = selected == nil ? [] : [box]
            var currentChoice = "跟随系统"
            for (name, value, scheme) in [("深色", "dark", ColorScheme.dark as ColorScheme?), ("浅色", "light", .light), ("跟随系统", "system", nil)] {
                let window = VaultWindow(model: model, appearanceStore: defaults)
                let root = window.hostedAppearanceMenu()
                let choices = try XCTUnwrap(root.items.first?.submenu)
                let items = choices.items.filter { !$0.isSeparatorItem }
                XCTAssertEqual(items.map(\.title), ["跟随系统", "浅色", "深色"])
                XCTAssertEqual(items.filter { $0.state == .on }.map(\.title), [currentChoice])
                let item = try XCTUnwrap(choices.item(withTitle: name))
                XCTAssertNil(item.submenu)
                XCTAssertTrue(item.isEnabled)
                choices.performActionForItem(at: choices.index(of: item))
                XCTAssertEqual(defaults.string(forKey: "workspaceAppearance"), value)
                XCTAssertEqual(VaultWindow(model: model, appearanceStore: defaults).preferredAppearance, scheme)
                currentChoice = name
            }
        }
    }

    func testQuitIsAvailableWithNoOpenVaultEvenWhenBusy() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = VaultWorkspace()
        model.activity = .working
        var calls = 0
        let root = menu(VaultMenu(model: model, quit: { calls += 1 }))
        let item = try XCTUnwrap(root.item(withTitle: "退出 ZeroVault"))
        XCTAssertTrue(item.isEnabled)
        root.performActionForItem(at: root.index(of: item))
        XCTAssertEqual(calls, 1)
    }

    func testOperationsMenuReplacesBoxAutoFillWithSystemEnvironmentCheck() async throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = VaultWorkspace()
        model.ready = true
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let store = try VaultStore(directory: url, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Env check box", password: "Synthetic env check passphrase")

        for unlocked in [false, true] {
            model.session = unlocked ? session : nil
            let window = VaultWindow(model: model, autoFillEnvironmentConfigured: false, autoFillAlgorithms: [.p256, .mlkem768])
            let root = window.hostedOperationsMenu()
            let entries = try XCTUnwrap(root.items.first?.submenu)
            XCTAssertNil(entries.item(withTitle: "本箱系统填充"))
            let envItem = try XCTUnwrap(entries.item(withTitle: "系统环境检测…"))
            XCTAssertNil(envItem.submenu)
            XCTAssertTrue(envItem.isEnabled)
        }
    }

    func testSystemEnvironmentReportCoversCapabilitiesHardwareAndAlgorithms() {
        let localDev = SystemEnvironmentReport.evaluate(
            appGroup: nil,
            keychainGroup: nil,
            systemAutoFillEnabled: false,
            hasUnlockedBox: true,
            enrolledAutoFillAlgorithmID: nil,
            cloudContainerID: "$(ZV_CLOUD_CONTAINER)",
            cloudConnected: false,
            cloudConfigurationInvalid: false,
            secureEnclaveAvailable: true,
            biometricsAvailable: true,
            availableEnvelopeAlgorithms: [.p256, .mlkem768],
            es256PasskeyAvailable: true,
            mldsa65PasskeyAvailable: true
        )
        let localItems = Dictionary(uniqueKeysWithValues: localDev.sections.flatMap(\.items).map { ($0.id, $0) })
        XCTAssertEqual(localItems["group"]?.supported, false)
        XCTAssertEqual(localItems["autofill"]?.supported, false)
        XCTAssertEqual(localItems["passkey-registration"]?.supported, false)
        XCTAssertTrue(localItems["passkey-registration"]?.summary.contains("不可手动新建") == true)
        XCTAssertEqual(localItems["icloud"]?.supported, false)
        XCTAssertEqual(localItems["sep"]?.supported, true)
        XCTAssertEqual(localItems["biometrics"]?.supported, true)
        XCTAssertEqual(localItems["envelope-p256"]?.supported, true)
        XCTAssertEqual(localItems["envelope-mlkem768"]?.supported, true)
        XCTAssertEqual(localItems["ssh-algorithms"]?.supported, true)
        XCTAssertEqual(localItems["passkey-algorithms"]?.supported, true)

        let signed = SystemEnvironmentReport.evaluate(
            appGroup: "group.com.agol586.zerovault",
            keychainGroup: "TEAMID.com.agol586.zerovault",
            systemAutoFillEnabled: true,
            hasUnlockedBox: true,
            enrolledAutoFillAlgorithmID: DeviceEnvelopeAlgorithm.mlkem768.rawValue,
            cloudContainerID: "iCloud.com.agol586.zerovault",
            cloudConnected: true,
            cloudConfigurationInvalid: false,
            secureEnclaveAvailable: true,
            biometricsAvailable: false,
            availableEnvelopeAlgorithms: [.p256, .mlkem768],
            es256PasskeyAvailable: true,
            mldsa65PasskeyAvailable: false
        )
        let signedItems = Dictionary(uniqueKeysWithValues: signed.sections.flatMap(\.items).map { ($0.id, $0) })
        XCTAssertEqual(signedItems["group"]?.supported, true)
        XCTAssertEqual(signedItems["autofill"]?.supported, true)
        XCTAssertEqual(signedItems["passkey-registration"]?.supported, true)
        XCTAssertTrue(signedItems["autofill"]?.summary.contains("ML-KEM-768") == true)
        XCTAssertEqual(signedItems["icloud"]?.supported, true)
        XCTAssertEqual(signedItems["biometrics"]?.supported, false)
        XCTAssertEqual(signedItems["passkey-algorithms"]?.supported, true)
    }

    func testEntryAutoFillStatusCoversGuidanceAndEligibilityStates() {
        let sshEntry = Entry(kind: .ssh, title: "SSH", secret: "synthetic-key")
        XCTAssertNil(EntryAutoFillStatus.evaluate(entry: sshEntry, hasConflict: false, environmentConfigured: true,
                                                  enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                                  availableAlgorithms: [.p256, .mlkem768]))

        var login = Entry(kind: .login, title: "Example", username: "user@example.com", secret: "synthetic-password")
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: false,
                                         enrolledAlgorithmID: nil, availableAlgorithms: [.p256, .mlkem768]),
            .unavailableBuild
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: true, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256]),
            .conflict
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256]),
            .missingDomain
        )

        login.service = "https://Example.COM/login"
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256]),
            .missingDomain
        )

        login.service = "Example.COM"
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: nil, availableAlgorithms: [.p256, .mlkem768]),
            .boxNotEnrolled(hasSupportedAlgorithm: true)
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: nil, availableAlgorithms: []),
            .boxNotEnrolled(hasSupportedAlgorithm: false)
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.mlkem768.rawValue,
                                         availableAlgorithms: [.p256]),
            .enrolledAlgorithmUnavailable("ML-KEM-768")
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.mlkem768.rawValue,
                                         availableAlgorithms: [.p256, .mlkem768]),
            .ready(algorithmName: "ML-KEM-768", domain: "example.com")
        )

        var passkey = Entry(kind: .passkey, title: "Passkey", username: "user@example.com", secret: "synthetic")
        passkey.service = "example.com"
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: passkey, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256],
                                         isPasskeyAvailableOnThisDevice: false),
            .unavailablePasskey
        )
    }
}
