import XCTest
import AppKit
import SwiftUI
import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class LocalizationTests: XCTestCase {
    override func tearDown() {
        L10n.setOverride(.system)
        super.tearDown()
    }

    func testStringsTablesAreCompleteAndConsistent() throws {
        let zhURL = try XCTUnwrap(L10n.resourceBundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "zh-Hans"))
        let enURL = try XCTUnwrap(L10n.resourceBundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "en"))

        let zhTable = try XCTUnwrap(NSDictionary(contentsOf: zhURL) as? [String: String])
        let enTable = try XCTUnwrap(NSDictionary(contentsOf: enURL) as? [String: String])

        XCTAssertFalse(zhTable.isEmpty)
        XCTAssertEqual(Set(zhTable.keys), Set(enTable.keys))

        for (key, enValue) in enTable {
            XCTAssertFalse(enValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty English translation for key: \(key)")
            XCTAssertFalse(zhTable[key]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true, "Empty Chinese translation for key: \(key)")
        }
    }

    func testLanguageOverrideTranslatesStaticAndFormattedStrings() {
        L10n.setOverride(.zhHans)
        XCTAssertEqual(L("新建保险箱…"), "新建保险箱…")
        XCTAssertEqual(L("共 %d 个条目", 3), "共 3 个条目")
        XCTAssertEqual(Entry.Kind.login.localizedLabel, "登录凭据")
        XCTAssertEqual(L(VaultError.authentication), VaultError.authentication.localizedDescription)
        XCTAssertEqual(L(VaultError.weakPassword), VaultPasswordPolicy.requirements)
        XCTAssertEqual(SSHSigningPolicy.biometrics.localizedLabel, "仅 Touch ID")
        XCTAssertEqual(SSHSigningPolicy.deviceOwner.localizedLabel, "Touch ID 或 Mac 登录密码")
        XCTAssertEqual(L("为 %@ 使用「%@」中的 %@", "example.com", "工作箱", "alice"), "为 example.com 使用「工作箱」中的 alice")

        L10n.setOverride(.en)
        XCTAssertEqual(L("新建保险箱…"), "New Vault…")
        XCTAssertEqual(L("共 %d 个条目", 3), "3 items total")
        XCTAssertEqual(Entry.Kind.login.localizedLabel, "Login")
        XCTAssertEqual(L(VaultError.authentication), "The password is incorrect or the data failed verification.")
        XCTAssertTrue(L(VaultError.weakPassword).contains("at least \(VaultPasswordPolicy.minimumLength) characters"))
        let systemError = NSError(domain: "test", code: 17, userInfo: [NSLocalizedDescriptionKey: "File provider is offline"])
        XCTAssertEqual(L(systemError), systemError.localizedDescription)
        XCTAssertEqual(SSHSigningPolicy.biometrics.localizedLabel, "Touch ID Only")
        XCTAssertEqual(SSHSigningPolicy.deviceOwner.localizedLabel, "Touch ID or Mac Login Password")
        XCTAssertEqual(L("为 %@ 使用「%@」中的 %@", "example.com", "Work", "alice"), "Use alice from \"Work\" for example.com")
    }

    func testDomainErrorsAndLibraryLabelsFollowTheSelectedLanguage() {
        L10n.setOverride(.zhHans)
        XCTAssertEqual(EntryTypeAppearance.deleted.title, "已删除")
        XCTAssertEqual(EntryTypeAppearance.enclaveSSH.title, "硬件 SSH")
        let errors: [Error] = [AssetError.seed, PasswordAudit.RangeError.missing, Mnemonic.Error.invalid,
                               VaultSyncError.passwords, SharedVaultError.pairing, CLIError.timedOut, SSHAgentRequest.End.refused]
        for error in errors { XCTAssertEqual(L(error), error.localizedDescription) }
        L10n.setOverride(.en)
        for error in errors {
            XCTAssertNotEqual(L(error), error.localizedDescription, "Missing translation for \(error)")
        }
        XCTAssertNotEqual(EntryTypeAppearance.deleted.title, "已删除")
        XCTAssertNotEqual(EntryTypeAppearance.enclaveSSH.title, "硬件 SSH")
    }

    @available(macOS 14.4, *)
    func testOperationsMenuIncludesLanguageSubmenuAndReflectsSelectedLanguage() {
        let suite = "LocalizationTests.\(UUID().uuidString)"
        let store = UserDefaults(suiteName: suite)!
        defer { store.removePersistentDomain(forName: suite) }

        let model = VaultWorkspace()
        model.ready = true

        store.set(AppLanguage.zhHans.rawValue, forKey: AppLanguage.storageKey)
        let zhView = VaultWindow(model: model, languageStore: store)
        let zhMenu = NSHostingMenu(rootView: zhView.operationsMenu)
        zhMenu.update()
        let zhRoot = zhMenu.items.first?.submenu
        let zhLanguageItem = zhRoot?.items.first { $0.title == "语言" }
        XCTAssertNotNil(zhLanguageItem)
        let zhChoices = zhLanguageItem?.submenu?.items.filter { !$0.isSeparatorItem }.map(\.title)
        XCTAssertEqual(zhChoices, ["跟随系统", "简体中文", "English"])

        store.set(AppLanguage.en.rawValue, forKey: AppLanguage.storageKey)
        let enView = VaultWindow(model: model, languageStore: store)
        let enMenu = NSHostingMenu(rootView: enView.operationsMenu)
        enMenu.update()
        let enRoot = enMenu.items.first?.submenu
        let enTitles = enRoot?.items.map(\.title) ?? []
        XCTAssertTrue(enTitles.contains("New Vault…"))
        XCTAssertTrue(enTitles.contains("Language"))
        XCTAssertTrue(enTitles.contains("System Environment Check…"))
        let enLanguageItem = enRoot?.items.first { $0.title == "Language" }
        let enChoices = enLanguageItem?.submenu?.items.filter { !$0.isSeparatorItem }.map(\.title)
        XCTAssertEqual(enChoices, ["System Default", "简体中文", "English"])
    }
}
