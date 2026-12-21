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

    func testSystemLanguageUsesLanguageCodesInPreferenceOrder() {
        XCTAssertEqual(AppLanguage.preferredSupportedIdentifier(from: ["enm", "zh-TW", "en"]), "zh-Hans")
        XCTAssertEqual(AppLanguage.preferredSupportedIdentifier(from: ["fr", "en_GB", "zh-Hans"]), "en")
        XCTAssertEqual(AppLanguage.preferredSupportedIdentifier(from: ["fr"]), "zh-Hans")
    }

    func testAuthenticationReasonsFollowSystemWhenAppLanguageDiffers() {
        L10n.setOverride(AppLanguage.system.localeIdentifier == "en" ? .zhHans : .en)
        for key in ["验证身份以解锁「%@」", "确认向已批准的 CLI 命令「%@」提供环境变量",
                    "确认 MCP 执行已批准的命令「%@」", "为「%@」执行一次 SSH 签名。\n保险箱：%@\n密钥：%@"] {
            XCTAssertEqual(L10n.authenticationReason(key), L10n.tr(key, language: .system))
            XCTAssertNotEqual(L10n.authenticationReason(key), L(key))
        }
    }

    func testSpokenApprovalCountdownIncludesUnitsAndTimeout() {
        L10n.setOverride(.en)
        XCTAssertEqual([45, 1, 0].map(ApprovalCountdown.spokenTime),
                       ["45 seconds left for approval", "1 second left for approval", "Approval timed out"])
        L10n.setOverride(.zhHans)
        XCTAssertEqual([45, 1, 0].map(ApprovalCountdown.spokenTime), ["审批剩余 45 秒", "审批剩余 1 秒", "审批超时"])
    }

    func testCountsUseTheSelectedLanguageForEachQuantity() {
        for language in [AppLanguage.en, .zhHans, .en] {
            L10n.setOverride(language)
            for (key, singular, plural) in [
                ("%d 项", "item", "items"), ("%d 个条目", "item", "items"),
                ("%d 个标签", "tag", "tags"), ("%d 个变量", "variable", "variables"),
                ("共 %d 个条目", "item total", "items total"), ("共 %d 条记录", "record total", "records total"),
                ("%d 字符", "character", "characters")
            ] {
                for count in [0, 1, 2] {
                    let expected = language == .en ? "\(count) \(count == 1 ? singular : plural)" : String(format: key, count)
                    XCTAssertEqual(L(key, count), expected, key)
                }
            }
        }
    }

    func testTimestampsFollowLanguageChangesWithoutRestart() throws {
        let date = try XCTUnwrap(Calendar(identifier: .gregorian).date(
            from: DateComponents(year: 2026, month: 12, day: 17, hour: 12, minute: 34, second: 56)))
        for language in [AppLanguage.en, .zhHans, .en] {
            L10n.setOverride(language)
            let short = L10n.timestamp(date)
            let precise = L10n.timestamp(date, time: .standard)
            for label in [short, precise] {
                XCTAssertTrue(label.contains(language == .en ? "Dec" : "12月"), label)
            }
            XCTAssertFalse(short.contains(":56"))
            XCTAssertTrue(precise.contains(":56"))
        }
    }

    func testStringsTablesAreCompleteAndConsistent() throws {
        let zhURL = try XCTUnwrap(L10n.resourceBundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "zh-Hans"))
        let enURL = try XCTUnwrap(L10n.resourceBundle.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "en"))

        let zhTable = try XCTUnwrap(NSDictionary(contentsOf: zhURL) as? [String: String])
        let enTable = try XCTUnwrap(NSDictionary(contentsOf: enURL) as? [String: String])

        // A malformed separator can make Foundation silently stop at the same
        // point in both tables. Count the declarations in each source as well.
        for (url, table) in [(zhURL, zhTable), (enURL, enTable)] {
            let source = try String(contentsOf: url, encoding: .utf8)
            let declarations = source.components(separatedBy: "\" = \"").count - 1
            XCTAssertEqual(table.count, declarations, "Missing or duplicate keys in \(url.path)")
        }
        XCTAssertFalse(zhTable.isEmpty)
        let pluralURL = try XCTUnwrap(L10n.resourceBundle.url(forResource: "Localizable", withExtension: "stringsdict",
                                                              subdirectory: nil, localization: "en"))
        let plurals = try XCTUnwrap(NSDictionary(contentsOf: pluralURL) as? [String: Any])
        XCTAssertTrue(Set(enTable.keys).isDisjoint(with: plurals.keys))
        XCTAssertEqual(Set(zhTable.keys), Set(enTable.keys).union(plurals.keys))
        L10n.setOverride(.en)
        for key in plurals.keys {
            for count in [1, 2] {
                let text = L(key, count)
                XCTAssertTrue(text.contains(String(count)), key)
                XCTAssertNotEqual(text, String(format: key, count), key)
            }
        }

        // A translation can reorder numbered arguments but must preserve their types and positions.
        let placeholder = #/%([1-9][0-9]*\$)?([@d])/#
        func arguments(_ format: String) -> [String] {
            format.matches(of: placeholder).enumerated().map { offset, match in
                let position = match.1.map(String.init) ?? "\(offset + 1)$"
                return position + String(match.2)
            }.sorted()
        }
        for (key, enValue) in enTable {
            XCTAssertEqual(arguments(enValue), arguments(key), "English placeholders for \(key)")
            XCTAssertEqual(arguments(zhTable[key] ?? ""), arguments(key), "Chinese placeholders for \(key)")
            XCTAssertFalse(enValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty English translation for key: \(key)")
            XCTAssertFalse(zhTable[key]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true, "Empty Chinese translation for key: \(key)")
        }
    }

    func testLanguageOverrideTranslatesStaticAndFormattedStrings() {
        L10n.setOverride(.zhHans)
        XCTAssertEqual(L("新建保险箱…"), "新建保险箱…")
        XCTAssertEqual(L("共 %d 个条目", 3), "共 3 个条目")
        XCTAssertEqual(Entry.Kind.login.localizedLabel, "登录凭据")
        XCTAssertEqual(L(VaultError.authentication), "密码不正确，或数据未通过验证。")
        XCTAssertEqual(L(VaultError.weakPassword), "请使用至少 \(VaultPasswordPolicy.minimumLength) 个字符，避免常见密码、重复字符和连续字符。")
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
        let unchanged: [Error] = [AssetError.seed, PasswordAudit.RangeError.missing,
                                  PasswordAudit.RangeError.unavailable, Mnemonic.Error.invalid]
        for error in unchanged { XCTAssertEqual(L(error), error.localizedDescription) }
        XCTAssertEqual(L(VaultSyncError.record), "云端记录无效或已在其他位置删除。本机数据已保留。")
        XCTAssertEqual(L(SharedVaultError.pairing), "配对信息无效或来自其他共享保险箱。请核对保险箱 ID 和配对信息。")
        XCTAssertEqual(L(CLIError.timedOut), "zv 读取环境变量的请求已超时。")
        XCTAssertEqual(L(SSHAgentRequest.End.refused), "已拒绝 SSH 签名。")
        L10n.setOverride(.en)
        let errors = unchanged + [VaultSyncError.record, SharedVaultError.pairing, CLIError.timedOut, SSHAgentRequest.End.refused]
        for error in errors {
            XCTAssertNotEqual(L(error), error.localizedDescription, "Missing translation for \(error)")
        }
        XCTAssertNotEqual(EntryTypeAppearance.deleted.title, "已删除")
        XCTAssertNotEqual(EntryTypeAppearance.enclaveSSH.title, "硬件 SSH")
    }

    @available(macOS 14.4, *)
    func testGeneralSettingsReflectSelectedLanguage() {
        let suite = "LocalizationTests.\(UUID().uuidString)"
        let store = UserDefaults(suiteName: suite)!
        defer { store.removePersistentDomain(forName: suite) }

        let model = makeWorkspace()
        model.ready = true

        store.set(AppLanguage.zhHans.rawValue, forKey: AppLanguage.storageKey)
        let zhView = VaultWindow(model: model, languageStore: store)
        let zhMenu = zhView.hostedGeneralSettings()
        zhMenu.update()
        let zhRoot = Optional(zhMenu)
        let zhLanguageItem = zhRoot?.items.first { $0.title == "语言" }
        XCTAssertNotNil(zhLanguageItem)
        let zhChoices = zhLanguageItem?.submenu?.items.filter { !$0.isSeparatorItem }.map(\.title)
        XCTAssertEqual(zhChoices, ["跟随系统", "简体中文", "English"])

        store.set(AppLanguage.en.rawValue, forKey: AppLanguage.storageKey)
        let enView = VaultWindow(model: model, languageStore: store)
        let enMenu = enView.hostedGeneralSettings()
        enMenu.update()
        let enRoot = Optional(enMenu)
        let enTitles = enRoot?.items.map(\.title) ?? []
        XCTAssertFalse(enTitles.contains("New Vault…"))
        XCTAssertTrue(enTitles.contains("Language"))
        XCTAssertTrue(enTitles.contains("System Support…"))
        let enLanguageItem = enRoot?.items.first { $0.title == "Language" }
        let enChoices = enLanguageItem?.submenu?.items.filter { !$0.isSeparatorItem }.map(\.title)
        XCTAssertEqual(enChoices, ["System Default", "简体中文", "English"])
    }
}
