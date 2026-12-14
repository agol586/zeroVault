import CloudKit
import Foundation
import SwiftUI
import VaultCore

enum AppLanguage: String, CaseIterable, Identifiable, Sendable {
    case system
    case zhHans = "zh-Hans"
    case en

    static let storageKey = "workspaceLanguage"

    var id: String { rawValue }

    var localeIdentifier: String {
        switch self {
        case .system:
            return Self.preferredSupportedIdentifier(from: Locale.preferredLanguages)
        case .zhHans:
            return "zh-Hans"
        case .en:
            return "en"
        }
    }

    var locale: Locale {
        switch self {
        case .system:
            return Locale(identifier: localeIdentifier)
        case .zhHans:
            return Locale(identifier: "zh-Hans")
        case .en:
            return Locale(identifier: "en")
        }
    }

    var menuTitle: String {
        switch self {
        case .system:
            return L10n.tr("跟随系统")
        case .zhHans:
            return "简体中文"
        case .en:
            return "English"
        }
    }

    static func current(in store: UserDefaults = .standard) -> AppLanguage {
        AppLanguage(rawValue: store.string(forKey: storageKey) ?? "") ?? .system
    }

    static func preferredSupportedIdentifier(from preferredLanguages: [String]) -> String {
        for identifier in preferredLanguages {
            let normalized = identifier.lowercased()
            if normalized.hasPrefix("zh") { return "zh-Hans" }
            if normalized.hasPrefix("en") { return "en" }
        }
        return "zh-Hans"
    }
}

enum L10n {
    private static let lock = NSLock()
    private static var overrideLanguage: AppLanguage?
    private static var cachedBundles: [String: Bundle] = [:]

    static var activeLanguage: AppLanguage {
        lock.withLock { overrideLanguage } ?? AppLanguage.current()
    }

    static func setOverride(_ language: AppLanguage?) {
        lock.withLock { overrideLanguage = language }
    }

    static var resourceBundle: Bundle {
        #if SWIFT_PACKAGE
        return .module
        #else
        return .main
        #endif
    }

    static func bundle(for language: AppLanguage? = nil) -> Bundle {
        let target = language ?? activeLanguage
        let code = target.localeIdentifier
        return lock.withLock {
            if let cached = cachedBundles[code] { return cached }
            let base = resourceBundle
            let resolved: Bundle
            if let path = base.path(forResource: code, ofType: "lproj"),
               let localized = Bundle(path: path) {
                resolved = localized
            } else if let path = base.path(forResource: "zh-Hans", ofType: "lproj"),
                      let fallback = Bundle(path: path) {
                resolved = fallback
            } else {
                resolved = base
            }
            cachedBundles[code] = resolved
            return resolved
        }
    }

    static func tr(_ key: String, language: AppLanguage? = nil) -> String {
        bundle(for: language).localizedString(forKey: key, value: key, table: nil)
    }

    static func tr(_ key: String, _ args: CVarArg..., language: AppLanguage? = nil) -> String {
        let format = tr(key, language: language)
        guard !args.isEmpty else { return format }
        return String(format: format, locale: (language ?? activeLanguage).locale, arguments: args)
    }

    static func tr(_ key: String, arguments: [CVarArg], language: AppLanguage? = nil) -> String {
        let format = tr(key, language: language)
        guard !arguments.isEmpty else { return format }
        return String(format: format, locale: (language ?? activeLanguage).locale, arguments: arguments)
    }
}

func L(_ key: String) -> String {
    L10n.tr(key)
}

func L(_ key: String, _ args: CVarArg...) -> String {
    L10n.tr(key, arguments: args)
}

func L(_ error: Error) -> String {
    if let cloud = error as? CKError {
        switch cloud.code {
        case .networkFailure, .networkUnavailable:
            return L("无法连接 iCloud。请检查网络连接后重试。")
        case .serviceUnavailable, .requestRateLimited, .zoneBusy:
            return L("iCloud 暂时无法处理请求，请稍后重试。")
        case .notAuthenticated:
            return L("请在系统设置中登录 iCloud，再重试同步。")
        default: break
        }
    }
    if error as? VaultError == .weakPassword {
        return L("请使用至少 %d 个字符，避开常见口令、简单重复和连续序列。", VaultPasswordPolicy.minimumLength)
    }
    guard let description = (error as? LocalizedError)?.errorDescription else { return error.localizedDescription }
    return L(description)
}

extension Entry.Kind {
    var localizedLabel: String { L(label) }
}

extension SSHSigningPolicy {
    var localizedLabel: String {
        switch self {
        case .biometrics:
            #if os(macOS)
            L("仅 Touch ID")
            #else
            L("仅生物识别")
            #endif
        case .deviceOwner:
            L("Touch ID 或 Mac 登录密码")
        }
    }
}

private struct AppLanguageKey: EnvironmentKey {
    static let defaultValue: AppLanguage = .system
}

extension EnvironmentValues {
    var appLanguage: AppLanguage {
        get { self[AppLanguageKey.self] }
        set { self[AppLanguageKey.self] = newValue }
    }
}
