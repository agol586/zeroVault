import CloudKit
import Foundation
import LocalAuthentication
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
        case .zhHans, .en:
            return rawValue
        }
    }

    var locale: Locale {
        Locale(identifier: localeIdentifier)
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
            switch Locale.Language(identifier: identifier).languageCode {
            case .chinese: return zhHans.rawValue
            case .english: return en.rawValue
            default: continue
            }
        }
        return zhHans.rawValue
    }
}

enum L10n {
    private static let lock = NSLock()
    private static var overrideLanguage: AppLanguage?
    private static var cachedBundles: [String: Bundle] = [:]

    static var activeLanguage: AppLanguage {
        lock.withLock { overrideLanguage } ?? AppLanguage.current()
    }

    static func authenticationReason(_ key: String) -> String {
        tr(key, language: .system)
    }

    static func timestamp(_ date: Date, time: Date.FormatStyle.TimeStyle = .shortened) -> String {
        date.formatted(Date.FormatStyle(date: .abbreviated, time: time, locale: activeLanguage.locale))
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
    if (error as? CocoaError)?.code == .fileWriteOutOfSpace || (error as? POSIXError)?.code == .ENOSPC {
        return L("存储空间不足。请释放空间后重试。")
    }
    if let auth = error as? LAError {
        switch auth.code {
        case .userCancel, .appCancel, .systemCancel:
            return L("已取消身份验证。")
        case .authenticationFailed:
            return L("身份验证未通过，请重试。")
        case .biometryLockout:
            return DeviceBiometricsStatus.lockedOut.unavailableGuidance ?? L("身份验证未通过，请重试。")
        case .biometryNotEnrolled:
            return DeviceBiometricsStatus.notEnrolled.unavailableGuidance ?? L("身份验证未通过，请重试。")
        case .biometryNotAvailable:
            return DeviceBiometricsStatus.unavailable.unavailableGuidance ?? L("身份验证未通过，请重试。")
        default: break
        }
    }
    if error as? VaultError == .weakPassword {
        return L("请使用至少 %d 个字符，避开常见口令、简单重复和连续序列。", VaultPasswordPolicy.minimumLength)
    }
    guard let description = (error as? LocalizedError)?.errorDescription else { return error.localizedDescription }
    return L(description)
}

extension DeviceBiometricsStatus {
    var unavailableGuidance: String? {
        switch self {
        case .available: nil
        case .notEnrolled: L("请先在系统设置中录入 Touch ID 或 Face ID。")
        case .lockedOut: L("请先在系统中解除生物识别锁定，再重试。")
        case .unavailable:
            #if os(macOS)
            L("macOS 暂时无法验证设备所有者。请确认 Mac 登录密码可用后重试。")
            #else
            L("当前设备无法使用 Touch ID 或 Face ID。")
            #endif
        }
    }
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
