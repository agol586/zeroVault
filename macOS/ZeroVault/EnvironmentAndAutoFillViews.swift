import SwiftUI
import AuthenticationServices
import CryptoKit
import LocalAuthentication
import VaultCore

enum EntryAutoFillStatus: Equatable {
    case unavailableBuild
    case conflict
    case unavailablePasskey
    case missingDomain
    case boxNotEnrolled(hasSupportedAlgorithm: Bool)
    case enrolledAlgorithmUnavailable(String)
    case enrolledNeedsReenrollment(String)
    case enrolled(algorithmName: String, domain: String)

    static func evaluate(entry: Entry,
                         hasConflict: Bool,
                         environmentConfigured: Bool,
                         enrolledAlgorithmID: String?,
                         autoFillNeedsReenrollment: Bool = false,
                         availableAlgorithms: [DeviceEnvelopeAlgorithm],
                         isPasskeyAvailableOnThisDevice: Bool = true) -> EntryAutoFillStatus? {
        guard [.login, .passkey].contains(entry.kind) else { return nil }
        if !environmentConfigured { return .unavailableBuild }
        if hasConflict { return .conflict }
        if entry.kind == .passkey && !isPasskeyAvailableOnThisDevice { return .unavailablePasskey }
        let normalizedDomain: String? = entry.service.flatMap {
            let trimmed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            return try? CredentialDomain.normalize(trimmed)
        }
        guard let domain = normalizedDomain else { return .missingDomain }
        guard let enrolledAlgorithmID else {
            return .boxNotEnrolled(hasSupportedAlgorithm: !availableAlgorithms.isEmpty)
        }
        let algorithmName = DeviceEnvelopeAlgorithm(rawValue: enrolledAlgorithmID)?.displayName ?? enrolledAlgorithmID
        guard availableAlgorithms.contains(where: { $0.rawValue == enrolledAlgorithmID }) else {
            return .enrolledAlgorithmUnavailable(algorithmName)
        }
        #if os(macOS)
        if autoFillNeedsReenrollment {
            return .enrolledNeedsReenrollment(algorithmName)
        }
        #endif
        return .enrolled(algorithmName: algorithmName, domain: domain)
    }

    var title: String {
        switch self {
        case .unavailableBuild: return L("系统自动填充不可用（开发构建）")
        case .conflict: return L("存在版本冲突，暂停系统填充")
        case .unavailablePasskey: return L("此通行密钥本机不可用于自动填充")
        case .missingDomain: return L("未填写关联域名，无法自动填充")
        case .boxNotEnrolled(true): return L("本箱尚未启用系统自动填充")
        case .boxNotEnrolled(false): return L("当前设备不支持系统填充设备信封")
        case .enrolledAlgorithmUnavailable(let name): return L("本箱系统填充算法（%@）本机不可用", name)
        case .enrolledNeedsReenrollment(let name): return L("本箱系统填充需要重新登记（%@）", name)
        case .enrolled(let algorithmName, _): return L("本箱已登记自动填充（%@）", algorithmName)
        }
    }

    var detail: String {
        switch self {
        case .unavailableBuild:
            return L("当前构建未配置 App Group 与签名，此条目可在应用内正常使用，但暂不能由系统自动填充。")
        case .conflict:
            return L("解决并保存唯一版本后，此条目会自动恢复参与系统填充。")
        case .unavailablePasskey:
            return L("该通行密钥绑定到其他设备，或当前系统不支持其签名算法。")
        case .missingDomain:
            return L("填写服务域名后，系统自动填充才能匹配到对应网站或应用。")
        case .boxNotEnrolled(true):
            return L("为当前保险箱登记系统填充后，此条目即可由系统自动填充。")
        case .boxNotEnrolled(false):
            return L("当前设备无法创建 Secure Enclave 设备信封，因此无法开启本箱系统填充。")
        case .enrolledAlgorithmUnavailable:
            return L("请在本机使用可用算法重新登记本箱系统填充。")
        case .enrolledNeedsReenrollment:
            return L("请重新登记本箱系统填充，以启用 Mac 登录密码验证。")
        case .enrolled(_, let domain):
            return L("已关联域名 %@。自动填充需要在系统设置中启用 ZeroVault。", domain)
        }
    }

    var symbol: String {
        switch self {
        case .unavailableBuild, .unavailablePasskey, .boxNotEnrolled(false): return "lock.slash"
        case .conflict, .enrolledAlgorithmUnavailable, .enrolledNeedsReenrollment: return "exclamationmark.triangle"
        case .missingDomain: return "globe"
        case .boxNotEnrolled(true): return "key.viewfinder"
        case .enrolled: return "checkmark.shield"
        }
    }

    var isMuted: Bool {
        switch self {
        case .unavailableBuild, .unavailablePasskey, .boxNotEnrolled(false), .missingDomain: return true
        case .conflict, .boxNotEnrolled(true), .enrolledAlgorithmUnavailable, .enrolledNeedsReenrollment, .enrolled: return false
        }
    }
}

struct EntryAutoFillBanner: View {
    let entry: Entry
    let hasConflict: Bool
    let environmentConfigured: Bool
    let enrolledAlgorithmID: String?
    var autoFillNeedsReenrollment = false
    let availableAlgorithms: [DeviceEnvelopeAlgorithm]
    let busy: Bool
    let onEditDomain: () -> Void
    let onEnroll: (DeviceEnvelopeAlgorithm) -> Void
    let onShowGuide: () -> Void
    @State private var passkeyAvailable = true

    private var status: EntryAutoFillStatus? {
        EntryAutoFillStatus.evaluate(
            entry: entry,
            hasConflict: hasConflict,
            environmentConfigured: environmentConfigured,
            enrolledAlgorithmID: enrolledAlgorithmID,
            autoFillNeedsReenrollment: autoFillNeedsReenrollment,
            availableAlgorithms: availableAlgorithms,
            isPasskeyAvailableOnThisDevice: passkeyAvailable
        )
    }

    @ViewBuilder private func action(for status: EntryAutoFillStatus) -> some View {
        switch status {
        case .unavailableBuild, .enrolled:
            Button(L("查看环境检测…"), action: onShowGuide)
                .buttonStyle(.bordered)
                .disabled(busy)
        case .missingDomain:
            Button(L("填写关联域名…"), action: onEditDomain)
                .buttonStyle(.bordered)
                .disabled(busy)
        case .boxNotEnrolled(true):
            enrollControl(title: L("启用本箱系统填充…"))
        case .enrolledAlgorithmUnavailable where !availableAlgorithms.isEmpty,
             .enrolledNeedsReenrollment where !availableAlgorithms.isEmpty:
            enrollControl(title: L("重新登记系统填充…"))
        default:
            EmptyView()
        }
    }

    @ViewBuilder private func enrollControl(title: String) -> some View {
        if availableAlgorithms.count == 1, let only = availableAlgorithms.first {
            Button(title) { onEnroll(only) }
                .buttonStyle(.bordered)
                .disabled(busy)
        } else if availableAlgorithms.count > 1 {
            Menu(title) {
                ForEach(availableAlgorithms, id: \.self) { algorithm in
                    Button(L("使用 %@", algorithm.displayName)) { onEnroll(algorithm) }
                }
            }
            .disabled(busy)
        }
    }

    var body: some View {
        if let status {
            let tint: Color? = switch status {
            case .enrolled: VaultPalette.teal
            case .conflict, .enrolledAlgorithmUnavailable, .enrolledNeedsReenrollment: .orange
            default: nil
            }
            let explanation = VStack(alignment: .leading, spacing: 4) {
                Label(status.title, systemImage: status.symbol)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(status.isMuted ? .secondary : .primary)
                Text(status.detail)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            let control = action(for: status)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    explanation.frame(minWidth: 180)
                    Spacer(minLength: 0)
                    control.fixedSize(horizontal: true, vertical: false)
                }
                VStack(alignment: .leading, spacing: 9) {
                    explanation
                    control
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            #if os(macOS)
            .padding(12)
            .vaultInsetPanel(tint: tint)
            #else
            .padding(.vertical, 4)
            #endif
            .task(id: entry) {
                guard entry.kind == .passkey else { return }
                passkeyAvailable = (try? VaultPasskey(entry: entry).isAvailableOnThisDevice) == true
            }
        }
    }
}

struct SystemEnvironmentCheckItem: Identifiable, Equatable {
    let id: String
    let title: String
    let supported: Bool?
    let summary: String
    var showsAutoFillSettings = false
}

struct SystemEnvironmentSection: Identifiable, Equatable {
    let id: String
    let title: String
    let items: [SystemEnvironmentCheckItem]
}

struct SystemEnvironmentReport: Equatable {
    let sections: [SystemEnvironmentSection]

    static func evaluate(
        appGroup: String?,
        keychainGroup: String?,
        systemAutoFillEnabled: Bool?,
        hasUnlockedBox: Bool,
        enrolledAutoFillAlgorithmID: String?,
        autoFillIssue: String? = nil,
        cloudContainerID: String?,
        cloudConnected: Bool,
        cloudConfigurationInvalid: Bool,
        secureEnclaveAvailable: Bool,
        hardwareSSHP384Available: Bool = false,
        biometricsAvailable: Bool,
        autoFillAuthenticationAvailable: Bool? = nil,
        autoFillNeedsReenrollment: Bool = false,
        availableEnvelopeAlgorithms: [DeviceEnvelopeAlgorithm],
        es256PasskeyAvailable: Bool,
        mldsa65PasskeyAvailable: Bool
    ) -> SystemEnvironmentReport {
        let groupsConfigured = appGroup != nil && keychainGroup != nil
        let groupSummary: String = if let appGroup, keychainGroup != nil {
            L("已配置共享组（%@），宿主与扩展可共享索引。", appGroup)
        } else {
            L("未配置 ZV_APP_GROUP 或 ZV_KEYCHAIN_GROUP，开发构建默认不启用共享扩展。")
        }

        let needsAutoFillSettings = groupsConfigured && systemAutoFillEnabled == false && autoFillIssue == nil
        let (autoFillSupported, autoFillSummary): (Bool?, String) = {
            guard groupsConfigured else {
                return (false, L("需先配置 App Group 与签名，再在系统设置中开启 ZeroVault 自动填充。"))
            }
            if let autoFillIssue { return (false, autoFillIssue) }
            guard let systemAutoFillEnabled else { return (nil, L("正在检查系统自动填充…")) }
            guard systemAutoFillEnabled else {
                #if os(macOS)
                return (false, L("在“系统设置” → “通用” → “自动填充与密码”中，打开“自动填充密码和通行密钥”，并启用 ZeroVault。"))
                #else
                return (false, L("应用已具备扩展配置，请在系统设置中开启 ZeroVault 自动填充。"))
                #endif
            }
            guard hasUnlockedBox else {
                return (false, L("系统设置已开启，解锁保险箱后可配置本箱填充。"))
            }
            guard !availableEnvelopeAlgorithms.isEmpty else {
                return (false, L("当前设备无法创建 Secure Enclave 设备信封，因此无法开启本箱系统填充。"))
            }
            guard let enrolledAutoFillAlgorithmID else {
                return (false, L("系统设置已开启，可为当前保险箱登记系统填充。"))
            }
            guard let algorithm = availableEnvelopeAlgorithms.first(where: { $0.rawValue == enrolledAutoFillAlgorithmID }) else {
                return (false, L("请在本机使用可用算法重新登记本箱系统填充。"))
            }
            #if os(macOS)
            if autoFillNeedsReenrollment {
                return (false, L("请在 ZeroVault 的保险箱设置中重新登记系统填充，以启用 Mac 登录密码验证。"))
            }
            #endif
            guard autoFillAuthenticationAvailable ?? biometricsAvailable else {
                #if os(macOS)
                return (false, VaultWorkspace.deviceOwnerAuthUnavailable)
                #else
                return (false, L("此保险箱已授权。自动填充需要生物识别，请在 Touch ID 或 Face ID 可用时重新检测。"))
                #endif
            }
            return (true, L("系统设置已开启，当前箱已登记（%@）。", algorithm.displayName))
        }()

        let validCloudContainer = cloudContainerID.flatMap { !$0.isEmpty && !$0.contains("$") ? $0 : nil }
        let iCloudSupported = validCloudContainer != nil && cloudConnected && !cloudConfigurationInvalid
        let iCloudSummary: String = {
            if cloudConfigurationInvalid {
                return L("CloudKit 容器配置无效，请检查签名与容器标识。")
            }
            if let validCloudContainer, cloudConnected {
                return L("已配置容器（%@），可进行端到端加密同步。", validCloudContainer)
            }
            return L("未配置 ZV_CLOUD_CONTAINER，当前为离线本机模式。")
        }()

        let p256Supported = availableEnvelopeAlgorithms.contains(.p256)
        let mlkemSupported = availableEnvelopeAlgorithms.contains(.mlkem768)
        let sshSummary = if !secureEnclaveAvailable {
            L("软件密钥支持 Ed25519、P-256、RSA 3072、ML-DSA-44 + Ed25519；当前不支持 SEP 硬件密钥。")
        } else if hardwareSSHP384Available {
            L("软件密钥支持 Ed25519、P-256、RSA 3072、ML-DSA-44 + Ed25519；硬件密钥支持 SEP P-256 和 P-384。")
        } else {
            L("软件密钥支持 Ed25519、P-256、RSA 3072、ML-DSA-44 + Ed25519；硬件密钥支持 SEP P-256。")
        }
        let passkeySummary: String = switch (es256PasskeyAvailable, mldsa65PasskeyAvailable) {
        case (true, true): L("支持 ES256 与后量子 ML-DSA-65（-49）。")
        case (true, false): L("支持 ES256；ML-DSA-65 需要 macOS 26 / iOS 26 及以上。")
        case (false, true): L("支持 ML-DSA-65（-49）。")
        case (false, false): L("当前运行环境不支持通行密钥注册。")
        }

        let passkeyAlgorithmsAvailable = es256PasskeyAvailable || mldsa65PasskeyAvailable
        let passkeyRegistrationSupported = passkeyAlgorithmsAvailable ? autoFillSupported : false
        let passkeyRegistrationSummary: String = {
            guard passkeyAlgorithmsAvailable else {
                return L("当前运行环境不支持通行密钥注册。")
            }
            guard groupsConfigured else {
                return L("需由网站或其它 App 通过系统凭据扩展发起注册（不可手动新建）；请先配置 App Group 与签名。")
            }
            #if os(macOS)
            if needsAutoFillSettings { return L("请先在上方启用 ZeroVault 系统自动填充。") }
            #endif
            guard autoFillSupported == true else { return autoFillSummary }
            return L("可由网站或其它 App 通过系统凭据扩展注册通行密钥（不可在应用内手动新建）。")
        }()

        return SystemEnvironmentReport(sections: [
            SystemEnvironmentSection(id: "capabilities", title: L("应用配置与系统能力"), items: [
                SystemEnvironmentCheckItem(
                    id: "group",
                    title: L("App Group 与 Keychain Group"),
                    supported: groupsConfigured,
                    summary: groupSummary
                ),
                SystemEnvironmentCheckItem(
                    id: "autofill",
                    title: L("系统自动填充（AutoFill）"),
                    supported: autoFillSupported,
                    summary: autoFillSummary,
                    showsAutoFillSettings: needsAutoFillSettings
                ),
                SystemEnvironmentCheckItem(
                    id: "passkey-registration",
                    title: L("通行密钥注册（Passkey）"),
                    supported: passkeyRegistrationSupported,
                    summary: passkeyRegistrationSummary
                ),
                SystemEnvironmentCheckItem(
                    id: "icloud",
                    title: L("iCloud 同步（CloudKit）"),
                    supported: iCloudSupported,
                    summary: iCloudSummary
                )
            ]),
            SystemEnvironmentSection(id: "hardware", title: L("本机硬件与授权"), items: [
                SystemEnvironmentCheckItem(
                    id: "sep",
                    title: "Apple Secure Enclave",
                    supported: secureEnclaveAvailable,
                    summary: secureEnclaveAvailable
                        ? L("硬件安全隔区可用，支持硬件绑定 SSH 密钥与设备信封。")
                        : L("当前设备或运行环境无法访问 Secure Enclave。")
                ),
                SystemEnvironmentCheckItem(
                    id: "biometrics",
                    title: L("生物识别（Touch ID / Face ID）"),
                    supported: biometricsAvailable,
                    summary: biometricsAvailable
                        ? L("本机生物识别可用，可用于快速解锁与敏感操作确认。")
                        : L("当前不可用（未录入、合盖或不支持），可使用主密码或登录密码。")
                )
            ]),
            SystemEnvironmentSection(id: "algorithms", title: L("算法支持"), items: [
                SystemEnvironmentCheckItem(
                    id: "envelope-p256",
                    title: L("设备信封：P-256"),
                    supported: p256Supported,
                    summary: p256Supported
                        ? L("支持通过 Secure Enclave 生成 P-256 设备信封。")
                        : L("需要可用的 Secure Enclave。")
                ),
                SystemEnvironmentCheckItem(
                    id: "envelope-mlkem768",
                    title: L("设备信封：ML-KEM-768（后量子）"),
                    supported: mlkemSupported,
                    summary: mlkemSupported
                        ? L("支持通过 Secure Enclave 生成后量子 ML-KEM-768 设备信封。")
                        : L("需要 macOS 26 / iOS 26 及以上系统与 Secure Enclave。")
                ),
                SystemEnvironmentCheckItem(
                    id: "ssh-algorithms",
                    title: L("SSH 密钥算法"),
                    supported: true,
                    summary: sshSummary
                ),
                SystemEnvironmentCheckItem(
                    id: "passkey-algorithms",
                    title: L("通行密钥（Passkey）算法"),
                    supported: es256PasskeyAvailable || mldsa65PasskeyAvailable,
                    summary: passkeySummary
                )
            ])
        ])
    }
}

struct SystemEnvironmentSheet: View {
    @ObservedObject var model: VaultWorkspace
    let environmentConfigured: Bool
    let enrolledAlgorithmID: String?
    var autoFillNeedsReenrollment = false
    let availableAlgorithms: [DeviceEnvelopeAlgorithm]
    let onEnrollAutoFill: (DeviceEnvelopeAlgorithm) -> Void
    let onDisableAutoFill: () -> Void
    var diagnosticsOnly = false
    var readAutoFillEnabled: @MainActor () async -> Bool = { await ASCredentialIdentityStore.shared.state().isEnabled }
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var systemAutoFillEnabled: Bool?
    #if os(macOS)
    @State private var settingsOpenFailed = false
    #endif
    @State private var biometricsAvailable = VaultStore.biometricsAvailable
    @State private var refreshToken = UUID()

    private var report: SystemEnvironmentReport {
        let groups = environmentConfigured ? ProviderStore.configuredGroups() : nil
        let cloudContainer = Bundle.main.object(forInfoDictionaryKey: "ZeroVaultCloudContainer") as? String
        return SystemEnvironmentReport.evaluate(
            appGroup: groups?.appGroup ?? (environmentConfigured ? "configured" : nil),
            keychainGroup: groups?.keychainGroup ?? (environmentConfigured ? "configured" : nil),
            systemAutoFillEnabled: systemAutoFillEnabled,
            hasUnlockedBox: model.session != nil,
            enrolledAutoFillAlgorithmID: enrolledAlgorithmID,
            autoFillIssue: model.autoFillIssue,
            cloudContainerID: cloudContainer,
            cloudConnected: model.cloud != nil,
            cloudConfigurationInvalid: model.cloudConfigurationInvalid,
            secureEnclaveAvailable: SecureEnclave.isAvailable,
            hardwareSSHP384Available: HardwareSSHAlgorithm.p384.isAvailable,
            biometricsAvailable: biometricsAvailable,
            autoFillAuthenticationAvailable: VaultStore.localAuthenticationAvailable,
            autoFillNeedsReenrollment: autoFillNeedsReenrollment,
            availableEnvelopeAlgorithms: availableAlgorithms,
            es256PasskeyAvailable: PasskeyAlgorithm.preferred(from: [PasskeyAlgorithm.es256.rawValue], hardwareBound: false) != nil,
            mldsa65PasskeyAvailable: PasskeyAlgorithm.preferred(from: [PasskeyAlgorithm.mldsa65.rawValue], hardwareBound: false) != nil
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                ForEach(report.sections) { section in
                    Section(section.title) {
                        ForEach(section.items) { item in
                            HStack(alignment: .top, spacing: 10) {
                                if let supported = item.supported {
                                    Image(systemName: supported ? "checkmark.circle.fill" : "minus.circle")
                                        .foregroundStyle(supported ? Color.green : Color.secondary)
                                        .imageScale(.medium)
                                        .padding(.top, 2)
                                        .accessibilityLabel(supported ? L("支持") : L("不支持"))
                                } else {
                                    ProgressView().controlSize(.small).accessibilityHidden(true)
                                }
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title).font(.body.weight(.medium))
                                    Text(item.summary)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                    #if os(macOS)
                                    if item.showsAutoFillSettings {
                                        Button {
                                            settingsOpenFailed = false
                                            Task {
                                                do { try await ASSettingsHelper.openCredentialProviderAppSettings() }
                                                catch { settingsOpenFailed = true }
                                            }
                                        } label: {
                                            Label(L("打开自动填充设置"), systemImage: "arrow.up.forward.app")
                                        }
                                        .buttonStyle(.link)
                                        .padding(.top, 4)
                                        if settingsOpenFailed {
                                            Text(L("无法打开系统设置，请按上方路径手动开启。"))
                                                .font(.footnote)
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    #endif
                                }
                                Spacer(minLength: 0)
                                if !diagnosticsOnly, item.id == "autofill", environmentConfigured, model.session != nil {
                                    AutoFillEnrollmentControl(enrolledAlgorithmID: enrolledAlgorithmID,
                                        availableAlgorithms: model.hasDamagedRevisions ? [] : availableAlgorithms,
                                        onEnrollAutoFill: onEnrollAutoFill, onDisableAutoFill: onDisableAutoFill)
                                        .disabled(model.busy)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Button(L("重新检测")) { refreshToken = UUID() }
                Spacer()
                Button(L("完成")) { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)
        }
        #if os(macOS)
        .frame(width: 520, height: 520)
        #endif
        .navigationTitle(L("系统环境检测"))
        .task(id: phase == .active ? refreshToken : nil) {
            guard phase == .active else { return }
            biometricsAvailable = VaultStore.biometricsAvailable
            guard environmentConfigured else { return }
            systemAutoFillEnabled = nil
            let enabled = await readAutoFillEnabled()
            guard !Task.isCancelled else { return }
            // The system may have been disabled when this vault was enrolled.
            if enabled && (model.suggestionsFailed || enrolledAlgorithmID != nil) {
                await model.refreshSystemIdentities()?.value
                guard !Task.isCancelled else { return }
            }
            systemAutoFillEnabled = enabled
        }
    }
}

struct AutoFillEnrollmentControl: View {
    let enrolledAlgorithmID: String?
    let availableAlgorithms: [DeviceEnvelopeAlgorithm]
    let onEnrollAutoFill: (DeviceEnvelopeAlgorithm) -> Void
    let onDisableAutoFill: () -> Void

    var body: some View {
        if availableAlgorithms.isEmpty {
            if enrolledAlgorithmID != nil {
                Button(L("停用"), role: .destructive, action: onDisableAutoFill)
            }
        } else {
            Menu(enrolledAlgorithmID == nil ? L("启用…") : L("切换…")) {
                ForEach(availableAlgorithms, id: \.self) { algorithm in
                    Button(enrolledAlgorithmID == algorithm.rawValue
                        ? L("重新登记 %@", algorithm.displayName)
                        : L("使用 %@", algorithm.displayName)) {
                        onEnrollAutoFill(algorithm)
                    }
                }
                if enrolledAlgorithmID != nil {
                    Divider()
                    Button(L("停用"), role: .destructive, action: onDisableAutoFill)
                }
            }
        }
    }
}

extension DeviceEnvelopeAlgorithm {
    var displayName: String {
        switch self {
        case .p256: return "P-256"
        case .mlkem768: return "ML-KEM-768"
        }
    }
}
