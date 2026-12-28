import SwiftUI
import AuthenticationServices
import LocalAuthentication
import VaultCore

struct UnlockGate {
    enum Page: Equatable { case loading, shortcut, password }
    var checkedBoxID: UUID?
    var localAuthAvailable = false
    var biometricsAvailable = true
    var allowsMacPassword = false
    var needsMasterConfirmation = false
    var usingPassword = false

    func shortcut(deviceEnabled: Bool, biometric: @autoclosure () -> (title: String, symbol: String)) -> (title: String, symbol: String)? {
        if allowsMacPassword { return (localAuthAvailable && biometricsAvailable ? L("Touch ID 或 Mac 登录密码") : L("Mac 登录密码"), "macbook") }
        return deviceEnabled && localAuthAvailable ? biometric() : nil
    }

    func page(for id: UUID, deviceEnabled: Bool) -> Page {
        guard checkedBoxID == id else { return .loading }
        return !usingPassword && !needsMasterConfirmation && (allowsMacPassword || deviceEnabled && localAuthAvailable)
            ? .shortcut : .password
    }

    mutating func activate(hasTypedPassword: Bool, localAuthAvailable: Bool, biometricsAvailable: Bool = true) {
        if hasTypedPassword { usingPassword = true }
        self.localAuthAvailable = localAuthAvailable
        self.biometricsAvailable = biometricsAvailable
    }

    mutating func handle(_ error: Error, localAuthAvailable: Bool) -> String? {
        if error as? VaultError == .masterConfirmationRequired { needsMasterConfirmation = true }
        else if !localAuthAvailable && !allowsMacPassword {
            self.localAuthAvailable = false
            usingPassword = true
        } else if (error as? LAError)?.code != .userCancel {
            usingPassword = true
            return L(error)
        }
        return nil
    }
}

struct UnlockSelection: Equatable {
    let box: UUID?
    let epoch: UUID
    let session: Session?
}

struct LocalAuthorizationRepairView: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let preview: LocalAuthorizationReset
    let onReset: () -> Void
    var body: some View {
        VaultRecoveryConfirmation(model: model, title: L("修复「%@」的本机解锁", session.box.name),
                                  explanation: effect, guidance: L("输入当前主密码以重置授权。保险箱中的条目会保留。"),
                                  actionLabel: L("重置本机授权"), perform: { core, password in
            try await core.resetLocalAuthorization(preview, session: session, password: password)
        }, onSuccess: onReset)
    }

    private var effect: String {
        #if os(macOS)
        L("此设备的授权记录未通过验证。重置会关闭本箱的本机验证解锁和软件 SSH 私钥快捷查看。")
        #else
        L("此设备的授权记录未通过验证。重置会关闭本箱在此设备上的生物识别解锁。")
        #endif
    }
}

struct VaultRecoveryConfirmation: View {
    @ObservedObject var model: VaultWorkspace
    let title: String
    let explanation: String
    let guidance: String
    let actionLabel: String
    let perform: (VaultStore, String) async throws -> Void
    let onSuccess: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var failure: String?

    var body: some View {
        ViewThatFits(in: .vertical) {
            fields
            ScrollView { fields }
        }
        #if os(macOS)
        .frame(width: 440)
        #endif
        .disabled(model.busy)
        .interactiveDismissDisabled(model.busy)
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(title).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            Text(explanation)
            Text(guidance)
            SecureField(L("当前保险箱主密码"), text: $password)
                .vaultPlainTextInput().onSubmit(submit)
            if let failure { Text(failure).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button(L("取消")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(actionLabel, action: submit)
                    .disabled(password.isEmpty).keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
    }

    private func submit() {
        guard !password.isEmpty, !model.busy else { return }
        let submitted = password
        password = ""
        failure = nil
        model.run { core in
            do {
                try await perform(core, submitted)
                return onSuccess
            } catch {
                return { failure = L(error) }
            }
        }
    }
}

#if os(macOS)
@MainActor @Observable
final class MacUnlockForm {
    var allowsPassword = false
    var allowsSSHPrivateKeyPassword = false
    var loginAlgorithm: DeviceEnvelopeAlgorithm? = .p256
    var sshAlgorithm: DeviceEnvelopeAlgorithm? = .p256
    var interval = MasterConfirmationInterval.never
    var masterPassword = ""
    private(set) var loaded = false
    private(set) var failure: String?

    func load(model: VaultWorkspace, session: Session) async {
        do {
            guard let store = model.store else { throw VaultError.locked }
            let status = try await store.localUnlockStatus(session.box)
            allowsSSHPrivateKeyPassword = status.allowsSSHPrivateKeyPassword
            allowsPassword = status.allowsMacPassword
            loginAlgorithm = status.allowsMacPassword ? status.loginAlgorithm : .p256
            sshAlgorithm = status.allowsSSHPrivateKeyPassword ? status.sshAlgorithm : .p256
            interval = status.interval
            loaded = true
        } catch { failure = L(error) }
    }

    func canSave(busy: Bool) -> Bool { loaded && !masterPassword.isEmpty && !busy }

    func save(model: VaultWorkspace, session: Session, onSaved: @escaping @MainActor () -> Void) {
        guard canSave(busy: model.busy) else { return }
        let password = masterPassword
        let allowPrivateKey = allowsSSHPrivateKeyPassword
        let allow = allowsPassword
        let period = interval
        let login = loginAlgorithm, ssh = sshAlgorithm
        masterPassword = ""
        failure = nil
        model.run { core in
            do {
                try await core.configureLocalUnlock(session, password: password, allowMacPassword: allow, interval: period, allowSSHPrivateKeyPassword: allowPrivateKey, loginAlgorithm: login, sshAlgorithm: ssh)
                return onSaved
            } catch {
                return { self.failure = L(error) }
            }
        }
    }
}

struct VaultSettingsSheet: View {
    enum Action {
        case password, localUnlock, repair, enroll, disable, diagnostics, rename, remove, done
        case register(DeviceEnvelopeAlgorithm), unregister
    }

    let box: Box
    @Binding var minutes: Int
    let busy: Bool
    let needsRepair: Bool
    let enrollment: BiometricEnrollment?
    let localAuthAvailable: Bool
    let autoFillConfigured: Bool
    let enrolledAlgorithmID: String?
    var autoFillNeedsReenrollment = false
    let algorithms: [DeviceEnvelopeAlgorithm]
    let autoFillIssue: String?
    let action: (Action) -> Void

    @Environment(\.scenePhase) private var phase
    @State var systemEnabled: Bool?
    @State private var settingsFailed = false
    @State private var confirmingDisable = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                VaultGlyph(symbol: "lock.square.stack", size: 42)
                VStack(alignment: .leading, spacing: 3) {
                    Text(L("保险箱设置")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                    Text(verbatim: box.name).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle).help(box.name)
                    VaultIDRow(id: box.id)
                }
            }
            ViewThatFits(in: .vertical) {
                sections.fixedSize(horizontal: false, vertical: true)
                ScrollView { sections }.scrollBounceBehavior(.basedOnSize)
            }
            .disabled(busy)
            Divider()
            HStack {
                Button(L("重命名…")) { action(.rename) }.disabled(busy)
                Button(L("从本机移除…"), role: .destructive) { action(.remove) }.disabled(busy)
                Spacer()
                Button(L("完成")) { action(.done) }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(22)
        .frame(width: 560)
        .frame(maxHeight: NSScreen.main.map { max(0, $0.visibleFrame.height - 80) })
        .fixedSize(horizontal: false, vertical: true)
        .task(id: phase) {
            guard phase == .active, autoFillConfigured else { return }
            let enabled = await ASCredentialIdentityStore.shared.state().isEnabled
            guard !Task.isCancelled else { return }
            systemEnabled = enabled
        }
        .confirmationDialog(L("停用「%@」的本机验证？", box.name), isPresented: $confirmingDisable, titleVisibility: .visible) {
            Button(L("停用"), role: .destructive) { action(.disable) }
            Button(L("取消"), role: .cancel) {}
        }
    }

    private var sections: some View {
        VStack(alignment: .leading, spacing: 16) {
            group(L("安全")) {
                row("lock", L("自动锁定"), L("仅对此 Mac 上的当前保险箱生效")) {
                    Picker(L("自动锁定"), selection: $minutes) {
                        ForEach(VaultWorkspace.lockIntervals, id: \.self) { Text(L("%d 分钟", $0)).tag($0) }
                    }.labelsHidden().pickerStyle(.menu).fixedSize()
                }
                Divider()
                row("key", L("主密码")) {
                    Button(L("修改…")) { action(.password) }.accessibilityLabel(L("修改主密码…"))
                }
            }
            group(L("本机解锁")) {
                if needsRepair {
                    row("exclamationmark.triangle", L("本机解锁设置需要修复"), color: VaultPalette.warning) {
                        Button(L("修复…")) { action(.repair) }
                    }
                } else {
                    row("touchid", L("本机验证"), biometricStatus) {
                        if localAuthAvailable {
                            Button(enrollment == nil ? L("启用…") : L("重新设置…")) { action(.enroll) }
                                .accessibilityLabel(enrollment == nil ? L("启用本箱本机验证…") : L("重新设置本箱本机验证…"))
                        }
                        if enrollment != nil {
                            Button(L("停用…"), role: .destructive) { confirmingDisable = true }
                                .accessibilityLabel(L("关闭本箱本机验证"))
                        }
                    }
                    Divider()
                    row("macbook", L("主密码确认周期"), L("定期再次要求验证保险箱主密码")) {
                        Button(L("设置…")) { action(.localUnlock) }.accessibilityLabel(L("本机解锁设置…"))
                    }
                }
            }
            group(L("自动填充")) {
                row("switch.2", L("系统自动填充"), systemStatus) {
                    if autoFillConfigured && systemEnabled == false {
                        Button(L("打开自动填充设置")) {
                            settingsFailed = false
                            Task {
                                do { try await ASSettingsHelper.openCredentialProviderAppSettings() }
                                catch { settingsFailed = true }
                            }
                        }
                    }
                }
                Divider()
                row("person.badge.key", L("当前保险箱"), registration) {
                    if autoFillConfigured {
                        AutoFillEnrollmentControl(enrolledAlgorithmID: enrolledAlgorithmID,
                            availableAlgorithms: algorithms, onEnrollAutoFill: { action(.register($0)) },
                            onDisableAutoFill: { action(.unregister) })
                    }
                    if !autoFillConfigured || autoFillIssue != nil {
                        Button(L("系统环境检测…")) { action(.diagnostics) }
                    }
                }
            }
        }
    }

    private var registration: String {
        if let autoFillIssue { return autoFillIssue }
        if let id = enrolledAlgorithmID {
            guard let algorithm = algorithms.first(where: { $0.rawValue == id }) else {
                return L("本箱系统填充算法（%@）本机不可用", id)
            }
            #if os(macOS)
            if autoFillNeedsReenrollment {
                return L("已登记（%@，需重新登记以支持 Mac 登录密码）", algorithm.displayName)
            }
            #endif
            return L("已登记（%@）", algorithm.displayName)
        }
        if autoFillConfigured && algorithms.isEmpty { return L("本机不可用") }
        return L("未登记")
    }

    private var biometricStatus: String {
        guard localAuthAvailable, enrollment?.isAvailableOnThisDevice != false else { return L("本机不可用") }
        guard let enrollment else { return L("未启用") }
        #if os(macOS)
        if !enrollment.allowsDevicePassword { return L("已启用（需重新设置以支持 Mac 登录密码）") }
        #endif
        return L("已启用")
    }

    private var systemStatus: String {
        guard autoFillConfigured else { return L("系统自动填充不可用（开发构建）") }
        guard let systemEnabled else { return L("正在检查系统自动填充…") }
        if systemEnabled { return L("已启用") }
        return settingsFailed ? L("在“系统设置” → “通用” → “自动填充与密码”中，打开“自动填充密码和通行密钥”，并启用 ZeroVault。") : L("未启用")
    }

    private func group(_ title: String, @ViewBuilder rows: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
            GroupBox {
                VStack(spacing: 0) { rows() }.padding(.horizontal, 6)
            }
        }
    }

    private func row(_ symbol: String, _ title: String, _ detail: String? = nil, color: Color = .accentColor,
                     @ViewBuilder controls: () -> some View) -> some View {
        HStack(spacing: 10) {
            Image(systemName: symbol).font(.title3).foregroundStyle(color).frame(width: 22).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if let detail { Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 0)
            HStack { controls() }.fixedSize()
        }
        .padding(.vertical, 8)
        .accessibilityElement(children: .contain)
    }
}

struct VaultManagementSheet: View {
    enum Action { case rename, backup, sync, settings, remove }
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let action: (Action) -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text(L("管理保险箱")).font(.title2.bold())
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
            HStack(spacing: 12) {
                Image(systemName: "lock.open.fill").font(.title2).foregroundStyle(Color.accentColor)
                    .frame(width: 44, height: 44).background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 11))
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: session.box.name).font(.headline).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    VaultIDRow(id: session.box.id)
                }
                Spacer()
                Button(L("重命名…")) { action(.rename) }
            }
            GroupBox {
                VStack(spacing: 10) {
                    HStack { Text(L("全部条目")); Spacer(); Text(String(model.groups.count)).monospacedDigit() }
                    HStack { Text(L("已删除")); Spacer(); Text(String(model.deletedCount)).monospacedDigit() }
                    Divider()
                    HStack {
                        Text(L("云同步"))
                        Spacer()
                        if let summary = model.vaultSyncSummary {
                            Text(summary.backend.displayName)
                            if !summary.enabled { Text(L("已暂停")).foregroundStyle(.secondary) }
                        } else {
                            Text(model.vaultSyncSettingsError ?? L("未配置")).foregroundStyle(.secondary)
                        }
                    }
                    if let date = model.vaultSyncSummary?.lastSyncedAt {
                        Text(L("最后同步 %@", L10n.timestamp(date))).font(.caption).foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .trailing)
                    }
                }.padding(8)
            }
            VStack(spacing: 12) {
                row("gearshape", L("保险箱设置"), .settings)
                row("square.and.arrow.up", L("导出加密备份…"), .backup)
                row("icloud", L("管理云同步…"), .sync)
            }
            Divider()
            Button(L("从本机移除…"), role: .destructive) { action(.remove) }
                .foregroundStyle(VaultPalette.danger)
            Text(L("仅移除此 Mac 上的保险箱。云端副本和其他设备不受影响。"))
                .font(.callout).foregroundStyle(.secondary)
        }
        .disabled(model.busy || model.cloudBusy || model.session != session)
        .padding(22).frame(width: 490)
        .task { await model.refreshCloudDomain(session) }
    }

    private func row(_ icon: String, _ text: String, _ choice: Action) -> some View {
        Button { action(choice) } label: {
            HStack {
                Image(systemName: icon).foregroundStyle(Color.accentColor).frame(width: 20)
                Text(text)
                Spacer()
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
            }.contentShape(Rectangle())
        }.buttonStyle(.plain)
    }
}

struct LocalVaultChangeSheet: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let removing: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var password = ""
    @State private var confirming = false
    @State var review: VaultStore.LocalRemovalPreview? = nil

    static func warning(for risk: VaultStore.LocalRemovalPreview.Risk) -> String? {
        switch risk {
        case .noConfirmedCopy: return L("没有已确认的云端副本。这可能是最后一份数据，请先导出并验证备份。")
        case .missing: return L("云端副本已丢失。这可能是最后一份数据，请先导出并验证备份。")
        case .migrating: return L("请先在本机完成或撤销同步迁移，再移除保险箱。")
        case .deleting: return L("云端删除尚未完成。这可能是最后一份数据，请先核对云端删除结果。")
        case .unconfirmedChanges: return L("部分更改可能只保存在此 Mac 上。移除前请先同步或验证备份。")
        case .synced: return nil
        }
    }
    @State private var problem: String?
    @State private var submitting = false

    private var nameCheck: VaultNameCheck {
        let others = model.boxes.filter { $0.id != session.box.id }
        return VaultNameCheck(name, localNames: Set(others.map { VaultName.key($0.name) }))
    }

    private var pendingChange: VaultWorkspace.LocalVaultChange? {
        if removing {
            guard let review, review.canRemove else { return nil }
            return .remove(review)
        }
        guard let proposed = nameCheck.value, proposed != session.box.name else { return nil }
        return .rename(proposed)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(removing ? L("从本机移除保险箱") : L("重命名保险箱")).font(.title2.bold())
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: session.box.name).font(.headline).textSelection(.enabled)
                VaultIDRow(id: session.box.id)
            }
            if removing {
                Text(L("本机保险箱及其全部版本历史将移入废纸篓。清空废纸篓前请确认已备份未同步的内容。云端副本、其他设备和已导出的备份不受影响。"))
                if let review, let warning = Self.warning(for: review.risk) {
                    Label(warning, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultPalette.warning).fixedSize(horizontal: false, vertical: true)
                }
                if let unconfirmed = review?.unconfirmed, unconfirmed > 0 {
                    Label(L("有 %d 个版本尚未确认上传。", unconfirmed), systemImage: "exclamationmark.triangle")
                        .foregroundStyle(VaultPalette.warning)
                }
                if review?.risk == .synced { Text(L("建议先导出并验证加密备份。")).foregroundStyle(.secondary) }
            } else {
                Text(L("保险箱 ID 保持不变。若使用本机别名，只会更改别名。其他保险箱的新名称会在重新解锁并同步后更新到其他设备。请更新引用旧箱名的项目配置。"))
                TextField(L("新保险箱名称"), text: $name)
                nameCheck.warning
            }
            SecureField(L("当前保险箱主密码"), text: $password).vaultPlainTextInput()
            if model.cloudBusy { Text(L("请等待本箱同步操作结束。")).foregroundStyle(.secondary) }
            if let problem { Text(problem).foregroundStyle(VaultPalette.danger) }
            HStack {
                if submitting { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("取消")) { dismiss() }.keyboardShortcut(.cancelAction)
                if removing {
                    Button(L("从本机移除…"), role: .destructive) { confirming = true }
                        .disabled(password.isEmpty || pendingChange == nil || model.busy || model.cloudBusy)
                } else {
                    Button(L("重命名"), action: submit).keyboardShortcut(.defaultAction)
                        .disabled(password.isEmpty || pendingChange == nil || model.busy || model.cloudBusy)
                }
            }
        }
        .padding(22).frame(width: 480)
        .disabled(submitting)
        .interactiveDismissDisabled(submitting)
        .onAppear { name = session.box.name }
        .task(id: session) {
            guard removing, let store = model.store else { return }
            do { review = try await store.localRemovalPreview(session) }
            catch { problem = L(error) }
        }
        .confirmationDialog(L("确定从本机移除「%@」？", session.box.name), isPresented: $confirming) {
            Button(L("从本机移除"), role: .destructive, action: submit)
            Button(L("取消"), role: .cancel) {}
        } message: {
            Text([review.flatMap { Self.warning(for: $0.risk) }, L("保险箱将移入 Mac 废纸篓，不会出现在应用的「已删除」中。")]
                .compactMap { $0 }.joined(separator: "\n"))
        }
    }

    private func submit() {
        guard !submitting, !password.isEmpty, !model.busy, !model.cloudBusy else { return }
        guard let change = pendingChange else { return }
        submitting = true
        problem = nil
        let submitted = password
        password = ""
        Task {
            defer { submitting = false }
            do {
                try await model.changeLocalVault(session, change: change, password: submitted)
                dismiss()
            } catch VaultError.changed where removing {
                review = nil
                problem = L("保险箱内容或同步状态已变化，请重新核对后再移除。")
                if let store = model.store {
                    do { review = try await store.localRemovalPreview(session) }
                    catch { problem = L(error) }
                }
            } catch { problem = L(error) }
        }
    }
}

struct MacUnlockSettings: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let onSaved: (Bool) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var form = MacUnlockForm()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L("「%@」的主密码确认周期", session.box.name)).font(.title2.bold())
            if form.allowsPassword {
                Toggle(L("允许用 Mac 登录密码解锁"), isOn: $form.allowsPassword)
                algorithmPicker(L("解锁算法"), selection: $form.loginAlgorithm)
            }
            if form.allowsSSHPrivateKeyPassword {
                Toggle(L("允许用 Mac 登录密码查看或复制软件 SSH 私钥"), isOn: $form.allowsSSHPrivateKeyPassword)
                algorithmPicker(L("私钥授权算法"), selection: $form.sshAlgorithm)
            }
            Picker(L("再次要求保险箱主密码"), selection: $form.interval) {
                Text(L("每 14 天")).tag(MasterConfirmationInterval.twoWeeks)
                Text(L("每 30 天")).tag(MasterConfirmationInterval.thirtyDays)
                Text(L("不定期要求")).tag(MasterConfirmationInterval.never)
            }
            Text(L("周期从上次验证主密码开始计算，到期后的下一次解锁需要主密码。"))
                .font(.callout).foregroundStyle(.secondary)
            SecureField(L("当前保险箱主密码"), text: $form.masterPassword)
                .vaultPlainTextInput()
                .onSubmit(save)
            if let failure = form.failure { Text(failure).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button(L("取消")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L("保存"), action: save).keyboardShortcut(.defaultAction)
                    .disabled(!form.canSave(busy: model.busy))
            }
        }
        .padding(24).frame(width: 440)
        .disabled(model.busy)
        .task { await form.load(model: model, session: session) }
    }

    private func algorithmPicker(_ title: String, selection: Binding<DeviceEnvelopeAlgorithm?>) -> some View {
        Picker(title, selection: selection) {
            if selection.wrappedValue?.canAttemptEnrollment != true {
                Text(L("保留当前算法（本机不可用）")).tag(selection.wrappedValue)
            }
            ForEach(DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment), id: \.self) { algorithm in
                Text(algorithm.displayName).tag(Optional(algorithm))
            }
        }
    }

    private func save() { form.save(model: model, session: session) { onSaved(form.allowsSSHPrivateKeyPassword); dismiss() } }
}
#endif

struct EnvelopeAlgorithmPicker: View {
    let title: String
    @Binding var selection: DeviceEnvelopeAlgorithm
    var body: some View {
        Picker(title, selection: $selection) {
            ForEach(DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment), id: \.self) { algorithm in
                Text(algorithm.displayName).tag(algorithm)
            }
        }
    }
}

struct SSHStoragePicker: View {
    @Binding var hardware: Bool

    var body: some View {
        Picker(L("密钥存储"), selection: $hardware) {
            Text(L("软件密钥")).tag(false)
            Text(L("SEP 硬件密钥")).tag(true)
        }
        .accessibilityIdentifier("ssh.storage")
    }
}
