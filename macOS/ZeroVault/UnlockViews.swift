import SwiftUI
import LocalAuthentication
import VaultCore

struct UnlockGate {
    enum Page: Equatable { case loading, shortcut, password }
    var checkedBoxID: UUID?
    var biometricsAvailable = false
    var allowsMacPassword = false
    var needsMasterConfirmation = false
    var usingPassword = false

    func shortcut(deviceEnabled: Bool, biometric: @autoclosure () -> (title: String, symbol: String)) -> (title: String, symbol: String)? {
        if allowsMacPassword { return (biometricsAvailable ? L("Touch ID 或 Mac 登录密码") : L("Mac 登录密码"), "macbook") }
        return deviceEnabled && biometricsAvailable ? biometric() : nil
    }

    func page(for id: UUID, deviceEnabled: Bool) -> Page {
        guard checkedBoxID == id else { return .loading }
        return !usingPassword && !needsMasterConfirmation && (allowsMacPassword || deviceEnabled && biometricsAvailable)
            ? .shortcut : .password
    }

    mutating func activate(hasTypedPassword: Bool, biometricsAvailable: Bool) {
        if hasTypedPassword { usingPassword = true }
        self.biometricsAvailable = biometricsAvailable
    }

    mutating func handle(_ error: Error, biometricsAvailable: Bool) -> String? {
        if error as? VaultError == .masterConfirmationRequired { needsMasterConfirmation = true }
        else if !biometricsAvailable && !allowsMacPassword {
            self.biometricsAvailable = false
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
        L("此设备的授权记录未通过验证。重置会关闭本箱的生物识别、Mac 登录密码解锁和软件 SSH 私钥快捷查看。")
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

struct MacUnlockSettings: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let onSaved: (Bool) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var form = MacUnlockForm()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L("「%@」的本机解锁", session.box.name)).font(.title2.bold())
            Toggle(L("允许用 Mac 登录密码解锁"), isOn: $form.allowsPassword)
            Text(L("知道这台 Mac 登录密码的人也能打开这个保险箱。此设置只适用于这台 Mac。"))
                .font(.callout).foregroundStyle(.secondary)
            Toggle(L("允许用 Mac 登录密码查看或复制软件 SSH 私钥"), isOn: $form.allowsSSHPrivateKeyPassword)
            if form.allowsPassword { algorithmPicker(L("解锁算法"), selection: $form.loginAlgorithm) }
            if form.allowsSSHPrivateKeyPassword { algorithmPicker(L("私钥授权算法"), selection: $form.sshAlgorithm) }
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
