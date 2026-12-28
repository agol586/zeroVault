import SwiftUI
import CryptoKit
import LocalAuthentication
import VaultCore

enum VaultNameCheck: Equatable {
    case valid(String)
    case invalid(VaultError)

    init(_ input: String, localNames: Set<String>, source: String? = nil) {
        guard let display = try? VaultName.display(input) else { self = .invalid(.name); return }
        let key = VaultName.key(display)
        if let source, key == VaultName.key(source) { self = .invalid(.copyName) }
        else if localNames.contains(key) { self = .invalid(.duplicate) }
        else { self = .valid(display) }
    }

    var value: String? {
        if case .valid(let name) = self { return name }
        return nil
    }

    @ViewBuilder var warning: some View {
        if case .invalid(let error) = self {
            Label(L(error), systemImage: "exclamationmark.triangle")
                .font(.footnote).foregroundStyle(VaultPalette.warning)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

extension VaultPanel {
    func initialEntry(suggestedTag: String?) -> Entry? {
        guard case .edit(_, let revisions) = self else { return nil }
        if let first = revisions.first { return first.value }
        var entry = Entry(kind: .secret, title: "", secret: "")
        if let suggestedTag { entry.tags = [suggestedTag] }
        return entry
    }
}

struct WalletDraftState {
    private(set) var draft: WalletDraft?
    private(set) var revealID = UUID()
    private(set) var window: RevealWindow?

    mutating func updateBiometrics(ready: Bool, wordCount: Int) throws {
        guard ready else {
            revokeAccess()
            return
        }
        if draft == nil { draft = try WalletDraft(wordCount: wordCount) }
    }

    mutating func replace(wordCount: Int) throws {
        let replacement = try WalletDraft(wordCount: wordCount)
        revokeAccess()
        draft = replacement
    }

    mutating func authorize(_ id: UUID, at now: ContinuousClock.Instant = .now) {
        guard revealID == id, draft != nil else { return }
        revealID = UUID()
        window = RevealWindow(at: now)
    }

    mutating func transition(to phase: ScenePhase) {
        // Device authentication may briefly make the scene inactive.
        if phase == .background || (phase != .active && window != nil) { revokeAccess() }
    }

    mutating func expire(_ expired: RevealWindow) {
        if window == expired { revokeAccess() }
    }

    mutating func reset() {
        draft = nil
        revokeAccess()
    }

    private mutating func revokeAccess() {
        revealID = UUID()
        window = nil
    }
}

/// Only newly typed text has separators. Stored tag names are opaque values.
struct EntryTagDraft {
    private(set) var selected: [String]
    var input = ""

    var tags: [String] {
        guard !input.isEmpty else { return selected }
        return Entry.uniqueTags(selected + input.components(separatedBy: CharacterSet(charactersIn: ",，")))
    }

    mutating func toggle(_ tag: String) {
        selected = tags
        input = ""
        let key = VaultName.key(tag)
        if let index = selected.firstIndex(where: { VaultName.key($0) == key }) {
            selected.remove(at: index)
        } else {
            selected.append(tag)
        }
    }
}

private struct EntryTagEditor: View {
    @Binding var draft: EntryTagDraft
    let available: [String]

    var body: some View {
        VaultFormField(L("标签"), text: $draft.input, prompt: L("用逗号分隔多个标签"), fieldIdentifier: "entry.tags")
        let availableTags = Entry.uniqueTags(available + draft.selected)
        if !availableTags.isEmpty {
            let selectedKeys = Set(draft.tags.map(VaultName.key))
            VStack(alignment: .leading, spacing: 6) {
                Text(L("已有标签")).font(.footnote).foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)
                VaultBadgeFlow {
                    ForEach(availableTags, id: \.self) { tag in
                        let selected = selectedKeys.contains(VaultName.key(tag))
                        Button { draft.toggle(tag) } label: {
                            VaultBadge(title: tag, symbol: selected ? "checkmark" : "plus",
                                       foreground: selected ? VaultPalette.login : .primary,
                                       tint: selected ? VaultPalette.login : nil, wrap: true)
                                #if !os(macOS)
                                .frame(minWidth: 44, minHeight: 44)
                                #endif
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct EnvironmentAccessChange {
    let entry: Entry
    let message: String

    init?(from previous: [Entry], to entry: Entry) {
        guard let restrictions = entry.environmentRestrictions,
              let warning = restrictions.warning(replacing: previous.compactMap(\.environmentRestrictions))
        else { return nil }
        self.entry = entry
        message = warning
    }
}

enum SensitiveTextPurpose { case environment, secret }

enum EnvironmentInput: Equatable {
    case empty, invalid, valid(count: Int)

    init(_ text: String) {
        if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            self = .empty
        } else if let fields = try? EnvironmentSet.parse(text) {
            self = .valid(count: fields.count)
        } else {
            self = .invalid
        }
    }
}

struct SensitiveTextEditor<Trailing: View>: View {
    let purpose: SensitiveTextPurpose
    @ViewBuilder let trailing: () -> Trailing
    @Binding var text: String
    @State private var revealRequested: Bool
    @Environment(\.scenePhase) private var phase
    private var revealed: Bool { phase == .active && revealRequested }

    init(_ purpose: SensitiveTextPurpose, text: Binding<String>, isNew: Bool,
         @ViewBuilder trailing: @escaping () -> Trailing = { EmptyView() }) {
        self.trailing = trailing
        self.purpose = purpose
        _text = text
        _revealRequested = State(initialValue: isNew)
    }

    private var actionLabel: String {
        switch purpose {
        case .environment: revealed ? L("隐藏变量值") : L("显示并编辑变量值")
        case .secret: revealed ? L("隐藏私密文本") : L("显示并编辑私密文本")
        }
    }

    private var multilineEditor: some View {
        let placeholder = purpose == .secret ? L("输入 API Key、Token、恢复码或多行文本") : L("每行一个 NAME=value")
        return TextEditor(text: $text)
            .frame(height: purpose == .secret ? 84 : 120)
            .padding(4)
            .overlay(alignment: .topLeading) {
                if text.isEmpty {
                    Text(placeholder).foregroundStyle(.tertiary)
                        .padding(8).allowsHitTesting(false).accessibilityHidden(true)
                }
            }
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
            .accessibilityLabel(purpose == .secret ? L("私密文本") : placeholder)
            .accessibilityIdentifier(purpose == .secret ? "entry.secret" : "entry.environment")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                if purpose == .secret {
                    Text(L("私密文本"))
                    Spacer()
                    VaultIconAction(actionLabel, systemImage: revealed ? "eye.slash" : "eye") {
                        revealRequested.toggle()
                    }
                } else {
                    Button { revealRequested.toggle() } label: {
                        Label(actionLabel, systemImage: revealed ? "eye.slash" : "eye")
                    }
                }
                trailing()
            }
            if revealed {
                Group {
                    #if os(macOS)
                    multilineEditor.writingToolsBehavior(.disabled)
                    #else
                    if purpose == .secret {
                        multilineEditor
                    } else {
                        TextField(L("每行一个 NAME=value"), text: $text, axis: .vertical)
                            .labelsHidden()
                            .lineLimit(3...8)
                    }
                    #endif
                }
                    .font(.body.monospaced())
                    .vaultPlainTextInput()
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .privacySensitive()
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else if purpose == .secret {
                if !text.isEmpty { Text("••••••••••••").accessibilityLabel(L("已隐藏")) }
            }
            if purpose == .environment {
                switch EnvironmentInput(text) {
                case .invalid:
                    Label(L(AssetError.environment), systemImage: "exclamationmark.triangle")
                        .font(.footnote).foregroundStyle(VaultPalette.warning)
                        .fixedSize(horizontal: false, vertical: true)
                case .valid(let count) where !revealed:
                    Text(L("环境变量名（%d 个）", count)).font(.footnote).foregroundStyle(.secondary)
                default: EmptyView()
                }
            }
        }
        .resetRevealOnExit($revealRequested, phase: phase)
    }
}

// A retry can select the same URL before the previous provider callback returns.
struct SSHFileImport: Identifiable {
    let id = UUID()
    let url: URL
    let target: SSHFileTarget
    let presentationID: UUID

    @MainActor
    func isCurrent(_ pending: Self?, in model: VaultWorkspace) -> Bool {
        pending?.id == id && model.presentation?.id == presentationID &&
            model.session != nil && model.presentation?.session == model.session
    }
}

enum SSHFileTarget: Sendable {
    case privateKey, publicKey, certificate

    func wouldDiscardDraft(text: String, certificate: String, initial: Entry?, replacement: String) -> Bool {
        let current = self == .certificate ? certificate : text
        let saved = self == .certificate ? initial?.sshCertificate : initial?.secret
        return !current.isEmpty && !current.utf8.elementsEqual((saved ?? "").utf8) &&
            !current.utf8.elementsEqual(replacement.utf8)
    }

    func read(_ url: URL, pairedWith other: String) async throws -> String {
        let data = try await CoordinatedFileRead().read(at: url, as: .ssh)
        try Task.checkCancellation()
        return try validated(data, pairedWith: other)
    }

    func validated(_ data: Data, pairedWith other: String) throws -> String {
        guard let contents = String(data: data, encoding: .utf8) else { throw AssetError.key }
        switch self {
        case .publicKey:
            return try SSHPublicIdentity(contents).authorizedKey
        case .certificate:
            if other.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let cert = try SSHPublicIdentity(contents)
                guard cert.isCertificate else { throw AssetError.key }
            } else {
                guard try SSHIdentity(other).certificateBlob(contents) != nil else { throw AssetError.key }
            }
            return contents.trimmingCharacters(in: .whitespacesAndNewlines)
        case .privateKey:
            _ = try SSHIdentity(contents).certificateBlob(other)
            return contents
        }
    }
}

struct VaultForm: View {
    private enum SSHKeySource { case generate, importKey }

    let presentation: VaultPresentation
    private var panel: VaultPanel { presentation.panel }
    var isCurrent: Bool { model.presentation?.id == presentation.id && model.session == presentation.session }
    @ObservedObject var model: VaultWorkspace
    @Binding var biometricEnrollment: BiometricEnrollment?
    private var deviceEnabled: Bool { biometricEnrollment?.isAvailableOnThisDevice == true }
    let suggestedTag: String?
    let onSave: (UUID) -> Void
    @State private var tagDraft = EntryTagDraft(selected: [])
    @State private var accessChange: EnvironmentAccessChange?
    private var editedTags: [String] { tagDraft.tags }

    private enum FormField: Hashable {
        case name, password, confirm, current, secret, pin, puk, recovery

        var isPasswordLike: Bool {
            self != .name
        }
    }

    @FocusState private var focusedField: FormField?
    @State private var nameGuard = VaultFormNameGuard()
    @State private var name = ""
    @State private var pass = ""
    @State private var confirm = ""
    @State private var current = ""
    @State private var username = ""
    @State private var text = ""
    @State private var passwordClipboard = DraftClipboard()
    @State private var hardware = HardwareInventory()
    @State private var service = ""
    @State private var otp = ""
    @State private var certificate = ""
    @State private var sshComment: String?
    @State private var choosingSSHFile = false
    @State private var sshFileTarget = SSHFileTarget.privateKey
    @State private var sshImport: SSHFileImport?
    @State private var sshKeySource = SSHKeySource.generate
    @State private var sshAlgorithm = SSHAlgorithm.ecdsa
    @State private var hardwareSSH = false
    @State private var hardwareSSHAlgorithm = HardwareSSHAlgorithm.p256
    @State private var signingPolicy = VaultStore.defaultHardwareSSHPolicy
    @State private var biometricAlgorithm = DeviceEnvelopeAlgorithm.p256
    @State private var generateWallet = true
    @State private var walletWordCount = 24
    private enum DraftChange {
        case wallet(Int), walletMode(Bool), kind(Entry.Kind), sshSource(SSHKeySource), sshStorage(Bool)
        case sshImport(SSHFileTarget, String)

        var warning: String {
            switch self {
            case .wallet, .walletMode: L("当前未保存的助记词将被清除。")
            case .kind: L("切换类型将清除当前类型的内容，保留标题和标签。")
            case .sshImport: L("导入文件将替换此栏中未保存的内容。")
            case .sshSource, .sshStorage: L("当前未保存的私钥和证书将被清除。")
            }
        }
    }
    @State private var pendingChange: DraftChange?
    @State private var walletDraftState = WalletDraftState()
    @State private var kind = Entry.Kind.secret
    private var preview: RestorePreview? { model.restorePreview }
    @State private var restoreAsCopy = false
    private var forcesIndependentRestore: Bool {
        if case .restore(_, independent: true) = panel { return true }
        return false
    }
    @State private var deleting = false
    @State private var useMasterForBackup = false
    @State private var discarding = false
    @State private var loaded = false
    #if os(macOS)
    @State private var enableDeviceAuthentication = VaultStore.localAuthenticationAvailable
    #endif
    private var nameCheck: VaultNameCheck {
        VaultNameCheck(name, localNames: Set(model.boxes.map { VaultName.key($0.name) }),
                       source: preview?.name)
    }
    private var existingKey: Entry? {
        guard case .edit(_, let versions) = panel, let entry = versions.first?.value, entry.hasPrivateKey else { return nil }
        return entry
    }
    private var existingSeed: Entry? {
        guard case .edit(_, let versions) = panel, let entry = versions.first?.value, entry.kind == .seed else { return nil }
        return entry
    }
    private var savedSecret: String { existingKey?.secret ?? existingSeed?.secret ?? text }
    private var generatesHardwareSSH: Bool { sshKeySource == .generate && hardwareSSH }

    private func clearSSHKeyDraft() {
        text = ""
        certificate = ""
    }

    @ViewBuilder private var newSSHKeyFields: some View {
        Picker(L("密钥来源"), selection: Binding(get: { sshKeySource }, set: { source in
            guard source != sshKeySource else { return }
            requestChange(.sshSource(source))
        })) {
            Text(L("生成")).tag(SSHKeySource.generate)
            Text(L("导入")).tag(SSHKeySource.importKey)
        }
        .pickerStyle(.segmented)
        .accessibilityIdentifier("ssh.source")

        switch sshKeySource {
        case .generate:
            SSHStoragePicker(hardware: Binding(get: { hardwareSSH }, set: { hardware in
                guard hardware != hardwareSSH else { return }
                requestChange(.sshStorage(hardware))
            }))
            .pickerStyle(.segmented)

            if generatesHardwareSSH {
                let available = HardwareSSHAlgorithm.allCases.filter(\.isAvailable)
                let policyAvailable = signingPolicy.isAvailable
                if available.count > 1 {
                    Picker(L("生成算法"), selection: $hardwareSSHAlgorithm) {
                        ForEach(available, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    .accessibilityIdentifier("ssh.hardware.algorithm")
                } else {
                    Label(L("保存时在 Secure Enclave 生成 P-256 密钥"), systemImage: "cpu")
                }
                LabeledContent(L("签名策略"), value: signingPolicy.localizedLabel)
                if !SecureEnclave.isAvailable {
                    Text(L("当前设备或运行环境无法使用 Secure Enclave，暂时无法创建硬件密钥。"))
                } else if !policyAvailable {
                    #if os(macOS)
                    Text(L("macOS 当前无法验证设备所有者，暂时无法创建密钥。"))
                    #else
                    Text(L("当前无法使用生物识别，暂时无法创建硬件密钥。"))
                    #endif
                }
            } else {
                LabeledContent(L("生成算法")) {
                    HStack(spacing: 12) {
                        Picker(L("生成算法"), selection: $sshAlgorithm) {
                            ForEach(SSHAlgorithm.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                        .labelsHidden()
                        .disabled(!text.isEmpty)
                        if text.isEmpty {
                            Button(L("生成新密钥")) {
                                do { text = try SSHIdentity.generate(sshAlgorithm) }
                                catch { model.error = L(error) }
                            }
                            .buttonStyle(.bordered)
                        } else {
                            Label(L("密钥已生成"), systemImage: "checkmark.circle").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        case .importKey:
            VaultFormField(L("私钥"), text: $text, prompt: L("粘贴私钥"), kind: .secret, fieldIdentifier: "ssh.import.privateKey") {
                VaultIconAction(L("从文件导入私钥…"), systemImage: "square.and.arrow.down") {
                    sshFileTarget = .privateKey
                    choosingSSHFile = true
                }
            }
            .focused($focusedField, equals: .secret)
        }
    }

    @ViewBuilder private var sshCertificateFields: some View {
        DisclosureGroup(L("OpenSSH 用户证书（可选）")) {
            HStack(alignment: .top, spacing: 6) {
                TextField(L("粘贴证书内容"), text: $certificate, prompt: Text(L("粘贴证书内容")), axis: .vertical)
                    .labelsHidden()
                    .lineLimit(2...4)
                    .multilineTextAlignment(.leading)
                    .vaultPlainTextInput()
                    .textFieldStyle(.roundedBorder)
                VaultIconAction(L("从文件导入配套证书…"), systemImage: "square.and.arrow.down") {
                    sshFileTarget = .certificate
                    choosingSSHFile = true
                }
            }
        }
    }

    private var sshCommentField: Binding<String> {
        Binding {
            sshComment ?? (try? SSHIdentity(savedSecret))?.importedComment ?? ""
        } set: { sshComment = $0 }
    }

    private var walletBiometricsReady: Bool { !model.usesSampleStore && VaultStore.localAuthenticationAvailable && deviceEnabled }

    private var biometricAlgorithmPicker: some View {
        #if os(macOS)
        EnvelopeAlgorithmPicker(title: L("本机验证算法"), selection: $biometricAlgorithm).disabled(model.busy)
        #else
        EnvelopeAlgorithmPicker(title: L("生物识别解锁算法"), selection: $biometricAlgorithm).disabled(model.busy)
        #endif
    }

    private func enableBiometrics(closePanel: Bool) {
        model.enableBiometrics(for: presentation, password: current, algorithm: biometricAlgorithm) { enrollment in
            current = ""
            biometricEnrollment = enrollment
            if closePanel { model.panel = nil }
        }
    }

    private func requestChange(_ change: DraftChange) {
        let wouldDiscard: Bool
        switch change {
        case .wallet, .walletMode:
            wouldDiscard = walletDraftState.draft != nil || !text.isEmpty || !current.isEmpty
        case .sshImport(let target, let value):
            wouldDiscard = target.wouldDiscardDraft(text: text, certificate: certificate, initial: initialEntry, replacement: value)
        case .sshSource, .sshStorage:
            wouldDiscard = !text.isEmpty || !certificate.isEmpty
        case .kind:
            wouldDiscard = walletDraftState.draft != nil || hardware != HardwareInventory() ||
                [text, username, service, otp, certificate, sshComment ?? "", current].contains { !$0.isEmpty }
        }
        if wouldDiscard { pendingChange = change }
        else { applyChange(change) }
    }

    private func applyChange(_ change: DraftChange) {
        guard isCurrent, !model.busy, !model.lockIfExpired() else { return }
        model.error = nil
        switch change {
        case .kind(let choice): applyKind(choice)
        case .sshImport(let target, let value):
            guard target == sshFileTarget, acceptsSSHFile else { return }
            if target == .certificate { certificate = value } else { text = value }
        case .sshSource(let source):
            clearSSHKeyDraft()
            sshKeySource = source
        case .sshStorage(let hardware):
            clearSSHKeyDraft()
            hardwareSSH = hardware
        case .walletMode(let enabled): generateWallet = enabled
        case .wallet(let count):
            guard walletBiometricsReady else { return }
            do {
                try walletDraftState.replace(wordCount: count)
                walletWordCount = count
            } catch { model.error = L(error) }
        }
    }

    private func refreshWallet(ready: Bool) {
        let needsDraft = walletDraftState.draft == nil
        do {
            try walletDraftState.updateBiometrics(ready: ready, wordCount: walletWordCount)
            if needsDraft, walletDraftState.draft != nil { model.error = nil }
        } catch {
            model.error = L(error)
        }
    }

    private var walletEditor: some View {
        Group {
            if model.usesSampleStore {
                Label(L("示例保险箱不保存钱包或助记词。"), systemImage: "lock")
                    .accessibilityIdentifier("wallet.sampleCreationUnavailable")
            } else if let existingSeed {
                Label(existingSeed.walletAddresses == nil ? L("助记词已保存") : L("钱包助记词已保存"), systemImage: "lock")
                if existingSeed.walletAddresses == nil {
                    VaultFormField(L("替换助记词（可选）"), text: $text, prompt: L("输入新的助记词"), kind: .secret)
                        .focused($focusedField, equals: .secret)
                }
            } else {
                Picker(L("方式"), selection: Binding(get: { generateWallet }, set: { enabled in
                    if enabled != generateWallet { requestChange(.walletMode(enabled)) }
                })) {
                    Text(L("生成离线钱包")).tag(true)
                    Text(L("导入助记词")).tag(false)
                }.pickerStyle(.segmented).disabled(model.busy)
                if generateWallet {
                    if let problem = VaultStore.localAuthenticationStatus.unavailableGuidance {
                        Label(problem, systemImage: "lock")
                            .accessibilityIdentifier("wallet.recoveryUnavailable")
                    } else if !deviceEnabled {
                        let setupTitle: String = {
                            #if os(macOS)
                            L("先为本箱启用本机验证")
                            #else
                            L("先为本箱启用生物识别")
                            #endif
                        }()
                        let setupAction: String = {
                            #if os(macOS)
                            L("启用本机验证…")
                            #else
                            L("启用生物识别…")
                            #endif
                        }()
                        DisclosureGroup(setupTitle) {
                            biometricAlgorithmPicker
                            VaultFormField(L("当前主密码"), text: $current, prompt: L("输入当前主密码"), kind: .password)
                                .focused($focusedField, equals: .current)
                            Button(setupAction) { enableBiometrics(closePanel: false) }
                                .disabled(current.isEmpty || model.busy)
                        }.accessibilityIdentifier("wallet.recoverySetup")
                    } else {
                        Picker(L("助记词长度"), selection: Binding(get: { walletWordCount }, set: { count in
                            if count != walletWordCount { requestChange(.wallet(count)) }
                        })) {
                            Text(L("12 词 · 128 bit")).tag(12)
                            Text(L("24 词 · 256 bit")).tag(24)
                        }.accessibilityIdentifier("wallet.words").disabled(model.busy)
                        Button {
                            requestChange(.wallet(walletWordCount))
                        } label: {
                            Label(L("重新生成"), systemImage: "arrow.clockwise")
                        }.disabled(model.busy)
                        if let walletDraft = walletDraftState.draft {
                            if let window = walletDraftState.window, window.valid() {
                                HoldToRevealSecret(secret: walletDraft.phrase, window: window, wordCount: walletWordCount)
                                    .id(walletDraftState.revealID)
                            } else if let session = presentation.session {
                                Button(L("验证后可按住查看助记词…")) {
                                    guard isCurrent else { return }
                                    let revealID = walletDraftState.revealID
                                    let draftTitle = name
                                    model.runMnemonicReveal(for: presentation) { store in
                                        try await store.authorizeWalletDraft(session, title: draftTitle)
                                        return { walletDraftState.authorize(revealID) }
                                    }
                                }.disabled(model.busy)
                            }
                            WalletAddressRows(addresses: walletDraft.addresses)
                        }
                        HStack(spacing: 2) {
                            Text(L("保存后可复制主网收款地址")).font(.footnote).foregroundStyle(.secondary)
                            #if os(macOS)
                            VaultInfoTip(L("验证本机身份并保存后可复制主网收款地址。BIP-39 附加口令为空。"))
                            #else
                            VaultInfoTip(L("验证生物识别并保存后可复制主网收款地址。BIP-39 附加口令为空。"))
                            #endif
                        }
                    }
                } else {
                    VaultFormField(L("助记词"), text: $text, prompt: L("输入助记词"), kind: .secret)
                        .focused($focusedField, equals: .secret)
                }
            }
        }
        .onAppear {
            if existingSeed == nil && generateWallet { refreshWallet(ready: walletBiometricsReady) }
        }
        .onChange(of: walletBiometricsReady) { _, ready in
            if existingSeed == nil && generateWallet { refreshWallet(ready: ready) }
        }
        .onChange(of: generateWallet) { _, enabled in
            text = ""
            current = ""
            if enabled { refreshWallet(ready: walletBiometricsReady) } else { walletDraftState.reset() }
        }
        .onChange(of: phase) { _, value in walletDraftState.transition(to: value) }
        .onDisappear { walletDraftState.transition(to: .background) }
        .onRevealExpiry(walletDraftState.window) { walletDraftState.expire($0) }
    }

    @State private var initialEntry: Entry?
    private var dirtyEditor: Bool {
        guard let base = initialEntry else { return false }
        return kind != base.kind || name != base.title || !savedSecret.utf8.elementsEqual(base.secret.utf8) ||
            editedTags != base.tags || username != base.username || service != (base.uri ?? base.service ?? "") ||
            !otp.utf8.elementsEqual((base.otp ?? "").utf8) ||
            certificate != (base.sshCertificate ?? "") || sshComment != base.sshComment ||
            hardware != (base.hardware ?? HardwareInventory()) ||
            (existingSeed != nil && !text.isEmpty)
    }
    @Environment(\.scenePhase) private var phase

    private var isNewEntry: Bool {
        if case .edit(_, let revisions) = panel { return revisions.isEmpty }
        return false
    }

    private var title: String {
        switch panel {
        case .create: L("新建保险箱")
        case .edit(_, let versions): versions.isEmpty ? L("新建条目") : L("编辑%@", kind.localizedLabel)
        case .password: L("修改主密码")
        #if os(macOS)
        case .biometrics: L("启用本箱本机验证")
        #else
        case .biometrics: L("启用本箱生物识别")
        #endif
        case .backup: L("导出加密备份")
        case .restore: preview == nil ? L("打开加密备份") : L("核对恢复目标")
        }
    }
    private var panelSymbol: String {
        switch panel {
        case .create: "lock.square.stack"
        case .edit: kind.typeAppearance.symbol
        case .backup: "archivebox"
        case .restore: "arrow.counterclockwise"
        case .password: "key"
        case .biometrics: "touchid"
        }
    }

    private var panelContext: String {
        switch panel {
        case .restore:
            if let preview { return L("已验证备份 · %@", preview.name) }
            return L("输入导出时设置的备份口令")
        case .create: return L("本机保险箱")
        default: return model.selected?.name ?? ""
        }
    }
    private var needsNewPassword: Bool {
        switch panel {
        case .create, .password, .backup: return true
        case .restore: return preview?.route == .new || preview?.route == .independent
        case .edit, .biometrics: return false
        }
    }
    private var actionLabel: String {
        switch panel {
        case .restore:
            guard let preview else { return L("验证备份") }
            if case .unlock = preview.route { return L("解锁目标箱") }
            switch preview.route {
            case .new: return L("恢复为「%@」", preview.name)
            case .independent: return name.isEmpty ? L("恢复副本") : L("恢复为「%@」", name)
            case .merge(let box): return preview.hasChanges ? L("合并到「%@」", box.name) : L("完成")
            case .unlock: return L("解锁目标箱")
            }
        case .backup: return L("选择保存位置…")
        case .create: return L("创建")
        case .edit(_, let revisions):
            if !revisions.isEmpty { return L("保存更改") }
            if kind == .seed && generateWallet { return L("验证并保存钱包") }
            return L("保存到「%@」", model.selected?.name ?? "")
        default: return L("保存")
        }
    }
    private var passwordsMatch: Bool { VaultPasswordPolicy.matches(pass, confirmation: confirm) }
    private var valid: Bool {
        if !isCurrent || model.busy || sshImport != nil { return false }
        if needsNewPassword && (!VaultPasswordPolicy.accepts(pass) || !passwordsMatch) { return false }
        switch panel {
        case .create: return nameCheck.value != nil
        case .edit:
            let titled = !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if kind == .ssh, existingKey == nil {
                return titled && (generatesHardwareSSH ? signingPolicy.isAvailable : !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            if kind == .login { return titled && (!text.isEmpty || !otp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) }
            if kind == .environment {
                guard case .valid = EnvironmentInput(text) else { return false }
                return titled
            }
            if [.secret, .sharedNote, .sshPublic].contains(kind) {
                return titled && !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
            if kind == .seed, model.usesSampleStore { return false }
            if kind == .seed, existingSeed == nil {
                if generateWallet { return titled && walletBiometricsReady && walletDraftState.draft != nil }
                return titled && !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
            return titled
        case .password: return !current.isEmpty
        case .biometrics: return !current.isEmpty && biometricAlgorithm.canAttemptEnrollment
        case .backup: return (deviceEnabled && !useMasterForBackup) || !current.isEmpty
        case .restore:
            guard let preview else { return !pass.isEmpty }
            switch preview.route {
            case .unlock: return !pass.isEmpty
            case .independent: return nameCheck.value != nil
            default: return true
            }
        }
    }

    private func multilineEntryField(_ title: String, lines: ClosedRange<Int>) -> some View {
        TextField(title, text: $text, prompt: Text(title), axis: .vertical)
            .labelsHidden()
            .multilineTextAlignment(.leading)
            .lineLimit(lines)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VaultHeading(title: title, subtitle: panelContext, symbol: panelSymbol)
            Divider()
            Form {
                formContent
                if needsNewPassword { newPasswordSection }
            }
            .formStyle(.grouped)
            .disabled(model.busy || sshImport != nil)
            formErrorSection
            formFooter
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: isNewEntry ? 620 : 440, idealWidth: isNewEntry ? 680 : 490,
               minHeight: isNewEntry ? 660 : 420, idealHeight: isNewEntry ? 700 : 530)
        #endif
        .fileImporter(isPresented: $choosingSSHFile, allowedContentTypes: [.data], onCompletion: handleSSHFileImport)
        .task(id: sshImport?.id) { [sshImport] in
            if let sshImport { await importSSHFile(sshImport) }
        }
        .interactiveDismissDisabled(model.busy || dirtyEditor)
        .onChange(of: focusedField) { _, field in
            nameGuard.focusChanged(isName: field == .name, isPassword: field?.isPasswordLike == true)
        }
        .onChange(of: name) { oldValue, newValue in
            guard loaded else { return }
            let resolved = nameGuard.reconcile(oldValue: oldValue, newValue: newValue, nameFocused: focusedField == .name)
            if resolved != newValue { name = resolved }
        }
        .onChange(of: [name, pass, confirm, current, username, text, tagDraft.input, service, otp, certificate, sshComment ?? ""]) { _, _ in _ = model.recordActivity() }
        .onChange(of: tagDraft.selected) { _, _ in _ = model.recordActivity() }
        .onChange(of: hardware) { _, _ in _ = model.recordActivity() }
        .onAppear(perform: loadInitialState)
        .confirmationDialog(L("替换当前草稿？"), isPresented: Binding(
            get: { pendingChange != nil }, set: { if !$0 { pendingChange = nil } }
        ), titleVisibility: .visible, presenting: pendingChange) { change in
            Button(L("替换草稿"), role: .destructive) { applyChange(change) }
            Button(L("取消"), role: .cancel) {}
        } message: { change in
            Text(change.warning)
        }
        .confirmationDialog(L("放弃未保存的更改？"), isPresented: $discarding) {
            Button(L("放弃更改"), role: .destructive) { if isCurrent { model.error = nil; model.panel = nil } }
            Button(L("继续编辑"), role: .cancel) {}
        }
        .modifier(SheetPrivacy())
    }

    @ViewBuilder private var formContent: some View {
        switch panel {
        case .create: createVaultSection
        case .biometrics: biometricsSection
        case .password: passwordSection
        case .edit(_, let revisions): editEntrySection(revisions: revisions)
        case .backup: backupSection
        case .restore: restoreSection
        }
    }

    @ViewBuilder private var createVaultSection: some View {
        Section(L("保险箱信息")) {
            VaultFormField(L("保险箱名称"), text: $name, prompt: L("输入保险箱名称"), fieldIdentifier: "vault.name")
                .focused($focusedField, equals: .name)
            if !name.isEmpty, nameCheck.value == nil { nameCheck.warning }
            else { Text(L("使用易于辨认的名称，方便在备份和恢复时区分保险箱。")).font(.footnote).foregroundStyle(.secondary) }
        }
        #if os(macOS)
        if VaultStore.localAuthenticationAvailable {
            Section(L("本机验证")) {
                Toggle(L("同时启用本机验证（Touch ID 或 Mac 登录密码）"), isOn: $enableDeviceAuthentication)
                    .disabled(model.busy)
                Text(L("用于快捷解锁、查看敏感内容以及授权 SSH、CLI 和 MCP 请求。"))
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        #endif
    }

    @ViewBuilder private var biometricsSection: some View {
        if let enrolledAlgorithmID = biometricEnrollment?.algorithmIdentifier {
            LabeledContent(L("本箱当前算法"), value: DeviceEnvelopeAlgorithm(rawValue: enrolledAlgorithmID)?.displayName ?? enrolledAlgorithmID)
        }
        biometricAlgorithmPicker
        VaultFormField(L("当前主密码"), text: $current, prompt: L("输入当前主密码"), kind: .password)
            .focused($focusedField, equals: .current)
    }

    @ViewBuilder private var passwordSection: some View {
        VaultFormField(L("当前主密码"), text: $current, prompt: L("输入当前主密码"), kind: .password)
            .focused($focusedField, equals: .current)
    }

    private func selectKind(_ choice: Entry.Kind) {
        guard kind != choice else { return }
        requestChange(.kind(choice))
    }

    private func applyKind(_ choice: Entry.Kind) {
        passwordClipboard.invalidate(in: model)
        text = ""; certificate = ""; sshComment = nil; hardware = HardwareInventory(); username = ""; service = ""; otp = ""
        if kind == .seed { walletDraftState.reset(); current = "" }
        if choice == .ssh {
            sshKeySource = .generate
            signingPolicy = VaultStore.defaultHardwareSSHPolicy
            sshAlgorithm = .ecdsa
            hardwareSSHAlgorithm = .p256
            hardwareSSH = VaultStore.localAuthenticationAvailable
        }
        kind = choice
    }

    @ViewBuilder private func editEntrySection(revisions: [Revision]) -> some View {
        Section {
            if revisions.isEmpty {
                Picker(L("类型"), selection: Binding(get: { kind.creationKind }, set: selectKind)) {
                    ForEach(Entry.Kind.creatable, id: \.self) { choice in
                        Label(choice.creationLabel, systemImage: choice.typeAppearance.symbol).tag(choice)
                    }
                }
                .accessibilityIdentifier("entry.kind")
                if kind.creationKind == .ssh {
                    Picker(L("SSH 密钥"), selection: Binding(get: { kind }, set: selectKind)) {
                        Text(L("私钥")).tag(Entry.Kind.ssh)
                        Text(L("SSH 公钥 / 证书")).tag(Entry.Kind.sshPublic)
                    }
                    .pickerStyle(.segmented)
                }
            }
            VaultFormField(L("名称"), text: $name, prompt: L("输入名称"), fieldIdentifier: "entry.title")
                .focused($focusedField, equals: .name)
        }
        Section {
            entryKindFields
        } header: {
            if !kind.isCredential { Text(kind.localizedLabel) }
        }
        Section {
            EntryTagEditor(draft: $tagDraft, available: model.availableTags)
        }
        if let saved = revisions.first?.value {
            Button(L("删除条目…"), role: .destructive) { deleting = true }
                .confirmationDialog(L("从「%@」删除「%@」？", model.selected?.name ?? "", saved.title),
                                    isPresented: $deleting, titleVisibility: .visible) {
                    Button(L("删除"), role: .destructive) { save(nil) }
                } message: {
                    Text(L("「%@」可以从已删除条目的版本历史中恢复。", saved.title))
                }
        }
    }

    @ViewBuilder private var entryKindFields: some View {
        switch kind {
        case .sharedNote: multilineEntryField(L("正文"), lines: 10...18)
        case .secret, .login:
            VaultFormField(L("URI（可选）"), text: $service, prompt: L("例如 https://example.com"), fieldIdentifier: "entry.uri")
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
            if kind == .login {
                VaultFormField(L("用户名"), text: $username, prompt: L("输入用户名或邮箱"), kind: .username)
            }
            CredentialValueField(isLogin: kind == .login, isNew: isNewEntry, password: Binding(get: { text }, set: { value in
                passwordClipboard.replace(&text, with: value, in: model)
            }), feedbackID: passwordClipboard.feedbackID) { value in
                isCurrent && passwordClipboard.copy(value, in: model, session: presentation.session)
            }
            if kind == .login {
                VaultFormField(L("动态验证码（可选）"), text: $otp, prompt: L("输入 Base32 密钥或 otpauth://"),
                               kind: .secret, revealable: true, revealLabel: L("密钥"), fieldIdentifier: "entry.otp")
            }
            let remaining = passwordClipboard.remaining(in: model)
            if remaining > 0 {
                Text(L("剪贴板将在 %d 秒后清除", remaining)).font(.footnote)
            }
        case .hardware:
            VaultFormField(L("序列号"), text: $hardware.serial, prompt: L("输入序列号"))
            VaultFormField("PIN", text: $hardware.pin, prompt: L("输入 PIN"), kind: .secret)
                .focused($focusedField, equals: .pin)
            VaultFormField("PUK", text: $hardware.puk, prompt: L("输入 PUK"), kind: .secret)
                .focused($focusedField, equals: .puk)
            VaultFormField(L("恢复码"), text: $hardware.recovery, prompt: L("输入恢复码"), kind: .secret)
                .focused($focusedField, equals: .recovery)
            VaultFormField(L("已绑定服务"), text: $hardware.services, prompt: L("输入已绑定服务"))
        case .passkey: Text(L("通行密钥由系统注册。私钥字段受保护。"))
        case .environment:
            SensitiveTextEditor(.environment, text: $text, isNew: isNewEntry)
            Text(L("获批后，zv run 启动的进程可以读取所选变量的明文。"))
                .font(.footnote).foregroundStyle(.secondary)
        case .seed: walletEditor
        case .sshPublic:
            HStack(alignment: .top, spacing: 6) {
                TextField(L("OpenSSH 公钥或用户证书"), text: $text, prompt: Text(L("OpenSSH 公钥或用户证书")), axis: .vertical)
                    .labelsHidden()
                    .multilineTextAlignment(.leading)
                    .lineLimit(2...6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                VaultIconAction(L("从文件导入…"), systemImage: "square.and.arrow.down") {
                    sshFileTarget = .publicKey
                    choosingSSHFile = true
                }
            }
        case .ssh:
            if let existingKey {
                LabeledContent(L("私钥"), value: L("只读"))
                if let identity = try? SSHIdentity(existingKey.secret) {
                    Text(identity.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                }
            } else {
                newSSHKeyFields
            }
            VaultFormField(L("公钥注释（邮箱或名字）"), text: sshCommentField, prompt: L("例如 user@example.com"),
                           fieldIdentifier: "ssh.comment")
            if existingKey != nil || !generatesHardwareSSH {
                sshCertificateFields
            }
        }
    }

    @ViewBuilder private var backupSection: some View {
        Section(L("备份内容")) {
            LabeledContent(L("当前条目"), value: String(model.groups.count))
            LabeledContent(L("文件名"), value: L("箱名和导出时间（本地时间）"))
        }
        Section(L("验证导出身份")) {
            if deviceEnabled { Toggle(L("使用当前主密码验证导出"), isOn: $useMasterForBackup) }
            if !deviceEnabled || useMasterForBackup {
                VaultFormField(L("当前主密码"), text: $current, prompt: L("输入当前主密码"), kind: .password)
                    .focused($focusedField, equals: .current)
            } else {
                #if os(macOS)
                Label(L("选择保存位置前将请求本机身份验证"), systemImage: "lock.shield")
                #else
                Label(L("选择保存位置前将请求生物识别"), systemImage: "touchid")
                #endif
            }
        }
    }

    @ViewBuilder private var restoreSection: some View {
        if let preview {
            Section(L("备份来源")) {
                LabeledContent(L("箱名"), value: preview.name)
                VaultIdentifier(L("保险箱 ID"), preview.sourceID)
                if let date = preview.exportedAt { LabeledContent(L("备份时间"), value: L10n.timestamp(date, time: .standard)) }
            }
            Section(L("本机目标")) {
                switch preview.route {
                case .new: Text(L("按原名新建保险箱，并设置本机主密码。"))
                case .independent:
                    Text(restoreAsCopy ? L("为备份中的条目和历史设置新的箱名与主密码。") : L("本机保险箱与备份的身份或名称不匹配。请为独立副本命名并设置主密码。"))
                    VaultFormField(L("副本名称"), text: $name, prompt: L("输入新的副本名称"))
                        .focused($focusedField, equals: .name)
                    if !name.isEmpty { nameCheck.warning }
                case .unlock(let box):
                    VaultFormField(L("「%@」的主密码", box.name), text: $pass, prompt: L("输入主密码"), kind: .password)
                        .focused($focusedField, equals: .password)
                case .merge(let box): LabeledContent(L("合并目标"), value: box.name)
                }
                if preview.route != .independent {
                    Button(L("改为恢复独立副本…")) {
                        model.updateRestorePreview(for: presentation) { store in
                            try await store.previewIndependentCopy(insteadOf: preview)
                        } onSuccess: {
                            restoreAsCopy = true
                            pass = ""; confirm = ""
                            nameGuard.syncProgrammatic("")
                            name = ""
                        }
                    }
                }
            }
            if case .unlock = preview.route { EmptyView() }
            else {
                Section(L("恢复摘要")) {
                    if case .merge = preview.route, !preview.hasChanges { Label(L("已是最新"), systemImage: "checkmark.circle") }
                    if !preview.changes.isEmpty {
                        DisclosureGroup(L("涉及的条目（%d）", preview.changes.count)) {
                            ScrollView {
                                LazyVStack(alignment: .leading) {
                                    ForEach(preview.changes) { change in
                                        LabeledContent(change.title, value: change.kind.label)
                                    }
                                }
                            }.frame(maxHeight: 150)
                        }
                    }
                    LabeledContent(L("新增修订"), value: String(preview.addedRevisions))
                    if preview.unavailableRevisions > 0 {
                        Label(VaultWorkspace.unavailableNotice, systemImage: "info.circle")
                    }
                    LabeledContent(L("已有修订"), value: String(preview.existingRevisions))
                    LabeledContent(L("新增修订中的删除记录"), value: String(preview.incomingDeletions))
                    LabeledContent(L("合并后待解决的冲突"), value: String(preview.conflicts))
                }
            }
        } else {
            VaultFormField(L("备份口令"), text: $pass, prompt: L("输入备份口令"), kind: .password)
                .focused($focusedField, equals: .password)
            if !forcesIndependentRestore { Toggle(L("恢复为独立副本"), isOn: $restoreAsCopy) }
            if forcesIndependentRestore || restoreAsCopy { Text(L("验证备份口令后，另取箱名恢复。")).font(.footnote) }
        }
    }

    @ViewBuilder private var newPasswordSection: some View {
        Section {
            VaultFormField(passwordLabel, text: $pass, prompt: L("输入%@", passwordLabel), kind: .newPassword)
                .focused($focusedField, equals: .password)
            VaultFormField(L("再次输入"), text: $confirm, prompt: L("再次输入以确认"), kind: .newPassword)
                .focused($focusedField, equals: .confirm)
            if !confirm.isEmpty && !passwordsMatch { Text(L("两次输入的口令不同。")).foregroundStyle(.red) }
        } header: {
            Text(passwordLabel)
        } footer: {
            Text(L(VaultError.weakPassword))
            if case .backup = panel { Text(L("请单独保管备份口令。换机恢复时需要使用它。")) }
        }
    }

    @ViewBuilder private var formErrorSection: some View {
        if let error = model.error {
            Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(VaultPalette.danger)
            if case .restore = panel, let preview {
                Button(L("重新核对目标")) {
                    model.updateRestorePreview(for: presentation) { store in
                        try await store.recheckRestore(preview)
                    } onSuccess: {
                        pass = ""; confirm = ""; current = ""
                    }
                }
            }
        }
    }

    private var formFooter: some View {
        HStack {
            Spacer()
            Button(L("取消")) {
                if sshImport != nil { sshImport = nil }
                else if dirtyEditor { discarding = true }
                else if isCurrent { model.error = nil; model.panel = nil }
            }
                .keyboardShortcut(.cancelAction)
                .disabled(model.busy)
            if model.busy || sshImport != nil { ProgressView().controlSize(.small) }
            Button(actionLabel, action: submit)
                .vaultAction(prominent: true)
                .keyboardShortcut(.defaultAction)
                .disabled(!valid)
                .accessibilityIdentifier("form.save")
                .confirmationDialog(L("放宽此变量集的访问限制？"), isPresented: Binding(
                    get: { accessChange != nil }, set: { if !$0 { accessChange = nil } }
                ), titleVisibility: .visible, presenting: accessChange) { change in
                    Button(L("放宽限制并保存"), role: .destructive) {
                        if valid { save(change.entry) }
                    }
                    Button(L("继续编辑"), role: .cancel) {}
                } message: { change in Text(change.message) }
        }
    }

    private var acceptsSSHFile: Bool {
        guard isCurrent, case .edit = panel, model.session != nil else { return false }
        switch sshFileTarget {
        case .publicKey: return kind == .sshPublic
        case .privateKey: return kind == .ssh && existingKey == nil && sshKeySource == .importKey
        case .certificate: return kind == .ssh && (existingKey != nil || !generatesHardwareSSH)
        }
    }

    private func handleSSHFileImport(_ result: Result<URL, Error>) {
        guard acceptsSSHFile, !model.busy, model.recordActivity() else { return }
        do {
            sshImport = SSHFileImport(url: try result.get(), target: sshFileTarget, presentationID: presentation.id)
            model.error = nil
        } catch {
            if (error as? CocoaError)?.code != .userCancelled { model.error = L(error) }
        }
    }

    private func importSSHFile(_ request: SSHFileImport) async {
        defer { if !Task.isCancelled, sshImport?.id == request.id { sshImport = nil } }
        func canApply() -> Bool {
            !Task.isCancelled && request.isCurrent(sshImport, in: model) && request.target == sshFileTarget &&
                acceptsSSHFile && !model.busy && !model.lockIfExpired()
        }
        guard canApply() else { return }
        do {
            let target = request.target
            let value = try await target.read(request.url, pairedWith: target == .certificate ? savedSecret : certificate)
            guard canApply() else { return }
            requestChange(.sshImport(target, value))
        } catch {
            if canApply(), (error as? CocoaError)?.code != .userCancelled { model.error = L(error) }
        }
    }

    private func loadInitialState() {
        guard !loaded else { return }
        if let enrollment = biometricEnrollment, enrollment.isAvailableOnThisDevice,
           let algorithm = DeviceEnvelopeAlgorithm(rawValue: enrollment.algorithmIdentifier) {
            biometricAlgorithm = algorithm
        }
        if let value = panel.initialEntry(suggestedTag: suggestedTag) {
            initialEntry = value
            tagDraft = EntryTagDraft(selected: value.tags)
            kind = value.kind
            certificate = value.sshCertificate ?? ""
            hardware = value.hardware ?? HardwareInventory()
            service = value.uri ?? value.service ?? ""
            otp = value.otp ?? ""
            name = value.title
            username = value.username
            text = value.hasPrivateKey || value.kind == .seed ? "" : value.secret
            sshComment = value.sshComment
        }
        nameGuard.syncProgrammatic(name)
        loaded = true
    }
    private var passwordLabel: String {
        if case .backup = panel { return L("备份口令") }
        return L("新主密码")
    }
    private func save(_ entry: Entry?) {
        guard isCurrent, case let .edit(item, revisions) = panel, let session = presentation.session else { return }
        model.runEntryEdit(session: session) { store in
            try await store.save(entry, item: item, parents: Set(revisions.map(\.id)), session: session)
        } onSuccess: {
            model.panel = nil
            if entry != nil { onSave(item) } else { model.itemID = nil }
        }
    }
    private func submit() {
        guard valid else { return }
        let password = pass
        switch panel {
        case .create:
            #if os(macOS)
            let enroll = VaultStore.localAuthenticationAvailable && enableDeviceAuthentication
            #else
            let enroll = false
            #endif
            model.createVault(for: presentation, name: name, password: password,
                              enableDeviceAuthentication: enroll)
        case .edit(let item, let revisions):
            let comment = SSHIdentity.normalizedComment(sshComment)
            if kind == .ssh, sshComment != nil, comment == nil {
                model.error = L(AssetError.sshComment)
                return
            }
            if let existingSeed {
                var entry = existingSeed
                entry.title = name
                entry.tags = editedTags
                if existingSeed.walletAddresses == nil, !text.isEmpty {
                    do { entry.secret = try Mnemonic.validate(text).joined(separator: " ") }
                    catch { model.error = L(error); return }
                }
                save(entry)
                return
            }
            if revisions.isEmpty, let session = presentation.session {
                let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
                let tags = editedTags
                if kind == .seed, generateWallet, let draft = walletDraftState.draft {
                    model.runEntryEdit(session: session) { store in
                        try await store.saveWallet(draft, item: item, title: title, tags: tags, session: session)
                    } onSuccess: {
                        model.panel = nil
                        onSave(item)
                    }
                    return
                }
                if kind == .ssh, generatesHardwareSSH {
                    model.runEntryEdit(session: session) { store in
                        let key = try await store.generateHardwareSSHKey(session, title: title,
                                                                         algorithm: hardwareSSHAlgorithm, policy: signingPolicy)
                        var entry = Entry(kind: .ssh, title: title, secret: key)
                        entry.tags = tags
                        entry.sshComment = comment
                        try await store.save(entry, item: item, parents: [], session: session)
                    } onSuccess: {
                        model.panel = nil
                        onSave(item)
                    }
                    return
                }
            }
            do {
                var secret = savedSecret
                let trimmedOTP = otp.trimmingCharacters(in: .whitespacesAndNewlines)
                switch kind {
                case .login:
                    if !trimmedOTP.isEmpty { _ = try TimeCode(trimmedOTP) }
                case .sshPublic: _ = try SSHPublicIdentity(text)
                case .ssh: _ = try SSHIdentity(savedSecret).certificateBlob(certificate)
                case .seed: secret = try Mnemonic.validate(text).joined(separator: " ")
                default: break
                }
                var entry = Entry(kind: kind, title: name, username: [.login, .passkey].contains(kind) ? username : "", secret: kind == .hardware ? "" : secret)
                entry.tags = editedTags
                if kind.isCredential {
                    try entry.setCredentialDetails(uri: service)
                    if kind == .login, !trimmedOTP.isEmpty { entry.otp = trimmedOTP }
                } else if kind == .passkey, !service.isEmpty {
                    entry.service = try CredentialDomain.normalize(service)
                }
                if case .edit(_, let versions) = panel { entry.isFavorite = versions.first?.value?.isFavorite == true }
                if kind == .ssh {
                    entry.sshComment = comment
                    if !certificate.isEmpty { entry.sshCertificate = certificate }
                }
                if kind == .hardware { entry.hardware = hardware }
                if let change = EnvironmentAccessChange(from: revisions.compactMap(\.value), to: entry) {
                    accessChange = change
                } else {
                    save(entry)
                }
            } catch { model.error = L(error) }
        case .biometrics:
            enableBiometrics(closePanel: true)
        case .password:
            model.changePassword(for: presentation, current: current, new: password)
        case .backup:
            guard isCurrent, let session = presentation.session else { return }
            let authorization: BackupAuthorization = (deviceEnabled && !useMasterForBackup) ? .biometrics : .masterPassword(current)
            model.run(for: presentation) { store in
                let file = try await store.exportFile(session, password: password, authorization: authorization)
                return {
                    model.panel = nil
                    model.document = BackupDocument(file)
                }
            }
        case .restore(let data, let independent):
            guard let preview else {
                let asCopy = independent || restoreAsCopy
                model.updateRestorePreview(for: presentation) { store in
                    try await store.inspect(data, password: password, asCopy: asCopy)
                } onSuccess: {
                    restoreAsCopy = asCopy; pass = ""; confirm = ""
                }
                return
            }
            if case .unlock = preview.route {
                model.updateRestorePreview(for: presentation) { store in
                    try await store.unlockForRestore(preview, password: password)
                } onSuccess: {
                    pass = ""
                }
                return
            }
            model.restoreBackup(for: presentation, alias: name, password: password)
        }
    }
}

private extension RestorePreview.Change.Kind {
    var label: String {
        switch self {
        case .added: L("新增")
        case .updated: L("更新")
        case .deleted: L("删除")
        case .conflict: L("冲突")
        }
    }
}
