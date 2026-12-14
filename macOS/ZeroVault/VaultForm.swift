import SwiftUI
import CryptoKit
import LocalAuthentication
import VaultCore

struct MFAEditorContext {
    let item: UUID
    let title: String
    let domain: String
    let username: String
}

struct WalletDraftState {
    private(set) var draft: WalletDraft?
    private(set) var revealID = UUID()
    var isAuthorized = false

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

    mutating func authorize(_ id: UUID) {
        if revealID == id, draft != nil { isAuthorized = true }
    }

    mutating func reset() {
        draft = nil
        revokeAccess()
    }

    private mutating func revokeAccess() {
        revealID = UUID()
        isAuthorized = false
    }
}

struct VaultForm: View {
    private enum SSHKeySource { case generate, importKey }

    let panel: VaultPanel
    @ObservedObject var model: VaultWorkspace
    @Binding var biometricEnrollment: BiometricEnrollment?
    private var deviceEnabled: Bool { biometricEnrollment?.isAvailableOnThisDevice == true }
    let suggestedTag: String?
    let mfaContext: MFAEditorContext?
    let onSave: (UUID) -> Void
    @State private var tagText = ""
    private var editedTags: [String] {
        Entry.uniqueTags(tagText.components(separatedBy: CharacterSet(charactersIn: ",，")))
    }

    @ViewBuilder private var existingTagChoices: some View {
        let availableTags = model.availableTags
        if !availableTags.isEmpty {
            let selectedKeys = Set(editedTags.map(VaultName.key))
            VStack(alignment: .leading, spacing: 6) {
                Text(L("已有标签")).font(.footnote).foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)
                VaultBadgeFlow {
                    ForEach(availableTags, id: \.self) { tag in
                        let selected = selectedKeys.contains(VaultName.key(tag))
                        Button { toggleTag(tag) } label: {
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

    private func toggleTag(_ tag: String) {
        var tags = editedTags
        let key = VaultName.key(tag)
        if let index = tags.firstIndex(where: { VaultName.key($0) == key }) {
            tags.remove(at: index)
        } else {
            tags.append(tag)
        }
        tagText = tags.joined(separator: "，")
    }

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
    @State private var hardware = HardwareInventory()
    @State private var service = ""
    @State private var certificate = ""
    @State private var sshComment: String?
    @State private var choosingSSHFile = false
    @State private var importingCertificate = false
    @State private var sshKeySource = SSHKeySource.generate
    @State private var sshAlgorithm = SSHAlgorithm.ed25519
    @State private var hardwareSSH = false
    @State private var hardwareSSHAlgorithm = HardwareSSHAlgorithm.p256
    @State private var signingPolicy = SSHSigningPolicy.biometrics
    @State private var biometricAlgorithm = DeviceEnvelopeAlgorithm.p256
    @State private var generateWallet = true
    @State private var walletWordCount = 24
    private enum DraftChange {
        case wallet(Int), walletMode(Bool), kind(Entry.Kind), sshSource(SSHKeySource), sshStorage(Bool)

        var warning: String {
            switch self {
            case .wallet, .walletMode: L("当前未保存的助记词将被清除。")
            case .kind: L("切换类型将清除当前类型的内容，保留标题和标签。")
            case .sshSource, .sshStorage: L("当前未保存的私钥和证书将被清除。")
            }
        }
    }
    @State private var pendingChange: DraftChange?
    @State private var walletDraftState = WalletDraftState()
    @State private var kind = Entry.Kind.note
    @State private var preview: RestorePreview?
    @State private var restoreAsCopy = false
    private var forcesIndependentRestore: Bool {
        if case .restore(_, independent: true) = panel { return true }
        return false
    }
    @State private var deleting = false
    @State private var useMasterForBackup = false
    @State private var discarding = false
    @State private var loaded = false
    private var duplicateName: Bool {
        model.boxes.contains { VaultName.key($0.name) == VaultName.key(name) }
    }
    private var usesSourceName: Bool {
        guard forcesIndependentRestore || restoreAsCopy, let preview else { return false }
        return VaultName.key(name) == VaultName.key(preview.name)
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
                #if os(macOS)
                Picker(L("签名策略"), selection: $signingPolicy) {
                    Text(SSHSigningPolicy.biometrics.localizedLabel).tag(SSHSigningPolicy.biometrics)
                    Text(SSHSigningPolicy.deviceOwner.localizedLabel).tag(SSHSigningPolicy.deviceOwner)
                }
                #else
                LabeledContent(L("签名策略"), value: signingPolicy.localizedLabel)
                #endif
                if !SecureEnclave.isAvailable {
                    Text(L("当前设备或运行环境无法使用 Secure Enclave，暂时无法创建硬件密钥。"))
                } else if !policyAvailable {
                    #if os(macOS)
                    Text(signingPolicy == .biometrics
                         ? L("Touch ID 当前不可用。打开盖子，或选择「%@」。", SSHSigningPolicy.deviceOwner.localizedLabel)
                         : L("macOS 当前无法验证设备所有者，暂时无法创建密钥。"))
                    #else
                    Text(L("当前无法使用生物识别，暂时无法创建硬件密钥。"))
                    #endif
                }
                #if os(macOS)
                if policyAvailable {
                    Text(L("签名策略在创建密钥时确定。合盖使用时可选「%@」。", SSHSigningPolicy.deviceOwner.localizedLabel))
                        .font(.footnote).foregroundStyle(.secondary)
                }
                #endif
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
                            .buttonStyle(.borderless)
                        } else {
                            Label(L("密钥已生成"), systemImage: "checkmark.circle").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        case .importKey:
            let importButton = Button(L("从文件导入私钥…")) { importingCertificate = false; choosingSSHFile = true }
                .buttonStyle(.borderless)
            #if os(macOS)
            VaultFormField(L("私钥"), text: $text, prompt: L("粘贴私钥"), kind: .secret, fieldIdentifier: "ssh.import.privateKey", controlWidth: 340) {
                importButton.fixedSize()
            }
            .focused($focusedField, equals: .secret)
            #else
            VaultFormField(L("私钥"), text: $text, prompt: L("粘贴私钥"), kind: .secret, fieldIdentifier: "ssh.import.privateKey")
                .focused($focusedField, equals: .secret)
            importButton
            #endif
        }
    }

    @ViewBuilder private var sshCertificateFields: some View {
        let label = L("OpenSSH 用户证书（可选）")
        let importButton = Button(L("从文件导入配套证书…")) { importingCertificate = true; choosingSSHFile = true }
            .disabled(savedSecret.isEmpty)
        #if os(macOS)
        if isNewEntry {
            VaultFormField(label, text: $certificate, prompt: L("粘贴证书内容"), controlWidth: 340) {
                importButton.buttonStyle(.borderless).fixedSize()
            }
        } else {
            VaultFormField(label, text: $certificate, prompt: L("粘贴证书内容"))
            importButton
        }
        #else
        VaultFormField(label, text: $certificate, prompt: L("粘贴证书内容"))
        importButton
        #endif
    }

    private var sshCommentField: Binding<String> {
        Binding {
            sshComment ?? (try? SSHIdentity(savedSecret))?.importedComment ?? ""
        } set: { sshComment = $0 }
    }

    private var walletBiometricsReady: Bool { !model.usesSampleStore && VaultStore.biometricsAvailable && deviceEnabled }

    private var biometricAlgorithmPicker: some View {
        EnvelopeAlgorithmPicker(title: L("生物识别解锁算法"), selection: $biometricAlgorithm).disabled(model.busy)
    }

    private func enableBiometrics(closePanel: Bool) {
        guard let session = model.session else { return }
        let password = current
        let algorithm = biometricAlgorithm
        model.run { store in
            try await store.enableBiometrics(session, password: password, algorithm: algorithm)
            let enrollment = try await store.biometricEnrollment(session.box)
            return {
                current = ""
                biometricEnrollment = enrollment
                if closePanel { model.panel = nil }
            }
        }
    }

    private func requestChange(_ change: DraftChange) {
        let wouldDiscard: Bool
        switch change {
        case .wallet, .walletMode:
            wouldDiscard = walletDraftState.draft != nil || !text.isEmpty || !current.isEmpty
        case .sshSource, .sshStorage:
            wouldDiscard = !text.isEmpty || !certificate.isEmpty
        case .kind:
            wouldDiscard = walletDraftState.draft != nil || hardware != HardwareInventory() ||
                [text, username, service, certificate, sshComment ?? "", current].contains { !$0.isEmpty }
        }
        if wouldDiscard { pendingChange = change }
        else { applyChange(change) }
    }

    private func applyChange(_ change: DraftChange) {
        guard !model.busy else { return }
        model.error = nil
        switch change {
        case .kind(let choice): applyKind(choice)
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
                    if let problem = VaultWorkspace.mnemonicBiometricsGuidance(for: VaultStore.biometricStatus) {
                        Label(problem, systemImage: "lock")
                            .accessibilityIdentifier("wallet.recoveryUnavailable")
                    } else if !deviceEnabled {
                        DisclosureGroup(L("先为本箱启用生物识别")) {
                            biometricAlgorithmPicker
                            VaultFormField(L("当前主密码"), text: $current, prompt: L("输入当前主密码"), kind: .password)
                                .focused($focusedField, equals: .current)
                            Button(L("启用生物识别…")) { enableBiometrics(closePanel: false) }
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
                            if walletDraftState.isAuthorized {
                                HoldToRevealSecret(secret: walletDraft.phrase).id(walletDraftState.revealID)
                            } else if let session = model.session {
                                Button(L("验证后可按住查看助记词…")) {
                                    let revealID = walletDraftState.revealID
                                    let draftTitle = name
                                    model.runMnemonicReveal { store in
                                        try await store.authorizeWalletDraft(session, title: draftTitle)
                                        return { walletDraftState.authorize(revealID) }
                                    }
                                }.disabled(model.busy)
                            }
                            WalletAddressRows(addresses: walletDraft.addresses)
                        }
                        HStack(spacing: 2) {
                            Text(L("保存后可复制主网收款地址")).font(.footnote).foregroundStyle(.secondary)
                            VaultInfoTip(L("验证生物识别并保存后可复制主网收款地址。BIP-39 附加口令为空。"))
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
        .onChange(of: phase) { _, value in
            if value != .active {
                walletDraftState.isAuthorized = false
            }
        }
        .task(id: walletDraftState.isAuthorized) {
            guard walletDraftState.isAuthorized else { return }
            do { try await Task.sleep(for: .seconds(20)); walletDraftState.isAuthorized = false } catch {}
        }
    }

    private var dirtyEditor: Bool {
        guard loaded, case .edit(_, let revisions) = panel else { return false }
        let base = revisions.first?.value
        let initialTags = base?.tags ?? (revisions.isEmpty ? [suggestedTag].compactMap { $0 } : [])
        return kind != (base?.kind ?? .note) || name != (base?.title ?? "") || savedSecret != (base?.secret ?? "") ||
            editedTags != initialTags ||
            username != (base?.username ?? "") || service != (base?.service ?? "") ||
            certificate != (base?.sshCertificate ?? "") || sshComment != base?.sshComment ||
            hardware != (base?.hardware ?? HardwareInventory()) ||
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
        case .edit(_, let versions): versions.isEmpty ? L("新建条目") : L("编辑条目")
        case .password: L("修改主密码")
        case .biometrics: L("启用本箱生物识别")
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
    private var valid: Bool {
        if model.busy { return false }
        if needsNewPassword && (!VaultPasswordPolicy.accepts(pass) || pass != confirm) { return false }
        switch panel {
        case .create: return !duplicateName && (try? VaultName.display(name)) != nil
        case .edit:
            let titled = !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if kind == .ssh, existingKey == nil {
                return titled && (generatesHardwareSSH ? signingPolicy.isAvailable : !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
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
            case .independent: return !duplicateName && !usesSourceName && (try? VaultName.display(name)) != nil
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
            #if os(macOS)
            .scrollIndicators(isNewEntry ? .never : .automatic)
            #endif
            formErrorSection
            formFooter
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: isNewEntry ? 620 : 440, idealWidth: isNewEntry ? 680 : 490,
               minHeight: isNewEntry ? 660 : 420, idealHeight: isNewEntry ? 700 : 530)
        #endif
        .fileImporter(isPresented: $choosingSSHFile, allowedContentTypes: [.data], onCompletion: handleSSHFileImport)
        .interactiveDismissDisabled(model.busy || dirtyEditor)
        .onChange(of: focusedField) { _, field in
            nameGuard.focusChanged(isName: field == .name, isPassword: field?.isPasswordLike == true)
        }
        .onChange(of: name) { oldValue, newValue in
            guard loaded else { return }
            let resolved = nameGuard.reconcile(oldValue: oldValue, newValue: newValue, nameFocused: focusedField == .name)
            if resolved != newValue { name = resolved }
        }
        .onChange(of: [name, pass, confirm, current, username, text, tagText, sshComment ?? ""]) { _, _ in _ = model.recordActivity() }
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
            Button(L("放弃更改"), role: .destructive) { model.error = nil; model.panel = nil }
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
            Text(duplicateName ? L("这个名称已被使用。") : L("箱名创建后固定，用于备份和恢复。")).font(.footnote)
        }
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
        text = ""; certificate = ""; sshComment = nil; hardware = HardwareInventory(); username = ""; service = ""
        if kind == .seed { walletDraftState.reset(); current = "" }
        if choice == .ssh {
            sshKeySource = .generate
            signingPolicy = .biometrics
            hardwareSSHAlgorithm = .p256
            hardwareSSH = VaultStore.biometricsAvailable
        }
        kind = choice
    }

    @ViewBuilder private func editEntrySection(revisions: [Revision]) -> some View {
        let selectedCategory = EntryCategory(kind)
        Section(L("条目信息")) {
            Picker(L("类型"), selection: Binding(get: { selectedCategory }, set: { category in
                guard category != selectedCategory else { return }
                selectKind(category.defaultKind)
            })) {
                ForEach(EntryCategory.availableCases(forEditing: revisions.first?.value?.kind), id: \.self) { category in
                    Label(category.title(isNew: revisions.isEmpty), systemImage: category.symbol)
                        .labelStyle(.titleAndIcon)
                        .tag(category)
                }
            }
            .disabled(!revisions.isEmpty || model.busy)
            .accessibilityIdentifier("entry.kind")
            VaultFormField(L("标题"), text: $name, prompt: L("输入标题"), fieldIdentifier: "entry.title")
                .focused($focusedField, equals: .name)
            VaultFormField(L("标签"), text: $tagText, prompt: L("用逗号分隔多个标签"), fieldIdentifier: "entry.tags")
            existingTagChoices
        }
        Section(kind.localizedLabel) {
            if selectedCategory == .textAsset {
                Picker(L("子类型"), selection: Binding(get: { kind }, set: selectKind)) {
                    ForEach(EntryCategory.textAssetSubtypes, id: \.self) { subtype in
                        Text(subtype.textAssetSubtypeLabel).tag(subtype)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(!revisions.isEmpty || model.busy)
                .accessibilityIdentifier("entry.subtype")
            }
            entryKindFields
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
        case .note: multilineEntryField(L("正文"), lines: 10...18)
        case .login:
            VaultFormField(L("服务域名（可选）"), text: $service, prompt: L("例如 github.com"))
            VaultFormField(L("用户名"), text: $username, prompt: L("输入用户名或邮箱"), kind: .username)
            LoginPasswordField(password: $text, copy: { model.copySecret($0) })
            if model.clipboardSeconds > 0 {
                Text(L("剪贴板将在 %d 秒后清除", model.clipboardSeconds)).font(.footnote)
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
        case .totp:
            VaultFormField(L("服务域名（可选）"), text: $service, prompt: L("例如 github.com"))
            VaultFormField(L("账号"), text: $username, prompt: L("输入账号"))
            VaultFormField(L("Base32 密钥或 otpauth 地址"), text: $text, prompt: L("输入 Base32 密钥或 otpauth://"),
                           kind: .secret, revealable: true, revealLabel: L("密钥"))
                .focused($focusedField, equals: .secret)
            if mfaContext != nil {
                Text(L("在服务的安全设置中启用验证器，再输入服务提供的密钥。"))
                    .font(.footnote).foregroundStyle(.secondary)
                if let domain = mfaContext?.domain, !domain.isEmpty,
                   let site = URL(string: "https://" + domain) {
                    Link(L("打开 %@", domain), destination: site)
                }
            }
        case .environment: multilineEntryField(L("每行一个 NAME=value"), lines: 3...8)
        case .seed: walletEditor
        case .token:
            VaultFormField("API Token", text: $text, prompt: L("输入 API Token"),
                           kind: .secret, revealable: true, revealLabel: "Token")
                .focused($focusedField, equals: .secret)
        case .sshPublic:
            TextField(L("OpenSSH 公钥或用户证书"), text: $text, prompt: Text(L("OpenSSH 公钥或用户证书")), axis: .vertical)
                .labelsHidden()
                .multilineTextAlignment(.leading)
                .lineLimit(2...6)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(L("从文件导入…")) { importingCertificate = false; choosingSSHFile = true }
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
                Label(L("选择保存位置前将请求生物识别"), systemImage: "touchid")
            }
        }
    }

    @ViewBuilder private var restoreSection: some View {
        if let preview {
            Section(L("备份来源")) {
                LabeledContent(L("箱名"), value: preview.name)
                DisclosureGroup(L("保险箱 ID")) { Text(preview.sourceID.uuidString).font(.footnote.monospaced()).textSelection(.enabled) }
                if let date = preview.exportedAt { LabeledContent(L("备份时间"), value: date.formatted()) }
            }
            Section(L("本机目标")) {
                switch preview.route {
                case .new: Text(L("按原名新建保险箱，并设置本机主密码。"))
                case .independent:
                    Text(restoreAsCopy ? L("为备份中的条目和历史设置新的箱名与主密码。") : L("本机保险箱与备份的身份或名称不匹配。请为独立副本命名并设置主密码。"))
                    VaultFormField(L("副本名称"), text: $name, prompt: L("输入新的副本名称"))
                        .focused($focusedField, equals: .name)
                    if usesSourceName { Text(L(VaultError.copyName)).font(.footnote) }
                    else if duplicateName { Text(L("这个名称已被使用。")).font(.footnote) }
                case .unlock(let box):
                    VaultFormField(L("「%@」的主密码", box.name), text: $pass, prompt: L("输入主密码"), kind: .password)
                        .focused($focusedField, equals: .password)
                case .merge(let box): LabeledContent(L("合并目标"), value: box.name)
                }
                if preview.route != .independent {
                    Button(L("改为恢复独立副本…")) {
                        model.run { store in
                            let plan = try await store.previewIndependentCopy(insteadOf: preview)
                            return {
                                self.preview = plan
                                restoreAsCopy = true
                                pass = ""; confirm = ""
                                nameGuard.syncProgrammatic("")
                                name = ""
                            }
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
                    if preview.enrichedRevisions > 0 {
                        LabeledContent(L("补全标签、收藏或时间的修订"), value: String(preview.enrichedRevisions))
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
            if !confirm.isEmpty && confirm != pass { Text(L("两次输入的口令不同。")).foregroundStyle(.red) }
        } header: {
            Text(passwordLabel)
        } footer: {
            Text(L(VaultError.weakPassword))
            if case .backup = panel { Text(L("请单独保管备份口令。换机恢复时需要使用它。")) }
        }
    }

    @ViewBuilder private var formErrorSection: some View {
        if let error = model.error {
            Text(error).foregroundStyle(.red)
            if case .restore = panel, preview != nil {
                Button(L("重新核对目标")) {
                    model.run { store in
                        let updated = try await store.preview()
                        return { preview = updated; pass = ""; confirm = ""; current = "" }
                    }
                }
            }
        }
    }

    private var formFooter: some View {
        HStack {
            Spacer()
            Button(L("取消")) { if dirtyEditor { discarding = true } else { model.error = nil; model.panel = nil } }
                .keyboardShortcut(.cancelAction)
                .disabled(model.busy)
            if model.busy { ProgressView().controlSize(.small) }
            Button(actionLabel, action: submit)
                .vaultAction(prominent: true)
                .keyboardShortcut(.defaultAction)
                .disabled(!valid)
                .accessibilityIdentifier("form.save")
        }
    }

    private func handleSSHFileImport(_ result: Result<URL, Error>) {
        guard case .edit = panel, model.session != nil, [.ssh, .sshPublic].contains(kind) else { return }
        if importingCertificate {
            guard kind == .ssh, existingKey != nil || !generatesHardwareSSH, !savedSecret.isEmpty else { return }
        } else if kind == .ssh {
            guard existingKey == nil, sshKeySource == .importKey else { return }
        }
        do {
            let url = try result.get()
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            let limit = 256 * 1024
            guard let data = try file.read(upToCount: limit + 1), data.count <= limit,
                  let contents = String(data: data, encoding: .utf8) else { throw AssetError.key }
            if kind == .sshPublic {
                text = try SSHPublicIdentity(contents).authorizedKey
            } else if importingCertificate {
                guard try SSHIdentity(savedSecret).certificateBlob(contents) != nil else { throw AssetError.key }
                certificate = contents.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                let key = try SSHIdentity(contents)
                _ = try key.certificateBlob(certificate)
                text = contents
            }
            model.error = nil
        } catch { if (error as NSError).code != NSUserCancelledError { model.error = L(error) } }
    }

    private func loadInitialState() {
        guard !loaded else { return }
        if let enrollment = biometricEnrollment, enrollment.isAvailableOnThisDevice,
           let algorithm = DeviceEnvelopeAlgorithm(rawValue: enrollment.algorithmIdentifier) {
            biometricAlgorithm = algorithm
        }
        if case .edit(_, let revisions) = panel {
            tagText = revisions.isEmpty ? (suggestedTag ?? "") : (revisions.first?.value?.tags.joined(separator: "，") ?? "")
        }
        if case .edit(_, let revisions) = panel, let value = revisions.first?.value {
            kind = value.kind
            certificate = value.sshCertificate ?? ""
            hardware = value.hardware ?? HardwareInventory()
            service = value.service ?? ""
            name = value.title
            username = value.username
            text = value.hasPrivateKey || value.kind == .seed ? "" : value.secret
            sshComment = value.sshComment
        }
        if let mfaContext, case .edit(let item, let revisions) = panel, revisions.isEmpty, item == mfaContext.item {
            kind = .totp
            name = mfaContext.title + " · MFA"
            service = mfaContext.domain
            username = mfaContext.username
        }
        nameGuard.syncProgrammatic(name)
        loaded = true
    }
    private var passwordLabel: String {
        if case .backup = panel { return L("备份口令") }
        return L("新主密码")
    }
    private func save(_ entry: Entry?) {
        guard case let .edit(item, revisions) = panel, let session = model.session else { return }
        model.run { store in
            try await store.save(entry, item: item, parents: Set(revisions.map(\.id)), session: session)
            let contents = try await store.contents(session)
            return {
                model.show(contents, session: session, afterEdit: true)
                model.panel = nil
                if entry != nil { onSave(item) } else { model.itemID = nil }
            }
        }
    }
    private func submit() {
        guard valid else { return }
        let password = pass
        switch panel {
        case .create:
            model.createVault(name: name, password: password)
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
            if revisions.isEmpty, let session = model.session {
                let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
                let tags = editedTags
                if kind == .seed, generateWallet, let draft = walletDraftState.draft {
                    model.run { store in
                        try await store.saveWallet(draft, item: item, title: title, tags: tags, session: session)
                        let contents = try await store.contents(session)
                        return {
                            model.show(contents, session: session, afterEdit: true)
                            model.panel = nil
                            onSave(item)
                        }
                    }
                    return
                }
                if kind == .ssh, generatesHardwareSSH {
                    model.run { store in
                        let key = try await store.generateHardwareSSHKey(session, title: title,
                                                                         algorithm: hardwareSSHAlgorithm, policy: signingPolicy)
                        var entry = Entry(kind: .ssh, title: title, secret: key)
                        entry.tags = tags
                        entry.sshComment = comment
                        try await store.save(entry, item: item, parents: [], session: session)
                        let contents = try await store.contents(session)
                        return {
                            model.show(contents, session: session, afterEdit: true)
                            model.panel = nil
                            onSave(item)
                        }
                    }
                    return
                }
            }
            do {
                var secret = savedSecret
                switch kind {
                case .totp: _ = try TimeCode(text)
                case .sshPublic: _ = try SSHPublicIdentity(text)
                case .ssh: _ = try SSHIdentity(savedSecret).certificateBlob(certificate)
                case .seed: secret = try Mnemonic.validate(text).joined(separator: " ")
                case .environment: _ = try EnvironmentSet.parse(text)
                default: break
                }
                var entry = Entry(kind: kind, title: name, username: [.login, .totp, .passkey].contains(kind) ? username : "", secret: kind == .hardware ? "" : secret)
                entry.tags = editedTags
                if [.login,.totp,.passkey].contains(kind), !service.isEmpty { entry.service = try CredentialDomain.normalize(service) }
                if case .edit(_, let versions) = panel { entry.isFavorite = versions.first?.value?.isFavorite == true }
                if kind == .ssh {
                    entry.sshComment = comment
                    if !certificate.isEmpty { entry.sshCertificate = certificate }
                }
                if kind == .hardware { entry.hardware = hardware }
                save(entry)
            } catch { model.error = L(error) }
        case .biometrics:
            enableBiometrics(closePanel: true)
        case .password:
            guard let session = model.session else { return }
            let old = current
            model.run { store in
                try await store.changePassword(session, current: old, new: password)
                return { model.lock(); model.notify(L("主密码已更新，请重新解锁。"), severity: .success, autoDismissAfter: .seconds(6)) }
            }
        case .backup:
            guard let session = model.session else { return }
            let authorization: BackupAuthorization = (deviceEnabled && !useMasterForBackup) ? .biometrics : .masterPassword(current)
            model.run { store in
                let file = try await store.exportFile(session, password: password, authorization: authorization)
                return { model.panel = nil; model.document = BackupDocument(file) }
            }
        case .restore(let data, let independent):
            guard let preview else {
                let asCopy = independent || restoreAsCopy
                model.run { store in
                    let plan = try await store.inspect(data, password: password, asCopy: asCopy)
                    return { self.preview = plan; restoreAsCopy = asCopy; pass = ""; confirm = "" }
                }
                return
            }
            if case .unlock = preview.route {
                model.run { store in
                    let plan = try await store.unlockForRestore(preview, password: password)
                    return { self.preview = plan; pass = "" }
                }
                return
            }
            model.restoreBackup(preview, alias: name, password: password)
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
