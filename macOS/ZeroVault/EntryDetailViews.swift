import SwiftUI
import LocalAuthentication
import VaultCore
#if os(macOS)
import UniformTypeIdentifiers
#endif

struct SigningDeviceLabel: View {
    let entry: Entry
    var localDeviceName: String? = nil
    var compact = false
    @State private var status: SigningDeviceStatus?

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let status {
                let symbol = status.isAvailableOnThisDevice ? "checkmark.circle" : "lock.slash"
                if compact {
                    VaultStatusIcon(title: status.availability, symbol: symbol, tooltip: status.caption)
                } else {
                    Label(status.caption, systemImage: symbol)
                    if !status.isAvailableOnThisDevice, let localDeviceName {
                        Text(L("当前设备：%@", localDeviceName)).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            } else if !compact {
                Text(L("正在检查设备绑定…")).foregroundStyle(.secondary)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
        .task {
            let checked = await entry.signingDeviceStatus()
            if !Task.isCancelled { status = checked }
        }
    }
}

extension SigningDeviceStatus {
    var availability: String { isAvailableOnThisDevice ? L("本机可用") : L("本机不可用") }

    var caption: String {
        if let boundDeviceName { return L("%@ · 绑定设备：%@", availability, boundDeviceName) }
        return isAvailableOnThisDevice ? availability : L("%@ · 未记录绑定设备名称", availability)
    }
}

struct CredentialReveal: Equatable {
    let detailID: UUID
    let revisionID: UUID
    let window: RevealWindow

    @MainActor
    init?(revision: Revision, detailID: UUID, model: VaultWorkspace, phase: ScenePhase,
          now: ContinuousClock.Instant = .now) {
        guard phase == .active, detailID == model.detailID, model.session != nil,
              model.itemID == revision.item, model.panel == nil, model.historyTarget == nil,
              let entry = revision.value, entry.kind.isCredential,
              !entry.secret.isEmpty, model.heads.contains(revision),
              model.recordActivity(at: now) else { return nil }
        self.detailID = detailID
        revisionID = revision.id
        window = RevealWindow(at: now)
    }

    func visible(_ revision: UUID, in detail: UUID, at now: ContinuousClock.Instant = .now) -> Bool {
        detailID == detail && revisionID == revision && window.valid(at: now)
    }
}

struct DetailAccess {
    private(set) var active = false
    private var pending: (id: UUID, detail: UUID)?
    private(set) var window: RevealWindow?
    private(set) var privateKey: String?

    mutating func transition(to phase: ScenePhase) {
        active = phase == .active
        // System authentication can temporarily make the app inactive.
        if !active { hide() }
        if phase == .background { pending = nil }
    }

    mutating func hide() {
        window = nil
        privateKey = nil
    }

    mutating func invalidate() {
        pending = nil
        hide()
    }

    mutating func begin(in detail: UUID) -> UUID? {
        guard active else { return nil }
        let id = UUID()
        pending = (id, detail)
        return id
    }

    @MainActor
    mutating func consume(_ id: UUID, target: EntryActionTarget, model: VaultWorkspace) -> Bool {
        guard let request = pending, request.id == id else { return false }
        pending = nil
        return active && request.detail == model.detailID && model.canRevealDetail(target)
    }

    mutating func show(privateKey: String? = nil, at now: ContinuousClock.Instant = .now) {
        self.privateKey = privateKey
        window = RevealWindow(at: now)
    }

    func visible(at now: ContinuousClock.Instant = .now) -> Bool {
        active && window?.valid(at: now) == true
    }
}

#if os(macOS)
extension VaultWorkspace {
    func copyCLIProject(_ revision: Revision, session expected: Session, mcp: Bool = false) -> Bool {
        guard session == expected, !hasDamagedRevisions else { return false }
        do {
            let text = try VaultStore.cliProjectDeclaration(for: revision, vault: expected.box.name, heads: heads, mcp: mcp)
            return copySecret(text, from: revision, session: expected)
        } catch VaultStore.ProjectDeclarationError.name {
            self.error = L("请检查保险箱和条目名称。编辑同类重名条目后重试。")
        } catch VaultStore.ProjectDeclarationError.key {
            self.error = L("请检查 SSH 密钥在本机是否可用，以及公钥是否重复。")
        } catch VaultStore.ProjectDeclarationError.variables {
            self.error = L("请编辑环境变量集，检查变量名和配置大小后重试。")
        } catch {
            self.error = L("请重新打开条目，解决版本冲突后重试。")
        }
        return false
    }
}
#endif

extension Binding where Value == DetailAccess {
    @MainActor
    func requestSSHPrivateKey(_ revision: Revision, session: Session, model: VaultWorkspace, copy: Bool) {
        guard let id = wrappedValue.begin(in: model.detailID) else { return }
        let target = EntryActionTarget(revision, session: session)
        model.run { core in
            let material = try await core.revealSSHPrivateKey(revision, session: session)
            return {
                guard wrappedValue.consume(id, target: target, model: model) else { return }
                if copy {
                    model.copySecret(material, from: revision, session: session)
                } else {
                    wrappedValue.show(privateKey: material)
                }
            }
        }
    }
}

struct AssetSummary: View {
    let entry: Entry
    let revision: Revision
    @ObservedObject var model: VaultWorkspace
    let deviceEnabled: Bool
    let allowsSSHPrivateKeyPassword: Bool
    let singleVersion: Bool
    private var canAccessSSHPrivateKey: Bool { deviceEnabled || allowsSSHPrivateKeyPassword }
    @State private var access = DetailAccess()
    private var revealed: Entry? { phase == .active && access.visible() ? entry : nil }
    private var privateKeyPreview: String? { phase == .active && access.visible() ? access.privateKey : nil }
    private struct CopiedCodeState: Equatable {
        let identifier: String
        let token = UUID()
    }

    @State private var copiedCodeField: CopiedCodeState?
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var revealTitle: String {
        if revealed != nil { return L("结束查看") }
        guard entry.kind == .seed else { return L("验证并查看…") }
        #if os(macOS)
        return L("验证身份查看助记词…")
        #else
        return L("%@ 解锁助记词", VaultWindow.biometricLabel.title)
        #endif
    }

    private var reveal: some View {
        Button(revealTitle) {
            if revealed != nil { access.hide(); return }
            guard let session = model.session, let id = access.begin(in: model.detailID) else { return }
            let target = EntryActionTarget(revision, session: session, among: model.heads.filter { $0.item == revision.item })
            let operation: (VaultStore) async throws -> (@MainActor () -> Void) = { core in
                _ = try await core.revealProtected(revision, session: session)
                return {
                    guard access.consume(id, target: target, model: model) else { return }
                    access.show()
                }
            }
            if entry.kind == .seed { model.runMnemonicReveal(operation) }
            else { model.run(operation) }
        }
        .disabled(model.busy)
    }
    private func codeField(_ label: String, copyTitle: String? = nil, value: String, identifier: String) -> some View {
        let session = model.session
        let isCopied = copiedCodeField?.identifier == identifier
        let copiedColor: Color = contrast == .increased ? .primary : VaultPalette.teal
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 8) {
                Text(label).font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                Button {
                    guard model.copySecret(value, from: revision, session: session) else {
                        copiedCodeField = nil
                        return
                    }
                    withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                        copiedCodeField = CopiedCodeState(identifier: identifier)
                    }
                } label: {
                    Label(isCopied ? L("已复制") : (copyTitle ?? L("复制%@", label)),
                          systemImage: isCopied ? "checkmark" : "doc.on.doc")
                        .font(.footnote.weight(.medium))
                }
                .buttonStyle(.borderless)
                .disabled(!singleVersion)
                .foregroundStyle(isCopied ? copiedColor : Color.accentColor)
            }
            Text(value).font(.callout.monospaced()).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier(identifier)
                #if os(macOS)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
                .overlay { RoundedRectangle(cornerRadius: 10).stroke(.quaternary) }
                #endif
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 4)
        .task(id: copiedCodeField) {
            guard let state = copiedCodeField, state.identifier == identifier else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                if copiedCodeField == state { copiedCodeField = nil }
            }
        }
    }

    @ViewBuilder private func sshFields(algorithm: String, fingerprint: String, publicKey: String, isCertificate: Bool = false,
                                      setupKey: String? = nil, comment: String? = nil,
                                      signingPolicy: SSHSigningPolicy? = nil) -> some View {
        #if os(macOS)
        VStack(spacing: 0) {
            let algorithmLabel = HardwareSSHAlgorithm.allCases.first { $0.wireName == algorithm }
                .map { "\(algorithm) (NIST \($0.rawValue))" } ?? algorithm
            LabeledContent(L("签名算法"), value: algorithmLabel)
            if let signingPolicy {
                LabeledContent(L("私钥存储"), value: "Apple Secure Enclave")
                LabeledContent(L("签名策略")) {
                    VaultBadge(title: signingPolicy.localizedLabel, foreground: .green, tint: .green)
                }
            }
            LabeledContent(L("SHA256 指纹")) {
                HStack(spacing: 4) {
                    Text(fingerprint).font(.footnote.monospaced()).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("ssh.fingerprint")
                    if singleVersion, let session = model.session {
                        VaultCopyAction(L("复制指纹")) {
                            model.copySecret(fingerprint, from: revision, session: session)
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 12).vaultInsetPanel()
        #else
        LabeledContent(L("密钥算法"), value: algorithm)
        if let signingPolicy {
            LabeledContent(L("签名策略"), value: signingPolicy.localizedLabel)
        }
        codeField(L("指纹"), value: fingerprint, identifier: "ssh.fingerprint")
        #endif
        codeField(isCertificate ? L("证书") : L("OpenSSH Public Key（公钥）"),
                  copyTitle: isCertificate ? L("复制证书") : L("复制公钥"), value: publicKey, identifier: "ssh.publicKey")
        #if os(macOS)
        if singleVersion, let setupKey, let session = model.session {
            SSHKeySetup(publicKey: setupKey, comment: comment, revision: revision, session: session, model: model)
                .id(revision.id)
        }
        if singleVersion, entry.kind == .ssh, let files = model.sshIdentityFiles?[revision.item] {
            if let agent = model.sockets?.agentURL,
               let snippet = SSHAgentSetup.snippet(agent: agent, publicKey: files.publicKey, certificate: files.certificate) {
                codeField(L("OpenSSH 配置（替换 example.invalid）"), copyTitle: L("复制 OpenSSH 配置"), value: snippet, identifier: "ssh.config")
            }
            codeField(L("IdentityFile 路径"), value: files.publicKey.path, identifier: "ssh.identityFile")
            if let certificate = files.certificate {
                codeField(L("CertificateFile 路径"), value: certificate.path, identifier: "ssh.certificateFile")
            }
        }
        #endif
    }

    private func accessSSHPrivateKey(copy: Bool) {
        guard canAccessSSHPrivateKey, singleVersion, let session = model.session else { return }
        #if os(macOS)
        if !VaultStore.localAuthenticationAvailable {
            model.error = VaultWorkspace.deviceOwnerAuthUnavailable
            return
        }
        #endif
        $access.requestSSHPrivateKey(revision, session: session, model: model, copy: copy)
    }

    private var softwareSSHPrivateKey: some View {
        VStack(alignment: .leading, spacing: 8) {
            #if os(macOS)
            Text(L("私钥")).font(.callout.weight(.semibold))
            #endif
            if !singleVersion {
                Label(L("解决冲突后可查看或复制私钥"), systemImage: "lock")
                    .foregroundStyle(.secondary)
            } else if canAccessSSHPrivateKey {
                HStack {
                    Button(privateKeyPreview == nil ? L("验证并查看私钥…") : L("结束查看")) {
                        if privateKeyPreview == nil {
                            accessSSHPrivateKey(copy: false)
                        } else {
                            access.hide()
                        }
                    }
                    Button(L("验证并复制私钥…")) { accessSSHPrivateKey(copy: true) }
                }
                .disabled(model.busy)

                if let privateKeyPreview, let window = access.window {
                    HoldToRevealSecret(secret: privateKeyPreview, window: window, title: L("按住查看私钥"), hiddenLabel: L("私钥已隐藏"))
                }
            } else if VaultStore.localAuthenticationAvailable {
                #if os(macOS)
                Button(L("启用本机验证以访问私钥…")) { model.panel = .biometrics }
                #else
                Button(L("启用生物识别以访问私钥…")) { model.panel = .biometrics }
                #endif
            } else {
                #if os(macOS)
                Text(L("请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥。"))
                #else
                Label(L("查看和复制私钥需要支持生物识别的设备"), systemImage: "lock").foregroundStyle(.secondary)
                #endif
            }
        }
        #if os(macOS)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .vaultInsetPanel()
        #endif
    }

    private var mnemonicPanel: some View {
        let authorizedPhrase = deviceEnabled && !model.usesSampleStore && phase == .active ? revealed?.secret : nil
        let count = authorizedPhrase.map { $0.split(whereSeparator: \.isWhitespace).count }
        let title = count.map { L("BIP-39 助记词冷存储 · %d 词", $0) } ?? L("BIP-39 助记词冷存储")
        let heading = VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: "eye.slash.fill")
                .font(.headline).foregroundStyle(VaultPalette.steel)
            #if os(macOS)
            Text(model.usesSampleStore ? L("示例助记词已遮蔽") : L("通过本机身份验证后，按住查看，松开隐藏。"))
                .font(.footnote).foregroundStyle(.secondary)
            #else
            Text(model.usesSampleStore ? L("示例助记词已遮蔽") : L("通过生物识别后，按住查看，松开隐藏。"))
                .font(.footnote).foregroundStyle(.secondary)
            #endif
        }
        return VStack(alignment: .leading, spacing: 14) {
            ViewThatFits(in: .horizontal) {
                HStack { heading.fixedSize(); Spacer(); mnemonicAccess.fixedSize() }
                VStack(alignment: .leading, spacing: 6) { heading; mnemonicAccess }
            }
            if let authorizedPhrase, let count, let window = access.window {
                HoldToRevealSecret(secret: authorizedPhrase, window: window, wordCount: count)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(14)
        .background(VaultPalette.steel.opacity(0.075), in: RoundedRectangle(cornerRadius: 12))
        .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(VaultPalette.steel.opacity(0.20)) }
    }

    @ViewBuilder private var mnemonicAccess: some View {
        if !model.usesSampleStore {
            if deviceEnabled {
                reveal.buttonStyle(.borderedProminent).tint(VaultPalette.accent)
            } else if let guidance = VaultWorkspace.mnemonicBiometricsGuidance(for: VaultStore.localAuthenticationStatus) {
                Label(guidance, systemImage: "lock").foregroundStyle(.secondary)
            } else {
                #if os(macOS)
                Button(L("启用本机验证…")) { model.panel = .biometrics }
                #else
                Button(L("启用生物识别…")) { model.panel = .biometrics }
                #endif
            }
        }
    }

    private func hardwareField(_ label: String, value: String, copyTitle: String) -> some View {
        let window = access.window
        return LabeledContent(label) {
            HStack(spacing: 4) {
                Text(value.isEmpty ? L("未设置") : value).monospaced().textSelection(.disabled).privacySensitive()
                if singleVersion, !value.isEmpty, let session = model.session {
                    VaultCopyAction(copyTitle) {
                        guard window == access.window, revealed?.hardware != nil else { return false }
                        return model.copySecret(value, from: revision, session: session)
                    }
                }
            }
        }
    }

    @ViewBuilder private var hardwareDetail: some View {
        let serial = entry.hardware?.serial ?? ""
        let services = entry.hardware?.services ?? ""
        VStack(alignment: .leading, spacing: 0) {
            LabeledContent(L("序列号")) {
                HStack(spacing: 4) {
                    Text(serial.isEmpty ? L("未填写") : serial)
                        .monospaced()
                        .foregroundStyle(serial.isEmpty ? .secondary : .primary)
                        .textSelection(.enabled)
                    if singleVersion, !serial.isEmpty, let session = model.session {
                        VaultCopyAction(L("复制序列号")) { model.copySecret(serial, from: revision, session: session) }
                    }
                }
            }
            LabeledContent(L("已绑定服务")) {
                Text(services.isEmpty ? L("未填写") : services)
                    .foregroundStyle(services.isEmpty ? .secondary : .primary)
                    .textSelection(.enabled)
            }
            HStack {
                reveal
                Spacer(minLength: 0)
                if revealed != nil {
                    Text(L("20 秒后自动隐藏")).font(.footnote).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 10)
            if let h = revealed?.hardware {
                Divider()
                hardwareField("PIN", value: h.pin, copyTitle: L("复制 PIN"))
                hardwareField("PUK", value: h.puk, copyTitle: L("复制 PUK"))
                hardwareField(L("恢复码"), value: h.recovery, copyTitle: L("复制恢复码"))
            }
        }
        #if os(macOS)
        .padding(.horizontal, 12)
        .vaultInsetPanel()
        #endif
    }

    @ViewBuilder private var environmentDetail: some View {
        let summary = try? EnvironmentSet.summary(entry.secret)
        let keys = summary?.names ?? []
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(L("环境变量名（%d 个）", keys.count)).font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                if !keys.isEmpty, singleVersion, let session = model.session {
                    VaultCopyAction(L("复制变量名列表")) {
                        model.copySecret(keys.joined(separator: "\n"), from: revision, session: session)
                    }
                }
            }
            if !keys.isEmpty {
                VaultBadgeFlow {
                    ForEach(keys, id: \.self) { key in
                        Text(key)
                            .font(.footnote.monospaced().weight(.medium))
                            .padding(.horizontal, 8).padding(.vertical, 4)
                            .background(VaultPalette.environment.opacity(0.14), in: RoundedRectangle(cornerRadius: 6))
                            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(VaultPalette.environment.opacity(0.28)) }
                            .textSelection(.enabled)
                    }
                }
            }
            if summary != nil {
                Text(L("获批后，zv run 启动的进程可以读取所选变量的明文。"))
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                Label(L("无法解析配置，请显示变量值后检查。"), systemImage: "exclamationmark.triangle")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        #if os(macOS)
        .padding(14)
        .vaultInsetPanel()
        #endif
    }

    private func protectedPanel<Content: View>(_ content: Content) -> some View {
        content
            .onRevealExpiry(access.window) { if access.window == $0 { access.hide() } }
            .onChange(of: phase, initial: true) { _, phase in access.transition(to: phase) }
            .onChange(of: [deviceEnabled, allowsSSHPrivateKeyPassword, singleVersion]) { _, _ in access.invalidate() }
            .onChange(of: model.session) { _, _ in access.invalidate() }
            .onChange(of: model.presentation?.id) { _, _ in access.invalidate() }
            .onChange(of: model.historyTarget?.id) { _, _ in access.invalidate() }
            .onDisappear { access.transition(to: .background) }
    }

    var body: some View {
        #if os(macOS)
        if (entry.kind == .ssh || entry.kind == .environment), let session = model.session {
            if !singleVersion {
                Text(L("请重新打开条目，解决版本冲突后重试。")).foregroundStyle(.secondary)
            } else if entry.kind == .environment {
                ProjectConfigurationRow(revision: revision, session: session, model: model)
                    .padding(12)
                    .vaultInsetPanel()
            }
        }
        #endif
        switch entry.kind {
        case .hardware:
            protectedPanel(hardwareDetail)
        case .totp:
            if let service = entry.service, !service.isEmpty {
                LabeledContent(L("关联服务"), value: service)
            }
            if !entry.username.isEmpty {
                LabeledContent(L("账号"), value: entry.username)
            }
            if !singleVersion {
                Label(L("请先解决版本冲突，再使用动态验证码。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else if let session = model.session, let factor = PasswordAudit.timeCode(for: revision, in: model.heads) {
                LoginTimeCodeCard(token: factor.token) { code, expiration in
                    model.copyTimeCode(code, expiresAt: expiration, session: session, source: revision, factorID: factor.revisionID)
                }
                .id(factor.revisionID)
            } else {
                Label(L(AssetError.seed), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            }
        case .sshPublic:
            if let key = try? SSHPublicIdentity(entry.secret) {
                sshFields(algorithm: key.algorithm, fingerprint: key.fingerprint,
                          publicKey: key.authorizedKey, isCertificate: key.isCertificate)
            }
        case .ssh:
            if let key = try? SSHIdentity(entry.secret) {
                let comment = entry.sshComment ?? key.importedComment
                sshFields(algorithm: key.algorithm, fingerprint: key.fingerprint, publicKey: key.authorizedKey(comment: comment),
                          setupKey: key.authorizedKey(comment: nil), comment: comment,
                          signingPolicy: key.enclaveSigningPolicy)
                if key.isDeviceBound {
                    #if !os(macOS)
                    Label(L("Secure Enclave 持有私钥"), systemImage: "cpu").foregroundStyle(.secondary)
                    #else
                    if !singleVersion {
                        Label(L("Secure Enclave 持有私钥"), systemImage: "cpu").foregroundStyle(.secondary)
                    }
                    #endif
                } else {
                    protectedPanel(softwareSSHPrivateKey)
                }
            }
        case .environment:
            environmentDetail
        case .passkey:
            VStack(spacing: 0) {
                LabeledContent(L("服务"), value: entry.service ?? "")
                LabeledContent(L("账号"), value: entry.username)
            }
            #if os(macOS)
            .padding(.horizontal, 12)
            .vaultInsetPanel()
            #endif
        case .seed:
            let receivingAddresses = model.usesSampleStore ? nil : model.verifiedWalletAddresses[revision.id]
            if !singleVersion, entry.walletAddresses != nil {
                Label(L("请先解决钱包版本冲突，再查看收款地址。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else if model.usesSampleStore || receivingAddresses != nil {
                HStack {
                    Label(L("离线派生多链收款地址"), systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                    Spacer()
                    if model.usesSampleStore {
                        Text(L("示例钱包无法收款")).accessibilityIdentifier("wallet.sample")
                            .font(.footnote).foregroundStyle(.secondary)
                    } else {
                        Text(L("本机离线派生")).font(.footnote).foregroundStyle(.secondary)
                    }
                }
                VStack(spacing: 0) {
                    if let receivingAddresses, let session = model.session {
                        WalletAddressRows(addresses: receivingAddresses) { address in
                            guard model.verifiedWalletAddresses[revision.id] == receivingAddresses else { return false }
                            return model.copySecret(address, from: revision, session: session)
                        }
                    } else if model.usesSampleStore {
                        ForEach(WalletAddresses.Chain.allCases, id: \.self) { chain in
                            WalletAddressRow(chain: chain, address: chain.rawValue + "-DEMO-ADDRESS")
                        }
                    }
                }
                #if os(macOS)
                .padding(.horizontal, 12).vaultInsetPanel()
                #endif
            } else if model.invalidWalletRevisionIDs.contains(revision.id) {
                Label(L("收款地址与助记词无法核对，请检查备份来源。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else if entry.hasWalletRecoveryVerification, model.walletIndexFailed {
                Label(L("无法读取保险箱，收款地址尚未核验。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
                Button(L("重新读取条目"), action: model.reloadEntries).disabled(model.busy)
            } else if entry.hasWalletRecoveryVerification {
                ProgressView(L("正在核验收款地址…"))
            } else if entry.walletAddresses != nil {
                if VaultStore.localAuthenticationAvailable, deviceEnabled, let session = model.session {
                    Button(L("验证助记词访问后显示收款地址…")) {
                        model.runEntryEdit(session: session) { store in
                            try await store.verifyWalletRecovery(revision, session: session)
                        }
                    }.disabled(model.busy)
                } else {
                    #if os(macOS)
                    Text(L("验证助记词访问后才能使用收款地址。可通过加密备份在支持本机验证的设备上恢复并验证。"))
                        .foregroundStyle(.secondary)
                    #else
                    Text(L("验证助记词访问后才能使用收款地址。可通过加密备份在支持生物识别的设备上恢复并验证。"))
                        .foregroundStyle(.secondary)
                    #endif
                }
            }
            protectedPanel(mnemonicPanel)
        default: EmptyView()
        }
    }
}

#if os(macOS)
private struct SetupHeading: View {
    let title: String
    let symbol: String
    let badge: String

    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: symbol)
                .foregroundStyle(VaultPalette.accent)
                .frame(width: 16)
            Text(title).font(.callout.weight(.semibold))
            VaultBadge(title: badge, foreground: VaultPalette.steel, tint: VaultPalette.steel)
        }
    }
}

private struct ProjectConfigurationRow: View {
    let revision: Revision
    let session: Session
    @ObservedObject var model: VaultWorkspace

    var body: some View {
        let heading = SetupHeading(title: L("项目配置"), symbol: "doc.text", badge: ".zv.toml")
        ViewThatFits(in: .horizontal) {
            HStack {
                heading
                Spacer()
                buttons
            }
            VStack(alignment: .leading, spacing: 8) {
                heading
                buttons
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var buttons: some View {
        HStack(spacing: 8) {
            VaultCopyAction(L("复制 CLI 配置"), labelSymbol: "terminal") {
                model.copyCLIProject(revision, session: session)
            }
            .help(L("复制 CLI 项目声明（.zv.toml）"))
            VaultCopyAction(L("复制 MCP 配置"), labelSymbol: "point.3.connected.trianglepath") {
                model.copyCLIProject(revision, session: session, mcp: true)
            }
            .help(L("复制 MCP 项目声明（.zv.toml）"))
        }
        .disabled(model.hasDamagedRevisions)
    }
}

private struct SSHKeySetup: View {
    let publicKey: String
    let comment: String?
    let revision: Revision
    let session: Session
    @ObservedObject var model: VaultWorkspace
    @State private var exportedPath: String?
    @State private var alias = "github.com"
    @State private var savePanel: NSSavePanel?

    private var filename: String {
        SSHAgentSetup.suggestedPublicKeyFilename(title: revision.value?.title ?? "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if revision.value != nil {
                ProjectConfigurationRow(revision: revision, session: session, model: model)
                Divider()
            }
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    SetupHeading(title: L("公钥文件"), symbol: "key", badge: ".pub")
                    Spacer()
                    Button(action: exportPublicKey) {
                        Label(L("导出公钥…"), systemImage: "square.and.arrow.up")
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.busy || savePanel != nil)
                }
                hint(L("导出的公钥在切箱或停止代理后仍会保留。代理生成的选钥文件仅供当前保险箱临时使用。"))
            }
            Divider()
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 8) {
                    hint(L("在 GitHub Settings → SSH and GPG keys 中，将公钥添加为 Authentication Key。"))
                    github
                }
                .padding(.top, 6)
            } label: {
                SetupHeading(title: "GitHub SSH", symbol: "network", badge: "Authentication Key")
            }
            Divider()
            DisclosureGroup {
                VStack(alignment: .leading, spacing: 8) {
                    hint(L("如需让 GitHub 验证提交签名，请在 SSH and GPG keys 中将公钥添加为 Signing Key。"))
                    signing
                }
                .padding(.top, 6)
            } label: {
                SetupHeading(title: L("Git 提交签名"), symbol: "signature", badge: "Signing Key")
            }
        }
        .padding(12)
        .vaultInsetPanel()
        .onDisappear { savePanel?.cancel(nil) }
    }

    @ViewBuilder private var github: some View {
        let path = exportedPath ?? "~/.ssh/\(filename)"
        TextField(L("GitHub 主机别名"), text: $alias)
            .textFieldStyle(.roundedBorder)
        Text(verbatim: "IdentityFile  \(path)").font(.footnote.monospaced()).textSelection(.enabled)
        if let agent = model.sockets?.agentURL {
            if let config = SSHAgentSetup.githubSnippet(agent: agent, alias: alias, publicKeyPath: path) {
                copyButton(L("复制 GitHub SSH 配置"), config)
            } else {
                hint(L("请检查主机别名和公钥路径。别名可使用英文字母、数字、点、连字符和下划线。"))
            }
        } else {
            Button(L("启动本机代理")) { model.startSockets() }
        }
        hint(L("先将公钥导出到上方路径，再把配置放在 ~/.ssh/config 的 Host * 之前。多账号请使用不同别名（如 github.com-work），并在远程仓库地址中使用对应别名。"))
    }

    @ViewBuilder private var signing: some View {
        if let global = SSHAgentSetup.gitSigningSnippet(publicKeyLine: publicKey),
           let profile = SSHAgentSetup.gitMultiAccountSigningSnippet(publicKeyLine: publicKey),
           let signer = SSHAgentSetup.allowedSignersLine(email: comment, publicKeyLine: publicKey) {
            hint(L("让 Git 使用 ZeroVault 的 SSH_AUTH_SOCK。单账号在终端运行全局命令，多账号按文件名分开粘贴并替换 ~/work/。"))
            copyButton(L("复制 Git 签名配置（全局）"), global)
            copyButton(L("复制多账号 Git 签名配置（includeIf）"), profile)
            copyButton(L("复制 allowed_signers 行"), signer)
            hint(L("核对邮箱后将该行追加到 ~/.config/git/allowed_signers，并将 gpg.ssh.allowedSignersFile 指向此文件。"))
        } else {
            hint(L("此密钥类型不支持生成 Git 签名配置。"))
        }
    }

    private func hint(_ text: String) -> some View {
        Text(text).font(.footnote).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }

    private func copyButton(_ title: String, _ value: String) -> some View {
        Button {
            if model.copySecret(value, from: revision, session: session) {
                model.notify(L("已复制到剪贴板"), severity: .success, autoDismissAfter: .seconds(2))
            }
        } label: {
            Label(title, systemImage: "doc.on.doc")
        }
        .buttonStyle(.borderless)
    }

    private func exportPublicKey() {
        let target = EntryActionTarget(revision, session: session)
        guard model.canRevealDetail(target) else { return }
        let panel = NSSavePanel()
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh", isDirectory: true)
        panel.nameFieldStringValue = filename
        panel.allowedContentTypes = [UTType(filenameExtension: "pub") ?? .data]
        panel.canCreateDirectories = true
        savePanel = panel
        panel.begin { response in
            savePanel = nil
            guard response == .OK, let url = panel.url, model.canRevealDetail(target) else { return }
            do {
                try (publicKey + "\n").write(to: url, atomically: true, encoding: .utf8)
                exportedPath = url.path
                model.notify(L("公钥已导出到 %@", url.path), severity: .success, autoDismissAfter: .seconds(5))
            } catch {
                model.error = L("无法导出公钥：%@", error.localizedDescription)
            }
        }
    }
}
#endif
