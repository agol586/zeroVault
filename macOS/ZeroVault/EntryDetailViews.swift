import SwiftUI
import LocalAuthentication
import VaultCore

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

struct AssetSummary: View {
    let entry: Entry
    let revision: Revision
    @ObservedObject var model: VaultWorkspace
    let deviceEnabled: Bool
    let allowsSSHPrivateKeyPassword: Bool
    let singleVersion: Bool
    private var canAccessSSHPrivateKey: Bool { deviceEnabled || allowsSSHPrivateKeyPassword }
    @State private var revealed: Entry?
    @State private var privateKeyPreview: String?
    @State private var receivingAddresses: WalletAddresses?
    @State private var invalidAddresses = false
    private struct CopiedCodeState: Equatable {
        let identifier: String
        let token = UUID()
    }

    @State private var tokenRevealed = false
    @State private var copiedCodeField: CopiedCodeState?
    @State private var copiedTOTP: UUID?
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var revealTitle: String {
        if revealed != nil { return L("结束查看") }
        guard entry.kind == .seed else { return L("验证并查看…") }
        #if os(macOS)
        return L("使用 Touch ID 查看助记词…")
        #else
        return L("%@ 解锁助记词", VaultWindow.biometricLabel.title)
        #endif
    }

    private var reveal: some View {
        Button(revealTitle) {
            if revealed != nil { revealed = nil; return }
            guard let session = model.session else { return }
            let operation: (VaultStore) async throws -> (@MainActor () -> Void) = { core in
                let value = try await core.revealProtected(revision, session: session)
                return { revealed = value }
            }
            if entry.kind == .seed { model.runMnemonicReveal(operation) }
            else { model.run(operation) }
        }
        .task(id: revealed != nil) {
            if revealed != nil { try? await Task.sleep(for: .seconds(20)); if !Task.isCancelled { revealed = nil } }
        }
        .onChange(of: phase) { _, phase in if phase != .active { revealed = nil } }
    }
    private func checkReceivingAddresses() async {
        receivingAddresses = nil
        invalidAddresses = false
        guard entry.hasWalletRecoveryVerification, let session = model.session, let store = model.store else { return }
        do {
            let checked = try await store.receiveAddresses(for: revision, session: session)
            guard !Task.isCancelled, model.session == session else { return }
            receivingAddresses = checked
        } catch {
            if !Task.isCancelled, model.session == session { invalidAddresses = true }
        }
    }

    private func codeField(_ label: String, value: String, identifier: String) -> some View {
        let isCopied = copiedCodeField?.identifier == identifier
        let copiedColor: Color = contrast == .increased ? .primary : VaultPalette.teal
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 8) {
                Text(label == L("公钥") ? L("OpenSSH Public Key（公钥）") : label).font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                Button {
                    model.copySecret(value)
                    withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                        copiedCodeField = CopiedCodeState(identifier: identifier)
                    }
                } label: {
                    Label(isCopied ? L("已复制") : L("复制%@", label),
                          systemImage: isCopied ? "checkmark" : "doc.on.doc")
                        .font(.footnote.weight(.medium))
                }
                .buttonStyle(.borderless)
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

    @ViewBuilder private func sshFields(algorithm: String, fingerprint: String, publicLabel: String, publicKey: String,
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
                    VaultCopyAction(L("复制指纹")) { model.copySecret(fingerprint) }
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
        codeField(publicLabel, value: publicKey, identifier: "ssh.publicKey")
        #if os(macOS)
        if singleVersion, entry.kind == .ssh, let files = model.sshIdentityFiles?[revision.item] {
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
        if !allowsSSHPrivateKeyPassword && !VaultStore.biometricsAvailable {
            model.error = L("当前无法使用 Touch ID。请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥，再重试。")
            return
        }
        #endif
        model.run { core in
            let material = try await core.revealSSHPrivateKey(revision, session: session)
            return {
                guard canAccessSSHPrivateKey, model.itemID == revision.item,
                      model.heads.filter({ $0.item == revision.item }) == [revision] else { return }
                if copy {
                    model.copySecret(material)
                } else {
                    privateKeyPreview = material
                }
            }
        }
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
                            privateKeyPreview = nil
                        }
                    }
                    Button(L("验证并复制私钥…")) { accessSSHPrivateKey(copy: true) }
                }
                .disabled(model.busy)

                #if os(macOS)
                if !allowsSSHPrivateKeyPassword {
                    Text(L("合盖查看请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥。"))
                        .font(.footnote).foregroundStyle(.secondary)
                }
                #endif
                if let privateKeyPreview {
                    HoldToRevealSecret(secret: privateKeyPreview, title: L("按住查看私钥"), hiddenLabel: L("私钥已隐藏"))
                }
            } else if VaultStore.biometricsAvailable {
                Button(L("启用生物识别以访问私钥…")) { model.panel = .biometrics }
            } else {
                #if os(macOS)
                Text(L("请在「保险箱操作 → 本机解锁设置」中允许用 Mac 登录密码访问软件 SSH 私钥。"))
                #else
                Label(L("查看和复制私钥需要支持生物识别的设备"), systemImage: "lock").foregroundStyle(.secondary)
                #endif
            }
        }
        .task(id: privateKeyPreview != nil) {
            guard privateKeyPreview != nil else { return }
            do { try await Task.sleep(for: .seconds(20)) } catch { return }
            privateKeyPreview = nil
        }
        .onChange(of: [deviceEnabled, allowsSSHPrivateKeyPassword, singleVersion]) { _, _ in privateKeyPreview = nil }
        .onChange(of: phase) { _, phase in if phase != .active { privateKeyPreview = nil } }
        .onDisappear { privateKeyPreview = nil }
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
            Text(model.usesSampleStore ? L("示例助记词已遮蔽") : L("通过生物识别后，按住查看，松开隐藏。"))
                .font(.footnote).foregroundStyle(.secondary)
        }
        return VStack(alignment: .leading, spacing: 14) {
            ViewThatFits(in: .horizontal) {
                HStack { heading.fixedSize(); Spacer(); mnemonicAccess.fixedSize() }
                VStack(alignment: .leading, spacing: 6) { heading; mnemonicAccess }
            }
            if let authorizedPhrase, let count {
                HoldToRevealSecret(secret: authorizedPhrase, wordCount: count)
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
            } else if let guidance = VaultWorkspace.mnemonicBiometricsGuidance(for: VaultStore.biometricStatus) {
                Label(guidance, systemImage: "lock").foregroundStyle(.secondary)
            } else {
                Button(L("启用生物识别…")) { model.panel = .biometrics }
            }
        }
    }

    private func formattedTOTP(_ code: String) -> String {
        guard code.count >= 4 else { return code }
        let split = code.index(code.startIndex, offsetBy: code.count / 2)
        return String(code[..<split]) + " " + String(code[split...])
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
                    if !serial.isEmpty {
                        VaultCopyAction(L("复制序列号")) { model.copySecret(serial) }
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
                LabeledContent("PIN") {
                    HStack(spacing: 4) {
                        Text(h.pin.isEmpty ? L("未设置") : h.pin).monospaced().textSelection(.enabled).privacySensitive()
                        if !h.pin.isEmpty { VaultCopyAction(L("复制 PIN")) { model.copySecret(h.pin) } }
                    }
                }
                LabeledContent("PUK") {
                    HStack(spacing: 4) {
                        Text(h.puk.isEmpty ? L("未设置") : h.puk).monospaced().textSelection(.enabled).privacySensitive()
                        if !h.puk.isEmpty { VaultCopyAction(L("复制 PUK")) { model.copySecret(h.puk) } }
                    }
                }
                LabeledContent(L("恢复码")) {
                    HStack(spacing: 4) {
                        Text(h.recovery.isEmpty ? L("未设置") : h.recovery).monospaced().textSelection(.enabled).privacySensitive()
                        if !h.recovery.isEmpty { VaultCopyAction(L("复制恢复码")) { model.copySecret(h.recovery) } }
                    }
                }
            }
        }
        #if os(macOS)
        .padding(.horizontal, 12)
        .vaultInsetPanel()
        #endif
    }

    @ViewBuilder private var tokenDetail: some View {
        VStack(spacing: 0) {
            LabeledContent("API Token") {
                HStack(spacing: 4) {
                    Group {
                        if tokenRevealed {
                            Text(entry.secret).textSelection(.enabled).privacySensitive()
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            Text("••••••••••••••••")
                        }
                    }
                    .monospaced()
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 5))
                    .accessibilityLabel(tokenRevealed ? entry.secret : L("API Token 已隐藏"))
                    VaultIconAction(tokenRevealed ? L("隐藏 API Token") : L("显示 API Token"),
                                    systemImage: tokenRevealed ? "eye.slash" : "eye") {
                        withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                            tokenRevealed.toggle()
                        }
                    }
                    VaultCopyAction(L("复制 API Token")) { model.copySecret(entry.secret) }
                }
            }
        }
        #if os(macOS)
        .padding(.horizontal, 12)
        .vaultInsetPanel()
        #endif
        .onChange(of: phase) { _, newPhase in if newPhase != .active { tokenRevealed = false } }
        .onChange(of: revision.id) { _, _ in tokenRevealed = false }
        .onDisappear { tokenRevealed = false }
    }

    @ViewBuilder private func totpDetail(_ token: TimeCode) -> some View {
        TimelineView(.timeCode) { tick in
            let (code, remaining) = token.current(at: tick.date)
            let urgent = remaining <= 5
            let accentColor: Color = contrast == .increased ? .primary : (urgent ? VaultPalette.token : VaultPalette.verification)
            let copiedColor: Color = contrast == .increased ? .primary : VaultPalette.teal
            VStack(alignment: .leading, spacing: 10) {
                if let service = entry.service, !service.isEmpty {
                    LabeledContent(L("关联服务"), value: service)
                }
                if !entry.username.isEmpty {
                    LabeledContent(L("账号"), value: entry.username)
                }
                HStack(alignment: .center, spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Button {
                            let now = Date()
                            model.copySecret(token.code(at: now), expiresAt: token.expiration(at: now))
                            withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                                copiedTOTP = UUID()
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Text(formattedTOTP(code))
                                    .font(.title.monospacedDigit().weight(.bold))
                                    .foregroundStyle(accentColor)
                                Image(systemName: copiedTOTP != nil ? "checkmark" : "doc.on.doc")
                                    .font(.callout.weight(.semibold))
                                    .foregroundStyle(copiedTOTP != nil ? copiedColor : .secondary)
                                    .accessibilityHidden(true)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(L("复制当前验证码")).accessibilityValue(code)
                        .help(L("点击复制当前验证码"))
                        HStack(spacing: 6) {
                            ZStack {
                                Circle().stroke(.quaternary, lineWidth: 2)
                                Circle().trim(from: 0, to: CGFloat(remaining) / CGFloat(max(token.period, 1)))
                                    .stroke(accentColor, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                                    .rotationEffect(.degrees(-90))
                            }.frame(width: 14, height: 14).accessibilityHidden(true)
                            Text(copiedTOTP != nil ? L("已复制 · %d 秒后刷新", remaining) : L("%d 秒后刷新", remaining))
                                .font(.caption).monospacedDigit()
                                .foregroundStyle(urgent ? accentColor : .secondary)
                        }
                    }
                    Spacer(minLength: 0)
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(L("下一周期")).font(.caption).foregroundStyle(.secondary)
                        Text(formattedTOTP(token.code(at: token.expiration(at: tick.date))))
                            .font(.body.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 6)
                .privacySensitive()
            }
            #if os(macOS)
            .padding(.horizontal, 14).padding(.vertical, 8)
            .vaultInsetPanel()
            #endif
        }
        .task(id: copiedTOTP) {
            guard copiedTOTP != nil else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { copiedTOTP = nil }
        }
    }

    @ViewBuilder private var environmentDetail: some View {
        let keys = (try? EnvironmentSet.parse(entry.secret).keys.sorted()) ?? []
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(L("环境变量名（%d 个）", keys.count)).font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                if !keys.isEmpty {
                    VaultCopyAction(L("复制变量名列表")) {
                        model.copySecret(keys.joined(separator: "\n"))
                    }
                }
            }
            if keys.isEmpty {
                Text(L("暂无可解析的变量。")).font(.callout).foregroundStyle(.secondary)
            } else {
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
            HStack(spacing: 2) {
                Text(L("变量值默认遮蔽")).font(.footnote).foregroundStyle(.secondary)
                VaultInfoTip(L("变量值默认遮蔽，可通过本机 CLI（zv run）按作用域安全注入进程。"))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        #if os(macOS)
        .padding(14)
        .vaultInsetPanel()
        #endif
    }

    var body: some View {
        switch entry.kind {
        case .hardware:
            hardwareDetail
        case .token:
            tokenDetail
        case .totp:
            if let token = try? TimeCode(entry.secret) {
                totpDetail(token)
            }
        case .sshPublic:
            if let key = try? SSHPublicIdentity(entry.secret) {
                sshFields(algorithm: key.algorithm, fingerprint: key.fingerprint,
                          publicLabel: key.isCertificate ? L("证书") : L("公钥"), publicKey: key.authorizedKey)
            }
        case .ssh:
            if let key = try? SSHIdentity(entry.secret) {
                let publicKey = key.authorizedKey(comment: entry.sshComment ?? key.importedComment)
                sshFields(algorithm: key.algorithm, fingerprint: key.fingerprint, publicLabel: L("公钥"), publicKey: publicKey,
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
                    softwareSSHPrivateKey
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
            if model.usesSampleStore || receivingAddresses != nil {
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
                    if let receivingAddresses {
                        WalletAddressRows(addresses: receivingAddresses, copy: { model.copySecret($0) })
                    } else if model.usesSampleStore {
                        ForEach(WalletAddresses.Chain.allCases, id: \.self) { chain in
                            WalletAddressRow(chain: chain, address: chain.rawValue + "-DEMO-ADDRESS")
                        }
                    }
                }
                #if os(macOS)
                .padding(.horizontal, 12).vaultInsetPanel()
                #endif
            } else if invalidAddresses {
                Label(L("收款地址与助记词无法核对，请检查备份来源。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            } else if entry.walletAddresses != nil && !entry.hasWalletRecoveryVerification {
                if VaultStore.biometricsAvailable, deviceEnabled, let session = model.session {
                    Button(L("验证助记词访问后显示收款地址…")) {
                        model.run { store in
                            try await store.verifyWalletRecovery(revision, session: session)
                            let contents = try await store.contents(session)
                            return { model.show(contents, session: session, afterEdit: true) }
                        }
                    }.disabled(model.busy)
                } else {
                    Text(L("验证助记词访问后才能使用收款地址。可通过加密备份在支持生物识别的设备上恢复并验证。"))
                        .foregroundStyle(.secondary)
                }
            }
            mnemonicPanel.task(id: entry.hasWalletRecoveryVerification) {
                if !model.usesSampleStore { await checkReceivingAddresses() }
            }
        default: EmptyView()
        }
    }
}
