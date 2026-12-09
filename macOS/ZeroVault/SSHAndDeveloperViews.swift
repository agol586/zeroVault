import SwiftUI
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

struct CloudSettings: View {
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var backend: SyncBackendKind = .cloudKit
    @State private var clientID = ""
    @State private var showGuide = false
    @State private var enabled = false
    @State private var password = ""
    @State private var discovered: CloudVaultDiscovery?
    @State private var problem: String?
    @State private var working = false
    @State private var choosePassword = false
    @State private var transfer: Task<Void, Never>?

    private var bundleID: String { Bundle.main.bundleIdentifier ?? "com.zerovault.app" }
    private var derivedRedirectURI: String? { GoogleDriveVaultSync.defaultRedirectURI(for: clientID) }
    private var trimmedClientID: String { clientID.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: L("云同步"), subtitle: model.selected?.name ?? "", symbol: backend.symbol)
            Picker(L("同步方式"), selection: $backend) {
                Text("iCloud").tag(SyncBackendKind.cloudKit)
                Text("Google Drive").tag(SyncBackendKind.googleDrive)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .onChange(of: backend) { _, next in
                model.selectedSyncBackend = next
                discovered = nil
                problem = nil
            }

            if backend == .cloudKit {
                iCloudContent
            } else {
                googleDriveContent
            }

            if let status = problem ?? model.syncStatusText {
                Text(status).font(.callout).foregroundStyle(problem != nil ? VaultPalette.danger : .secondary)
            }
            HStack {
                if working || model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(working)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 520, height: 560)
        #endif
        .onChange(of: password) { _, _ in discovered = nil }
        .onDisappear { transfer?.cancel() }
        .interactiveDismissDisabled(working)
        .task {
            backend = model.activeSyncBackend
            clientID = model.googleDriveClientID
            showGuide = clientID.isEmpty
            if let box = model.selected { enabled = (try? await model.store?.syncEnabled(box)) == true }
            if let session = model.session { await model.refreshCloudDomain(session) }
        }
        .confirmationDialog(L("两端改过主密码。此选择会更新另一端的主密码信封。"), isPresented: $choosePassword) {
            if let session = model.session, let store = model.store {
                Button(L("保留本机主密码")) { sync(session, store: store, backend: backend, choice: .local) }
                Button(L("采用云端主密码")) { sync(session, store: store, backend: backend, choice: .cloud) }
            }
            Button(L("取消"), role: .cancel) {}
        }
    }

    @ViewBuilder private var iCloudContent: some View {
        if let service = model.cloud, let store = model.store {
            Form {
                if let session = model.session {
                    Section(L("当前保险箱 · %@", session.box.name)) {
                        if model.vaultSyncBackend == .googleDrive {
                            Text(L("此保险箱当前绑定 Google Drive。可将加密修订迁移到 iCloud（保留原 Google Drive 副本）。"))
                            migrateButton(L("从 Google Drive 迁移到 iCloud"), session: session, store: store, target: .cloudKit)
                                .disabled(model.googleDrive == nil || !model.googleDriveSignedIn)
                        } else {
                            Text(enabled ? L("已绑定 iCloud 账号。保存条目后自动同步，解锁期间也会定期检查变更。")
                                 : L("开启后，加密的修订将上传到当前 iCloud 私有数据库。"))
                            syncControls(session: session, store: store, backend: .cloudKit)
                        }
                    }
                }
                downloadSection(
                    title: L("从 iCloud 添加保险箱"),
                    discover: { try await service.discoverVaults(password: password) },
                    download: { id in try await service.download(vaultID: id, password: password) }
                )
            }.formStyle(.grouped).disabled(working || model.cloudBusy)
        } else {
            Text(model.cloudConfigurationInvalid ? L("此构建的 iCloud 容器配置无效。离线保险箱与文件备份可正常使用。")
                 : L("此构建未配置 iCloud 容器。离线保险箱与文件备份可正常使用。"))
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    @ViewBuilder private var googleDriveContent: some View {
        Form {
            Section(L("Google OAuth 配置")) {
                VaultFormField(L("OAuth 客户端 ID"), text: $clientID,
                               prompt: L("例如：123456-xxxx.apps.googleusercontent.com"))
                    .onChange(of: clientID) { _, newValue in
                        Task { await model.configureGoogleDrive(clientID: newValue) }
                    }
                if let redirectURI = derivedRedirectURI {
                    Text(L("回调 URI：%@", redirectURI))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                } else if !trimmedClientID.isEmpty {
                    Text(L("客户端 ID 应以 .apps.googleusercontent.com 结尾"))
                        .font(.caption)
                        .foregroundStyle(VaultPalette.danger)
                }
                HStack {
                    if model.googleDriveSignedIn {
                        Label(L("已登录 Google 账号"), systemImage: "checkmark.circle.fill")
                            .foregroundStyle(VaultPalette.success)
                        Spacer()
                        Button(L("退出 Google 账号"), role: .destructive) {
                            problem = nil
                            discovered = nil
                            password = ""
                            Task {
                                do { try await model.signOutGoogleDrive() }
                                catch { problem = error.localizedDescription }
                            }
                        }
                    } else {
                        Button(L("登录 Google 账号")) {
                            working = true
                            problem = nil
                            Task {
                                defer { working = false }
                                do {
                                    await model.configureGoogleDrive(clientID: clientID)
                                    try await model.signInGoogleDrive()
                                    showGuide = false
                                } catch { problem = error.localizedDescription }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(derivedRedirectURI == nil)
                    }
                }
                DisclosureGroup(L("如何获取 Google OAuth 客户端 ID"), isExpanded: $showGuide) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(L("1. 打开 console.cloud.google.com，创建或选择一个项目。"))
                        Text(L("2. 在「API 和服务 → 库」中启用 Google Drive API。"))
                        Text(L("3. 在「OAuth 同意屏幕」选择外部（External），并在测试用户中添加你的 Google 邮箱。"))
                        Text(L("4. 在「凭据 → 创建凭据 → OAuth 客户端 ID」选择应用类型为 iOS（无需密钥，支持 PKCE），Bundle ID 填 %@。", bundleID))
                        Text(L("5. 复制生成的客户端 ID（以 .apps.googleusercontent.com 结尾）粘贴到上方，点击「登录 Google 账号」。"))
                        if let consoleURL = URL(string: "https://console.cloud.google.com/apis/credentials") {
                            Link(L("打开 Google Cloud Console"), destination: consoleURL)
                                .padding(.top, 2)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 4)
                }
            }

            if let session = model.session, let store = model.store, model.googleDrive != nil, model.googleDriveSignedIn {
                Section(L("当前保险箱 · %@", session.box.name)) {
                    if model.vaultSyncBackend == .cloudKit {
                        Text(L("此保险箱当前绑定 iCloud。可将加密修订迁移到 Google Drive（保留原 iCloud 副本）。"))
                        migrateButton(L("从 iCloud 迁移到 Google Drive"), session: session, store: store, target: .googleDrive)
                            .disabled(model.cloud == nil)
                    } else {
                        Text(enabled ? L("已绑定 Google Drive（appDataFolder）。保存条目后自动同步，解锁期间也会定期检查变更。")
                             : L("开启后，加密的修订将上传到 Google Drive 隐藏应用数据目录（仅本应用可见）。"))
                        syncControls(session: session, store: store, backend: .googleDrive)
                    }
                }
            }

            if let drive = model.googleDrive, model.googleDriveSignedIn {
                downloadSection(
                    title: L("从 Google Drive 添加保险箱"),
                    discover: { try await drive.discoverVaults(password: password) },
                    download: { id in try await drive.download(vaultID: id, password: password) }
                )
            }
        }.formStyle(.grouped).disabled(working || model.cloudBusy)
    }

    @ViewBuilder
    private func syncControls(session: Session, store: VaultStore, backend: SyncBackendKind) -> some View {
        Button(enabled ? L("立即同步") : L("为本箱开启同步")) {
            sync(session, store: store, backend: backend, enable: !enabled)
        }
        if enabled {
            Button(L("暂停本箱同步")) {
                Task {
                    do {
                        try await store.pauseSync(session.box)
                        await model.refreshCloudDomain(session)
                        guard model.session == session else { return }
                        enabled = false
                        model.syncState = .paused
                    }
                    catch { problem = error.localizedDescription }
                }
            }
        }
        if model.syncState == .passwordConflict {
            Button(L("选择要保留的主密码…")) { choosePassword = true }
        }
    }

    private func migrateButton(_ title: String, session: Session, store: VaultStore, target: SyncBackendKind) -> some View {
        Button(title) {
            working = true
            problem = nil
            Task {
                defer { working = false }
                do {
                    try await model.migrateSync(session, to: target)
                    enabled = (try? await store.syncEnabled(session.box)) == true
                } catch { problem = error.localizedDescription }
            }
        }
    }

    private func downloadSection(
        title: String,
        discover: @escaping () async throws -> CloudVaultDiscovery,
        download: @escaping (UUID) async throws -> Box
    ) -> some View {
        Section(title) {
            VaultFormField(L("主密码"), text: $password, prompt: L("输入主密码"), kind: .password)
            Button(L("查找云端保险箱")) {
                working = true
                problem = nil
                discovered = nil
                transfer = Task {
                    defer { working = false }
                    do {
                        discovered = try await discover()
                    } catch { problem = error.localizedDescription }
                }
            }.disabled(password.isEmpty)

            if let result = discovered {
                if result.matches.isEmpty {
                    Text(result.totalRemoteCount == 0
                         ? L("云端暂无保险箱。")
                         : L("云端找到 %d 个保险箱，但当前主密码未能解开。", result.totalRemoteCount))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(result.matches) { match in
                        HStack {
                            Label(match.box.name, systemImage: "lock.shield")
                                .font(.callout.weight(.medium))
                            Spacer()
                            if match.alreadyLocal {
                                Text(L("本机已有"))
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            } else {
                                Button(L("下载")) {
                                    guard let store = model.store else { return }
                                    working = true
                                    problem = nil
                                    let epoch = model.epoch
                                    transfer = Task {
                                        defer { working = false }
                                        do {
                                            let box = try await download(match.box.id)
                                            let boxes = try await store.list()
                                            guard model.epoch == epoch else { return }
                                            password = ""
                                            discovered = nil
                                            model.select(box); model.boxes = boxes
                                            dismiss()
                                        } catch { problem = error.localizedDescription }
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }
        }
    }

    private func sync(_ session: Session, store: VaultStore, backend: SyncBackendKind,
                      enable: Bool = false, choice: PasswordChoice = .automatic) {
        working = true
        problem = nil
        Task {
            await model.synchronize(session, backend: backend, enable: enable, choice: choice)
            enabled = (try? await store.syncEnabled(session.box)) == true
            working = false
        }
    }
}

#if os(macOS)
struct SSHSignatureBanner: View {
    let key: SSHIdentity
    let title: String
    let deviceEnabled: Bool
    @ObservedObject var model: VaultWorkspace

    var body: some View {
        let signingHelp: String = switch key.enclaveSigningPolicy {
        case .biometrics: L("合盖时可使用原设备已配对的 Touch ID 键盘，或新建采用「%@」策略的密钥并登记新公钥。",
                            SSHSigningPolicy.deviceOwner.localizedLabel)
        case .deviceOwner: L("每次签名由原设备确认，合盖时可使用 Mac 登录密码。")
        case nil: L("通过 OpenSSH 验证这把密钥的本机签名。")
        }
        let explanation = VStack(alignment: .leading, spacing: 4) {
            Label(key.isDeviceBound ? L("私钥由 Apple Secure Enclave 硬件隔离") : L("SSH 签名验证"),
                  systemImage: key.isDeviceBound ? "cpu" : "terminal")
                .font(.callout.weight(.semibold))
            Text(signingHelp)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        let signature = SSHSignatureAction(key: key, title: title, deviceEnabled: deviceEnabled, model: model)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                explanation.frame(minWidth: 180)
                Spacer(minLength: 0)
                signature.fixedSize(horizontal: true, vertical: false)
            }
            VStack(alignment: .leading, spacing: 9) {
                explanation
                signature
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .vaultInsetPanel(tint: key.isDeviceBound ? VaultPalette.brass : VaultPalette.steel)
    }
}

struct SSHSignatureAction: View {
    let key: SSHIdentity
    let title: String
    let deviceEnabled: Bool
    @ObservedObject var model: VaultWorkspace

    private var setupRequired: Bool { !key.isDeviceBound && !deviceEnabled }

    var body: some View {
        Button {
            if key.enclaveSigningPolicy == .biometrics && !SSHSigningPolicy.biometrics.isAvailable {
                model.error = L("这把 SEP 密钥需要原设备的 Touch ID。请打开盖子或使用已配对的 Touch ID 键盘后重试。")
                return
            }
            if setupRequired { model.panel = .biometrics; return }
            if model.sockets == nil { model.startSockets() }
            guard let sockets = model.sockets else { return }
            let publicKey = key.authorizedKey(comment: nil)
            model.run { _ in
                try await sockets.testSignature(publicKey: publicKey, userInitiated: true)
                return { model.notify(L("「%@」已通过 OpenSSH 签名验证。", title), severity: .success, autoDismissAfter: .seconds(5)) }
            }
        } label: {
            if setupRequired {
                Label(L("启用生物识别以签名…"), systemImage: "touchid")
            } else {
                Label(L("模拟 git push / SSH 签名"), systemImage: "terminal")
            }
        }
        .buttonStyle(.borderedProminent)
        .tint(VaultPalette.accent)
        .accessibilityIdentifier("ssh.sign")
        .disabled(model.busy || !key.isAvailableOnThisDevice || (setupRequired && !VaultStore.biometricsAvailable))
        .help(setupRequired ? L("软件密钥签名需要先为此保险箱启用生物识别。") :
              key.isAvailableOnThisDevice ? L("使用 ssh-add -T 进行本机签名验证") : L("此硬件密钥需要在创建它的设备上使用"))
    }
}

enum CLIPrompt: Identifiable {
    enum Answer { case session(Session), decision(CLIApprovalDecision) }
    case unlock(CLIUnlockRequest, UUID)
    case approve(CLIApprovalRequest)

    var id: UUID {
        switch self {
        case .unlock(_, let id): id
        case .approve(let request): request.id
        }
    }
}

struct CLIPromptView: View {
    @ObservedObject var model: VaultWorkspace
    let prompt: CLIPrompt
    @State private var password = ""
    @State private var allowsMacPassword = false
    @State private var canUseDevice = false
    @FocusState private var passwordFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch prompt {
            case .unlock(let request, _): unlock(request)
            case .approve(let request): approve(request)
            }
        }
        .padding(20)
        .frame(width: 460)
    }

    private func details(vault: String, set: String, argv0: String, cwd: String) -> some View {
        Group {
            LabeledContent(L("保险箱"), value: vault)
            LabeledContent(L("变量集"), value: set).lineLimit(1)
            LabeledContent(L("命令"), value: argv0).lineLimit(1).truncationMode(.middle)
            LabeledContent(L("工作目录"), value: cwd).lineLimit(1).truncationMode(.middle)
        }
    }

    private func unlock(_ request: CLIUnlockRequest) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(L("解锁保险箱以运行 zv"), systemImage: "lock.open").font(.headline)
            details(vault: request.vault, set: request.set, argv0: request.argv0, cwd: request.cwd)
            SecureField(L("保险箱主密码"), text: $password)
                .vaultPlainTextInput()
                .focused($passwordFocused)
                .onSubmit { if !password.isEmpty { submit(password: password) } }
            if let error = model.cliPromptError { Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.secondary) }
            HStack {
                Button(L("拒绝")) { model.answerCLI(prompt, .deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                if model.cliBusy { ProgressView().controlSize(.small).accessibilityLabel(L("正在解锁")) }
                if canUseDevice {
                    Button(allowsMacPassword ? L("用 Mac 验证解锁") : L("用 Touch ID 解锁")) { submit(password: nil) }
                        .disabled(model.busy || model.cliBusy)
                }
                Button(L("解锁")) { submit(password: password) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy || model.cliBusy || password.isEmpty)
            }
        }
        .task {
            passwordFocused = true
            guard let store = model.store, let box = model.selected,
                  let status = try? await store.localUnlockStatus(box), !status.requiresMasterPassword
            else { return }
            let enrollment = try? await store.biometricEnrollment(box)
            guard !Task.isCancelled else { return }
            allowsMacPassword = status.allowsMacPassword
            canUseDevice = allowsMacPassword || enrollment?.isAvailableOnThisDevice == true && VaultStore.biometricsAvailable
        }
    }

    private func submit(password: String?) {
        model.submitCLIUnlock(prompt, password: password, allowMacPassword: allowsMacPassword)
        self.password = ""
    }

    private func approve(_ request: CLIApprovalRequest) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(L("允许 zv 注入环境变量？"), systemImage: "terminal").font(.headline)
            details(vault: request.box.name, set: request.set, argv0: request.argv.first ?? "", cwd: request.cwd)
            LabeledContent(L("来源"), value: request.source.hasPrefix("mcp") ? "MCP" : "zv")
            if let http = request.http { LabeledContent(L("HTTP 请求")) { Text(http).font(.caption.monospaced()).lineLimit(3).truncationMode(.middle) } }
            if request.argv.count > 1 {
                LabeledContent(L("完整参数")) { Text(request.argv.joined(separator: " ")).font(.caption.monospaced()).lineLimit(4).truncationMode(.middle) }
            }
            if let sshKey = request.sshKey { LabeledContent(L("SSH 密钥"), value: sshKey) }
            LabeledContent(L("变量")) { Text(request.variables.joined(separator: ", ")).font(.caption.monospaced()) }
            if request.highRisk {
                Label(L("此条目带有生产或高风险标签，不能设为始终允许。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.caption)
            }
            if request.interpreter {
                Label(L("命令是解释器或启动器，授权后它运行的任意脚本都能读取这些变量。"), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.caption)
            }
            Text(L("本次会话：10 分钟内仅限相同目录与变量，锁定即失效。始终允许：仅限相同目录、条目与变量，可在设置中撤销。"))
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Button(L("拒绝")) { model.answerCLI(prompt, .deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(L("始终允许")) { model.answerCLI(prompt, .always) }.disabled(!request.allowsAlways)
                Button(L("本次会话")) { model.answerCLI(prompt, .session) }
                Button(L("允许一次")) { model.answerCLI(prompt, .once) }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
    }
}

struct CLIAuthorizationSection: View {
    let session: Session
    @ObservedObject var model: VaultWorkspace
    @State private var rules: [CLIRule] = []
    @State private var events: [CLIAuditEvent] = []
    @State private var failed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(L("zv 始终允许规则")).font(.headline)
                Spacer()
                Button(L("全部撤销")) { revoke(nil) }.disabled(rules.isEmpty)
            }
            if failed { Label(L("暂时无法读取 zv 授权记录"), systemImage: "exclamationmark.circle").foregroundStyle(.secondary) }
            if rules.isEmpty && !failed { Text(L("暂无规则")).font(.caption).foregroundStyle(.secondary) }
            ForEach(rules) { rule in
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(rule.title + " · " + rule.variables.joined(separator: ", ")).lineLimit(1)
                        if rule.source?.hasPrefix("mcp") == true { Text("MCP").font(.caption) }
                        Text(rule.cwd).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                        if rule.interpreter {
                            Label(L("解释器命令"), systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                        }
                    }
                    Spacer()
                    Button(L("撤销")) { revoke(rule.id) }
                }
            }
            Text(L("zv 请求历史")).font(.headline)
            ForEach(events.suffix(8).reversed()) { event in
                Text(event.time.formatted(date: .abbreviated, time: .standard) + " · " + label(event.result) + " · "
                     + event.variables.joined(separator: ", ")).font(.caption).lineLimit(1)
            }
        }
        .task(id: session) {
            while !Task.isCancelled {
                guard let store = model.store else { return }
                let latestRules = try? await store.cliRules(session)
                let latestEvents = try? await store.cliAudit(session)
                guard !Task.isCancelled, model.session == session else { return }
                failed = latestRules == nil || latestEvents == nil
                if let latestRules, latestRules != rules { rules = latestRules }
                if let latestEvents, latestEvents != events { events = latestEvents }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    private func revoke(_ id: UUID?) {
        Task {
            guard let store = model.store else { return }
            do {
                if let id { try await store.revokeCLIRule(id, session: session) }
                else { try await store.revokeAllCLIAuthorizations(session) }
                rules = (try? await store.cliRules(session)) ?? rules
            } catch { failed = true }
        }
    }

    private func label(_ result: CLIAuditEvent.Result) -> String {
        switch result {
        case .released: L("已放行")
        case .denied: L("已拒绝")
        case .cancelled: L("授权已取消")
        case .timedOut: L("请求超时")
        case .locked: L("保险箱已锁定")
        case .changed: L("授权或条目已变更")
        case .authenticationFailed: L("身份验证失败")
        case .failed: L("请求失败")
        }
    }
}

struct SSHApprovalView: View {
    @ObservedObject var model: VaultWorkspace
    let request: SSHAgentRequest
    @State private var password = ""
    @State private var allowsMacPassword = false
    @State private var canUseDevice = false
    @FocusState private var passwordFocused: Bool

    private var unlocked: Bool { model.session?.box == request.box }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label(L("允许本次 SSH 签名？"), systemImage: "signature")
                .font(.headline).accessibilityAddTraits(.isHeader)
            LabeledContent(L("调用进程"), value: request.process)
            if let application = request.applicationName {
                LabeledContent(L("发起应用"), value: application).lineLimit(1)
            }
            switch request.purpose {
            case .login(let user, let knownHost):
                LabeledContent(L("用途"), value: L("SSH 登录 · %@", user)).lineLimit(1)
                if let knownHost { LabeledContent(L("known_hosts 主机"), value: knownHost).lineLimit(1) }
            case .signature(let namespace):
                LabeledContent(L("用途"), value: namespace == "git" ? L("Git 签名") : L("SSHSIG · %@", namespace)).lineLimit(1)
            case nil:
                EmptyView()
            }
            LabeledContent(L("保险箱"), value: request.box.name)
            LabeledContent(L("公钥指纹")) { Text(request.fingerprint).font(.system(.footnote, design: .monospaced)) }
            LabeledContent(L("请求"), value: request.requestID)
            if !unlocked {
                SecureField(L("保险箱主密码"), text: $password)
                    .vaultPlainTextInput()
                    .focused($passwordFocused)
                    .onSubmit { if !password.isEmpty { approve(password: password) } }
            }
            if let error = model.sshApprovalError { Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.secondary) }
            HStack {
                Button(L("拒绝")) { model.rejectSSHRequest(request) }.keyboardShortcut(.cancelAction)
                Spacer()
                if model.approvingSSH { ProgressView().controlSize(.small).accessibilityLabel(L("正在解锁")) }
                if !unlocked && canUseDevice {
                    Button(allowsMacPassword ? L("用 Mac 验证并允许") : L("用 Touch ID 并允许")) { approve(password: nil) }
                        .disabled(model.busy || model.approvingSSH)
                }
                Button(unlocked ? L("允许本次") : L("解锁并允许本次")) { approve(password: unlocked ? nil : password) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.busy || model.approvingSSH || !unlocked && password.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 440)
        .task {
            passwordFocused = !unlocked
            guard !unlocked, let store = model.store,
                  let status = try? await store.localUnlockStatus(request.box), !status.requiresMasterPassword
            else { return }
            let enrollment = try? await store.biometricEnrollment(request.box)
            guard !Task.isCancelled else { return }
            allowsMacPassword = status.allowsMacPassword
            canUseDevice = allowsMacPassword || enrollment?.isAvailableOnThisDevice == true && VaultStore.biometricsAvailable
        }
    }

    private func approve(password: String?) {
        model.approveSSHRequest(request, password: password, allowMacPassword: allowsMacPassword)
        self.password = ""
    }
}

struct SSHSigningAudit: View {
    let session: Session
    let item: UUID?
    @ObservedObject var model: VaultWorkspace
    @State private var events: [SSHSigningEvent] = []
    @State private var auditUnavailable = false

    var body: some View {
        VaultDetailSection {
            HStack {
                Label(L("SSH 签名历史"), systemImage: "checklist").font(.headline)
                Spacer()
                Text(L("共 %d 条记录", events.count)).font(.footnote).foregroundStyle(.secondary)
            }
            if auditUnavailable {
                Label(L("暂时无法读取签名历史"), systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
            } else if events.isEmpty {
                Label(L("暂无签名记录"), systemImage: "clock")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12).vaultInsetPanel()
            } else {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(events) { event in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(resultLabel(event.result)).fontWeight(.medium)
                                Spacer()
                                Text(event.time.formatted(date: .abbreviated, time: .standard)).monospacedDigit()
                            }
                            Text(event.process + " · " + event.keyAlgorithm + (event.usedCertificate ? " · " + L("SSH 证书") : ""))
                            let policy = event.enclavePolicy.map { "SEP · " + $0.localizedLabel } ?? L("软件密钥 · 生物识别")
                            Text(L("%@ · 请求 %@", policy, event.requestID))
                            Text(event.fingerprint).font(.footnote.monospaced()).textSelection(.enabled)
                        }
                        .font(.footnote)
                        if event.id != events.last?.id { Divider() }
                    }
                }
                .padding(12).vaultInsetPanel()
            }
        }
        .task(id: session) {
            while !Task.isCancelled {
                guard let store = model.store else { return }
                let latest = try? await store.sshAudit(session, item: item)
                guard !Task.isCancelled, model.session == session else { return }
                if auditUnavailable != (latest == nil) { auditUnavailable = latest == nil }
                if let latest, latest != events { events = latest }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    private func resultLabel(_ result: SSHSigningEvent.Result) -> String {
        switch result {
        case .signed: L("签名成功")
        case .refused: L("已拒绝")
        case .timedOut: L("请求超时")
        case .cancelled: L("授权已取消")
        case .authenticationFailed: L("身份验证失败")
        case .enrollmentRequired: L("本箱未启用生物识别")
        case .changed: L("授权或条目已变更")
        case .failed: L("签名失败")
        }
    }

}

struct DeveloperSettings: View {
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var showingAudit = false
    @State private var choosingKnownHosts = false
    @State private var knownHostsError: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: L("本机 SSH 与 CLI"), subtitle: model.selected?.name ?? "", symbol: "terminal", color: VaultPalette.steel)
            Divider()
            if let sockets = model.sockets {
                Text("SSH_AUTH_SOCK").font(.headline)
                Text(sockets.agentURL.path).monospaced().textSelection(.enabled)
                Text(L("zv 命令")).font(.headline)
                Text(Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/zv").path).monospaced().textSelection(.enabled)
                Text("ZV_SOCKET").font(.headline)
                Text(sockets.cliURL.path).monospaced().textSelection(.enabled)
                Button(model.sshIdentityFiles == nil ? L("生成 OpenSSH 选钥文件") : L("清除 OpenSSH 选钥文件")) {
                    model.setSSHIdentityFilesEnabled(model.sshIdentityFiles == nil)
                }.disabled(model.session == nil)
                if model.sshIdentityFiles != nil {
                    HStack(spacing: 2) {
                        Text(L("选钥文件已生成")).font(.footnote).foregroundStyle(.secondary)
                        VaultInfoTip(L("在 SSH 私钥详情中复制公钥和证书路径。"))
                    }
                }
                if let error = model.sshIdentityFilesError {
                    Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
                }
                HStack {
                    Button(model.hasSSHKnownHosts ? L("更换 known_hosts…") : L("载入 known_hosts…")) { choosingKnownHosts = true }
                    if model.hasSSHKnownHosts {
                        Button(L("清除")) { try? model.setSSHKnownHosts(nil); knownHostsError = nil }
                    }
                }
                if let knownHostsError {
                    Label(knownHostsError, systemImage: "exclamationmark.circle").foregroundStyle(.secondary)
                }
                Button(L("停止并锁定")) { model.stopSockets(); model.lock(); dismiss() }
            } else {
                Text(L("仅当前箱可用。SSH 签名按密钥的签名策略验证，变量注入需要本机生物识别。每次请求单独授权。"))
                Button(L("启动本机代理")) { model.startSockets() }
            }
            if let session = model.session {
                Button(L("查看 SSH 签名历史")) { showingAudit = true }
                CLIAuthorizationSection(session: session, model: model)
            }
            if let error = model.error { Text(error).foregroundStyle(.red) }
            HStack { Spacer(); Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(24).frame(width: 480)
        .fileImporter(isPresented: $choosingKnownHosts, allowedContentTypes: [.data]) { result in
            do {
                try model.setSSHKnownHosts(result.get())
                knownHostsError = nil
            } catch { knownHostsError = L("无法读取 known_hosts。") }
        }
        .sheet(isPresented: $showingAudit) {
            if let session = model.session {
                VStack(alignment: .trailing, spacing: 12) {
                    ScrollView { SSHSigningAudit(session: session, item: nil, model: model) }
                    Button(L("完成")) { showingAudit = false }.keyboardShortcut(.cancelAction)
                }
                .padding(24)
                .frame(width: 480, height: 420)
                .modifier(SheetPrivacy())
            }
        }
        .onChange(of: model.session) { _, _ in showingAudit = false }
    }
}
#endif
