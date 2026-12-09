import SwiftUI
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

struct CloudSettings: View {
    private enum CloudField: Hashable { case name, password }

    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focusedField: CloudField?
    @State private var nameGuard = VaultFormNameGuard()
    @State private var enabled = false
    @State private var name = ""
    @State private var password = ""
    @State private var problem: String?
    @State private var working = false
    @State private var choosePassword = false
    @State private var transfer: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: L("iCloud 同步"), subtitle: model.selected?.name ?? "", symbol: "icloud")
            if let service = model.cloud, let store = model.store {
                Form {
                    if let session = model.session {
                        Section(L("当前保险箱 · %@", session.box.name)) {
                            Text(enabled ? L("已绑定 iCloud 账号。保存条目后自动同步，解锁期间也会定期检查变更。") : L("开启后，加密的修订将上传到当前 iCloud 私有数据库。"))
                            Button(enabled ? L("立即同步") : L("为本箱开启同步")) {
                                sync(session, store: store, enable: !enabled)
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
                    }
                    Section(L("从 iCloud 添加保险箱")) {
                        VaultFormField(L("原保险箱名称"), text: $name, prompt: L("输入原保险箱名称"))
                            .focused($focusedField, equals: .name)
                        VaultFormField(L("主密码"), text: $password, prompt: L("输入主密码"), kind: .password)
                            .focused($focusedField, equals: .password)
                        Button(L("验证并下载")) {
                            working = true
                            problem = nil
                            let epoch = model.epoch
                            transfer = Task {
                                defer { working = false; password = "" }
                                do {
                                    let box = try await service.download(name: name, password: password)
                                    let boxes = try await store.list()
                                    guard model.epoch == epoch else { return }
                                    model.select(box); model.boxes = boxes
                                    dismiss()
                                } catch { problem = error.localizedDescription }
                            }
                        }.disabled(password.isEmpty || name.isEmpty)
                    }
                }.formStyle(.grouped).disabled(working || model.cloudBusy)
                if let status = problem ?? model.syncStatusText { Text(status).font(.callout) }
            } else {
                Text(model.cloudConfigurationInvalid ? L("此构建的 iCloud 容器配置无效。离线保险箱与文件备份可正常使用。")
                     : L("此构建未配置 iCloud 容器。离线保险箱与文件备份可正常使用。"))
            }
            HStack {
                if working || model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(working)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 480, height: model.cloud == nil ? 230 : 490)
        #endif
        .onChange(of: focusedField) { _, field in
            nameGuard.focusChanged(isName: field == .name, isPassword: field == .password)
        }
        .onChange(of: name) { oldValue, newValue in
            let resolved = nameGuard.reconcile(oldValue: oldValue, newValue: newValue, nameFocused: focusedField == .name)
            if resolved != newValue { name = resolved }
        }
        .onDisappear { transfer?.cancel() }
        .interactiveDismissDisabled(working)
        .task { if let box = model.selected { enabled = (try? await model.store?.syncEnabled(box)) == true } }
        .confirmationDialog(L("两端改过主密码。此选择会更新另一端的主密码信封。"), isPresented: $choosePassword) {
            if let session = model.session, let store = model.store {
                Button(L("保留本机主密码")) { sync(session, store: store, choice: .local) }
                Button(L("采用云端主密码")) { sync(session, store: store, choice: .cloud) }
            }
            Button(L("取消"), role: .cancel) {}
        }
    }

    private func sync(_ session: Session, store: VaultStore, enable: Bool = false, choice: PasswordChoice = .automatic) {
        working = true
        problem = nil
        Task {
            await model.synchronize(session, enable: enable, choice: choice)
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
            if model.session != nil {
                Button(L("查看 SSH 签名历史")) { showingAudit = true }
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
