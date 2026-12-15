import SwiftUI
import AuthenticationServices
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

struct CloudAccounts: View {
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: L("云账号"), subtitle: "", symbol: "icloud")
            Form {
                Section("iCloud") {
                    if model.cloud == nil {
                        Text(L("此构建无法使用 iCloud。"))
                    } else if let summary = model.iCloudAccountSummary {
                        Text(summary)
                    } else if let error = model.iCloudAccountError {
                        Text(error).foregroundStyle(.secondary)
                    } else {
                        ProgressView(L("正在检查 iCloud 账号…"))
                    }
                    if model.cloud != nil {
                        Text(L("在系统设置中管理 iCloud 账号。"))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Section("Google Drive") {
                    if model.googleDrive == nil {
                        Text(L("此构建无法使用 Google Drive。"))
                    } else if model.googleDriveSignedIn {
                        Text(model.googleDriveAccountSummary ?? L("已登录 Google 账号"))
                        Button(L("切换 Google 账号")) { changeGoogleAccount { try await model.signInGoogleDrive() } }
                        Button(L("退出 Google 账号"), role: .destructive) {
                            changeGoogleAccount { try await model.signOutGoogleDrive() }
                        }
                    } else {
                        Button(L("登录 Google 账号")) { changeGoogleAccount { try await model.signInGoogleDrive() } }
                    }
                    if model.googleDriveAccountBusy { ProgressView().controlSize(.small) }
                    if let problem { Text(problem).font(.callout).foregroundStyle(VaultPalette.danger) }
                }
                .disabled(model.googleDriveAccountBusy)
            }.formStyle(.grouped)
            HStack {
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.googleDriveAccountBusy)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 440, height: 380)
        #endif
        .interactiveDismissDisabled(model.googleDriveAccountBusy)
        .task { await model.refreshICloudAccount() }
        .task { await model.refreshGoogleDriveAccount() }
    }

    private func changeGoogleAccount(_ change: @escaping @MainActor () async throws -> Void) {
        problem = nil
        Task {
            do { try await change() }
            catch is CancellationError {}
            catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {}
            catch { problem = L(error) }
        }
    }
}

struct VaultSyncSettings: View {
    @ObservedObject var model: VaultWorkspace
    let exportBackup: () -> Void
    let restoreCopy: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var backend: SyncBackendKind = .cloudKit
    @State private var problem: String?
    @State private var choosePassword = false

    private var syncFailed: Bool {
        if case .error = model.syncState { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let session = model.session {
                VaultHeading(title: L("当前箱同步"), subtitle: session.box.name,
                             symbol: model.cloudSyncEnabled == nil ? "arrow.triangle.2.circlepath" : backend.symbol)
                if model.cloudSyncEnabled != nil {
                    Picker(L("同步方式"), selection: $backend) {
                        Text("iCloud").tag(SyncBackendKind.cloudKit)
                        Text("Google Drive").tag(SyncBackendKind.googleDrive)
                    }.pickerStyle(.segmented).labelsHidden().disabled(model.cloudBusy)
                }
                Form {
                    if let error = model.vaultSyncSettingsError {
                        Text(error).foregroundStyle(VaultPalette.danger)
                        Button(L("重新检查")) { Task { await loadSettings(session) } }
                    } else if model.vaultSyncSummary?.remoteMissing == true || model.syncState == .remoteMissing {
                        recovery
                    } else if let source = model.vaultSyncBackend, source != backend {
                        migration(from: source, session: session)
                    } else {
                        syncControls(for: session)
                    }
                }.formStyle(.grouped).disabled(model.cloudBusy)
                if model.vaultSyncSettingsError == nil, let status = problem ?? model.syncStatusText {
                    if problem != nil || syncFailed {
                        Label(status, systemImage: "exclamationmark.triangle")
                            .font(.callout).foregroundStyle(VaultPalette.danger)
                    } else {
                        Text(status).font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            HStack {
                if model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 520, height: 480)
        #endif
        .task {
            if let session = model.session { await loadSettings(session) }
        }
        .onChange(of: backend) { _, _ in problem = nil }
        .confirmationDialog(L("两端改过主密码。此选择会更新另一端的主密码信封。"), isPresented: $choosePassword) {
            if let session = model.session {
                Button(L("保留本机主密码")) { sync(session, backend: backend, choice: .local) }
                Button(L("采用云端主密码")) { sync(session, backend: backend, choice: .cloud) }
            }
            Button(L("取消"), role: .cancel) {}
        }
    }

    private func loadSettings(_ session: Session) async {
        await model.refreshCloudDomain(session)
        guard model.session == session else { return }
        backend = model.activeSyncBackend
    }

    @ViewBuilder private func syncControls(for session: Session) -> some View {
        if let issue = model.syncAvailabilityIssue(for: backend) {
            Text(issue).foregroundStyle(.secondary)
        } else if let enabled = model.cloudSyncEnabled {
            Section {
                Text(enabled ? L("保存条目后自动同步，解锁期间也会定期检查变更。")
                             : L("开启后，加密的修订将上传到 %@。", backend.displayName))
                let action = syncFailed ? L("重试同步") : L("立即同步")
                Button(enabled ? action : L("为本箱开启同步")) {
                    sync(session, backend: backend, enable: !enabled)
                }
                if model.syncState == .passwordConflict {
                    Button(L("选择要保留的主密码…")) { choosePassword = true }
                }
            }
        } else {
            ProgressView()
        }
        if model.vaultSyncBackend == backend, model.cloudSyncEnabled == true {
            Button(L("暂停本箱同步")) { pauseSync(session) }
        }
    }

    private func migration(from source: SyncBackendKind, session: Session) -> some View {
        Section(L("通过加密备份迁移")) {
            Text(L("先暂停其他设备编辑，等改动到齐，再完成最后一次 %@ 同步。", source.displayName))
            Button(L("同步源箱")) {
                sync(session, backend: source, enable: model.cloudSyncEnabled == false)
            }.disabled(model.syncAvailabilityIssue(for: source) != nil)
            Text(L("导出源箱备份，恢复为独立副本并核对条目和历史。在新箱上启用 %@ 同步，再通知其他设备选择新箱。", backend.displayName))
            Button(L("导出加密备份…"), action: exportBackup).disabled(model.syncState != .synced(vaultName: session.box.name))
            Button(L("恢复为独立副本…"), action: restoreCopy)
            Text(L("目标同步失败时，可重试或继续用原箱。目标箱已有新改动时，先暂停其他设备编辑，收齐改动并导出备份。要回到原后端时，将备份恢复为独立副本。"))
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private var recovery: some View {
        Section(L("恢复云端副本")) {
            Text(L("云端副本已确认丢失，本箱同步已暂停。用完整本机箱导出加密备份，或选用已有的有效备份。"))
            Button(L("导出加密备份…"), action: exportBackup)
            Button(L("恢复为独立副本…"), action: restoreCopy)
            Text(L("恢复为独立副本后核对条目和历史，再对新箱启用同步。没有完整本机箱或有效备份时，无法找回只在已丢失云端的改动。"))
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private func sync(_ session: Session, backend: SyncBackendKind, enable: Bool = false,
                      choice: PasswordChoice = .automatic) {
        problem = nil
        Task { await model.synchronize(session, backend: backend, enable: enable, choice: choice) }
    }

    private func pauseSync(_ session: Session) {
        guard let store = model.store else { return }
        Task {
            do {
                try await store.pauseSync(session.box)
                await model.refreshCloudDomain(session)
                guard model.session == session else { return }
                model.syncState = .paused
            } catch {
                guard model.session == session else { return }
                problem = L(error)
            }
        }
    }
}

private protocol VaultImportSource: Actor {
    func remoteVaultIDs() async throws -> [UUID]
    func discoverVaults(password: String) async throws -> CloudVaultDiscovery
    func download(vaultID: UUID, password: String) async throws -> Box
}

extension CloudVaultSync: VaultImportSource {}
extension GoogleDriveVaultSync: VaultImportSource {}

struct CloudVaultImport: View {
    private struct Query: Equatable {
        let backend: SyncBackendKind
        let account: UUID
        let workspaceEpoch: UUID
        let available: Bool
        let retry: UUID
    }

    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var backend: SyncBackendKind
    @State private var retry = UUID()
    @State private var resultQuery: Query?
    @State private var ids: [UUID] = []
    @State private var summaries: [UUID: VaultSyncSummary] = [:]
    @State private var proof: [UUID: CloudVaultDiscovery.Match]?
    @State private var importConfirmation: String?
    @State private var password = ""
    @State private var problem: String?
    @State private var transfer: Task<Void, Never>?

    init(model: VaultWorkspace) {
        self.model = model
        _backend = State(initialValue: model.activeSyncBackend)
    }

    private var query: Query {
        Query(backend: backend, account: model.accountGeneration(for: backend), workspaceEpoch: model.epoch,
              available: model.syncAvailabilityIssue(for: backend) == nil, retry: retry)
    }

    var body: some View {
        let request = query
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: L("从云端添加保险箱"), subtitle: "", symbol: backend.symbol)
            Picker(L("同步方式"), selection: $backend) {
                Text("iCloud").tag(SyncBackendKind.cloudKit)
                Text("Google Drive").tag(SyncBackendKind.googleDrive)
            }.pickerStyle(.segmented).labelsHidden()
            Form {
                if let issue = model.syncAvailabilityIssue(for: backend) {
                    Text(issue).foregroundStyle(.secondary)
                } else if resultQuery != request {
                    ProgressView()
                } else {
                    cloudVaults
                    if let problem { Text(problem).font(.callout).foregroundStyle(VaultPalette.danger) }
                    Button(L("重新检查")) { retry = UUID() }
                }
            }.formStyle(.grouped).disabled(transfer != nil)
            HStack {
                if transfer != nil {
                    ProgressView().controlSize(.small)
                } else if request == resultQuery, let importConfirmation {
                    Label(importConfirmation, systemImage: "checkmark.circle")
                        .font(.callout).lineLimit(2)
                }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 520, height: 520)
        #endif
        .task(id: request) { await listVaults(request) }
        .onChange(of: password) { _, _ in proof = nil }
        .onDisappear {
            transfer?.cancel()
            password = ""
            proof = nil
        }
    }

    @ViewBuilder private var cloudVaults: some View {
        let localBoxes = Dictionary(model.boxes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let local = ids.compactMap { localBoxes[$0] }
        let pending = ids.filter { localBoxes[$0] == nil }
        if ids.isEmpty, problem == nil { Text(L("云端暂无保险箱。")) }
        if !local.isEmpty {
            Section(L("本机已有")) {
                ForEach(local) { box in
                    VStack(alignment: .leading, spacing: 5) {
                        Label(box.name, systemImage: "lock.shield")
                        if let summary = summaries[box.id] {
                            if let count = summary.itemCount { Text(L("%d 个条目", count)).font(.footnote).foregroundStyle(.secondary) }
                            if let date = summary.lastModifiedAt {
                                Text(L("最后修改 %@", date.formatted(date: .abbreviated, time: .shortened))).font(.footnote).foregroundStyle(.secondary)
                            }
                            if let date = summary.lastSyncedAt {
                                Text(L("最后同步 %@", date.formatted(date: .abbreviated, time: .shortened))).font(.footnote).foregroundStyle(.secondary)
                            }
                        }
                        if model.selected != box {
                            Button(L("切换到此箱")) { model.select(box); dismiss() }.buttonStyle(.bordered)
                        }
                    }
                }
            }
        }
        if !pending.isEmpty {
            Section(L("待导入")) {
                VaultFormField(L("主密码"), text: $password, prompt: L("输入主密码"), kind: .password)
                Button(L("验证主密码")) { verifyPassword() }.disabled(password.isEmpty)
                if let proof, pending.allSatisfy({ proof[$0] == nil }) {
                    Text(L("当前主密码未能解开待导入的保险箱。")).font(.footnote).foregroundStyle(.secondary)
                }
                ForEach(pending, id: \.self) { id in
                    if let match = proof?[id] {
                        VStack(alignment: .leading, spacing: 5) {
                            Label(match.box.name, systemImage: "lock.shield")
                            if match.nameConflict {
                                Text(L("本机有同名的其他箱。请在源设备导出加密备份，再恢复为独立副本。"))
                                    .font(.footnote).foregroundStyle(.secondary)
                            } else {
                                Button(L("导入")) { importVault(id) }.buttonStyle(.bordered)
                            }
                        }
                    } else {
                        Text(String(id.uuidString.prefix(8))).font(.body.monospaced())
                    }
                }
            }
        }
    }

    private func listVaults(_ origin: Query) async {
        guard isCurrent(origin) else { return }
        transfer?.cancel()
        transfer = nil
        resultQuery = nil
        importConfirmation = nil
        password = ""
        proof = nil
        problem = nil
        ids = []
        summaries = [:]
        guard origin.available, let store = model.store else { return }
        do {
            let remote = try await source(for: origin.backend).remoteVaultIDs()
            var stats: [UUID: VaultSyncSummary] = [:]
            var summaryProblem: String?
            let remoteSet = Set(remote)
            for box in model.boxes where remoteSet.contains(box.id) {
                do { stats[box.id] = try await store.syncSummary(box) }
                catch { summaryProblem = L("部分本机保险箱的同步摘要无法读取。") }
            }
            guard isCurrent(origin) else { return }
            ids = remoteSet.sorted { $0.uuidString < $1.uuidString }
            summaries = stats
            problem = summaryProblem
            resultQuery = origin
        } catch {
            guard isCurrent(origin) else { return }
            problem = L(error)
            resultQuery = origin
        }
    }

    private func verifyPassword() {
        let password = password
        perform { origin in
            let result = try await source(for: origin.backend).discoverVaults(password: password)
            guard isCurrent(origin) else { return }
            proof = Dictionary(result.matches.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        }
    }

    private func importVault(_ id: UUID) {
        let password = password
        perform { origin in
            guard let store = model.store else { return }
            let box = try await source(for: origin.backend).download(vaultID: id, password: password)
            do {
                let summary = try await model.finishCloudImport(box, from: store)
                guard isCurrent(origin) else { return }
                summaries[id] = summary
            } catch {
                guard isCurrent(origin) else { return }
                self.password = ""
                problem = L("已添加「%@」，但无法读取同步摘要：%@", box.name, L(error))
                return
            }
            self.password = ""
            importConfirmation = L("已添加「%@」。", box.name)
        }
    }

    private func source(for backend: SyncBackendKind) throws -> any VaultImportSource {
        let source: (any VaultImportSource)?
        switch backend {
        case .cloudKit: source = model.cloud
        case .googleDrive: source = model.googleDrive
        }
        guard let source else { throw VaultSyncError.configuration }
        return source
    }

    private func perform(_ operation: @escaping @MainActor (Query) async throws -> Void) {
        guard transfer == nil, resultQuery == query else { return }
        let origin = query
        problem = nil
        importConfirmation = nil
        transfer = Task {
            guard isCurrent(origin) else { return }
            do { try await operation(origin) }
            catch {
                guard isCurrent(origin) else { return }
                problem = L(error)
            }
            if isCurrent(origin) { transfer = nil }
        }
    }

    private func isCurrent(_ origin: Query) -> Bool { !Task.isCancelled && query == origin }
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

    var isMCP: Bool {
        switch self {
        case .unlock(let request, _): request.source.hasPrefix("mcp")
        case .approve(let request): request.source.hasPrefix("mcp")
        }
    }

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
            case .approve(let request):
                if prompt.isMCP {
                    AgentApprovalView(request: request, deadline: model.approvalDeadlines[prompt.id]) {
                        model.answerCLI(prompt, $0)
                    }.id(request.id)
                } else { approve(request) }
            }
        }
        .padding(20)
        .frame(width: 520)
    }

    private func details(vault: String, set: String, argv0: String, cwd: String) -> some View {
        Group {
            LabeledContent(L("保险箱"), value: vault)
            if !set.isEmpty { LabeledContent(L("变量集"), value: set) }
            if !argv0.isEmpty { LabeledContent(L("命令"), value: argv0) }
            if !cwd.isEmpty { LabeledContent(L("工作目录"), value: cwd) }
        }
    }

    private func unlock(_ request: CLIUnlockRequest) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            ApprovalHeading(title: prompt.isMCP ? L("解锁保险箱以处理 MCP 请求") : L("解锁保险箱以运行 zv"),
                            subtitle: request.vault, symbol: "lock.open", deadline: model.approvalDeadlines[prompt.id])
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    details(vault: request.vault, set: request.set, argv0: request.argv0, cwd: request.cwd)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }.frame(height: 144)
            .padding(12)
            .background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 10))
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
            ApprovalHeading(title: L("允许 zv 注入环境变量？"), subtitle: request.argv.first ?? "zv",
                            symbol: "terminal", deadline: model.approvalDeadlines[prompt.id])
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent(L("来源"), value: "zv")
                    details(vault: request.box.name, set: request.set, argv0: request.argv.first ?? "", cwd: request.cwd)
                    if request.argv.count > 1 {
                        LabeledContent(L("完整参数"), value: request.argv.debugDescription)
                    }
                    if let sshKey = request.sshKey { LabeledContent(L("SSH 密钥"), value: sshKey) }
                    LabeledContent(L("变量"), value: request.variables.joined(separator: ", "))
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .frame(height: 190)
            .padding(12)
            .background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 10))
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
                        Text(rule.cwd).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                        if rule.interpreter {
                            Label(L("解释器命令"), systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                        }
                    }
                    Spacer()
                    Button(L("撤销")) { revoke(rule.id) }
                }
            }
            Text(L("CLI 与 MCP 活动")).font(.headline)
            ForEach(events.prefix(8)) { event in
                Text(event.time.formatted(date: .abbreviated, time: .standard) + " · " + activity(event)).font(.caption).lineLimit(1)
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

    private func activity(_ event: CLIAuditEvent) -> String {
        if event.source == "mcp_pair", event.result == .released {
            let action: String
            switch event.variables.first {
            case "revoke": action = L("连接已撤销")
            case "pause": action = L("已暂停")
            case "pair-status": action = L("配对") + " · " + L("仅回传状态")
            case "pair-output": action = L("配对") + " · " + L("允许回传脱敏 HTTP 响应")
            case "capabilities": action = L("查看项目能力")
            default: action = event.variables.first ?? ""
            }
            return "MCP · " + event.argv0 + " · " + action
        }
        let source = event.source.hasPrefix("mcp") ? "MCP" : "zv"
        return ([source, label(event.result), event.argv0] + event.variables).joined(separator: " · ")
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

    private var setup: Bool { request.requiresBiometricSetup }
    private var primaryTitle: String {
        if setup { return unlocked ? L("启用本箱生物识别…") : L("解锁并设置生物识别…") }
        return unlocked ? L("允许本次") : L("解锁并允许本次")
    }
    private var approvalProblem: String? {
        if setup, model.panel != nil { return L("请先关闭保险箱中打开的表单。") }
        return model.sshBiometricProblem
    }

    private var blocked: Bool { model.busy || model.approvingSSH }

    var body: some View {
        let problem = approvalProblem
        VStack(alignment: .leading, spacing: 12) {
            ApprovalHeading(title: setup ? L("SSH 签名需要生物识别") : L("允许本次 SSH 签名？"),
                            subtitle: request.approvalPurpose, symbol: setup ? "touchid" : "signature",
                            deadline: model.approvalDeadlines[request.id])
            ScrollView {
                VStack(alignment: .leading, spacing: 8) {
                    LabeledContent(L("调用进程"), value: request.process)
                    if let application = request.applicationName {
                        LabeledContent(L("发起应用"), value: application)
                    }
                    switch request.purpose {
                    case .login(let user, let knownHost):
                        LabeledContent(L("用途"), value: L("SSH 登录 · %@", user))
                        if let knownHost { LabeledContent(L("known_hosts 主机"), value: knownHost) }
                    case .signature(let namespace):
                        LabeledContent(L("用途"), value: namespace == "git" ? L("Git 签名") : L("SSHSIG · %@", namespace))
                    case nil:
                        Label(L("无法识别签名用途，请核对调用进程。"), systemImage: "exclamationmark.triangle")
                            .foregroundStyle(VaultPalette.warning)
                    }
                    LabeledContent(L("保险箱"), value: request.box.name)
                    LabeledContent(L("公钥指纹")) { Text(request.fingerprint).font(.system(.footnote, design: .monospaced)) }
                    LabeledContent(L("请求"), value: request.requestID)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }.frame(height: 186)
            .padding(12)
            .background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 10))
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(VaultPalette.warning)
                    .fixedSize(horizontal: false, vertical: true)
            } else if setup {
                Text(L("请先在这台 Mac 上为本箱设置生物识别。打开设置会结束本次请求，启用后请重新运行命令。"))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !unlocked && problem == nil {
                SecureField(L("保险箱主密码"), text: $password)
                    .vaultPlainTextInput()
                    .focused($passwordFocused)
                    .onSubmit { if !password.isEmpty { submit(password: password) } }
            }
            if let error = model.sshApprovalError { Label(error, systemImage: "exclamationmark.circle").foregroundStyle(.secondary) }
            HStack {
                Button(L("拒绝")) { model.rejectSSHRequest(request) }.keyboardShortcut(.cancelAction)
                Spacer()
                if model.approvingSSH { ProgressView().controlSize(.small).accessibilityLabel(L("正在解锁")) }
                if !unlocked && canUseDevice && !setup && problem == nil {
                    Button(allowsMacPassword ? L("用 Mac 验证并允许") : L("用 Touch ID 并允许")) { submit(password: nil) }
                        .disabled(model.busy || model.approvingSSH)
                }
                if model.sshBiometricProblem != nil {
                    Button(L("重新检测 Touch ID")) { model.checkSSHBiometrics(request) }
                } else if problem == nil {
                    Button(primaryTitle) { submit(password: unlocked ? nil : password) }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(blocked || !unlocked && password.isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 520)
        .task(id: problem) {
            if problem != nil { password = "" }
            passwordFocused = !unlocked && problem == nil
        }
        .task {
            while request.requiresBiometrics && model.sshPresentedID == request.id {
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
                model.checkSSHBiometrics(request)
            }
        }
        .task(id: problem) {
            canUseDevice = false
            guard problem == nil, !setup, !unlocked, let store = model.store,
                  let status = try? await store.localUnlockStatus(request.box), !status.requiresMasterPassword
            else { return }
            let enrollment = try? await store.biometricEnrollment(request.box)
            guard !Task.isCancelled else { return }
            allowsMacPassword = status.allowsMacPassword
            canUseDevice = allowsMacPassword || enrollment?.isAvailableOnThisDevice == true && VaultStore.biometricsAvailable
        }
    }

    private func submit(password: String?) {
        guard !blocked else { return }
        model.submitSSHRequest(request, password: password, allowMacPassword: allowsMacPassword)
        self.password = ""
    }
}

struct SSHSigningAudit: View {
    let session: Session
    let item: UUID?
    @ObservedObject var model: VaultWorkspace
    @State private var history: SSHSigningHistory?
    @State private var repair: DamagedSSHAudit?
    @State private var loadError: String?

    var body: some View {
        VaultDetailSection {
            HStack {
                Label(L("SSH 签名历史"), systemImage: "checklist").font(.headline)
                Spacer()
                if case let .available(events, _) = history {
                    Text(L("共 %d 条记录", events.count)).font(.footnote).foregroundStyle(.secondary)
                }
            }
            switch history {
            case let .damaged(preview):
                Label(L("签名历史未通过验证，当前箱的 SSH 签名已暂停。"), systemImage: "exclamationmark.circle")
                Button(L("修复签名历史…")) { repair = preview }
            case let .available(events, archived):
                if archived {
                    Label(L("较早的签名历史已损坏，原始记录已单独保留。"), systemImage: "clock.badge.exclamationmark")
                        .font(.callout)
                }
                eventList(events)
            case nil:
                if let loadError {
                    Label(L("暂时无法读取签名历史"), systemImage: "exclamationmark.circle")
                    Text(loadError).font(.callout)
                } else {
                    ProgressView()
                }
            }
        }
        .sheet(item: $repair) { preview in
            VaultRecoveryConfirmation(model: model, title: L("修复「%@」的签名历史", session.box.name),
                                      explanation: L("现有历史无法验证。修复会保留损坏的原始记录，并开始记录新的签名请求。"),
                                      guidance: L("此操作适用于当前箱的所有 SSH 密钥。输入本箱主密码以确认。"),
                                      actionLabel: L("修复签名历史"), perform: { store, password in
                try await store.recoverSSHSigningHistory(preview, session: session, password: password)
            }, onSuccess: { repair = nil }).modifier(SheetPrivacy())
        }
        .task(id: session) {
            history = nil
            loadError = nil
            while !Task.isCancelled {
                guard let store = model.store else { return }
                do {
                    let latest = try await store.sshSigningHistory(session, item: item)
                    guard !Task.isCancelled, model.session == session else { return }
                    if latest != history { history = latest }
                    if loadError != nil { loadError = nil }
                } catch {
                    guard !Task.isCancelled, model.session == session else { return }
                    history = nil
                    loadError = L(error)
                }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    @ViewBuilder private func eventList(_ events: [SSHSigningEvent]) -> some View {
        if events.isEmpty {
            Label(L("暂无签名记录"), systemImage: "clock")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12).vaultInsetPanel()
        } else {
            LazyVStack(alignment: .leading, spacing: 8) {
                ForEach(events) { event in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(event.result.sshLabel).fontWeight(.medium)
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

}

enum SSHAgentSetup {
    static func snippet(agent: URL, publicKey: URL? = nil, certificate: URL? = nil) -> String? {
        var lines = ["Host example.invalid"]
        for (key, url) in [("IdentityAgent", Optional(agent)), ("IdentityFile", publicKey), ("CertificateFile", certificate)] {
            guard let path = url?.path else { continue }
            guard !path.contains(where: { $0.isNewline }), !path.contains("${") else { return nil }
            let escaped = path.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"").replacingOccurrences(of: "%", with: "%%")
            lines.append("    \(key) \"\(escaped)\"")
        }
        if publicKey != nil { lines.append("    IdentitiesOnly yes") }
        return lines.joined(separator: "\n")
    }
}

private struct SSHAgentGuide: View {
    let agent: URL?
    @State private var installed: [String] = []

    var body: some View {
        DisclosureGroup(L("与其他 SSH 代理共存")) {
            VStack(alignment: .leading, spacing: 8) {
                if !installed.isEmpty {
                    Text(L("已安装：%@", installed.joined(separator: " / ")))
                }
                Text(L("在终端运行 zv doctor 检查代理和配置冲突。使用 zv ssh 只为本次连接选择代理。"))
                Text(verbatim: "zv ssh --vault DefaultVault --key deploy user@example.invalid")
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                if let agent, let snippet = SSHAgentSetup.snippet(agent: agent) {
                    Text(L("将 example.invalid 换成目标主机，放在匹配的 Host * 之前。按密钥配置请先生成选钥文件，再到密钥详情复制。"))
                    Text(verbatim: snippet).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    VaultCopyAction(L("复制 OpenSSH 配置")) {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(snippet, forType: .string)
                    }
                }
            }.font(.callout).frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 6)
        }.onAppear {
            installed = [("Secretive", "com.maxgoedjen.Secretive.Host"), ("1Password", "com.1password.1password")]
                .compactMap { name, id in NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) == nil ? nil : name }
        }
    }
}

struct DeveloperSettings: View {
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var showingAudit = false
    @State private var choosingKnownHosts = false
    @State private var knownHostsSelection: (Session, DeveloperSockets)?
    @State private var knownHostsError: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: L("本机 SSH、CLI 与 MCP"), subtitle: model.selected?.name ?? "", symbol: "terminal", color: VaultPalette.steel)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) { settings }
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack { Spacer(); Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(24).frame(width: 480, height: 500)
        .fileImporter(isPresented: $choosingKnownHosts, allowedContentTypes: [.data]) { result in
            guard let (session, agent) = knownHostsSelection else { return }
            knownHostsSelection = nil
            do {
                try model.loadSSHKnownHosts(result.get(), for: session, agent: agent)
                knownHostsError = nil
            } catch let error as CocoaError where error.code == .userCancelled {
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
        .onChange(of: model.session) { _, _ in
            showingAudit = false
            knownHostsSelection = nil
            choosingKnownHosts = false
            knownHostsError = nil
        }
    }

    @ViewBuilder private var settings: some View {
        if model.pendingApprovalCount > 0 {
            Button(action: model.showApprovalInbox) {
                Label(L("待审批（%d）", model.pendingApprovalCount), systemImage: "bell.badge.fill")
            }
        }
        if let session = model.session { AgentSessionsView(session: session, model: model).id(session) }
        SSHAgentGuide(agent: model.sockets?.agentURL)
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
                Button(model.hasSSHKnownHosts ? L("更换 known_hosts…") : L("载入 known_hosts…")) {
                    guard let session = model.session else { return }
                    knownHostsSelection = (session, sockets)
                    choosingKnownHosts = true
                }.disabled(model.session == nil)
                if model.hasSSHKnownHosts {
                    Button(L("清除")) { model.clearSSHKnownHosts(); knownHostsError = nil }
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
    }
}
#endif
