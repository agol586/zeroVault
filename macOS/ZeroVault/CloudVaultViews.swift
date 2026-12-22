import SwiftUI
import AuthenticationServices
import VaultCore

#if os(macOS)
struct CloudSyncSheet: View {
    enum Page { case accounts, vault }
    @ObservedObject var model: VaultWorkspace
    @State var page: Page
    let exportBackup: () -> Void
    let restoreCopy: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 14) {
            HStack {
                VaultGlyph(symbol: "icloud", size: 36)
                Text(L("云同步")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                Spacer()
                Picker(L("云同步"), selection: $page) {
                    Text(L("云账号")).tag(Page.accounts)
                    Text(L("当前箱同步")).tag(Page.vault)
                }
                .pickerStyle(.segmented).labelsHidden().frame(width: 290)
                .disabled(model.googleDriveAccountBusy || model.cloudBusy)
            }
            if page == .vault, let box = model.session?.box ?? model.selected {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: box.name).font(.headline).lineLimit(1).truncationMode(.middle)
                        .help(box.name).textSelection(.enabled)
                    if model.boxes.contains(where: { $0.id != box.id && VaultName.key($0.name) == VaultName.key(box.name) }) {
                        CloudShortID(id: box.id)
                    } else {
                        DisclosureGroup(L("保险箱详情")) { CloudShortID(id: box.id) }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            switch page {
            case .accounts:
                CloudAccounts(model: model, openVault: { box in
                    if model.session?.box.id == box.id { page = .vault }
                    else { model.select(box); dismiss() }
                })
            case .vault:
                if let session = model.session, !session.isExpired {
                    VaultSyncSettings(model: model, exportBackup: exportBackup, restoreCopy: restoreCopy,
                                      showAccounts: { page = .accounts })
                        .id(session)
                } else {
                    ContentUnavailableView {
                        Label(L("解锁以管理同步"), systemImage: "lock")
                    } description: {
                        Text(L("保险箱已锁定"))
                    } actions: {
                        Button(L("返回主窗口")) { dismiss() }
                    }
                }
            }
            Divider()
            HStack {
                if model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.googleDriveAccountBusy)
            }
        }
        .padding(22)
        .serviceSheetSize(width: 700, height: 620)
        .scrollBounceBehavior(.basedOnSize)
        .interactiveDismissDisabled(model.googleDriveAccountBusy)
    }
}

struct CloudVaultSummaryList: View {
    private struct Query: Equatable {
        let boxes: [Box]
        let syncing: Set<UUID>
        let current: VaultSyncSummary?
    }

    @ObservedObject var model: VaultWorkspace
    enum Status {
        case configured(VaultSyncSummary)
        case unconfigured
        case unreadable

        var summary: VaultSyncSummary? {
            if case let .configured(summary) = self { return summary }
            return nil
        }

        var isUnreadable: Bool {
            if case .unreadable = self { return true }
            return false
        }

        static func load(_ box: Box, from store: VaultStore) async -> Status {
            do { return try await store.syncSummary(box).map(Status.configured) ?? .unconfigured }
            catch { return .unreadable }
        }
    }

    @State var statuses: [UUID: Status] = [:]
    var openVault: (Box) -> Void

    var body: some View {
        let query = Query(boxes: model.boxes, syncing: model.syncingBoxIDs, current: model.vaultSyncSummary)
        Section(L("本机保险箱的同步状态")) {
            if query.boxes.isEmpty {
                Text(L("本机暂无保险箱。")).foregroundStyle(.secondary)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    GridRow {
                        Text(L("保险箱名称"))
                        Text(L("同步方式"))
                        Text(L("本机条目数")).gridColumnAlignment(.trailing)
                        Text(L("同步状态"))
                    }.font(.callout).foregroundStyle(.secondary)
                    ForEach(query.boxes) { box in
                        let status = statuses[box.id]
                        let current = box.id == model.selected?.id
                        Divider().gridCellUnsizedAxes(.horizontal)
                        GridRow {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: box.name).lineLimit(1).truncationMode(.middle).help(box.name)
                                    .fontWeight(current ? .semibold : .regular)
                                    .background {
                                        if current {
                                            RoundedRectangle(cornerRadius: 4)
                                                .fill(Color.accentColor.opacity(0.13))
                                                .padding(.horizontal, -4).padding(.vertical, -1)
                                        }
                                    }
                                    .accessibilityAddTraits(current ? .isSelected : [])
                                CloudShortID(id: box.id)
                            }.frame(maxWidth: .infinity, alignment: .leading)
                            let summary = current && model.cloudSyncEnabled != nil ? query.current : status?.summary
                            Text(summary?.backend.displayName ?? "—")
                            Text(summary?.itemCount.map(String.init) ?? "—").monospacedDigit()
                            VStack(alignment: .leading, spacing: 2) {
                                if let status {
                                    let presentation = model.syncPresentation(for: box, summary: summary, unreadable: status.isUnreadable)
                                    Text(presentation.title)
                                    if let reason = model.syncReason(for: box, summary: summary) {
                                        Text(reason).foregroundStyle(.secondary).font(.caption)
                                    }
                                    Button(current && model.session != nil ? L("查看同步详情") : L("前往保险箱")) { openVault(box) }
                                        .buttonStyle(.link)
                                } else {
                                    ProgressView().controlSize(.small)
                                }
                            }
                        }
                    }
                }.padding(.vertical, 4)
            }

        }
        .task(id: query) {
            guard let store = model.store else { return }
            var next: [UUID: Status] = [:]
            for box in query.boxes {
                guard !Task.isCancelled else { return }
                next[box.id] = await Status.load(box, from: store)
            }
            guard !Task.isCancelled else { return }
            statuses = next
        }
    }
}
#endif

struct CloudAccounts: View {
    @ObservedObject var model: VaultWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var problem: String?
    private struct ImportTarget: Identifiable {
        let id: SyncBackendKind
    }
    @State private var importTarget: ImportTarget?
    var openVault: ((Box) -> Void)? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            #if !os(macOS)
            VaultHeading(title: L("云账号"), subtitle: "", symbol: "icloud")
            #endif
            Form {
                Section("iCloud") {
                    switch model.iCloudServiceState {
                    case .unavailable:
                        Text(L("此构建无法使用 iCloud。"))
                    case .checking:
                        ProgressView(L("正在检查 iCloud 账号…"))
                    case .connected(let summary):
                        LabeledContent(model.iCloudServiceStatus, value: summary)
                        #if !os(macOS)
                        ForEach(model.boxes.filter { model.pendingICloudUpdates.contains($0.id) && model.unlockedSessions[$0.id] == nil }, id: \.id) { box in
                            LabeledContent(box.name, value: L("有更新，解锁后同步"))
                        }
                        #endif
                        Button(L("从云端添加保险箱…")) { importTarget = ImportTarget(id: .cloudKit) }
                    case .signedOut:
                        Text(L(VaultSyncError.signedOut))
                    case .offline:
                        Text(L("离线"))
                    case .needsAttention(let error):
                        Text(error).foregroundStyle(.secondary)
                    }
                    if model.cloud != nil {
                        Button(L("重新检查")) { Task { await model.refreshICloudAccount() } }
                            .disabled(model.iCloudServiceState == .checking)
                        Text(L("在系统设置中管理 iCloud 账号。"))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                Section("Google Drive") {
                    if model.googleDrive == nil {
                        Text(L("此构建无法使用 Google Drive。"))
                        #if DEBUG
                        Text(GoogleDriveBuildConfiguration.diagnostic(info: Bundle.main.infoDictionary ?? [:]))
                            .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                        #endif
                    } else if model.googleDriveSignedIn {
                        Text(model.googleDriveAccountSummary ?? L("已登录 Google 账号"))
                        Button(L("从云端添加保险箱…")) { importTarget = ImportTarget(id: .googleDrive) }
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
                #if os(macOS)
                CloudVaultSummaryList(model: model, openVault: { box in
                    if let openVault { openVault(box) }
                    else { model.select(box); dismiss() }
                })
                #endif
            }.formStyle(.grouped)
            #if !os(macOS)
            HStack {
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.googleDriveAccountBusy)
            }
            #endif
        }
        #if !os(macOS)
        .padding(24)
        #endif
        .interactiveDismissDisabled(model.googleDriveAccountBusy)
        .sheet(item: $importTarget) { target in
            CloudVaultImport(model: model, backend: target.id).modifier(SheetPrivacy())
        }
        .task {
            if model.iCloudServiceState != .checking { await model.refreshICloudAccount() }
        }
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
    var showAccounts: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss
    @State private var backend: SyncBackendKind = .cloudKit
    @State private var problem: String?
    @State private var passwordReview: SyncPasswordConflict?
    @State private var stoppingRemoval: VaultWorkspace.CloudCopyTarget?
    @State private var removal: VaultWorkspace.CloudCopyTarget?
    @State private var removed = false
    @State private var confirmsMigration = false

    private var syncFailed: Bool {
        if case .error = model.syncState { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let session = model.session {
                #if !os(macOS)
                VaultHeading(title: L("当前箱同步"), subtitle: session.box.name,
                             symbol: model.cloudSyncEnabled == nil ? "arrow.triangle.2.circlepath" : backend.symbol)
                #endif
                Form {
                    Section {
                        LabeledContent(L("同步状态"), value: model.vaultSyncPresentation.title)
                        if let reason = model.syncReason(for: session.box, summary: model.vaultSyncSummary) {
                            Text(reason).font(.footnote).foregroundStyle(.secondary)
                        }
                        if let summary = model.vaultSyncSummary {
                            LabeledContent(L("已绑定"), value: summary.backend.displayName)
                        } else if model.cloudSyncEnabled == false && !model.hasDamagedRevisions {
                            servicePicker
                            Text(L("请确认其他设备也选择同一云服务。")).font(.footnote).foregroundStyle(.secondary)
                        }
                        #if os(macOS)
                        LabeledContent(L("本机条目数"), value: model.hasDamagedRevisions ? "—" : String(model.groups.count))
                        if let date = model.vaultSyncSummary?.lastModifiedAt {
                            LabeledContent(L("最后修改"), value: L10n.timestamp(date))
                        }
                        #endif
                    }
                    if model.unavailableRevisions > 0 {
                        Label(VaultWorkspace.unavailableNotice, systemImage: "info.circle")
                    }
                    if model.vaultSyncSummary?.hasDeferredRevisions == true {
                        Label(L("部分云端条目需要较新版本才能读取。其他条目仍会同步。"), systemImage: "info.circle")
                    }
                    if model.hasDamagedRevisions {
                        Section(L("恢复选项")) {
                            Label(L("本机历史不完整，无法同步或删除云端副本。请保留原箱，用已验证的备份恢复为独立副本。"),
                                  systemImage: "exclamationmark.triangle")
                            Button(L("重新读取条目"), action: model.reloadEntries).disabled(model.busy)
                            DisclosureGroup(L("更多恢复选项")) {
                                Button(L("恢复为独立副本…"), action: restoreCopy)
                            }
                        }
                        if model.cloudSyncEnabled == true {
                            Button(L("暂停本箱同步")) { pauseSync(session) }
                        }
                    } else if let error = model.vaultSyncSettingsError {
                        Text(error).foregroundStyle(VaultPalette.danger)
                        Button(L("重新检查")) { Task { await loadSettings(session) } }
                    } else if model.vaultSyncSummary?.removalPending == true {
                        if model.cloudCopyRecovery == .changed {
                            Label(L("发现新更改。新增或未知的云端对象已保留；原删除任务不能继续。"),
                                  systemImage: "exclamationmark.triangle")
                        } else if model.cloudCopyRecovery == .remaining, let target = model.cloudCopyTarget {
                            Text(L("原删除范围内仍有残留。本箱同步保持暂停。"))
                            Button(L("继续清理…"), role: .destructive) { removal = target }
                        } else {
                            Text(L("删除结果未知。本箱同步已暂停；连回原账号后自动核对。"))
                        }
                        if let showAccounts, model.syncState.requiresCloudAccount ||
                            model.syncAvailabilityIssue(for: model.activeSyncBackend) != nil {
                            Button(L("切回原账号"), action: showAccounts)
                        } else {
                            Button(L("重新核对")) { Task { await model.synchronize(session, manual: true) } }
                            if model.cloudCopyRecovery == .changed, let target = model.cloudCopyTarget {
                                Button(L("停止删除…")) { stoppingRemoval = target }
                            } else if let target = model.cloudCopyTarget {
                                Button(L("取消删除并恢复同步")) {
                                    Task {
                                        do { try await model.cancelCloudCopyRemoval(target); problem = nil }
                                        catch { problem = L(error) }
                                    }
                                }
                            }
                        }
                    } else if model.vaultSyncSummary?.remoteMissing == true || model.syncState == .remoteMissing {
                        recovery
                    } else if let progress = model.vaultSyncSummary?.migration {
                        migration(from: progress.source, to: progress.target, session: session, progress: progress)
                    } else {
                        syncControls(for: session, service: model.vaultSyncBackend ?? backend)
                        if let source = model.vaultSyncBackend, model.vaultSyncPresentation != .attention {
                            let target: SyncBackendKind = source == .cloudKit ? .googleDrive : .cloudKit
                            DisclosureGroup(L("更换同步服务…")) {
                                migrationContent(from: source, to: target, session: session)
                            }
                        }
                    }
                    if model.vaultSyncSummary?.removalPending != true, let target = model.cloudCopyTarget {
                        Section {
                            DisclosureGroup(L("更多")) {
                                Button(L("删除云端副本…"), role: .destructive) { removal = target }
                            }
                        }
                    }
                    #if !os(macOS)
                    Section {
                        DisclosureGroup(L("保险箱详情")) { CloudShortID(id: session.box.id) }
                    }
                    #endif
                }.formStyle(.grouped).disabled(model.cloudBusy)
                if model.settingUpSync {
                    Button(L("暂停本箱同步")) { pauseSync(session) }
                }
                if (removed || model.cloudCopyRecovery == .removed), model.vaultSyncSummary == nil, problem == nil {
                    Label(L("云端副本已移除。本机保险箱已保留，同步未开启。"), systemImage: "checkmark.circle")
                        .font(.callout)
                } else if model.vaultSyncSettingsError == nil,
                          let status = problem ?? (model.vaultSyncPresentation == .attention ? model.syncStatusText : nil) {
                    if problem != nil || syncFailed || model.syncState.formatIssue != nil {
                        Label(status, systemImage: "exclamationmark.triangle")
                            .font(.callout).foregroundStyle(VaultPalette.danger)
                    } else {
                        Text(status).font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            #if !os(macOS)
            HStack {
                if model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
            #endif
        }
        #if !os(macOS)
        .padding(24)
        #endif
        .task {
            if let session = model.session { await loadSettings(session) }
        }
        .onChange(of: backend) { _, _ in problem = nil; removed = false }
        .onChange(of: model.session) { _, _ in removal = nil; stoppingRemoval = nil; removed = false }
        .onChange(of: model.hasDamagedRevisions) { _, damaged in
            if damaged { removal = nil; stoppingRemoval = nil; passwordReview = nil; removed = false }
        }
        .onChange(of: model.iCloudAccountGeneration) { _, _ in
            if removal?.paused.backend == .cloudKit { removal = nil }
            if stoppingRemoval?.paused.backend == .cloudKit { stoppingRemoval = nil }
            removed = false
        }
        .onChange(of: model.googleDriveAccountGeneration) { _, _ in
            if removal?.paused.backend == .googleDrive { removal = nil }
            if stoppingRemoval?.paused.backend == .googleDrive { stoppingRemoval = nil }
            removed = false
        }
        .onChange(of: model.vaultSyncBackend) { _, current in
            if let current { backend = current }
        }
        .alert(L("停止删除并恢复原同步设置？"), isPresented: Binding(
            get: { stoppingRemoval != nil }, set: { if !$0 { stoppingRemoval = nil } }
        ), presenting: stoppingRemoval) { target in
            Button(L("停止删除")) {
                Task {
                    do { try await model.cancelCloudCopyRemoval(target, stopChangedRemoval: true); problem = nil }
                    catch { problem = L(error) }
                }
            }
            Button(L("取消"), role: .cancel) {}
        } message: { _ in
            Text(L("将保留云端现有对象。已删除的对象不会自动还原。如需再次删除，请先同步，再重新核对并确认。"))
        }
        .sheet(item: $removal) { target in
            let form = CloudCopyRemovalSheet(model: model, target: target) {
                problem = nil
                removed = model.vaultSyncSummary == nil
                removal = nil
            }.modifier(SheetPrivacy())
            #if os(macOS)
            form
            #else
            ScrollView { form }
            #endif
        }
        .onChange(of: model.syncState.passwordReview) { _, _ in passwordReview = nil }
        .confirmationDialog(L("请选择所有设备下次解锁时使用的主密码。"), isPresented: Binding(
            get: { passwordReview != nil }, set: { if !$0 { passwordReview = nil } }
        ), titleVisibility: .visible, presenting: passwordReview) { review in
            if let session = model.session {
                Button(L("保留本机主密码")) { sync(session, backend: model.activeSyncBackend, choice: .local(review)) }
                if review.canUseCloud {
                    Button(L("采用云端主密码")) { sync(session, backend: model.activeSyncBackend, choice: .cloud(review)) }
                }
            }
            Button(L("取消"), role: .cancel) {}
        } message: { review in
            if !review.canUseCloud {
                Text(L("云端有多个不同的主密码，只能保留本机主密码。"))
            }
        }
    }

    private func loadSettings(_ session: Session) async {
        await model.refreshCloudDomain(session)
        guard model.session == session else { return }
        backend = model.vaultSyncBackend ?? .cloudKit
    }

    private var servicePicker: some View {
        VStack(alignment: .leading) {
            Picker(L("同步方式"), selection: $backend) {
                Text(SyncBackendKind.cloudKit.pickerTitle).tag(SyncBackendKind.cloudKit)
                Text(SyncBackendKind.googleDrive.pickerTitle).tag(SyncBackendKind.googleDrive)
            }
            if backend == .googleDrive {
                Text(L("共享保险箱目前仅支持 iCloud。")).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func syncControls(for session: Session, service: SyncBackendKind) -> some View {
        let needsDriveLogin = service == .googleDrive && model.googleDrive != nil && !model.googleDriveSignedIn
        if let enabled = model.cloudSyncEnabled, let issue = model.syncState.formatIssue {
            Section {
                Text(L("本次解锁期间已停止自动重试。请保留原箱，核对各设备的应用版本后再试。"))
                if needsDriveLogin {
                    driveLoginButton(session, enable: !enabled)
                } else if let unavailable = model.syncAvailabilityIssue(for: service) {
                    Text(unavailable).foregroundStyle(.secondary)
                } else {
                    Button(enabled ? L("重新检查") : L("为本箱开启同步")) {
                        sync(session, backend: service, enable: !enabled)
                    }
                }
            }
            DisclosureGroup(L("更多恢复选项")) {
                if issue == .localVault {
                    Text(L("如需恢复，请用已验证的加密备份另存为独立副本。"))
                } else {
                    Text(L("仅当本机数据完整时，才可用本机备份创建独立副本。云端未下载的改动不会包含在内。"))
                    Button(L("导出加密备份…"), action: exportBackup)
                }
                Button(L("恢复为独立副本…"), action: restoreCopy)
            }
        } else if let issue = model.syncAvailabilityIssue(for: service), !needsDriveLogin {
            Text(issue).foregroundStyle(.secondary)
            if let showAccounts, model.vaultSyncBackend != nil {
                Button(L("切回原账号"), action: showAccounts)
            }
        } else if service == .cloudKit, model.iCloudServiceState == .signedOut {
            Text(L("在系统设置中管理 iCloud 账号。"))
            Button(L("重新检查")) { Task { await model.refreshICloudAccount() } }
        } else if let enabled = model.cloudSyncEnabled {
            Section {
                if enabled && !model.syncState.allowsAutomaticSync {
                    Text(L("本次解锁期间已停止自动重试。请处理同步问题后手动重试。"))
                } else {
                    Text(enabled ? L("保存条目后自动同步，解锁期间也会定期检查变更。")
                                 : L("开启后，加密的修订将上传到 %@。", service.displayName))
                }
                if let conflict = model.syncState.passwordReview {
                    Button(L("选择要保留的主密码…")) { passwordReview = conflict }
                } else if case .error(_, .auth) = model.syncState {
                    if let showAccounts { Button(L("切回原账号"), action: showAccounts) }
                    else { Text(L("请切回此保险箱原先绑定的云账号。")) }
                } else if case .error(_, .quota) = model.syncState {
                    Button(L("释放云端空间后重试")) { sync(session, backend: service, enable: !enabled) }
                } else if needsDriveLogin {
                    driveLoginButton(session, enable: !enabled)
                } else {
                    let action = syncFailed ? L("重试同步") : L("立即同步")
                    Button(enabled ? action : L("为本箱开启同步")) {
                        sync(session, backend: service, enable: !enabled)
                    }
                }
            }
        } else {
            ProgressView()
        }
        if model.vaultSyncBackend == service, model.cloudSyncEnabled == true {
            Button(L("暂停本箱同步")) { pauseSync(session) }
        }
    }

    private func driveLoginButton(_ session: Session, enable: Bool) -> some View {
        Button(enable ? L("登录 Google 账号并开启同步") : L("登录 Google 账号并同步")) {
            model.startSyncSetup(session, backend: .googleDrive, enable: enable)
        }.disabled(model.googleDriveAccountBusy)
    }

    private func migration(from source: SyncBackendKind, to target: SyncBackendKind, session: Session,
                           progress: VaultMigrationSummary? = nil) -> some View {
        Section(L("切换同步服务")) {
            migrationContent(from: source, to: target, session: session, progress: progress)
        }
    }

    @ViewBuilder
    private func migrationContent(from source: SyncBackendKind, to target: SyncBackendKind, session: Session,
                                  progress: VaultMigrationSummary? = nil) -> some View {
        let availability = model.syncAvailabilityIssue(for: source) ?? model.syncAvailabilityIssue(for: target)
        Group {
            if progress?.isFollowing == true {
                Text(L("此保险箱已切换至 %@。连接后会合并本机改动。", target.displayName))
            } else {
                Text(L("将保险箱从 %@ 迁移至 %@。原云端会停止写入，历史仍会保留。", source.displayName, target.displayName))
            }
            if target == .googleDrive {
                Text(L("共享保险箱目前仅支持 iCloud。")).font(.footnote).foregroundStyle(.secondary)
            }
            if let availability { Text(availability).foregroundStyle(.secondary) }
            if progress?.isCancelling != true {
                Button(progress == nil ? L("迁移到 %@…", target.displayName) :
                        progress?.isFollowing == true ? L("连接并合并本地改动") : L("继续完成迁移")) {
                    problem = nil
                    if progress == nil { confirmsMigration = true }
                    else { Task { await model.migrateSync(session, from: source, to: target) } }
                }.disabled(availability != nil)
            }
            if progress?.canCancel == true {
                Button(L("撤销停写、回到原云")) {
                    problem = nil
                    Task { await model.migrateSync(session, from: source, to: target, cancel: true) }
                }.disabled(availability != nil)
            }
        }
        .confirmationDialog(L("迁移到 %@？", target.displayName), isPresented: $confirmsMigration, titleVisibility: .visible) {
            Button(L("开始迁移")) { Task { await model.migrateSync(session, from: source, to: target) } }
            Button(L("取消"), role: .cancel) {}
        } message: {
            Text(L("迁移会保留修订历史。其他设备需要重新连接，并可合并离线改动。"))
        }
    }

    private var recovery: some View {
        Section(L("恢复云端副本")) {
            Text(L("云端副本已确认丢失，本箱同步已暂停。用完整本机箱导出加密备份，或选用已有的有效备份。"))
            Button(L("导出加密备份…"), action: exportBackup)
            Button(L("改为仅本机使用")) {
                guard let session = model.session, let store = model.store else { return }
                Task {
                    do {
                        try await store.detachMissingCloudCopy(session)
                        guard model.session == session else { return }
                        model.syncState = .idle
                        await model.refreshCloudDomain(session)
                    } catch { problem = L(error) }
                }
            }
            Button(L("作为新云端副本重新上传…"), action: restoreCopy)
            Text(L("恢复为独立副本后核对条目和历史，再对新箱启用同步。没有完整本机箱或有效备份时，无法找回只在已丢失云端的改动。"))
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private func sync(_ session: Session, backend: SyncBackendKind, enable: Bool = false,
                      choice: PasswordChoice = .automatic) {
        problem = nil
        if enable { model.startSyncSetup(session, backend: backend) }
        else { Task { await model.synchronize(session, backend: backend, choice: choice, manual: true) } }
    }

    private func pauseSync(_ session: Session) {
        Task {
            do {
                try await model.pausePersonalSync(session)
            } catch {
                guard model.session == session else { return }
                problem = L(error)
            }
        }
    }
}

struct CloudCopyRemovalSheet: View {
    @ObservedObject var model: VaultWorkspace
    let target: VaultWorkspace.CloudCopyTarget
    let completed: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var problem: String?
    @State private var submitting = false
    @State private var inventory: CloudCopyInventory?
    @State private var currentTarget: VaultWorkspace.CloudCopyTarget?

    private var activeTarget: VaultWorkspace.CloudCopyTarget { currentTarget ?? target }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(activeTarget.paused.removalPending ? L("继续清理云端副本？") : L("删除云端副本？"), systemImage: "icloud.slash").font(.headline)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: activeTarget.session.box.name).font(.title3.bold()).textSelection(.enabled)
                #if os(macOS)
                VaultIDRow(id: activeTarget.session.box.id)
                #else
                VaultIdentifier(L("保险箱 ID"), activeTarget.session.box.id)
                #endif
            }
            LabeledContent(L("账号"), value: activeTarget.paused.backend.displayName + " · " + activeTarget.paused.accountLabel)
            LabeledContent(L("上次成功同步"), value: activeTarget.paused.lastSyncedAt.map { L10n.timestamp($0) } ?? L("尚未成功同步"))
            if let inventory { LabeledContent(L("预检：云端对象数"), value: String(inventory.count)) }
            else if problem == nil { ProgressView(L("正在核对云端副本…")) }
            Text(L("仅保留本机保险箱。确认后本机会自动暂停同步。云端条目和历史将永久删除，未下载的改动会丢失。请先暂停其他设备的同步并核对备份。"))
                .fixedSize(horizontal: false, vertical: true)
            if !activeTarget.paused.removalPending {
                Button(activeTarget.paused.enabled ? L("同步并检查") : L("恢复同步并检查")) { syncAndRecheck() }.disabled(submitting || model.cloudBusy)
            }
            if model.unreadableRevisions > 0 {
                Label(L("本机有无法读取的记录。请先确认其他设备或备份中有完整副本。"), systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(VaultPalette.warning)
            }
            SecureField(L("当前保险箱主密码"), text: $password)
                .vaultPlainTextInput().textFieldStyle(.roundedBorder).disabled(submitting)
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(VaultPalette.danger)
            }
            HStack {
                if submitting { ProgressView().controlSize(.small) }
                Spacer()
                Button(L("取消")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(submitting)
                Button(activeTarget.paused.removalPending ? L("继续清理") : L("删除云端副本"), role: .destructive, action: submit)
                    .disabled(submitting || inventory?.canDelete != true || password.isEmpty || !model.matchesCloudCopy(activeTarget))
            }
        }
        .padding(24)
        #if os(macOS)
        .frame(width: 440)
        #else
        .frame(maxWidth: .infinity, alignment: .leading)
        #endif
        .interactiveDismissDisabled(submitting)
        .onDisappear { password = "" }
        .task {
            do {
                let result = try await model.inspectCloudCopy(activeTarget)
                guard !Task.isCancelled, !submitting, currentTarget == nil else { return }
                inventory = result
                if !result.canDelete { problem = L("发现未知云端对象或迁移标记，未执行删除。") }
            } catch {
                if !Task.isCancelled, currentTarget == nil { problem = L(error) }
            }
        }
    }

    private func syncAndRecheck() {
        guard !submitting else { return }
        submitting = true
        problem = nil
        inventory = nil
        let target = activeTarget
        currentTarget = target
        Task {
            defer { submitting = false }
            guard model.matchesCloudCopy(target) else { problem = L(VaultError.changed); return }
            let synced = await model.synchronizeForRemoval(target)
            if let refreshed = model.cloudCopyTarget, refreshed.session == target.session,
               refreshed.accountGeneration == target.accountGeneration, refreshed.paused.backend == target.paused.backend {
                currentTarget = refreshed
            }
            guard synced, model.matchesCloudCopy(activeTarget) else {
                if case .error(let message, _) = model.syncState { problem = message }
                else if model.syncState.needsAttention { problem = model.syncStatusText }
                else { problem = L("同步未完成，请重试。") }
                return
            }
            let refreshed = activeTarget
            do {
                let result = try await model.inspectCloudCopy(refreshed)
                inventory = result
                if !result.canDelete { problem = L("发现未知云端对象或迁移标记，未执行删除。") }
            } catch {
                problem = L(error)
            }
        }
    }

    private func submit() {
        guard !submitting, !password.isEmpty, let inventory else { return }
        submitting = true
        problem = nil
        let confirmation = password
        let target = activeTarget
        password = ""
        Task {
            defer { submitting = false }
            do {
                try await model.removeCloudCopy(target, password: confirmation, inventory: inventory)
                completed()
            } catch {
                guard model.matchesCloudCopy(target) else { dismiss(); return }
                problem = L(error)
            }
        }
    }
}

private protocol VaultImportSource: Actor {
    func remoteVaultCatalog() async throws -> CloudVaultCatalog
    func discoverVaults(password: String) async throws -> CloudVaultDiscovery
    func download(vaultID: UUID, password: String, localName: String?) async throws -> Box
}

extension CloudVaultSync: VaultImportSource {}
extension GoogleDriveVaultSync: VaultImportSource {}

private struct CloudShortID: View {
    let id: UUID
    static func label(_ id: UUID) -> String { "\(id.uuidString.prefix(8))…\(id.uuidString.suffix(4))" }

    var body: some View {
        HStack(spacing: 8) {
            Text(L("保险箱 ID"))
            Text(verbatim: Self.label(id)).monospaced().speechSpellsOutCharacters()
            Button(L("复制完整 ID")) {
                #if os(macOS)
                _ = NSPasteboard.general.writeLocalText(id.uuidString)
                #elseif canImport(UIKit)
                UIPasteboard.general.string = id.uuidString
                #endif
            }.buttonStyle(.borderless)
        }.font(.caption).foregroundStyle(.secondary)
    }
}

struct CloudImportRow: View {
    let match: CloudVaultDiscovery.Match
    let localNames: Set<String>
    let sameRemoteName: Bool
    let openLocal: (UUID) -> Void
    let importVault: (UUID, String?) -> Void
    @State private var name: String

    init(match: CloudVaultDiscovery.Match, localNames: Set<String>, sameRemoteName: Bool, openLocal: @escaping (UUID) -> Void, importVault: @escaping (UUID, String?) -> Void) {
        self.match = match
        self.localNames = localNames
        self.sameRemoteName = sameRemoteName
        self.openLocal = openLocal
        self.importVault = importVault
        var base = match.box.name
        while (try? VaultName.display(L("%@（云端）", base))) == nil, !base.isEmpty { base.removeLast() }
        _name = State(initialValue: L("%@（云端）", base))
    }

    static func validateName(_ input: String, localNames: Set<String>) throws -> String {
        let name = try VaultName.display(input)
        guard !localNames.contains(VaultName.key(name)) else { throw VaultError.duplicate }
        return name
    }

    private var nameConflict: Bool { match.nameConflict || localNames.contains(VaultName.key(match.box.name)) }
    private var validName: String? { try? Self.validateName(name, localNames: localNames) }

    var importLabel: String {
        if nameConflict || sameRemoteName {
            return L("导入「%@」，保险箱 ID %@", match.box.name, CloudShortID.label(match.id))
        }
        return L("导入「%@」", match.box.name)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Label(match.box.name, systemImage: "lock.shield")
            if nameConflict || sameRemoteName { CloudShortID(id: match.id) }
            else { DisclosureGroup(L("保险箱详情")) { CloudShortID(id: match.id) } }
            if match.alreadyLocal {
                HStack {
                    Text(L("本机已有")).font(.footnote).foregroundStyle(.secondary)
                    Button(L("打开")) { openLocal(match.id) }.buttonStyle(.bordered)
                }
            } else {
                if nameConflict {
                    Text(L("本机已有同名保险箱，请为导入的保险箱选择本机名称。"))
                        .font(.footnote).foregroundStyle(.secondary)
                    TextField(L("本机名称"), text: $name)
                    if validName == nil {
                        Text(L("请输入有效且未使用的保险箱名称。")).font(.footnote).foregroundStyle(VaultPalette.warning)
                    }
                }
                Button(L("导入")) { importVault(match.id, nameConflict ? validName : nil) }
                    .buttonStyle(.bordered)
                    .accessibilityLabel(importLabel)
                    .disabled(nameConflict && validName == nil)
            }
        }
    }
}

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
    @State private var catalog: CloudVaultCatalog?
    @State private var summaries: [UUID: VaultSyncSummary] = [:]
    @State private var proof: [UUID: CloudVaultDiscovery.Match]?
    @State private var importConfirmation: String?
    @State private var password = ""
    @State private var problem: String?
    @State private var transfer: Task<Void, Never>?

    init(model: VaultWorkspace, backend: SyncBackendKind? = nil) {
        self.model = model
        _backend = State(initialValue: backend ?? .cloudKit)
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
                Text(SyncBackendKind.cloudKit.pickerTitle).tag(SyncBackendKind.cloudKit)
                Text(SyncBackendKind.googleDrive.pickerTitle).tag(SyncBackendKind.googleDrive)
            }.pickerStyle(.segmented).labelsHidden().disabled(transfer != nil)
            if backend == .googleDrive {
                Text(L("共享保险箱目前仅支持 iCloud。")).font(.footnote).foregroundStyle(.secondary)
            }
            Form {
                if backend == .googleDrive, model.googleDrive != nil, !model.googleDriveSignedIn {
                    Button(L("登录 Google 账号")) {
                        problem = nil
                        Task {
                            do { try await model.signInGoogleDrive(resumeSync: false) }
                            catch is CancellationError {}
                            catch let error as ASWebAuthenticationSessionError where error.code == .canceledLogin {}
                            catch { if query == request { problem = L(error) } }
                        }
                    }.disabled(model.googleDriveAccountBusy)
                    if let problem { Text(problem).foregroundStyle(VaultPalette.danger) }
                } else if let issue = model.syncAvailabilityIssue(for: backend) {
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
                Button(transfer == nil ? L("完成") : L("取消")) {
                    transfer?.cancel()
                    dismiss()
                }.keyboardShortcut(.cancelAction)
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
        let readable = catalog?.readableIDs ?? []
        let unsupported = catalog?.unsupportedIDs ?? []
        let local = readable.compactMap { localBoxes[$0] }
        let pending = readable.filter { localBoxes[$0] == nil }
        if readable.isEmpty, unsupported.isEmpty, problem == nil { Text(L("云端暂无保险箱。")) }
        if !local.isEmpty {
            Section(L("本机已有")) {
                ForEach(local) { box in
                    VStack(alignment: .leading, spacing: 5) {
                        Label(box.name, systemImage: "lock.shield")
                        DisclosureGroup(L("保险箱详情")) { CloudShortID(id: box.id) }
                        if let summary = summaries[box.id], summary.backend == backend {
                            if let count = summary.itemCount { Text(L("%d 个条目", count)).font(.footnote).foregroundStyle(.secondary) }
                            if let date = summary.lastModifiedAt {
                                Text(L("最后修改 %@", L10n.timestamp(date))).font(.footnote).foregroundStyle(.secondary)
                            }
                            if let date = summary.lastSyncedAt {
                                Text(L("最后同步 %@", L10n.timestamp(date))).font(.footnote).foregroundStyle(.secondary)
                            }
                        }
                        if model.selected != box {
                            Button(L("打开")) { model.select(box); dismiss() }.buttonStyle(.bordered)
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
                let localNames = Set(model.boxes.map { VaultName.key($0.name) })
                let matches = pending.compactMap { proof?[$0] }
                ForEach(matches) { match in
                    CloudImportRow(match: match, localNames: localNames, sameRemoteName: matches.contains {
                        $0.id != match.id && VaultName.key($0.box.name) == VaultName.key(match.box.name)
                    }, openLocal: { id in
                        guard let box = model.boxes.first(where: { $0.id == id }) else { return }
                        model.select(box)
                        dismiss()
                    }, importVault: importVault)
                }
                let unverified = pending.filter { proof?[$0] == nil }
                if !unverified.isEmpty {
                    DisclosureGroup(L("%d 个待验证的保险箱", unverified.count)) {
                        ForEach(unverified, id: \.self) { CloudShortID(id: $0) }
                    }
                }
            }
        }
        if !unsupported.isEmpty {
            Section(L("当前版本无法读取")) {
                Label(L("以下保险箱的同步格式暂不受支持。请保留原箱并核对应用版本。"), systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(VaultPalette.warning)
                ForEach(unsupported, id: \.self) { id in
                    VStack(alignment: .leading, spacing: 5) {
                        if let box = localBoxes[id] { Text(verbatim: box.name) }
                        DisclosureGroup(L("保险箱详情")) { CloudShortID(id: id) }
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
        catalog = nil
        summaries = [:]
        guard origin.available, let store = model.store else { return }
        do {
            let remote = try await source(for: origin.backend).remoteVaultCatalog()
            var stats: [UUID: VaultSyncSummary] = [:]
            var summaryProblem: String?
            let remoteSet = Set(remote.readableIDs)
            for box in model.boxes where remoteSet.contains(box.id) {
                do { stats[box.id] = try await store.syncSummary(box) }
                catch { summaryProblem = L("部分本机保险箱的同步摘要无法读取。") }
            }
            guard isCurrent(origin) else { return }
            catalog = remote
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
            catalog = result.catalog
            proof = Dictionary(result.matches.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        }
    }

    private func importVault(_ id: UUID, _ localName: String?) {
        guard let match = proof?[id], !match.alreadyLocal else { return }
        let password = password
        perform { origin in
            guard let store = model.store else { return }
            let box = try await source(for: origin.backend).download(vaultID: id, password: password, localName: localName)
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
