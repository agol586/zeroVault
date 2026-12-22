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
                    VaultIDRow(id: box.id)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            switch page {
            case .accounts:
                CloudAccounts(model: model)
            case .vault:
                if let session = model.session, !session.isExpired {
                    VaultSyncSettings(model: model, exportBackup: exportBackup, restoreCopy: restoreCopy)
                        .id(session)
                } else {
                    ContentUnavailableView {
                        Label(L("保险箱已锁定"), systemImage: "lock")
                    } description: {
                        Text(L("请先在主窗口选择并解锁保险箱，再管理同步。"))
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

        static func load(_ box: Box, from store: VaultStore) async -> Status {
            do { return try await store.syncSummary(box).map(Status.configured) ?? .unconfigured }
            catch { return .unreadable }
        }
    }

    @State var statuses: [UUID: Status] = [:]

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
                        Text(L("上次成功同步"))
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
                                if case let .configured(summary) = status {
                                    if query.syncing.contains(box.id) {
                                        Text(L("正在同步")).foregroundStyle(.secondary).font(.caption)
                                    } else if summary.remoteMissing || summary.removalPending || summary.removalIncomplete {
                                        Text(L("需检查")).foregroundStyle(VaultPalette.warning).font(.caption)
                                    } else if !summary.enabled {
                                        Text(L("已暂停")).foregroundStyle(.secondary).font(.caption)
                                    } else if summary.backend == .cloudKit, model.pendingICloudUpdates.contains(box.id),
                                              model.unlockedSessions[box.id] == nil {
                                        Text(L("有更新，解锁后同步")).foregroundStyle(.secondary).font(.caption)
                                    }
                                }
                            }.frame(maxWidth: .infinity, alignment: .leading)
                            if case let .configured(summary) = status {
                                Text(summary.backend.displayName)
                                Text(summary.itemCount.map(String.init) ?? "—").monospacedDigit()
                                Text(summary.lastSyncedAt.map { L10n.timestamp($0) } ?? L("尚未成功同步"))
                            } else {
                                Group {
                                    switch status {
                                    case .unconfigured: Text(L("未配置")).foregroundStyle(.secondary)
                                    case .unreadable: Text(L("需检查")).foregroundStyle(VaultPalette.warning)
                                    default: Text("—")
                                    }
                                }
                                Text("—")
                                Text("—")
                            }
                        }
                        GridRow {
                            VaultIDRow(id: box.id).gridCellColumns(4).gridCellUnsizedAxes(.horizontal)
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
                CloudVaultSummaryList(model: model)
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

    @Environment(\.dismiss) private var dismiss
    @State private var backend: SyncBackendKind = .cloudKit
    @State private var problem: String?
    @State private var passwordReview: SyncPasswordConflict?
    @State private var removal: VaultWorkspace.CloudCopyTarget?
    @State private var removed: SyncBackendKind?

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
                if model.cloudSyncEnabled != nil, !model.hasDamagedRevisions {
                    Picker(L("同步方式"), selection: $backend) {
                        Text("iCloud").tag(SyncBackendKind.cloudKit)
                        Text("Google Drive").tag(SyncBackendKind.googleDrive)
                    }
                    #if !os(macOS)
                    .pickerStyle(.segmented).labelsHidden()
                    #endif
                    .disabled(model.cloudBusy)
                }
                Form {
                    #if os(macOS)
                    Section {
                        if let summary = model.vaultSyncSummary {
                            LabeledContent(L("已绑定服务"), value: summary.backend.displayName)
                        }
                        LabeledContent(L("本机条目数"), value: model.hasDamagedRevisions ? "—" : String(model.groups.count))
                        LabeledContent(L("上次成功同步"), value: model.vaultSyncSummary?.lastSyncedAt.map { L10n.timestamp($0) } ?? "—")
                        if let date = model.vaultSyncSummary?.lastModifiedAt {
                            LabeledContent(L("最后修改"), value: L10n.timestamp(date))
                        }
                        if model.syncState.needsAttention || (model.vaultSyncBackend == .cloudKit && model.iCloudServiceState == .offline) {
                            Text(L("其他设备上的撤销可能尚未生效。")).font(.callout).foregroundStyle(VaultPalette.warning)
                        }
                    }
                    #endif
                    if model.unavailableRevisions > 0 {
                        Label(VaultWorkspace.unavailableNotice, systemImage: "info.circle")
                    }
                    if model.hasDamagedRevisions {
                        Section(L("恢复选项")) {
                            Label(L("本机历史不完整，无法同步或删除云端副本。请保留原箱，用已验证的备份恢复为独立副本。"),
                                  systemImage: "exclamationmark.triangle")
                            Button(L("重新读取条目"), action: model.reloadEntries).disabled(model.busy)
                            Button(L("恢复为独立副本…"), action: restoreCopy)
                        }
                        if model.cloudSyncEnabled == true {
                            Button(L("暂停本箱同步")) { pauseSync(session) }
                        }
                    } else if let error = model.vaultSyncSettingsError {
                        Text(error).foregroundStyle(VaultPalette.danger)
                        Button(L("重新检查")) { Task { await loadSettings(session) } }
                    } else if model.vaultSyncSummary?.removalPending == true {
                        if let target = model.cloudCopyTarget {
                            Text(L("删除结果未知。本箱同步已暂停，请在原 %@ 账号下核对副本。", target.paused.backend.displayName))
                            Button(L("核对 %@ 副本…", target.paused.backend.displayName)) { removal = target }
                        }
                    } else if model.vaultSyncSummary?.removalIncomplete == true {
                        Text(L("Google Drive 副本尚未删除完毕。清理剩余文件前无法恢复同步。"))
                            .foregroundStyle(VaultPalette.warning)
                        if let target = model.cloudCopyTarget {
                            Button(L("继续删除 Google Drive 副本…"), role: .destructive) { removal = target }
                        }
                    } else if model.vaultSyncSummary?.remoteMissing == true || model.syncState == .remoteMissing {
                        recovery
                    } else if let source = model.vaultSyncBackend, source != backend {
                        migration(from: source, session: session)
                    } else {
                        syncControls(for: session)
                    }
                    #if !os(macOS)
                    Section {
                        if let notice = model.lastSyncNotice {
                            Text(notice).font(.callout).foregroundStyle(.secondary)
                        }
                        VaultIdentifier(L("保险箱 ID"), session.box.id)
                    }
                    #endif
                }.formStyle(.grouped).disabled(model.cloudBusy)
                if let removed, model.vaultSyncSummary == nil, model.syncState == .idle, problem == nil {
                    Label(L("%@ 副本已移除。本机保险箱已保留，同步未开启。", removed.displayName), systemImage: "checkmark.circle")
                        .font(.callout)
                } else if model.vaultSyncSettingsError == nil, let status = problem ?? (model.hasDamagedRevisions ? nil : model.syncStatusText) {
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
        .onChange(of: backend) { _, _ in problem = nil; removed = nil }
        .onChange(of: model.session) { _, _ in removal = nil; removed = nil }
        .onChange(of: model.hasDamagedRevisions) { _, damaged in
            if damaged { removal = nil; passwordReview = nil; removed = nil }
        }
        .onChange(of: model.iCloudAccountGeneration) { _, _ in
            if removal?.paused.backend == .cloudKit || removed == .cloudKit { removal = nil; removed = nil }
        }
        .onChange(of: model.googleDriveAccountGeneration) { _, _ in
            if removal?.paused.backend == .googleDrive || removed == .googleDrive { removal = nil; removed = nil }
        }
        .sheet(item: $removal) { target in
            let form = CloudCopyRemovalSheet(model: model, target: target) {
                problem = nil
                removed = model.vaultSyncSummary == nil ? target.paused.backend : nil
                if removed == nil { problem = L("%@ 副本仍在。本箱同步保持暂停。", target.paused.backend.displayName) }
                removal = nil
            }.modifier(SheetPrivacy())
            #if os(macOS)
            form
            #else
            ScrollView { form }
            #endif
        }
        .onChange(of: model.syncState.passwordReview) { _, _ in passwordReview = nil }
        .confirmationDialog(L("同步后，所有设备将使用所选的主密码。"), isPresented: Binding(
            get: { passwordReview != nil }, set: { if !$0 { passwordReview = nil } }
        ), titleVisibility: .visible, presenting: passwordReview) { review in
            if let session = model.session {
                Button(L("保留本机主密码")) { sync(session, backend: backend, choice: .local(review)) }
                if review.canUseCloud {
                    Button(L("采用云端主密码")) { sync(session, backend: backend, choice: .cloud(review)) }
                }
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
        if let enabled = model.cloudSyncEnabled, let issue = model.syncState.formatIssue {
            Section {
                Text(L("本次解锁期间已停止自动重试。请保留原箱，核对各设备的应用版本后再试。"))
                if let unavailable = model.syncAvailabilityIssue(for: backend) {
                    Text(unavailable).foregroundStyle(.secondary)
                } else {
                    Button(enabled ? L("重新检查") : L("为本箱开启同步")) {
                        sync(session, backend: backend, enable: !enabled)
                    }
                }
            }
            Section(L("恢复选项")) {
                if issue == .localVault {
                    Text(L("如需恢复，请用已验证的加密备份另存为独立副本。"))
                } else {
                    Text(L("仅当本机数据完整时，才可用本机备份创建独立副本。云端未下载的改动不会包含在内。"))
                    Button(L("导出加密备份…"), action: exportBackup)
                }
                Button(L("恢复为独立副本…"), action: restoreCopy)
            }
        } else if let issue = model.syncAvailabilityIssue(for: backend) {
            Text(issue).foregroundStyle(.secondary)
        } else if let enabled = model.cloudSyncEnabled {
            Section {
                if enabled && !model.syncState.allowsAutomaticSync {
                    Text(L("本次解锁期间已停止自动重试。请处理同步问题后手动重试。"))
                } else {
                    Text(enabled ? L("保存条目后自动同步，解锁期间也会定期检查变更。")
                                 : L("开启后，加密的修订将上传到 %@。", backend.displayName))
                }
                let action = syncFailed ? L("重试同步") : L("立即同步")
                Button(enabled ? action : L("为本箱开启同步")) {
                    sync(session, backend: backend, enable: !enabled)
                }
                if let conflict = model.syncState.passwordReview {
                    Button(L("选择要保留的主密码…")) { passwordReview = conflict }
                }
            }
        } else {
            ProgressView()
        }
        if model.vaultSyncBackend == backend, model.cloudSyncEnabled == true {
            Button(L("暂停本箱同步")) { pauseSync(session) }
            Text(L("要删除 %@ 副本，请先暂停本箱同步。", backend.displayName)).font(.footnote).foregroundStyle(.secondary)
        } else if let target = model.cloudCopyTarget, target.paused.backend == backend,
                  (backend == .cloudKit ? model.cloud != nil : model.googleDrive != nil) {
            Section {
                #if os(macOS)
                DisclosureGroup(L("高级操作")) {
                    Button(L("删除 %@ 副本…", target.paused.backend.displayName), role: .destructive) { removal = target }
                }
                #else
                Button(L("删除 %@ 副本…", target.paused.backend.displayName), role: .destructive) { removal = target }
                #endif
            }
        }
    }

    private func migration(from source: SyncBackendKind, session: Session) -> some View {
        DisclosureGroup(L("通过加密备份迁移")) {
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
        Task { await model.synchronize(session, backend: backend, enable: enable, choice: choice, manual: true) }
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

struct CloudCopyRemovalSheet: View {
    @ObservedObject var model: VaultWorkspace
    let target: VaultWorkspace.CloudCopyTarget
    let completed: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var problem: String?
    @State private var submitting = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(target.paused.removalPending ? L("核对 %@ 副本", target.paused.backend.displayName) : L("删除 %@ 副本？", target.paused.backend.displayName), systemImage: "icloud.slash").font(.headline)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: target.session.box.name).font(.title3.bold()).textSelection(.enabled)
                #if os(macOS)
                VaultIDRow(id: target.session.box.id)
                #else
                VaultIdentifier(L("保险箱 ID"), target.session.box.id)
                #endif
            }
            LabeledContent(L("账号"), value: target.paused.backend.displayName + " · " + target.paused.accountLabel)
            Text(target.paused.removalPending ? L("仅查询原账号的副本状态，不会再次删除。") : L("仅保留本机保险箱。%@ 条目和历史将永久删除，未下载的改动会丢失。请先暂停其他设备的同步并核对备份。", target.paused.backend.displayName))
                .fixedSize(horizontal: false, vertical: true)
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
                Button(target.paused.removalPending ? L("核对 %@ 副本", target.paused.backend.displayName) : L("删除 %@ 副本", target.paused.backend.displayName), role: target.paused.removalPending ? nil : .destructive, action: submit)
                    .disabled(submitting || password.isEmpty || model.cloudBusy || !model.matchesCloudCopy(target))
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
    }

    private func submit() {
        guard !submitting, !password.isEmpty else { return }
        submitting = true
        problem = nil
        let confirmation = password
        password = ""
        Task {
            defer { submitting = false }
            do {
                try await model.removeCloudCopy(target, password: confirmation)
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
    func download(vaultID: UUID, password: String) async throws -> Box
}

extension CloudVaultSync: VaultImportSource {}
extension GoogleDriveVaultSync: VaultImportSource {}

struct CloudImportRow: View {
    let match: CloudVaultDiscovery.Match
    let importVault: (UUID) -> Void

    var importLabel: String { L("导入「%@」，保险箱 ID %@", match.box.name, match.id.uuidString) }

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Label(match.box.name, systemImage: "lock.shield")
            VaultIdentifier(L("保险箱 ID"), match.id)
            if match.alreadyLocal {
                Text(L("本机已有")).font(.footnote).foregroundStyle(.secondary)
            } else if match.nameConflict {
                Text(L("本机有同名的其他箱。请在源设备导出加密备份，再恢复为独立副本。"))
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                Button(L("导入")) { importVault(match.id) }
                    .buttonStyle(.bordered)
                    .accessibilityLabel(importLabel)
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
        _backend = State(initialValue: backend ?? model.activeSyncBackend)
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
            }.pickerStyle(.segmented).labelsHidden().disabled(transfer != nil)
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
                        VaultIdentifier(L("保险箱 ID"), box.id)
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
                if pending.count > 1, let proof, pending.contains(where: { proof[$0] != nil }) {
                    Text(L("导入前，请与源设备「当前箱同步」中的保险箱 ID 核对。"))
                        .font(.footnote).foregroundStyle(.secondary)
                }
                ForEach(pending, id: \.self) { id in
                    if let match = proof?[id] {
                        CloudImportRow(match: match, importVault: importVault)
                    } else {
                        VaultIdentifier(L("保险箱 ID"), id)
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
                        VaultIdentifier(L("保险箱 ID"), id)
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

    private func importVault(_ id: UUID) {
        guard let match = proof?[id], !match.nameConflict, !match.alreadyLocal else { return }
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
