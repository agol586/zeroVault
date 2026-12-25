import SwiftUI
import AuthenticationServices
import VaultCore

#if os(macOS)
private enum CloudSystemSettings {
    static let appleIDURL = URL(string: "x-apple.systempreferences:com.apple.preferences.AppleIDPrefPane")!

    @discardableResult
    static func openAppleID() -> Bool {
        NSWorkspace.shared.open(appleIDURL)
    }
}

struct CloudSyncSheet: View {
    enum Page { case accounts, vault }
    @ObservedObject var model: VaultWorkspace
    @State var page: Page
    let exportBackup: () -> Void
    let restoreCopy: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                VaultHeading(title: L("云同步"), subtitle: L("端到端加密 · 云端仅存密文"),
                             symbol: "icloud", color: VaultPalette.steel)
                    .lineLimit(1).truncationMode(.middle)
                Picker(L("云同步"), selection: $page) {
                    Text(L("云账号")).tag(Page.accounts)
                    Text(L("当前箱同步")).tag(Page.vault)
                }
                .pickerStyle(.segmented).labelsHidden().frame(width: 220)
                .disabled(model.googleDriveAccountBusy || model.cloudBusy)
            }
            .padding(.horizontal, 22).padding(.top, 18).padding(.bottom, 12)
            switch page {
            case .accounts:
                CloudAccounts(model: model, openVault: { box in
                    if model.session?.box.id == box.id { page = .vault }
                    else { model.select(box); dismiss() }
                })
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .vault:
                if let session = model.session, !session.isExpired {
                    VaultSyncSettings(model: model, exportBackup: exportBackup, restoreCopy: restoreCopy,
                                      showAccounts: { page = .accounts })
                        .id(session)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    VStack {
                        Spacer(minLength: 0)
                        ContentUnavailableView {
                            Label(model.selected.map { L("解锁「%@」以管理同步", $0.name) } ?? L("解锁以管理同步"),
                                  systemImage: "lock")
                        } description: {
                            Text(L("同步设置与密文校验需要本机解密会话。请先在主窗口解锁此保险箱。"))
                        } actions: {
                            Button(L("前往解锁")) { dismiss() }
                                .buttonStyle(.borderedProminent)
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(22)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            Divider()
            HStack(spacing: 10) {
                if model.cloudBusy {
                    ProgressView().controlSize(.small)
                    Text(L("正在同步…")).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.googleDriveAccountBusy)
            }
            .padding(.horizontal, 22).padding(.vertical, 12)
        }
        .background(VaultPalette.detail)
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
    var showsHeader = true
    var openVault: (Box) -> Void

    private func hasDuplicateName(_ box: Box) -> Bool {
        model.boxes.contains { $0.id != box.id && VaultName.key($0.name) == VaultName.key(box.name) }
    }

    private func badgeAppearance(_ presentation: VaultSyncPresentation) -> (symbol: String, color: Color) {
        switch presentation {
        case .synced: ("checkmark.circle.fill", VaultPalette.success)
        case .syncing: ("arrow.triangle.2.circlepath", VaultPalette.info)
        case .pending: ("clock", VaultPalette.steel)
        case .paused: ("pause.circle", VaultPalette.warning)
        case .attention: ("exclamationmark.triangle.fill", VaultPalette.danger)
        case .off: ("icloud.slash", .secondary)
        }
    }

    @ViewBuilder private var listContent: some View {
        let query = Query(boxes: model.boxes, syncing: model.syncingBoxIDs, current: model.vaultSyncSummary)
        if query.boxes.isEmpty {
            Text(L("本机暂无保险箱。")).font(.callout).foregroundStyle(.secondary)
                .padding(.vertical, 8)
        } else {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(query.boxes.enumerated()), id: \.element.id) { index, box in
                    if index > 0 { Divider() }
                    let status = statuses[box.id]
                    let current = box.id == model.selected?.id
                    let unlocked = model.unlockedSessions[box.id]?.box == box
                    let summary = current && model.cloudSyncEnabled != nil ? query.current : status?.summary
                    HStack(alignment: .center, spacing: 12) {
                        Image(systemName: unlocked ? "lock.open" : "lock")
                            .font(.callout.weight(.medium))
                            .foregroundStyle(unlocked ? VaultPalette.teal : VaultPalette.steel)
                            .frame(width: 22)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(verbatim: box.name)
                                    .font(.body.weight(current ? .semibold : .medium))
                                    .lineLimit(1).truncationMode(.middle).help(box.name)
                                    .accessibilityAddTraits(current ? .isSelected : [])
                                if current {
                                    VaultBadge(title: L("当前"), foreground: VaultPalette.accent, tint: VaultPalette.accent)
                                }
                            }
                            let metadata: String = {
                                guard let summary else { return L("仅本机 · 未开启同步") }
                                if let count = summary.itemCount {
                                    return summary.backend.displayName + " · " + L("%d 个条目", count)
                                }
                                return summary.backend.displayName
                            }()
                            Text(metadata).font(.caption).foregroundStyle(.secondary)
                            if hasDuplicateName(box) {
                                CloudShortID(id: box.id)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        if let status {
                            let presentation = model.syncPresentation(for: box, summary: summary, unreadable: status.isUnreadable)
                            let appearance = badgeAppearance(presentation)
                            VStack(alignment: .trailing, spacing: 2) {
                                VaultBadge(title: presentation.title, symbol: appearance.symbol,
                                           foreground: appearance.color,
                                           tint: presentation == .off ? nil : appearance.color)
                                if let reason = model.syncReason(for: box, summary: summary) {
                                    Text(reason).foregroundStyle(.secondary).font(.caption2)
                                }
                            }
                            Button(current && model.session != nil ? L("管理同步") : L("前往")) { openVault(box) }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .fixedSize()
                        } else {
                            ProgressView().controlSize(.small)
                        }
                    }
                    .padding(.vertical, 10)
                }
            }
        }
    }

    var body: some View {
        let query = Query(boxes: model.boxes, syncing: model.syncingBoxIDs, current: model.vaultSyncSummary)
        Group {
            if showsHeader {
                Section(L("本机保险箱的同步状态")) { listContent }
            } else {
                listContent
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
    #if os(macOS)
    @State private var systemSettingsOpenFailed = false
    #endif
    private struct ImportTarget: Identifiable {
        let id: SyncBackendKind
    }
    @State private var importTarget: ImportTarget?
    var openVault: ((Box) -> Void)? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            #if os(macOS)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(L("云服务账号")).font(.headline).accessibilityAddTraits(.isHeader)
                    iCloudCard
                    googleDriveCard
                    VStack(alignment: .leading, spacing: 6) {
                        Text(L("本机保险箱的同步状态")).font(.headline).accessibilityAddTraits(.isHeader)
                        VStack(alignment: .leading, spacing: 0) {
                            CloudVaultSummaryList(model: model, showsHeader: false, openVault: { box in
                                if let openVault { openVault(box) }
                                else { model.select(box); dismiss() }
                            })
                        }
                        .padding(.horizontal, 14).padding(.vertical, 4)
                        .vaultInsetPanel()
                    }
                }
                .padding(.horizontal, 22).padding(.bottom, 16)
            }
            #else
            VaultHeading(title: L("云账号"), subtitle: "", symbol: "icloud")
            Form {
                Section("iCloud") {
                    switch model.iCloudServiceState {
                    case .unavailable:
                        Text(L("此构建无法使用 iCloud。"))
                    case .checking:
                        ProgressView(L("正在检查 iCloud 账号…"))
                    case .connected(let summary):
                        LabeledContent(model.iCloudServiceStatus, value: summary)
                        ForEach(model.boxes.filter { model.pendingICloudUpdates.contains($0.id) && model.unlockedSessions[$0.id] == nil }, id: \.id) { box in
                            LabeledContent(box.name, value: L("有更新，解锁后同步"))
                        }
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
            }.formStyle(.grouped)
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

    #if os(macOS)
    @ViewBuilder private var iCloudCard: some View {
        let badge: (title: String, symbol: String, color: Color, tint: Color?) = {
            switch model.iCloudServiceState {
            case .connected: (L("已连接"), "checkmark.circle.fill", VaultPalette.success, VaultPalette.success)
            case .checking: (L("正在检查"), "clock", VaultPalette.info, VaultPalette.info)
            case .signedOut: (L("未登录"), "person.crop.circle.badge.exclamationmark", VaultPalette.warning, VaultPalette.warning)
            case .offline: (L("离线"), "wifi.slash", VaultPalette.warning, VaultPalette.warning)
            case .needsAttention: (L("需要处理"), "exclamationmark.triangle.fill", VaultPalette.danger, VaultPalette.danger)
            case .unavailable: (L("不可用"), "minus.circle", .secondary, nil)
            }
        }()
        let subtitle: String = {
            switch model.iCloudServiceState {
            case .connected(let summary): summary + " · " + L("默认推荐，支持共享保险箱")
            case .checking: L("正在检查 iCloud 账号…")
            case .signedOut: L("登录 Apple ID 后即可同步保险箱或从云端恢复。")
            case .offline: L("当前无法连接 iCloud，联网后可重新检查。")
            case .needsAttention(let error): error
            case .unavailable: L("此构建无法使用 iCloud。")
            }
        }()
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 12) {
                VaultGlyph(symbol: "icloud", color: VaultPalette.steel, size: 36)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("iCloud").font(.headline)
                        VaultBadge(title: badge.title, symbol: badge.symbol,
                                   foreground: badge.color, tint: badge.tint)
                    }
                    Text(subtitle).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: 6) {
                    switch model.iCloudServiceState {
                    case .connected:
                        Button(L("从云端添加…")) { importTarget = ImportTarget(id: .cloudKit) }
                            .buttonStyle(.borderedProminent)
                            .fixedSize()
                    case .signedOut:
                        Button(L("打开系统设置…")) {
                            systemSettingsOpenFailed = !CloudSystemSettings.openAppleID()
                        }
                        .buttonStyle(.borderedProminent)
                        .fixedSize()
                    case .offline, .needsAttention:
                        if model.cloud != nil {
                            Button(L("重新检查")) {
                                Task { await model.refreshICloudAccount() }
                            }
                            .buttonStyle(.borderedProminent)
                            .fixedSize()
                        }
                    default:
                        EmptyView()
                    }
                    if model.cloud != nil,
                       model.iCloudServiceState != .offline,
                       case .needsAttention = model.iCloudServiceState {
                        EmptyView()
                    } else if model.cloud != nil, model.iCloudServiceState != .offline {
                        VaultIconAction(L("重新检查"), systemImage: "arrow.clockwise") {
                            Task { await model.refreshICloudAccount() }
                        }
                        .disabled(model.iCloudServiceState == .checking)
                    }
                }
            }
            if systemSettingsOpenFailed {
                Text(L("无法打开系统设置，请在“系统设置”中登录 Apple ID。"))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .vaultInsetPanel()
    }

    @ViewBuilder private var googleDriveCard: some View {
        let badge: (title: String, symbol: String, color: Color, tint: Color?) = {
            if model.googleDrive == nil { return (L("不可用"), "minus.circle", .secondary, nil) }
            if model.googleDriveSignedIn { return (L("已连接"), "checkmark.circle.fill", VaultPalette.success, VaultPalette.success) }
            return (L("未登录"), "person.crop.circle", .secondary, nil)
        }()
        let subtitle: String = {
            if model.googleDrive == nil { return L("此构建无法使用 Google Drive。") }
            if model.googleDriveSignedIn { return model.googleDriveAccountSummary ?? L("已登录 Google 账号") }
            return L("保存在 Google Drive 隐藏应用目录中，仅存储加密密文。")
        }()
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 12) {
                VaultGlyph(symbol: "externaldrive.badge.icloud", color: VaultPalette.teal, size: 36)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("Google Drive").font(.headline)
                        VaultBadge(title: badge.title, symbol: badge.symbol,
                                   foreground: badge.color, tint: badge.tint)
                    }
                    Text(subtitle).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if model.googleDriveAccountBusy {
                    ProgressView().controlSize(.small)
                } else if model.googleDrive != nil {
                    HStack(spacing: 6) {
                        if model.googleDriveSignedIn {
                            Button(L("从云端添加…")) { importTarget = ImportTarget(id: .googleDrive) }
                                .buttonStyle(.bordered)
                                .fixedSize()
                            Menu {
                                Button(L("切换 Google 账号")) { changeGoogleAccount { try await model.signInGoogleDrive() } }
                                Divider()
                                Button(L("退出 Google 账号"), role: .destructive) {
                                    changeGoogleAccount { try await model.signOutGoogleDrive() }
                                }
                            } label: {
                                Label(L("更多"), systemImage: "ellipsis.circle").labelStyle(.iconOnly)
                            }
                            .fixedSize()
                        } else {
                            Button(L("登录 Google 账号")) { changeGoogleAccount { try await model.signInGoogleDrive() } }
                                .buttonStyle(.borderedProminent)
                                .fixedSize()
                        }
                    }
                }
            }
            #if DEBUG
            if model.googleDrive == nil {
                Text(GoogleDriveBuildConfiguration.diagnostic(info: Bundle.main.infoDictionary ?? [:]))
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            }
            #endif
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(VaultPalette.danger)
            }
        }
        .padding(14)
        .vaultInsetPanel()
        .disabled(model.googleDriveAccountBusy)
    }
    #endif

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
    #if os(macOS)
    @State private var systemSettingsOpenFailed = false
    @State private var advancedExpanded = false
    #endif

    private var syncFailed: Bool {
        if case .error = model.syncState { return true }
        return false
    }

    #if os(macOS)
    private func hasDuplicateName(_ box: Box) -> Bool {
        model.boxes.contains { $0.id != box.id && VaultName.key($0.name) == VaultName.key(box.name) }
    }

    private func presentationAppearance(_ presentation: VaultSyncPresentation) -> (symbol: String, color: Color) {
        switch presentation {
        case .synced: ("checkmark.icloud.fill", VaultPalette.success)
        case .syncing: ("arrow.triangle.2.circlepath", VaultPalette.info)
        case .pending: ("icloud.and.arrow.up", VaultPalette.steel)
        case .paused: ("pause.circle.fill", VaultPalette.warning)
        case .attention: ("exclamationmark.triangle.fill", VaultPalette.danger)
        case .off: ("icloud", VaultPalette.steel)
        }
    }

    private var isUnconfiguredOnboarding: Bool {
        model.vaultSyncSummary == nil
            && model.cloudSyncEnabled == false
            && !model.hasDamagedRevisions
            && model.vaultSyncSettingsError == nil
    }
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let session = model.session {
                #if os(macOS)
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        macVaultHeader(session)
                        macVaultBody(session)
                        macStatusFeedback
                    }
                    .padding(.horizontal, 22).padding(.bottom, 16)
                    .disabled(model.cloudBusy)
                }
                #else
                VaultHeading(title: L("当前箱同步"), subtitle: session.box.name,
                             symbol: model.cloudSyncEnabled == nil ? "arrow.triangle.2.circlepath" : backend.symbol)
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
                        removalRecoveryContent(session)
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
                    Section {
                        DisclosureGroup(L("保险箱详情")) { CloudShortID(id: session.box.id) }
                    }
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
                HStack {
                    if model.cloudBusy { ProgressView().controlSize(.small) }
                    Spacer()
                    Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction)
                }
                #endif
            }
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

    #if os(macOS)
    private func macVaultHeader(_ session: Session) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Image(systemName: "lock.open")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(VaultPalette.teal)
                    .accessibilityHidden(true)
                Text(verbatim: session.box.name)
                    .font(.headline)
                    .lineLimit(1).truncationMode(.middle)
                    .help(session.box.name).textSelection(.enabled)
                Spacer(minLength: 0)
                Text(model.hasDamagedRevisions ? "—" : L("%d 个条目", model.groups.count))
                    .font(.callout).foregroundStyle(.secondary).monospacedDigit()
            }
            if hasDuplicateName(session.box) {
                CloudShortID(id: session.box.id)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .vaultInsetPanel()
    }

    @ViewBuilder private func macVaultBody(_ session: Session) -> some View {
        if model.unavailableRevisions > 0 {
            macNoticeCard(VaultWorkspace.unavailableNotice, symbol: "info.circle", tint: VaultPalette.info)
        }
        if model.vaultSyncSummary?.hasDeferredRevisions == true {
            macNoticeCard(L("部分云端条目需要较新版本才能读取。其他条目仍会同步。"), symbol: "info.circle", tint: VaultPalette.info)
        }
        if model.hasDamagedRevisions {
            macCard {
                Label(L("本机历史不完整，无法同步或删除云端副本。请保留原箱，用已验证的备份恢复为独立副本。"),
                      systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(VaultPalette.warning)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    Button(L("重新读取条目"), action: model.reloadEntries).disabled(model.busy)
                    if model.cloudSyncEnabled == true {
                        Button(L("暂停本箱同步")) { pauseSync(session) }
                    }
                }
                DisclosureGroup(L("更多恢复选项")) {
                    Button(L("恢复为独立副本…"), action: restoreCopy).padding(.top, 4)
                }
            }
        } else if let error = model.vaultSyncSettingsError {
            macCard(tint: VaultPalette.danger) {
                Label(error, systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(VaultPalette.danger)
                    .fixedSize(horizontal: false, vertical: true)
                Button(L("重新检查")) { Task { await loadSettings(session) } }
            }
        } else if model.vaultSyncSummary?.removalPending == true {
            macCard(tint: VaultPalette.warning) {
                removalRecoveryContent(session)
            }
        } else if model.vaultSyncSummary?.remoteMissing == true || model.syncState == .remoteMissing {
            macCard(tint: VaultPalette.danger) {
                Text(L("恢复云端副本")).font(.headline)
                Text(L("云端副本已确认丢失，本箱同步已暂停。用完整本机箱导出加密备份，或选用已有的有效备份。"))
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    Button(L("导出加密备份…"), action: exportBackup).buttonStyle(.borderedProminent)
                    Button(L("作为新云端副本重新上传…"), action: restoreCopy)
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
                }
                Text(L("恢复为独立副本后核对条目和历史，再对新箱启用同步。没有完整本机箱或有效备份时，无法找回只在已丢失云端的改动。"))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else if let progress = model.vaultSyncSummary?.migration {
            macCard(tint: VaultPalette.info) {
                Text(L("切换同步服务")).font(.headline)
                migrationContent(from: progress.source, to: progress.target, session: session, progress: progress)
            }
        } else if isUnconfiguredOnboarding {
            macOnboarding(session)
        } else if model.cloudSyncEnabled == nil {
            HStack {
                Spacer()
                ProgressView()
                Spacer()
            }
            .padding(24)
            .vaultInsetPanel()
        } else {
            let service = model.vaultSyncBackend ?? backend
            macHeroStatusCard(session, service: service)
            if let issue = model.syncState.formatIssue {
                macCard(tint: VaultPalette.warning) {
                    Text(L("本次解锁期间已停止自动重试。请保留原箱，核对各设备的应用版本后再试。"))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    DisclosureGroup(L("更多恢复选项")) {
                        VStack(alignment: .leading, spacing: 8) {
                            if issue == .localVault {
                                Text(L("如需恢复，请用已验证的加密备份另存为独立副本。"))
                                    .font(.caption).foregroundStyle(.secondary)
                            } else {
                                Text(L("仅当本机数据完整时，才可用本机备份创建独立副本。云端未下载的改动不会包含在内。"))
                                    .font(.caption).foregroundStyle(.secondary)
                                Button(L("导出加密备份…"), action: exportBackup)
                            }
                            Button(L("恢复为独立副本…"), action: restoreCopy)
                        }
                        .padding(.top, 4)
                    }
                }
            }
        }

        if !isUnconfiguredOnboarding && !model.hasDamagedRevisions {
            macAdvancedCard(session)
        } else if isUnconfiguredOnboarding {
            CollapsiblePanelCard(title: L("保险箱详情"), isExpanded: $advancedExpanded) {
                CloudShortID(id: session.box.id)
                    .padding(.vertical, 10)
            }
        }
    }

    private func macOnboarding(_ session: Session) -> some View {
        let noServicesAvailable = model.cloud == nil && model.googleDrive == nil
        let needsDriveLogin = backend == .googleDrive && model.googleDrive != nil && !model.googleDriveSignedIn
        let unavailable = model.syncAvailabilityIssue(for: backend)
        let iCloudStatusColor: Color = {
            switch model.iCloudServiceState {
            case .connected: VaultPalette.success
            case .checking: VaultPalette.info
            case .signedOut, .offline: VaultPalette.warning
            case .needsAttention: VaultPalette.danger
            case .unavailable: .secondary
            }
        }()
        return VStack(alignment: .leading, spacing: 12) {
            if noServicesAvailable {
                VStack(alignment: .leading, spacing: 6) {
                    Label(L("当前构建未启用云同步"), systemImage: "icloud.slash")
                        .font(.headline)
                    Text(L("此版本未配置 iCloud 或 Google Drive 同步。你的数据仍安全保存在本机，可导出加密备份以防止丢失。"))
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 10) {
                        Button(L("导出加密备份…"), action: exportBackup)
                            .buttonStyle(.borderedProminent)
                    }
                    .padding(.top, 4)
                }
            } else {
                VStack(alignment: .leading, spacing: 3) {
                    Text(L("选择云服务以开启端到端加密同步")).font(.headline).accessibilityAddTraits(.isHeader)
                    Text(L("条目在离开此 Mac 前已完成加密，云端无法读取你的密码与密钥。"))
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(alignment: .top, spacing: 12) {
                    providerCard(
                        kind: .cloudKit,
                        title: "iCloud",
                        badgeTitle: L("推荐"),
                        statusText: model.iCloudServiceStatus,
                        statusColor: iCloudStatusColor,
                        description: L("跟随 Apple ID 自动同步，支持共享保险箱。")
                    )
                    providerCard(
                        kind: .googleDrive,
                        title: "Google Drive",
                        badgeTitle: nil,
                        statusText: model.googleDrive == nil ? L("不可用") : (model.googleDriveSignedIn ? L("已连接") : L("未登录")),
                        statusColor: model.googleDrive == nil ? .secondary : (model.googleDriveSignedIn ? VaultPalette.success : VaultPalette.steel),
                        description: L("独立 Google 账号，存于隐藏应用目录。")
                    )
                }
                .fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 8) {
                    if backend == .cloudKit && model.iCloudServiceState == .signedOut {
                        HStack(spacing: 8) {
                            Button(L("打开系统设置登录 iCloud")) {
                                systemSettingsOpenFailed = !CloudSystemSettings.openAppleID()
                            }
                            .buttonStyle(.borderedProminent)
                            Button(L("重新检查")) { Task { await model.refreshICloudAccount() } }
                        }
                        if systemSettingsOpenFailed {
                            Text(L("无法打开系统设置，请在“系统设置”中登录 Apple ID。"))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    } else if needsDriveLogin {
                        driveLoginButton(session, enable: true)
                            .buttonStyle(.borderedProminent)
                    } else if let unavailable {
                        Label(unavailable, systemImage: "info.circle")
                            .font(.callout).foregroundStyle(.secondary)
                    } else {
                        HStack(spacing: 12) {
                            Button(L("使用 %@ 开启同步", backend.displayName)) {
                                sync(session, backend: backend, enable: true)
                            }
                            .buttonStyle(.borderedProminent)
                            .fixedSize()
                            Text(L("请确认其他设备也选择同一云服务。"))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.top, 2)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .vaultInsetPanel()
    }

    private func providerCard(kind: SyncBackendKind, title: String, badgeTitle: String?,
                              statusText: String, statusColor: Color, description: String) -> some View {
        let selected = backend == kind
        let shape = RoundedRectangle(cornerRadius: 10)
        return Button { backend = kind } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: kind.symbol)
                        .font(.title3)
                        .foregroundStyle(selected ? VaultPalette.accent : VaultPalette.steel)
                    Text(verbatim: title).font(.callout.weight(.semibold)).foregroundStyle(.primary)
                    if let badgeTitle {
                        VaultBadge(title: badgeTitle, foreground: VaultPalette.accent, tint: VaultPalette.accent)
                    }
                    Spacer(minLength: 0)
                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(selected ? VaultPalette.accent : Color.secondary.opacity(0.6))
                }
                Text(description)
                    .font(.caption).foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Text(statusText)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(statusColor)
            }
            .padding(12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(selected ? VaultPalette.accent.opacity(0.08) : VaultPalette.detail, in: shape)
            .overlay {
                shape.strokeBorder(selected ? VaultPalette.accent : Color(nsColor: .separatorColor), lineWidth: selected ? 1.5 : 1)
            }
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder private func macHeroStatusCard(_ session: Session, service: SyncBackendKind) -> some View {
        let presentation = model.vaultSyncPresentation
        let appearance = presentationAppearance(presentation)
        let serviceConfigured = (service == .cloudKit && model.cloud != nil) || (service == .googleDrive && model.googleDrive != nil)
        let needsDriveLogin = service == .googleDrive && model.googleDrive != nil && !model.googleDriveSignedIn
        let enabled = model.cloudSyncEnabled ?? false
        let reason = model.syncReason(for: session.box, summary: model.vaultSyncSummary)
        let subtitle: String = {
            var parts = [service.displayName]
            if let reason { parts.append(reason) }
            if let date = model.vaultSyncSummary?.lastModifiedAt {
                parts.append(L("最后修改 %@", L10n.timestamp(date)))
            }
            return parts.joined(separator: " · ")
        }()
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: appearance.symbol)
                    .font(.title2)
                    .foregroundStyle(appearance.color)
                    .frame(width: 28)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(presentation.title).font(.headline)
                    Text(subtitle).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                macHeroPrimaryAction(session, service: service, enabled: enabled, needsDriveLogin: needsDriveLogin)
            }
            let guidance: String = {
                if !needsDriveLogin && model.syncAvailabilityIssue(for: service) != nil {
                    return L("当前无法连接 %@，待服务可用或账号恢复后可继续同步。", service.displayName)
                }
                if service == .cloudKit && model.iCloudServiceState == .signedOut {
                    return L("请在系统设置登录 Apple ID 后重新检查。")
                }
                if needsDriveLogin {
                    return L("登录原 Google 账号后即可恢复同步。")
                }
                if !enabled && model.vaultSyncSummary != nil {
                    return L("已暂停同步。本机与云端数据均已保留，随时可恢复。")
                }
                if !enabled {
                    return L("开启后，加密的修订将上传到 %@。", service.displayName)
                }
                if !model.syncState.allowsAutomaticSync {
                    return L("本次解锁期间已停止自动重试。请处理同步问题后手动重试。")
                }
                return L("保存条目后自动同步，解锁期间也会定期检查变更。")
            }()
            HStack(alignment: .center, spacing: 10) {
                Text(guidance).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if (serviceConfigured && model.vaultSyncBackend == service && enabled) || model.settingUpSync {
                    Button(L("暂停同步")) { pauseSync(session) }
                        .buttonStyle(.borderless)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .fixedSize()
                }
            }
            if systemSettingsOpenFailed && service == .cloudKit && model.iCloudServiceState == .signedOut {
                Text(L("无法打开系统设置，请在“系统设置”中登录 Apple ID。"))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .vaultInsetPanel(tint: appearance.color)
    }

    @ViewBuilder private func macHeroPrimaryAction(_ session: Session, service: SyncBackendKind,
                                                   enabled: Bool, needsDriveLogin: Bool) -> some View {
        if model.syncState.formatIssue != nil {
            if needsDriveLogin {
                driveLoginButton(session, enable: !enabled).buttonStyle(.borderedProminent).fixedSize()
            } else if let unavailable = model.syncAvailabilityIssue(for: service) {
                Text(unavailable).font(.caption).foregroundStyle(.secondary)
            } else {
                Button(enabled ? L("重新检查") : L("为本箱开启同步")) {
                    sync(session, backend: service, enable: !enabled)
                }
                .buttonStyle(.borderedProminent).fixedSize()
            }
        } else if let conflict = model.syncState.passwordReview {
            Button(L("选择要保留的主密码…")) { passwordReview = conflict }
                .buttonStyle(.borderedProminent).fixedSize()
        } else if case .error(_, .auth) = model.syncState {
            if let showAccounts {
                Button(L("切回原账号"), action: showAccounts).buttonStyle(.borderedProminent).fixedSize()
            } else {
                Text(L("请切回此保险箱原先绑定的云账号。")).font(.caption).foregroundStyle(.secondary)
            }
        } else if let unavailable = model.syncAvailabilityIssue(for: service), !needsDriveLogin {
            let serviceConfigured = (service == .cloudKit && model.cloud != nil) || (service == .googleDrive && model.googleDrive != nil)
            HStack(spacing: 6) {
                Text(unavailable).font(.caption).foregroundStyle(.secondary)
                if serviceConfigured, let showAccounts, model.vaultSyncBackend != nil {
                    Button(L("切回原账号"), action: showAccounts).fixedSize()
                }
            }
        } else if service == .cloudKit, model.iCloudServiceState == .signedOut {
            HStack(spacing: 6) {
                Button(L("打开系统设置…")) {
                    systemSettingsOpenFailed = !CloudSystemSettings.openAppleID()
                }
                .buttonStyle(.borderedProminent).fixedSize()
                VaultIconAction(L("重新检查"), systemImage: "arrow.clockwise") {
                    Task { await model.refreshICloudAccount() }
                }
            }
        } else if case .error(_, .quota) = model.syncState {
            Button(L("释放云端空间后重试")) { sync(session, backend: service, enable: !enabled) }
                .buttonStyle(.borderedProminent).fixedSize()
        } else if needsDriveLogin {
            driveLoginButton(session, enable: !enabled).buttonStyle(.borderedProminent).fixedSize()
        } else {
            let action = !enabled ? L("恢复同步") : (syncFailed ? L("重试同步") : L("立即同步"))
            Button(action) { sync(session, backend: service, enable: !enabled) }
                .buttonStyle(.borderedProminent).fixedSize()
        }
    }

    private func macAdvancedCard(_ session: Session) -> some View {
        let canMigrate = model.vaultSyncBackend != nil
            && model.vaultSyncPresentation != .attention
            && model.vaultSyncSummary?.migration == nil
            && model.vaultSyncSummary?.removalPending != true
        let canRemove = model.vaultSyncSummary?.removalPending != true && model.cloudCopyTarget != nil
        return CollapsiblePanelCard(title: L("管理与高级选项"), isExpanded: $advancedExpanded) {
            CloudShortID(id: session.box.id)
                .padding(.vertical, 10)
            if canMigrate, let source = model.vaultSyncBackend {
                let target: SyncBackendKind = source == .cloudKit ? .googleDrive : .cloudKit
                Divider()
                DisclosureGroup(L("更换同步服务…")) {
                    VStack(alignment: .leading, spacing: 8) {
                        migrationContent(from: source, to: target, session: session)
                    }
                    .padding(.top, 4)
                }
                .font(.callout)
                .padding(.vertical, 10)
            }
            if canRemove, let target = model.cloudCopyTarget {
                Divider()
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("删除云端副本")).font(.callout.weight(.medium))
                        Text(L("永久删除云端数据，本机保险箱保留。")).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(L("删除云端副本…"), role: .destructive) { removal = target }
                        .fixedSize()
                }
                .padding(.vertical, 10)
            }
        }
    }

    @ViewBuilder private var macStatusFeedback: some View {
        if (removed || model.cloudCopyRecovery == .removed), model.vaultSyncSummary == nil, problem == nil {
            macNoticeCard(L("云端副本已移除。本机保险箱已保留，同步未开启。"),
                          symbol: "checkmark.circle", tint: VaultPalette.success)
        } else if model.vaultSyncSettingsError == nil,
                  let status = problem ?? (model.vaultSyncPresentation == .attention ? model.syncStatusText : nil) {
            if problem != nil || syncFailed || model.syncState.formatIssue != nil {
                macNoticeCard(status, symbol: "exclamationmark.triangle", tint: VaultPalette.danger)
            } else {
                Text(status).font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private func macCard<Content: View>(tint: Color? = nil, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10, content: content)
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .vaultInsetPanel(tint: tint)
    }

    private func macNoticeCard(_ message: String, symbol: String, tint: Color) -> some View {
        Label(message, systemImage: symbol)
            .font(.callout)
            .foregroundStyle(tint == VaultPalette.info ? Color.primary : tint)
            .fixedSize(horizontal: false, vertical: true)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .vaultInsetPanel(tint: tint)
    }
    #endif

    @ViewBuilder private func removalRecoveryContent(_ session: Session) -> some View {
        if model.cloudCopyRecovery == .changed {
            Label(L("发现新更改。新增或未知的云端对象已保留；原删除任务不能继续。"),
                  systemImage: "exclamationmark.triangle")
                .fixedSize(horizontal: false, vertical: true)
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
