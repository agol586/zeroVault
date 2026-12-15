import SwiftUI
import AuthenticationServices
import Combine
import CryptoKit
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

enum SecurityTool: String, Identifiable {
    case command, generator, audit, repairLocalAuthorization
    #if os(macOS)
    case localUnlock
    #endif
    var id: String { rawValue }
}

#if os(macOS)
enum LibraryCollection: Hashable {
    case kind(Entry.Kind), enclaveSSH, softwareSSH, developerSecrets

    var kind: Entry.Kind {
        switch self {
        case .kind(let kind): kind
        case .enclaveSSH, .softwareSSH: .ssh
        case .developerSecrets: .environment
        }
    }

    var title: String {
        switch self {
        case .kind(.seed): L("钱包与助记词")
        case .kind(let kind): kind.localizedLabel
        case .enclaveSSH: EntryTypeAppearance.enclaveSSH.title
        case .softwareSSH: L("软件 SSH")
        case .developerSecrets: L(".env 与 API 密钥")
        }
    }

    func contains(_ entry: Entry) -> Bool {
        switch self {
        case .kind(let kind): entry.kind == kind
        case .enclaveSSH: entry.kind == .ssh && entry.isDeviceBound
        case .softwareSSH: entry.kind == .ssh && !entry.isDeviceBound
        case .developerSecrets: entry.kind == .environment || entry.kind == .token
        }
    }
}
#endif

struct VaultWindow: View {
    enum TagGroup: Hashable {
        case all, untagged, named(String)

        var identifier: String {
            switch self {
            case .all: "tagGroup.all"
            case .untagged: "tagGroup.untagged"
            case .named(let name): "tagGroup.name." + VaultName.key(name)
            }
        }

        func includes(_ entry: Entry) -> Bool {
            switch self {
            case .all: true
            case .untagged: entry.tags.isEmpty
            case .named(let name): entry.hasTag(name)
            }
        }
    }
    #if os(macOS)
    @ObservedObject var model: VaultWorkspace
    let autoFillEnvironmentConfigured: Bool
    let autoFillAlgorithms: [DeviceEnvelopeAlgorithm]
    init(model: VaultWorkspace, appearanceStore: UserDefaults? = nil, languageStore: UserDefaults? = nil,
         autoFillEnvironmentConfigured: Bool = ProviderStore.isEnvironmentConfigured,
         autoFillAlgorithms: [DeviceEnvelopeAlgorithm] = DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment)) {
        self.model = model
        self.autoFillEnvironmentConfigured = autoFillEnvironmentConfigured
        self.autoFillAlgorithms = autoFillAlgorithms
        _appearance = AppStorage(wrappedValue: "system", "workspaceAppearance", store: appearanceStore)
        _languageRaw = AppStorage(wrappedValue: AppLanguage.system.rawValue, AppLanguage.storageKey, store: languageStore)
    }
    #else
    @StateObject var model = VaultWorkspace()
    let autoFillEnvironmentConfigured = ProviderStore.isEnvironmentConfigured
    let autoFillAlgorithms = DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment)
    #endif
    @AppStorage(AppLanguage.storageKey) var languageRaw = AppLanguage.system.rawValue
    var activeLanguage: AppLanguage { AppLanguage(rawValue: languageRaw) ?? .system }
    @State var credentialEnvelopeID: String?
    @State var confirmingAutoFill = false
    @State var showingEnvironmentCheck = false
    @State var pendingAutoFillAlgorithm: DeviceEnvelopeAlgorithm?
    @State var autoFillAlgorithm = DeviceEnvelopeAlgorithm.p256
    @State var autoFillPassword = ""
    @State var showingDeveloper = false
    @State var securityTool: SecurityTool?
    @State var nextToolAction: (() -> Void)?
    @State var mfaEditor: MFAEditorContext?
    @State var domainFilter: AssetDomainBadge.Domain?
    @State var showingCloud = false
    @State private var showingCloudAccounts = false
    #if DEBUG && os(macOS)
    @ObservedObject private var cloudKitShareProbe = CloudKitShareProbe.shared
    #endif
    #if os(macOS)
    @ObservedObject private var sharingPanel = CloudKitSharingPanel.shared
    #endif
    @State var showingCloudImport = false
    @State var biometricEnrollment: BiometricEnrollment?
    @State private var authorizationReset: LocalAuthorizationReset?
    var deviceEnabled: Bool { biometricEnrollment?.isAvailableOnThisDevice == true }
    @State var allowsSSHPrivateKeyPassword = false
    @State var unlockGate = UnlockGate()
    @State var opening = false
    @State private var backupSelection: (epoch: UUID, independent: Bool)?
    @State var revealedLogin: UUID?
    @State var query = ""
    @State var searching = false
    @State var favoritesOnly = false
    @State var conflictsOnly = false
    @State var deletedOnly = false
    @State var showingVersions = false
    @State var category: Entry.Kind?
    @State var tagGroup = TagGroup.all
    @FocusState var passwordFocused: Bool
    @State var libraryColumn = NavigationSplitViewColumn.content
    @State var lockedColumn = NavigationSplitViewColumn.detail
    @State var password = ""
    #if os(macOS)
    @Environment(\.openWindow) private var openWindow
    #endif
    @Environment(\.scenePhase) var phase
    @Environment(\.accessibilityReduceMotion) var reduceMotion
    #if os(macOS)
    @State var eventMonitor: Any?
    @State var workspaceTool: SecurityTool?
    @State var collection: LibraryCollection?
    @AppStorage("workspaceAppearance") var appearance = "system"
    @State var recentOnly = false
    @State var recentItems: [UUID] = []
    @State var confirmingAgentStop = false
    @State var deletingEntry: Revision?
    @FocusState var entrySearchFocused: Bool
    #endif
    #if !os(macOS)
    private let timer = Timer.publish(every: 5, on: .main, in: .common).autoconnect()
    #endif

    var visibleGroups: [(item: UUID, versions: [Revision])] {
        if !hasActiveFilters { return model.groups }
        let query = self.query.trimmingCharacters(in: .whitespacesAndNewlines)
        let groups = model.allGroups.compactMap { group -> (item: UUID, versions: [Revision])? in
            let deleted = group.versions.count == 1 && group.versions.first?.value == nil
            if deletedOnly {
                guard deleted, query.isEmpty || model.deletedTitles[group.item]?.localizedCaseInsensitiveContains(query) == true else { return nil }
                return group
            }
            guard !deleted, !conflictsOnly || group.versions.count > 1 else { return nil }
            if group.versions.allSatisfy({ $0.value == nil }) {
                #if os(macOS)
                if collection != nil { return nil }
                #endif
                guard category == nil, tagGroup == .all, domainFilter == nil, !favoritesOnly, query.isEmpty else { return nil }
                return group
            }
            let versions = Self.matchingVersions(group.versions) { revision, entry in
                #if os(macOS)
                if let collection, !collection.contains(entry) { return false }
                #endif
                return tagGroup.includes(entry) && (domainFilter == nil || domain(for: entry) == domainFilter) && (!favoritesOnly || entry.isFavorite) && (category == nil || category == entry.kind) &&
                    entry.matchesLibrarySearch(query, verifiedAddresses: model.verifiedWalletAddresses[revision.id])
            }
            guard let versions else { return nil }
            return (group.item, versions)
        }
        #if os(macOS)
        if recentOnly && !deletedOnly {
            let byID = Dictionary(uniqueKeysWithValues: groups.map { ($0.item, $0) })
            return recentItems.compactMap { byID[$0] }
        }
        #endif
        return groups
    }
    func resetFilters() {
        query = ""; category = nil; favoritesOnly = false; conflictsOnly = false; deletedOnly = false; tagGroup = .all
        domainFilter = nil
        #if os(macOS)
        workspaceTool = nil
        recentOnly = false
        collection = nil
        #endif
    }

    func domain(for entry: Entry) -> AssetDomainBadge.Domain {
        if entry.isDeviceBound { return .enclave }
        return model.cloudDomainEnabled ? .cloud : .local
    }

    func openItem(_ id: UUID) {
        resetFilters()
        model.itemID = id
        libraryColumn = .detail
    }

    private func showSavedItem(_ item: UUID) {
        if !visibleGroups.contains(where: { $0.item == item }) {
            resetFilters()
            deletedOnly = !model.groups.contains { $0.item == item }
        }
        model.itemID = item
        libraryColumn = .detail
    }

    func newEntry() {
        #if os(macOS)
        workspaceTool = nil
        #endif
        model.panel = .edit(UUID(), [])
    }

    func findEntries() {
        #if os(macOS)
        workspaceTool = nil
        libraryColumn = .content
        entrySearchFocused = true
        #else
        searching = true
        #endif
    }

    func openTool(_ tool: SecurityTool) {
        #if os(macOS)
        if tool == .audit || tool == .generator {
            workspaceTool = tool
            return
        }
        #endif
        securityTool = tool
    }

    func domainButton(_ domain: AssetDomainBadge.Domain) -> some View {
        let count = model.groups.count { group in
            group.versions.contains { $0.value.map { self.domain(for: $0) == domain } == true }
        }
        let selected = domainFilter == domain
        let title = domain == .enclave ? L("硬件隔区") : domain.localizedTitle
        return Button {
            resetFilters()
            if !selected { domainFilter = domain }
            libraryColumn = .content
        } label: {
            HStack(spacing: 7) {
                Image(systemName: domain.symbol)
                    .foregroundStyle(selected ? Color.primary : domain.color)
                    .frame(width: 17).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(domain == .cloud ? model.syncDisplayName : title)
                        .fontWeight(selected ? .semibold : .regular)
                        .lineLimit(2)
                    if domain == .cloud {
                        Text(model.activeSyncBackend.shortE2EETitle).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                .layoutPriority(1)
                Spacer(minLength: 0)
                if domain == .enclave { AssetDomainBadge(domain: .enclave, showsSymbol: false).fixedSize() }
                Text(count.formatted()).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    .fixedSize()
                #if !os(macOS)
                sidebarSelectionMark(selected)
                #endif
            }
            #if os(macOS)
            .vaultSidebarRow(selected: selected)
            #else
            .vaultSidebarAction()
            #endif
        }
        #if os(macOS)
        .buttonStyle(.plain)
        #else
        .buttonStyle(.borderless)
        #endif
        .accessibilityLabel(domain == .enclave ? L("硬件隔区，SEP Secure Enclave") : title)
        .accessibilityValue(L("%d 个条目", count))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    #if os(macOS)
    private var windowActions: VaultWindowActions? {
        guard model.ready, !model.busy, model.panel == nil, !model.exporting, !opening,
              !showingVersions, !showingCloud, !showingCloudAccounts, !showingCloudImport,
              securityTool == nil, !showingDeveloper, !showingEnvironmentCheck, !confirmingAutoFill,
              !model.showingSharedVaults else { return nil }
        return VaultWindowActions(model: model, search: findEntries, restore: { openBackup() },
                                  create: newEntry, command: { securityTool = .command })
    }
    #endif

    #if os(macOS)
    var preferredAppearance: ColorScheme? {
        appearance == "system" ? nil : (appearance == "dark" ? .dark : .light)
    }

    var appearanceMenu: some View {
        Menu {
            Picker(L("外观"), selection: $appearance) {
                Text(L("跟随系统")).tag("system")
                Text(L("浅色")).tag("light")
                Text(L("深色")).tag("dark")
            }
            .pickerStyle(.inline)
            .labelsHidden()
        } label: { Label(L("切换外观"), systemImage: "circle.lefthalf.filled").labelStyle(.iconOnly) }
        .help(L("切换外观"))
    }
    #endif

    func beginAutoFillEnrollment(_ algorithm: DeviceEnvelopeAlgorithm) {
        autoFillPassword = ""
        autoFillAlgorithm = algorithm
        confirmingAutoFill = true
    }

    func setAutoFill(_ session: Session, enabled: Bool, algorithm: DeviceEnvelopeAlgorithm? = nil, password: String? = nil) {
        model.run { core in
            let updated = try await core.setCredentials(session, enabled: enabled, algorithm: algorithm, password: password)
            return {
                credentialEnvelopeID = enabled ? algorithm?.rawValue : nil
                if !updated { model.notify(L("本箱设置已保存，系统填充建议将在下次解锁时重试更新。"), severity: .warning) }
            }
        }
    }

    var languageMenu: some View {
        Menu(L("语言")) {
            Picker(L("语言"), selection: $languageRaw) {
                ForEach(AppLanguage.allCases) { choice in
                    Text(choice.menuTitle).tag(choice.rawValue)
                }
            }
            .pickerStyle(.inline)
            .labelsHidden()
        }
    }

    var operationsMenu: some View {
        let _ = L10n.setOverride(activeLanguage)
        return Menu {
            Button(L("新建保险箱…")) { model.panel = .create }.keyboardShortcut("n", modifiers: [.command,.shift])
            Button(L("重新载入保险箱目录"), action: model.rescanDirectory)
            Button(L("搜索当前保险箱"), action: findEntries).keyboardShortcut("f").disabled(model.session == nil || model.heads.isEmpty)
            Divider()
            if let session = model.session {
                Picker(L("自动锁定「%@」", session.box.name), selection: Binding(get: { model.autoLockMinutes }, set: { model.autoLockMinutes = $0 })) {
                    ForEach(VaultWorkspace.lockIntervals, id: \.self) { Text(L("%d 分钟", $0)).tag($0) }
                }
            }
            languageMenu
            Button(L("系统环境检测…")) { showingEnvironmentCheck = true }
            Button(L("安全健康度…")) { openTool(.audit) }.disabled(model.session == nil)
            Button(L("云账号…")) { showingCloudAccounts = true }.disabled(!model.ready)
            #if DEBUG
            Button(L("在 DefaultVault 生成各类型示例条目"), action: model.generateDebugSamples)
            #endif
            #if DEBUG && os(macOS)
            Button(L("CloudKit 共享验收…")) { cloudKitShareProbe.presented = true }.disabled(model.cloud == nil)
            #endif
            #if os(macOS)
            Button(L("共享保险箱…")) { model.showingSharedVaults = true }.disabled(model.session == nil)
            #endif
            Button(L("当前箱同步…")) { showingCloud = true }.disabled(model.session == nil)
            Button(L("从云端添加保险箱…")) { showingCloudImport = true }.disabled(!model.ready)
            if model.session != nil, authorizationReset != nil {
                Button(L("修复本机解锁设置…")) { openTool(.repairLocalAuthorization) }
            } else if let session = model.session, VaultStore.biometricsAvailable {
                if biometricEnrollment != nil {
                    Button(L("重新设置本箱生物识别…")) { model.panel = .biometrics }
                    Button(L("关闭本箱生物识别")) {
                        model.run { core in
                            try await core.disableBiometrics(session)
                            return { biometricEnrollment = nil }
                        }
                    }
                } else {
                    Button(L("启用本箱生物识别…")) { model.panel = .biometrics }
                }
            }
            Button(L("修改主密码…")) { model.panel = .password }.disabled(model.session == nil)
            #if os(macOS)
            Divider()
            if authorizationReset == nil {
                Button(L("本机解锁设置…")) { openTool(.localUnlock) }.disabled(model.session == nil)
            }
            Button(L("本机 SSH、CLI 与 MCP…")) { showingDeveloper = true }.disabled(model.session == nil)
            #endif
            Section(L("备份与恢复")) {
                Button { model.panel = .backup } label: { Label(L("导出当前箱备份…"), systemImage: "square.and.arrow.up") }
                    .disabled(model.session == nil)
                Button { openBackup() } label: { Label(L("从备份恢复…"), systemImage: "arrow.counterclockwise") }
            }
        } label: { Label(L("保险箱操作"), systemImage: "ellipsis.circle").labelStyle(.iconOnly) }
            .help(L("保险箱操作")).disabled(!model.ready || model.busy)
    }

    private var workspace: some View {
        ZStack { navigation }
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                appearanceMenu
            }
        }
        #endif
        .toolbar {
            #if !os(macOS)
            if model.session != nil {
                Button(action: newEntry) { Label(L("新建条目"), systemImage: "plus").labelStyle(.iconOnly) }
                    .help(L("新建条目")).disabled(model.busy)
                Button { securityTool = .command } label: { Label(L("命令面板"), systemImage: "command").labelStyle(.iconOnly) }
                    .help(L("命令面板")).disabled(model.busy)
            }
            #endif
            operationsMenu
            #if !os(macOS)
            Button { model.lock() } label: { Label(L("锁定"), systemImage: "lock").labelStyle(.iconOnly) }
                .help(L("锁定"))
                .keyboardShortcut("l").disabled(model.session == nil && !model.busy)
            #endif
        }
        #if os(macOS)
        .overlay(alignment: .bottom) {
            feedbackBar
                .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                .animation(VaultMotion.snappy(reduceMotion: reduceMotion), value: feedbackVisible)
        }
        #else
        .safeAreaInset(edge: .bottom, spacing: 0) { feedbackBar }
        #endif
    }

    /// Sync failures that need action; dismissing the bar does not clear the persistent state.
    var visibleSyncAlert: VaultSyncState? {
        model.syncState.needsAttention && model.dismissedSyncAlert != model.syncState ? model.syncState : nil
    }

    var feedbackVisible: Bool {
        (model.busy && model.activity != .unlocking) || model.clipboardSeconds > 0 || model.toast != nil || visibleSyncAlert != nil
    }

    /// Bottom inset so the floating bar never permanently covers the last row.
    var feedbackScrollMargin: CGFloat { feedbackVisible ? 64 : 0 }

    private func severityStyle(_ severity: WorkspaceToast.Severity) -> (symbol: String, color: Color) {
        switch severity {
        case .info: ("info.circle.fill", VaultPalette.info)
        case .success: ("checkmark.circle.fill", VaultPalette.success)
        case .warning: ("exclamationmark.triangle.fill", VaultPalette.warning)
        case .error: ("exclamationmark.octagon.fill", VaultPalette.danger)
        }
    }

    private func dismissButton(_ action: @escaping () -> Void) -> some View {
        Button {
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion), action)
        } label: {
            Image(systemName: "xmark").font(.caption.weight(.bold)).foregroundStyle(.secondary)
        }
        .buttonStyle(.borderless)
        .touchTarget()
        .accessibilityLabel(L("关闭提示"))
    }

    @ViewBuilder var feedbackBar: some View {
        if model.busy && model.activity != .unlocking {
            workspaceFeedback {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small).accessibilityHidden(true)
                    if model.readingBackup {
                        Text(L("正在读取加密备份…")).foregroundStyle(.secondary)
                        Button(L("取消")) { model.cancelBackupImport() }.touchTarget()
                    } else if model.activity == .readingDirectory {
                        Text(L("正在打开保险箱目录")).foregroundStyle(.secondary)
                    } else {
                        Text(L("正在处理…")).foregroundStyle(.secondary)
                    }
                }
            }
        } else if model.clipboardSeconds > 0 {
            workspaceFeedback {
                HStack(spacing: 8) {
                    Label(L("已复制，%d 秒后清除", model.clipboardSeconds), systemImage: "checkmark.circle.fill")
                        .foregroundStyle(VaultPalette.success)
                        .monospacedDigit()
                        // A static label keeps VoiceOver from announcing every countdown tick.
                        .accessibilityLabel(L("已复制到剪贴板"))
                    Divider().frame(height: 12)
                    Button(L("立即清除")) { model.clearClipboard() }
                        .buttonStyle(.borderless)
                        .font(.footnote.weight(.medium))
                        .touchTarget()
                }
            }
        } else if let toast = model.toast {
            let style = severityStyle(toast.severity)
            workspaceFeedback {
                HStack(spacing: 8) {
                    Image(systemName: style.symbol).foregroundStyle(style.color).accessibilityHidden(true)
                    Text(toast.text)
                    dismissButton { model.dismissToast(toast.id) }
                }
            }
            .id(toast.id)
        } else if let alert = visibleSyncAlert {
            workspaceFeedback {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.octagon.fill").foregroundStyle(VaultPalette.danger)
                        .accessibilityHidden(true)
                    Text(model.syncStatusText ?? "")
                    if alert == .passwordConflict {
                        Button(L("解决冲突")) { showingCloud = true }
                            .buttonStyle(.borderless).font(.footnote.weight(.medium)).touchTarget()
                    } else if alert == .remoteMissing {
                        Button(L("恢复选项")) { showingCloud = true }
                            .buttonStyle(.borderless).font(.footnote.weight(.medium)).touchTarget()
                    } else if let session = model.session {
                        Button(L("重试")) { Task { await model.synchronize(session) } }
                            .buttonStyle(.borderless).font(.footnote.weight(.medium)).touchTarget()
                            .disabled(model.cloudBusy)
                    }
                    dismissButton { model.dismissedSyncAlert = alert }
                }
            }
        }
    }

    @ViewBuilder private func workspaceFeedback<Feedback: View>(@ViewBuilder _ feedback: () -> Feedback) -> some View {
        #if os(macOS)
        feedback().font(.callout)
            .padding(.horizontal, 14).padding(.vertical, 8)
            .modifier(VaultFloatingSurface(shape: Capsule()))
            .shadow(color: .black.opacity(0.12), radius: 10, y: 4)
            .padding(.horizontal, 16).padding(.bottom, 14)
        #else
        feedback().font(.footnote).padding(8)
        #endif
    }

    var body: some View {
        let currentLanguage = activeLanguage
        let _ = L10n.setOverride(currentLanguage)
        presentedWorkspace
            .environment(\.locale, currentLanguage.locale)
            .environment(\.activeSyncBackend, model.activeSyncBackend)
            .environment(\.appLanguage, currentLanguage)
            .onChange(of: languageRaw) { _, _ in
                L10n.setOverride(activeLanguage)
                model.objectWillChange.send()
            }
            #if os(macOS)
            .preferredColorScheme(preferredAppearance)
            .confirmationDialog(L("移到已删除条目？"), isPresented: Binding(
                get: { deletingEntry != nil },
                set: { if !$0 { deletingEntry = nil } }
            ), presenting: deletingEntry) { revision in
                Button(L("删除条目"), role: .destructive) {
                    guard let session = model.session,
                          model.heads.filter({ $0.item == revision.item }) == [revision] else { return }
                    model.run { store in
                        try await store.save(nil, item: revision.item, parents: [revision.id], session: session)
                        let contents = try await store.contents(session)
                        return { model.show(contents, session: session, afterEdit: true) }
                    }
                }
            } message: { revision in
                Text(L("「%@」可以从已删除条目的版本历史中恢复。", revision.value?.title ?? ""))
            }
            #endif
            .alert(L("操作未完成"), isPresented: showingError) {
                Button(L("好")) { model.error = nil }
            } message: { Text(model.error ?? "") }
    }

    private var showingError: Binding<Bool> {
        Binding {
            model.error != nil && model.panel == nil && (model.selected == nil || model.session != nil || !model.ready)
        } set: { if !$0 { model.error = nil } }
    }

    private var activeWorkspace: some View {
        workspace
        #if os(macOS)
        .focusedSceneValue(\.vaultActions, windowActions)
        #endif
        .task { await model.start() }
        .onReceive(NotificationCenter.default.publisher(for: .zeroVaultCloudChanged)) { notice in
            guard let active = model.session, notice.object as? String == "ZeroVault1-" + active.box.id.uuidString else { return }
            Task { await model.synchronize(active) }
        }
        .task(id: model.session) {
            confirmingAutoFill = false
            pendingAutoFillAlgorithm = nil
            autoFillPassword = ""
            credentialEnvelopeID = nil
            guard let active = model.session else { return }
            let enrolled = try? await model.store?.credentialEnvelopeIdentifier(active)
            guard !Task.isCancelled else { return }
            credentialEnvelopeID = enrolled
            await model.refreshCloudDomain(active)
            while !Task.isCancelled {
                if model.activeSyncServiceReady, !model.busy && model.panel == nil && !showingCloud {
                    await model.synchronize(active)
                }
                do { try await Task.sleep(for: .seconds(60)) } catch { return }
            }
        }
        .task(id: UnlockSelection(box: model.selected?.id, epoch: model.epoch, session: model.session)) {
            unlockGate.checkedBoxID = nil
            allowsSSHPrivateKeyPassword = false
            biometricEnrollment = nil
            authorizationReset = nil
            guard let box = model.selected else { return }
            let enrollment: BiometricEnrollment?
            do {
                enrollment = try await model.store?.biometricEnrollment(box)
            } catch {
                enrollment = nil
                if let session = model.session, session.box == box {
                    let preview = try? await model.store?.localAuthorizationReset(session)
                    guard !Task.isCancelled, model.session == session else { return }
                    authorizationReset = preview
                }
            }
            guard !Task.isCancelled, box.id == model.selected?.id else { return }
            #if os(macOS)
            let status = try? await model.store?.localUnlockStatus(box)
            guard !Task.isCancelled, box.id == model.selected?.id else { return }
            allowsSSHPrivateKeyPassword = status?.allowsSSHPrivateKeyPassword == true
            unlockGate.allowsMacPassword = status?.allowsMacPassword == true
            unlockGate.needsMasterConfirmation = status?.requiresMasterPassword ?? true
            #endif
            biometricEnrollment = enrollment
            unlockGate.checkedBoxID = box.id
        }
        .onChange(of: password) { _, _ in _ = model.recordActivity() }
        .onChange(of: model.epoch) { _, _ in
            libraryColumn = .content
            lockedColumn = .detail
            unlockGate.usingPassword = false
            showingVersions = false
            showingCloud = false
            showingEnvironmentCheck = false
            pendingAutoFillAlgorithm = nil
            securityTool = nil
            nextToolAction = nil
            mfaEditor = nil
            showingDeveloper = false
            backupSelection = nil
            opening = false
            password = ""
            resetFilters()
            searching = false
            revealedLogin = nil
        }
        .onChange(of: model.selected?.id) { _, _ in password = ""; resetFilters(); searching = false; revealedLogin = nil }
        .onChange(of: model.itemID, initial: true) { _, item in
            revealedLogin = nil
            #if os(macOS)
            if let item, model.session != nil, model.heads.contains(where: { $0.item == item && $0.value != nil }) {
                recentItems.removeAll { $0 == item }
                recentItems.insert(item, at: 0)
                if recentItems.count > 20 { recentItems.removeLast() }
            }
            #endif
        }
        .onChange(of: model.cloudDomainEnabled) { _, _ in
            if domainFilter == .local || domainFilter == .cloud { domainFilter = nil }
        }
        #if !os(macOS)
        .onReceive(timer) { _ in model.tick() }
        #endif
        .onChange(of: phase) { _, phase in
            if phase != .active { revealedLogin = nil }
            if phase == .background { model.lock() }
            if phase == .active { model.tick() }
        }
        #if os(macOS)
        .onChange(of: model.epoch) { _, _ in
            recentItems.removeAll()
            deletingEntry = nil
            confirmingAgentStop = false
        }
        .onChange(of: model.sshSetupSession, initial: true) { _, session in
            guard let session else { return }
            model.sshSetupSession = nil
            let present = {
                guard model.session == session, model.panel == nil else { return }
                model.panel = .biometrics
            }
            if showingDeveloper {
                nextToolAction = present
                showingDeveloper = false
            } else { present() }
        }
        .onAppear {
            model.openSSHSetupWindow = { [openWindow] in
                openWindow(id: "vault")
                NSApp.activate(ignoringOtherApps: true)
            }
            if eventMonitor == nil {
                eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .scrollWheel]) { event in
                    guard model.recordActivity() else { return nil }
                    if event.type == .keyDown, event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command {
                        switch event.charactersIgnoringModifiers?.lowercased() {
                        case "l" where model.session != nil || model.busy:
                            model.lock()
                            return nil
                        case "k" where windowActions != nil && model.session != nil:
                            securityTool = .command
                            return nil
                        default: break
                        }
                    }
                    return event
                }
            }
        }
        .onDisappear { if let eventMonitor { NSEvent.removeMonitor(eventMonitor); self.eventMonitor = nil }; model.lock() }
        #else
        .simultaneousGesture(TapGesture().onEnded { _ = model.recordActivity() })
        #endif
        .accessibilityHidden(phase != .active)
        .overlay { if phase != .active { Rectangle().fill(.background).overlay { Label("ZeroVault", systemImage: "lock") } } }
    }

    private var presentingTools: some View {
        activeWorkspace
        .alert(L("登记本箱系统填充"), isPresented: $confirmingAutoFill, presenting: model.session) { session in
            SecureField(L("当前保险箱主密码"), text: $autoFillPassword).vaultPlainTextInput()
            Button(L("取消"), role: .cancel) { autoFillPassword = "" }
            Button(L("登记")) {
                setAutoFill(session, enabled: true, algorithm: autoFillAlgorithm, password: autoFillPassword)
                autoFillPassword = ""
            }.disabled(autoFillPassword.isEmpty)
        } message: { session in
            Text(L("输入「%@」的主密码以登记 %@。", session.box.name, autoFillAlgorithm.displayName))
        }
        .sheet(isPresented: $showingEnvironmentCheck, onDismiss: {
            guard let algorithm = pendingAutoFillAlgorithm else { return }
            pendingAutoFillAlgorithm = nil
            guard model.session != nil else { return }
            beginAutoFillEnrollment(algorithm)
        }) {
            SystemEnvironmentSheet(
                model: model,
                environmentConfigured: autoFillEnvironmentConfigured,
                enrolledAlgorithmID: credentialEnvelopeID,
                availableAlgorithms: autoFillAlgorithms,
                onEnrollAutoFill: { algorithm in
                    pendingAutoFillAlgorithm = algorithm
                    showingEnvironmentCheck = false
                },
                onDisableAutoFill: {
                    guard let session = model.session else { return }
                    setAutoFill(session, enabled: false)
                }
            )
            .modifier(SheetPrivacy())
        }
        .sheet(isPresented: $showingVersions) {
            if let session = model.session, let item = model.itemID {
                VersionHistory(model: model, session: session, item: item) {
                    showSavedItem(item)
                }.modifier(SheetPrivacy())
            }
        }
        .sheet(item: $securityTool, onDismiss: runNextToolAction, content: securityToolSheet)
        #if os(macOS)
        .onChange(of: sharingPanel.pending?.id, initial: true) { _, pending in
            guard pending != nil else { return }
            if model.session != nil { model.showingSharedVaults = true }
            else { model.notify(L("请解锁个人箱以接受共享邀请。"), severity: .info) }
        }
        .onChange(of: model.session) { _, session in
            if session != nil, sharingPanel.pending != nil { model.showingSharedVaults = true }
        }
        .sheet(isPresented: $model.showingSharedVaults) {
            if model.session != nil {
                SharedVaultViews(model: model, shared: model.sharedVaults).modifier(SheetPrivacy())
            }
        }
        .sheet(isPresented: $showingDeveloper, onDismiss: runNextToolAction) { DeveloperSettings(model: model).modifier(SheetPrivacy()) }
        #endif
        .sheet(isPresented: $showingCloud, onDismiss: runNextToolAction) {
            VaultSyncSettings(model: model, exportBackup: {
                nextToolAction = { model.panel = .backup }
                showingCloud = false
            }, restoreCopy: {
                nextToolAction = { openBackup(independent: true) }
                showingCloud = false
            }).modifier(SheetPrivacy())
        }
        .sheet(isPresented: $showingCloudAccounts) { CloudAccounts(model: model).modifier(SheetPrivacy()) }
        .sheet(isPresented: $showingCloudImport) { CloudVaultImport(model: model).modifier(SheetPrivacy()) }
        #if DEBUG && os(macOS)
        .sheet(isPresented: $cloudKitShareProbe.presented) {
            CloudKitShareProbeView(probe: cloudKitShareProbe, model: model).modifier(SheetPrivacy())
        }
        #endif
    }

    @ViewBuilder private func securityToolSheet(_ tool: SecurityTool) -> some View {
        switch tool {
        case .repairLocalAuthorization:
            if let session = model.session, let preview = authorizationReset {
                LocalAuthorizationRepairView(model: model, session: session, preview: preview) {
                    authorizationReset = nil
                    biometricEnrollment = nil
                    allowsSSHPrivateKeyPassword = false
                    securityTool = nil
                    model.notify(L("本机授权已重置。可在保险箱操作中重新启用。"), severity: .success)
                }.modifier(SheetPrivacy())
            }
        case .audit:
            passwordReview(embedded: false).modifier(SheetPrivacy())
        case .generator:
            VaultSecretGenerator(model: model).modifier(SheetPrivacy())
        #if os(macOS)
        case .localUnlock:
            if let session = model.session {
                MacUnlockSettings(model: model, session: session) { allowsSSHPrivateKeyPassword = $0 }.modifier(SheetPrivacy())
            }
        #endif
        case .command:
            VaultCommandPalette(commands: [
                .init(title: L("新建条目"), symbol: "plus", keywords: L("new 钱包 wallet SSH"), shortcut: "⌘N", tint: VaultPalette.accent) { nextToolAction = newEntry },
                .init(title: L("密码与密钥生成器"), symbol: "wand.and.stars", keywords: "generate password token", tint: VaultPalette.steel) {
                    nextToolAction = { openTool(.generator) }
                },
                .init(title: L("安全健康度"), symbol: "checkmark.shield", keywords: "audit mfa", tint: VaultPalette.teal) {
                    nextToolAction = { openTool(.audit) }
                },
                .init(title: L("立即锁定保险箱"), symbol: "lock", keywords: "lock", shortcut: "⌘L", tint: VaultPalette.brass) { model.lock() }
            ], entries: model.heads, verifiedWalletAddresses: model.verifiedWalletAddresses) { item in nextToolAction = { openItem(item) } }.modifier(SheetPrivacy())
        }
    }

    func passwordReview(embedded: Bool) -> some View {
        PasswordReview(model: model, embedded: embedded, repairPassword: { revision in
            runAuditAction(embedded: embedded) {
                guard let group = model.groups.first(where: { $0.versions.contains(where: { $0.id == revision }) }),
                      let row = group.versions.first(where: { $0.id == revision }) else { return }
                openItem(group.item)
                if group.versions.count == 1 { edit(row, among: group.versions) }
            }
        }, addMFA: { revision in
            runAuditAction(embedded: embedded) {
                guard let row = PasswordAudit.loginsWithoutSavedMFA(model.heads).first(where: { $0.id == revision }),
                      let entry = row.value, let account = PasswordAudit.mfaAccount(for: entry) else { return }
                let context = MFAEditorContext(item: UUID(), title: entry.title, domain: account.domain, username: account.username)
                #if os(macOS)
                workspaceTool = nil
                #endif
                mfaEditor = context
                model.panel = .edit(context.item, [])
            }
        })
    }

    private func runAuditAction(embedded: Bool, _ action: @escaping () -> Void) {
        if embedded { action() }
        else { nextToolAction = action }
    }

    private var presentedWorkspace: some View {
        presentingTools
        .sheet(item: $model.panel, onDismiss: {
            mfaEditor = nil
            if model.document != nil { model.exporting = true }
            Task { await model.store?.cancelRestore() }
        }) { panel in
            VaultForm(panel: panel, model: model, biometricEnrollment: $biometricEnrollment, suggestedTag: {
                if case .named(let name) = tagGroup { return name }
                return nil
            }(), mfaContext: mfaEditor, onSave: showSavedItem)
        }
        .fileImporter(isPresented: $opening, allowedContentTypes: [.vaultBackup, .data]) { result in
            let selection = backupSelection
            backupSelection = nil
            guard let selection, selection.epoch == model.epoch else { return }
            do {
                let url = try result.get()
                model.importBackup(at: url, independent: selection.independent)
            } catch { if (error as NSError).code != NSUserCancelledError { model.error = L(error) } }
        }
        .fileExporter(isPresented: $model.exporting, document: model.document, contentTypes: [.vaultBackup],
                      defaultFilename: model.document?.filename) { [id = model.document?.id] result in
            model.finishBackupExport(id, result: result)
        } onCancellation: { [id = model.document?.id] in
            model.finishBackupExport(id)
        }
    }

    private func runNextToolAction() {
        let action = nextToolAction
        nextToolAction = nil
        guard model.session != nil else { return }
        action?()
    }

    func openBackup(independent: Bool = false) {
        backupSelection = (model.epoch, independent)
        opening = true
    }

    func unlock() {
        guard !password.isEmpty else { return }
        model.unlock(password: password)
        password = ""
    }
}

private extension View {
    /// Keeps iOS feedback-bar controls at the 44×44pt minimum touch size.
    @ViewBuilder func touchTarget() -> some View {
        #if os(macOS)
        self
        #else
        frame(minWidth: 44, minHeight: 44)
        #endif
    }
}
