import SwiftUI
import AuthenticationServices
import Combine
import CryptoKit
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

struct BackupSelection {
    let id = UUID()
    let epoch: UUID
    let independent: Bool
    var presented = true

    // SwiftUI dismisses the picker before reporting its result.
    static func consume(_ id: UUID?, pending: inout Self?, epoch: UUID) -> Self? {
        guard let selection = pending, selection.id == id else { return nil }
        pending = nil
        return selection.epoch == epoch ? selection : nil
    }
}

enum SecurityTool: String, Identifiable {
    case command, generator, audit, repairLocalAuthorization
    #if os(macOS)
    case localUnlock, vaultSettings, manageVault, renameVault, removeVault
    #endif
    var id: String { rawValue }
}

#if os(macOS)
enum DesktopDestination: Equatable {
    case vault, access(AccessTarget?), activity, audit, generator

    var isAccess: Bool {
        if case .access = self { return true }
        return false
    }
}

/// Sidebar destinations share the vault's main activity list. Links push a scoped page.
/// Keep only navigation values, never an authorization snapshot or a pending decision.
struct DesktopNavigation {
    struct Page {
        let destination: DesktopDestination
        var activity = ActivityNavigation()
        let access = AccessNavigation()
        var cleared = false
    }

    var current: Page
    private var parents: [Page] = []

    init(_ destination: DesktopDestination = .vault) {
        current = Page(destination: destination)
    }

    mutating func select(_ destination: DesktopDestination, source: ActivitySource? = nil) {
        let main = parents.first ?? current
        parents.removeAll()
        current = Page(destination: destination, activity: main.activity)
        if let source { current.activity = ActivityNavigation(source: source) }
    }

    mutating func openAccess(_ target: AccessTarget) {
        parents.append(current)
        current = Page(destination: .access(target))
    }

    mutating func openConnection(_ id: UUID, from grant: UUID) {
        openAccess(.connection(id))
        current.access.origin = .grant(grant, connection: id)
        current.access.returningTo = .connection(id)
    }

    mutating func openActivity(_ scope: ActivityScope) {
        parents.append(current)
        current = Page(destination: .activity, activity: ActivityNavigation(scope: scope))
    }

    mutating func back() {
        guard let previous = parents.popLast() else { return }
        if previous.destination.isAccess {
            if case .request(let link) = current.activity.scope {
                previous.access.returningRequest = link
            } else {
                previous.access.returningTo = current.access.origin ?? current.activity.scope
            }
        }
        current = previous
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
    init(model: VaultWorkspace, initialDestination: DesktopDestination = .vault, appearanceStore: UserDefaults? = nil, languageStore: UserDefaults? = nil,
         autoFillEnvironmentConfigured: Bool = ProviderStore.isEnvironmentConfigured,
         autoFillAlgorithms: [DeviceEnvelopeAlgorithm] = DeviceEnvelopeAlgorithm.allCases.filter(\.canAttemptEnrollment)) {
        self.model = model
        _desktopNavigation = State(initialValue: DesktopNavigation(initialDestination))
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
    @State var credentialNeedsReenrollment = false
    @State var confirmingAutoFill = false
    #if DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
    @State private var confirmingRollback = false
    #endif
    @State var showingEnvironmentCheck = false
    @State var pendingAutoFillAlgorithm: DeviceEnvelopeAlgorithm?
    @State var autoFillAlgorithm = DeviceEnvelopeAlgorithm.p256
    @State var autoFillPassword = ""
    @State var securityTool: SecurityTool?
    @State var nextToolAction: (() -> Void)?
    @State var domainFilter: AssetDomainBadge.Domain?
    @State var showingCloud = false
    #if !os(macOS)
    @State var showingCloudAccounts = false
    #endif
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
    @State private var backupSelection: BackupSelection?
    @State var revealedCredential: CredentialReveal?
    @State var query = ""
    @State var searching = false
    @State var favoritesOnly = false
    @State var conflictsOnly = false
    @State var deletedOnly = false
    @State var collection: LibraryCollection?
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
    @State var desktopNavigation: DesktopNavigation
    var destination: DesktopDestination { desktopNavigation.current.destination }

    @AppStorage("workspaceAppearance") var appearance = "system"
    @State var recents = LibraryRecents()
    @State var listItemID: UUID?
    @State var deletingEntry: EntryActionTarget?
    enum LibraryFocus { case search, entries }
    @FocusState var libraryFocus: LibraryFocus?
    var entrySearchFocused: Bool { libraryFocus == .search }
    #endif
    #if !os(macOS)
    private let timer = Timer.publish(every: 5, on: .main, in: .common).autoconnect()
    #endif

    var visibleGroups: [(item: UUID, versions: [Revision])] {
        if !hasActiveFilters { return model.groups }
        let query = self.query.trimmingCharacters(in: .whitespacesAndNewlines)
        let groups = model.allGroups.compactMap { group -> (item: UUID, versions: [Revision])? in
            let deleted = group.versions.isDeletedItem
            if deletedOnly {
                guard deleted, query.isEmpty || model.deletedTitles[group.item]?.localizedCaseInsensitiveContains(query) == true else { return nil }
                return group
            }
            guard !deleted, !conflictsOnly || group.versions.count > 1 else { return nil }
            let versions = Self.matchingVersions(group.versions) { revision, entry in
                if let collection, !collection.contains(entry) { return false }
                return tagGroup.includes(entry) && (domainFilter == nil || domain(for: entry) == domainFilter) && (!favoritesOnly || entry.isFavorite) &&
                    entry.matchesLibrarySearch(query, verifiedAddresses: model.verifiedWalletAddresses[revision.id])
            }
            guard let versions else { return nil }
            return (group.item, versions)
        }
        #if os(macOS)
        if recents.isBrowsing && !deletedOnly {
            let byID = Dictionary(uniqueKeysWithValues: groups.map { ($0.item, $0) })
            return recents.ids.compactMap { byID[$0] }
        }
        #endif
        return groups
    }
    func resetFilters() {
        query = ""; collection = nil; favoritesOnly = false; conflictsOnly = false; deletedOnly = false; tagGroup = .all
        domainFilter = nil
        #if os(macOS)
        desktopNavigation.select(.vault)
        recents.isBrowsing = false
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

    func showSavedItem(_ item: UUID) {
        if !visibleGroups.contains(where: { $0.item == item }) {
            resetFilters()
            deletedOnly = !model.groups.contains { $0.item == item }
        }
        model.itemID = item
        libraryColumn = .detail
    }

    func newEntry() {
        guard model.canModifyEntries else { return }
        #if os(macOS)
        desktopNavigation.select(.vault)
        #endif
        model.panel = .edit(UUID(), [])
    }

    func findEntries() {
        #if os(macOS)
        desktopNavigation.select(.vault)
        libraryColumn = .content
        libraryFocus = .search
        #else
        searching = true
        #endif
    }

    func openTool(_ tool: SecurityTool) {
        #if os(macOS)
        if tool == .audit || tool == .generator {
            desktopNavigation.select(tool == .audit ? .audit : .generator)
            return
        }
        #endif
        securityTool = tool
    }

    func domainButton(_ domain: AssetDomainBadge.Domain) -> some View {
        let count = model.groups.count { group in
            group.versions.contains { $0.value.map { self.domain(for: $0) == domain } == true }
        }
        #if os(macOS)
        let selected = destination == .vault && !deletedOnly && domainFilter == domain
        #else
        let selected = !deletedOnly && domainFilter == domain
        #endif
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
                        Text(model.vaultSyncPresentation.title).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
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
        guard model.ready, !model.busy, model.panel == nil, !model.exporting, backupSelection == nil,
              model.historyTarget == nil, !showingCloud, model.servicePage == nil, !showingCloudImport,
              securityTool == nil, !showingEnvironmentCheck, !confirmingAutoFill,
              !model.showingSharedVaults else { return nil }
        return VaultWindowActions(model: model, search: findEntries, restore: { openBackup() },
                                  create: newEntry, command: { securityTool = .command })
    }
    #endif

    #if os(macOS)
    var preferredAppearance: ColorScheme? {
        appearance == "system" ? nil : (appearance == "dark" ? .dark : .light)
    }

    var appearancePicker: some View {
        Picker(L("外观"), selection: $appearance) {
            Text(L("跟随系统")).tag("system")
            Text(L("浅色")).tag("light")
            Text(L("深色")).tag("dark")
        }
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
                guard model.session == session else { return }
                credentialEnvelopeID = enabled ? algorithm?.rawValue : nil
                credentialNeedsReenrollment = false
                model.recordAutoFillChange(published: updated)
                if !updated { model.notify(L("本箱设置已保存，系统填充建议将在下次解锁时重试更新。"), severity: .warning) }
            }
        }
    }

    var languagePicker: some View {
        Picker(L("语言"), selection: $languageRaw) {
            ForEach(AppLanguage.allCases) { choice in
                Text(choice.menuTitle).tag(choice.rawValue)
            }
        }
    }

    var languageMenu: some View {
        Menu(L("语言")) { languagePicker.pickerStyle(.inline).labelsHidden() }
    }

    #if os(macOS)
    @ViewBuilder func operationsMenu(needsRepair: Bool, enrolled: Bool) -> some View {
        let _ = L10n.setOverride(activeLanguage)
        if let box = model.selected {
            let origin = model.unlockSelection
            let name = box.name.count > 32 ? String(box.name.prefix(16)) + "…" + String(box.name.suffix(12)) : box.name
            Menu {
                Label(name, systemImage: origin.session == nil ? "lock" : "lock.open")
                    .accessibilityLabel(origin.session == nil ? L("%@，已锁定", box.name) : L("%@，已解锁", box.name))
                if let session = origin.session, session.box == box {
                    Group {
                        Button {
                            guard model.acceptsVaultAction(origin) else { return }
                            openTool(.vaultSettings)
                        } label: { Label(L("保险箱设置…"), systemImage: needsRepair ? "exclamationmark.triangle" : "gearshape") }
                        Button {
                            guard model.acceptsVaultAction(origin) else { return }
                            openTool(.audit)
                        } label: { Label(L("安全检查…"), systemImage: "checkmark.shield") }
                        Divider()
                        Button {
                            guard model.acceptsVaultAction(origin) else { return }
                            showingCloud = true
                        } label: { Label(L("当前箱同步…"), systemImage: "arrow.triangle.2.circlepath") }
                        Button {
                            guard model.acceptsVaultAction(origin) else { return }
                            model.panel = .backup
                        } label: { Label(L("导出加密备份…"), systemImage: "square.and.arrow.up") }
                    }.disabled(!model.canOpenServices)
                    Divider()
                    Button {
                        guard model.unlockSelection == origin else { return }
                        model.lockCurrent()
                    } label: { Label(L("锁定「%@」", String(name)), systemImage: "lock") }
                } else {
                    Button(L("解锁「%@」…", String(name))) {
                        guard model.unlockSelection == origin, model.canOpenServices else { return }
                        if unlockGate.page(for: box.id, deviceEnabled: deviceEnabled) == .shortcut {
                            model.unlockDevice(origin, gate: unlockGate) { unlockGate = $0 }
                        } else { passwordFocused = true }
                    }.disabled(!model.canOpenServices)
                }
            } label: { Label(L("保险箱操作"), systemImage: "ellipsis.circle").labelStyle(.iconOnly) }
            .help(L("管理保险箱「%@」", box.name))
        }
    }

    var lockAllButton: some View {
        let count = model.unlockedSessions.count
        let title = count == 0 && model.canLockAll ? L("取消全部解锁") : L("锁定全部")
        return Button(action: model.lock) {
            ViewThatFits(in: .horizontal) {
                Label(title + " " + String(count), systemImage: "lock").labelStyle(.titleAndIcon).fixedSize()
                HStack(spacing: 3) { Image(systemName: "lock"); Text(String(count)) }
            }
        }
        .help(count == 0 ? title : L("锁定全部（%d 个保险箱）", count))
        .disabled(!model.canLockAll)
    }

    private func vaultSettings(_ session: Session) -> some View {
        func proceed(_ action: @escaping () -> Void) {
            guard model.session == session, !session.isExpired else { return }
            nextToolAction = {
                guard model.session == session, !session.isExpired else { return }
                action()
            }
            securityTool = nil
        }
        let minutes = Binding(get: { model.autoLockMinutes }, set: {
            if model.session == session, !session.isExpired { model.autoLockMinutes = $0 }
        })
        return VaultSettingsSheet(box: session.box, minutes: minutes, busy: model.busy,
                                  needsRepair: authorizationReset != nil, enrollment: biometricEnrollment,
                                  localAuthAvailable: VaultStore.localAuthenticationAvailable,
                                  autoFillConfigured: autoFillEnvironmentConfigured,
                                  enrolledAlgorithmID: credentialEnvelopeID,
                                  autoFillNeedsReenrollment: credentialNeedsReenrollment,
                                  algorithms: model.hasDamagedRevisions ? [] : autoFillAlgorithms,
                                  autoFillIssue: model.autoFillIssue) { action in
            switch action {
            case .rename: proceed { openTool(.renameVault) }
            case .remove: proceed { openTool(.removeVault) }
            case .password: proceed { model.panel = .password }
            case .localUnlock: proceed { openTool(.localUnlock) }
            case .repair: proceed { openTool(.repairLocalAuthorization) }
            case .enroll: proceed { model.panel = .biometrics }
            case .diagnostics: proceed { showingEnvironmentCheck = true }
            case .register(let algorithm): proceed { beginAutoFillEnrollment(algorithm) }
            case .unregister:
                guard model.session == session, !session.isExpired, !model.busy else { return }
                setAutoFill(session, enabled: false)
            case .disable:
                guard model.session == session, !session.isExpired, !model.busy else { return }
                model.run { core in
                    try await core.disableBiometrics(session)
                    return { if model.session == session { biometricEnrollment = nil } }
                }
            case .done: securityTool = nil
            }
        }.id(session)
    }
    #else
    func operationsMenu(needsRepair: Bool, enrolled: Bool) -> some View {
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
            #if os(macOS)
            Button(L("云账号…")) { model.openService(.cloud) }.disabled(!model.canOpenServices)
            #else
            Button(L("云账号…")) { showingCloudAccounts = true }.disabled(!model.ready)
            #endif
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
            if model.session != nil, needsRepair {
                Button(L("修复本机解锁设置…")) { openTool(.repairLocalAuthorization) }
            } else if let session = model.session, VaultStore.localAuthenticationAvailable {
                if enrolled {
                    #if os(macOS)
                    Button(L("重新设置本箱本机验证…")) { model.panel = .biometrics }
                    Button(L("关闭本箱本机验证")) {
                        model.run { core in
                            try await core.disableBiometrics(session)
                            return { biometricEnrollment = nil }
                        }
                    }
                    #else
                    Button(L("重新设置本箱生物识别…")) { model.panel = .biometrics }
                    Button(L("关闭本箱生物识别")) {
                        model.run { core in
                            try await core.disableBiometrics(session)
                            return { biometricEnrollment = nil }
                        }
                    }
                    #endif
                } else {
                    #if os(macOS)
                    Button(L("启用本箱本机验证…")) { model.panel = .biometrics }
                    #else
                    Button(L("启用本箱生物识别…")) { model.panel = .biometrics }
                    #endif
                }
            }
            Button(L("修改主密码…")) { model.panel = .password }.disabled(model.session == nil)
            #if os(macOS)
            Divider()
            if !needsRepair {
                Button(L("本机解锁设置…")) { openTool(.localUnlock) }.disabled(model.session == nil)
            }
            Button(L("访问管理")) { desktopNavigation.select(.access(nil)) }.disabled(model.session == nil)
            Button(L("活动记录")) { desktopNavigation.select(.activity) }.disabled(model.session == nil)
            #endif
            Section(L("备份与恢复")) {
                Button { model.panel = .backup } label: { Label(L("导出当前箱备份…"), systemImage: "square.and.arrow.up") }
                    .disabled(model.session == nil)
                Button { openBackup() } label: { Label(L("从备份恢复…"), systemImage: "arrow.counterclockwise") }
            }
        } label: { Label(L("保险箱操作"), systemImage: "ellipsis.circle").labelStyle(.iconOnly) }
            .help(L("保险箱操作")).disabled(!model.ready || model.busy)
    }

    #endif

    private var workspace: some View {
        ZStack { navigation }
        .toolbar {
            #if os(macOS)
            lockAllButton
            #else
            if model.session != nil {
                Button(action: newEntry) { Label(L("新建条目"), systemImage: "plus").labelStyle(.iconOnly) }
                    .help(L("新建条目")).disabled(!model.canModifyEntries)
                Button { securityTool = .command } label: { Label(L("命令面板"), systemImage: "command").labelStyle(.iconOnly) }
                    .help(L("命令面板")).disabled(model.busy)
            }
            #endif
            operationsMenu(needsRepair: authorizationReset != nil, enrolled: biometricEnrollment != nil)
            #if !os(macOS)
            Button { model.lockCurrent() } label: { Label(L("锁定"), systemImage: "lock").labelStyle(.iconOnly) }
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
                    if alert.passwordReview != nil && !model.hasDamagedRevisions {
                        Button(L("解决冲突")) { showingCloud = true }
                            .buttonStyle(.borderless).font(.footnote.weight(.medium)).touchTarget()
                    } else if model.hasDamagedRevisions || alert == .remoteMissing || alert.formatIssue != nil {
                        Button(L("恢复选项")) { showingCloud = true }
                            .buttonStyle(.borderless).font(.footnote.weight(.medium)).touchTarget()
                    } else {
                        Button(L("查看同步详情")) { showingCloud = true }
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
            ), presenting: deletingEntry) { target in
                Button(L("删除条目"), role: .destructive) { model.deleteEntry(target) }
            } message: { target in
                Text(L("「%@」可以从已删除条目的版本历史中恢复。", target.title))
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
        .task {
            model.monitorSyncConnectivity()
            if model.ready { await model.refreshICloudAccount() }
            else { await model.start() }
        }
        .onReceive(NotificationCenter.default.publisher(for: .zeroVaultCloudChanged)) { notice in
            let zone = notice.object as? String
            Task { await model.receiveCloudChange(zone: zone) }
        }
        .task {
            while !Task.isCancelled {
                model.checkCloudUpdates(dueOnly: true)
                do { try await Task.sleep(for: .seconds(15)) } catch { return }
            }
        }
        .task(id: model.session) {
            confirmingAutoFill = false
            pendingAutoFillAlgorithm = nil
            autoFillPassword = ""
            credentialEnvelopeID = nil
            credentialNeedsReenrollment = false
            guard let active = model.session else { return }
            let enrolled = try? await model.store?.credentialEnvelopeIdentifier(active)
            let needsReenrollment = (try? await model.store?.credentialEnvelopeNeedsDeviceReauthorization(active)) ?? false
            guard !Task.isCancelled else { return }
            credentialEnvelopeID = enrolled
            credentialNeedsReenrollment = needsReenrollment
            await model.refreshCloudDomain(active)
            await model.synchronize(active, queueIfBusy: true)
        }
        .task(id: model.unlockSelection) {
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
        .onChange(of: model.unlockSelection) { old, current in
            // SwiftUI can deliver selection, epoch and session together. Route after clearing the old box.
            defer {
                #if os(macOS)
                if current.session != old.session, let session = current.session,
                   let page = model.activityDestination(for: session) { desktopNavigation = page }
                #endif
            }
            guard old.epoch != current.epoch else {
                if old.box != current.box { password = ""; resetFilters(); searching = false }
                return
            }
            #if os(macOS)
            desktopNavigation = DesktopNavigation()
            #endif
            libraryColumn = .content
            lockedColumn = .detail
            unlockGate.usingPassword = false
            showingCloud = false
            showingEnvironmentCheck = false
            pendingAutoFillAlgorithm = nil
            securityTool = nil
            nextToolAction = nil
            #if os(macOS)
            if model.servicePage == .agent { model.servicePage = nil }
            #endif
            backupSelection = nil
            password = ""
            resetFilters()
            searching = false
        }
        .onChange(of: model.detailID) { revealedCredential = nil }
        .onRevealExpiry(revealedCredential?.window) { if revealedCredential?.window == $0 { revealedCredential = nil } }
        .onChange(of: model.itemID, initial: true) { _, item in
            #if os(macOS)
            if let item, model.session != nil, model.heads.contains(where: { $0.item == item && $0.value != nil }) {
                recents.record(item)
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
            if phase != .active { revealedCredential = nil }
            if phase == .background { model.lock() }
            if phase == .active { model.tick() }
        }
        #if os(macOS)
        .onChange(of: model.epoch) { _, _ in
            listItemID = nil
            libraryFocus = nil
            recents = LibraryRecents()
            deletingEntry = nil
        }
        .onChange(of: model.sshSetupSession, initial: true) { _, session in
            guard let session else { return }
            model.sshSetupSession = nil
            let present = {
                guard model.session == session, model.panel == nil else { return }
                model.panel = .biometrics
            }
            if model.servicePage == .agent {
                nextToolAction = present
                model.servicePage = nil
            } else { present() }
        }
        .onAppear {
            model.openSSHSetupWindow = { [openWindow] in
                openWindow(id: "vault")
                NSApp.activate(ignoringOtherApps: true)
            }
            if eventMonitor == nil {
                eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .scrollWheel]) { event in
                    if event.type == .keyDown, event.charactersIgnoringModifiers?.lowercased() == "l",
                       event.modifierFlags.intersection(.deviceIndependentFlagsMask) == [.command, .option] {
                        model.lock()
                        return nil
                    }
                    if event.window is ApprovalPanel { return event }
                    guard model.recordActivity() else { return nil }
                    if event.type == .keyDown, event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command {
                        switch event.charactersIgnoringModifiers?.lowercased() {
                        case "l" where model.session != nil || model.busy:
                            model.lockCurrent()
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
        .onDisappear { if let eventMonitor { NSEvent.removeMonitor(eventMonitor); self.eventMonitor = nil }; model.mainWindowClosed() }
        #else
        .simultaneousGesture(TapGesture().onEnded { _ = model.recordActivity() })
        #endif
        .modifier(SheetPrivacy())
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
                autoFillNeedsReenrollment: credentialNeedsReenrollment,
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
        .sheet(item: $model.historyTarget) { target in
            VersionHistory(model: model, target: target) {
                showSavedItem(target.item)
            }.modifier(SheetPrivacy())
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
        .sheet(item: $model.servicePage, onDismiss: runNextToolAction) { page in
            serviceSheet(page).modifier(SheetPrivacy())
        }
        #endif
        .sheet(isPresented: $showingCloud, onDismiss: runNextToolAction) {
            #if os(macOS)
            cloudSheet(.vault).modifier(SheetPrivacy())
            #else
            VaultSyncSettings(model: model, exportBackup: {
                nextToolAction = { model.panel = .backup }
                showingCloud = false
            }, restoreCopy: {
                nextToolAction = { openBackup(independent: true) }
                showingCloud = false
            }).modifier(SheetPrivacy())
            #endif
        }
        #if !os(macOS)
        .sheet(isPresented: $showingCloudAccounts) { CloudAccounts(model: model).modifier(SheetPrivacy()) }
        #endif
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
        case .manageVault:
            if let session = model.session {
                VaultManagementSheet(model: model, session: session) { action in
                    nextToolAction = {
                        guard model.session == session, !session.isExpired else { return }
                        switch action {
                        case .rename: openTool(.renameVault)
                        case .remove: openTool(.removeVault)
                        case .backup: model.panel = .backup
                        case .sync: showingCloud = true
                        case .settings: openTool(.vaultSettings)
                        }
                    }
                    securityTool = nil
                }.id(session).modifier(SheetPrivacy())
            }
        case .renameVault, .removeVault:
            if let session = model.session {
                LocalVaultChangeSheet(model: model, session: session, removing: tool == .removeVault)
                    .id(session).modifier(SheetPrivacy())
            }
        case .vaultSettings:
            if let session = model.session { vaultSettings(session).modifier(SheetPrivacy()) }
        case .localUnlock:
            if let session = model.session {
                MacUnlockSettings(model: model, session: session) { allowsSSHPrivateKeyPassword = $0 }.modifier(SheetPrivacy())
            }
        #endif
        case .command:
            if let session = model.session {
                VaultCommandPalette(model: model, session: session) { choice in
                    let action: () -> Void
                    switch choice.action {
                    case .lock: if choice.isCurrent(in: model) { model.lockCurrent() }; return
                    #if os(macOS)
                    case .vaultSettings: action = { openTool(.vaultSettings) }
                    case .vault: action = { desktopNavigation.select(.vault) }
                    case .access: action = { desktopNavigation.select(.access(nil)) }
                    case .activity: action = { desktopNavigation.select(.activity) }
                    #endif
                    case .create: action = newEntry
                    case .generator: action = { openTool(.generator) }
                    case .audit: action = { openTool(.audit) }
                    case .entry(let id): action = { openItem(id) }
                    }
                    nextToolAction = {
                        guard choice.isCurrent(in: model) else { return }
                        action()
                    }
                }.modifier(SheetPrivacy())
            }
        }
    }

    func passwordReview(embedded: Bool) -> some View {
        let origin = model.session
        return PasswordReview(model: model, embedded: embedded, repairPassword: { revision in
            runAuditAction(embedded: embedded) {
                guard let origin, origin == model.session, model.recordActivity(),
                      let group = model.groups.first(where: { $0.versions.contains(where: { $0.id == revision }) }),
                      let row = group.versions.first(where: { $0.id == revision }) else { return }
                openItem(group.item)
                if group.versions.count == 1 { model.editEntry(EntryActionTarget(row, session: origin)) }
            }
        }, addMFA: { revision in
            runAuditAction(embedded: embedded) {
                guard let origin, origin == model.session, model.canModifyEntries, model.recordActivity(),
                      let group = model.groups.first(where: { $0.versions.contains(where: { $0.id == revision }) }),
                      let row = group.versions.first(where: { $0.id == revision }) else { return }
                openItem(group.item)
                if group.versions.count == 1 { model.editEntry(EntryActionTarget(row, session: origin)) }
            }
        })
    }

    private func runAuditAction(embedded: Bool, _ action: @escaping () -> Void) {
        if embedded { action() }
        else { nextToolAction = action }
    }

    private var presentedWorkspace: some View {
        let selectionID = backupSelection?.id
        let opening = Binding(
            get: { backupSelection?.id == selectionID && backupSelection?.presented == true },
            set: { if backupSelection?.id == selectionID { backupSelection?.presented = $0 } }
        )
        return presentingTools
        .sheet(item: $model.presentation, onDismiss: {
            if model.document != nil { model.exporting = true }
        }) { presentation in
            VaultForm(presentation: presentation, model: model, biometricEnrollment: $biometricEnrollment, suggestedTag: {
                if case .named(let name) = tagGroup { return name }
                return nil
            }(), onSave: showSavedItem)
        }
        .fileImporter(isPresented: opening, allowedContentTypes: [.vaultBackup, .data],
                      allowsMultipleSelection: false) { result in
            guard let selection = BackupSelection.consume(selectionID, pending: &backupSelection, epoch: model.epoch),
                  model.panel == nil else { return }
            do {
                guard let url = try result.get().first else { return }
                model.importBackup(at: url, independent: selection.independent)
            } catch { if (error as NSError).code != NSUserCancelledError { model.error = L(error) } }
        } onCancellation: {
            _ = BackupSelection.consume(selectionID, pending: &backupSelection, epoch: model.epoch)
        }
        .fileExporter(isPresented: model.backupExportPresented, document: model.document, contentTypes: [.vaultBackup],
                      defaultFilename: model.document?.filename) { [id = model.document?.id] result in
            model.finishBackupExport(id, result: result)
        } onCancellation: { [id = model.document?.id] in
            model.finishBackupExport(id)
        }
    }

    #if os(macOS)
    @ViewBuilder var generalSettings: some View {
        let _ = L10n.setOverride(activeLanguage)
        HStack(spacing: 10) {
            Image(systemName: "globe").frame(width: 20)
            Text(L("语言"))
            Spacer()
            languagePicker.labelsHidden()
        }
        Divider()
        HStack(spacing: 10) {
            Image(systemName: "circle.lefthalf.filled").frame(width: 20)
            Text(L("外观"))
            Spacer()
            appearancePicker.labelsHidden()
        }
    }

    @ViewBuilder var settingsActions: some View {
        Button(L("系统环境检测…")) { model.openService(.support) }
        #if DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
        if model.multiVaultTesting {
            Button(L("停用多箱测试…"), role: .destructive) { confirmingRollback = true }
        }
        #endif
        if model.keepsVaultsUnlocked {
            Button(L("切换时锁定原箱…")) {
                model.servicePage = nil
                model.requestSingleMode()
            }
        }
    }

    private func settingsLink(_ page: VaultWorkspace.ServicePage, _ title: String,
                              _ status: String, _ symbol: String) -> some View {
        Button { model.openService(page) } label: {
            HStack(spacing: 10) {
                Image(systemName: symbol).foregroundStyle(Color.accentColor).frame(width: 20)
                Text(title)
                Spacer()
                Text(status).foregroundStyle(.secondary)
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
            }
            .padding(10).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func cloudSheet(_ page: CloudSyncSheet.Page) -> some View {
        func proceed(_ action: @escaping () -> Void) {
            guard let session = model.session, !session.isExpired else { return }
            nextToolAction = {
                guard model.session == session, !session.isExpired else { return }
                action()
            }
            if page == .accounts { model.servicePage = nil } else { showingCloud = false }
        }
        return CloudSyncSheet(model: model, page: page, exportBackup: {
            proceed { model.panel = .backup }
        }, restoreCopy: {
            proceed { openBackup(independent: true) }
        })
    }

    @ViewBuilder private func serviceSheet(_ page: VaultWorkspace.ServicePage) -> some View {
        switch page {
        case .agent:
            DeveloperSettings(model: model) {
                nextToolAction = { desktopNavigation.select(.activity, source: .ssh) }
                model.servicePage = nil
            }
        case .cloud:
            cloudSheet(.accounts)
        case .support:
            SystemEnvironmentSheet(model: model, environmentConfigured: autoFillEnvironmentConfigured,
                enrolledAlgorithmID: credentialEnvelopeID, autoFillNeedsReenrollment: credentialNeedsReenrollment,
                availableAlgorithms: autoFillAlgorithms,
                onEnrollAutoFill: { _ in }, onDisableAutoFill: {}, diagnosticsOnly: true)
        case .settings:
            VStack(alignment: .leading, spacing: 16) {
                Text(L("设置")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                GroupBox {
                    VStack(spacing: 10) { generalSettings }
                        .pickerStyle(.menu)
                        .padding(10)
                }
                GroupBox {
                    VStack(spacing: 0) {
                        settingsLink(.agent, L("本机代理"), model.agentStatusLabel, "terminal")
                        Divider()
                        settingsLink(.cloud, L("云同步"), model.cloudServiceStatus, "icloud")
                    }
                }
                VStack(alignment: .leading, spacing: 10) { settingsActions }
                    .buttonStyle(.link)
                Divider()
                HStack {
                    Spacer()
                    Button(L("完成")) { model.servicePage = nil }.keyboardShortcut(.cancelAction)
                }
            }.padding(22).frame(width: 460).fixedSize(horizontal: false, vertical: true)
            #if DEBUG && ZV_MULTI_VAULT_ACCEPTANCE
            .confirmationDialog(L("锁定全部保险箱并停用多箱测试？"), isPresented: $confirmingRollback, titleVisibility: .visible) {
                Button(L("全部锁定并停用"), role: .destructive) {
                    Task { await model.disableMultiVaultTesting() }
                }
                Button(L("取消"), role: .cancel) {}
            } message: {
                Text(L("所有会话和待审批请求将结束。重启后保持单箱模式，已有数据、同步绑定和进度保留。"))
            }
            #endif
        }
    }
    #endif

    private func runNextToolAction() {
        let action = nextToolAction
        nextToolAction = nil
        guard model.session != nil else { return }
        action?()
    }

    func openBackup(independent: Bool = false) {
        guard backupSelection?.presented != true, model.panel == nil, !model.busy, !model.exporting else { return }
        backupSelection = BackupSelection(epoch: model.epoch, independent: independent)
    }

    func unlock(_ origin: UnlockSelection) {
        guard origin == model.unlockSelection, !password.isEmpty, !model.busy else { return }
        model.unlock(origin, password: password)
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
