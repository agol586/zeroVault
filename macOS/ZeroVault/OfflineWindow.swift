import SwiftUI
import Combine
import LocalAuthentication
import UniformTypeIdentifiers
import VaultCore

enum OfflinePanel: Identifiable {
    case create, edit(UUID, [Revision]), backup, restore(Data), password, biometrics
    var id: String {
        switch self {
        case .create: "create"
        case .edit(let item, _): item.uuidString
        case .backup: "backup"
        case .restore: "restore"
        case .password: "password"
        case .biometrics: "biometrics"
        }
    }
}

private extension UTType {
    static let vaultBackup = UTType(exportedAs: "local.zerovault.backup", conformingTo: .data)
}

struct BackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.vaultBackup] }
    let data: Data
    init(_ data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw VaultError.io }
        self.data = data
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}

@MainActor final class OfflineWorkspace: ObservableObject {
    @Published var boxes: [Box] = []
    @Published var selected: Box?
    @Published var session: Session?
    @Published var heads: [Revision] = []
    @Published var deletedTitles: [UUID:String] = [:]
    @Published var itemID: UUID?
    @Published var panel: OfflinePanel?
    @Published var error: String?
    @Published var busy = false
    @Published var cloudBusy = false
    private var pendingEditSync: Session?
    @Published var cloudStatus: String?
    @Published private(set) var cloudDomainEnabled = false
    private(set) var usesSampleStore = false
    var cloud: CloudVaultSync?
    #if os(macOS)
    @Published var sockets: DeveloperSockets?
    func startSockets() {
        guard let session, let store else { return }
        do {
            let root = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("zv")
            sockets = try DeveloperSockets(directory: root, trustedCLIHashes: BundledCLIIdentity.cdHashes,
                                           store: store, session: session)
        } catch { self.error = error.localizedDescription }
    }
    #endif
    @Published private(set) var loadingDirectory = false
    @Published var ready = false
    @Published var document: BackupDocument?
    @Published var exporting = false
    @Published var message: String?
    @Published var epoch = UUID()
    var store: OfflineStore?
    var lastActivity = Date()
    private var pendingLock: Task<Void, Never>?

    private var clipboardTask: Task<Void, Never>?
    private var clipboardChange: Int?
    @Published var clipboardSeconds = 0
    func copySecret(_ text: String, lifetime: Int = 30) {
        clearClipboard()
        let seconds = max(1, min(30, lifetime))
        #if os(macOS)
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        guard board.writeObjects([item]) else { return }
        #else
        let board = UIPasteboard.general
        board.setItems([[UTType.utf8PlainText.identifier: text]], options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(TimeInterval(seconds))])
        #endif
        clipboardChange = board.changeCount
        clipboardSeconds = seconds
        clipboardTask = Task { [weak self] in
            for remaining in (0..<seconds).reversed() {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                self?.clipboardSeconds = remaining
            }
            self?.clearClipboard()
        }
    }
    fileprivate func clearClipboard() {
        clipboardTask?.cancel()
        clipboardSeconds = 0
        defer { clipboardChange = nil }
        #if os(macOS)
        let board = NSPasteboard.general
        if let clipboardChange, board.changeCount == clipboardChange { board.clearContents() }
        #else
        let board = UIPasteboard.general
        if let clipboardChange, board.changeCount == clipboardChange { board.items = [] }
        #endif
    }
    func start() async {
        guard !ready, !loadingDirectory else { return }
        loadingDirectory = true
        error = nil
        defer { loadingDirectory = false }
        do {
            #if DEBUG && os(macOS)
            let proSample = CommandLine.arguments.contains("--pro-sample")
            let tagSample = Bundle.main.bundleIdentifier == "local.zerovault.tagsdemo" || CommandLine.arguments.contains("--tag-sample")
            if proSample || tagSample {
                let (sample, session, item) = try await (proSample ? OfflineStore.proSample() : OfflineStore.tagSample())
                usesSampleStore = true
                store = sample
                boxes = [session.box]
                selected = session.box
                show(try await sample.contents(session), session: session)
                itemID = item
                ready = true
                return
            }
            #endif
            let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
            let db = try OfflineStore(directory: root.appendingPathComponent("ZeroVault/Offline"))
            boxes = try await db.list()
            selected = boxes.first
            store = db
            if let id = Bundle.main.object(forInfoDictionaryKey: "ZeroVaultCloudContainer") as? String, id.hasPrefix("iCloud.") {
                cloud = try CloudVaultSync(containerID: id, store: db)
            }
            ready = true
        } catch { self.error = error.localizedDescription }
    }
    // Apply UI changes only if the originating window session is still current.
    func run(_ operation: @escaping (OfflineStore) async throws -> (@MainActor () -> Void)) {
        guard let store, !busy else { return }
        let started = epoch
        let barrier = pendingLock
        lastActivity = Date()
        busy = true
        error = nil
        Task {
            defer { if epoch == started { busy = false } }
            await barrier?.value
            guard epoch == started else { return }
            do {
                let apply = try await operation(store)
                if epoch == started { apply() }
            } catch {
                if epoch == started { self.error = error.localizedDescription }
            }
        }
    }
    func lock() {
        clearClipboard()
        let previous = pendingLock
        let core = store
        pendingLock = Task { await previous?.value; await core?.lockAll() }
        #if os(macOS)
        sockets?.stop(); sockets = nil
        #endif
        epoch = UUID()
        panel = nil
        heads = []; deletedTitles = [:]
        itemID = nil
        session = nil
        pendingEditSync = nil
        cloudStatus = nil
        cloudDomainEnabled = false
        document = nil
        exporting = false
        busy = false
        error = nil
        message = nil
    }
    func select(_ box: Box) {
        guard selected != box else { return }
        lock()
        selected = box
    }
    func show(_ contents: VaultContents, session: Session, afterEdit: Bool = false) {
        self.session = session
        heads = contents.heads
        deletedTitles = contents.deletedTitles
        var notices: [String] = []
        if contents.unreadableRevisions > 0 { notices.append("有修订未通过验证。可查看完整条目，原库已保留。") }
        if contents.credentialRefreshFailed { notices.append("系统填充索引更新失败，可继续使用离线保险箱。") }
        message = notices.isEmpty ? nil : notices.joined(separator: " ")
        if !usesSampleStore, let provider = try? ProviderStore.configured() {
            Task { try? await provider.updateSystemIdentities() }
        }
        if afterEdit, cloud != nil {
            Task { await synchronize(session, queueIfBusy: true) }
        }
    }
    func unlock(password: String) {
        guard let box = selected else { return }
        run { core in
            let session = try await core.unlock(box, password: password)
            let contents = try await core.contents(session)
            return { self.show(contents, session: session) }
        }
    }
    func refreshCloudDomain(_ active: Session) async {
        let enabled: Bool
        if cloud != nil { enabled = (try? await store?.syncEnabled(active.box)) == true }
        else { enabled = false }
        if session == active { cloudDomainEnabled = enabled }
    }

    func synchronize(_ active: Session, enable: Bool = false, choice: PasswordChoice = .automatic, queueIfBusy: Bool = false) async {
        guard let store, let cloud, session == active else { return }
        if cloudBusy {
            if queueIfBusy { pendingEditSync = active }
            return
        }
        cloudBusy = true
        defer {
            cloudBusy = false
            if let next = pendingEditSync {
                pendingEditSync = nil
                Task { await synchronize(next, queueIfBusy: true) }
            }
        }
        do {
            if !enable, try await !store.syncEnabled(active.box) { return }
            guard session == active else { return }
            cloudStatus = "正在同步「" + active.box.name + "」"
            try await cloud.synchronize(active, enable: enable, passwordChoice: choice)
            if !UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") {
                UserDefaults.standard.set(true, forKey: "CloudNotificationsEnabled")
                registerCloudNotifications()
            }
            let contents = try await store.contents(active)
            guard session == active else { return }
            show(contents, session: active)
            cloudStatus = "已同步「" + active.box.name + "」"
        } catch {
            if session == active { cloudStatus = error.localizedDescription }
        }
        await refreshCloudDomain(active)
    }
    static let lockIntervals = [1, 5, 15, 30]
    var autoLockMinutes: Int {
        get {
            guard let selected else { return 5 }
            let value = UserDefaults.standard.integer(forKey: "LockMinutes." + selected.id.uuidString)
            return Self.lockIntervals.contains(value) ? value : 5
        }
        set {
            guard let selected, Self.lockIntervals.contains(newValue) else { return }
            objectWillChange.send()
            UserDefaults.standard.set(newValue, forKey: "LockMinutes." + selected.id.uuidString)
            lastActivity = Date()
        }
    }
    func toggleFavorite(_ revision: Revision) {
        guard let session, var entry = revision.value else { return }
        entry.isFavorite.toggle()
        let updated = entry
        run { store in
            try await store.save(updated, item: revision.item, parents: [revision.id], session: session)
            let contents = try await store.contents(session)
            return { self.show(contents, session: session, afterEdit: true) }
        }
    }
    func tick() {
        if (session != nil || panel != nil || busy), Date().timeIntervalSince(lastActivity) >= Double(autoLockMinutes * 60) { lock() }
    }
    var groups: [(item: UUID, versions: [Revision])] {
        allGroups.filter { $0.versions.count > 1 || $0.versions.first?.value != nil }
    }
    var availableTags: [String] {
        Entry.uniqueTags(heads.flatMap { $0.value?.tags ?? [] })
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }
    var allGroups: [(item: UUID, versions: [Revision])] {
        Dictionary(grouping: heads, by: \.item)
            .map { (item: $0.key, versions: $0.value) }
            .sorted { ($0.versions.first?.value?.title ?? "", $0.item.uuidString) < ($1.versions.first?.value?.title ?? "", $1.item.uuidString) }
    }
}

private struct MFAEditorContext {
    let item: UUID
    let title: String
    let domain: String
    let username: String
}

private enum SecurityTool: String, Identifiable {
    case command, generator, audit
    var id: String { rawValue }
}

struct OfflineWindow: View {
    private enum TagGroup: Hashable {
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
    @ObservedObject var model: OfflineWorkspace
    init(model: OfflineWorkspace) { self.model = model }
    #else
    @StateObject private var model = OfflineWorkspace()
    #endif
    @State private var credentialEnabled = false
    @State private var showingDeveloper = false
    @State private var securityTool: SecurityTool?
    @State private var nextToolAction: (() -> Void)?
    @State private var mfaEditor: MFAEditorContext?
    @State private var domainFilter: AssetDomainBadge.Domain?
    @State private var showingCloud = false
    @State private var deviceEnabled = false
    @State private var opening = false
    @State private var revealedLogin: UUID?
    @State private var query = ""
    @State private var searching = false
    @State private var favoritesOnly = false
    @State private var conflictsOnly = false
    @State private var deletedOnly = false
    @State private var showingVersions = false
    @State private var category: Entry.Kind?
    @State private var tagGroup = TagGroup.all
    @State private var usingPassword = false
    @FocusState private var passwordFocused: Bool
    @State private var libraryColumn = NavigationSplitViewColumn.content
    @State private var lockedColumn = NavigationSplitViewColumn.detail
    @State private var password = ""
    @Environment(\.scenePhase) private var phase
    #if os(macOS)
    @State private var eventMonitor: Any?
    #endif
    private let timer = Timer.publish(every: 5, on: .main, in: .common).autoconnect()

    private var visibleGroups: [(item: UUID, versions: [Revision])] {
        model.allGroups.filter { group in
            let deleted = group.versions.count == 1 && group.versions.first?.value == nil
            if deletedOnly { return deleted && (query.isEmpty || model.deletedTitles[group.item]?.localizedCaseInsensitiveContains(query) == true) }
            guard !deleted, !conflictsOnly || group.versions.count > 1 else { return false }
            let entries = group.versions.compactMap(\.value)
            if entries.isEmpty { return category == nil && tagGroup == .all && domainFilter == nil && !favoritesOnly && query.isEmpty }
            return entries.contains { entry in
                tagGroup.includes(entry) && (domainFilter == nil || domain(for: entry) == domainFilter) && (!favoritesOnly || entry.isFavorite) && (category == nil || category == entry.kind) &&
                    (query.isEmpty || ([entry.title, entry.username, entry.service ?? ""] + entry.tags).contains { $0.localizedCaseInsensitiveContains(query) })
            }
        }
    }
    private func resetFilters() {
        query = ""; category = nil; favoritesOnly = false; conflictsOnly = false; deletedOnly = false; tagGroup = .all
        domainFilter = nil
    }

    private func domain(for entry: Entry) -> AssetDomainBadge.Domain {
        if entry.isDeviceBound { return .enclave }
        return model.cloudDomainEnabled ? .cloud : .local
    }

    private func openItem(_ id: UUID) {
        resetFilters()
        model.itemID = id
        libraryColumn = .detail
    }

    private func newEntry() { model.panel = .edit(UUID(), []) }

    private func domainButton(_ domain: AssetDomainBadge.Domain) -> some View {
        let count = model.groups.count { group in
            group.versions.contains { $0.value.map { self.domain(for: $0) == domain } == true }
        }
        let selected = domainFilter == domain
        let title = domain == .enclave ? "硬件隔区" : domain.rawValue
        return Button {
            resetFilters()
            if !selected { domainFilter = domain }
            libraryColumn = .content
        } label: {
            HStack(spacing: 7) {
                Image(systemName: domain.symbol).foregroundStyle(domain.color)
                    .frame(width: 17).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(domain == .cloud ? "iCloud" : title).lineLimit(2)
                    if domain == .cloud {
                        Text("CloudKit E2EE").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                .layoutPriority(1)
                Spacer(minLength: 0)
                if domain == .enclave { AssetDomainBadge(domain: .enclave, showsSymbol: false).fixedSize() }
                Text(count.formatted()).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    .fixedSize()
                sidebarSelectionMark(selected)
            }.vaultSidebarAction()
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(domain == .enclave ? "硬件隔区，SEP Secure Enclave" : title)
        .accessibilityValue("\(count) 个条目")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func entryList(box: Box) -> some View {
        let groups = visibleGroups
        return List(selection: $model.itemID) {
            ForEach(groups, id: \.item) { group in
                let value = group.versions.compactMap(\.value).first
                NavigationLink(value: group.item) {
                    HStack(alignment: .top, spacing: 10) {
                        VaultGlyph(symbol: value?.kind.symbol ?? "trash", color: value?.kind.iconColor ?? .secondary, size: 32)
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(alignment: .firstTextBaseline, spacing: 6) {
                                Text(value?.title ?? model.deletedTitles[group.item] ?? "删除记录")
                                    .font(.body.weight(.semibold)).lineLimit(2)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                if group.versions.contains(where: { $0.value?.isFavorite == true }) {
                                    Image(systemName: "star.fill").font(.caption).foregroundStyle(.secondary)
                                        .accessibilityLabel("已收藏")
                                }
                            }
                            entryRowMetadata(value, conflicted: group.versions.count > 1)
                            VaultTagPreview(tags: Entry.uniqueTags(group.versions.flatMap { $0.value?.tags ?? [] }))
                        }
                    }.padding(.vertical, 5).contentShape(Rectangle())
                }.accessibilityIdentifier("entryRow." + (value?.title ?? ""))
            }
        }
        #if os(macOS)
        .listStyle(.inset)
        .alternatingRowBackgrounds(.disabled)
        .scrollContentBackground(.hidden)
        .background(Color(nsColor: .windowBackgroundColor))
        #endif
        .overlay {
            if groups.isEmpty {
                ContentUnavailableView {
                    Label("没有匹配的条目", systemImage: "magnifyingglass")
                } actions: {
                    if model.groups.isEmpty && !deletedOnly { Button("查看已删除条目") { resetFilters(); deletedOnly = true } }
                    else { Button("清除筛选和搜索", action: resetFilters) }
                }
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(listTitle)
                        .font(.title2.weight(.semibold)).lineLimit(2).accessibilityAddTraits(.isHeader)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text(groups.count.formatted()).font(.subheadline.monospacedDigit()).foregroundStyle(.secondary).fixedSize()
                        .accessibilityLabel("共 " + String(groups.count) + " 个条目")
                }
                if !deletedOnly, let category {
                    Button { self.category = nil } label: { Label(category.label, systemImage: "xmark.circle") }
                        .buttonStyle(.borderless).accessibilityLabel("清除" + category.label + "筛选")
                }
                if !deletedOnly, tagGroup != .all {
                    Button { tagGroup = .all } label: {
                        Label(listTitle == tagGroupTitle ? "清除标签筛选" : tagGroupTitle, systemImage: "xmark.circle")
                    }.buttonStyle(.borderless).accessibilityLabel("清除标签筛选：" + tagGroupTitle)
                }
                let conflictCount = model.allGroups.count { $0.versions.count > 1 }
                if conflictCount > 0 && !conflictsOnly {
                    Button {
                        resetFilters()
                        conflictsOnly = true
                    } label: {
                        Label("查看冲突（" + String(conflictCount) + "）", systemImage: "arrow.triangle.branch")
                    }.buttonStyle(.borderless)
                }
            }.padding(.horizontal, 16).padding(.vertical, 12)
                #if os(macOS)
                .background(Color(nsColor: .windowBackgroundColor))
                #else
                .background(.bar)
                #endif
        }
        .onChange(of: groups.map(\.item)) { _, visible in
            if let item = model.itemID, !visible.contains(item) { model.itemID = nil }
        }
        .navigationTitle(box.name)
        .searchable(text: $query, isPresented: $searching, prompt: "搜索标题、账号、域名或标签")
        .toolbar {
            Menu {
                Picker("类型", selection: $category) {
                    Text("全部类型").tag(nil as Entry.Kind?)
                    ForEach(Entry.Kind.allCases, id: \.self) { Text($0.label).tag(Optional($0)) }
                }.disabled(deletedOnly)
                Toggle("仅看收藏", isOn: $favoritesOnly).disabled(deletedOnly)
                Toggle("仅看冲突", isOn: $conflictsOnly).disabled(deletedOnly)
                Toggle("已删除条目", isOn: $deletedOnly)
                Button("清除筛选和搜索", action: resetFilters)
            } label: {
                Label("筛选条目", systemImage: category != nil || tagGroup != .all || domainFilter != nil || favoritesOnly || conflictsOnly || deletedOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
            }
        }
    }
    @ViewBuilder private func entryRowMetadata(_ entry: Entry?, conflicted: Bool) -> some View {
        let context = conflicted ? "版本冲突" : (entry?.kind.label ?? "已删除")
        let text = HStack(spacing: 4) {
            if conflicted { Image(systemName: "arrow.triangle.branch").accessibilityHidden(true) }
            Text(context).lineLimit(1)
        }.font(.caption).foregroundStyle(.secondary)
        if let entry {
            let badge = AssetDomainBadge(domain: domain(for: entry))
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 4) {
                    text.fixedSize(horizontal: true, vertical: false)
                    Spacer(minLength: 4)
                    badge.fixedSize(horizontal: true, vertical: false)
                }
                VStack(alignment: .leading, spacing: 4) { text; badge }
            }
        } else {
            text
        }
    }

    private func sidebarSelectionMark(_ selected: Bool) -> some View {
        Image(systemName: "checkmark").font(.caption.weight(.semibold)).foregroundStyle(.tint)
            .opacity(selected ? 1 : 0).accessibilityHidden(true)
    }

    private var listTitle: String {
        if deletedOnly { return "已删除条目" }
        if conflictsOnly { return favoritesOnly ? "收藏中的冲突" : "版本冲突" }
        if favoritesOnly { return "我的收藏" }
        if let domainFilter { return domainFilter == .enclave ? "硬件隔区" : domainFilter.rawValue }
        return tagGroup == .all ? "全部条目" : tagGroupTitle
    }
    private var tagGroupTitle: String {
        switch tagGroup {
        case .all: "全部标签"
        case .untagged: "无标签"
        case .named(let name): name
        }
    }
    private func tagGroupButton(_ title: String, _ group: TagGroup) -> some View {
        Button {
            resetFilters()
            tagGroup = group
            libraryColumn = .content
        } label: {
            HStack(spacing: 7) {
                Image(systemName: group == .untagged ? "tag.slash" : "tag")
                    .frame(width: 17).accessibilityHidden(true)
                Text(title).lineLimit(2)
                Spacer(minLength: 0)
                sidebarSelectionMark(tagGroup.identifier == group.identifier && !deletedOnly)
            }.vaultSidebarAction()
        }
        .buttonStyle(.borderless)
        .accessibilityAddTraits(tagGroup.identifier == group.identifier && !deletedOnly ? .isSelected : [])
        .accessibilityIdentifier(group.identifier)
    }
    private var sidebar: some View {
        List(selection: Binding(get: { model.selected?.id }, set: { id in
            if let box = model.boxes.first(where: { $0.id == id }) { model.select(box) }
        })) {
            Section("我的保险箱") {
                ForEach(model.boxes) { box in
                    let active = model.session?.box == box
                    NavigationLink(value: box.id) {
                        HStack(spacing: 10) {
                            VaultGlyph(symbol: active ? "lock.open.fill" : "lock.fill", color: active ? .teal : .secondary, size: 30)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(box.name).font(.body.weight(.medium))
                                Text(active ? "已解锁" : "已锁定").font(.caption).foregroundStyle(.secondary)
                            }
                        }.padding(.vertical, 3)
                    }
                }
            }
            if model.session != nil {
                Section("安全域") {
                    domainButton(.enclave)
                    domainButton(model.cloudDomainEnabled ? .cloud : .local)
                }
            }
            if model.session != nil && !model.heads.isEmpty {
                Section("标签") {
                    tagGroupButton("全部标签", .all)
                    ForEach(model.availableTags, id: \.self) { tagGroupButton($0, .named($0)) }
                    tagGroupButton("无标签", .untagged)
                }
            }
            Section("连接") {
                Button { showingCloud = true } label: { Label("iCloud 同步", systemImage: "icloud") }
                #if os(macOS)
                if model.session != nil {
                    Button { showingDeveloper = true } label: { Label("SSH 与 CLI", systemImage: "terminal") }
                }
                #endif
            }.buttonStyle(.borderless).disabled(model.busy)
        }
        .listStyle(.sidebar)
        .navigationTitle("ZeroVault")
        .navigationSplitViewColumnWidth(min: 175, ideal: 208, max: 290)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                #if !os(macOS)
                Divider()
                #endif
                if model.session != nil {
                    Text("安全工具与审计").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        .padding(.bottom, 2).accessibilityAddTraits(.isHeader)
                    Button { securityTool = .generator } label: {
                        Label("密码与密钥生成器", systemImage: "wand.and.stars").vaultSidebarAction()
                    }
                    Button { securityTool = .audit } label: {
                        Label("安全健康度", systemImage: "checkmark.shield").vaultSidebarAction()
                    }
                    Divider().padding(.vertical, 3)
                }
                Button { model.panel = .create } label: {
                    Label("新建保险箱", systemImage: "plus.circle").vaultSidebarAction()
                }
                Button { opening = true } label: {
                    Label("从备份恢复", systemImage: "arrow.counterclockwise").vaultSidebarAction()
                }
            }
            .buttonStyle(.borderless).controlSize(.large)
            .frame(maxWidth: .infinity, alignment: .leading)
            #if os(macOS)
            .padding(.horizontal, 10).padding(.vertical, 8)
            .modifier(VaultFloatingSurface(shape: RoundedRectangle(cornerRadius: 16)))
            .padding(.horizontal, 10).padding(.vertical, 8)
            #else
            .padding(.horizontal, 16).padding(.bottom, 8)
            .background(.bar)
            #endif
            .disabled(!model.ready || model.busy)
        }
    }

    private var welcome: some View {
        VaultEntryGate(title: "欢迎使用 ZeroVault", subtitle: "创建第一个保险箱，或恢复已有的加密备份。") {
            Button { model.panel = .create } label: {
                Text("创建保险箱").frame(maxWidth: .infinity)
            }.vaultAction(prominent: true)
            Button { opening = true } label: {
                Label("从备份恢复", systemImage: "arrow.counterclockwise").frame(maxWidth: .infinity)
            }.vaultAction()
            if model.cloud != nil {
                Button { showingCloud = true } label: {
                    Label("从 iCloud 下载保险箱", systemImage: "icloud.and.arrow.down").frame(maxWidth: .infinity)
                }.vaultAction()
            }
        }
    }

    private static let biometricLabel: (title: String, symbol: String) = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return ("Touch ID", "touchid")
        case .faceID: return ("Face ID", "faceid")
        default: return ("生物识别", "person.badge.key")
        }
    }()

    private func lockedVault(_ box: Box) -> some View {
        let biometric = deviceEnabled ? Self.biometricLabel : nil
        return VaultEntryGate(title: box.name, subtitle: "解锁保险箱以访问其中的条目。") {
            if let biometric, !usingPassword {
                Button {
                    model.run { core in
                        let session = try await core.biometricUnlock(box)
                        let contents = try await core.contents(session)
                        return { model.show(contents, session: session) }
                    }
                } label: {
                    Label("使用 " + biometric.title + " 解锁", systemImage: biometric.symbol).frame(maxWidth: .infinity)
                }.vaultAction(prominent: true)
                Button("使用主密码") { model.error = nil; usingPassword = true; passwordFocused = true }
            } else {
                SecureField("主密码", text: $password).textContentType(.password)
                    .textFieldStyle(.roundedBorder).focused($passwordFocused)
                    .onSubmit(unlock)
                Button(action: unlock) { Text("解锁保险箱").frame(maxWidth: .infinity) }
                    .vaultAction(prominent: true).disabled(password.isEmpty)
                if let biometric { Button("使用 " + biometric.title) { model.error = nil; usingPassword = false; password = "" } }
            }
            if let error = model.error, model.panel == nil {
                Label(error, systemImage: "exclamationmark.circle").font(.callout).foregroundStyle(.red)
            }
        }.disabled(model.busy).navigationTitle("解锁保险箱")
        #if os(macOS)
        .task(id: deviceEnabled) { if !deviceEnabled { passwordFocused = true } }
        #endif
    }

    @ViewBuilder private var navigation: some View {
        if !model.ready {
            VStack(spacing: 12) {
                if model.loadingDirectory { ProgressView("正在打开保险箱目录") }
                else { Button("重新载入保险箱目录") { Task { await model.start() } } }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if model.boxes.isEmpty {
            NavigationStack { welcome.navigationTitle("ZeroVault") }
        } else if let active = model.session, model.heads.isEmpty {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                VaultEntryGate(title: active.box.name, subtitle: "保险箱已解锁，可以保存第一个条目。", symbol: "lock.open.fill") {
                    Button(action: newEntry) {
                        Label("创建第一个条目", systemImage: "plus").frame(maxWidth: .infinity)
                    }.vaultAction(prominent: true)
                    Button("从备份恢复…") { opening = true }
                }.navigationTitle(active.box.name)
            }
        } else if let active = model.session {
            NavigationSplitView(preferredCompactColumn: $libraryColumn) {
                sidebar
            } content: {
                entryList(box: active.box)
                    .navigationSplitViewColumnWidth(min: 235, ideal: 304, max: 440)
            } detail: {
                entryDetail
            }.navigationSplitViewStyle(.balanced)
        } else {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                if let box = model.selected { lockedVault(box).id(box.id) }
            }.navigationSplitViewStyle(.balanced)
        }
    }

    @ViewBuilder private var entryDetail: some View {
        if let group = visibleGroups.first(where: { $0.item == model.itemID }) {
            VaultDetailSurface {
                if group.versions.count > 1 {
                    VaultDetailSection(title: "版本冲突") {
                        Label("选择要保留的版本，再保存合并结果。", systemImage: "arrow.triangle.branch")
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(group.versions) { revision in
                    let value = revision.value
                    VaultDetailSection {
                        detailHeading(value, item: group.item, singleVersion: group.versions.count == 1)
                        if let entry = value {
                            #if os(macOS)
                            Divider().padding(.vertical, 3)
                            #endif
                            if entry.kind == .login {
                                if let service = entry.service, !service.isEmpty { LabeledContent("网站", value: service) }
                                if !entry.username.isEmpty { LabeledContent("用户名", value: entry.username) }
                                LabeledContent("密码") {
                                    Text(revealedLogin == revision.id ? entry.secret : "•••• ••••").monospaced()
                                        .accessibilityLabel(revealedLogin == revision.id ? entry.secret : "已隐藏")
                                }
                                HStack(spacing: 12) {
                                    Button { model.copySecret(entry.secret) } label: { Label("复制密码", systemImage: "doc.on.doc") }
                                    Button {
                                        revealedLogin = revealedLogin == revision.id ? nil : revision.id
                                    } label: {
                                        Label(revealedLogin == revision.id ? "隐藏" : "显示", systemImage: revealedLogin == revision.id ? "eye.slash" : "eye")
                                    }
                                }.buttonStyle(.borderless)
                            } else if entry.kind == .note {
                                MarkdownNote(entry.secret)
                            } else {
                                AssetSummary(entry: entry, revision: revision, model: model,
                                             deviceEnabled: $deviceEnabled, singleVersion: group.versions.count == 1)
                                    .id(revision.id)
                            }
                            HStack(spacing: 12) {
                                Button {
                                    edit(revision, among: group.versions)
                                } label: {
                                    Label(group.versions.count > 1 ? "选择此版本…" : "编辑条目", systemImage: "pencil")
                                }.accessibilityIdentifier("entry.edit")
                                if group.versions.count == 1 {
                                    Button { model.toggleFavorite(revision) } label: {
                                        Label(entry.isFavorite ? "取消收藏" : "收藏", systemImage: entry.isFavorite ? "star.fill" : "star")
                                    }.disabled(model.busy)
                                }
                            }
                            #if os(macOS)
                            .vaultAction().padding(.top, 4)
                            #else
                            .buttonStyle(.borderless)
                            #endif
                        } else if group.versions.count > 1 {
                            Button("选择删除版本…") { showingVersions = true }
                        }
                    }
                }
                #if os(macOS)
                if group.versions.count == 1, group.versions.first?.value?.kind == .ssh, let session = model.session {
                    SSHSigningAudit(session: session, item: group.item, model: model).id(group.item)
                }
                #endif
                VaultDetailSection {
                    #if os(macOS)
                    Divider()
                    #endif
                    Button { showingVersions = true } label: { Label("版本历史", systemImage: "clock.arrow.circlepath") }
                        #if os(macOS)
                        .buttonStyle(.borderless)
                        #endif
                }
            }
        } else {
            ContentUnavailableView("选择一个条目", systemImage: "doc.text",
                                   description: Text("在条目列表中选择要查看的内容。"))
        }
    }

    private func detailHeading(_ entry: Entry?, item: UUID, singleVersion: Bool) -> some View {
        #if os(macOS)
        let titleFont = Font.largeTitle.weight(.semibold)
        #else
        let titleFont = Font.title2.weight(.semibold)
        #endif
        let heading = VaultHeading(title: entry?.title ?? model.deletedTitles[item] ?? "已删除条目",
                                   subtitle: (model.selected?.name ?? "") + " · " + (entry?.kind.label ?? "已删除"),
                                   symbol: entry?.kind.symbol ?? "trash", color: entry?.kind.iconColor ?? .secondary,
                                   titleFont: titleFont)
        return VStack(alignment: .leading, spacing: 10) {
            #if os(macOS)
            if let entry, entry.kind == .ssh, singleVersion, let key = try? SSHIdentity(entry.secret) {
                let signature = SSHSignatureAction(key: key, title: entry.title, deviceEnabled: deviceEnabled, model: model)
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: 16) {
                        heading.fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 0)
                        signature.fixedSize(horizontal: true, vertical: false)
                    }
                    VStack(alignment: .leading, spacing: 8) { heading; signature }
                }
            } else {
                heading
            }
            #else
            heading
            #endif
            if let entry {
                VaultBadgeFlow {
                    AssetDomainBadge(domain: domain(for: entry))
                    ForEach(entry.tags, id: \.self) { tag in
                        VaultTagBadge(name: tag, wrap: true)
                            .accessibilityIdentifier("entry.detail.tag." + tag)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 6)
    }

    private func edit(_ revision: Revision, among versions: [Revision]) {
        let panel = OfflinePanel.edit(revision.item, [revision] + versions.filter { $0.id != revision.id })
        let entry = revision.value
        let needsAuthorization = entry?.kind == .hardware || (entry?.kind == .seed && entry?.walletAddresses == nil)
        if needsAuthorization, let session = model.session {
            model.run { core in
                _ = try await core.revealProtected(revision, session: session)
                return { model.panel = panel }
            }
        } else { model.panel = panel }
    }

    #if os(macOS)
    private var windowActions: VaultWindowActions? {
        guard model.ready, !model.busy, model.panel == nil, !model.exporting, !opening,
              !showingVersions, !showingCloud, securityTool == nil, !showingDeveloper else { return nil }
        return VaultWindowActions(model: model, search: { searching = true }, restore: { opening = true },
                                  create: newEntry, command: { securityTool = .command })
    }
    #endif

    private var workspace: some View {
        ZStack { navigation }
        .toolbar {
            if model.session != nil {
                Button(action: newEntry) { Label("新建条目", systemImage: "plus") }
                    .help("新建条目").disabled(model.busy)
                Button { securityTool = .command } label: { Label("命令面板", systemImage: "command") }
                    .help("命令面板").disabled(model.busy)
            }
            Menu {
                Button { model.panel = .backup } label: { Label("导出当前箱备份…", systemImage: "square.and.arrow.up") }
                    .disabled(model.session == nil)
                Button { opening = true } label: { Label("从备份恢复…", systemImage: "arrow.counterclockwise") }
            } label: { Label("备份与恢复", systemImage: "archivebox") }
                .help("备份与恢复").disabled(!model.ready || model.busy)
            Menu {
                Button("新建保险箱…") { model.panel = .create }.keyboardShortcut("n", modifiers: [.command,.shift])
                Button("搜索当前保险箱") { searching = true }.keyboardShortcut("f").disabled(model.session == nil || model.heads.isEmpty)
                Divider()
                if let session = model.session {
                    Picker("自动锁定「" + session.box.name + "」", selection: Binding(get: { model.autoLockMinutes }, set: { model.autoLockMinutes = $0 })) {
                        ForEach(OfflineWorkspace.lockIntervals, id: \.self) { Text(String($0) + " 分钟").tag($0) }
                    }
                    Button(credentialEnabled ? "停用本箱系统填充" : "启用本箱系统填充…") {
                        let enable = !credentialEnabled
                        model.run { core in
                            let updated = try await core.setCredentials(session, enabled: enable)
                            return { credentialEnabled = enable; if !updated { model.message = "本箱设置已保存，系统填充建议将在下次解锁时重试更新。" } }
                        }
                    }.disabled((Bundle.main.object(forInfoDictionaryKey: "ZeroVaultAppGroup") as? String ?? "").isEmpty)
                }
                Button("安全健康度…") { securityTool = .audit }.disabled(model.session == nil)
                Button("iCloud 同步…") { showingCloud = true }
                if OfflineStore.biometricsAvailable, let session = model.session {
                    if deviceEnabled {
                        Button("重新设置本箱生物识别…") { model.panel = .biometrics }
                        Button("关闭本箱生物识别") {
                            model.run { core in
                                try await core.disableBiometrics(session)
                                return { deviceEnabled = false }
                            }
                        }
                    } else {
                        Button("启用本箱生物识别…") { model.panel = .biometrics }
                    }
                }
                Button("修改主密码…") { model.panel = .password }.disabled(model.session == nil)
                #if os(macOS)
                Divider()
                Button("本机 SSH 与 CLI…") { showingDeveloper = true }.disabled(model.session == nil)
                #endif
            } label: { Label("保险箱操作", systemImage: "ellipsis.circle") }.disabled(!model.ready || model.busy)
            Button { model.lock() } label: { Label("锁定", systemImage: "lock") }
                .keyboardShortcut("l").disabled(model.session == nil && !model.busy)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if model.busy {
                workspaceFeedback { ProgressView().controlSize(.small).accessibilityLabel("正在处理") }
            } else if model.clipboardSeconds > 0 {
                workspaceFeedback { Label("已复制，\(model.clipboardSeconds) 秒后清除", systemImage: "doc.on.doc") }
            } else if let message = model.message ?? model.cloudStatus {
                workspaceFeedback { Text(message) }
            }
        }
    }

    @ViewBuilder private func workspaceFeedback<Feedback: View>(@ViewBuilder _ feedback: () -> Feedback) -> some View {
        #if os(macOS)
        feedback().font(.callout)
            .padding(.horizontal, 14).padding(.vertical, 8)
            .modifier(VaultFloatingSurface(shape: Capsule()))
            .padding(.horizontal, 16).padding(.bottom, 10)
        #else
        feedback().font(.caption).padding(4)
        #endif
    }

    var body: some View {
        presentedWorkspace
            .alert("操作未完成", isPresented: showingError) {
                Button("好") { model.error = nil }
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
            credentialEnabled = false
            guard let active = model.session else { return }
            let enabled = (try? await model.store?.credentialsEnabled(active)) == true
            guard !Task.isCancelled else { return }
            credentialEnabled = enabled
            await model.refreshCloudDomain(active)
            guard model.cloud != nil else { return }
            while !Task.isCancelled {
                if !model.busy && model.panel == nil && !showingCloud { await model.synchronize(active) }
                do { try await Task.sleep(for: .seconds(60)) } catch { return }
            }
        }
        .task(id: model.selected?.id) {
            deviceEnabled = false
            guard let box = model.selected else { return }
            let hasKey = await model.store?.hasDeviceEnvelope(box) ?? false
            if !Task.isCancelled { deviceEnabled = hasKey }
        }
        .onChange(of: password) { _, _ in model.lastActivity = Date() }
        .onChange(of: model.epoch) { _, _ in libraryColumn = .content; lockedColumn = .detail; usingPassword = false; showingVersions = false; showingCloud = false; securityTool = nil; nextToolAction = nil; mfaEditor = nil; showingDeveloper = false; password = ""; resetFilters(); searching = false; revealedLogin = nil }
        .onChange(of: model.selected?.id) { _, _ in password = ""; resetFilters(); searching = false; revealedLogin = nil }
        .onChange(of: model.itemID) { _, _ in revealedLogin = nil }
        .onChange(of: model.cloudDomainEnabled) { _, _ in
            if domainFilter == .local || domainFilter == .cloud { domainFilter = nil }
        }
        .onReceive(timer) { _ in model.tick() }
        .onChange(of: phase) { _, phase in
            if phase != .active { revealedLogin = nil }
            if phase == .background { model.lock() }
        }
        #if os(macOS)
        .onReceive(DistributedNotificationCenter.default().publisher(for: Notification.Name("com.apple.screenIsLocked"))) { _ in model.lock() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in model.lock() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in model.lock() }
        .onAppear {
            if eventMonitor == nil {
                eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .scrollWheel]) { event in
                    model.lastActivity = Date()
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
        .simultaneousGesture(TapGesture().onEnded { model.lastActivity = Date() })
        #endif
        .accessibilityHidden(phase != .active)
        .overlay { if phase != .active { Rectangle().fill(.background).overlay { Label("ZeroVault", systemImage: "lock") } } }
    }

    private var presentingTools: some View {
        activeWorkspace
        .sheet(isPresented: $showingVersions) {
            if let session = model.session, let item = model.itemID {
                VersionHistory(model: model, session: session, item: item) {
                    resetFilters(); model.itemID = item
                }.modifier(SheetPrivacy())
            }
        }
        .sheet(item: $securityTool, onDismiss: runNextToolAction, content: securityToolSheet)
        #if os(macOS)
        .sheet(isPresented: $showingDeveloper) { DeveloperSettings(model: model).modifier(SheetPrivacy()) }
        #endif
        .sheet(isPresented: $showingCloud) { CloudSettings(model: model).modifier(SheetPrivacy()) }
    }

    @ViewBuilder private func securityToolSheet(_ tool: SecurityTool) -> some View {
        switch tool {
        case .audit:
            PasswordReview(model: model, repairPassword: { revision in
                nextToolAction = {
                    guard let group = model.groups.first(where: { $0.versions.contains(where: { $0.id == revision }) }),
                          let row = group.versions.first(where: { $0.id == revision }) else { return }
                    openItem(group.item)
                    if group.versions.count == 1 { edit(row, among: group.versions) }
                }
            }, addMFA: { entry in
                let context = MFAEditorContext(item: UUID(), title: entry.title, domain: entry.service ?? "", username: entry.username)
                nextToolAction = {
                    mfaEditor = context
                    model.panel = .edit(context.item, [])
                }
            }).modifier(SheetPrivacy())
        case .generator:
            VaultSecretGenerator(model: model).modifier(SheetPrivacy())
        case .command:
            VaultCommandPalette(commands: [
                .init(title: "新建条目", symbol: "plus", keywords: "new 钱包 wallet SSH") { nextToolAction = newEntry },
                .init(title: "密码与密钥生成器", symbol: "wand.and.stars", keywords: "generate password token") {
                    nextToolAction = { securityTool = .generator }
                },
                .init(title: "安全健康度", symbol: "checkmark.shield", keywords: "audit mfa") {
                    nextToolAction = { securityTool = .audit }
                },
                .init(title: "立即锁定保险箱", symbol: "lock", keywords: "lock") { model.lock() }
            ], entries: model.heads) { item in nextToolAction = { openItem(item) } }.modifier(SheetPrivacy())
        }
    }

    private var presentedWorkspace: some View {
        presentingTools
        .sheet(item: $model.panel, onDismiss: {
            mfaEditor = nil
            if model.document != nil { model.exporting = true }
            Task { await model.store?.cancelRestore() }
        }) { panel in
            OfflineForm(panel: panel, model: model, deviceEnabled: $deviceEnabled, suggestedTag: {
                if case .named(let name) = tagGroup { return name }
                return nil
            }(), mfaContext: mfaEditor, onCreate: { item in
                if !visibleGroups.contains(where: { $0.item == item }) { openItem(item) }
                else { libraryColumn = .detail }
            })
        }
        .fileImporter(isPresented: $opening, allowedContentTypes: [.vaultBackup, .data]) { result in
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                guard let data = try file.read(upToCount: OfflineStore.archiveLimit + 1),
                      !data.isEmpty, data.count <= OfflineStore.archiveLimit else { throw VaultError.invalid }
                model.panel = .restore(data)
            } catch { if (error as NSError).code != NSUserCancelledError { model.error = error.localizedDescription } }
        }
        .fileExporter(isPresented: $model.exporting, document: model.document, contentType: .vaultBackup,
                      defaultFilename: (model.selected?.name ?? "ZeroVault") + ".zvbackup") { result in
            model.document = nil
            switch result {
            case .success(let url): model.message = "已保存 " + url.lastPathComponent + " · " + Date().formatted(date: .abbreviated, time: .shortened)
            case .failure(let e): if (e as NSError).code != NSUserCancelledError { model.error = e.localizedDescription }
            }
        }
    }

    private func runNextToolAction() {
        let action = nextToolAction
        nextToolAction = nil
        guard model.session != nil else { return }
        action?()
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        model.unlock(password: password)
        password = ""
    }
}

private struct OfflineForm: View {
    private enum SSHKeySource { case generate, importKey }

    let panel: OfflinePanel
    @ObservedObject var model: OfflineWorkspace
    @Binding var deviceEnabled: Bool
    let suggestedTag: String?
    let mfaContext: MFAEditorContext?
    let onCreate: (UUID) -> Void
    @State private var tagText = ""
    private var editedTags: [String] {
        Entry.uniqueTags(tagText.components(separatedBy: CharacterSet(charactersIn: ",，")))
    }
    @State private var name = ""
    @State private var pass = ""
    @State private var confirm = ""
    @State private var current = ""
    @State private var username = ""
    @State private var text = ""
    @State private var hardware = HardwareInventory()
    @State private var service = ""
    @State private var certificate = ""
    @State private var sshComment: String?
    @State private var choosingSSHFile = false
    @State private var importingCertificate = false
    @State private var sshKeySource = SSHKeySource.generate
    @State private var sshAlgorithm = SSHAlgorithm.ed25519
    @State private var hardwareSSH = false
    @State private var generateWallet = true
    @State private var walletWordCount = 24
    @State private var walletDraft: WalletDraft?
    @State private var walletDraftID = UUID()
    @State private var walletDraftAuthorized = false
    @State private var kind = Entry.Kind.note
    @State private var preview: RestorePreview?
    @State private var restoreAsCopy = false
    @State private var deleting = false
    @State private var useMasterForBackup = false
    @State private var discarding = false
    @State private var loaded = false
    private var duplicateName: Bool {
        model.boxes.contains { VaultName.key($0.name) == VaultName.key(name) }
    }
    private var usesSourceName: Bool {
        guard restoreAsCopy, let preview else { return false }
        return VaultName.key(name) == VaultName.key(preview.name)
    }
    private var existingKey: Entry? {
        guard case .edit(_, let versions) = panel, let entry = versions.first?.value, entry.hasPrivateKey else { return nil }
        return entry
    }
    private var existingSeed: Entry? {
        guard case .edit(_, let versions) = panel, let entry = versions.first?.value, entry.kind == .seed else { return nil }
        return entry
    }
    private var savedSecret: String { existingKey?.secret ?? existingSeed?.secret ?? text }
    private var generatesHardwareSSH: Bool { sshKeySource == .generate && hardwareSSH }

    private func clearSSHKeyDraft() {
        text = ""
        certificate = ""
        model.error = nil
    }

    @ViewBuilder private var newSSHKeyFields: some View {
        Picker("密钥来源", selection: Binding(get: { sshKeySource }, set: { source in
            guard source != sshKeySource else { return }
            clearSSHKeyDraft()
            sshKeySource = source
        })) {
            Text("生成").tag(SSHKeySource.generate)
            Text("导入").tag(SSHKeySource.importKey)
        }
        .pickerStyle(.segmented)
        .accessibilityIdentifier("ssh.source")

        switch sshKeySource {
        case .generate:
            Picker("密钥存储", selection: Binding(get: { hardwareSSH }, set: { hardware in
                guard hardware != hardwareSSH else { return }
                clearSSHKeyDraft()
                hardwareSSH = hardware
            })) {
                Text("软件密钥").tag(false)
                if OfflineStore.biometricsAvailable { Text("SEP 硬件密钥").tag(true) }
            }
            .accessibilityIdentifier("ssh.storage")

            if generatesHardwareSSH {
                Label("保存时在 Secure Enclave 生成 P-256 密钥", systemImage: "cpu")
                Text("需要在本机通过生物识别签名。")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                LabeledContent("生成算法") {
                    HStack(spacing: 12) {
                        Picker("生成算法", selection: $sshAlgorithm) {
                            ForEach(SSHAlgorithm.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                        }
                        .labelsHidden()
                        .disabled(!text.isEmpty)
                        if text.isEmpty {
                            Button("生成新密钥") {
                                do { text = try SSHIdentity.generate(sshAlgorithm) }
                                catch { model.error = error.localizedDescription }
                            }
                            .buttonStyle(.borderless)
                        } else {
                            Label("密钥已生成", systemImage: "checkmark.circle").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        case .importKey:
            let field = SecureField("私钥", text: $text, prompt: Text("粘贴私钥"))
                .accessibilityIdentifier("ssh.import.privateKey")
            let importButton = Button("从文件导入私钥…") { importingCertificate = false; choosingSSHFile = true }
                .buttonStyle(.borderless)
            #if os(macOS)
            LabeledContent("私钥") {
                HStack(spacing: 12) {
                    field.labelsHidden().frame(maxWidth: .infinity)
                    importButton.fixedSize()
                }
            }
            #else
            field
            importButton
            #endif
        }
    }

    @ViewBuilder private var sshCertificateFields: some View {
        let label = "OpenSSH 用户证书（可选）"
        let field = TextField(label, text: $certificate)
        let importButton = Button("从文件导入配套证书…") { importingCertificate = true; choosingSSHFile = true }
            .disabled(savedSecret.isEmpty)
        #if os(macOS)
        if isNewEntry {
            LabeledContent(label) {
                HStack(spacing: 12) {
                    field.labelsHidden().frame(maxWidth: .infinity)
                    importButton.buttonStyle(.borderless).fixedSize()
                }
            }
        } else {
            field
            importButton
        }
        #else
        field
        importButton
        #endif
    }

    private var sshCommentField: Binding<String> {
        Binding {
            sshComment ?? (try? SSHIdentity(savedSecret))?.importedComment ?? ""
        } set: { sshComment = $0 }
    }

    private var walletBiometricsReady: Bool { !model.usesSampleStore && OfflineStore.biometricsAvailable && deviceEnabled }

    private var walletBiometricsProblem: String? {
        switch OfflineStore.biometricStatus {
        case .available: nil
        case .notEnrolled: "请在系统设置录入 Touch ID 或 Face ID，再返回生成钱包。"
        case .lockedOut: "请先在系统中解除生物识别锁定，再返回生成钱包。"
        case .unavailable: "当前设备无法使用 Touch ID 或 Face ID。请在支持生物识别的设备上生成钱包。"
        }
    }

    private func enableBiometrics(closePanel: Bool) {
        guard let session = model.session else { return }
        let password = current
        model.run { store in
            try await store.enableBiometrics(session, password: password)
            return {
                current = ""
                deviceEnabled = true
                if closePanel { model.panel = nil }
            }
        }
    }

    private func refreshWallet() {
        walletDraftAuthorized = false
        guard walletBiometricsReady else { walletDraft = nil; return }
        do {
            walletDraft = try WalletDraft(wordCount: walletWordCount)
            walletDraftID = UUID()
            model.error = nil
        } catch {
            walletDraft = nil
            model.error = error.localizedDescription
        }
    }

    private var walletEditor: some View {
        Group {
            if model.usesSampleStore {
                Label("示例保险箱不保存钱包或助记词。", systemImage: "lock")
                    .accessibilityIdentifier("wallet.sampleCreationUnavailable")
            } else if let existingSeed {
                Label(existingSeed.walletAddresses == nil ? "助记词已保存" : "钱包助记词已保存", systemImage: "lock")
                if existingSeed.walletAddresses == nil {
                    SecureField("替换助记词（可选）", text: $text)
                }
            } else {
                Picker("方式", selection: $generateWallet) {
                    Text("生成离线钱包").tag(true)
                    Text("导入助记词").tag(false)
                }.pickerStyle(.segmented).disabled(model.busy)
                if generateWallet {
                    if let problem = walletBiometricsProblem {
                        Label(problem, systemImage: "lock")
                            .accessibilityIdentifier("wallet.recoveryUnavailable")
                    } else if !deviceEnabled {
                        DisclosureGroup("先为本箱启用生物识别") {
                            SecureField("当前主密码", text: $current)
                            Button("启用生物识别…") { enableBiometrics(closePanel: false) }
                                .disabled(current.isEmpty || model.busy)
                        }.accessibilityIdentifier("wallet.recoverySetup")
                    } else {
                        Picker("助记词长度", selection: $walletWordCount) {
                            Text("12 词 · 128 bit").tag(12)
                            Text("24 词 · 256 bit").tag(24)
                        }.accessibilityIdentifier("wallet.words").disabled(model.busy)
                        Button(action: refreshWallet) { Label("重新生成", systemImage: "arrow.clockwise") }.disabled(model.busy)
                        if let walletDraft {
                            if walletDraftAuthorized {
                                HoldToRevealSecret(secret: walletDraft.phrase).id(walletDraftID)
                            } else if let session = model.session {
                                Button("验证后可按住查看助记词…") {
                                    let draftID = walletDraftID
                                    model.run { store in
                                        try await store.authorizeWalletDraft(session)
                                        return { if walletDraftID == draftID { walletDraftAuthorized = true } }
                                    }
                                }.disabled(model.busy)
                            }
                            WalletAddressRows(addresses: walletDraft.addresses)
                        }
                        Text("验证生物识别并保存后可复制主网收款地址。BIP-39 附加口令为空。")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    SecureField("助记词", text: $text)
                }
            }
        }
        .onAppear { if existingSeed == nil && generateWallet && walletDraft == nil { refreshWallet() } }
        .onChange(of: walletWordCount) { _, _ in refreshWallet() }
        .onChange(of: walletBiometricsReady) { _, _ in
            if existingSeed == nil && generateWallet { refreshWallet() }
        }
        .onChange(of: generateWallet) { _, enabled in
            text = ""
            current = ""
            if enabled { refreshWallet() } else { walletDraft = nil; walletDraftAuthorized = false }
        }
        .onChange(of: phase) { _, value in if value != .active { walletDraftAuthorized = false } }
        .task(id: walletDraftAuthorized) {
            guard walletDraftAuthorized else { return }
            do { try await Task.sleep(for: .seconds(20)); walletDraftAuthorized = false } catch {}
        }
    }

    private var dirtyEditor: Bool {
        guard loaded, case .edit(_, let revisions) = panel else { return false }
        let base = revisions.first?.value
        let initialTags = base?.tags ?? (revisions.isEmpty ? [suggestedTag].compactMap { $0 } : [])
        return kind != (base?.kind ?? .note) || name != (base?.title ?? "") || savedSecret != (base?.secret ?? "") ||
            editedTags != initialTags ||
            username != (base?.username ?? "") || service != (base?.service ?? "") ||
            certificate != (base?.sshCertificate ?? "") || sshComment != base?.sshComment ||
            hardware != (base?.hardware ?? HardwareInventory()) ||
            (existingSeed != nil && !text.isEmpty)
    }
    @Environment(\.scenePhase) private var phase

    private var isNewEntry: Bool {
        if case .edit(_, let revisions) = panel { return revisions.isEmpty }
        return false
    }

    private var title: String {
        switch panel {
        case .create: "新建离线保险箱"
        case .edit(_, let versions): versions.isEmpty ? "新建条目" : "编辑条目"
        case .password: "修改主密码"
        case .biometrics: "启用本箱生物识别"
        case .backup: "导出加密备份"
        case .restore: preview == nil ? "打开加密备份" : "核对恢复目标"
        }
    }
    private var panelSymbol: String {
        switch panel {
        case .create: "lock.square.stack"
        case .edit: kind.symbol
        case .backup: "archivebox"
        case .restore: "arrow.counterclockwise"
        case .password: "key"
        case .biometrics: "touchid"
        }
    }

    private var panelContext: String {
        switch panel {
        case .restore:
            if let preview { return "已验证备份 · " + preview.name }
            return "输入导出时设置的备份口令"
        case .create: return "本机保险箱"
        default: return model.selected?.name ?? ""
        }
    }
    private var needsNewPassword: Bool {
        switch panel {
        case .create, .password, .backup: return true
        case .restore: return preview?.route == .new || preview?.route == .independent
        case .edit, .biometrics: return false
        }
    }
    private var actionLabel: String {
        switch panel {
        case .restore:
            guard let preview else { return "验证备份" }
            if case .unlock = preview.route { return "解锁目标箱" }
            switch preview.route {
            case .new: return "恢复为「" + preview.name + "」"
            case .independent: return name.isEmpty ? "恢复副本" : "恢复为「" + name + "」"
            case .merge(let box): return preview.hasChanges ? "合并到「" + box.name + "」" : "完成"
            case .unlock: return "解锁目标箱"
            }
        case .backup: return "选择保存位置…"
        case .create: return "创建"
        case .edit(_, let revisions):
            if !revisions.isEmpty { return "保存更改" }
            if kind == .seed && generateWallet { return "验证并保存钱包" }
            return "保存到「" + (model.selected?.name ?? "") + "」"
        default: return "保存"
        }
    }
    private var valid: Bool {
        if model.busy { return false }
        if needsNewPassword && (!VaultPasswordPolicy.accepts(pass) || pass != confirm) { return false }
        switch panel {
        case .create: return !duplicateName && (try? VaultName.display(name)) != nil
        case .edit:
            let titled = !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if kind == .ssh, existingKey == nil {
                return titled && (generatesHardwareSSH || !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            if kind == .seed, model.usesSampleStore { return false }
            if kind == .seed, existingSeed == nil, generateWallet {
                return titled && walletBiometricsReady && walletDraft != nil
            }
            return titled
        case .password, .biometrics: return !current.isEmpty
        case .backup: return (deviceEnabled && !useMasterForBackup) || !current.isEmpty
        case .restore:
            guard let preview else { return !pass.isEmpty }
            switch preview.route {
            case .unlock: return !pass.isEmpty
            case .independent: return !duplicateName && !usesSourceName && (try? VaultName.display(name)) != nil
            default: return true
            }
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VaultHeading(title: title, subtitle: panelContext, symbol: panelSymbol)
            Divider()
            Form {
                switch panel {
                case .create:
                    TextField("保险箱名称", text: $name)
                    Text(duplicateName ? "这个名称已被使用。" : "箱名创建后固定，用于备份和恢复。").font(.caption)
                case .password, .biometrics:
                    SecureField("当前主密码", text: $current)
                case .edit(_, let revisions):
                    Section("条目信息") {
                        Picker("类型", selection: Binding(get: { kind }, set: { choice in
                            if kind != choice {
                                text = ""; certificate = ""; sshComment = nil; hardware = HardwareInventory(); username = ""; service = ""
                                if kind == .seed { walletDraft = nil; walletDraftAuthorized = false; current = "" }
                                if choice == .ssh {
                                    sshKeySource = .generate
                                    hardwareSSH = OfflineStore.biometricsAvailable
                                }
                                kind = choice
                            }
                        })) {
                            ForEach(Entry.Kind.allCases.filter { $0 != .passkey || revisions.first?.value?.kind == .passkey }, id: \.self) {
                                Text($0 == .seed && revisions.isEmpty ? "离线 BIP-39 钱包" : $0.label).tag($0)
                            }
                        }
                        .disabled(!revisions.isEmpty || model.busy)
                        .accessibilityIdentifier("entry.kind")
                        TextField("标题", text: $name).accessibilityIdentifier("entry.title")
                        TextField("标签", text: $tagText, prompt: Text("用逗号分隔多个标签"))
                            .accessibilityIdentifier("entry.tags")
                        if !model.availableTags.isEmpty {
                            Menu("选择已有标签") {
                                ForEach(model.availableTags, id: \.self) { tag in
                                    let selected = editedTags.contains { VaultName.key($0) == VaultName.key(tag) }
                                    Button {
                                        let remaining = editedTags.filter { VaultName.key($0) != VaultName.key(tag) }
                                        tagText = (selected ? remaining : remaining + [tag]).joined(separator: "，")
                                    } label: {
                                        if selected { Label(tag, systemImage: "checkmark") } else { Text(tag) }
                                    }
                                }
                            }
                        }
                    }
                    Section(kind.label) {
                        switch kind {
                        case .note: TextField("正文", text: $text, axis: .vertical).lineLimit(3...8)
                        case .login:
                            TextField("服务域名（可选）", text: $service)
                            TextField("用户名", text: $username)
                            LoginPasswordField(password: $text, copy: { model.copySecret($0) })
                            if model.clipboardSeconds > 0 {
                                Text("剪贴板将在 " + String(model.clipboardSeconds) + " 秒后清除").font(.caption)
                            }
                        case .hardware:
                            TextField("序列号", text: $hardware.serial)
                            SecureField("PIN", text: $hardware.pin)
                            SecureField("PUK", text: $hardware.puk)
                            SecureField("恢复码", text: $hardware.recovery)
                            TextField("已绑定服务", text: $hardware.services)
                        case .passkey: Text("通行密钥由系统注册。私钥字段受保护。")
                        case .totp:
                            TextField("服务域名（可选）", text: $service)
                            TextField("账号", text: $username)
                            SecureField("Base32 密钥或 otpauth 地址", text: $text)
                            if mfaContext != nil {
                                Text("在服务的安全设置中启用验证器，再输入服务提供的密钥。")
                                    .font(.caption).foregroundStyle(.secondary)
                                if let domain = mfaContext?.domain, !domain.isEmpty,
                                   let site = URL(string: "https://" + domain) {
                                    Link("打开 " + domain, destination: site)
                                }
                            }
                        case .environment:
                            TextField("每行一个 NAME=value", text: $text, axis: .vertical).lineLimit(3...8)
                        case .seed: walletEditor
                        case .token: SecureField("API Token", text: $text)
                        case .sshPublic:
                            TextField("OpenSSH 公钥或用户证书", text: $text, axis: .vertical)
                            Button("从文件导入…") { importingCertificate = false; choosingSSHFile = true }
                        case .ssh:
                            if let existingKey {
                                LabeledContent("私钥", value: "只读")
                                if let identity = try? SSHIdentity(existingKey.secret) {
                                    Text(identity.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                                }
                            } else {
                                newSSHKeyFields
                            }
                            TextField("公钥注释（邮箱或名字）", text: sshCommentField)
                                .accessibilityIdentifier("ssh.comment")
                            if existingKey != nil || !generatesHardwareSSH {
                                sshCertificateFields
                            }
                        }
                    }
                    if !revisions.isEmpty {
                        Button("删除条目…", role: .destructive) { deleting = true }
                    }
                case .backup:
                    Section("备份内容") {
                        LabeledContent("当前条目", value: String(model.groups.count))
                        LabeledContent("建议文件名", value: (model.selected?.name ?? "ZeroVault") + ".zvbackup")
                    }
                    Section("验证导出身份") {
                        if deviceEnabled { Toggle("使用当前主密码验证导出", isOn: $useMasterForBackup) }
                        if !deviceEnabled || useMasterForBackup {
                            SecureField("当前主密码", text: $current)
                        } else {
                            Label("选择保存位置前将请求生物识别", systemImage: "touchid")
                        }
                    }
                case .restore:
                    if let preview {
                        Section("备份来源") {
                            LabeledContent("箱名", value: preview.name)
                            DisclosureGroup("保险箱 ID") { Text(preview.sourceID.uuidString).font(.caption.monospaced()).textSelection(.enabled) }
                            if let date = preview.exportedAt { LabeledContent("备份时间", value: date.formatted()) }
                        }
                        Section("本机目标") {
                            switch preview.route {
                            case .new: Text("按原名新建保险箱，并设置本机主密码。")
                            case .independent:
                                Text(restoreAsCopy ? "为备份中的条目和历史设置新的箱名与主密码。" : "本机保险箱与备份的身份或名称不匹配。请为独立副本命名并设置主密码。")
                                TextField("副本名称", text: $name)
                                if usesSourceName { Text(VaultError.copyName.localizedDescription).font(.caption) }
                                else if duplicateName { Text("这个名称已被使用。").font(.caption) }
                            case .unlock(let box): SecureField("「" + box.name + "」的主密码", text: $pass)
                            case .merge(let box): LabeledContent("合并目标", value: box.name)
                            }
                            if preview.route != .independent {
                                Button("改为恢复独立副本…") {
                                    model.run { store in
                                        let plan = try await store.previewIndependentCopy(insteadOf: preview)
                                        return {
                                            self.preview = plan
                                            restoreAsCopy = true
                                            pass = ""; confirm = ""; name = ""
                                        }
                                    }
                                }
                            }
                        }
                        if case .unlock = preview.route { EmptyView() }
                        else {
                            Section("恢复摘要") {
                                if case .merge = preview.route, !preview.hasChanges { Label("已是最新", systemImage: "checkmark.circle") }
                                if !preview.changes.isEmpty {
                                    DisclosureGroup("涉及的条目（" + String(preview.changes.count) + "）") {
                                        ScrollView {
                                            LazyVStack(alignment: .leading) {
                                                ForEach(preview.changes) { change in
                                                    LabeledContent(change.title, value: change.kind.label)
                                                }
                                            }
                                        }.frame(maxHeight: 150)
                                    }
                                }
                                LabeledContent("新增修订", value: String(preview.addedRevisions))
                                if preview.enrichedRevisions > 0 {
                                    LabeledContent("补全标签、收藏或时间的修订", value: String(preview.enrichedRevisions))
                                }
                                LabeledContent("已有修订", value: String(preview.existingRevisions))
                                LabeledContent("新增修订中的删除记录", value: String(preview.incomingDeletions))
                                LabeledContent("合并后待解决的冲突", value: String(preview.conflicts))
                            }
                        }
                    } else {
                        SecureField("备份口令", text: $pass)
                        Toggle("恢复为独立副本", isOn: $restoreAsCopy)
                        if restoreAsCopy { Text("验证备份口令后，另取箱名恢复。").font(.caption) }
                    }
                }
                if needsNewPassword {
                    Section {
                        SecureField(passwordLabel, text: $pass)
                        SecureField("再次输入", text: $confirm)
                        if !confirm.isEmpty && confirm != pass { Text("两次输入的口令不同。").foregroundStyle(.red) }
                    } header: {
                        Text(passwordLabel)
                    } footer: {
                        Text(VaultPasswordPolicy.requirements)
                        if case .backup = panel { Text("请单独保管备份口令。换机恢复时需要使用它。") }
                    }
                }
            }
            .formStyle(.grouped)
            #if os(macOS)
            .scrollIndicators(isNewEntry ? .never : .automatic)
            #endif
            if let error = model.error {
                Text(error).foregroundStyle(.red)
                if case .restore = panel, preview != nil {
                    Button("重新核对目标") {
                        model.run { store in
                            let updated = try await store.preview()
                            return { preview = updated; pass = ""; confirm = ""; current = "" }
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button("取消") { if dirtyEditor { discarding = true } else { model.error = nil; model.panel = nil } }.keyboardShortcut(.cancelAction).disabled(model.busy)
                if model.busy { ProgressView().controlSize(.small) }
                Button(actionLabel, action: submit).vaultAction(prominent: true).keyboardShortcut(.defaultAction).disabled(!valid)
                    .accessibilityIdentifier("form.save")
            }
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: isNewEntry ? 620 : 440, idealWidth: isNewEntry ? 680 : 490,
               minHeight: isNewEntry ? 660 : 420, idealHeight: isNewEntry ? 700 : 530)
        #endif
        .fileImporter(isPresented: $choosingSSHFile, allowedContentTypes: [.data]) { result in
            guard case .edit = panel, model.session != nil, [.ssh, .sshPublic].contains(kind) else { return }
            if importingCertificate {
                guard kind == .ssh, existingKey != nil || !generatesHardwareSSH, !savedSecret.isEmpty else { return }
            } else if kind == .ssh {
                guard existingKey == nil, sshKeySource == .importKey else { return }
            }
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                let limit = 256 * 1024
                guard let data = try file.read(upToCount: limit + 1), data.count <= limit,
                      let contents = String(data: data, encoding: .utf8) else { throw AssetError.key }
                if kind == .sshPublic {
                    text = try SSHPublicIdentity(contents).authorizedKey
                } else if importingCertificate {
                    guard try SSHIdentity(savedSecret).certificateBlob(contents) != nil else { throw AssetError.key }
                    certificate = contents.trimmingCharacters(in: .whitespacesAndNewlines)
                } else {
                    let key = try SSHIdentity(contents)
                    _ = try key.certificateBlob(certificate)
                    text = contents
                }
                model.error = nil
            } catch { if (error as NSError).code != NSUserCancelledError { model.error = error.localizedDescription } }
        }
        .interactiveDismissDisabled(model.busy || dirtyEditor)
        .onChange(of: [name, pass, confirm, current, username, text, tagText, sshComment ?? ""]) { _, _ in model.lastActivity = Date() }
        .onAppear {
            guard !loaded else { return }
            if case .edit(_, let revisions) = panel {
                tagText = revisions.isEmpty ? (suggestedTag ?? "") : (revisions.first?.value?.tags.joined(separator: "，") ?? "")
            }
            if case .edit(_, let revisions) = panel, let value = revisions.first?.value {
                kind = value.kind; certificate = value.sshCertificate ?? ""; hardware = value.hardware ?? HardwareInventory(); service = value.service ?? ""; name = value.title; username = value.username; text = value.hasPrivateKey || value.kind == .seed ? "" : value.secret
                sshComment = value.sshComment
            }
            if let mfaContext, case .edit(let item, let revisions) = panel, revisions.isEmpty, item == mfaContext.item {
                kind = .totp
                name = mfaContext.title + " · MFA"
                service = mfaContext.domain
                username = mfaContext.username
            }
            loaded = true
        }
        .confirmationDialog("放弃未保存的更改？", isPresented: $discarding) {
            Button("放弃更改", role: .destructive) { model.error = nil; model.panel = nil }
            Button("继续编辑", role: .cancel) {}
        }
        .confirmationDialog("从「" + (model.selected?.name ?? "") + "」删除「" + name + "」？", isPresented: $deleting) {
            Button("删除", role: .destructive) { save(nil) }
        }
        .modifier(SheetPrivacy())
    }
    private var passwordLabel: String {
        if case .backup = panel { return "备份口令" }
        return "新主密码"
    }
    private func save(_ entry: Entry?) {
        guard case let .edit(item, revisions) = panel, let session = model.session else { return }
        model.run { store in
            try await store.save(entry, item: item, parents: Set(revisions.map(\.id)), session: session)
            let contents = try await store.contents(session)
            return {
                model.show(contents, session: session, afterEdit: true)
                model.itemID = entry == nil ? nil : item
                model.panel = nil
                if revisions.isEmpty, entry != nil { onCreate(item) }
            }
        }
    }
    private func submit() {
        guard valid else { return }
        let password = pass
        switch panel {
        case .create:
            let label = name
            model.run { store in
                let session = try await store.createAndUnlock(name: label, password: password)
                let boxes = try await store.list()
                return {
                    #if os(macOS)
                    model.sockets?.stop(); model.sockets = nil
                    #endif
                    model.clearClipboard()
                    model.selected = session.box
                    model.session = session
                    model.heads = []; model.deletedTitles = [:]
                    model.itemID = nil
                    model.message = nil
                    model.boxes = boxes
                    model.panel = nil
                }
            }
        case .edit(let item, let revisions):
            let comment = SSHIdentity.normalizedComment(sshComment)
            if kind == .ssh, sshComment != nil, comment == nil {
                model.error = AssetError.sshComment.localizedDescription
                return
            }
            if let existingSeed {
                var entry = existingSeed
                entry.title = name
                entry.tags = editedTags
                if existingSeed.walletAddresses == nil, !text.isEmpty {
                    do { entry.secret = try Mnemonic.validate(text).joined(separator: " ") }
                    catch { model.error = error.localizedDescription; return }
                }
                save(entry)
                return
            }
            if revisions.isEmpty, let session = model.session {
                let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
                let tags = editedTags
                if kind == .seed, generateWallet, let draft = walletDraft {
                    model.run { store in
                        try await store.saveWallet(draft, item: item, title: title, tags: tags, session: session)
                        let contents = try await store.contents(session)
                        return {
                            model.show(contents, session: session, afterEdit: true)
                            model.itemID = item
                            model.panel = nil
                            onCreate(item)
                        }
                    }
                    return
                }
                if kind == .ssh, generatesHardwareSSH {
                    model.run { store in
                        let key = try await store.generateHardwareSSHKey(session, title: title)
                        var entry = Entry(kind: .ssh, title: title, secret: key)
                        entry.tags = tags
                        entry.sshComment = comment
                        try await store.save(entry, item: item, parents: [], session: session)
                        let contents = try await store.contents(session)
                        return {
                            model.show(contents, session: session, afterEdit: true)
                            model.itemID = item
                            model.panel = nil
                            onCreate(item)
                        }
                    }
                    return
                }
            }
            do {
                switch kind {
                case .totp: _ = try TimeCode(text)
                case .sshPublic: _ = try SSHPublicIdentity(text)
                case .ssh: _ = try SSHIdentity(savedSecret).certificateBlob(certificate)
                case .seed: _ = try Mnemonic.validate(text)
                case .environment: _ = try EnvironmentSet.parse(text)
                default: break
                }
                var entry = Entry(kind: kind, title: name, username: [.login, .totp, .passkey].contains(kind) ? username : "", secret: kind == .hardware ? "" : savedSecret)
                entry.tags = editedTags
                if [.login,.totp,.passkey].contains(kind), !service.isEmpty { entry.service = try CredentialDomain.normalize(service) }
                if case .edit(_, let versions) = panel { entry.isFavorite = versions.first?.value?.isFavorite == true }
                if kind == .ssh {
                    entry.sshComment = comment
                    if !certificate.isEmpty { entry.sshCertificate = certificate }
                }
                if kind == .hardware { entry.hardware = hardware }
                save(entry)
            } catch { model.error = error.localizedDescription }
        case .biometrics:
            enableBiometrics(closePanel: true)
        case .password:
            guard let session = model.session else { return }
            let old = current
            model.run { store in
                try await store.changePassword(session, current: old, new: password)
                return { model.lock(); model.message = "主密码已更新，请重新解锁。" }
            }
        case .backup:
            guard let session = model.session else { return }
            let authorization: BackupAuthorization = (deviceEnabled && !useMasterForBackup) ? .biometrics : .masterPassword(current)
            model.run { store in
                let data = try await store.export(session, password: password, authorization: authorization)
                return { model.panel = nil; model.document = BackupDocument(data) }
            }
        case .restore(let data):
            guard let preview else {
                let asCopy = restoreAsCopy
                model.run { store in
                    let plan = try await store.inspect(data, password: password, asCopy: asCopy)
                    return { self.preview = plan; restoreAsCopy = asCopy; pass = ""; confirm = "" }
                }
                return
            }
            if case .unlock = preview.route {
                model.run { store in
                    let plan = try await store.unlockForRestore(preview, password: password)
                    return { self.preview = plan; pass = "" }
                }
                return
            }
            let alias = name
            model.run { store in
                let box = try await store.restore(preview, alias: alias, newPassword: password)
                let boxes = try await store.list()
                return {
                    if case .merge = preview.route, !preview.hasChanges {
                        model.select(box)
                        model.panel = nil
                        model.message = "「" + box.name + "」已是最新。"
                        return
                    }
                    model.lock()
                    model.boxes = boxes
                    model.selected = box
                    model.message = preview.conflicts > 0
                        ? "已恢复「" + box.name + "」。解锁后可在条目列表查看冲突。"
                        : "已恢复「" + box.name + "」，解锁后可查看条目。"
                }
            }
        }
    }
}

private struct CloudSettings: View {
    @ObservedObject var model: OfflineWorkspace
    @Environment(\.dismiss) private var dismiss
    @State private var enabled = false
    @State private var name = ""
    @State private var password = ""
    @State private var problem: String?
    @State private var working = false
    @State private var choosePassword = false
    @State private var transfer: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: "iCloud 同步", subtitle: model.selected?.name ?? "", symbol: "icloud")
            if let service = model.cloud, let store = model.store {
                Form {
                    if let session = model.session {
                        Section("当前保险箱 · " + session.box.name) {
                            Text(enabled ? "已绑定 iCloud 账号。保存条目后自动同步，解锁期间也会定期检查变更。" : "开启后，加密的修订将上传到当前 iCloud 私有数据库。")
                            Button(enabled ? "立即同步" : "为本箱开启同步") {
                                sync(session, store: store, enable: !enabled)
                            }
                            if enabled {
                                Button("暂停本箱同步") {
                                    Task {
                                        do {
                                            try await store.pauseSync(session.box)
                                            await model.refreshCloudDomain(session)
                                            enabled = false
                                            model.cloudStatus = "本箱已暂停同步"
                                        }
                                        catch { problem = error.localizedDescription }
                                    }
                                }
                            }
                            if model.cloudStatus == VaultSyncError.passwords.localizedDescription {
                                Button("选择要保留的主密码…") { choosePassword = true }
                            }
                        }
                    }
                    Section("从 iCloud 添加保险箱") {
                        TextField("原保险箱名称", text: $name)
                        SecureField("主密码", text: $password)
                        Button("验证并下载") {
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
                if let status = problem ?? model.cloudStatus { Text(status).font(.callout) }
            } else {
                Text("此构建未配置 iCloud 容器。离线保险箱与文件备份可正常使用。")
            }
            HStack {
                if working || model.cloudBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.cancelAction).disabled(working)
            }
        }.padding(24)
        #if os(macOS)
        .frame(width: 480, height: model.cloud == nil ? 230 : 490)
        #endif
        .onDisappear { transfer?.cancel() }
        .interactiveDismissDisabled(working)
        .task { if let box = model.selected { enabled = (try? await model.store?.syncEnabled(box)) == true } }
        .confirmationDialog("两端改过主密码。此选择会更新另一端的主密码信封。", isPresented: $choosePassword) {
            if let session = model.session, let store = model.store {
                Button("保留本机主密码") { sync(session, store: store, choice: .local) }
                Button("采用云端主密码") { sync(session, store: store, choice: .cloud) }
            }
            Button("取消", role: .cancel) {}
        }
    }

    private func sync(_ session: Session, store: OfflineStore, enable: Bool = false, choice: PasswordChoice = .automatic) {
        working = true
        problem = nil
        Task {
            await model.synchronize(session, enable: enable, choice: choice)
            enabled = (try? await store.syncEnabled(session.box)) == true
            working = false
        }
    }
}

private struct AssetSummary: View {
    let entry: Entry
    let revision: Revision
    @ObservedObject var model: OfflineWorkspace
    @Binding var deviceEnabled: Bool
    let singleVersion: Bool
    @State private var revealed: Entry?
    @State private var privateKeyPreview: String?
    @State private var receivingAddresses: WalletAddresses?
    @State private var invalidAddresses = false
    @Environment(\.scenePhase) private var phase
    private var reveal: some View {
        Button(revealed == nil ? (entry.kind == .seed ? "通过生物识别验证…" : "验证并查看…") : "结束查看") {
            if revealed != nil { revealed = nil; return }
            guard let session = model.session else { return }
            model.run { core in
                let value = try await core.revealProtected(revision, session: session)
                return { revealed = value }
            }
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
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.caption.weight(.medium)).foregroundStyle(.secondary)
            Text(value).font(.callout.monospaced()).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier(identifier)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 4)
    }

    private func accessSSHPrivateKey(copy: Bool) {
        guard deviceEnabled, singleVersion, let session = model.session else { return }
        model.run { core in
            let material = try await core.revealSSHPrivateKey(revision, session: session)
            return {
                guard deviceEnabled, model.itemID == revision.item,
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
            if !singleVersion {
                Label("解决冲突后可查看或复制私钥", systemImage: "lock")
                    .foregroundStyle(.secondary)
            } else if deviceEnabled {
                HStack {
                    Button(privateKeyPreview == nil ? "验证并查看私钥…" : "结束查看") {
                        if privateKeyPreview == nil {
                            accessSSHPrivateKey(copy: false)
                        } else {
                            privateKeyPreview = nil
                        }
                    }
                    Button("验证并复制私钥…") { accessSSHPrivateKey(copy: true) }
                }
                .disabled(model.busy)

                if let privateKeyPreview {
                    HoldToRevealSecret(secret: privateKeyPreview, title: "按住查看私钥", hiddenLabel: "私钥已隐藏")
                }
            } else if OfflineStore.biometricsAvailable {
                Button("启用生物识别以访问私钥…") { model.panel = .biometrics }
            } else {
                Label("查看和复制私钥需要支持生物识别的设备", systemImage: "lock")
                    .foregroundStyle(.secondary)
            }
        }
        .task(id: privateKeyPreview != nil) {
            guard privateKeyPreview != nil else { return }
            do { try await Task.sleep(for: .seconds(20)) } catch { return }
            privateKeyPreview = nil
        }
        .onChange(of: deviceEnabled && singleVersion) { _, available in
            if !available { privateKeyPreview = nil }
        }
        .onChange(of: phase) { _, phase in if phase != .active { privateKeyPreview = nil } }
        .onDisappear { privateKeyPreview = nil }
    }

    var body: some View {
        switch entry.kind {
        case .hardware:
            LabeledContent("序列号", value: entry.hardware?.serial ?? "")
            LabeledContent("已绑定服务", value: entry.hardware?.services ?? "")
            reveal
            if let h = revealed?.hardware {
                LabeledContent("PIN", value: h.pin); LabeledContent("PUK", value: h.puk)
                LabeledContent("恢复码", value: h.recovery)
            }
        case .token: Button("复制 API Token") { model.copySecret(entry.secret) }
        case .totp:
            if let token = try? TimeCode(entry.secret) {
                TimelineView(.periodic(from: .now, by: 1)) { tick in
                    let code = token.code(at: tick.date)
                    Text(code.count == 6 ? String(code.prefix(3)) + " " + code.suffix(3) : code)
                        .monospacedDigit().font(.title2)
                    Button("复制验证码") {
                        let now = Date()
                        model.copySecret(token.code(at: now), lifetime: token.period - Int(now.timeIntervalSince1970) % token.period)
                    }
                    let remaining = token.period - Int(tick.date.timeIntervalSince1970) % token.period
                    HStack {
                        ZStack {
                            Circle().stroke(.quaternary, lineWidth: 2)
                            Circle().trim(from: 0, to: CGFloat(remaining) / CGFloat(token.period))
                                .stroke(.tint, lineWidth: 2).rotationEffect(.degrees(-90))
                        }.frame(width: 14, height: 14).accessibilityHidden(true)
                        Text(String(remaining) + " 秒后刷新").monospacedDigit()
                    }.font(.caption).foregroundStyle(.secondary)
                }
            }
        case .sshPublic:
            if let key = try? SSHPublicIdentity(entry.secret) {
                LabeledContent("格式", value: key.algorithm)
                codeField("指纹", value: key.fingerprint, identifier: "ssh.fingerprint")
                codeField(key.isCertificate ? "证书" : "公钥", value: key.authorizedKey, identifier: "ssh.publicKey")
                Button("复制公钥或证书") { model.copySecret(key.authorizedKey) }
            }
        case .ssh:
            if let key = try? SSHIdentity(entry.secret) {
                let publicKey = key.authorizedKey(comment: entry.sshComment ?? key.importedComment)
                codeField("指纹", value: key.fingerprint, identifier: "ssh.fingerprint")
                codeField("公钥", value: publicKey, identifier: "ssh.publicKey")
                Button("复制公钥") { model.copySecret(publicKey) }
                if key.isDeviceBound {
                    Label("Secure Enclave 持有私钥", systemImage: "cpu").foregroundStyle(.secondary)
                } else {
                    softwareSSHPrivateKey
                }
            }
        case .environment: Text((try? EnvironmentSet.parse(entry.secret).keys.sorted().joined(separator: "、")) ?? "")
        case .passkey: LabeledContent("服务", value: entry.service ?? ""); LabeledContent("账号", value: entry.username)
        case .seed:
            if model.usesSampleStore {
                Label("示例钱包无法收款", systemImage: "wallet.bifold")
                    .accessibilityIdentifier("wallet.sample")
                ForEach(WalletAddresses.Chain.allCases, id: \.self) { chain in
                    LabeledContent(chain.rawValue, value: chain.rawValue + "-DEMO-ADDRESS")
                }
            } else {
                if let receivingAddresses {
                    Text("主网收款地址").font(.headline)
                    WalletAddressRows(addresses: receivingAddresses, copy: { model.copySecret($0) })
                } else if invalidAddresses {
                    Label("收款地址与助记词无法核对，请检查备份来源。", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.secondary)
                } else if entry.walletAddresses != nil && !entry.hasWalletRecoveryVerification {
                    if OfflineStore.biometricsAvailable, deviceEnabled, let session = model.session {
                        Button("验证助记词访问后显示收款地址…") {
                            model.run { store in
                                try await store.verifyWalletRecovery(revision, session: session)
                                let contents = try await store.contents(session)
                                return { model.show(contents, session: session, afterEdit: true) }
                            }
                        }.disabled(model.busy)
                    } else {
                        Text("验证助记词访问后才能使用收款地址。可通过加密备份在支持生物识别的设备上恢复并验证。")
                            .foregroundStyle(.secondary)
                    }
                }
                LabeledContent("BIP-39 助记词", value: String(entry.secret.split(whereSeparator: \.isWhitespace).count) + " 词")
                    .task(id: entry.hasWalletRecoveryVerification) { await checkReceivingAddresses() }
                if deviceEnabled {
                    reveal
                    if let value = revealed { HoldToRevealSecret(secret: value.secret) }
                } else if OfflineStore.biometricsAvailable {
                    Button("启用生物识别以查看助记词…") { model.panel = .biometrics }
                } else {
                    Label("查看助记词需要支持生物识别的设备", systemImage: "lock")
                        .foregroundStyle(.secondary)
                }
            }
        default: EmptyView()
        }
    }
}

#if os(macOS)
private struct SSHSignatureAction: View {
    let key: SSHIdentity
    let title: String
    let deviceEnabled: Bool
    @ObservedObject var model: OfflineWorkspace

    private var setupRequired: Bool { !key.isDeviceBound && !deviceEnabled }

    var body: some View {
        Button {
            if setupRequired { model.panel = .biometrics; return }
            if model.sockets == nil { model.startSockets() }
            guard let sockets = model.sockets else { return }
            let publicKey = key.authorizedKey(comment: nil)
            model.run { _ in
                try await sockets.testSignature(publicKey: publicKey)
                return { model.message = "「" + title + "」已通过 OpenSSH 签名验证。" }
            }
        } label: {
            if setupRequired {
                Label("启用生物识别以签名…", systemImage: "touchid")
            } else {
                Label("模拟 git push / SSH 签名", systemImage: "terminal")
            }
        }
        .vaultAction(prominent: true)
        .accessibilityIdentifier("ssh.sign")
        .disabled(model.busy || !key.isAvailableOnThisDevice || (setupRequired && !OfflineStore.biometricsAvailable))
        .help(setupRequired ? "软件密钥签名需要先为此保险箱启用生物识别。" :
              key.isAvailableOnThisDevice ? "使用 ssh-add -T 进行本机签名验证" : "此硬件密钥需要原设备及其生物识别")
    }
}

private struct SSHSigningAudit: View {
    let session: Session
    let item: UUID
    @ObservedObject var model: OfflineWorkspace
    @State private var events: [SSHSigningEvent] = []

    var body: some View {
        VaultDetailSection(title: "SSH Agent 实时签名审计日志") {
            if events.isEmpty {
                Label("当前会话暂无成功签名记录", systemImage: "clock")
                    .foregroundStyle(.secondary)
            }
            ForEach(events.prefix(12)) { event in
                LabeledContent(event.process) {
                    Text(event.time.formatted(date: .omitted, time: .standard)).monospacedDigit()
                }
            }
        }
        .task(id: session) {
            while !Task.isCancelled {
                guard let store = model.store, let latest = try? await store.sshAudit(session, item: item) else { return }
                if !Task.isCancelled { events = latest }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }
}

private struct DeveloperSettings: View {
    @ObservedObject var model: OfflineWorkspace
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: "本机 SSH 与 CLI", subtitle: model.selected?.name ?? "", symbol: "terminal", color: .indigo)
            Divider()
            if let sockets = model.sockets {
                Text("SSH_AUTH_SOCK").font(.headline)
                Text(sockets.agentURL.path).monospaced().textSelection(.enabled)
                Text("zv 命令").font(.headline)
                Text(Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/zv").path).monospaced().textSelection(.enabled)
                Text("ZV_SOCKET").font(.headline)
                Text(sockets.cliURL.path).monospaced().textSelection(.enabled)
                Button("停止并锁定") { model.lock(); dismiss() }
            } else {
                Text("仅当前箱可用。签名和变量注入需要已启用的设备生物识别，每次请求单独授权。")
                Button("启动本机代理") { model.startSockets() }
            }
            if let error = model.error { Text(error).foregroundStyle(.red) }
            HStack { Spacer(); Button("完成") { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(24).frame(width: 480)
    }
}
#endif

private extension RestorePreview.Change.Kind {
    var label: String {
        switch self {
        case .added: "新增"
        case .updated: "更新"
        case .deleted: "删除"
        case .conflict: "冲突"
        }
    }
}
