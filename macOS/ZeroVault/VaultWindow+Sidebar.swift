import SwiftUI
import VaultCore

extension VaultWindow {
    func sidebarSelectionMark(_ selected: Bool) -> some View {
        Image(systemName: "checkmark").font(.caption.weight(.semibold)).foregroundStyle(.tint)
            .opacity(selected ? 1 : 0).accessibilityHidden(true)
    }

    var listTitle: String {
        if deletedOnly { return L("已删除条目") }
        if conflictsOnly { return favoritesOnly ? L("收藏中的冲突") : L("版本冲突") }
        if favoritesOnly { return L("个人收藏") }
        if let domainFilter { return domainFilter == .enclave ? L("硬件隔区") : domainFilter.localizedTitle }
        #if os(macOS)
        if recents.isBrowsing { return L("最近使用") }
        #endif
        if let collection { return collection.title }
        return tagGroup == .all ? L("全部项目") : tagGroupTitle
    }
    var tagGroupTitle: String {
        switch tagGroup {
        case .all: L("全部标签")
        case .untagged: L("无标签")
        case .named(let name): name
        }
    }
    private func tagGroupButton(_ title: String, _ group: TagGroup) -> some View {
        #if os(macOS)
        let selected = destination == .vault && tagGroup.identifier == group.identifier && !deletedOnly
        #else
        let selected = tagGroup.identifier == group.identifier && !deletedOnly
        #endif
        return Button {
            resetFilters()
            tagGroup = group
            libraryColumn = .content
        } label: {
            HStack(spacing: 7) {
                Image(systemName: group == .untagged ? "tag.slash" : "tag")
                    .foregroundStyle(VaultPalette.teal)
                    .frame(width: 17).accessibilityHidden(true)
                Text(title)
                    .fontWeight(selected ? .semibold : .regular)
                    .lineLimit(2)
                Spacer(minLength: 0)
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
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityIdentifier(group.identifier)
    }

    #if os(macOS)
    private func sidebarFilter(_ title: String, symbol: String, color: Color, count: Int? = nil,
                               selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 7) {
                Image(systemName: symbol)
                    .symbolRenderingMode(.monochrome)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(selected ? Color.primary : color)
                    .frame(width: 17).accessibilityHidden(true)
                Text(title).fontWeight(selected ? .semibold : .regular).lineLimit(1)
                Spacer(minLength: 0)
                if let count {
                    Text(count.formatted()).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
            .vaultSidebarRow(selected: selected)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var workspaceNavigation: some View {
        VStack(spacing: 2) {
            sidebarFilter(L("保险箱"), symbol: "lock.square.stack", color: VaultPalette.steel,
                          selected: destination == .vault) {
                desktopNavigation.select(.vault)
            }
            .keyboardShortcut("1", modifiers: .command)
            .accessibilityIdentifier("sidebar.vault")
            sidebarFilter(L("访问管理"), symbol: "person.badge.key", color: VaultPalette.teal,
                          count: model.pendingApprovalCount == 0 ? nil : model.pendingApprovalCount,
                          selected: destination.isAccess) {
                desktopNavigation.select(.access(nil))
            }
            .keyboardShortcut("2", modifiers: .command)
            .accessibilityIdentifier("sidebar.access")
            sidebarFilter(L("活动记录"), symbol: "list.bullet.rectangle", color: VaultPalette.verification,
                          selected: destination == .activity) {
                desktopNavigation.select(.activity)
            }
            .keyboardShortcut("3", modifiers: .command)
            .accessibilityIdentifier("sidebar.activity")
        }
        .padding(.horizontal, 10).padding(.bottom, 8)
    }

    private var workspaceSidebarSections: some View {
        let groups = model.groups
        let sections: [(String, [LibraryCollection])] = [
            (L("身份"), [.kind(.login), .kind(.secret), .kind(.passkey), .kind(.totp)]),
            (L("开发"), [.enclaveSSH, .softwareSSH, .kind(.environment)]),
            (L("数字资产"), [.kind(.seed)])
        ]
        return Group {
            sidebarGroup(L("常用")) {
                sidebarFilter(L("全部"), symbol: "square.stack", color: VaultPalette.steel, count: groups.count,
                              selected: destination == .vault && collection == nil && tagGroup == .all && domainFilter == nil
                                && !favoritesOnly && !recents.isBrowsing && !conflictsOnly && !deletedOnly) {
                    resetFilters()
                    libraryColumn = .content
                }.accessibilityIdentifier("library.all")
                sidebarFilter(L("个人收藏"), symbol: "star.fill", color: VaultPalette.brass,
                              count: groups.count { $0.versions.contains { $0.value?.isFavorite == true } },
                              selected: destination == .vault && favoritesOnly) {
                    resetFilters()
                    favoritesOnly = true
                    libraryColumn = .content
                }
                sidebarFilter(L("最近"), symbol: "clock", color: VaultPalette.steel,
                              count: groups.count { recents.ids.contains($0.item) },
                              selected: destination == .vault && recents.isBrowsing && !deletedOnly) {
                    resetFilters()
                    recents.isBrowsing = true
                    libraryColumn = .content
                }.accessibilityIdentifier("library.recent")
            }
            sidebarFilter(L("共享保险箱"), symbol: "person.2", color: VaultPalette.steel, selected: false) {
                model.showingSharedVaults = true
            }.accessibilityIdentifier("sharing.open")
            ForEach(sections, id: \.0) { title, collections in
                sidebarGroup(title) {
                    ForEach(collections, id: \.self) { item in collectionButton(item) }
                }
            }
        }
    }

    private func collectionButton(_ item: LibraryCollection) -> some View {
        let count = model.groups.count { group in group.versions.contains { $0.value.map(item.contains) == true } }
        let type = item.appearance
        return sidebarFilter(item.title, symbol: type.symbol, color: type.color, count: count,
                             selected: destination == .vault && collection == item) {
            resetFilters()
            collection = item
            libraryColumn = .content
        }
    }

    private var workspaceSidebarHeader: some View {
        HStack(spacing: 6) {
            VaultMark(size: 24)
            Text("ZeroVault").font(.headline).fixedSize()
            Spacer(minLength: 0)
            if model.session != nil {
                VaultIconAction(L("命令面板"), systemImage: "command", color: VaultPalette.steel) { openTool(.command) }
                VaultIconAction(L("锁定"), systemImage: "lock", color: VaultPalette.steel) { model.lock() }
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
    }

    private var syncSymbol: String {
        switch model.syncState {
        case .passwordConflict, .remoteMissing, .unsupportedFormat, .error: "exclamationmark.icloud.fill"
        case .synced: "checkmark.icloud.fill"
        default: "icloud"
        }
    }

    private var syncColor: Color {
        switch model.syncState {
        case .passwordConflict, .remoteMissing, .unsupportedFormat, .error: VaultPalette.danger
        case .syncing: VaultPalette.info
        case .synced: VaultPalette.success
        case .paused: VaultPalette.warning
        case .idle: VaultPalette.steel
        }
    }

    private func connectionLabel(_ title: String, status: String, symbol: String, color: Color) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).foregroundStyle(color).frame(width: 18).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.medium))
                Text(status).font(.footnote).foregroundStyle(.secondary)
            }
            .lineLimit(1)
            Spacer(minLength: 0)
        }.contentShape(Rectangle()).help(status)
    }
    #endif

    var sidebar: some View {
        #if os(macOS)
        desktopSidebar
            .navigationSplitViewColumnWidth(min: 194, ideal: 224, max: 290)
        #else
        List(selection: Binding(get: { model.selected?.id }, set: { id in
            if let box = model.boxes.first(where: { $0.id == id }) { model.select(box) }
        })) {
            Section(L("我的保险箱")) {
                ForEach(model.boxes) { box in
                    NavigationLink(value: box.id) { sidebarBoxLabel(box) }
                }
                if model.directoryNeedsAttention { directoryDiagnostics }
            }
            if model.session != nil {
                Section(L("安全域")) {
                    domainButton(.enclave)
                    domainButton(model.cloudDomainEnabled ? .cloud : .local)
                }
            }
            if model.session != nil && !model.heads.isEmpty {
                Section(L("标签")) { sidebarTags }
            }
            Section(L("连接")) {
                Button { showingCloud = true } label: {
                    Label(model.syncDisplayName, systemImage: model.activeSyncBackend.symbol)
                }.disabled(model.session == nil)
            }.buttonStyle(.borderless).disabled(model.busy)
        }
        .listStyle(.sidebar)
        .navigationTitle("ZeroVault")
        .navigationSplitViewColumnWidth(min: 175, ideal: 208, max: 290)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(alignment: .leading, spacing: 2) {
                Divider()
                if model.session != nil {
                    Text(L("安全工具与审计")).font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                        .padding(.bottom, 2).accessibilityAddTraits(.isHeader)
                    Button { openTool(.generator) } label: {
                        Label(L("密码与密钥生成器"), systemImage: "wand.and.stars").vaultSidebarAction()
                    }
                    Button { openTool(.audit) } label: {
                        Label(L("安全健康度"), systemImage: "checkmark.shield").vaultSidebarAction()
                    }
                    Divider().padding(.vertical, 3)
                }
                sidebarSetupActions
            }
            .buttonStyle(.borderless).controlSize(.large)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16).padding(.bottom, 8)
            .background(.bar)
            .disabled(!model.ready || model.busy)
        }
        #endif
    }

    private func sidebarBoxLabel(_ box: Box) -> some View {
        let active = model.session?.box == box
        return HStack(spacing: 8) {
            VaultGlyph(symbol: active ? "lock.open" : "lock", color: active ? VaultPalette.teal : VaultPalette.steel, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(box.name).font(.callout.weight(.medium)).lineLimit(1)
                Text(active ? L("已解锁") : L("已锁定")).font(.footnote).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
    }

    @ViewBuilder private var sidebarTags: some View {
        tagGroupButton(L("全部标签"), .all)
        ForEach(model.availableTags, id: \.self) { tagGroupButton($0, .named($0)) }
        tagGroupButton(L("无标签"), .untagged)
    }

    @ViewBuilder private var sidebarSetupActions: some View {
        Button { model.panel = .create } label: {
            Label(L("新建保险箱"), systemImage: "plus.circle").vaultSidebarAction()
        }
        Button { openBackup() } label: {
            Label(L("从备份恢复"), systemImage: "arrow.counterclockwise").vaultSidebarAction()
        }
        Button { showingCloudImport = true } label: {
            Label(L("从云端添加保险箱"), systemImage: "icloud.and.arrow.down").vaultSidebarAction()
        }
    }

    #if os(macOS)
    private func sidebarGroup<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                .padding(.horizontal, 6).padding(.bottom, 2)
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }

    var sidebarBoxMenu: some View {
        Menu {
            ForEach(model.boxes) { box in
                Button { model.select(box) } label: {
                    if model.selected == box {
                        Label(box.name, systemImage: "checkmark")
                    } else {
                        Text(box.name)
                    }
                }
            }
        } label: {
            HStack(spacing: 8) {
                if let selected = model.selected {
                    sidebarBoxLabel(selected)
                } else {
                    Text(L("选择保险箱"))
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 10).padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 11))
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .help(L("切换保险箱"))
        .accessibilityLabel(L("切换保险箱"))
        .accessibilityValue(model.selected.map {
            model.session?.box == $0 ? L("%@，已解锁", $0.name) : L("%@，已锁定", $0.name)
        } ?? L("未选择"))
        .accessibilityIdentifier("sidebar.vaultSwitcher")
        .disabled(model.busy || model.panel != nil || model.exporting)
    }

    var desktopSidebar: some View {
        VStack(spacing: 0) {
            workspaceSidebarHeader
            sidebarBoxMenu.padding(.horizontal, 12).padding(.bottom, 6)
            if model.session != nil {
                workspaceNavigation
                Divider()
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 15) {
                    if model.directoryNeedsAttention { directoryDiagnostics }
                    if model.session != nil {
                        workspaceSidebarSections
                        sidebarGroup(L("安全工具")) {
                            sidebarFilter(L("凭据生成器"), symbol: "wand.and.stars", color: VaultPalette.steel,
                                          selected: destination == .generator) { openTool(.generator) }
                            sidebarFilter(L("安全健康度"), symbol: "checkmark.shield", color: VaultPalette.teal,
                                          selected: destination == .audit) { openTool(.audit) }
                        }
                        sidebarGroup(L("安全域")) {
                            domainButton(.enclave)
                            domainButton(model.cloudDomainEnabled ? .cloud : .local)
                        }
                        let extraKinds: [Entry.Kind] = [.sharedNote, .sshPublic, .hardware]
                        let present = extraKinds.filter { kind in model.heads.contains { $0.value?.kind == kind } }
                        if !present.isEmpty {
                            sidebarGroup(L("其他条目")) {
                                ForEach(present, id: \.self) { collectionButton(.kind($0)) }
                            }
                        }
                        if !model.heads.isEmpty { sidebarGroup(L("标签")) { sidebarTags } }
                    }
                }
                .padding(.horizontal, 10).padding(.vertical, 10)
            }
            .scrollBounceBehavior(.basedOnSize)
            .accessibilityIdentifier("library.sidebar")
            Divider()
            desktopSidebarFooter
        }
        .foregroundStyle(Color(nsColor: .labelColor))
        .background(VaultPalette.sidebar)
    }

    private var desktopSidebarFooter: some View {
        VStack(alignment: .leading, spacing: 5) {
            if model.session != nil || model.sockets != nil {
                HStack(spacing: 4) {
                    Button { showingDeveloper = true } label: {
                        connectionLabel(L("接入方式"), status: model.sockets == nil ? L("代理未启动") : L("代理运行中"),
                                        symbol: "terminal", color: VaultPalette.teal)
                    }
                    Toggle(L("本机 SSH、CLI 与 MCP 代理"), isOn: Binding(
                        get: { model.sockets != nil },
                        set: { enabled in
                            if enabled { model.startSockets() } else { confirmingAgentStop = true }
                        }))
                        .labelsHidden().toggleStyle(.switch).controlSize(.small).tint(.green)
                        .help(model.sockets == nil ? L("启动本机 SSH、CLI 与 MCP 代理") : L("停止代理并锁定当前箱…"))
                }
                .padding(8)
                .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
                if model.pendingApprovalCount > 0 {
                    Button { if model.session == nil { model.showApprovalInbox() } else { desktopNavigation.select(.access(nil)) } } label: {
                        Label(L("待审批（%d）", model.pendingApprovalCount), systemImage: "bell.badge.fill")
                    }
                }
            }
            HStack(spacing: 4) {
                Button {
                    model.dismissedSyncAlert = nil
                    showingCloud = true
                } label: {
                    connectionLabel(model.syncDisplayName,
                                    status: model.cloudConnectionStatus,
                                    symbol: syncSymbol, color: syncColor)
                }.disabled(model.session == nil)
                if let session = model.session, model.cloudDomainEnabled, !model.hasDamagedRevisions {
                    if model.cloudBusy {
                        ProgressView().controlSize(.small).accessibilityLabel(L("正在同步"))
                    } else {
                        VaultIconAction(L("立即同步"), systemImage: "arrow.triangle.2.circlepath") {
                            Task { await model.synchronize(session, manual: true) }
                        }
                    }
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 10).padding(.vertical, 8)
        .disabled(!model.ready || model.busy)
        .confirmationDialog(L("停止本机代理并锁定当前保险箱？"), isPresented: $confirmingAgentStop) {
            Button(L("停止并锁定")) { model.stopSockets(); model.lock() }
            Button(L("取消"), role: .cancel) {}
        }
    }
    #endif

}
