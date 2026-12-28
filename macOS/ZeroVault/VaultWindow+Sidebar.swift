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
                Text(title).fontWeight(selected ? .semibold : .regular)
                    .lineLimit(2).minimumScaleFactor(0.9)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if let count {
                    Text(count.formatted()).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        .fixedSize()
                }
            }
            .vaultSidebarRow(selected: selected)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func workspaceTab(_ title: String, count: Int? = nil, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 3) {
                Text(title)
                    .font(.caption.weight(selected ? .semibold : .medium))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                if let count, count > 0 {
                    Text(count.formatted())
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(selected ? Color.white.opacity(0.22) : VaultPalette.accent.opacity(0.16), in: Capsule())
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 5)
            .padding(.horizontal, 4)
            .foregroundStyle(selected ? Color.white : Color.secondary)
            .background(selected ? VaultPalette.accent : Color.clear, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var workspaceNavigation: some View {
        HStack(spacing: 2) {
            workspaceTab(L("保险箱"), selected: destination == .vault) {
                desktopNavigation.select(.vault)
            }
            .keyboardShortcut("1", modifiers: .command)
            .accessibilityIdentifier("sidebar.vault")
            workspaceTab(L("访问"), count: model.pendingApprovalCount == 0 ? nil : model.pendingApprovalCount,
                         selected: destination.isAccess) {
                desktopNavigation.select(.access(nil))
            }
            .keyboardShortcut("2", modifiers: .command)
            .accessibilityIdentifier("sidebar.access")
            workspaceTab(L("活动"), selected: destination == .activity) {
                desktopNavigation.select(.activity)
            }
            .keyboardShortcut("3", modifiers: .command)
            .accessibilityIdentifier("sidebar.activity")
        }
        .padding(2)
        .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .padding(.horizontal, 12).padding(.bottom, 8)
    }

    private var workspaceSidebarSections: some View {
        let groups = model.groups
        let extraKinds: [Entry.Kind] = [.sharedNote, .sshPublic, .hardware]
        let presentExtras = extraKinds.filter { kind in model.heads.contains { $0.value?.kind == kind } }
        let collections: [LibraryCollection] = [
            .kind(.login), .kind(.secret), .kind(.passkey),
            .kind(.ssh), .kind(.environment), .kind(.seed)
        ] + presentExtras.map { .kind($0) }
        return Group {
            VStack(alignment: .leading, spacing: 2) {
                sidebarFilter(L("全部"), symbol: "square.stack", color: VaultPalette.steel, count: groups.count,
                              selected: destination == .vault && collection == nil && tagGroup == .all && domainFilter == nil
                                && !favoritesOnly && !recents.isBrowsing && !conflictsOnly && !deletedOnly) {
                    resetFilters()
                    libraryColumn = .content
                }.accessibilityIdentifier("library.all")
                sidebarFilter(L("个人收藏"), symbol: "star.fill", color: VaultPalette.brass,
                              count: groups.count { $0.versions.contains { $0.value?.isFavorite == true } },
                              selected: destination == .vault && favoritesOnly && !deletedOnly) {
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
                sidebarFilter(L("已删除"), symbol: "trash", color: .orange,
                              count: model.deletedCount, selected: destination == .vault && deletedOnly) {
                    resetFilters()
                    deletedOnly = true
                    libraryColumn = .content
                }.accessibilityIdentifier("library.deleted")
            }
            DisclosureGroup(isExpanded: $sidebarTypesExpanded) {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(collections, id: \.self) { item in collectionButton(item) }
                }
                .padding(.top, 2)
            } label: {
                Text(L("类型"))
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)
            }
            .disclosureGroupStyle(ClickableDisclosureGroupStyle())
            .padding(.horizontal, 4)
        }
    }

    private func collectionButton(_ item: LibraryCollection) -> some View {
        let count = model.groups.count { group in group.versions.contains { $0.value.map(item.contains) == true } }
        let type = item.appearance
        return sidebarFilter(item.title, symbol: type.symbol, color: type.color, count: count,
                             selected: destination == .vault && collection == item && !deletedOnly) {
            resetFilters()
            collection = item
            libraryColumn = .content
        }
    }

    private var syncSymbol: String {
        switch model.vaultSyncPresentation {
        case .attention: "exclamationmark.icloud.fill"
        case .synced: "checkmark.icloud.fill"
        default: "icloud"
        }
    }

    private var syncColor: Color {
        switch model.vaultSyncPresentation {
        case .attention: VaultPalette.danger
        case .syncing: VaultPalette.info
        case .synced: VaultPalette.success
        case .paused: VaultPalette.warning
        case .off, .pending: VaultPalette.steel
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
        }
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .help(status)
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

    #if os(macOS)
    private func unlockedIcon(fraction: Double, size: CGFloat) -> some View {
        let width = size / 14
        return ZStack {
            Circle().stroke(lineWidth: width).opacity(0.18)
            Circle().trim(from: 0, to: fraction)
                .stroke(style: StrokeStyle(lineWidth: width, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Image(systemName: "lock.open").font(.system(size: size * 0.46, weight: .medium))
        }
        .padding(width / 2)
        .frame(width: size, height: size)
    }

    // Native menu items need a single image for the lock and its countdown.
    private func menuLockIcon(_ session: Session?) -> Image {
        guard let session else { return Image(systemName: "lock") }
        let renderer = ImageRenderer(content: unlockedIcon(fraction: session.remainingLockFraction, size: 18))
        renderer.scale = 2
        guard let image = renderer.nsImage else { return Image(systemName: "lock.open") }
        image.isTemplate = true
        return Image(nsImage: image)
    }
    #endif

    private func sidebarBoxLabel(_ box: Box) -> some View {
        let session = model.unlockedSessions[box.id]
        return HStack(spacing: 8) {
            if let session, session.box == box {
                #if os(macOS)
                unlockedIcon(fraction: session.remainingLockFraction, size: 30).foregroundStyle(VaultPalette.teal)
                #else
                VaultGlyph(symbol: "lock.open", color: VaultPalette.teal, size: 30)
                #endif
            } else {
                VaultGlyph(symbol: "lock", color: VaultPalette.steel, size: 30)
            }
            Text(verbatim: box.name).font(.callout.weight(.medium))
                .lineLimit(1).minimumScaleFactor(0.9).truncationMode(.middle)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(session?.box == box ? L("%@，已解锁", box.name) : L("%@，已锁定", box.name))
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
        let sessions = model.unlockedSessions
        return Menu {
            if !model.boxes.isEmpty {
                Picker(L("切换保险箱"), selection: Binding(
                    get: { model.selected },
                    set: { if let box = $0 { model.select(box) } }
                )) {
                    ForEach(model.boxes) { box in
                        let minutes = sessions[box.id]?.remainingMinutes ?? 0
                        let status = minutes > 0 ? L("已解锁 · 剩余 %d 分钟", minutes) : L("已锁定")
                        Label { Text(verbatim: box.name) } icon: { menuLockIcon(sessions[box.id]) }
                            .tag(Optional(box))
                            .help(status)
                            .accessibilityLabel([box.name, status].joined(separator: " · "))
                    }
                }
                .pickerStyle(.inline)
                .labelsHidden()
            }
            if model.boxes.isEmpty { sidebarSetupActions } else {
                Divider()
                Menu(L("添加保险箱…")) { sidebarSetupActions }
            }
            Button(L("管理保险箱…")) { [session = model.session] in
                guard let session, model.session == session, !session.isExpired else { return }
                openTool(.manageVault)
            }.disabled(model.session == nil)
            if let session = model.session {
                Button(L("共享保险箱…")) {
                    guard model.session == session, !session.isExpired else { return }
                    model.showingSharedVaults = true
                }
            }
            Button(L("重新载入保险箱目录"), action: model.rescanDirectory)
            if model.keepsVaultsUnlocked {
                Divider()
                Button(L("切换时锁定原箱…")) { model.requestSingleMode() }
            }
        } label: {
            HStack(spacing: 4) {
                if let selected = model.selected {
                    sidebarBoxLabel(selected)
                } else {
                    Text(model.boxes.isEmpty ? L("添加保险箱…") : L("选择保险箱"))
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 7).padding(.vertical, 4)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 11))
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .help([model.selected?.name, model.session.map { L("已解锁 · 剩余 %d 分钟", $0.remainingMinutes) } ?? L("切换保险箱")]
            .compactMap { $0 }.joined(separator: "\n"))
        .accessibilityLabel(L("切换保险箱"))
        .accessibilityValue(model.selected.map {
            model.session?.box == $0 ? L("%@，已解锁", $0.name) : L("%@，已锁定", $0.name)
        } ?? L("未选择"))
        .accessibilityIdentifier("sidebar.vaultSwitcher")
        .sheet(item: $model.switchConfirmation) { request in
            VaultSwitchConfirmation(model: model, request: request).modifier(SheetPrivacy())
        }
        .disabled(model.busy || model.panel != nil || model.exporting)
    }

    private func compactVaultSyncButton(_ session: Session) -> some View {
        let helpText: String = {
            if case .synced(let date) = model.vaultSyncPresentation {
                return "\(L("已同步")) · \(L10n.timestamp(date))"
            }
            let reason = model.syncReason(for: session.box, summary: model.vaultSyncSummary)
            return [model.vaultSyncPresentation.title, reason ?? model.syncDisplayName].joined(separator: " · ")
        }()
        return Group {
            if model.cloudBusy {
                ProgressView()
                    .controlSize(.small)
                    .frame(width: 24, height: 24)
                    .accessibilityLabel(L("正在同步"))
            } else {
                VaultIconAction(helpText, systemImage: syncSymbol, color: syncColor) {
                    model.dismissedSyncAlert = nil
                    showingCloud = true
                }
            }
        }
        .accessibilityIdentifier("sidebar.vaultSync")
        .disabled(model.busy)
    }

    var desktopSidebar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 4) {
                TimelineView(.periodic(from: .now, by: 5)) { _ in
                    sidebarBoxMenu
                }
                .layoutPriority(1)
                if let session = model.session {
                    compactVaultSyncButton(session)
                    VaultIconAction(L("命令面板"), systemImage: "command", color: VaultPalette.steel) { openTool(.command) }
                }
            }
            .padding(.horizontal, 10).padding(.top, 10).padding(.bottom, 8)
            if model.session != nil {
                workspaceNavigation
                Divider()
            } else if let box = model.selected, model.pendingICloudUpdates.contains(box.id) {
                connectionLabel(VaultSyncPresentation.pending.title, status: L("保险箱已锁定"),
                                symbol: "icloud.and.arrow.down", color: VaultPalette.steel)
                    .padding(.horizontal, 14).padding(.bottom, 8)
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    if model.directoryNeedsAttention { directoryDiagnostics }
                    if model.session != nil {
                        workspaceSidebarSections
                        sidebarGroup(L("安全工具")) {
                            sidebarFilter(L("凭据生成器"), symbol: "wand.and.stars", color: VaultPalette.steel,
                                          selected: destination == .generator) { openTool(.generator) }
                            sidebarFilter(L("安全健康度"), symbol: "checkmark.shield", color: VaultPalette.teal,
                                          selected: destination == .audit) { openTool(.audit) }
                        }
                        if !model.availableTags.isEmpty {
                            sidebarGroup(L("标签")) {
                                ForEach(model.availableTags, id: \.self) { tagGroupButton($0, .named($0)) }
                            }
                        }
                    }
                }
                .padding(.horizontal, 10).padding(.vertical, 8)
            }
            .scrollBounceBehavior(.basedOnSize)
            .accessibilityIdentifier("library.sidebar")
            Divider()
            if model.visibleApprovalCount > 0 {
                let ids = model.approvalIDs
                Button { model.showApprovalInbox(matching: ids) } label: {
                    Label(L("待审批（%d）", model.visibleApprovalCount), systemImage: "bell.badge.fill")
                        .frame(maxWidth: .infinity, alignment: .leading).padding(10).contentShape(Rectangle())
                }.buttonStyle(.plain).padding(.horizontal, 8)
            }
            desktopSidebarFooter
        }
        .foregroundStyle(Color(nsColor: .labelColor))
        .background(VaultPalette.sidebar)
    }

    private var iCloudServiceColor: Color {
        switch model.iCloudServiceState {
        case .connected: VaultPalette.success
        case .needsAttention, .offline: VaultPalette.warning
        case .unavailable, .checking, .signedOut: VaultPalette.steel
        }
    }

    @ViewBuilder var serviceActions: some View {
        Button { model.openService(.agent) } label: {
            connectionLabel(L("本机代理"), status: model.agentStatusLabel,
                            symbol: "terminal", color: model.agentStartupError != nil ? VaultPalette.warning : (model.sockets == nil ? VaultPalette.steel : VaultPalette.success))
                .padding(8)
                .contentShape(Rectangle())
        }
        .accessibilityIdentifier("sidebar.agent")
        Button { model.openService(.cloud) } label: {
            connectionLabel(L("云同步"), status: model.cloudServiceStatus, symbol: "icloud",
                            color: model.googleDriveSignedIn ? VaultPalette.success : iCloudServiceColor)
                .padding(8)
                .contentShape(Rectangle())
        }
        .accessibilityIdentifier("sidebar.icloud")
        Button { model.openService(.settings) } label: {
            Label(L("设置"), systemImage: "gearshape")
                .font(.callout.weight(.medium)).padding(8)
                .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }
        .accessibilityIdentifier("sidebar.settings")
    }

    private var desktopSidebarFooter: some View {
        VStack(alignment: .leading, spacing: 5) {
            serviceActions
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 10).padding(.vertical, 8)
        .disabled(!model.canOpenServices)
    }
    #endif

}

#if os(macOS)
private struct VaultSwitchConfirmation: View {
    @ObservedObject var model: VaultWorkspace
    let request: VaultWorkspace.SwitchConfirmation
    @State private var affected: [UUID: [String]] = [:]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let target = request.target, let source = request.current {
                Text(L("切换到「%@」", target.name)).font(.headline)
                Text(L("保持解锁后，「%@」仍可使用。已允许接入时，运行中的代理可列出其可用 SSH 公钥。此选择只保存在这台 Mac。", source.box.name))
            } else {
                Text(L("切换时锁定原箱")).font(.headline)
                Text(L("仅保留当前箱。下列箱将锁定，相关的会话授权和连接将失效。已交付的内容无法收回。"))
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(request.affected, id: \.box.id) { value in
                            Text(value.box.name).bold()
                            ForEach(affected[value.box.id] ?? [], id: \.self) { Text($0).font(.callout) }
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }.frame(maxHeight: 160)
            }
            HStack {
                Button(L("取消"), role: .cancel) { model.switchConfirmation = nil }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(request.target == nil ? L("确认切换") : L("锁定原箱并切换")) {
                    model.resolveSwitch(request, keep: false)
                }.disabled(request.target == nil && affected.count < request.affected.count)
                if request.target != nil {
                    Button(L("保持解锁")) { model.resolveSwitch(request, keep: true) }
                }
            }
        }
        .padding(22).frame(width: 450)
        .task(id: request.id) {
            guard request.target == nil else { return }
            for value in request.affected {
                let grants = try? await model.store?.activeGrants(value)
                guard !Task.isCancelled else { return }
                affected[value.box.id] = grants.map {
                    Set($0.map { $0.commandPreview ?? $0.originalCommand }).sorted()
                } ?? [L("无法读取授权列表")]
            }
        }
    }
}
#endif
