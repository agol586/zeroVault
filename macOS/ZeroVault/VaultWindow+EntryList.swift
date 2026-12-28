import SwiftUI
import VaultCore

#if os(macOS)
private enum LibraryRowID: Hashable {
    case standard(UUID), recent(UUID)
}

struct LibraryRecents {
    private var history: [UUID] = []
    // Freeze only IDs. Search, edits and deletions still use the current vault contents.
    private var browsingOrder: [UUID]?
    var ids: [UUID] { browsingOrder ?? history }
    var isBrowsing: Bool {
        get { browsingOrder != nil }
        set {
            guard newValue != isBrowsing else { return }
            browsingOrder = newValue ? history : nil
        }
    }

    mutating func record(_ item: UUID) {
        history.removeAll { $0 == item }
        history.insert(item, at: 0)
        if history.count > 20 { history.removeLast() }
    }
}
#endif

enum LibraryCollection: Hashable {
    case kind(Entry.Kind), enclaveSSH, softwareSSH

    static func choices(includeHardware: Bool) -> [Self] {
        let options = Entry.Kind.allCases.filter { includeHardware || $0 != .hardware }.map(Self.kind)
        #if os(macOS)
        return options + [.enclaveSSH, .softwareSSH]
        #else
        return options
        #endif
    }

    var appearance: EntryTypeAppearance {
        switch self {
        case .kind(let kind): kind.typeAppearance
        case .enclaveSSH: .enclaveSSH
        case .softwareSSH: Entry.Kind.ssh.typeAppearance
        }
    }

    var title: String {
        switch self {
        case .kind(.seed): L("钱包与助记词")
        case .kind(let kind): kind.localizedLabel
        case .enclaveSSH: EntryTypeAppearance.enclaveSSH.title
        case .softwareSSH: L("软件 SSH")
        }
    }

    func contains(_ entry: Entry) -> Bool {
        switch self {
        case .kind(let kind): entry.kind == kind
        case .enclaveSSH: entry.kind == .ssh && entry.isDeviceBound
        case .softwareSSH: entry.kind == .ssh && !entry.isDeviceBound
        }
    }
}

extension VaultWindow {
    // Show the matching branch in the row while keeping every head for conflict resolution.
    static func matchingVersions(_ versions: [Revision], matches: (Revision, Entry) -> Bool) -> [Revision]? {
        guard let index = versions.firstIndex(where: { revision in
            guard let entry = revision.value else { return false }
            return matches(revision, entry)
        }) else { return nil }
        if index == 0 { return versions }
        var ordered = versions
        ordered.insert(ordered.remove(at: index), at: 0)
        return ordered
    }

    private var searchPrompt: String {
        deletedOnly ? L("搜索已删除条目的标题") : L("搜索标题、账号、域名、地址或标签")
    }

    var searchTerm: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    var hasActiveFilters: Bool {
        hasFilterChips || !searchTerm.isEmpty
    }

    private var hasFilterChips: Bool {
        #if os(macOS)
        if recents.isBrowsing { return true }
        #endif
        return collection != nil || tagGroup != .all || domainFilter != nil || favoritesOnly || conflictsOnly || deletedOnly
    }

    #if os(macOS)
    @ViewBuilder func entryContextMenu(group: (item: UUID, versions: [Revision])) -> some View {
        let revision = group.versions.count == 1 ? group.versions.first : nil
        let session = model.session
        let ids = Set(group.versions.map(\.id))
        let item = group.item
        // The native menu can outlive a lock, a sync or a change of vault.
        let perform: (() -> Void) -> Void = { action in
            guard let session, model.session == session, !model.lockIfExpired(),
                  let group = model.allGroups.first(where: { $0.item == item }),
                  Set(group.versions.map(\.id)) == ids else { return }
            action()
        }
        if let revision, let entry = revision.value, let session {
            let target = EntryActionTarget(revision, session: session)
            switch entry.kind {
            case .login, .secret:
                if entry.kind == .login, !entry.username.isEmpty {
                    Button { model.copySecret(entry.username, from: revision, session: session) } label: {
                        Label(L("复制用户名"), systemImage: "person")
                    }
                }
                if !entry.secret.isEmpty {
                    Button { model.copySecret(entry.secret, from: revision, session: session) } label: {
                        Label(entry.kind == .login ? L("复制密码") : L("复制私密文本"), systemImage: "doc.on.doc")
                    }
                }
            case .ssh:
                if let key = try? SSHIdentity(entry.secret) {
                    let publicKey = key.authorizedKey(comment: entry.sshComment ?? key.importedComment)
                    Button { model.copySecret(publicKey, from: revision, session: session) } label: {
                        Label(L("复制公钥"), systemImage: "doc.on.doc")
                    }
                    Button { model.copySecret(key.fingerprint, from: revision, session: session) } label: {
                        Label(L("复制指纹"), systemImage: "number")
                    }
                }
            case .sshPublic:
                if let key = try? SSHPublicIdentity(entry.secret) {
                    Button { model.copySecret(key.authorizedKey, from: revision, session: session) } label: {
                        Label(key.isCertificate ? L("复制证书") : L("复制公钥"), systemImage: "doc.on.doc")
                    }
                    Button { model.copySecret(key.fingerprint, from: revision, session: session) } label: {
                        Label(L("复制指纹"), systemImage: "number")
                    }
                }
            case .hardware:
                if let serial = entry.hardware?.serial, !serial.isEmpty {
                    Button { model.copySecret(serial, from: revision, session: session) } label: {
                        Label(L("复制序列号"), systemImage: "number")
                    }
                }
            default:
                EmptyView()
            }
            if let factor = PasswordAudit.timeCode(for: revision, in: model.heads) {
                Button {
                    let now = Date()
                    model.copyTimeCode(factor.token.code(at: now), expiresAt: factor.token.expiration(at: now),
                                       session: session, source: revision, factorID: factor.revisionID)
                } label: {
                    Label(entry.kind == .login ? L("复制动态验证码") : L("复制当前验证码"), systemImage: "clock.arrow.circlepath")
                }
            }
            Divider()
            Button { model.toggleFavorite(target) } label: {
                Label(entry.isFavorite ? L("取消收藏") : L("收藏"),
                      systemImage: entry.isFavorite ? "star.slash" : "star")
            }
            .disabled(!model.canModifyEntries)
            Button { model.editEntry(target) } label: {
                Label(L("编辑条目…"), systemImage: "pencil")
            }
            .disabled(!model.canModifyEntries)
        }
        Button {
            if let session { perform { model.showHistory(for: item, session: session) } }
        } label: {
            Label(group.versions.contains { $0.value != nil } ? L("版本历史…") : L("查看历史并恢复…"),
                  systemImage: "clock.arrow.circlepath")
        }
        .disabled(model.busy)
        if let revision, revision.value != nil, let session {
            Divider()
            Button(role: .destructive) { perform { deletingEntry = EntryActionTarget(revision, session: session) } } label: {
                Label(L("删除条目…"), systemImage: "trash")
            }
            .disabled(!model.canModifyEntries)
        }
    }
    #endif

    @ViewBuilder private var activeFilterChips: some View {
        if hasFilterChips {
            VaultBadgeFlow {
                if deletedOnly {
                    VaultFilterChip(title: L("已删除条目"), symbol: "trash") { deletedOnly = false }
                }
                if !deletedOnly && favoritesOnly {
                    VaultFilterChip(title: L("仅看收藏"), symbol: "star.fill") { favoritesOnly = false }
                }
                #if os(macOS)
                if !deletedOnly && recents.isBrowsing {
                    VaultFilterChip(title: L("最近使用"), symbol: "clock") { recents.isBrowsing = false }
                }
                #endif
                if !deletedOnly && conflictsOnly {
                    VaultFilterChip(title: L("版本冲突"), symbol: "arrow.triangle.branch") { conflictsOnly = false }
                }
                if !deletedOnly, let domainFilter {
                    VaultFilterChip(
                        title: domainFilter == .enclave ? L("硬件隔区") : domainFilter.localizedTitle,
                        symbol: domainFilter.symbol
                    ) { self.domainFilter = nil }
                }
                if !deletedOnly, let collection {
                    VaultFilterChip(
                        title: collection.title,
                        symbol: collection.appearance.symbol,
                        accessibilityRemoveLabel: L("清除%@筛选", collection.title)
                    ) { self.collection = nil }
                }
                if !deletedOnly, tagGroup != .all {
                    VaultFilterChip(
                        title: tagGroupTitle,
                        symbol: tagGroup == .untagged ? "tag.slash" : "tag",
                        accessibilityRemoveLabel: L("清除标签筛选：%@", tagGroupTitle)
                    ) { tagGroup = .all }
                }
            }
            .padding(.top, 2)
        }
    }

    func entryList(box: Box) -> some View {
        let groups = visibleGroups
        #if os(macOS)
        // AppKit must not move the selected row while it is reconciling two different sort orders.
        let recent = recents.isBrowsing && !deletedOnly
        let rows = groups.map { (id: recent ? LibraryRowID.recent($0.item) : .standard($0.item), group: $0) }
        let selection = $listItemID
        #else
        let rows = groups.map { (id: $0.item, group: $0) }
        let selection = $model.itemID
        #endif
        return List(selection: selection) {
            ForEach(rows, id: \.id) { row in
                let group = row.group
                let revision = group.versions.first { $0.value != nil }
                let value = revision?.value
                let type = value?.typeAppearance ?? .deleted
                let favorite = group.versions.contains { $0.value?.isFavorite == true }
                let badgeDomain = value.map { domain(for: $0) }
                NavigationLink(value: group.item) {
                    HStack(alignment: .top, spacing: 10) {
                        VaultGlyph(symbol: type.symbol, color: type.color, size: 32)
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(alignment: .firstTextBaseline, spacing: 6) {
                                Text(value?.title ?? model.deletedTitles[group.item] ?? L("删除记录"))
                                    .font(.body.weight(.semibold)).lineLimit(2)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                if favorite {
                                    VaultStatusIcon(title: L("已收藏"), symbol: "star.fill").foregroundStyle(VaultPalette.brass)
                                }
                                if let badgeDomain {
                                    AssetDomainBadge(domain: badgeDomain, compact: true).fixedSize()
                                }
                            }
                            entryRowMetadata(type: type, revision: revision, versions: group.versions)
                        }
                    }.padding(.vertical, 7).contentShape(Rectangle())
                    #if os(macOS)
                    .padding(.horizontal, 8)
                    #endif
                }.accessibilityIdentifier("entryRow." + (value?.title ?? ""))
                #if os(macOS)
                .contextMenu { entryContextMenu(group: group) }
                .listRowSeparator(.hidden)
                .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
                #endif
            }
        }
        #if os(macOS)
        .focused($libraryFocus, equals: .entries)
        .listStyle(.inset)
        .tint(VaultPalette.accent)
        .alternatingRowBackgrounds(.disabled)
        .scrollContentBackground(.hidden)
        .background(VaultPalette.library)
        #endif
        .overlay {
            if groups.isEmpty {
                if model.groups.isEmpty && model.hasDamagedRevisions && !hasActiveFilters {
                    ContentUnavailableView {
                        Label(L("本机历史不完整"), systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(L("无法验证条目历史，原箱已保留。若刚升级 Alpha 版本，请用原版本导出加密备份。"))
                    } actions: {
                        Button(L("从备份恢复独立副本…")) { openBackup(independent: true) }.disabled(model.busy)
                    }
                } else if model.groups.isEmpty && !hasActiveFilters {
                    let hasDeleted = model.allGroups.contains { $0.versions.isDeletedItem }
                    ContentUnavailableView {
                        if model.unavailableRevisions > 0 {
                            Label(L("没有可显示的条目"), systemImage: "eye.slash")
                        } else {
                            Label(hasDeleted ? L("所有可见条目均已删除") : L("保险箱还是空的"), systemImage: hasDeleted ? "trash" : "tray")
                        }
                    } description: {
                        if hasDeleted {
                            Text(L("删除的条目会保留在这里，方便随时从版本历史中恢复。"))
                        } else if model.unavailableRevisions == 0 {
                            Text(L("添加登录凭证、SSH 密钥、验证码或安全笔记，所有内容均在本机加密保存。"))
                        }
                    } actions: {
                        Button(action: newEntry) {
                            Label(L("新建条目"), systemImage: "plus")
                        }
                        .vaultAction(prominent: true)
                        .disabled(model.busy)
                        if hasDeleted {
                            Button(L("查看已删除条目")) { resetFilters(); deletedOnly = true }
                                .vaultAction()
                        }
                    }
                } else {
                    let emptyTrash = deletedOnly && searchTerm.isEmpty
                    ContentUnavailableView {
                        Label(emptyTrash ? L("没有已删除条目") : L("没有匹配的条目"),
                              systemImage: emptyTrash ? "trash" : "magnifyingglass")
                    } description: {
                        if emptyTrash {
                            Text(L("删除的条目会保留在这里，方便随时从版本历史中恢复。"))
                        } else if deletedOnly {
                            Text(L("已删除条目仅按标题搜索。"))
                        } else if searchTerm.isEmpty {
                            Text(L("当前筛选条件下暂无条目。"))
                        }
                    } actions: {
                        if !searchTerm.isEmpty {
                            Button(L("清除搜索")) {
                                query = ""
                                #if os(macOS)
                                libraryFocus = .search
                                #endif
                            }.vaultAction()
                        } else {
                            Button(deletedOnly ? L("返回全部条目") : L("清除筛选"), action: resetFilters)
                                .vaultAction()
                        }
                    }
                }
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                if model.unavailableRevisions > 0 {
                    Label(VaultWorkspace.unavailableNotice, systemImage: "info.circle").font(.callout)
                }
                if model.hasDamagedRevisions {
                    Label(L("已隐藏无法验证完整历史的条目。原保险箱已保留。"), systemImage: "exclamationmark.triangle")
                        .font(.callout)
                    Button(L("重新读取条目"), action: model.reloadEntries).disabled(model.busy)
                }
                #if os(macOS)
                librarySearchBar
                #endif
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(listTitle)
                        #if os(macOS)
                        .font(.headline)
                        #else
                        .font(.title2.weight(.semibold))
                        #endif
                        .lineLimit(2).accessibilityAddTraits(.isHeader)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text(L("%d 项", groups.count)).font(.caption.monospacedDigit()).foregroundStyle(.secondary).fixedSize()
                        .accessibilityLabel(L("共 %d 个条目", groups.count))
                    #if os(macOS)
                    entryFilterMenu
                    #endif
                }
                activeFilterChips
                let conflictCount = model.groups.count { $0.versions.count > 1 }
                if conflictCount > 0 && !conflictsOnly {
                    Button {
                        resetFilters()
                        conflictsOnly = true
                    } label: {
                        Label(L("查看冲突（%d）", conflictCount), systemImage: "arrow.triangle.branch")
                            .font(.footnote.weight(.medium))
                    }.buttonStyle(.borderless)
                }
            }.padding(.horizontal, 14).padding(.vertical, 10)
                #if os(macOS)
                .background(VaultPalette.library)
                .overlay(alignment: .bottom) { Divider() }
                #else
                .background(.bar)
                #endif
        }
        #if os(macOS)
        // Publish only after the native selection callback has finished updating the list.
        .onChange(of: model.itemID, initial: true) { _, id in
            if listItemID != id { listItemID = id }
        }
        .onChange(of: listItemID) { previous, id in
            guard model.itemID == previous, model.session?.box == box else { return }
            if let id, !groups.contains(where: { $0.item == id }) { return }
            model.itemID = id
        }
        #endif
        .onChange(of: groups.map(\.item), initial: true) { _, visible in
            #if os(macOS)
            if model.itemID.flatMap({ visible.contains($0) ? $0 : nil }) == nil {
                model.itemID = visible.first
            }
            #else
            if let item = model.itemID, !visible.contains(item) { model.itemID = nil }
            #endif
        }
        #if !os(macOS)
        .navigationTitle(box.name)
        .searchable(text: $query, isPresented: $searching, prompt: searchPrompt)
        .toolbar { entryFilterMenu }
        #endif
    }

    private var entryFilterMenu: some View {
        Menu {
            Picker(L("类型"), selection: $collection) {
                Text(L("全部类型")).tag(nil as LibraryCollection?)
                let includeHardware = collection == .kind(.hardware) || model.heads.contains { $0.value?.kind == .hardware }
                ForEach(LibraryCollection.choices(includeHardware: includeHardware), id: \.self) { option in
                    Text(option.title).tag(Optional(option))
                }
            }.disabled(deletedOnly)
            Toggle(L("仅看收藏"), isOn: $favoritesOnly).disabled(deletedOnly)
            Toggle(L("仅看冲突"), isOn: $conflictsOnly).disabled(deletedOnly)
            Toggle(L("已删除条目"), isOn: $deletedOnly)
            Button(L("清除筛选和搜索"), action: resetFilters)
        } label: {
            Label(L("筛选条目"), systemImage: hasFilterChips ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                .labelStyle(.iconOnly)
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help(L("筛选条目"))
        #endif
    }

    #if os(macOS)
    private var librarySearchBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(entrySearchFocused ? Color.accentColor : .secondary)
                    .accessibilityHidden(true)
                TextField(deletedOnly ? L("搜索已删除条目的标题") : L("搜索条目 (⌘F)"), text: $query)
                    .textFieldStyle(.plain)
                    .accessibilityLabel(searchPrompt)
                    .accessibilityIdentifier("library.search")
                    .focused($libraryFocus, equals: .search)
                    .onSubmit {
                        if !visibleGroups.isEmpty { libraryFocus = .entries }
                    }
                    .onKeyPress(.escape) {
                        guard !query.isEmpty || entrySearchFocused else { return .ignored }
                        query = ""
                        libraryFocus = nil
                        return .handled
                    }
                if !query.isEmpty {
                    VaultIconAction(L("清除搜索"), systemImage: "xmark.circle.fill") { query = "" }
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 30)
            .background(.quaternary.opacity(0.65), in: RoundedRectangle(cornerRadius: 7))
            .overlay {
                RoundedRectangle(cornerRadius: 7)
                    .strokeBorder(entrySearchFocused ? Color.accentColor.opacity(0.85) : .clear, lineWidth: 1.5)
                    .allowsHitTesting(false)
            }
            Button(action: newEntry) {
                Label(L("新建条目"), systemImage: "plus").labelStyle(.iconOnly)
                    .frame(width: 23, height: 23)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.roundedRectangle(radius: 8))
            .tint(VaultPalette.accent)
            .controlSize(.small)
            .help(L("新建条目 ⌘N"))
            .accessibilityIdentifier("library.new")
            .disabled(!model.canModifyEntries)
        }
        .padding(.bottom, 4)
    }
    #endif

    private func librarySummary(_ entry: Entry) -> String {
        switch entry.kind {
        case .ssh: return entry.sshComment ?? ""
        case .hardware:
            guard let inventory = entry.hardware else { return "" }
            return inventory.serial.isEmpty ? inventory.services : "#" + inventory.serial
        case .seed: return ""
        case .environment:
            guard let summary = try? EnvironmentSet.summary(entry.secret) else { return L("请检查变量集配置") }
            return L("%d 个变量", summary.names.count)
        default:
            let title = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
            return [entry.username, entry.service ?? ""]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty && $0.caseInsensitiveCompare(title) != .orderedSame } ?? ""
        }
    }

    private func entryRowMetadata(type: EntryTypeAppearance, revision: Revision?, versions: [Revision]) -> some View {
        let conflicted = versions.count > 1 && !versions.isDeletedItem
        return HStack(alignment: .firstTextBaseline, spacing: 5) {
            VaultEntryTypeCaption(type: type).lineLimit(1).layoutPriority(1)
            if conflicted {
                VaultBadge(title: L("冲突"), symbol: "arrow.triangle.branch")
                    .fixedSize().accessibilityLabel(L("版本冲突")).help(L("版本冲突"))
            } else if deletedOnly, let deletedAt = versions.compactMap(\.createdAt).max() {
                Text(L10n.timestamp(deletedAt)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            } else if let revision, let entry = revision.value {
                if entry.isDeviceBound {
                    SigningDeviceLabel(entry: entry, compact: true).id(revision.id)
                }
                if let warning = model.passwordFindings[revision.id]?.reasons {
                    VaultStatusIcon(title: L("密码告警：%@", warning), symbol: "exclamationmark.triangle")
                }
            }
            #if !os(macOS)
            let tags = Entry.uniqueTags(versions.flatMap { $0.value?.tags ?? [] })
            if !tags.isEmpty {
                Label("\(tags.count)", systemImage: "tag")
                    .fixedSize()                    .accessibilityLabel(L("%d 个标签", tags.count))
            }
            #endif
            if !conflicted, let entry = revision?.value {
                let summary = librarySummary(entry)
                if !summary.isEmpty {
                    Text("· " + summary).lineLimit(1)
                }
            }
        }.font(.footnote).foregroundStyle(.secondary)
    }

}
