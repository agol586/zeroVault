import SwiftUI
import VaultCore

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

    var hasActiveFilters: Bool {
        #if os(macOS)
        if collection != nil || recentOnly { return true }
        #endif
        return !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
            category != nil || tagGroup != .all || domainFilter != nil ||
            favoritesOnly || conflictsOnly || deletedOnly
    }

    #if os(macOS)
    @ViewBuilder func entryContextMenu(group: (item: UUID, versions: [Revision])) -> some View {
        let revision = group.versions.count == 1 ? group.versions.first : nil
        if let revision, let entry = revision.value {
            switch entry.kind {
            case .login:
                if !entry.username.isEmpty {
                    Button { model.copySecret(entry.username) } label: {
                        Label(L("复制用户名"), systemImage: "person")
                    }
                }
                if !entry.secret.isEmpty {
                    Button { model.copySecret(entry.secret) } label: {
                        Label(L("复制密码"), systemImage: "doc.on.doc")
                    }
                }
                if let token = PasswordAudit.linkedTimeCode(for: revision, in: model.heads) {
                    Button {
                        let now = Date()
                        model.copySecret(token.code(at: now), expiresAt: token.expiration(at: now))
                    } label: {
                        Label(L("复制动态验证码"), systemImage: "clock.arrow.circlepath")
                    }
                }
            case .totp:
                if let token = try? TimeCode(entry.secret) {
                    Button {
                        let now = Date()
                        model.copySecret(token.code(at: now), expiresAt: token.expiration(at: now))
                    } label: {
                        Label(L("复制当前验证码"), systemImage: "clock.arrow.circlepath")
                    }
                }
            case .token:
                if !entry.secret.isEmpty {
                    Button { model.copySecret(entry.secret) } label: {
                        Label(L("复制 API Token"), systemImage: "doc.on.doc")
                    }
                }
            case .ssh:
                if let key = try? SSHIdentity(entry.secret) {
                    let publicKey = key.authorizedKey(comment: entry.sshComment ?? key.importedComment)
                    Button { model.copySecret(publicKey) } label: {
                        Label(L("复制公钥"), systemImage: "doc.on.doc")
                    }
                    Button { model.copySecret(key.fingerprint) } label: {
                        Label(L("复制指纹"), systemImage: "number")
                    }
                }
            case .sshPublic:
                if let key = try? SSHPublicIdentity(entry.secret) {
                    Button { model.copySecret(key.authorizedKey) } label: {
                        Label(key.isCertificate ? L("复制证书") : L("复制公钥"), systemImage: "doc.on.doc")
                    }
                    Button { model.copySecret(key.fingerprint) } label: {
                        Label(L("复制指纹"), systemImage: "number")
                    }
                }
            case .hardware:
                if let serial = entry.hardware?.serial, !serial.isEmpty {
                    Button { model.copySecret(serial) } label: {
                        Label(L("复制序列号"), systemImage: "number")
                    }
                }
            default:
                EmptyView()
            }
            Divider()
            Button { model.toggleFavorite(revision) } label: {
                Label(entry.isFavorite ? L("取消收藏") : L("收藏"),
                      systemImage: entry.isFavorite ? "star.slash" : "star")
            }
            .disabled(model.busy)
            Button { edit(revision, among: group.versions) } label: {
                Label(L("编辑条目…"), systemImage: "pencil")
            }
            .disabled(model.busy)
        }
        Button {
            model.itemID = group.item
            showingVersions = true
        } label: {
            Label(group.versions.contains { $0.value != nil } ? L("版本历史…") : L("查看历史并恢复…"),
                  systemImage: "clock.arrow.circlepath")
        }
        .disabled(model.busy)
        if let revision, revision.value != nil {
            Divider()
            Button(role: .destructive) { deletingEntry = revision } label: {
                Label(L("删除条目…"), systemImage: "trash")
            }
            .disabled(model.busy)
        }
    }
    #endif

    @ViewBuilder private var activeFilterChips: some View {
        let hasChips = deletedOnly || favoritesOnly || conflictsOnly || domainFilter != nil ||
            category != nil || tagGroup != .all || {
                #if os(macOS)
                return recentOnly
                #else
                return false
                #endif
            }()
        if hasChips {
            VaultBadgeFlow {
                if deletedOnly {
                    VaultFilterChip(title: L("已删除条目"), symbol: "trash") { deletedOnly = false }
                }
                if !deletedOnly && favoritesOnly {
                    VaultFilterChip(title: L("仅看收藏"), symbol: "star.fill") { favoritesOnly = false }
                }
                #if os(macOS)
                if !deletedOnly && recentOnly {
                    VaultFilterChip(title: L("最近使用"), symbol: "clock") { recentOnly = false }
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
                if !deletedOnly, let category {
                    VaultFilterChip(
                        title: category.localizedLabel,
                        symbol: category.typeAppearance.symbol,
                        accessibilityRemoveLabel: L("清除%@筛选", category.localizedLabel)
                    ) { self.category = nil }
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
        return List(selection: $model.itemID) {
            ForEach(groups, id: \.item) { group in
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
        .listStyle(.inset)
        .tint(VaultPalette.accent)
        .alternatingRowBackgrounds(.disabled)
        .scrollContentBackground(.hidden)
        .background(VaultPalette.library)
        #endif
        .overlay {
            if groups.isEmpty {
                if model.groups.isEmpty && !hasActiveFilters {
                    let hasDeleted = model.allGroups.contains { $0.versions.count == 1 && $0.versions.first?.value == nil }
                    ContentUnavailableView {
                        Label(hasDeleted ? L("所有可见条目均已删除") : L("保险箱还是空的"), systemImage: hasDeleted ? "trash" : "tray")
                    } description: {
                        Text(hasDeleted ? L("删除的条目会保留在这里，方便随时从版本历史中恢复。") : L("添加登录凭证、SSH 密钥、验证码或安全笔记，所有内容均在本机加密保存。"))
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
                    ContentUnavailableView {
                        Label(deletedOnly ? L("没有已删除条目") : L("没有匹配的条目"),
                              systemImage: deletedOnly ? "trash" : "magnifyingglass")
                    } description: {
                        if !query.isEmpty {
                            Text(L("没有找到包含「%@」的条目。", query))
                        } else if deletedOnly {
                            Text(L("删除的条目会保留在这里，方便随时从版本历史中恢复。"))
                        } else {
                            Text(L("当前筛选条件下暂无条目。"))
                        }
                    } actions: {
                        Button(deletedOnly ? L("返回全部条目") : L("清除筛选和搜索"), action: resetFilters)
                            .vaultAction()
                    }
                }
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                if model.unreadableRevisions > 0 {
                    Label(L("有修订未通过验证。可查看完整条目，原库已保留。"), systemImage: "exclamationmark.triangle")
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
                let conflictCount = model.allGroups.count { $0.versions.count > 1 }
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
        .searchable(text: $query, isPresented: $searching, prompt: L("搜索标题、账号、域名或标签"))
        .toolbar { entryFilterMenu }
        #endif
    }

    private var entryFilterMenu: some View {
        Menu {
                Picker(L("类型"), selection: Binding(get: { category }, set: { kind in
                    category = kind
                    #if os(macOS)
                    collection = nil
                    #endif
                })) {
                    Text(L("全部类型")).tag(nil as Entry.Kind?)
                    let filterKinds = Entry.Kind.allCases.filter {
                        $0 != .hardware || category == .hardware || model.heads.contains { $0.value?.kind == .hardware }
                    }
                    ForEach(filterKinds, id: \.self) { Text($0.localizedLabel).tag(Optional($0)) }
                }.disabled(deletedOnly)
                Toggle(L("仅看收藏"), isOn: $favoritesOnly).disabled(deletedOnly)
                Toggle(L("仅看冲突"), isOn: $conflictsOnly).disabled(deletedOnly)
                Toggle(L("已删除条目"), isOn: $deletedOnly)
                Button(L("清除筛选和搜索"), action: resetFilters)
        } label: {
            Label(L("筛选条目"), systemImage: category != nil || tagGroup != .all || domainFilter != nil || favoritesOnly || conflictsOnly || deletedOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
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
                TextField(L("搜索条目 (⌘F)"), text: $query)
                    .textFieldStyle(.plain)
                    .accessibilityLabel(L("搜索标题、账号、域名、地址或标签"))
                    .accessibilityIdentifier("library.search")
                    .focused($entrySearchFocused)
                    .onKeyPress(.escape) {
                        guard !query.isEmpty || entrySearchFocused else { return .ignored }
                        query = ""
                        entrySearchFocused = false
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
            .disabled(model.busy)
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
            guard let variables = try? EnvironmentSet.parse(entry.secret) else { return "" }
            return L("%d 个变量", variables.count)
        default:
            let title = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
            return [entry.username, entry.service ?? ""]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .first { !$0.isEmpty && $0.caseInsensitiveCompare(title) != .orderedSame } ?? ""
        }
    }

    private func entryRowMetadata(type: EntryTypeAppearance, revision: Revision?, versions: [Revision]) -> some View {
        let conflicted = versions.count > 1
        return HStack(alignment: .firstTextBaseline, spacing: 5) {
            VaultEntryTypeCaption(type: type).lineLimit(1).layoutPriority(1)
            if conflicted {
                VaultBadge(title: L("冲突"), symbol: "arrow.triangle.branch")
                    .fixedSize().accessibilityLabel(L("版本冲突")).help(L("版本冲突"))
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
