import SwiftUI
import LocalAuthentication
import VaultCore

extension VaultWindow {
    #if os(macOS)
    @ViewBuilder private func entryAccessLinks(_ id: UUID, _ entry: Entry) -> some View {
        Button { desktopNavigation.openAccess(.item(id, entry.title, entry.kind == .ssh)) } label: {
            Label(L("查看条目权限"), systemImage: "person.badge.key")
        }.accessibilityIdentifier("entry.access")
        Button { desktopNavigation.openActivity(.item(id, entry.title)) } label: {
            Label(L("查看条目活动"), systemImage: "list.bullet.rectangle")
        }.accessibilityIdentifier("entry.activity")
    }
    #endif

    var welcome: some View {
        VaultEntryGate(title: L("欢迎使用 ZeroVault"), subtitle: L("创建第一个保险箱，或恢复已有的加密备份。")) {
            Button { model.panel = .create } label: {
                Label(L("创建保险箱"), systemImage: "plus").frame(maxWidth: .infinity)
            }.vaultAction(prominent: true)
            Button { openBackup() } label: {
                Label(L("从备份恢复"), systemImage: "arrow.counterclockwise").frame(maxWidth: .infinity)
            }.vaultAction()
            Button { showingCloudImport = true } label: {
                Label(L("从云端添加保险箱"), systemImage: "icloud.and.arrow.down").frame(maxWidth: .infinity)
            }.vaultAction()
        }.disabled(model.busy)
    }

    var directoryDiagnostics: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !model.unreadableVaultFiles.isEmpty {
                DisclosureGroup(L("无法读取的文件（%d）", model.unreadableVaultFiles.count)) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(model.unreadableVaultFiles, id: \.self) { file in
                            Text(file).font(.caption.monospaced()).textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            if let error = model.directoryError {
                Text(error).font(.callout).foregroundStyle(.secondary)
            }
            Button(action: model.rescanDirectory) {
                Label(L("重新载入保险箱目录"), systemImage: "arrow.clockwise").frame(maxWidth: .infinity)
            }.buttonStyle(.borderedProminent).disabled(model.busy)
        }
    }

    private var restoreSeparateVault: some View {
        Button { openBackup(independent: true) } label: {
            Label(L("从备份恢复独立副本…"), systemImage: "arrow.counterclockwise").frame(maxWidth: .infinity)
        }.buttonStyle(.bordered).disabled(model.busy)
    }

    private static let biometricType: LABiometryType = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType
    }()

    static var biometricLabel: (title: String, symbol: String) {
        #if os(macOS)
        switch biometricType {
        case .touchID: return (L("Touch ID 或 Mac 登录密码"), "touchid")
        default: return (L("Mac 登录密码"), "macbook")
        }
        #else
        switch biometricType {
        case .touchID: return ("Touch ID", "touchid")
        case .faceID: return ("Face ID", "faceid")
        default: return (L("生物识别"), "person.badge.key")
        }
        #endif
    }

    func lockedVault(_ box: Box) -> some View {
        let origin = UnlockSelection(box: box.id, epoch: model.epoch, session: nil)
        let shortcut = unlockGate.shortcut(deviceEnabled: deviceEnabled, biometric: Self.biometricLabel)
        let page = unlockGate.page(for: box.id, deviceEnabled: deviceEnabled)
        return VaultEntryGate(title: box.name, subtitle: L("解锁保险箱以访问其中的条目。"), statusSymbol: "lock.fill") {
            if page == .loading {
                ProgressView().accessibilityLabel(L("正在载入解锁方式"))
            } else if page == .shortcut, let shortcut {
                Button {
                    model.unlockDevice(origin, gate: unlockGate) { unlockGate = $0 }
                } label: {
                    Label(L("使用 %@ 解锁", shortcut.title), systemImage: shortcut.symbol).frame(maxWidth: .infinity)
                }.vaultAction(prominent: true)
                Button(L("使用主密码")) {
                    model.error = nil
                    unlockGate.usingPassword = true
                }
            } else {
                if unlockGate.needsMasterConfirmation {
                    Text(L("本次需要确认保险箱主密码。")).font(.callout).foregroundStyle(.secondary)
                } else if deviceEnabled && !unlockGate.localAuthAvailable && !unlockGate.allowsMacPassword {
                    #if os(macOS)
                    Text(L("当前无法验证本机身份，请输入保险箱主密码。"))
                        .font(.callout).foregroundStyle(.secondary)
                    #else
                    Text(L("当前无法使用生物识别，请输入保险箱主密码。"))
                        .font(.callout).foregroundStyle(.secondary)
                    #endif
                }
                SecureField(L("主密码"), text: $password).vaultPlainTextInput()
                    .textFieldStyle(.roundedBorder).focused($passwordFocused)
                    .onSubmit { unlock(origin) }
                    #if os(macOS)
                    .onChange(of: model.activity) { previous, activity in
                        if previous == .unlocking, activity == nil, model.error != nil,
                           phase == .active, model.panel == nil, model.unlockSelection == origin {
                            passwordFocused = true
                        }
                    }
                    #endif
                    .task {
                        #if os(macOS)
                        passwordFocused = true
                        #else
                        if unlockGate.usingPassword { passwordFocused = true }
                        #endif
                    }
                Button { unlock(origin) } label: {
                    if model.activity == .unlocking {
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text(L("正在解锁…"))
                        }.frame(maxWidth: .infinity)
                    } else {
                        Label(L("解锁保险箱"), systemImage: "lock.open").frame(maxWidth: .infinity)
                    }
                }
                .vaultAction(prominent: true).disabled(password.isEmpty)
                if let shortcut, !unlockGate.needsMasterConfirmation { Button(L("使用 %@", shortcut.title)) { model.error = nil; unlockGate.usingPassword = false; password = "" } }
            }
            if model.activity == .unlocking && page == .shortcut {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(L("正在验证身份…")).font(.callout).foregroundStyle(.secondary)
                }
            }
            if let error = model.error, model.panel == nil {
                Label(error, systemImage: "exclamationmark.circle").font(.callout).foregroundStyle(.red)
            }
        }.disabled(model.busy).navigationTitle(L("解锁保险箱"))
        .onChange(of: phase, initial: true) { _, phase in
            if phase == .active {
                unlockGate.activate(hasTypedPassword: !password.isEmpty, localAuthAvailable: VaultStore.localAuthenticationAvailable,
                                    biometricsAvailable: VaultStore.biometricsAvailable)
            } else {
                #if os(macOS)
                passwordFocused = false
                #endif
            }
        }
    }

    @ViewBuilder var navigation: some View {
        if !model.ready {
            if let reason = model.directoryError {
                VaultEntryGate(title: L("无法打开保险箱目录"), subtitle: reason, statusSymbol: "exclamationmark.triangle") {
                    Button(L("重新载入保险箱目录")) { Task { await model.start() } }.buttonStyle(.borderedProminent)
                }
            } else {
                ProgressView(L("正在打开保险箱目录")).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        } else if model.boxes.isEmpty && model.directoryNeedsAttention {
            NavigationStack {
                VaultEntryGate(title: L("暂时无法读取保险箱"), subtitle: model.unreadableVaultFiles.isEmpty
                               ? L("无法打开保险箱目录") : L("目录中已有保险箱文件。检查文件是否可用后，重新载入目录。"),
                               statusSymbol: "exclamationmark.triangle") {
                    directoryDiagnostics
                    if model.directoryError == nil {
                        restoreSeparateVault
                    }
                }.navigationTitle("ZeroVault")
            }
        } else if model.boxes.isEmpty {
            #if os(macOS)
            NavigationSplitView {
                sidebar
            } detail: {
                welcome.navigationTitle("ZeroVault")
            }.navigationSplitViewStyle(.balanced)
            #else
            NavigationStack { welcome.navigationTitle("ZeroVault") }
            #endif
        } else if let active = model.session {
            #if os(macOS)
            switch destination {
            case .activity:
                ActivityWorkspace(model: model, session: active, bottomMargin: feedbackScrollMargin,
                                  state: $desktopNavigation.current.activity, cleared: $desktopNavigation.current.cleared,
                                  back: {
                                      if case .request(let link) = desktopNavigation.current.activity.scope,
                                         model.activityTrip?.link == link {
                                          model.returnFromActivity(link)
                                      } else { desktopNavigation.back() }
                                  }, manage: { desktopNavigation.openAccess($0) },
                                  history: { desktopNavigation.openActivity($0) }) { sidebar }
                    .id(desktopNavigation.current.activity.scope)
                    .id(active)
            case .access(let accessTarget):
                NavigationSplitView {
                    sidebar
                } detail: {
                    AccessWorkspace(model: model, session: active, target: accessTarget,
                                    cleared: $desktopNavigation.current.cleared, back: { desktopNavigation.back() },
                                    setup: { model.openService(.agent) }, history: { desktopNavigation.openActivity($0) },
                                    navigation: desktopNavigation.current.access,
                                    requestHistory: { link in
                                        guard model.session == active, !active.isExpired else { return }
                                        if link.box == active.box.id { desktopNavigation.openActivity(.request(link)) }
                                        else { model.visitActivity(link, from: active) }
                                    },
                                    openConnection: { desktopNavigation.openConnection($0, from: $1) })
                    .id(ObjectIdentifier(desktopNavigation.current.access))
                    .contentMargins(.bottom, feedbackScrollMargin, for: .scrollContent)
                }
                    .id(active)
            case .audit, .generator:
                NavigationSplitView {
                    sidebar
                } detail: {
                    if destination == .audit {
                        passwordReview(embedded: true)
                    } else {
                        VaultSecretGenerator(model: model, embedded: true)
                    }
                }.navigationSplitViewStyle(.balanced)
            case .vault:
                unlockedNavigation(active)
            }
            #else
            unlockedNavigation(active)
            #endif
        } else {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                if let box = model.selected { lockedVault(box).id(box.id) }
                #if os(macOS)
                if model.selected == nil { Text(L("请选择保险箱")).foregroundStyle(.secondary) }
                #endif
            }.navigationSplitViewStyle(.balanced)
        }
    }

    @ViewBuilder private func unlockedNavigation(_ active: Session) -> some View {
        if model.heads.isEmpty {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                if model.unreadableRevisions > 0 {
                    VaultEntryGate(title: active.box.name, subtitle: model.entryRecoveryNotice,
                                   statusSymbol: "exclamationmark.triangle") {
                        if model.hasDamagedRevisions {
                            Button { model.panel = .create } label: {
                                Label(L("新建保险箱…"), systemImage: "plus.circle").frame(maxWidth: .infinity)
                            }.vaultAction(prominent: true)
                        } else {
                            Button(action: newEntry) {
                                Label(L("新建条目"), systemImage: "plus").frame(maxWidth: .infinity)
                            }.vaultAction(prominent: true)
                        }
                        restoreSeparateVault
                        Button(L("重新读取条目"), action: model.reloadEntries)
                    }.disabled(model.busy).navigationTitle(active.box.name)
                } else {
                    VaultEntryGate(title: active.box.name, subtitle: L("保险箱已解锁，可以保存第一个条目。"), statusSymbol: "lock.open.fill") {
                        Button(action: newEntry) {
                            Label(L("创建第一个条目"), systemImage: "plus").frame(maxWidth: .infinity)
                        }.vaultAction(prominent: true)
                        Button(L("从备份恢复…")) { openBackup() }
                    }.disabled(model.busy).navigationTitle(active.box.name)
                }
            }
        } else {
            NavigationSplitView(preferredCompactColumn: $libraryColumn) {
                sidebar
            } content: {
                entryList(box: active.box)
                    #if os(macOS)
                    .contentMargins(.bottom, feedbackScrollMargin, for: .scrollContent)
                    #endif
                    .navigationSplitViewColumnWidth(min: 235, ideal: 300, max: 440)
            } detail: {
                entryDetail
                    #if os(macOS)
                    .contentMargins(.bottom, feedbackScrollMargin, for: .scrollContent)
                    .navigationSplitViewColumnWidth(min: 270, ideal: 590)
                    #endif
            }.navigationSplitViewStyle(.balanced)
        }
    }

    @ViewBuilder var entryDetail: some View {
        if let session = model.session, let group = visibleGroups.first(where: { $0.item == model.itemID }) {
            let deleted = group.versions.isDeletedItem
            let singleVersion = group.versions.count == 1 || deleted
            let firstLive = group.versions.first { $0.value != nil }?.id
            VaultDetailSurface {
                if !singleVersion {
                    VaultDetailSection(title: L("版本冲突")) {
                        Label(L("这些改动发生在不同设备上。解决冲突后，保留的条目将恢复自动填充。"), systemImage: "arrow.triangle.branch")
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(deleted ? Array(group.versions.prefix(1)) : group.versions) { revision in
                    let value = revision.value
                    VaultDetailSection {
                        #if os(macOS)
                        if !singleVersion { detailHeading(revision, singleVersion: false) }
                        #else
                        detailHeading(revision, singleVersion: singleVersion)
                        #endif
                        if let entry = value {
                            #if os(macOS)
                            if !entry.tags.isEmpty {
                                detailTags(entry)
                            }
                            if singleVersion, entry.kind == .ssh, let key = try? SSHIdentity(entry.secret) {
                                SSHSignatureBanner(key: key, title: entry.title, deviceEnabled: deviceEnabled, model: model)
                            }
                            #endif
                            if entry.isDeviceBound {
                                SigningDeviceLabel(entry: entry, localDeviceName: model.store?.signingDeviceName)
                                    .id(revision.id)
                            }
                            if entry.kind.isCredential {
                                #if os(macOS)
                                VStack(spacing: 0) { credentialFields(entry, revision: revision, singleVersion: singleVersion) }
                                    .padding(.horizontal, 12).vaultInsetPanel()
                                #else
                                credentialFields(entry, revision: revision, singleVersion: singleVersion)
                                #endif
                            } else if entry.kind == .sharedNote {
                                MarkdownNote(entry.secret)
                            } else {
                                AssetSummary(entry: entry, revision: revision, model: model,
                                             deviceEnabled: deviceEnabled, allowsSSHPrivateKeyPassword: allowsSSHPrivateKeyPassword, singleVersion: singleVersion)
                                    .id(model.detailID)
                            }
                            if [.login, .passkey].contains(entry.kind) {
                                if let issue = model.autoFillIssue, autoFillEnvironmentConfigured {
                                    Label(issue, systemImage: "exclamationmark.triangle")
                                        .font(.callout).foregroundStyle(VaultPalette.warning)
                                    if model.credentialRefresh == .failed {
                                        Button(L("重新读取条目")) {
                                            guard model.session == session, !session.isExpired else { return }
                                            model.reloadEntries()
                                        }.disabled(model.busy)
                                    }
                                } else {
                                    EntryAutoFillBanner(
                                        entry: entry,
                                        hasConflict: !singleVersion,
                                        environmentConfigured: autoFillEnvironmentConfigured,
                                        enrolledAlgorithmID: credentialEnvelopeID,
                                        autoFillNeedsReenrollment: credentialNeedsReenrollment,
                                        availableAlgorithms: autoFillAlgorithms,
                                        busy: !model.canModifyEntries,
                                        onEditDomain: { model.editEntry(EntryActionTarget(revision, session: session, among: group.versions)) },
                                        onEnroll: beginAutoFillEnrollment,
                                        onShowGuide: { showingEnvironmentCheck = true }
                                    )
                                    .id(revision.id)
                                }
                            }
                            if !singleVersion {
                                Button { model.editEntry(EntryActionTarget(revision, session: session, among: group.versions)) } label: {
                                    Label(revision.id == firstLive ? L("保留修改") : L("采用另一端"), systemImage: "pencil")
                                }
                                .accessibilityIdentifier("entry.edit")
                                .disabled(!model.canModifyEntries)
                                #if os(macOS)
                                .vaultAction()
                                #else
                                .buttonStyle(.borderless)
                                #endif
                            }
                        } else if singleVersion {
                            Text(L("删除的条目会保留在这里，方便随时从版本历史中恢复。"))
                                .foregroundStyle(.secondary)
                            HStack {
                                if let previous = revision.parents.first,
                                   group.versions.allSatisfy({ $0.parents == [previous] }) {
                                    Button(L("恢复条目")) {
                                        model.runEntryEdit(session: session) { store in
                                            try await store.restoreVersion(previous, of: group.item, currentHeads: Set(group.versions.map(\.id)), session: session)
                                        } onSuccess: {
                                            showSavedItem(group.item)
                                        }
                                    }.buttonStyle(.borderedProminent).disabled(!model.canModifyEntries)
                                }
                                Button(L("查看历史并恢复…")) { model.showHistory(for: group.item, session: session) }
                                    .disabled(model.busy)
                            }
                        } else {
                            Button(L("移入已删除")) { model.keepDeletion(revision, among: group.versions, session: session) }
                                .disabled(!model.canModifyEntries)
                        }
                    }
                }
                #if os(macOS)
                if singleVersion, let entry = group.versions.first?.value, entry.kind == .environment || entry.kind == .ssh {
                    ViewThatFits(in: .horizontal) {
                        HStack { entryAccessLinks(group.item, entry) }.fixedSize()
                        VStack(alignment: .leading) { entryAccessLinks(group.item, entry) }
                    }
                }
                #endif
                if !singleVersion {
                    VaultDetailSection {
                        Button { model.showHistory(for: group.item, session: session) } label: { Label(L("版本历史"), systemImage: "clock.arrow.circlepath") }
                            .buttonStyle(.borderless)
                    }
                }
            }
            #if os(macOS)
            .safeAreaInset(edge: .top, spacing: 0) {
                if singleVersion, let revision = group.versions.first {
                    detailHeading(revision, singleVersion: true)
                        .padding(.horizontal, 24).padding(.vertical, 13)
                        .background(VaultPalette.detail)
                        .overlay(alignment: .bottom) { Divider() }
                }
            }
            #endif
        } else {
            ContentUnavailableView(L("选择一个条目"), systemImage: "doc.text",
                                   description: Text(L("在条目列表中选择要查看的内容。")))
                #if os(macOS)
                .background(VaultPalette.detail)
                #endif
        }
    }

    private func credentialValue(_ entry: Entry, revision: Revision, singleVersion: Bool) -> some View {
        let login = entry.kind == .login
        let show = login ? L("显示密码") : L("显示私密文本")
        let hide = login ? L("隐藏密码") : L("隐藏私密文本")
        let detailID = model.detailID
        let revealed = phase == .active && revealedCredential?.visible(revision.id, in: detailID) == true
        return HStack(spacing: 4) {
            Group {
                if revealed {
                    Text(verbatim: entry.secret).textSelection(.disabled).privacySensitive()
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("••••••••••••••••")
                }
            }
            .monospaced()
            .padding(.horizontal, 7).padding(.vertical, 3)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 5))
            .accessibilityLabel(revealed ? entry.secret : L("已隐藏"))
            VaultIconAction(revealed ? hide : show, systemImage: revealed ? "eye.slash" : "eye") {
                guard model.detailID == detailID else { return }
                withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                    revealedCredential = revealed ? nil : CredentialReveal(revision: revision, detailID: detailID, model: model, phase: phase)
                }
            }
            .accessibilityHint(L("20 秒后自动隐藏"))
            if singleVersion, !entry.secret.isEmpty, let session = model.session {
                VaultCopyAction(login ? L("复制密码") : L("复制私密文本")) {
                    model.copySecret(entry.secret, from: revision, session: session)
                }
            }
        }
        .onDisappear {
            if revealedCredential?.revisionID == revision.id { revealedCredential = nil }
        }
    }

    @ViewBuilder private func credentialFields(_ entry: Entry, revision: Revision, singleVersion: Bool) -> some View {
        if let address = entry.credentialAddress {
            LabeledContent("URI") {
                HStack(spacing: 6) {
                    Text(verbatim: address).textSelection(.enabled).privacySensitive()
                        .fixedSize(horizontal: false, vertical: true)
                    if entry.kind == .login, let service = entry.service,
                       let host = try? CredentialDomain.normalize(service), let site = URL(string: "https://" + host) {
                        Link(destination: site) {
                            Image(systemName: "arrow.up.right.square")
                        }
                        .accessibilityLabel(L("打开 %@", host))
                        .help(L("打开 %@", host))
                    }
                }
            }
        }
        if entry.kind == .login, !entry.username.isEmpty {
            LabeledContent(L("用户名 / 邮箱")) {
                HStack(spacing: 4) {
                    Text(entry.username).monospaced().textSelection(.enabled)
                    if singleVersion, let session = model.session {
                        VaultCopyAction(L("复制用户名")) {
                            model.copySecret(entry.username, from: revision, session: session)
                        }
                    }
                }
            }
        }
        if entry.kind == .secret {
            LabeledContent(L("私密文本")) {
                credentialValue(entry, revision: revision, singleVersion: singleVersion)
            }
        } else if entry.secret.isEmpty {
            if entry.otp == nil {
                LabeledContent(L("登录密码"), value: L("未保存密码"))
            }
        } else {
            LabeledContent {
                credentialValue(entry, revision: revision, singleVersion: singleVersion)
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    Text(L("登录密码"))
                    if let warning = model.passwordFindings[revision.id]?.reasons {
                        Label(warning, systemImage: "exclamationmark.triangle").font(.footnote).foregroundStyle(.orange)
                    } else {
                        Text(L("%d 位 · 已通过本地密码检查", entry.secret.count)).font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
        }
        if entry.kind == .login, let session = model.session, let linked = PasswordAudit.timeCode(for: revision, in: model.heads) {
            LoginTimeCodeCard(token: linked.token) { code, expiration in
                model.copyTimeCode(code, expiresAt: expiration, session: session, source: revision, factorID: linked.revisionID)
            }
            .id(linked.revisionID)
        }
    }

    private func detailTags(_ entry: Entry) -> some View {
        VaultBadgeFlow {
            #if !os(macOS)
            AssetDomainBadge(domain: domain(for: entry))
            #endif
            ForEach(entry.tags, id: \.self) { tag in
                VaultTagBadge(name: tag, wrap: true)
                    .accessibilityIdentifier("entry.detail.tag." + tag)
            }
        }
    }

    private func detailHeading(_ revision: Revision, singleVersion: Bool) -> some View {
        let entry = revision.value
        let type = entry?.typeAppearance ?? .deleted
        #if os(macOS)
        let subtitle = revision.createdAt.map { L("%@ · 更新于 %@", type.title, L10n.timestamp($0)) } ?? type.title
        let badgeDomain = entry.map { domain(for: $0) }
        #else
        let subtitle = (model.selected?.name ?? "") + " · " + type.title
        let badgeDomain = nil as AssetDomainBadge.Domain?
        #endif
        let heading = VaultHeading(title: entry?.title ?? model.deletedTitles[revision.item] ?? L("已删除条目"),
                                   subtitle: subtitle,
                                   symbol: type.symbol, color: type.color,
                                   domain: badgeDomain)
        return VStack(alignment: .leading, spacing: 10) {
            if singleVersion { headingWithEntryActions(heading, revision: revision) }
            else { heading }
            #if !os(macOS)
            if let entry { detailTags(entry) }
            #endif
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 6)
    }

    private func headingWithEntryActions(_ heading: VaultHeading, revision: Revision) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 12) {
                heading.fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: 0)
                entryHeadingActions(revision)
            }
            VStack(alignment: .leading, spacing: 6) {
                heading
                entryHeadingActions(revision).frame(maxWidth: .infinity, alignment: .trailing)
            }
        }
    }

    @ViewBuilder private func entryHeadingActions(_ revision: Revision) -> some View {
        if let session = model.session {
            let target = EntryActionTarget(revision, session: session)
            HStack(spacing: 4) {
                if let entry = revision.value {
                    VaultIconAction(L("编辑条目"), systemImage: "pencil") { model.editEntry(target) }
                        .accessibilityIdentifier("entry.edit")
                        .disabled(!model.canModifyEntries)
                    VaultIconAction(entry.isFavorite ? L("取消收藏") : L("收藏"),
                                    systemImage: entry.isFavorite ? "star.fill" : "star",
                                    color: entry.isFavorite ? VaultPalette.brass : .secondary) {
                        model.toggleFavorite(target)
                    }
                    .disabled(!model.canModifyEntries)
                    #if os(macOS)
                    VaultIconAction(L("删除条目…"), systemImage: "trash") { deletingEntry = target }
                        .disabled(!model.canModifyEntries)
                    #endif
                }
                VaultIconAction(L("版本历史"), systemImage: "clock.arrow.circlepath") { model.showHistory(for: revision.item, session: session) }
            }
        }
    }
}
