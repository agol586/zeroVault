import SwiftUI
import LocalAuthentication
import VaultCore

extension VaultWindow {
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
        switch biometricType {
        case .touchID: return ("Touch ID", "touchid")
        case .faceID: return ("Face ID", "faceid")
        default: return (L("生物识别"), "person.badge.key")
        }
    }

    func lockedVault(_ box: Box) -> some View {
        let shortcut = unlockGate.shortcut(deviceEnabled: deviceEnabled, biometric: Self.biometricLabel)
        let page = unlockGate.page(for: box.id, deviceEnabled: deviceEnabled)
        return VaultEntryGate(title: box.name, subtitle: L("解锁保险箱以访问其中的条目。"), statusSymbol: "lock.fill") {
            if page == .loading {
                ProgressView().accessibilityLabel(L("正在载入解锁方式"))
            } else if page == .shortcut, let shortcut {
                Button {
                    model.unlockDevice(box, gate: unlockGate) { unlockGate = $0 }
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
                } else if deviceEnabled && !unlockGate.biometricsAvailable && !unlockGate.allowsMacPassword {
                    Text(L("当前无法使用生物识别，请输入保险箱主密码。"))
                        .font(.callout).foregroundStyle(.secondary)
                }
                SecureField(L("主密码"), text: $password).vaultPlainTextInput()
                    .textFieldStyle(.roundedBorder).focused($passwordFocused)
                    .onSubmit(unlock)
                    .task {
                        #if os(macOS)
                        passwordFocused = true
                        #else
                        if unlockGate.usingPassword { passwordFocused = true }
                        #endif
                    }
                Button(action: unlock) {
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
                unlockGate.activate(hasTypedPassword: !password.isEmpty, biometricsAvailable: VaultStore.biometricsAvailable)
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
            NavigationStack { welcome.navigationTitle("ZeroVault") }
        } else if let active = model.session {
            #if os(macOS)
            if let workspaceTool {
                NavigationSplitView {
                    sidebar
                } detail: {
                    if workspaceTool == .audit {
                        passwordReview(embedded: true)
                    } else {
                        VaultSecretGenerator(model: model, embedded: true)
                    }
                }.navigationSplitViewStyle(.balanced)
            } else {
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
            }.navigationSplitViewStyle(.balanced)
        }
    }

    @ViewBuilder private func unlockedNavigation(_ active: Session) -> some View {
        if model.heads.isEmpty {
            NavigationSplitView(preferredCompactColumn: $lockedColumn) {
                sidebar
            } detail: {
                if model.unreadableRevisions > 0 {
                    VaultEntryGate(title: active.box.name, subtitle: L("当前没有可验证的条目。原保险箱已保留。"),
                                   statusSymbol: "exclamationmark.triangle") {
                        Button(action: model.reloadEntries) {
                            Label(L("重新读取条目"), systemImage: "arrow.clockwise").frame(maxWidth: .infinity)
                        }.buttonStyle(.borderedProminent)
                        restoreSeparateVault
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
        if let group = visibleGroups.first(where: { $0.item == model.itemID }) {
            let singleVersion = group.versions.count == 1
            VaultDetailSurface {
                if !singleVersion {
                    VaultDetailSection(title: L("版本冲突")) {
                        Label(L("选择要保留的版本，再保存合并结果。"), systemImage: "arrow.triangle.branch")
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(group.versions) { revision in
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
                            if entry.kind == .login {
                                #if os(macOS)
                                VStack(spacing: 0) { loginFields(entry, revision: revision) }
                                    .padding(.horizontal, 12).vaultInsetPanel()
                                #else
                                loginFields(entry, revision: revision)
                                #endif
                            } else if entry.kind == .note {
                                MarkdownNote(entry.secret)
                            } else {
                                AssetSummary(entry: entry, revision: revision, model: model,
                                             deviceEnabled: deviceEnabled, allowsSSHPrivateKeyPassword: allowsSSHPrivateKeyPassword, singleVersion: singleVersion)
                                    .id(revision.id)
                            }
                            if [.login, .totp, .passkey].contains(entry.kind) {
                                EntryAutoFillBanner(
                                    entry: entry,
                                    hasConflict: !singleVersion,
                                    environmentConfigured: autoFillEnvironmentConfigured,
                                    enrolledAlgorithmID: credentialEnvelopeID,
                                    availableAlgorithms: autoFillAlgorithms,
                                    busy: model.busy,
                                    onEditDomain: { edit(revision, among: group.versions) },
                                    onEnroll: beginAutoFillEnrollment,
                                    onShowGuide: { showingEnvironmentCheck = true }
                                )
                                .id(revision.id)
                            }
                            if !singleVersion {
                                Button { edit(revision, among: group.versions) } label: {
                                    Label(L("选择此版本…"), systemImage: "pencil")
                                }
                                .accessibilityIdentifier("entry.edit")
                                #if os(macOS)
                                .vaultAction()
                                #else
                                .buttonStyle(.borderless)
                                #endif
                            }
                        } else if !singleVersion {
                            Button(L("选择删除版本…")) { showingVersions = true }
                        }
                    }
                }
                #if os(macOS)
                if singleVersion, group.versions.first?.value?.kind == .ssh, let session = model.session {
                    SSHSigningAudit(session: session, item: group.item, model: model).id(group.item)
                }
                #endif
                if !singleVersion {
                    VaultDetailSection {
                        Button { showingVersions = true } label: { Label(L("版本历史"), systemImage: "clock.arrow.circlepath") }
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

    @ViewBuilder private func loginFields(_ entry: Entry, revision: Revision) -> some View {
        if !entry.username.isEmpty {
            LabeledContent(L("用户名 / 邮箱")) {
                HStack(spacing: 4) {
                    Text(entry.username).monospaced().textSelection(.enabled)
                    VaultCopyAction(L("复制用户名")) { model.copySecret(entry.username) }
                }
            }
        }
        if entry.secret.isEmpty {
            LabeledContent(L("登录密码"), value: L("未保存密码"))
        } else {
            LabeledContent {
                let revealed = revealedLogin == revision.id
                HStack(spacing: 4) {
                    Group {
                        if revealed {
                            Text(entry.secret).textSelection(.enabled).privacySensitive()
                        } else {
                            Text("••••••••••••••••")
                        }
                    }
                    .monospaced()
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 5))
                    .accessibilityLabel(revealed ? entry.secret : L("已隐藏"))
                    VaultIconAction(revealed ? L("隐藏密码") : L("显示密码"), systemImage: revealed ? "eye.slash" : "eye") {
                        withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                            revealedLogin = revealed ? nil : revision.id
                        }
                    }
                    VaultCopyAction(L("复制密码")) { model.copySecret(entry.secret) }
                }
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
            .onDisappear {
                if revealedLogin == revision.id { revealedLogin = nil }
            }
        }
        if let token = PasswordAudit.linkedTimeCode(for: revision, in: model.heads) {
            LoginTimeCodeCard(token: token) { code, expiration in
                model.copySecret(code, expiresAt: expiration)
            }
        }
        if let service = entry.service, !service.isEmpty {
            LabeledContent(L("关联域名（AutoFill）")) {
                if let host = try? CredentialDomain.normalize(service), let url = URL(string: "https://" + host) {
                    Link(destination: url) { Label(host, systemImage: "arrow.up.right.square") }
                        .tint(VaultPalette.login)
                } else { Text(service) }
            }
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
        let subtitle = revision.createdAt.map { L("%@ · 更新于 %@", type.title, $0.formatted(date: .abbreviated, time: .shortened)) } ?? type.title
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

    private func entryHeadingActions(_ revision: Revision) -> some View {
        HStack(spacing: 4) {
            if let entry = revision.value {
                VaultIconAction(L("编辑条目"), systemImage: "pencil") { edit(revision, among: [revision]) }
                    .accessibilityIdentifier("entry.edit")
                    #if os(macOS)
                    .disabled(model.busy)
                    #endif
                VaultIconAction(entry.isFavorite ? L("取消收藏") : L("收藏"),
                                systemImage: entry.isFavorite ? "star.fill" : "star",
                                color: entry.isFavorite ? VaultPalette.brass : .secondary) {
                    model.toggleFavorite(revision)
                }
                .disabled(model.busy)
                #if os(macOS)
                VaultIconAction(L("删除条目…"), systemImage: "trash") { deletingEntry = revision }
                    .disabled(model.busy)
                #endif
            }
            VaultIconAction(L("版本历史"), systemImage: "clock.arrow.circlepath") { showingVersions = true }
        }
    }

    func edit(_ revision: Revision, among versions: [Revision]) {
        let panel = VaultPanel.edit(revision.item, [revision] + versions.filter { $0.id != revision.id })
        let entry = revision.value
        let needsAuthorization = entry?.kind == .hardware || (entry?.kind == .seed && entry?.walletAddresses == nil)
        if needsAuthorization, let session = model.session {
            model.run { core in
                _ = try await core.revealProtected(revision, session: session)
                return { model.panel = panel }
            }
        } else { model.panel = panel }
    }
}
