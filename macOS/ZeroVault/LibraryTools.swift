import SwiftUI
import UniformTypeIdentifiers
import VaultCore

struct ClickableDisclosureGroupStyle: DisclosureGroupStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                    configuration.isExpanded.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(.degrees(configuration.isExpanded ? 90 : 0))
                        .frame(width: 12)
                        .accessibilityHidden(true)
                    configuration.label
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if configuration.isExpanded {
                configuration.content
                    .padding(.leading, 18)
            }
        }
    }
}

struct SheetPrivacy: ViewModifier {
    @Environment(\.scenePhase) private var phase
    func body(content: Content) -> some View {
        content
            .disclosureGroupStyle(ClickableDisclosureGroupStyle())
            .accessibilityHidden(phase != .active)
            .overlay { if phase != .active { Rectangle().fill(.background).overlay { Label("ZeroVault", systemImage: "lock") } } }
    }
}

extension RevisionSummary {
    var historyLabel: String {
        let time = createdAt.map { L10n.timestamp($0, time: .standard) } ?? L("时间未记录")
        return time + " · " + id.uuidString.prefix(8)
    }
}

extension EnvironmentRestrictions {
    func warning(replacing current: [Self]) -> String? {
        guard !contains(.highRisk), current.contains(where: { $0.contains(.highRisk) }) else { return nil }
        return L("此版本没有高风险标签。符合条件的 zv run 请求可设为「始终允许」，MCP 可为相同命令申请会话授权。")
    }
}

extension VersionChoice {
    var confirmationMessage: String {
        let effect = heads.count > 1
            ? L("将以所选版本解决当前冲突。所有分支都会保留在历史中。")
            : L("历史版本会保留。")
        let warning = revision.environmentRestrictions?.warning(replacing: currentRestrictions)
        return [revision.title + "\n" + revision.historyLabel, effect, warning]
            .compactMap { $0 }.joined(separator: "\n\n")
    }
}

struct VersionHistory: View {
    @ObservedObject var model: VaultWorkspace
    let target: VersionHistoryTarget
    let didRestore: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var rows: [RevisionSummary] = []
    @State private var loading = true
    @State private var loadError: String?
    @State private var selected: VersionChoice?
    @State private var problem: String?
    @State private var confirming = false
    @State private var working = false
    private func reload() async {
        loading = true
        loadError = nil
        defer { loading = false }
        do {
            guard let store = model.store else { throw VaultError.locked }
            let history = try await store.versions(of: target.item, session: target.session)
            guard !Task.isCancelled, model.historyTarget?.id == target.id else { return }
            rows = history
        } catch {
            rows = []
            loadError = L(error)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VaultHeading(title: L("版本历史"), subtitle: target.session.box.name, symbol: "clock.arrow.circlepath")
            let hasConflict = rows.filter(\.isHead).count > 1
            List(rows) { row in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(row.title)
                        if row.isHead { Text(L("当前版本")).font(.footnote).foregroundStyle(.secondary) }
                        if row.isDeleted { Image(systemName: "trash").accessibilityLabel(L("已删除")) }
                    }
                    Text(verbatim: row.historyLabel).font(.footnote).foregroundStyle(.secondary)
                    if row.isDeleted ? row.isHead && hasConflict : !row.isHead || hasConflict {
                        Button(row.isDeleted ? L("保留删除…") : L("恢复此版本…")) {
                            selected = VersionChoice(row, in: rows)
                            confirming = true
                        }
                        .disabled(!model.canModifyEntries)
                        .accessibilityValue(Text(verbatim: row.title + " · " + row.historyLabel))
                    }
                }
            }
            .overlay {
                if loading {
                    ProgressView(L("正在读取版本历史"))
                } else if let loadError {
                    ContentUnavailableView {
                        Label(L("无法读取版本历史"), systemImage: "exclamationmark.triangle")
                    } description: { Text(loadError) } actions: {
                        Button(L("重试")) { Task { await reload() } }
                    }
                } else if rows.isEmpty {
                    ContentUnavailableView(L("没有版本记录"), systemImage: "clock")
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
            HStack { Spacer(); Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction) }
        }
        .padding().frame(minWidth: 300, minHeight: 320)
        .disabled(working || model.busy).interactiveDismissDisabled(working)
        .task { await reload() }
        .confirmationDialog(selected?.revision.isDeleted == true ? L("移到已删除条目？") : L("将所选版本保存为当前版本？"),
                            isPresented: $confirming, titleVisibility: .visible, presenting: selected) { selected in
            Button(selected.revision.isDeleted ? L("确认删除") : L("恢复版本"),
                   role: selected.revision.isDeleted ? .destructive : nil) {
                working = true
                problem = nil
                Task {
                    defer { working = false }
                    do {
                        if try await model.applyVersion(selected, to: target) {
                            didRestore()
                            dismiss()
                        }
                    } catch {
                        guard model.historyTarget?.id == target.id else { return }
                        problem = L(error)
                        await reload()
                    }
                }
            }
            Button(L("取消"), role: .cancel) {}
        } message: { selected in
            Text(verbatim: selected.confirmationMessage)
        }
    }
}

struct PasswordStrengthAssessment: Equatable {
    enum Level: Int, Equatable {
        case weak = 1, fair = 2, strong = 3

        var label: String {
            switch self {
            case .weak: L("较弱")
            case .fair: L("一般")
            case .strong: L("强")
            }
        }

        var color: Color {
            switch self {
            case .weak: VaultPalette.token
            case .fair: VaultPalette.brass
            case .strong: VaultPalette.teal
            }
        }
    }

    let level: Level
    let summary: String

    static func evaluate(_ password: String) -> Self? {
        guard !password.isEmpty else { return nil }
        let length = password.count
        if let pattern = PasswordAudit.pattern(in: password) {
            return Self(level: .weak, summary: pattern.localizedReason)
        }
        var classes = 0
        if password.rangeOfCharacter(from: .lowercaseLetters) != nil { classes += 1 }
        if password.rangeOfCharacter(from: .uppercaseLetters) != nil { classes += 1 }
        if password.rangeOfCharacter(from: .decimalDigits) != nil { classes += 1 }
        if password.unicodeScalars.contains(where: { !CharacterSet.alphanumerics.contains($0) }) { classes += 1 }

        if length < 12 {
            return Self(level: .weak, summary: L("%d 位 · 建议至少 12 位", length))
        }
        if length >= 16 && classes >= 3 {
            return Self(level: .strong, summary: L("%d 位 · 强度良好", length))
        }
        if classes >= 2 {
            return Self(level: .fair, summary: L("%d 位 · 可增加长度或字符种类", length))
        }
        return Self(level: .weak, summary: L("%d 位 · 字符种类单一", length))
    }
}

struct CredentialValueField: View {
    let isLogin: Bool
    let isNew: Bool
    @Binding var password: String
    let feedbackID: UUID
    let copy: (String) -> Bool
    @State private var replacing = false
    @State private var includeSymbols = true
    @Environment(\.colorSchemeContrast) private var contrast

    private func requestPassword(symbols: Bool) {
        includeSymbols = symbols
        if password.isEmpty { password = LoginPasswordGenerator.generate(includingSymbols: symbols) }
        else { replacing = true }
    }

    private var copyButton: some View {
        VaultCopyAction(isLogin ? L("复制当前输入的密码") : L("复制私密文本")) { copy(password) }
            .id(feedbackID)
            .disabled(password.isEmpty)
    }

    private var generateMenu: some View {
        let title = isLogin ? L("生成随机密码") : L("生成随机值")
        return Menu {
            Button(L("24 位字母、数字和符号")) { requestPassword(symbols: true) }
            Button(L("24 位字母和数字")) { requestPassword(symbols: false) }
        } label: {
            Image(systemName: "wand.and.stars")
                .foregroundStyle(.secondary)
                .frame(width: 24, height: 24)
                .contentShape(Rectangle())
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help(title)
        .accessibilityLabel(title)
    }

    private var trailingActions: some View {
        HStack(spacing: 4) {
            generateMenu
            copyButton
        }
    }

    var body: some View {
        Group {
            if isLogin {
                VaultFormField(L("密码"), text: $password, prompt: L("输入密码"), kind: .newPassword,
                               revealable: true, revealLabel: L("密码"), fieldIdentifier: "entry.password") {
                    trailingActions
                }
            } else {
                SensitiveTextEditor(.secret, text: $password, isNew: isNew) { trailingActions }
            }
            if isLogin, let assessment = PasswordStrengthAssessment.evaluate(password) {
                let tint = contrast == .increased ? Color.primary : assessment.level.color
                HStack(spacing: 8) {
                    HStack(spacing: 3) {
                        ForEach(1...3, id: \.self) { step in
                            Capsule()
                                .fill(step <= assessment.level.rawValue ? tint : Color.secondary.opacity(0.2))
                                .frame(width: 18, height: 4)
                        }
                    }
                    .accessibilityHidden(true)
                    Text(assessment.level.label + " · " + assessment.summary)
                        .font(.footnote)
                        .foregroundStyle(assessment.level == .strong ? .secondary : tint)
                }
                .accessibilityElement(children: .combine)
                .accessibilityLabel(L("密码强度：%@，%@", assessment.level.label, assessment.summary))
            }
        }
        .confirmationDialog(isLogin ? L("替换编辑框中的密码？") : L("替换当前私密文本？"), isPresented: $replacing) {
            Button(L("生成并替换")) { password = LoginPasswordGenerator.generate(includingSymbols: includeSymbols) }
            Button(L("取消"), role: .cancel) {}
        } message: { Text(isLogin ? L("保存更改后才会更新保险箱条目。网站密码需在对应服务中修改。") : L("生成的随机值不会更新外部服务的密钥。")) }
    }
}

private extension PasswordFinding.Pattern {
    var localizedReason: String {
        switch self {
        case .repetition: L("字符片段重复")
        case .sequence: L("连续字母或数字")
        }
    }
}

extension PasswordFinding {
    var reasons: String {
        if missing { return L("未保存密码") }
        var labels: [String] = []
        if short { labels.append(L("少于 12 个字符")) }
        if let pattern { labels.append(pattern.localizedReason) }
        if reused { labels.append(L("跨条目复用")) }
        return labels.joined(separator: " · ")
    }
}

struct BreachCheckTarget: Hashable {
    let session: Session
    let revisionID: UUID

    static func candidate(_ versions: [Revision]) -> Revision? {
        guard versions.count == 1, let row = versions.first,
              let entry = row.value, entry.kind == .login, !entry.secret.isEmpty else { return nil }
        return row
    }

    @MainActor
    func login(in model: VaultWorkspace) -> Entry? {
        guard model.session == session else { return nil }
        return model.groups.lazy.compactMap { Self.candidate($0.versions) }
            .first { $0.id == revisionID }?.value
    }
}

/// One review per set of heads. Retain display metadata only, never credential material.
final class PasswordReviewIndex {
    struct Login: Identifiable {
        let id: UUID
        let title: String
        var account: String
        let conflict: Bool
        let canLink: Bool
        var label: String { account.isEmpty ? title : title + " · " + account }
    }

    let logins: [UUID: Login]
    let missingMFA: [Login]
    let breachCandidates: [Login]
    let hasConflicts: Bool
    let hardwareCount: Int
    let softwareCount: Int

    @MainActor init(model: VaultWorkspace) {
        var rows: [UUID: Login] = [:]
        var matchingIDs: [String: [UUID]] = [:]
        var conflicts = false
        var hardware = 0
        var software = 0
        for group in model.groups {
            let conflict = group.versions.count > 1
            for row in group.versions {
                guard let entry = row.value else { continue }
                if conflict {
                    if [.login, .passkey].contains(entry.kind) { conflicts = true }
                } else if entry.isDeviceBound { hardware += 1 }
                else { software += 1 }
                guard entry.kind == .login else { continue }
                let account = [entry.service ?? "", entry.username]
                    .filter { !$0.isEmpty }.joined(separator: " · ")
                let login = Login(id: row.id, title: entry.title, account: account, conflict: conflict,
                                  canLink: PasswordAudit.mfaAccount(for: entry) != nil)
                rows[row.id] = login
                matchingIDs[login.label, default: []].append(row.id)
            }
        }
        for ids in matchingIDs.values where ids.count > 1 {
            for id in ids {
                guard var login = rows[id] else { continue }
                login.account = [login.account, String(id.uuidString.prefix(8))].filter { !$0.isEmpty }.joined(separator: " · ")
                rows[id] = login
            }
        }
        logins = rows
        breachCandidates = model.groups.compactMap { group in
            BreachCheckTarget.candidate(group.versions).flatMap { rows[$0.id] }
        }
        missingMFA = PasswordAudit.loginsWithoutSavedMFA(model.heads).compactMap { rows[$0.id] }
        hasConflicts = conflicts
        hardwareCount = hardware
        softwareCount = software
    }
}

struct BreachDirectorySelection: Equatable {
    let id = UUID()
    let target: BreachCheckTarget
    let epoch: UUID

    static func consume(_ id: UUID, pending: inout Self?, target: BreachCheckTarget?, epoch: UUID) -> BreachCheckTarget? {
        guard let selection = pending, selection.id == id else { return nil }
        pending = nil
        guard selection.epoch == epoch, selection.target == target else { return nil }
        return selection.target
    }
}

struct PasswordReview: View {
    @ObservedObject var model: VaultWorkspace
    var embedded = false
    let repairPassword: (UUID) -> Void
    let addMFA: (UUID) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var result: String?
    @State private var selected: BreachCheckTarget?
    @State private var pickingDirectory = false
    @State private var directorySelection: BreachDirectorySelection?
    #if os(macOS)
    @State private var directoryPanel: NSOpenPanel?
    #endif

    private var target: BreachCheckTarget? {
        guard let selected, selected.login(in: model) != nil else { return nil }
        return selected
    }
    @State private var job: Task<Void, Never>?
    @State private var requestID = UUID()

    private var pickingLocalDirectory: Bool {
        #if os(macOS)
        directoryPanel != nil
        #else
        pickingDirectory
        #endif
    }

    private func cancelDirectoryPicker() {
        directorySelection = nil
        #if os(macOS)
        guard let panel = directoryPanel else { return }
        directoryPanel = nil
        panel.cancel(nil)
        #else
        pickingDirectory = false
        #endif
    }

    #if os(macOS)
    private func openBreachDirectoryPicker() {
        guard !model.lockIfExpired(), let origin = target, directoryPanel == nil else { return }
        let selection = BreachDirectorySelection(target: origin, epoch: model.epoch)
        directorySelection = selection
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = false
        panel.prompt = L("选择")
        directoryPanel = panel
        let finish: (NSApplication.ModalResponse) -> Void = { response in
            Task { @MainActor in
                guard directoryPanel === panel else { return }
                directoryPanel = nil
                guard BreachDirectorySelection.consume(selection.id, pending: &directorySelection,
                                                       target: target, epoch: model.epoch) != nil,
                      response == .OK, let url = panel.url, !model.lockIfExpired() else {
                    return
                }
                lookup(directory: url)
            }
        }
        if let host = NSApp.keyWindow ?? NSApp.mainWindow {
            panel.beginSheetModal(for: host, completionHandler: finish)
        } else {
            panel.begin(completionHandler: finish)
        }
    }
    #endif

    private func cancelQuery() {
        requestID = UUID()
        job?.cancel(); job = nil; result = nil
    }
    private func lookup(directory: URL?) {
        cancelQuery()
        guard let target else { return }
        let token = requestID
        job = Task {
            defer { if requestID == token { job = nil } }
            guard !Task.isCancelled, !model.lockIfExpired(), let entry = target.login(in: model) else { return }
            let scoped = directory?.startAccessingSecurityScopedResource() == true
            defer { if scoped { directory?.stopAccessingSecurityScopedResource() } }
            let message: String
            do {
                let count: Int
                if let directory { count = try await PasswordAudit.offlineBreachCount(password: entry.secret, directory: directory) }
                else { count = try await PasswordAudit.breachCount(password: entry.secret) }
                let source = directory == nil ? L("联网查询") : L("本地哈希库")
                message = count == 0
                    ? L("%@未收录此密码。", source)
                    : L("%@记录此密码出现 %@ 次。", source, count.formatted())
            } catch { message = L(error) }
            guard !Task.isCancelled, requestID == token, !model.lockIfExpired(), self.target == target else { return }
            result = message
        }
    }

    private var review: PasswordReviewIndex { model.passwordReview }

    @ViewBuilder private var coverageNotice: some View {
        if model.unreadableRevisions > 0 {
            Label(L("部分修订无法读取，检查结果不完整。"), systemImage: "exclamationmark.triangle")
        }
        if review.hasConflicts {
            Label(L("MFA 和泄露检查已跳过有冲突的条目，请先解决版本冲突。"), systemImage: "exclamationmark.triangle")
        }
    }

    @ViewBuilder private func passwordRows(_ findings: [PasswordFinding]) -> some View {
        if findings.isEmpty, model.unreadableRevisions == 0 { Label(L("未发现弱密码或跨条目复用"), systemImage: "checkmark.circle") }
        ForEach(findings) { finding in
            if let login = review.logins[finding.id] {
                reviewRow(login, reason: finding.reasons, action: login.conflict ? L("解决冲突") : L("前往修复")) {
                    repairPassword(login.id)
                }
            }
        }
    }

    @ViewBuilder private func mfaRows(_ missing: [PasswordReviewIndex.Login]) -> some View {
        if missing.isEmpty, model.unreadableRevisions == 0, !review.hasConflicts {
            Label(L("未发现缺少 MFA 记录的登录条目"), systemImage: "checkmark.circle")
        }
        ForEach(missing) { login in
            reviewRow(login, action: login.canLink ? L("添加动态验证码") : L("补全域名和账号")) {
                if login.canLink { addMFA(login.id) } else { repairPassword(login.id) }
            }
        }
    }

    @ViewBuilder func reviewRow(_ login: PasswordReviewIndex.Login, reason: String? = nil,
                                action: String, perform: @escaping () -> Void) -> some View {
        let identity = VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: login.title).font(.callout.weight(.medium))
            if !login.account.isEmpty { Text(verbatim: login.account).font(.footnote).foregroundStyle(.secondary) }
            if let reason { Text(reason).font(.footnote).foregroundStyle(.secondary) }
        }
        .fixedSize(horizontal: false, vertical: true)
        if embedded {
            let button = Button(action, action: perform).buttonStyle(.bordered)
                .accessibilityLabel([action, login.label].joined(separator: " · "))
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { identity.fixedSize(); Spacer(minLength: 0); button.fixedSize() }
                VStack(alignment: .leading, spacing: 8) { identity; button }
            }.padding(.vertical, 6)
        } else {
            Button {
                dismiss()
                perform()
            } label: {
                VStack(alignment: .leading, spacing: 5) {
                    identity
                    Text(action).font(.callout).foregroundStyle(Color.accentColor)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private var breachLookup: some View {
        let logins = review.breachCandidates
        return VStack(alignment: .leading, spacing: 8) {
            if logins.isEmpty {
                Text(L("没有可检查的登录凭据。只能检查已保存密码且没有版本冲突的登录凭据。"))
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Picker(L("登录凭据"), selection: $selected) {
                    Text(L("选择登录条目")).tag(nil as BreachCheckTarget?)
                    ForEach(logins) { row in
                        if let session = model.session {
                            Text(verbatim: row.label)
                                .tag(Optional(BreachCheckTarget(session: session, revisionID: row.id)))
                        }
                    }
                }
                Text(L("本地检查不联网。在线检查只向 Pwned Passwords 发送密码哈希的前 5 位。"))
                    .font(.footnote).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                ViewThatFits(in: .horizontal) {
                    HStack { breachActions }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading) { breachActions }
                }
                .disabled(target == nil || job != nil || pickingLocalDirectory)
            }
            if job != nil {
                HStack {
                    ProgressView().controlSize(.small)
                    Button(L("取消")) { cancelQuery() }
                }
            }
            if target != nil, let result { Text(result) }
        }
        .onChange(of: target) { _, current in
            cancelQuery()
            cancelDirectoryPicker()
            if current == nil { selected = nil }
        }
    }

    @ViewBuilder private var breachActions: some View {
        Button(L("选择本地 SHA-1 前缀目录…"), systemImage: "folder") {
            #if os(macOS)
            openBreachDirectoryPicker()
            #else
            guard let origin = target else { return }
            directorySelection = BreachDirectorySelection(target: origin, epoch: model.epoch)
            pickingDirectory = true
            #endif
        }
        Button(L("在线检查"), systemImage: "network") { lookup(directory: nil) }
    }

    #if os(macOS)
    private func auditMetric(_ title: String, count: Int, symbol: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: symbol).font(.footnote.weight(.medium))
            Text(count.formatted()).font(.title2.monospacedDigit().weight(.semibold))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12).vaultInsetPanel(tint: tint)
    }
    #endif

    var body: some View {
        let findings = model.orderedPasswordFindings
        let missingMFA = review.missingMFA
        let heading = VaultHeading(title: L("安全健康度"), subtitle: model.selected?.name ?? "", symbol: "checkmark.shield")
        return Group {
            #if os(macOS)
            if embedded {
                let softwareDomain: AssetDomainBadge.Domain = model.cloudDomainEnabled ? .cloud : .local
                VaultDetailSurface {
                    coverageNotice
                    HStack(alignment: .top, spacing: 10) {
                        auditMetric(L("待处理问题"), count: findings.count + missingMFA.count, symbol: "exclamationmark.shield", tint: .teal)
                        auditMetric(L("SEP 硬件密钥"), count: review.hardwareCount, symbol: "cpu", tint: .orange)
                        auditMetric(softwareDomain == .cloud ? model.activeSyncBackend.displayName : softwareDomain.localizedTitle,
                                    count: review.softwareCount,
                                    symbol: softwareDomain == .cloud ? model.activeSyncBackend.symbol : softwareDomain.symbol, tint: .blue)
                    }
                    VaultDetailSection(title: L("密码风险 · %d", findings.count)) {
                        VStack(alignment: .leading, spacing: 0) { passwordRows(findings) }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12).vaultInsetPanel().buttonStyle(.borderless)
                    }
                    VaultDetailSection(title: L("缺少 MFA 记录 · %d", missingMFA.count)) {
                        VStack(alignment: .leading, spacing: 0) { mfaRows(missingMFA) }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(12).vaultInsetPanel().buttonStyle(.borderless)
                        Text(L("按本箱的域名和账号匹配。服务的 MFA 设置以网站为准。"))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    VaultDetailSection(title: L("检查密码泄露记录")) { breachLookup }
                }
                .safeAreaInset(edge: .top, spacing: 0) {
                    heading.padding(.horizontal, 24).padding(.vertical, 13)
                        .background(VaultPalette.detail)
                        .overlay(alignment: .bottom) { Divider() }
                }
            } else {
                reviewSheet(heading: heading, findings: findings, missingMFA: missingMFA)
            }
            #else
            reviewSheet(heading: heading, findings: findings, missingMFA: missingMFA)
            #endif
        }
        #if !os(macOS)
        .fileImporter(isPresented: $pickingDirectory, allowedContentTypes: [.folder]) { response in
            guard let selection = directorySelection,
                  BreachDirectorySelection.consume(selection.id, pending: &directorySelection,
                                                   target: target, epoch: model.epoch) != nil else { return }
            do { lookup(directory: try response.get()) }
            catch { if (error as NSError).code != NSUserCancelledError { result = L(error) } }
        }
        #endif
        .onChange(of: model.session) { _, _ in
            cancelDirectoryPicker()
            cancelQuery()
        }
        .onDisappear { cancelDirectoryPicker(); cancelQuery() }
    }

    private func reviewSheet(heading: VaultHeading, findings: [PasswordFinding], missingMFA: [PasswordReviewIndex.Login]) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            heading
            List {
                coverageNotice
                Section(L("密码风险 · %d", findings.count)) { passwordRows(findings) }
                Section {
                    mfaRows(missingMFA)
                } header: {
                    Text(L("缺少 MFA 记录 · %d", missingMFA.count))
                } footer: {
                    Text(L("按服务域名和账号匹配本箱的动态验证码或通行密钥。服务的 MFA 设置以网站为准。"))
                }
            }.frame(minHeight: 160)
            breachLookup
            HStack { Spacer(); Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction) }
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: 450, minHeight: 440)
        #endif
    }
}
struct VaultSecretGenerator: View {
    private enum Mode: String, CaseIterable {
        case password = "随机密码", phrase = "易记词组", apiKey = "API 密钥"
        var localizedTitle: String { L(rawValue) }
    }
    private struct Options: Equatable {
        var mode = Mode.password
        var length = 24
        var words = 6
        var bytes = 32
        var symbols = true
    }
    @ObservedObject var model: VaultWorkspace
    var embedded = false
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var options = Options()
    @State private var output = ""
    @State private var draftClipboard = DraftClipboard()
    @State private var error: String?

    private var entropy: Double {
        switch options.mode {
        case .password: LoginPasswordGenerator.entropy(includingSymbols: options.symbols, length: options.length)
        case .phrase: Double(options.words * 11)
        case .apiKey: Double(options.bytes * 8)
        }
    }

    private func regenerate() {
        draftClipboard.invalidate(in: model)
        do {
            switch options.mode {
            case .password: output = LoginPasswordGenerator.generate(includingSymbols: options.symbols, length: options.length)
            case .phrase: output = try SecretGenerator.passphrase(wordCount: options.words)
            case .apiKey: output = try SecretGenerator.apiKey(byteCount: options.bytes)
            }
            error = nil
        } catch {
            output = ""
            self.error = L(error)
        }
    }

    private var modePicker: some View {
        Picker(L("类型"), selection: $options.mode) {
            ForEach(Mode.allCases, id: \.self) { Text($0.localizedTitle).tag($0) }
        }.pickerStyle(.segmented)
    }

    @ViewBuilder private var generatorOptions: some View {
        switch options.mode {
        case .password:
            if embedded {
                LabeledContent(L("密码长度"), value: L("%d 字符", options.length))
                Slider(value: Binding(get: { Double(options.length) }, set: { options.length = Int($0) }), in: 12...64, step: 1) {
                    Text(L("密码长度"))
                }.labelsHidden()
            } else {
                Stepper(L("长度 · %d 字符", options.length), value: $options.length, in: 12...64)
            }
            Toggle(L("包含符号"), isOn: $options.symbols)
        case .phrase: Stepper(L("词数 · %d", options.words), value: $options.words, in: 3...12)
        case .apiKey: Stepper(L("随机字节 · %d", options.bytes), value: $options.bytes, in: 16...64)
        }
    }

    private var generatorResult: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Text(output.isEmpty ? L("点击重新生成") : output)
                    .font(embedded ? .title3.monospaced().weight(.medium) : .body.monospaced())
                    .textSelection(.disabled).privacySensitive()
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                VaultIconAction(L("重新生成"), systemImage: "arrow.clockwise") { regenerate() }
                VaultCopyAction(L("复制生成结果")) { [session = model.session] in
                    draftClipboard.copy(output, in: model, session: session)
                }
                .id(output.isEmpty ? nil : draftClipboard.feedbackID)
                .disabled(output.isEmpty)
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
    }

    private var entropyLabel: some View {
        LabeledContent(L("生成熵"), value: entropy.formatted(.number.precision(.fractionLength(1))) + " bit")
    }

    var body: some View {
        let heading = VaultHeading(title: L("密码与密钥生成器"), subtitle: L("在本机随机生成"), symbol: "wand.and.stars", color: VaultPalette.steel)
        return Group {
            #if os(macOS)
            if embedded {
                VaultDetailSurface {
                    modePicker.labelsHidden()
                    VStack(alignment: .leading, spacing: 8) {
                        generatorResult
                        entropyLabel
                    }.padding(14).vaultInsetPanel()
                    VStack(alignment: .leading, spacing: 10) {
                        generatorOptions
                    }.padding(14).vaultInsetPanel()
                }
                .safeAreaInset(edge: .top, spacing: 0) {
                    heading.padding(.horizontal, 24).padding(.vertical, 13)
                        .background(VaultPalette.detail)
                        .overlay(alignment: .bottom) { Divider() }
                }
            } else {
                generatorSheet(heading)
            }
            #else
            generatorSheet(heading)
            #endif
        }
        .onAppear { regenerate() }
        .onChange(of: options) { _, _ in regenerate() }
        .onChange(of: phase) { _, phase in if phase != .active { output = "" } }
    }

    private func generatorSheet(_ heading: VaultHeading) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            heading
            Form {
                modePicker
                Section(L("生成选项")) {
                    generatorOptions
                    entropyLabel
                }
                Section(L("结果")) { generatorResult }
            }.formStyle(.grouped)
            HStack { Spacer(); Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction) }
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 410)
        #endif
    }
}

struct VaultCommandPalette: View {
    enum Action: Hashable {
        case create, generator, audit, lock, entry(UUID)
        #if os(macOS)
        case vault, access, activity, vaultSettings
        #endif
    }

    struct Choice {
        let action: Action
        let session: Session

        @MainActor func isCurrent(in model: VaultWorkspace) -> Bool {
            guard model.session == session, !model.lockIfExpired() else { return false }
            if case .entry(let item) = action {
                return model.heads.contains { $0.item == item && $0.value != nil }
            }
            return true
        }
    }

    struct Command: Identifiable {
        let id: Action
        let title: String
        let symbol: String
        var keywords = ""
        var subtitle = ""
        var shortcut: String? = nil
        var tint: Color? = nil
        var spokenLabel: String {
            [title, subtitle].filter { !$0.isEmpty }.joined(separator: " · ")
        }

        // Prefer the command being named over another action that mentions it.
        func matchRank(for query: String) -> Int? {
            guard !query.isEmpty else { return 0 }
            let fields = [title, keywords]
            if fields.contains(where: { $0.localizedCaseInsensitiveCompare(query) == .orderedSame }) { return 0 }
            if fields.contains(where: {
                $0.range(of: query, options: [.anchored, .caseInsensitive], locale: .current) != nil
            }) { return 1 }
            return (title + " " + keywords).localizedCaseInsensitiveContains(query) ? 2 : nil
        }

        var isEntry: Bool {
            if case .entry = id { return true }
            return false
        }
    }

    @ObservedObject var model: VaultWorkspace
    @State private var origin: Session
    let select: (Choice) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var searchFocused: Bool
    @State private var query = ""
    @State private var highlighted: Action?
    @State private var hovered: Action?

    init(model: VaultWorkspace, session: Session, select: @escaping (Choice) -> Void) {
        self.model = model
        _origin = State(initialValue: session)
        self.select = select
    }

    private static func entrySubtitle(_ entry: Entry) -> String {
        let secondary: String = switch entry.kind {
        case .ssh: entry.sshComment ?? ""
        case .hardware: entry.hardware?.serial.isEmpty == false ? "#" + (entry.hardware?.serial ?? "") : (entry.hardware?.services ?? "")
        default: [entry.username, entry.service ?? ""].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.first { !$0.isEmpty } ?? ""
        }
        return secondary.isEmpty ? entry.typeAppearance.title : entry.typeAppearance.title + " · " + secondary
    }

    static func results(for query: String, entries: [Revision],
                        verifiedWalletAddresses: [UUID: WalletAddresses] = [:]) -> [Command] {
        var commands: [Command] = [
            .init(id: .create, title: L("新建条目"), symbol: "plus", keywords: L("new 钱包 wallet SSH"), shortcut: "⌘N", tint: VaultPalette.accent),
            .init(id: .generator, title: L("密码与密钥生成器"), symbol: "wand.and.stars", keywords: "generate password token", tint: VaultPalette.steel),
            .init(id: .audit, title: L("安全健康度"), symbol: "checkmark.shield", keywords: "audit mfa", tint: VaultPalette.teal),
            .init(id: .lock, title: L("立即锁定保险箱"), symbol: "lock", keywords: "lock", shortcut: "⌘L", tint: VaultPalette.brass)
        ]
        #if os(macOS)
        commands += [
            .init(id: .vault, title: L("保险箱"), symbol: "lock.square.stack", keywords: "Vault", shortcut: "⌘1"),
            .init(id: .vaultSettings, title: L("保险箱设置…"), symbol: "gearshape",
                  keywords: "自动锁定 生物识别 修改主密码 自动填充 settings auto lock biometrics change master password autofill"),
            .init(id: .access, title: L("访问管理"), symbol: "person.badge.key", keywords: "Access", shortcut: "⌘2", tint: VaultPalette.teal),
            .init(id: .activity, title: L("活动记录"), symbol: "list.bullet.rectangle", keywords: "Activity", shortcut: "⌘3", tint: VaultPalette.verification)
        ]
        #endif
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        var matches = commands.compactMap { command in
            command.matchRank(for: needle).map { (rank: $0, command: command) }
        }.sorted { $0.rank < $1.rank }.map(\.command)
        var seen = Set<UUID>()
        for row in entries {
            guard let entry = row.value, !seen.contains(row.item),
                  entry.matchesLibrarySearch(needle, verifiedAddresses: verifiedWalletAddresses[row.id]) else { continue }
            let appearance = entry.typeAppearance
            matches.append(Command(id: .entry(row.item), title: entry.title, symbol: appearance.symbol,
                                   subtitle: entrySubtitle(entry), tint: appearance.color))
            seen.insert(row.item)
            if seen.count == 12 { break }
        }
        return matches
    }

    static func move(_ selection: Action?, by step: Int, in matches: [Command]) -> Action? {
        guard let index = matches.firstIndex(where: { $0.id == selection }) else {
            return step > 0 ? matches.first?.id : matches.last?.id
        }
        let next = index + step
        return matches.indices.contains(next) ? matches[next].id : selection
    }

    private func run(_ command: Command) {
        let choice = Choice(action: command.id, session: origin)
        guard choice.isCurrent(in: model) else { return }
        dismiss()
        select(choice)
    }

    private func commandSearch(_ matches: [Command]) -> some View {
        #if os(macOS)
        let selected = matches.first { $0.id == highlighted }
        let hint = selected?.spokenLabel ?? (matches.isEmpty ? "" : L("结果已更新，请用 ↑↓ 重新选择"))
        #endif
        return TextField(L("搜索条目或输入命令"), text: $query)
            .focused($searchFocused)
            .accessibilityIdentifier("commands.search")
            #if os(macOS)
            .accessibilityHint(Text(verbatim: hint))
            .onChange(of: highlighted) { _, _ in
                guard searchFocused, model.session == origin, !hint.isEmpty else { return }
                AccessibilityNotification.Announcement(hint).post()
            }
            #endif
            .onChange(of: query, initial: true) { _, _ in highlighted = matches.first?.id }
            .onChange(of: matches.map(\.id)) { _, ids in
                if let highlighted, !ids.contains(highlighted) { self.highlighted = nil }
            }
            .onKeyPress(.downArrow) {
                highlighted = Self.move(highlighted, by: 1, in: matches)
                return .handled
            }
            .onKeyPress(.upArrow) {
                highlighted = Self.move(highlighted, by: -1, in: matches)
                return .handled
            }
            .onSubmit {
                if let command = matches.first(where: { $0.id == highlighted }) { run(command) }
            }
    }

    @ViewBuilder private func paletteRow(_ command: Command) -> some View {
        let isHighlighted = highlighted == command.id
        Button { run(command) } label: {
            HStack(spacing: 10) {
                Image(systemName: command.symbol)
                    .symbolRenderingMode(.monochrome)
                    .font(.callout.weight(.medium))
                    .foregroundStyle(isHighlighted ? Color.primary : (command.tint ?? VaultPalette.steel))
                    .frame(width: 20)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(command.title)
                        .font(.body.weight(command.isEntry ? .medium : .regular))
                        .lineLimit(1)
                    if !command.subtitle.isEmpty {
                        Text(command.subtitle)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if let shortcut = command.shortcut {
                    Text(shortcut)
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(.quaternary, in: RoundedRectangle(cornerRadius: 4))
                }
            }
            .frame(maxWidth: .infinity, minHeight: command.subtitle.isEmpty ? 32 : 40, alignment: .leading)
            .padding(.horizontal, 9)
            .padding(.vertical, 3)
            .background(isHighlighted ? Color.accentColor.opacity(0.14) : (hovered == command.id ? Color.secondary.opacity(0.08) : .clear),
                        in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .onHover { over in
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) {
                if over { hovered = command.id }
                else if hovered == command.id { hovered = nil }
            }
        }
        #endif
        .accessibilityLabel(Text(verbatim: command.spokenLabel))
        .accessibilityValue(Text(verbatim: command.shortcut ?? ""))
        .accessibilityAddTraits(isHighlighted ? .isSelected : [])
    }

    var body: some View {
        let matches = model.session == origin
            ? Self.results(for: query, entries: model.heads, verifiedWalletAddresses: model.verifiedWalletAddresses)
                .filter { $0.id != .create || model.canModifyEntries } : []
        let firstEntry = matches.first(where: \.isEntry)?.id
        let hasActions = matches.first?.isEntry == false
        VStack(alignment: .leading, spacing: 12) {
            #if os(macOS)
            Text(L("命令面板")).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            HStack(spacing: 9) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
                commandSearch(matches).textFieldStyle(.plain)
                if !query.isEmpty {
                    VaultIconAction(L("清除搜索"), systemImage: "xmark.circle.fill") { query = "" }
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 7)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 9))
            .overlay {
                RoundedRectangle(cornerRadius: 9).strokeBorder(searchFocused ? Color.accentColor : .clear, lineWidth: 1.5)
                    .allowsHitTesting(false)
            }
            #else
            VaultHeading(title: L("命令面板"), subtitle: "", symbol: "command", color: VaultPalette.steel)
            commandSearch(matches).textFieldStyle(.roundedBorder)
            #endif
            if matches.isEmpty {
                ContentUnavailableView {
                    Label(L("没有匹配的条目或命令"), systemImage: "magnifyingglass")
                } actions: {
                    Button(L("清除搜索")) {
                        query = ""
                        searchFocused = true
                    }.vaultAction()
                }
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(matches) { command in
                                if command.id == matches.first?.id && hasActions {
                                    Text(L("快捷操作"))
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 8).padding(.top, 2).padding(.bottom, 1)
                                }
                                if command.id == firstEntry {
                                    Text(L("保险箱条目"))
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 8)
                                        .padding(.top, hasActions ? 8 : 2)
                                        .padding(.bottom, 1)
                                }
                                paletteRow(command).id(command.id)
                            }
                        }
                    }
                    .onChange(of: matches.firstIndex { $0.id == highlighted }) { _, index in
                        if let index { proxy.scrollTo(matches[index].id) }
                    }
                }
            }
            HStack {
                #if os(macOS)
                Text(highlighted == nil && !matches.isEmpty
                     ? L("结果已更新，请用 ↑↓ 重新选择") : L("↑↓ 选择 · ⏎ 执行 · Esc 关闭"))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                #endif
                Spacer()
                Button(L("关闭")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }.padding(20)
        #if os(macOS)
        .frame(width: 480, height: 420)
        #endif
        .onAppear { searchFocused = true }
    }
}

struct AssetDomainBadge: View {
    enum Domain: String {
        case enclave = "SEP", cloud = "iCloud CloudKit E2EE", local = "本机加密"
        var localizedTitle: String { L(rawValue) }
        var symbol: String {
            switch self {
            case .enclave: "cpu"
            case .cloud: "icloud"
            case .local: "internaldrive"
            }
        }
        var color: Color {
            switch self {
            case .enclave: VaultPalette.brass
            case .cloud: VaultPalette.steel
            case .local: .secondary
            }
        }
    }
    let domain: Domain
    var showsSymbol = true
    var compact = false
    var expanded = false
    @Environment(\.backgroundProminence) private var backgroundProminence
    @Environment(\.activeSyncBackend) private var activeSyncBackend

    private var resolvedTitle: String { domain == .cloud ? activeSyncBackend.displayName : domain.localizedTitle }
    private var resolvedSymbol: String { domain == .cloud ? activeSyncBackend.symbol : domain.symbol }

    private var foreground: Color {
        backgroundProminence == .increased ? .primary : domain.color
    }

    var body: some View {
        Group {
            if compact && domain != .enclave {
                Image(systemName: resolvedSymbol)
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(foreground)
                    .help(resolvedTitle)
            } else {
                VaultBadge(title: expanded && domain == .enclave ? L("Secure Enclave 硬件隔离（不可导出）") : resolvedTitle,
                           symbol: showsSymbol && !compact ? resolvedSymbol : nil,
                           foreground: foreground, tint: domain.color)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(domain == .enclave ? L("SEP Secure Enclave 硬件密钥") : resolvedTitle)
    }
}

extension TimelineSchedule where Self == PeriodicTimelineSchedule {
    static var timeCode: PeriodicTimelineSchedule {
        let second = Date.now.timeIntervalSince1970.rounded(.down)
        return .periodic(from: Date(timeIntervalSince1970: second), by: 1)
    }
}

struct LoginTimeCodeCard: View {
    let token: TimeCode
    let copy: (String, Date) -> Bool
    struct CopyReceipt: Equatable {
        let id = UUID()
        let expiration: Date

        func isCurrent(for token: TimeCode, at date: Date) -> Bool {
            expiration == token.expiration(at: date)
        }
    }
    @State private var copiedToken: CopyReceipt?
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private func formatted(_ code: String) -> String {
        let split = code.index(code.startIndex, offsetBy: code.count / 2)
        return String(code[..<split]) + " " + String(code[split...])
    }

    @discardableResult
    func copyCurrent(at date: Date = Date()) -> CopyReceipt? {
        let receipt = CopyReceipt(expiration: token.expiration(at: date))
        guard copy(token.code(at: date), receipt.expiration) else { return nil }
        return receipt
    }

    var body: some View {
        TimelineView(.timeCode) { tick in
            let current = token.current(at: tick.date)
            let copied = copiedToken?.isCurrent(for: token, at: tick.date) == true
            let urgent = current.remaining <= 5
            let accentColor: Color = contrast == .increased ? .primary : (urgent ? VaultPalette.token : VaultPalette.verification)
            let copiedColor: Color = contrast == .increased ? .primary : VaultPalette.teal
            let heading = Label(L("动态验证码 (TOTP)"), systemImage: "clock.arrow.circlepath")
                .font(.headline).foregroundStyle(VaultPalette.verification)
            let currentCode = VStack(alignment: .leading, spacing: 3) {
                Button {
                    let receipt = copyCurrent()
                    withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                        copiedToken = receipt
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text(formatted(current.code)).font(.title2.monospaced().bold())
                        Image(systemName: copied ? "checkmark" : "doc.on.doc")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(copied ? copiedColor : .secondary)
                            .accessibilityHidden(true)
                    }
                    #if os(iOS)
                    .frame(minWidth: 44, minHeight: 44)
                    #endif
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain).foregroundStyle(accentColor)
                .accessibilityLabel(L("复制当前验证码")).accessibilityValue(current.code)
                .help(L("点击复制当前验证码"))
                HStack(spacing: 5) {
                    ZStack {
                        Circle().stroke(.quaternary, lineWidth: 2)
                        Circle()
                            .trim(from: 0, to: CGFloat(current.remaining) / CGFloat(max(token.period, 1)))
                            .stroke(accentColor, style: StrokeStyle(lineWidth: 2, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                    }
                    .frame(width: 13, height: 13)
                    .accessibilityHidden(true)
                    Text(copied ? L("已复制 · 剩余 %d 秒", current.remaining) : L("剩余 %d 秒", current.remaining))
                        .font(.caption).monospacedDigit()
                        .foregroundStyle(urgent ? accentColor : .secondary)
                }
            }
            let nextCode = VStack(alignment: .leading, spacing: 2) {
                Text(L("下一周期")).font(.caption)
                Text(formatted(token.code(at: token.expiration(at: tick.date)))).monospaced()
            }.foregroundStyle(.secondary)
            let codes = HStack(spacing: 16) { currentCode; nextCode }
            ViewThatFits(in: .horizontal) {
                HStack { heading.fixedSize(); Spacer(); codes.fixedSize() }
                VStack(alignment: .leading, spacing: 8) { heading; codes.fixedSize() }
                VStack(alignment: .leading, spacing: 8) { heading; currentCode; nextCode }
            }
            .padding(12).frame(maxWidth: .infinity, alignment: .leading)
            .background(VaultPalette.steel.opacity(0.07), in: RoundedRectangle(cornerRadius: 8))
            .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(VaultPalette.steel.opacity(0.14)) }
            .padding(.vertical, 6)
            .privacySensitive()
        }
        .task(id: copiedToken) {
            guard copiedToken != nil else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { copiedToken = nil }
        }
    }
}

// The timer removes expired UI. Every display decision also checks the clock,
// including a new press before a delayed timer has run.
struct RevealWindow: Equatable {
    let deadline: ContinuousClock.Instant

    init(at now: ContinuousClock.Instant = .now) {
        deadline = now + .seconds(20)
    }

    func valid(at now: ContinuousClock.Instant = .now) -> Bool { now < deadline }

    func whileHeld(_ secret: String, pressing: Bool, phase: ScenePhase,
                   at now: ContinuousClock.Instant = .now) -> String? {
        pressing && phase == .active && valid(at: now) ? secret : nil
    }
}

private struct RevealExpiry: ViewModifier {
    let window: RevealWindow?
    let perform: @MainActor (RevealWindow) -> Void

    func body(content: Content) -> some View {
        content.task(id: window) { @MainActor in
            guard let window else { return }
            do { try await Task.sleep(until: window.deadline, clock: .continuous) } catch { return }
            if !Task.isCancelled { perform(window) }
        }
    }
}

extension View {
    func onRevealExpiry(_ window: RevealWindow?, perform: @escaping @MainActor (RevealWindow) -> Void) -> some View {
        modifier(RevealExpiry(window: window, perform: perform))
    }
}

struct MnemonicGrid: View {
    let count: Int
    let words: [Substring]

    init(count: Int, revealed: String?) {
        self.count = count
        words = revealed?.split(whereSeparator: \.isWhitespace) ?? []
    }

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 144, maximum: 240), spacing: 8)], spacing: 8) {
            ForEach(0..<count, id: \.self) { i in
                HStack(spacing: 7) {
                    Text(String(i + 1) + ".").foregroundStyle(.secondary)
                    Text(words.indices.contains(i) ? String(words[i]) : "••••••")
                }
                .font(.callout.monospaced())
                .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                .background(.background, in: RoundedRectangle(cornerRadius: 7))
                .overlay { RoundedRectangle(cornerRadius: 7).stroke(.quaternary) }
            }
        }
        .accessibilityHidden(words.isEmpty)
        .privacySensitive()
    }
}

struct HoldToRevealSecret: View {
    let secret: String
    let window: RevealWindow
    var title = L("按住查看明文")
    var hiddenLabel = L("助记词已隐藏")
    var wordCount: Int? = nil
    @State private var pressing = false
    @FocusState private var focused: Bool
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let revealed = window.whileHeld(secret, pressing: pressing, phase: phase)
        let activeReveal = revealed != nil
        let releaseTitle = L("正在显示明文（松开隐藏）")
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                ZStack {
                    Label(title, systemImage: "eye").opacity(activeReveal ? 0 : 1)
                    Label(releaseTitle, systemImage: "eye.fill").opacity(activeReveal ? 1 : 0)
                }
                .font(.callout.weight(.medium))
                .fixedSize(horizontal: false, vertical: true)
                .foregroundStyle(activeReveal ? Color.white : Color.primary)
                .frame(minHeight: 36)
                .padding(.horizontal, 12)
                .background(
                    activeReveal ? AnyShapeStyle(VaultPalette.accent) : AnyShapeStyle(.quaternary),
                    in: RoundedRectangle(cornerRadius: 8)
                )
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(focused ? Color.accentColor : .clear, lineWidth: 1.5)
                }
                .contentShape(Rectangle())
                .focusable()
                .focused($focused)
                .focusEffectDisabled()
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(activeReveal ? releaseTitle : title)
                .accessibilityHint(L("按住按钮或聚焦后按住空格键显示，松开即刻隐藏"))
                .onKeyPress(.space, phases: [.down, .up]) { press in
                    pressing = press.phase == .down && phase == .active
                    return .handled
                }
                .onLongPressGesture(minimumDuration: 60, maximumDistance: 14, perform: {}) { started in
                    pressing = started && phase == .active
                }
                #if os(macOS)
                Text(L("按住按钮或聚焦后按住空格键"))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .opacity(activeReveal ? 0 : 1)
                    .accessibilityHidden(activeReveal)
                #endif
            }
            if let wordCount {
                MnemonicGrid(count: wordCount, revealed: revealed)
            } else if let revealed {
                Text(revealed).monospaced().privacySensitive()
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("•••• •••• •••• ••••").monospaced().foregroundStyle(.secondary)
                    .accessibilityLabel(hiddenLabel)
            }
        }
        .onChange(of: focused) { _, value in if !value { pressing = false } }
        .onChange(of: phase) { _, _ in pressing = false }
    }
}

struct WalletAddressRow: View {
    let chain: WalletAddresses.Chain
    let address: String
    var copy: (() -> Bool)? = nil

    private var network: String {
        switch chain {
        case .eth: "Ethereum / EVM"
        case .sol: "Solana Mainnet"
        case .btc: "Bitcoin Native SegWit"
        }
    }

    private var networkLabel: some View {
        HStack(spacing: 8) {
            VaultBadge(title: chain.rawValue, foreground: VaultPalette.steel, tint: VaultPalette.steel)
            Text(network).font(.callout.weight(.medium))
        }.help(chain.path)
    }

    private var addressLine: some View {
        HStack(spacing: 5) {
            Text(address).font(.callout.monospaced()).fixedSize(horizontal: false, vertical: true)
            if let copy {
                VaultCopyAction(L("复制 %@ 收款地址", chain.rawValue), action: copy)
                    .fixedSize()
            }
        }
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                networkLabel
                Spacer(minLength: 0)
                addressLine
            }.fixedSize(horizontal: true, vertical: false)
            VStack(alignment: .leading, spacing: 6) {
                networkLabel
                addressLine
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 6)
    }
}

struct WalletAddressRows: View {
    let addresses: WalletAddresses
    var copy: ((String) -> Bool)? = nil

    var body: some View {
        ForEach(WalletAddresses.Chain.allCases, id: \.self) { chain in
            let address = addresses[chain]
            WalletAddressRow(chain: chain,
                             address: copy == nil ? String(address.prefix(9)) + "…" + String(address.suffix(5)) : address,
                             copy: copy.map { action in { action(address) } })
        }
    }
}

#if os(macOS)
struct VaultMenu: View {
    @ObservedObject var model: VaultWorkspace
    var quit: () -> Void = { NSApp.terminate(nil) }
    var bringForward: (() -> Void)?
    @Environment(\.openWindow) private var openWindow
    @Environment(\.appLanguage) private var appLanguage
    private func showWindow() {
        if let bringForward { bringForward(); return }
        openWindow(id: "vault")
        NSApp.activate(ignoringOtherApps: true)
    }
    var body: some View {
        Button(L("打开 ZeroVault"), action: showWindow)
        if model.desktopCanPromptSSH {
            Divider()
            Button { model.openService(.agent, bringForward: showWindow) } label: {
                Label(L("本机代理") + " · " + model.agentStatusLabel, systemImage: "terminal")
            }.disabled(!model.canOpenServices)
            Button { model.openService(.cloud, bringForward: showWindow) } label: {
                Label("iCloud · " + model.iCloudServiceStatus, systemImage: "icloud")
            }.disabled(!model.canOpenServices)
            Button(L("设置…")) { model.openService(.settings, bringForward: showWindow) }
                .disabled(!model.canOpenServices)
            Divider()
            Text(L("已解锁保险箱（%d）", model.unlockedSessions.count))
            if model.visibleApprovalCount > 0 {
                let ids = model.approvalIDs
                Button { model.showApprovalInbox(matching: ids) } label: {
                    Label(L("待审批（%d）", model.visibleApprovalCount), systemImage: "bell.badge.fill")
                }
            }
            if model.canLockAll {
                Button(L("锁定全部保险箱")) { model.lock() }
            }
        }
        Divider()
        Button(L("退出 ZeroVault"), action: quit)
    }
}
#endif

struct MarkdownNote: View {
    private struct Block: Identifiable {
        let id: Int
        let content: AttributedString
        let kinds: [PresentationIntent.Kind]

        var marker: String? {
            for case let .listItem(number) in kinds {
                return kinds.contains(.orderedList) ? String(number) + "." : "•"
            }
            return nil
        }
        var headingLevel: Int? {
            for case let .header(level) in kinds { return level }
            return nil
        }
        var code: Bool {
            kinds.contains { if case .codeBlock = $0 { return true }; return false }
        }
    }
    private let blocks: [Block]
    init(_ source: String) {
        let parsed = (try? AttributedString(markdown: source)) ?? AttributedString(source)
        let rendered = parsed.runs[\.presentationIntent].enumerated().map { index, run in
            Block(id: index, content: AttributedString(parsed[run.1]), kinds: run.0?.components.map(\.kind) ?? [])
        }
        blocks = rendered.isEmpty ? [Block(id: 0, content: AttributedString(source), kinds: [])] : rendered
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(blocks) { block in
                if let level = block.headingLevel {
                    Text(block.content).font(level == 1 ? .title2 : .headline).accessibilityAddTraits(.isHeader)
                } else if block.code {
                    ScrollView(.horizontal) { Text(block.content).font(.system(.body, design: .monospaced)).padding(8) }
                        .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
                } else {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        if block.kinds.contains(.blockQuote) { Rectangle().fill(.secondary).frame(width: 2).accessibilityHidden(true) }
                        if let marker = block.marker { Text(marker).foregroundStyle(.secondary) }
                        Text(block.content)
                    }
                }
            }
        }
        .multilineTextAlignment(.leading)
    }
}
