import SwiftUI
import UniformTypeIdentifiers
import VaultCore

struct SheetPrivacy: ViewModifier {
    @Environment(\.scenePhase) private var phase
    func body(content: Content) -> some View {
        content.accessibilityHidden(phase != .active)
            .overlay { if phase != .active { Rectangle().fill(.background).overlay { Label("ZeroVault", systemImage: "lock") } } }
    }
}

struct VersionHistory: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let item: UUID
    let didRestore: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var rows: [RevisionSummary] = []
    @State private var loading = true
    @State private var loadError: String?
    @State private var selected: RevisionSummary?
    @State private var problem: String?
    @State private var confirming = false
    @State private var working = false
    private func reload() async {
        loading = true
        loadError = nil
        defer { loading = false }
        do {
            guard let store = model.store else { throw VaultError.locked }
            rows = try await store.versions(of: item, session: session)
        } catch {
            rows = []
            loadError = L(error)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VaultHeading(title: L("版本历史"), subtitle: session.box.name, symbol: "clock.arrow.circlepath")
            let hasConflict = rows.filter(\.isHead).count > 1
            List(rows) { row in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(row.title)
                        if row.isHead { Text(L("当前版本")).font(.footnote).foregroundStyle(.secondary) }
                        if row.isDeleted { Image(systemName: "trash").accessibilityLabel(L("已删除")) }
                    }
                    Text((row.createdAt?.formatted() ?? L("时间未记录")) + " · " + row.id.uuidString.prefix(8)).font(.footnote).foregroundStyle(.secondary)
                    if !row.isDeleted && (!row.isHead || hasConflict) {
                        Button(L("恢复此版本…")) { selected = row; confirming = true }
                    } else if row.isDeleted && row.isHead && hasConflict {
                        Button(L("保留删除…")) { selected = row; confirming = true }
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
        .disabled(working).interactiveDismissDisabled(working)
        .task { await reload() }
        .confirmationDialog(selected?.isDeleted == true ? L("移到已删除条目？") : L("将所选版本保存为当前版本？"),
                            isPresented: $confirming, titleVisibility: .visible, presenting: selected) { selected in
            Button(selected.isDeleted ? L("确认删除") : L("恢复版本"), role: selected.isDeleted ? .destructive : nil) {
                guard let store = model.store else { return }
                let parents = Set(rows.filter(\.isHead).map(\.id))
                working = true
                Task {
                    defer { working = false }
                    do {
                        if selected.isDeleted { try await store.save(nil, item: item, parents: parents, session: session) }
                        else { try await store.restoreVersion(selected.id, of: item, currentHeads: parents, session: session) }
                    } catch {
                        problem = L(error)
                        await reload()
                        return
                    }
                    do {
                        let contents = try await store.contents(session)
                        guard model.session == session else { return }
                        model.show(contents, session: session, afterEdit: true); didRestore(); dismiss()
                    } catch {
                        guard model.session == session else { return }
                        model.lock()
                        model.notify(L("版本已保存。请重新解锁以读取最新条目。"), severity: .warning)
                    }
                }
            }
            Button(L("取消"), role: .cancel) {}
        } message: { selected in
            Text(selected.title + " · " + selected.id.uuidString.prefix(8) + "\n" + L("历史版本会保留。"))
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

struct LoginPasswordField: View {
    @Binding var password: String
    let copy: (String) -> Void
    @State private var replacing = false
    @State private var includeSymbols = true
    @Environment(\.colorSchemeContrast) private var contrast

    private func requestPassword(symbols: Bool) {
        includeSymbols = symbols
        if password.isEmpty { password = LoginPasswordGenerator.generate(includingSymbols: symbols) }
        else { replacing = true }
    }

    var body: some View {
        VaultFormField(L("密码"), text: $password, prompt: L("输入密码"), kind: .newPassword, revealable: true, revealLabel: L("密码")) {
            VaultCopyAction(L("复制当前输入的密码")) { copy(password) }
                .disabled(password.isEmpty)
        }
        if let assessment = PasswordStrengthAssessment.evaluate(password) {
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
        Menu(L("生成随机密码")) {
            Button(L("24 位字母、数字和符号")) { requestPassword(symbols: true) }
            Button(L("24 位字母和数字")) { requestPassword(symbols: false) }
        }
        .confirmationDialog(L("替换编辑框中的密码？"), isPresented: $replacing) {
            Button(L("生成并替换")) { password = LoginPasswordGenerator.generate(includingSymbols: includeSymbols) }
            Button(L("取消"), role: .cancel) {}
        } message: { Text(L("保存更改后才会更新保险箱条目。网站密码需在对应服务中修改。")) }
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

struct BreachCheckTarget: Equatable {
    let session: Session
    let revisionID: UUID

    @MainActor
    func login(in model: VaultWorkspace) -> Entry? {
        guard model.session == session,
              let entry = model.heads.first(where: { $0.id == revisionID })?.value,
              entry.kind == .login, !entry.secret.isEmpty else { return nil }
        return entry
    }
}

struct PasswordReview: View {
    @ObservedObject var model: VaultWorkspace
    var embedded = false
    let repairPassword: (UUID) -> Void
    let addMFA: (UUID) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var result: String?
    @State private var selected: UUID?
    @State private var pickingDirectory = false
    @State private var directoryTarget: BreachCheckTarget?

    private var target: BreachCheckTarget? {
        guard let selected, let session = model.session else { return nil }
        let target = BreachCheckTarget(session: session, revisionID: selected)
        return target.login(in: model) == nil ? nil : target
    }
    @State private var job: Task<Void, Never>?
    @State private var requestID = UUID()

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
            guard !Task.isCancelled, let entry = target.login(in: model) else { return }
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
                    : L("%@记录此密码出现 %d 次。", source, count)
            } catch { message = L(error) }
            guard !Task.isCancelled, requestID == token, self.target == target else { return }
            result = message
        }
    }

    @ViewBuilder private func passwordRows(_ findings: [PasswordFinding]) -> some View {
        if findings.isEmpty { Label(L("未发现弱密码或跨条目复用"), systemImage: "checkmark.circle") }
        ForEach(findings) { finding in
            if embedded {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(finding.title).font(.callout.weight(.medium))
                        Text(finding.reasons).font(.footnote).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                    Button(L("前往修复")) { repairPassword(finding.id) }.buttonStyle(.bordered)
                }.padding(.vertical, 6)
            } else {
                Button {
                    dismiss()
                    repairPassword(finding.id)
                } label: {
                    LabeledContent(finding.title, value: finding.reasons)
                }.accessibilityHint(L("前往编辑或处理冲突"))
            }
        }
    }

    @ViewBuilder private func mfaRows(_ missing: [Revision]) -> some View {
        if missing.isEmpty { Label(L("未发现缺少 MFA 记录的登录条目"), systemImage: "checkmark.circle") }
        ForEach(missing) { row in
            if let entry = row.value {
                let canLink = PasswordAudit.mfaAccount(for: entry) != nil
                let account = [entry.service ?? "", entry.username].filter { !$0.isEmpty }.joined(separator: " · ")
                let action = canLink ? L("添加动态验证码") : L("补全域名和账号")
                let perform = {
                    if !embedded { dismiss() }
                    if canLink { addMFA(row.id) } else { repairPassword(row.id) }
                }
                if embedded {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Label(entry.title, systemImage: "shield")
                            if !account.isEmpty { Text(account).font(.footnote).foregroundStyle(.secondary) }
                        }
                        Spacer(minLength: 0)
                        Button(action, action: perform).buttonStyle(.bordered)
                    }.padding(.vertical, 6)
                } else {
                    Button(action: perform) {
                        LabeledContent {
                            Text(action)
                        } label: {
                            Text(entry.title)
                            if !account.isEmpty { Text(account) }
                        }
                    }
                }
            }
        }
    }

    private var breachLookup: some View {
        let logins = model.heads.filter { $0.value?.kind == .login && $0.value?.secret.isEmpty == false }
        return VStack(alignment: .leading, spacing: 8) {
            Picker(L("检查泄露记录"), selection: $selected) {
                Text(L("选择登录条目")).tag(nil as UUID?)
                ForEach(logins) { row in
                    if let entry = row.value {
                        Text(Self.loginLabel(entry, id: row.id)).tag(Optional(row.id))
                    }
                }
            }
            .onChange(of: target) { _, current in
                cancelQuery()
                directoryTarget = nil
                if current == nil { selected = nil }
            }
            Button(L("选择本地 SHA-1 前缀目录…")) {
                directoryTarget = target
                pickingDirectory = true
            }.disabled(target == nil || job != nil)
            Button(L("向 Pwned Passwords 查询哈希前 5 位")) { lookup(directory: nil) }
                .disabled(target == nil || job != nil)
            if job != nil {
                HStack {
                    ProgressView().controlSize(.small)
                    Button(L("取消")) { cancelQuery() }
                }
            }
            if target != nil, let result { Text(result) }
        }
    }

    static func loginLabel(_ entry: Entry, id: UUID) -> String {
        [entry.title, entry.service ?? "", entry.username, String(id.uuidString.prefix(8))]
            .filter { !$0.isEmpty }.joined(separator: " · ")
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
        let missingMFA = PasswordAudit.loginsWithoutSavedMFA(model.heads)
        let heading = VaultHeading(title: L("安全健康度"), subtitle: model.selected?.name ?? "", symbol: "checkmark.shield")
        return Group {
            #if os(macOS)
            if embedded {
                let entries = model.groups.compactMap { $0.versions.compactMap(\.value).first }
                let sepCount = entries.count(where: \.isDeviceBound)
                let softwareDomain: AssetDomainBadge.Domain = model.cloudDomainEnabled ? .cloud : .local
                VaultDetailSurface {
                    HStack(alignment: .top, spacing: 10) {
                        auditMetric(L("待处理问题"), count: findings.count + missingMFA.count, symbol: "exclamationmark.shield", tint: .teal)
                        auditMetric(L("SEP 硬件密钥"), count: sepCount, symbol: "cpu", tint: .orange)
                        auditMetric(softwareDomain == .cloud ? model.activeSyncBackend.shortE2EETitle : softwareDomain.localizedTitle,
                                    count: entries.count - sepCount,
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
        .fileImporter(isPresented: $pickingDirectory, allowedContentTypes: [.folder]) { response in
            guard let directoryTarget, directoryTarget == target else { return }
            self.directoryTarget = nil
            do { lookup(directory: try response.get()) }
            catch { if (error as NSError).code != NSUserCancelledError { result = L(error) } }
        }
        .onDisappear { directoryTarget = nil; cancelQuery() }
    }

    private func reviewSheet(heading: VaultHeading, findings: [PasswordFinding], missingMFA: [Revision]) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            heading
            List {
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
    @State private var error: String?

    private var entropy: Double {
        switch options.mode {
        case .password: LoginPasswordGenerator.entropy(includingSymbols: options.symbols, length: options.length)
        case .phrase: Double(options.words * 11)
        case .apiKey: Double(options.bytes * 8)
        }
    }

    private func regenerate() {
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
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                VaultIconAction(L("重新生成"), systemImage: "arrow.clockwise") { regenerate() }
                VaultCopyAction(L("复制生成结果")) { model.copySecret(output) }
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
    struct Command {
        let title: String
        let symbol: String
        var keywords = ""
        var subtitle = ""
        var shortcut: String? = nil
        var isEntry = false
        var tint: Color? = nil
        let call: () -> Void
    }

    let commands: [Command]
    let entries: [Revision]
    let verifiedWalletAddresses: [UUID: WalletAddresses]
    let open: (UUID) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var searchFocused: Bool
    @State private var query = ""
    @State private var highlighted = 0

    private var results: [Command] { results(for: query) }

    private static func entrySubtitle(_ entry: Entry) -> String {
        let secondary: String = switch entry.kind {
        case .ssh: entry.sshComment ?? ""
        case .hardware: entry.hardware?.serial.isEmpty == false ? "#" + (entry.hardware?.serial ?? "") : (entry.hardware?.services ?? "")
        default: [entry.username, entry.service ?? ""].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.first { !$0.isEmpty } ?? ""
        }
        return secondary.isEmpty ? entry.typeAppearance.title : entry.typeAppearance.title + " · " + secondary
    }

    func results(for query: String) -> [Command] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let actions = commands.filter {
            needle.isEmpty || ($0.title + " " + $0.keywords).localizedCaseInsensitiveContains(needle)
        }
        var seen = Set<UUID>()
        let matching = entries.compactMap { row -> Command? in
            guard let entry = row.value,
                  entry.matchesLibrarySearch(needle, verifiedAddresses: verifiedWalletAddresses[row.id]),
                  seen.insert(row.item).inserted else { return nil }
            let appearance = entry.typeAppearance
            return Command(
                title: entry.title,
                symbol: appearance.symbol,
                keywords: row.item.uuidString,
                subtitle: Self.entrySubtitle(entry),
                isEntry: true,
                tint: appearance.color
            ) { open(row.item) }
        }
        return actions + matching.prefix(12)
    }

    private func run(_ command: Command) {
        dismiss()
        command.call()
    }

    private var commandSearch: some View {
        TextField(L("搜索条目或输入命令"), text: $query)
            .focused($searchFocused)
            .accessibilityIdentifier("commands.search")
            .onChange(of: query) { _, _ in highlighted = 0 }
            .onKeyPress(.downArrow) {
                if highlighted + 1 < results.count { highlighted += 1 }
                return .handled
            }
            .onKeyPress(.upArrow) {
                if highlighted > 0 { highlighted -= 1 }
                return .handled
            }
            .onSubmit {
                let matches = results
                if matches.indices.contains(highlighted) { run(matches[highlighted]) }
            }
    }

    @ViewBuilder private func paletteRow(index: Int, command: Command) -> some View {
        let isHighlighted = highlighted == index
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
            .background(isHighlighted ? Color.accentColor.opacity(0.14) : .clear,
                        in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .onHover { over in
            if over && highlighted != index {
                withAnimation(VaultMotion.gentle(reduceMotion: reduceMotion)) { highlighted = index }
            }
        }
        #endif
        .accessibilityAddTraits(isHighlighted ? .isSelected : [])
        .id(index)
    }

    var body: some View {
        let matches = results
        let firstEntryIndex = matches.firstIndex { $0.isEntry }
        let hasActions = matches.first?.isEntry == false
        VStack(alignment: .leading, spacing: 12) {
            #if os(macOS)
            Text(L("命令面板")).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            HStack(spacing: 9) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
                commandSearch.textFieldStyle(.plain)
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
            commandSearch.textFieldStyle(.roundedBorder)
            #endif
            if matches.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(Array(matches.enumerated()), id: \.offset) { index, command in
                                if index == 0 && hasActions {
                                    Text(L("快捷操作"))
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 8).padding(.top, 2).padding(.bottom, 1)
                                }
                                if index == firstEntryIndex {
                                    Text(L("保险箱条目"))
                                        .font(.footnote.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 8)
                                        .padding(.top, index > 0 ? 8 : 2)
                                        .padding(.bottom, 1)
                                }
                                paletteRow(index: index, command: command)
                            }
                        }
                    }
                    .onChange(of: highlighted) { _, index in proxy.scrollTo(index) }
                }
            }
            HStack {
                #if os(macOS)
                Text(L("↑↓ 选择 · ⏎ 执行 · Esc 关闭"))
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

    private var resolvedTitle: String { domain == .cloud ? activeSyncBackend.e2eeTitle : domain.localizedTitle }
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
    let copy: (String, Date) -> Void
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
    func copyCurrent(at date: Date = Date()) -> CopyReceipt {
        let receipt = CopyReceipt(expiration: token.expiration(at: date))
        copy(token.code(at: date), receipt.expiration)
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

struct MnemonicGrid: View {
    let count: Int
    let words: [Substring]

    init(count: Int, secret: String = "", pressing: Bool = false, phase: ScenePhase = .inactive) {
        self.count = count
        words = pressing && phase == .active ? secret.split(whereSeparator: \.isWhitespace) : []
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
    var title = L("按住查看明文")
    var hiddenLabel = L("助记词已隐藏")
    var wordCount: Int? = nil
    @State private var pressing = false
    @FocusState private var focused: Bool
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let activeReveal = pressing && phase == .active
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
                MnemonicGrid(count: wordCount, secret: secret, pressing: pressing, phase: phase)
            } else if activeReveal {
                Text(secret).monospaced().privacySensitive()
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
    var copy: (() -> Void)? = nil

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
    var copy: ((String) -> Void)? = nil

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
    @Environment(\.openWindow) private var openWindow
    @Environment(\.appLanguage) private var appLanguage
    private func showWindow() {
        openWindow(id: "vault")
        NSApp.activate(ignoringOtherApps: true)
    }
    var body: some View {
        Button(L("打开 ZeroVault"), action: showWindow)
        if !model.boxes.isEmpty {
            Menu(L("切换保险箱")) {
                ForEach(model.boxes) { box in
                    Button {
                        model.select(box)
                        showWindow()
                    } label: { Label(box.name, systemImage: model.session?.box == box ? "lock.open" : "lock") }
                }
            }.disabled(model.busy || model.panel != nil || model.exporting)
        }
        if let session = model.session { Button(L("锁定「%@」", session.box.name)) { model.lock() } }
        if !model.sshRequests.isEmpty {
            Menu(L("SSH 待确认（%d）", model.sshRequests.count)) {
                ForEach(model.sshRequests) { request in
                    Button(request.process + " · " + request.requestID) { model.presentSSHRequest(request) }
                }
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
