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
    @ObservedObject var model: OfflineWorkspace
    let session: Session
    let item: UUID
    let didRestore: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var rows: [RevisionSummary] = []
    @State private var selected: RevisionSummary?
    @State private var problem: String?
    @State private var confirming = false
    @State private var working = false
    private func reload() async {
        do { rows = try await model.store?.versions(of: item, session: session) ?? [] }
        catch { problem = error.localizedDescription }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VaultHeading(title: "版本历史", subtitle: session.box.name, symbol: "clock.arrow.circlepath")
            let hasConflict = rows.filter(\.isHead).count > 1
            List(rows) { row in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(row.title)
                        if row.isHead { Text("当前版本").font(.caption).foregroundStyle(.secondary) }
                        if row.isDeleted { Image(systemName: "trash").accessibilityLabel("已删除") }
                    }
                    Text((row.createdAt?.formatted() ?? "时间未记录") + " · " + row.id.uuidString.prefix(8)).font(.caption).foregroundStyle(.secondary)
                    if !row.isDeleted && (!row.isHead || hasConflict) {
                        Button("恢复此版本…") { selected = row; confirming = true }
                    } else if row.isDeleted && row.isHead && hasConflict {
                        Button("保留删除…") { selected = row; confirming = true }
                    }
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
            HStack { Spacer(); Button("完成") { dismiss() }.keyboardShortcut(.cancelAction) }
        }
        .padding().frame(minWidth: 300, minHeight: 320)
        .disabled(working).interactiveDismissDisabled(working)
        .task { await reload() }
        .confirmationDialog("将所选版本保存为当前版本？", isPresented: $confirming) {
            Button(selected?.isDeleted == true ? "确认删除" : "恢复版本") {
                guard let selected, let store = model.store else { return }
                let parents = Set(rows.filter(\.isHead).map(\.id))
                working = true
                Task {
                    defer { working = false }
                    do {
                        if selected.isDeleted { try await store.save(nil, item: item, parents: parents, session: session) }
                        else { try await store.restoreVersion(selected.id, of: item, currentHeads: parents, session: session) }
                        let contents = try await store.contents(session)
                        guard model.session == session else { return }
                        model.show(contents, session: session, afterEdit: true); didRestore(); dismiss()
                    } catch { problem = error.localizedDescription; await reload() }
                }
            }
            Button("取消", role: .cancel) {}
        } message: { Text("历史版本会保留。") }
    }
}

struct LoginPasswordField: View {
    @Binding var password: String
    let copy: (String) -> Void
    @State private var replacing = false
    @State private var includeSymbols = true

    private func requestPassword(symbols: Bool) {
        includeSymbols = symbols
        if password.isEmpty { password = LoginPasswordGenerator.generate(includingSymbols: symbols) }
        else { replacing = true }
    }

    var body: some View {
        SecureField("密码", text: $password)
        Menu("生成随机密码") {
            Button("24 位字母、数字和符号") { requestPassword(symbols: true) }
            Button("24 位字母和数字") { requestPassword(symbols: false) }
        }
        .confirmationDialog("替换编辑框中的密码？", isPresented: $replacing) {
            Button("生成并替换") { password = LoginPasswordGenerator.generate(includingSymbols: includeSymbols) }
            Button("取消", role: .cancel) {}
        } message: { Text("保存更改后才会更新保险箱条目。网站密码需在对应服务中修改。") }
        Button("复制当前输入的密码") { copy(password) }.disabled(password.isEmpty)
    }
}

private extension PasswordFinding {
    var reasons: String {
        var labels: [String] = []
        if short { labels.append("少于 12 个字符") }
        switch pattern {
        case .repetition: labels.append("字符片段重复")
        case .sequence: labels.append("连续字母或数字")
        case nil: break
        }
        if reused { labels.append("跨条目复用") }
        return labels.joined(separator: " · ")
    }
}

struct PasswordReview: View {
    @ObservedObject var model: OfflineWorkspace
    let repairPassword: (UUID) -> Void
    let addMFA: (Entry) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var result: String?
    @State private var selected: UUID?
    @State private var pickingDirectory = false
    @State private var job: Task<Void, Never>?
    @State private var requestID = UUID()

    private func cancelQuery() {
        requestID = UUID()
        job?.cancel(); job = nil; result = nil
    }
    private func lookup(directory: URL?) {
        cancelQuery()
        guard let session = model.session, let row = model.heads.first(where: { $0.id == selected }), let entry = row.value else { return }
        let token = requestID
        job = Task {
            let scoped = directory?.startAccessingSecurityScopedResource() == true
            defer { if scoped { directory?.stopAccessingSecurityScopedResource() } }
            do {
                let count: Int
                if let directory { count = try await PasswordAudit.offlineBreachCount(password: entry.secret, directory: directory) }
                else { count = try await PasswordAudit.breachCount(password: entry.secret) }
                guard !Task.isCancelled, requestID == token, model.session == session else { return }
                result = (directory == nil ? "联网查询" : "本地哈希库") + (count == 0 ? "未收录此密码。" : "记录此密码出现 " + String(count) + " 次。")
            } catch {
                if !Task.isCancelled, requestID == token { result = error.localizedDescription }
            }
            if requestID == token { job = nil }
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VaultHeading(title: "安全健康度", subtitle: model.selected?.name ?? "", symbol: "checkmark.shield")
            let findings = PasswordAudit.findings(model.heads)
            let missingMFA = PasswordAudit.loginsWithoutSavedMFA(model.heads)
            List {
                Section("密码风险 · " + String(findings.count)) {
                    if findings.isEmpty { Label("未发现弱密码或跨条目复用", systemImage: "checkmark.circle") }
                    ForEach(findings) { finding in
                        Button {
                            dismiss()
                            repairPassword(finding.id)
                        } label: {
                            LabeledContent(finding.title, value: finding.reasons)
                        }.accessibilityHint("前往编辑或处理冲突")
                    }
                }
                Section {
                    if missingMFA.isEmpty { Label("未发现缺少 MFA 记录的登录条目", systemImage: "checkmark.circle") }
                    ForEach(missingMFA) { row in
                        if let entry = row.value {
                            Button {
                                dismiss()
                                addMFA(entry)
                            } label: {
                                LabeledContent(entry.title, value: "添加动态验证码")
                            }
                        }
                    }
                } header: {
                    Text("缺少 MFA 记录 · " + String(missingMFA.count))
                } footer: {
                    Text("按服务域名和账号匹配本箱的动态验证码或通行密钥。服务的 MFA 设置以网站为准。")
                }
            }.frame(minHeight: 160)
            Picker("检查泄露记录", selection: $selected) {
                Text("选择登录条目").tag(nil as UUID?)
                ForEach(model.heads.filter { $0.value?.kind == .login }) { r in Text(r.value?.title ?? "").tag(Optional(r.id)) }
            }.onChange(of: selected) { _, _ in cancelQuery() }
            Button("选择本地 SHA-1 前缀目录…") { pickingDirectory = true }.disabled(selected == nil || job != nil)
            Button("向 Pwned Passwords 查询哈希前 5 位") { lookup(directory: nil) }.disabled(selected == nil || job != nil)
            if job != nil { ProgressView().controlSize(.small) }
            if let result { Text(result) }
            HStack { Spacer(); Button("完成") { dismiss() }.keyboardShortcut(.cancelAction) }
        }
        .fileImporter(isPresented: $pickingDirectory, allowedContentTypes: [.folder]) { response in
            do { lookup(directory: try response.get()) }
            catch { if (error as NSError).code != NSUserCancelledError { result = error.localizedDescription } }
        }
        .onDisappear { cancelQuery() }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: 450, minHeight: 440)
        #endif
    }
}
struct VaultSecretGenerator: View {
    private enum Mode: String, CaseIterable {
        case password = "随机密码", phrase = "易记词组", apiKey = "API 密钥"
    }
    private struct Options: Equatable {
        var mode = Mode.password
        var length = 24
        var words = 6
        var bytes = 32
        var symbols = true
    }
    @ObservedObject var model: OfflineWorkspace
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
            self.error = error.localizedDescription
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VaultHeading(title: "密码与密钥生成器", subtitle: "在本机随机生成", symbol: "wand.and.stars", color: .indigo)
            Form {
                Picker("类型", selection: $options.mode) {
                    ForEach(Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.pickerStyle(.segmented)
                Section("生成选项") {
                    switch options.mode {
                    case .password:
                        Stepper("长度 · \(options.length) 字符", value: $options.length, in: 12...64)
                        Toggle("包含符号", isOn: $options.symbols)
                    case .phrase: Stepper("词数 · \(options.words)", value: $options.words, in: 3...12)
                    case .apiKey: Stepper("随机字节 · \(options.bytes)", value: $options.bytes, in: 16...64)
                    }
                    LabeledContent("生成熵", value: entropy.formatted(.number.precision(.fractionLength(1))) + " bit")
                }
                Section("结果") {
                    Text(output.isEmpty ? "点击重新生成" : output)
                        .font(.body.monospaced())
                    if let error { Text(error).foregroundStyle(.red) }
                    HStack {
                        Button { regenerate() } label: { Label("重新生成", systemImage: "arrow.clockwise") }
                        Button { model.copySecret(output) } label: { Label("复制", systemImage: "doc.on.doc") }
                            .disabled(output.isEmpty)
                        if model.clipboardSeconds > 0 {
                            Text("已复制").font(.caption).foregroundStyle(.secondary)
                        }
                    }.buttonStyle(.borderless)
                }
            }.formStyle(.grouped)
            HStack { Spacer(); Button("完成") { dismiss() }.keyboardShortcut(.cancelAction) }
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 410)
        #endif
        .onAppear { regenerate() }
        .onChange(of: options) { _, _ in regenerate() }
        .onChange(of: phase) { _, phase in if phase != .active { output = "" } }
    }
}

struct VaultCommandPalette: View {
    struct Command {
        let title: String
        let symbol: String
        var keywords = ""
        let call: () -> Void
    }

    let commands: [Command]
    let entries: [Revision]
    let open: (UUID) -> Void
    @Environment(\.dismiss) private var dismiss
    @FocusState private var searchFocused: Bool
    @State private var query = ""
    @State private var highlighted = 0

    private var results: [Command] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let actions = commands.filter {
            needle.isEmpty || ($0.title + " " + $0.keywords).localizedCaseInsensitiveContains(needle)
        }
        var seen = Set<UUID>()
        let matching = entries.compactMap { row -> Command? in
            guard let entry = row.value,
                  needle.isEmpty || ([entry.title, entry.username, entry.service ?? "", entry.kind.label] + entry.tags)
                    .contains(where: { $0.localizedCaseInsensitiveContains(needle) }),
                  seen.insert(row.item).inserted else { return nil }
            return Command(title: entry.title, symbol: entry.kind.symbol, keywords: row.item.uuidString) { open(row.item) }
        }
        return actions + matching.prefix(12)
    }

    private func run(_ command: Command) {
        dismiss()
        command.call()
    }

    private var commandSearch: some View {
        TextField("搜索条目或输入命令", text: $query)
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

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            #if os(macOS)
            Text("命令面板").font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            HStack(spacing: 9) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
                commandSearch.textFieldStyle(.plain)
            }
            .padding(.horizontal, 12).padding(.vertical, 9)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 9))
            .overlay {
                RoundedRectangle(cornerRadius: 9).strokeBorder(searchFocused ? Color.accentColor : .clear, lineWidth: 1.5)
                    .allowsHitTesting(false)
            }
            #else
            VaultHeading(title: "命令面板", subtitle: "", symbol: "command", color: .indigo)
            commandSearch.textFieldStyle(.roundedBorder)
            #endif
            if results.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(results.enumerated()), id: \.offset) { index, command in
                                Button { run(command) } label: {
                                    Label(command.title, systemImage: command.symbol)
                                        .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
                                        .padding(.horizontal, 8)
                                        .background(highlighted == index ? Color.accentColor.opacity(0.13) : .clear,
                                                    in: RoundedRectangle(cornerRadius: 6))
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .accessibilityAddTraits(highlighted == index ? .isSelected : [])
                                .id(index)
                            }
                        }
                    }
                    .onChange(of: highlighted) { _, index in proxy.scrollTo(index) }
                }
            }
            HStack { Spacer(); Button("关闭") { dismiss() }.keyboardShortcut(.cancelAction) }
        }.padding(20)
        #if os(macOS)
        .frame(width: 460, height: 390)
        #endif
        .onAppear { searchFocused = true }
    }
}

struct AssetDomainBadge: View {
    enum Domain: String {
        case enclave = "SEP", cloud = "iCloud CloudKit E2EE", local = "本机加密"
        var symbol: String {
            switch self {
            case .enclave: "cpu"
            case .cloud: "icloud"
            case .local: "lock"
            }
        }
        var color: Color {
            switch self {
            case .enclave: .orange
            case .cloud: .blue
            case .local: .secondary
            }
        }
    }
    let domain: Domain
    var showsSymbol = true
    @Environment(\.colorScheme) private var colorScheme

    private var foreground: Color {
        switch domain {
        case .enclave: colorScheme == .dark ? .orange : Color(red: 0.53, green: 0.30, blue: 0.05)
        case .cloud: colorScheme == .dark ? .cyan : Color(red: 0.12, green: 0.33, blue: 0.62)
        case .local: .secondary
        }
    }

    var body: some View {
        VaultBadge(title: domain.rawValue, symbol: showsSymbol ? domain.symbol : nil,
                   foreground: foreground, tint: domain.color)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(domain == .enclave ? "SEP Secure Enclave 硬件密钥" : domain.rawValue)
    }
}

struct HoldToRevealSecret: View {
    let secret: String
    var title = "按住查看明文"
    var hiddenLabel = "助记词已隐藏"
    @State private var pressing = false
    @FocusState private var focused: Bool
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: "eye")
                .font(.callout.weight(.medium))
                .frame(minHeight: 36)
                .padding(.horizontal, 12)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
                .contentShape(Rectangle())
                .focusable()
                .focused($focused)
                .onKeyPress(.space, phases: [.down, .up]) { press in
                    pressing = press.phase == .down && phase == .active
                    return .handled
                }
                .onLongPressGesture(minimumDuration: 60, maximumDistance: 14, perform: {}) { started in
                    pressing = started && phase == .active
                }
            if pressing && phase == .active {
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

struct WalletAddressRows: View {
    let addresses: WalletAddresses
    var copy: ((String) -> Void)? = nil

    var body: some View {
        ForEach(WalletAddresses.Chain.allCases, id: \.self) { chain in
            let address = addresses[chain]
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(chain.rawValue).font(.caption.weight(.semibold)).fixedSize()
                    Text(chain.path).font(.caption.monospaced()).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    if let copy {
                        Button { copy(address) } label: { Image(systemName: "doc.on.doc") }
                            .buttonStyle(.borderless).accessibilityLabel("复制 " + chain.rawValue + " 收款地址")
                    }
                }
                Text(copy == nil ? String(address.prefix(9)) + "…" + String(address.suffix(5)) : address)
                    .font(.callout.monospaced())
                    .fixedSize(horizontal: false, vertical: true)
            }.padding(.vertical, 4)
        }
    }
}

#if os(macOS)
struct VaultMenu: View {
    @ObservedObject var model: OfflineWorkspace
    @Environment(\.openWindow) private var openWindow
    private func showWindow() {
        openWindow(id: "offline")
        NSApp.activate(ignoringOtherApps: true)
    }
    var body: some View {
        Button("打开 ZeroVault", action: showWindow)
        if !model.boxes.isEmpty {
            Menu("切换保险箱") {
                ForEach(model.boxes) { box in
                    Button {
                        model.select(box)
                        showWindow()
                    } label: { Label(box.name, systemImage: model.session?.box == box ? "lock.open" : "lock") }
                }
            }.disabled(model.busy || model.panel != nil || model.exporting)
        }
        if let session = model.session { Button("锁定「" + session.box.name + "」") { model.lock() } }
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
    }
}
