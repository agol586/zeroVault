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
                        model.show(contents, session: session); didRestore(); dismiss()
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
    let selectItem: (UUID) -> Void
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
            VaultHeading(title: "密码审计", subtitle: model.selected?.name ?? "", symbol: "checkmark.shield")
            let findings = PasswordAudit.findings(model.heads)
            if !model.heads.contains(where: { $0.value?.kind == .login }) {
                Text("当前保险箱没有可检查的登录条目。")
            } else if findings.isEmpty { Label("未发现短密码、重复片段、连续序列或跨条目复用。", systemImage: "checkmark.circle") }
            else {
                List(findings) { item in
                    Button {
                        guard let row = model.heads.first(where: { $0.id == item.id }) else { return }
                        selectItem(row.item); dismiss()
                    } label: {
                        LabeledContent(item.title, value: item.reasons)
                    }
                }
            }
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
        .padding(24).frame(minWidth: 300, minHeight: 220)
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
