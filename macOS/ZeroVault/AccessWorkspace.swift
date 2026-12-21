#if os(macOS)
import SwiftUI
import VaultCore

extension VaultWorkspace {
    // Capture prompt identities before the actor hop. Never dismiss a replacement
    // request, even if it targets the same box or project.
    func revokeAccess(_ pending: [CLIPrompt], operation: () async throws -> Bool) async throws -> Bool {
        do {
            guard try await operation() else { return false }
        } catch let error as AccessRevocationError {
            // The store already dropped ephemeral access before attempting rules or audit.
            pending.forEach { cancelCLI($0) }
            throw error
        }
        pending.forEach { cancelCLI($0) }
        return true
    }

    func revokeBoxAccess(_ scope: AccessRevocationScope, session: Session, store: VaultStore) async throws -> Bool {
        try await revokeAccess(cliPrompts.filter { $0.targetBox == session.box }) {
            try await store.revokeConfirmed(scope, connection: nil, session: session)
        }
    }
}

enum AccessTarget: Equatable {
    case item(UUID, String, Bool)
    case grant(UUID)
    case connection(UUID)
    case overview

    var filter: AccessTarget? { self == .overview ? nil : self }

    var fromActivity: Bool {
        if case .item = self { return false }
        return true
    }

    var label: String {
        switch self {
        case .overview: L("访问管理")
        case .item(_, let title, _): title
        case .grant(let id): L("关联授权") + " · " + id.uuidString.prefix(8)
        case .connection(let id): L("MCP 连接") + " · " + id.uuidString.prefix(8)
        }
    }

    func matches(_ grant: ActiveGrant) -> Bool {
        switch self {
        case .overview: true
        case .item(let id, _, _): grant.item == id
        case .grant(let id): grant.id == id
        case .connection(let id): grant.connectionID == id
        }
    }
}

struct CLIDeliveryPresentation {
    struct Row {
        let label: String
        let value: String
    }
    let rows: [Row]
    let scopeLabels: String

    init(_ scope: [String]) {
        var variables = [String](), pipes = [String]()
        var clean = false
        for item in scope {
            switch CLIDeliveryField(item) {
            case .environment(let source, let target):
                variables.append(source == target ? source : source + " → " + target)
            case .pipe(let source, let target):
                pipes.append(source + " → " + target)
            case .clean: clean = true
            case nil:
                scopeLabels = L("未记录")
                rows = [Row(label: L("变量交付"), value: L("未记录"))]
                return
            }
        }
        var fields = [Row]()
        if !variables.isEmpty {
            fields.append(Row(label: L("环境变量（%d 个）", variables.count), value: variables.joined(separator: ", ")))
        }
        if !pipes.isEmpty {
            fields.append(Row(label: L("管道路径变量（%d 个）", pipes.count), value: pipes.joined(separator: ", ")))
        }
        scopeLabels = fields.map(\.label).joined(separator: " · ")
        fields.append(Row(label: L("继承范围"), value: clean ? L("仅基础环境") : L("父进程环境")))
        rows = fields
    }

    var summary: String {
        rows.map { row in
            let value = row.value.count > 96 ? String(row.value.prefix(96)) + "…" : row.value
            return row.label + " " + value
        }.joined(separator: " · ")
    }
}

struct CLIDeliveryDetails: View {
    let scope: [String]

    var body: some View {
        ForEach(CLIDeliveryPresentation(scope).rows, id: \.label) { row in
            LabeledContent(row.label) {
                Text(verbatim: row.value)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

extension ActiveGrant {
    var isMCPCommand: Bool { connection != nil && originalCommand != nil }

    var scopeSummary: String {
        connectionID == nil || isMCPCommand ? CLIDeliveryPresentation(scope).summary : scope.joined(separator: ", ")
    }

    var revocationSummary: String {
        var parts = [expires == nil ? L("长期规则") : L("本次会话"), location, scopeSummary]
        if let directoryID { parts.append(L("目录标识") + " " + directoryID) }
        if let connection, let originalCommand {
            parts += [commandPreview ?? originalCommand, L("仅此命令及相同参数"), L("仅返回退出状态"),
                      connection.displayName, L("撤销本条授权后保留 MCP 连接。")]
        } else if let redact { parts.append(CLIOutputMode.label(redact)) }
        if let sshKey { parts.append(L("SSH 密钥") + " " + sshKey) }
        if let connection, !isMCPCommand { parts.append(connection.revocationSummary) }
        parts.append(AccessTarget.grant(id).label)
        return parts.joined(separator: " · ")
    }
}

enum GrantReadIssue {
    case rules, all
    var message: String {
        switch self {
        case .rules: L("无法读取长期规则。仍可查看和撤销已核实的会话授权。")
        case .all: L("暂时无法读取 zv 授权记录")
        }
    }
}

struct AccessState {
    var grants: [ActiveGrant]?
    private(set) var grantIssue: GrantReadIssue?

    mutating func updateGrants(_ snapshot: GrantSnapshot?) {
        guard let snapshot else {
            grants = nil
            grantIssue = .all
            return
        }
        let issue: GrantReadIssue? = snapshot.rulesUnavailable ? .rules : nil
        if grants != snapshot.grants { grants = snapshot.grants }
        if grantIssue != issue { grantIssue = issue }
    }

    var mcp: MCPStatus?
    var connectionFailed = false

    var currentConnections: [MCPConnectionInfo] {
        guard let mcp, !mcp.paused, !connectionFailed else { return [] }
        let now = Date.now
        return mcp.connections.filter { $0.expires > now }
    }

    var nextExpiry: Date? {
        (currentConnections.map(\.expires) + currentGrants.compactMap(\.expires)).min()
    }

    // Connections refresh more frequently than grants. A later pairing in the
    // same directory must never make a disconnected grant look active again.
    var currentGrants: [ActiveGrant] {
        guard let grants else { return [] }
        let connected = Set(currentConnections.map(\.id))
        let now = Date.now
        return grants.filter { grant in
            if let expires = grant.expires, expires <= now { return false }
            guard let id = grant.connectionID else { return true }
            return connected.contains(id)
        }
    }

    var isEmpty: Bool {
        grants != nil && grantIssue == nil && !connectionFailed && mcp?.paused == false
            && currentConnections.isEmpty && currentGrants.isEmpty
    }

    func scope(for connection: UUID? = nil) -> AccessRevocationScope {
        AccessRevocationScope(
            grants: grants == nil ? nil : Set(currentGrants.filter { connection == nil || $0.connectionID == connection }.map(\.id)),
            connections: connectionFailed || mcp == nil ? nil : Set(currentConnections.filter { connection == nil || $0.id == connection }.map(\.id)),
            rulesUnavailable: connection == nil && grantIssue == .rules)
    }

    var canRevokeAll: Bool {
        grantIssue != nil || connectionFailed || !currentConnections.isEmpty || !currentGrants.isEmpty
    }
}

// Known deadlines should not wait for the next poll, especially during error backoff.
struct RefreshAccessOnExpiry: ViewModifier {
    let expiry: Date?
    @Binding var refresh: UUID

    func body(content: Content) -> some View {
        content.task(id: expiry) { @MainActor in
            guard let expiry else { return }
            do { try await Task.sleep(for: .seconds(max(0, expiry.timeIntervalSinceNow))) }
            catch { return }
            guard !Task.isCancelled else { return }
            refresh = UUID()
        }
    }
}

@Observable final class AccessNavigation {
    var expanded = Set<ActivityScope>()
    var returningRequest: ApprovalActivity?
    var returningTo: ActivityScope?
    var origin: ActivityScope?
}

private extension EnvironmentValues {
    @Entry var accessScroll: ScrollViewProxy?
}

struct AccessCard<Summary: View, Details: View, Revoke: View>: View {
    @Environment(\.locale) private var locale
    @Environment(\.accessScroll) private var scroll
    @FocusState private var historyFocused: Bool
    let navigation: AccessNavigation
    let scope: ActivityScope
    let targeted: Bool
    private var expanded: Bool { navigation.expanded.contains(scope) }
    let title: String
    let source: ActivitySource
    let directory: String
    let expires: Date?
    let connection: Bool
    let history: () -> Void
    @ViewBuilder let summary: () -> Summary
    @ViewBuilder let details: () -> Details
    @ViewBuilder let revoke: () -> Revoke

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                VaultGlyph(symbol: source.symbol, color: source.color, size: 34)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: title).font(.headline).lineLimit(expanded ? nil : 2).help(title)
                    Text(verbatim: source.rawValue + " · " + directory)
                        .font(.callout).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle).help(directory)
                }
                Spacer(minLength: 0)
                if let expires {
                    let time = expires.formatted(Date.FormatStyle(
                        date: Calendar.current.isDateInToday(expires) ? .omitted : .numeric,
                        time: .standard, locale: locale))
                    Label {
                        let now = Date.now
                        Text(timerInterval: now...max(now, expires), countsDown: true, showsHours: false)
                            .monospacedDigit().fixedSize()
                    } icon: { Image(systemName: "clock") }
                    .font(.callout).foregroundStyle(.secondary).help(L("%@ 到期", time))
                } else {
                    VaultBadge(title: L("长期规则"), symbol: "infinity", foreground: VaultPalette.brass, tint: VaultPalette.brass)
                }
            }
            VStack(alignment: .leading, spacing: 6) { summary() }
                .font(.callout).textSelection(.enabled)
            Divider()
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 14) { disclosure; Spacer(minLength: 0); cardActions }
                VStack(alignment: .leading, spacing: 8) { disclosure; cardActions }
            }
            if expanded {
                VStack(alignment: .leading, spacing: 0) {
                    LabeledContent(L("工作目录"), value: directory)
                    if let expires {
                        Text(L("%@ 到期", L10n.timestamp(expires, time: .standard)))
                    }
                    details()
                }
                .textSelection(.enabled)
            }
        }
        .padding(14)
        .background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 12))
        .task(id: navigation.returningTo) {
            guard navigation.returningTo == scope else { return }
            await Task.yield()
            guard !Task.isCancelled, navigation.returningTo == scope else { return }
            navigation.returningTo = nil
            scroll?.scrollTo(scope, anchor: .center)
            historyFocused = true
        }
    }

    private var disclosure: some View {
        Button {
            if expanded { navigation.expanded.remove(scope) }
            else { navigation.expanded.insert(scope) }
        } label: {
            Label(connection ? L("连接详情") : L("授权详情"),
                  systemImage: expanded ? "chevron.down" : "chevron.right")
        }
        .buttonStyle(.borderless).foregroundStyle(.secondary)
        .keyboardShortcut(targeted ? KeyboardShortcut("i", modifiers: .command) : nil)
        .accessibilityValue(expanded ? L("已展开") : L("已收起"))
        .accessibilityIdentifier(connection ? "access.connection.details" : "access.grant.details")
    }

    private var cardActions: some View {
        HStack(spacing: 14) {
            Button(L("查看关联活动"), action: history)
                .buttonStyle(.link)
                .focused($historyFocused)
                .keyboardShortcut(targeted ? KeyboardShortcut(.return, modifiers: .command) : nil)
                .id(scope)
                .accessibilityIdentifier(connection ? "access.connection.activity" : "access.grant.activity")
            revoke()
        }
    }
}

struct AccessWorkspace: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let target: AccessTarget?
    @Binding var cleared: Bool
    let back: () -> Void
    let setup: () -> Void
    let history: (ActivityScope) -> Void

    var navigation = AccessNavigation()
    var requestHistory: ((ApprovalActivity) -> Void)?
    var openConnection: (UUID, UUID) -> Void = { _, _ in }
    @State private var access = AccessState()
    @State private var revocationWarning: String?
    @State private var retryBulkRemoval = false
    @State private var confirmation: Revocation?
    @State private var busy = false
    @State private var refresh = UUID()

    private enum Revocation {
        case one(ActiveGrant), all(AccessRevocationScope, Set<UUID>)
        case connection(MCPConnectionInfo, AccessRevocationScope), pause(MCPPauseScope)

        var title: String {
            switch self {
            case .one(let grant): L("撤销「%@」的授权？", grant.title)
            case .all: L("撤销本箱全部授权和 MCP 连接？")
            case .connection: L("断开 MCP 连接？")
            case .pause: L("暂停所有保险箱的 MCP")
            }
        }

        var button: String {
            if case .connection = self { return L("断开") }
            if case .pause = self { return L("暂停 MCP") }
            return L("撤销")
        }

        func message(box: String) -> String {
            let scope: String
            switch self {
            case .one(let grant): scope = box + "\n" + grant.revocationSummary
            case .all(let snapshot, let pending):
                let grants = snapshot.grants.flatMap { snapshot.rulesUnavailable ? nil : $0.count }
                scope = [box, grants.map { L("将失效的关联授权：%d", $0) } ?? L("关联授权数量未知"),
                         snapshot.connections.map { L("MCP 连接") + " · " + String($0.count) },
                         L("待审批（%d）", pending.count)].compactMap { $0 }.joined(separator: "\n")
            case .connection(let pair, let snapshot):
                scope = box + "\n" + pair.revocationSummary + "\n"
                    + (snapshot.grants.map { L("将失效的关联授权：%d", $0.count) } ?? L("关联授权数量未知"))
            case .pause(let snapshot):
                scope = [L("暂停会撤销所有保险箱的 MCP 连接，重启应用后恢复接入。"),
                         L("MCP 连接") + " · " + String(snapshot.connectionCount),
                         L("将失效的关联授权：%d", snapshot.grantCount),
                         L("待配对申请：%d", snapshot.pendingCount)].joined(separator: "\n")
            }
            return scope + "\n\n" + L("撤销会停止后续授权，无法撤回已发送的请求。")
        }
    }

    private var filter: AccessTarget? { cleared ? nil : target?.filter }

    // A return into an unfiltered list must not silently land on a different card.
    private var missingCard: String? {
        guard !access.connectionFailed, access.mcp != nil else { return nil }
        switch navigation.returningTo {
        case .grant(let id, let connection) where filter != .grant(id):
            guard access.grants != nil, access.grantIssue == nil,
                  !access.currentGrants.contains(where: { $0.id == id && $0.connectionID == connection })
            else { return nil }
            return AccessTarget.grant(id).label + " · " + L("没有匹配的有效权限")
        case .connection(let id) where filter == nil:
            guard !access.currentConnections.contains(where: { $0.id == id }) else { return nil }
            return AccessTarget.connection(id).label + " · " + L("连接已结束")
        default: return nil
        }
    }

    var body: some View {
        ScrollViewReader { proxy in
            content.environment(\.accessScroll, proxy)
        }
    }

    private var content: some View {
        VaultDetailSurface {
            if let target {
                HStack {
                    Button(action: back) {
                        Label(navigation.origin != nil ? L("返回访问管理") : target.fromActivity ? L("返回活动记录") : L("返回条目"), systemImage: "chevron.left")
                    }
                    .keyboardShortcut("[", modifiers: .command)
                    .accessibilityIdentifier("access.back")
                    if let filter {
                        Text(verbatim: filter.label).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button(L("清除筛选")) { cleared = true }
                    }
                }
            }
            ViewThatFits(in: .horizontal) {
                HStack { heading; Spacer(); actions }
                VStack(alignment: .leading) { heading; actions }
            }
            if filter == nil && model.pendingApprovalCount > 0 {
                ApprovalInbox(model: model, expanded: true, embedded: true, history: requestHistory, returning: navigation.returningRequest)
                    .padding(14).background(VaultPalette.card, in: RoundedRectangle(cornerRadius: 12))
            }
            if let revocationWarning {
                Label(revocationWarning, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(VaultPalette.warning)
                if retryBulkRemoval && access.canRevokeAll {
                    Button(L("撤销本箱全部授权与连接"), role: .destructive) {
                        confirmation = .all(access.scope(), boxRequests)
                    }.disabled(busy)
                } else {
                    Button(L("刷新"), systemImage: "arrow.clockwise") {
                        refresh = UUID()
                        self.revocationWarning = nil
                    }.disabled(busy)
                }
            }
            if let missingCard {
                Label(missingCard, systemImage: "clock").foregroundStyle(.secondary)
            }
            if case .item(_, _, true) = filter {
                Label(L("SSH 签名逐次验证，不保留可复用的签名授权。"), systemImage: "signature")
            } else if filter == nil && access.isEmpty && model.pendingApprovalCount == 0 {
                ContentUnavailableView(L("暂无待审批请求、有效授权或连接"), systemImage: "checkmark.shield")
            } else {
                permissions
            }
            if case .connection(let id) = filter {
                connections(id)
            } else if filter == nil && !(access.isEmpty && model.pendingApprovalCount == 0) {
                connections(nil)
            } else if access.connectionFailed {
                Button(L("无法更新 MCP 连接"), systemImage: "arrow.clockwise") { refresh = UUID() }
            }
        }
        .accessibilityIdentifier("access.workspace")
        // A menu item only receives shortcuts when its menu is open.
        .background {
            Button(L("刷新")) { refresh = UUID() }
                .keyboardShortcut("r", modifiers: .command)
                .frame(width: 0, height: 0).clipped().opacity(0).accessibilityHidden(true)
        }
        .modifier(RefreshAccessOnExpiry(expiry: access.nextExpiry, refresh: $refresh))
        .onChange(of: target) { confirmation = nil; revocationWarning = nil }
        .task(id: refresh) {
            guard let store = model.store else { access.updateGrants(nil); return }
            while model.session == session && !Task.isCancelled {
                let next = try? await store.grantSnapshot(session)
                guard !Task.isCancelled, model.session == session else { return }
                access.updateGrants(next)
                do { try await Task.sleep(for: .seconds(5)) } catch { return }
            }
        }
        .task(id: refresh) {
            guard let store = model.store else { access.connectionFailed = true; return }
            while model.session == session && !Task.isCancelled {
                let status = try? await store.mcpStatus(session)
                guard !Task.isCancelled, model.session == session else { return }
                if access.mcp != status { access.mcp = status }
                if access.connectionFailed != (status == nil) { access.connectionFailed = status == nil }
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
        .alert(confirmation?.title ?? "", isPresented: Binding(
            get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }
        ), presenting: confirmation) { action in
            Button(action.button, role: .destructive) { revoke(action) }
            Button(L("取消"), role: .cancel) {}
        } message: { action in
            Text(verbatim: action.message(box: session.box.name))
        }
    }

    private var heading: some View {
        VaultHeading(title: L("访问管理"), subtitle: session.box.name + " · " + (model.sockets == nil ? L("代理未启动") : L("代理运行中")),
                     symbol: "person.badge.key", color: VaultPalette.teal)
    }

    private var boxRequests: Set<UUID> {
        Set(model.cliPrompts.filter { $0.targetBox == session.box }.map(\.id))
    }

    private var actions: some View {
        HStack {
            if model.sockets == nil {
                Button(L("启动本机代理")) { model.startSockets() }
            }
            Button(L("接入方式"), systemImage: "terminal", action: setup)
            Menu {
                Button(L("刷新"), systemImage: "arrow.clockwise") { refresh = UUID() }
                if filter == nil {
                    if access.canRevokeAll || !boxRequests.isEmpty {
                        Button(L("撤销本箱全部授权与连接"), role: .destructive) { confirmation = .all(access.scope(), boxRequests) }
                    }
                    if let status = access.mcp, !access.connectionFailed {
                        if status.paused {
                            Button(L("恢复接入")) { resumeMCP() }
                        } else {
                            Button(L("暂停所有保险箱的 MCP"), role: .destructive) {
                                performChange { store in
                                    let scope = try await store.mcpPauseScope(session)
                                    guard model.session == session, filter == nil else { return }
                                    confirmation = .pause(scope)
                                }
                            }
                        }
                    }
                }
            } label: { Label(L("更多"), systemImage: "ellipsis.circle").labelStyle(.iconOnly) }
            .fixedSize().disabled(busy)
        }
    }

    private func connections(_ id: UUID?) -> some View {
        AgentSessionsView(navigation: navigation, access: access, connectionID: id, history: history,
                          refresh: { refresh = UUID() }, revoke: { confirmation = .connection($0, access.scope(for: $0.id)) })
            .disabled(busy)
    }

    @ViewBuilder private var permissions: some View {
        let visible = access.currentGrants.filter { filter?.matches($0) ?? true }
        VaultDetailSection {
            HStack {
                Label(L("有效权限"), systemImage: "checkmark.shield").font(.headline).accessibilityAddTraits(.isHeader)
                if !visible.isEmpty { Text(visible.count.formatted()).foregroundStyle(.secondary) }
                Spacer()
            }
            if visible.contains(where: { $0.connection == nil && $0.originalCommand != nil }) {
                Text(L("相同范围内的其他命令也能复用 CLI 授权。"))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let issue = access.grantIssue {
                Label(issue.message, systemImage: "exclamationmark.triangle").foregroundStyle(VaultPalette.warning)
                Button(L("重试"), systemImage: "arrow.clockwise") { refresh = UUID() }
            } else if access.grants == nil || (visible.isEmpty && access.mcp == nil && !access.connectionFailed) {
                ProgressView().controlSize(.small)
            } else if visible.isEmpty && !access.connectionFailed {
                Text(filter == nil ? L("暂无有效权限") : L("没有匹配的有效权限"))
                    .foregroundStyle(.secondary)
            }
            ForEach(visible) { grant in grantRow(grant) }
        }
    }

    private func grantRow(_ grant: ActiveGrant) -> some View {
        AccessCard(navigation: navigation, scope: .grant(grant.id, connection: grant.connectionID),
                   targeted: filter == .grant(grant.id), title: grant.title, source: grant.connectionID == nil ? .cli : .mcp,
                   directory: grant.connection?.directory ?? grant.location,
                   expires: grant.expires, connection: false,
                   history: { history(.grant(grant.id, connection: grant.connectionID)) }) {
            if let connection = grant.connection {
                if let command = grant.originalCommand {
                    let preview = grant.commandPreview ?? command
                    Label(preview, systemImage: "terminal").lineLimit(1).truncationMode(.middle).help(preview)
                    Text(L("仅此命令及相同参数") + " · " + L("仅返回退出状态"))
                    Text(verbatim: grant.scopeSummary).font(.callout.monospaced())
                } else {
                    Label(grant.location, systemImage: "globe").fontWeight(.medium)
                    Text(verbatim: grant.scopeSummary).font(.callout.monospaced()).lineLimit(2)
                    ResponseScope(returnsOutput: connection.returnsOutput)
                }
                Button {
                    if filter == nil || filter == .connection(connection.id) {
                        navigation.returningTo = .connection(connection.id)
                    } else {
                        openConnection(connection.id, grant.id)
                    }
                } label: {
                    Label(connection.displayName, systemImage: "link")
                }
                .buttonStyle(.link).help(connection.id.uuidString)
                .keyboardShortcut(filter == .grant(grant.id) ? KeyboardShortcut("k", modifiers: [.command, .option]) : nil)
                .accessibilityIdentifier("access.grant.connection")
            } else {
                let delivery = CLIDeliveryPresentation(grant.scope)
                if !delivery.scopeLabels.isEmpty { Label(delivery.scopeLabels, systemImage: "tray") }
                if let environment = delivery.rows.last {
                    Text(verbatim: environment.label + " · " + environment.value).foregroundStyle(.secondary)
                }
                if let command = grant.originalCommand, VaultStore.isInterpreter(command) {
                    Label(L("解释器命令") + " · " + command, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(VaultPalette.warning).lineLimit(2).truncationMode(.middle)
                }
                if let redact = grant.redact {
                    Label(redact ? L("尽量隐藏输出中的敏感值") : L("输出中的敏感值不会隐藏"),
                          systemImage: redact ? "eye.slash" : "eye")
                        .foregroundStyle(redact ? Color.secondary : VaultPalette.warning)
                }
            }
            if let key = grant.sshKey { Label(key, systemImage: "key").lineLimit(1).truncationMode(.middle) }
            if let reads = grant.remainingReads {
                if reads == 0 {
                    Label(L("读取次数已用完，仍可撤销进行中的请求"), systemImage: "hourglass")
                } else {
                    Label(L("剩余读取次数") + " · " + String(reads), systemImage: "number")
                }
            }
        } details: {
            if let connection = grant.connection {
                if let command = grant.originalCommand {
                    LabeledContent(L("运行命令"), value: grant.commandPreview ?? command)
                    CLIDeliveryDetails(scope: grant.scope)
                } else {
                    LabeledContent(L("匹配规则"), value: grant.scopeSummary)
                }
                LabeledContent(L("连接标识"), value: connection.id.uuidString)
            } else {
                if let command = grant.originalCommand { LabeledContent(L("首次申请命令"), value: command) }
                CLIDeliveryDetails(scope: grant.scope)
                if let redact = grant.redact { CLIOutputMode(redact: redact) }
                if let key = grant.sshKey { LabeledContent(L("SSH 密钥"), value: key) }
            }
            if let id = grant.directoryID { LabeledContent(L("目录标识"), value: id) }
            LabeledContent(L("授权编号"), value: grant.id.uuidString)
        } revoke: {
            Button(L("撤销")) { confirmation = .one(grant) }.disabled(busy)
                .help(L("撤销「%@」的授权", grant.title))
                .keyboardShortcut(filter == .grant(grant.id) ? KeyboardShortcut("r", modifiers: [.command, .option]) : nil)
                .accessibilityLabel(Text(verbatim: L("撤销「%@」的授权", grant.title) + " · " + grant.revocationSummary))
        }
    }

    private func resumeMCP() {
        performChange { store in
            try await store.setAgentsPaused(false, session: session)
        }
    }

    private struct ScopeChanged: Error {}

    private func revoke(_ action: Revocation) {
        performChange(action) { store in
            switch action {
            case .one(let grant):
                guard try await store.revokeConfirmed(grant, session: session) else { throw ScopeChanged() }
            case .all(let scope, let pending):
                guard pending == boxRequests,
                      try await model.revokeBoxAccess(scope, session: session, store: store) else { throw ScopeChanged() }
            case .connection(let pair, let scope):
                let affected = model.cliPrompts.filter { $0.affectedByMCPRevocation(connectionID: pair.id) }
                let revoked = try await model.revokeAccess(affected) {
                    try await store.revokeConfirmed(scope, connection: pair.id, session: session)
                }
                guard revoked else { throw ScopeChanged() }
            case .pause(let scope):
                let paused = try await model.revokeAccess(model.cliPrompts.filter(\.isMCP)) {
                    try await store.pauseConfirmed(scope, session: session)
                }
                guard paused else { throw ScopeChanged() }
            }
        }
    }

    private func performChange(_ action: Revocation? = nil, operation: @escaping @MainActor (VaultStore) async throws -> Void) {
        guard let store = model.store, session == model.session, !busy, model.recordActivity() else { return }
        busy = true
        retryBulkRemoval = false
        Task { @MainActor in
            defer { busy = false; refresh = UUID() }
            guard model.session == session else { return }
            do {
                try await operation(store)
                revocationWarning = nil
            } catch is ScopeChanged {
                revocationWarning = L("授权范围已变化，请重新核对。")
            } catch AccessRevocationError.ruleRemovalFailed {
                if case .all = action {
                    retryBulkRemoval = true
                    revocationWarning = L("本箱的会话授权和 MCP 连接已结束。长期规则可能仍有效，请重试全部撤销。")
                } else {
                    revocationWarning = L("长期规则可能仍有效，请核对后重试撤销。")
                }
            } catch AccessRevocationError.auditFailed {
                switch action {
                case .connection: revocationWarning = L("连接已结束，但未能写入活动记录。")
                case .pause: revocationWarning = L("MCP 已暂停，部分连接未能写入活动记录。")
                default: revocationWarning = L("权限已撤销，但未能写入活动记录。")
                }
            } catch {
                revocationWarning = action == nil ? L("无法更新 MCP 连接") : L("撤销失败，请刷新并核对当前权限。")
            }
        }
    }
}
#endif
