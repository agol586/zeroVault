#if os(macOS)
import SwiftUI
import VaultCore

extension CLIAuditEvent.Result {
    var activityLabel: String {
        switch self {
        case .unfinished: L("结果未确认")
        case .queueFull: L("审批队列已满")
        case .paused: L("已暂停")
        case .expired: L("已到期")
        case .revoked: L("已撤销")
        case .released: L("已放行")
        case .denied: L("已拒绝")
        case .cancelled: L("授权已取消")
        case .timedOut: L("审批超时")
        case .locked: L("保险箱已锁定")
        case .changed: L("授权或条目已变更")
        case .systemCancelled: L("系统中断了身份验证")
        case .appCancelled: L("应用中断了身份验证")
        case .biometryUnavailable: L("Touch ID 当前不可用")
        case .biometryLocked: L("Touch ID 已锁定")
        case .biometryNotEnrolled: L("尚未录入 Touch ID")
        case .enrollmentRequired: L("本箱未启用本机验证")
        case .authenticationFailed: L("身份验证失败")
        case .failed: L("请求失败")
        }
    }
}

extension CLIAuditEvent {
    var blockedAfterAuthorization: Bool {
        guard result == .denied else { return false }
        switch trace?.decision {
        case .approved, .sessionReuse, .ruleReuse, .scope: return true
        default: return false
        }
    }

    var commandOutputMode: String? {
        guard source == "mcp_run", let enabled = trace?.returnsOutput else { return nil }
        guard enabled else { return L("仅返回退出状态") }
        switch trace?.outputWithheld {
        case true: return L("未能返回脱敏输出，仅返回退出状态")
        case false: return L("返回脱敏输出")
        case nil: return L("已允许脱敏输出，回传结果未记录")
        }
    }

    var resultExplanation: String? {
        if source == "mcp_run" {
            if trace?.exitCode != nil {
                return L("已向命令交付凭证。退出码仅表示本机进程的执行结果。")
            }
            if result == .unfinished || result == .revoked || result == .cancelled {
                return L("未收到退出码，无法确认命令是否执行。重试前请核对执行结果。")
            }
            if result == .failed { return L("命令未启动。") }
        }
        switch result {
        case .queueFull: return L("本次请求未进入审批。请先处理待审批请求，再重试。")
        case .biometryUnavailable: return DeviceBiometricsStatus.unavailable.approvalProblem
        case .biometryLocked: return DeviceBiometricsStatus.lockedOut.approvalProblem
        case .biometryNotEnrolled: return DeviceBiometricsStatus.notEnrolled.approvalProblem
        case .enrollmentRequired: return L("请先为此箱启用本机验证。")
        case .released: break
        default: return nil
        }
        switch source {
        case "mcp_ssh", "zv_ssh": return L("已允许选用这把密钥。签名需要单独审批，结果请查看 SSH 签名记录。")
        case "mcp_pair": return nil
        case "zv_describe": return L("仅返回名称，未交付凭证。")
        case "mcp_describe": return L("仅列出项目允许的环境变量集和 SSH 密钥名称，未交付凭证。")
        default: return L("放行仅表示通过本机检查，命令执行结果未知。")
        }
    }

    var pairAction: String? {
        if source == "mcp_pair", result == .expired { return L("MCP 配对已到期") }
        if source == "mcp_pair", result == .denied {
            switch variables.first {
            case "scope-changed": return L("配对范围已变更，连接已结束")
            default: return nil
            }
        }
        if source == "mcp_pair", [.released, .revoked, .paused].contains(result) {
            let action: String
            switch variables.first {
            case "revoke": action = L("连接已撤销")
            case "pause": action = L("已暂停")
            case "pair": action = L("配对")
            default: action = L("连接活动")
            }
            return action
        }
        return nil
    }
}

enum ActivitySource: String, CaseIterable {
    case ssh = "SSH", cli = "CLI", mcp = "MCP"

    init(access source: String) {
        self = source.hasPrefix("mcp") ? .mcp : .cli
    }

    static func operationTitle(_ source: String) -> String {
        switch source {
        case "mcp_pair": L("配对")
        case "mcp_describe": L("查看项目能力")
        case "mcp_run": L("运行命令")
        case "zv_describe": L("查看可用名称")
        case "mcp_ssh", "zv_ssh": L("SSH 选钥")
        default: L("环境变量授权")
        }
    }

    var symbol: String {
        switch self {
        case .ssh: "signature"
        case .cli: "terminal"
        case .mcp: "point.3.connected.trianglepath.dotted"
        }
    }

    var color: Color {
        switch self {
        case .ssh: VaultPalette.ssh
        case .cli: VaultPalette.steel
        case .mcp: VaultPalette.verification
        }
    }
}

enum ActivityOutcome: CaseIterable {
    case allowed, denied, cancelled, timeout, failed, revoked, expired, unfinished

    var title: String {
        switch self {
        case .revoked: L("撤销或暂停")
        case .expired: L("已到期")
        case .unfinished: L("结果未确认")
        case .allowed: L("已签名或放行")
        case .denied: L("已拒绝")
        case .cancelled: L("取消或中断")
        case .timeout: L("请求超时")
        case .failed: L("失败")
        }
    }

    var color: Color {
        switch self {
        case .allowed: VaultPalette.success
        case .failed: VaultPalette.danger
        case .denied, .timeout, .unfinished: VaultPalette.warning
        case .cancelled, .revoked, .expired: .secondary
        }
    }

    var symbol: String {
        switch self {
        case .revoked: "hand.raised"
        case .expired: "clock.badge.checkmark"
        case .unfinished: "questionmark.circle"
        case .allowed: "checkmark.circle"
        case .denied: "nosign"
        case .cancelled: "minus.circle"
        case .timeout: "clock"
        case .failed: "exclamationmark.triangle"
        }
    }
}

struct ActivityDisclosure {
    var technical = false
    var original = false
}

struct ActivityNavigation {
    var scope: ActivityScope?
    var source: ActivitySource?
    var outcome: ActivityOutcome?
    var selection: ActivityRecord.ID? {
        didSet {
            if oldValue != selection { details = ActivityDisclosure() }
        }
    }
    var showsTimeline = true
    var details = ActivityDisclosure()

    var hasLogFilters: Bool { source != nil || outcome != nil }

    mutating func resetLogFilters() {
        source = nil
        outcome = nil
    }

    mutating func reconcile(_ rows: [ActivityRecord], initial: Bool) {
        if let selection {
            if !rows.contains(where: { $0.id == selection }) { self.selection = nil }
        } else if initial {
            selection = rows.first?.id
        }
    }
}

struct ApprovalActivity: Hashable {
    let box: UUID
    let source: ActivitySource
    let event: UUID

    var rowID: String { source.rawValue + "/" + event.uuidString }
}

// Keep the original tokens and request identity, never a copy of either log.
struct ActivityTrip {
    let origin: Session
    let target: Session
    let link: ApprovalActivity
    var returning = false
}

extension VaultWorkspace {
    func approvalLink(_ id: UUID) -> ApprovalActivity? {
        if let prompt = cliPrompts.first(where: { $0.id == id }), case .approve(let request) = prompt,
           unlockedSessions[request.box.id]?.box == request.box {
            return ApprovalActivity(box: request.box.id, source: ActivitySource(access: request.source), event: prompt.eventID)
        }
        if let request = sshRequests.first(where: { $0.id == id }),
           unlockedSessions[request.box.id]?.box == request.box {
            return ApprovalActivity(box: request.box.id, source: .ssh, event: id)
        }
        return nil
    }

    func visitActivity(_ link: ApprovalActivity, from origin: Session) {
        guard session == origin, !origin.isExpired, canOpenServices, servicePage == nil,
              let target = unlockedSessions[link.box], target != origin, keepsVaultsUnlocked,
              boxes.contains(target.box), approvalLink(link.event) == link else { return }
        select(target.box)
        guard selected == target.box else { return }
        activityTrip = ActivityTrip(origin: origin, target: target, link: link)
    }

    func returnFromActivity(_ link: ApprovalActivity) {
        guard var trip = activityTrip, trip.link == link, !trip.returning,
              session == trip.target, canOpenServices, boxes.contains(trip.origin.box) else { return }
        let previous = unlockedSessions[trip.origin.box.id]
        guard previous == nil || previous == trip.origin else { return }
        select(trip.origin.box)
        if previous == trip.origin, selected == trip.origin.box {
            trip.returning = true
            activityTrip = trip
        }
    }

    func activityDestination(for active: Session) -> DesktopNavigation? {
        guard session == active, !active.isExpired, let trip = activityTrip else { return nil }
        if trip.returning {
            activityTrip = nil
            guard active == trip.origin else { return nil }
            let destination = DesktopNavigation(.access(nil))
            destination.current.access.returningRequest = trip.link
            return destination
        }
        guard active == trip.target else { activityTrip = nil; return nil }
        var destination = DesktopNavigation(.activity)
        destination.current.activity = ActivityNavigation(scope: .request(trip.link), selection: trip.link.rowID)
        return destination
    }
}

enum ActivityScope: Hashable {
    case request(ApprovalActivity)
    case item(UUID, String)
    case grant(UUID, connection: UUID?)
    case connection(UUID)
    case sshSelection(UUID, item: UUID, connection: UUID?)

    var title: String {
        switch self {
        case .request(let link): link.source.rawValue + " · " + ApprovalReference.short(link.event)
        case .item(_, let title): title
        case .grant(let id, _): AccessTarget.grant(id).label
        case .connection(let id): AccessTarget.connection(id).label
        case .sshSelection(let id, _, _): L("SSH 选钥") + " · " + ApprovalReference.short(id)
        }
    }

    var backTitle: String {
        switch self {
        case .item: L("返回条目")
        case .sshSelection: L("返回活动记录")
        case .connection, .grant, .request: L("返回访问管理")
        }
    }

    func matches(_ row: ActivityRecord) -> Bool {
        switch self {
        case .request(let link): return row.id == link.rowID
        case .item(let id, _): return row.itemID == id
        case .grant(let id, let connection):
            guard case .access = row else { return false }
            return row.trace?.grantID == id && row.trace?.connectionID == connection
        case .connection(let id): return row.trace?.connectionID == id
        case .sshSelection: return row.selectionScope == self
        }
    }
}

enum ActivityRecord: Identifiable {
    case signature(SSHSigningEvent)
    case access(CLIAuditEvent)

    var itemID: UUID? {
        switch self {
        case .signature(let event): event.item
        case .access(let event): event.item
        }
    }

    var selectionScope: ActivityScope? {
        switch self {
        case .signature(let event):
            guard let id = event.trace?.sshSelectionID else { return nil }
            return .sshSelection(id, item: event.item, connection: event.trace?.connectionID)
        case .access(let event):
            let cliSelection = event.source == "zv" && event.result == .released
            let mcpSelection = event.source == "mcp_run" && (event.trace?.exitCode != nil || event.result == .unfinished)
            if cliSelection || mcpSelection, let key = event.trace?.sshItem {
                return .sshSelection(event.id, item: key, connection: event.trace?.connectionID)
            }
            guard event.result == .released, let item = event.item,
                  event.source == "zv_ssh" || event.source == "mcp_ssh" else { return nil }
            return .sshSelection(event.id, item: item, connection: event.trace?.connectionID)
        }
    }

    var source: ActivitySource {
        switch self {
        case .signature: .ssh
        case .access(let event): ActivitySource(access: event.source)
        }
    }

    var trace: AccessTrace? {
        switch self {
        case .signature(let event): event.trace
        case .access(let event): event.trace
        }
    }

    var decisionLabel: String {
        switch trace?.decision {
        case .approved: L("已批准")
        case .denied: L("已拒绝")
        case .sessionReuse: L("复用会话授权")
        case .ruleReuse: L("复用长期规则")
        case .scope: L("范围检查通过")
        case .revoked: L("已撤销")
        case .paused: L("已暂停")
        case nil: L("未记录")
        }
    }

    var decisionStep: (symbol: String, label: String, time: Date?) {
        switch trace?.decision {
        case .denied: (ActivityOutcome.denied.symbol, L("申请被拒，未放行"), trace?.decided)
        case nil: ("questionmark.circle", decisionLabel, nil)
        default: ("checkmark.shield", decisionLabel, trace?.decided)
        }
    }

    var showsExecutionResult: Bool {
        outcome != .unfinished && !(trace?.decision == .denied && outcome == .denied)
    }

    var eventID: UUID {
        switch self {
        case .signature(let event): event.id
        case .access(let event): event.id
        }
    }

    var rowDecision: String? {
        switch trace?.decision {
        case .sessionReuse, .ruleReuse: decisionLabel
        case .approved where outcome != .allowed: decisionLabel
        default: nil
        }
    }

    var spokenSummary: String {
        [source.rawValue, title, rowDecision, result].compactMap { $0 }.joined(separator: " · ")
    }

    var id: String { source.rawValue + "/" + eventID.uuidString }

    // Keep the log row in request order even if approval finishes much later.
    var logTime: Date { trace?.started ?? time }

    var time: Date {
        switch self {
        case .signature(let event): event.time
        case .access(let event): event.time
        }
    }

    var title: String {
        switch self {
        case .signature(let event): return event.purposeLabel
        case .access(let event):
            switch event.source {
            case "mcp_revoke", "zv_session_revoke": return L("撤销会话授权")
            case "zv_session_expired": return L("CLI 会话授权已到期")
            case "mcp_session_expired": return L("MCP 命令授权已到期")
            case "zv_revoke": return event.trace?.grantID == nil ? L("撤销本箱全部授权") : L("撤销长期规则")
            default: return event.pairAction ?? ActivitySource.operationTitle(event.source)
            }
        }
    }

    var context: String? {
        switch self {
        case .signature(let event): return event.process
        case .access(let event):
            switch event.source {
            case "mcp_pair", "mcp_revoke", "mcp_describe", "zv_describe": return event.cwd
            default: return (event.argv0 as NSString).lastPathComponent
            }
        }
    }

    var result: String {
        switch self {
        case .signature(let event): event.result.sshLabel
        case .access(let event):
            if event.source == "mcp_run", let code = event.trace?.exitCode {
                L("退出码 %@", String(code))
            } else if event.source == "mcp_run", event.result == .failed {
                L("命令未启动")
            } else if failedRuleRemoval { event.trace?.grantID == nil ? L("未能清除全部长期规则") : L("未能撤销长期规则") }
            else if event.blockedAfterAuthorization { L("复核未通过") }
            else { event.result.activityLabel }
        }
    }

    var failedRuleRemoval: Bool {
        guard case .access(let event) = self else { return false }
        return event.source == "zv_revoke" && event.result == .failed
    }

    var outcome: ActivityOutcome {
        switch self {
        case .signature(let event):
            switch event.result {
            case .unfinished: .unfinished
            case .signed: .allowed
            case .refused: .denied
            case .cancelled, .systemCancelled, .appCancelled: .cancelled
            case .timedOut: .timeout
            default: .failed
            }
        case .access(let event):
            switch event.result {
            case .unfinished: .unfinished
            case .revoked, .paused: .revoked
            case .expired: .expired
            case .released:
                if event.source == "mcp_run", let code = event.trace?.exitCode, code != 0 { .failed }
                else { .allowed }
            case .denied where event.blockedAfterAuthorization: .failed
            case .denied: .denied
            case .cancelled, .systemCancelled, .appCancelled: .cancelled
            case .timedOut: .timeout
            default: .failed
            }
        }
    }
}

struct ActivityLinks {
    var original: CLIAuditEvent?
    var grant: UUID?
    var connection: UUID?
    var relatedSSH: ActivityScope?
    var reviewAccess = false

    var primaryAccess: AccessTarget? {
        if let grant { return .grant(grant) }
        if reviewAccess { return .overview }
        return connection.map(AccessTarget.connection)
    }
}

// Keep the shortcut outside the replaceable detail. Its previous buttons can still
// receive key events after the table has already changed the selection.
struct ActivityAccessShortcut: View {
    let resolve: () -> AccessTarget?
    let manage: (AccessTarget) -> Void

    var body: some View {
        if resolve() != nil {
            Button(L("访问管理")) {
                if let target = resolve() { manage(target) }
            }
            .keyboardShortcut(.return, modifiers: .command)
            .frame(width: 0, height: 0).clipped().opacity(0).accessibilityHidden(true)
        }
    }
}

struct ActivitySnapshot {
    private(set) var boxID: UUID?
    private(set) var grantIssue: GrantReadIssue?
    private(set) var connectionFailed = false
    private struct GrantLink: Hashable {
        let id: UUID
        let connection: UUID?
    }
    private var grants = [GrantLink: Date]()
    private var connections = Set<UUID>()
    private(set) var nextExpiry: Date?

    func links(for row: ActivityRecord, at time: Date = .now) -> ActivityLinks {
        var links = ActivityLinks()
        // Failed bulk removal has no grant ID. Never infer that an old rule is still active.
        links.reviewAccess = row.failedRuleRemoval && (row.trace?.grantID == nil || grantIssue != nil)
        if let scope = row.selectionScope, records.contains(where: { $0.id != row.id && scope.matches($0) }) {
            links.relatedSSH = scope
        }
        if let id = row.trace?.connectionID, connections.contains(id) { links.connection = id }
        guard case .access(let event) = row, let trace = event.trace else { return links }
        guard let id = trace.grantID else { return links }
        if let end = grants[GrantLink(id: id, connection: trace.connectionID)], end > time,
           links.connection == trace.connectionID {
            links.grant = id
            links.reviewAccess = false
        }
        // Resolve against the whole retained log, independently of the visible filters.
        if id != event.id {
            for case .access(let candidate) in records where candidate.id == id {
                guard candidate.box == event.box, ActivityRecord.access(candidate).source == row.source,
                      candidate.trace?.connectionID == trace.connectionID,
                      candidate.trace?.grantID == id, candidate.trace?.decision == .approved else { continue }
                links.original = candidate
                break
            }
        }
        return links
    }

    let records: [ActivityRecord]
    let sshFailed: Bool
    let accessFailed: Bool
    private(set) var archived = Set<AuditSource>()
    private(set) var damage = [AuditSource: DamagedAudit]()

    private mutating func track<Event>(_ history: AuditHistory<Event>?, source: AuditSource) {
        switch history {
        case let .damaged(preview): damage[source] = preview
        case .available(_, true): archived.insert(source)
        default: break
        }
    }

    func visibleLogs(for source: ActivitySource?) -> [AuditSource] {
        guard let source else { return [.ssh, .access] }
        return source == .ssh ? [.ssh] : [.access]
    }

    private let sshFull: Bool
    private let accessFull: Bool

    // A failed read must never look like an empty log or retain stale rows.
    init(ssh: [SSHSigningEvent]?, access: [CLIAuditEvent]?) {
        sshFailed = ssh == nil
        accessFailed = access == nil
        sshFull = (ssh?.count ?? 0) >= VaultStore.sshAuditLimit
        accessFull = (access?.count ?? 0) >= VaultStore.cliAuditLimit
        let combined = (ssh ?? []).map(ActivityRecord.signature) + (access ?? []).map(ActivityRecord.access)
        var seen = Set<String>()
        records = combined.sorted {
            $0.logTime == $1.logTime ? $0.id < $1.id : $0.logTime > $1.logTime
        }.filter { seen.insert($0.id).inserted }
    }

    func filtered(source: ActivitySource?, outcome: ActivityOutcome?, scope: ActivityScope? = nil) -> [ActivityRecord] {
        if case .request(let link) = scope, link.box != boxID { return [] }
        return records.filter {
            (scope?.matches($0) ?? true) &&
            (source == nil || source == $0.source) &&
            (outcome == nil || outcome == $0.outcome)
        }
    }

    func readWarning(for source: ActivitySource?) -> String? {
        let ssh = sshFailed && (source == nil || source == .ssh)
        let access = accessFailed && source != .ssh
        if ssh && access { return L("无法读取活动记录") }
        if ssh { return L("暂时无法读取签名历史") }
        if access { return L("无法读取 CLI 与 MCP 活动") }
        return nil
    }

    // The two stores rotate independently. A filter never increases either history window.
    func retentionNotice(for source: ActivitySource?) -> String? {
        var lines = [String]()
        if sshFull && (source == nil || source == .ssh) {
            lines.append(L("SSH 仅保留最近 %d 条签名记录。", VaultStore.sshAuditLimit))
        }
        if accessFull && source != .ssh {
            lines.append(L("CLI 和 MCP 合计保留最近 %d 条记录。", VaultStore.cliAuditLimit))
        }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    mutating func updateLinks(_ state: AccessState) {
        grantIssue = state.grantIssue
        connectionFailed = state.connectionFailed
        nextExpiry = state.nextExpiry
        grants.removeAll()
        for grant in state.currentGrants {
            grants[GrantLink(id: grant.id, connection: grant.connectionID)] = grant.expires ?? .distantFuture
        }
        connections = Set(state.currentConnections.map(\.id))
    }

    static func read(_ store: VaultStore, session: Session,
                     readSSH: Bool = true, readAccess: Bool = true,
                     previousDamage: [AuditSource: DamagedAudit] = [:]) async -> ActivitySnapshot {
        let history = readSSH ? try? await store.sshSigningHistory(session) : nil
        let access = readAccess ? try? await store.cliAuditHistory(session) : nil
        var snapshot = ActivitySnapshot(ssh: history?.events, access: access?.events)
        snapshot.boxID = session.box.id
        snapshot.track(history, source: .ssh)
        snapshot.track(access, source: .access)
        if !readSSH { snapshot.damage[.ssh] = previousDamage[.ssh] }
        if !readAccess { snapshot.damage[.access] = previousDamage[.access] }
        if !Task.isCancelled {
            var state = AccessState()
            if snapshot.records.contains(where: { $0.trace?.grantID != nil }) {
                state.updateGrants(try? await store.grantSnapshot(session))
            }
            if snapshot.records.contains(where: { $0.trace?.connectionID != nil }) {
                state.mcp = try? await store.mcpStatus(session)
                state.connectionFailed = state.mcp == nil
            }
            snapshot.updateLinks(state)
        }
        guard !Task.isCancelled, !session.isExpired, await store.isCurrentSession(session) else {
            return ActivitySnapshot(ssh: nil, access: nil)
        }
        return snapshot
    }
}

struct ActivityWorkspace<Sidebar: View>: View {
    @ObservedObject var model: VaultWorkspace
    let session: Session
    let bottomMargin: CGFloat
    @Binding var state: ActivityNavigation
    @Binding var cleared: Bool
    private var scope: ActivityScope? { cleared ? nil : state.scope }

    let back: () -> Void
    let manage: (AccessTarget) -> Void
    let history: (ActivityScope) -> Void
    @ViewBuilder var sidebar: () -> Sidebar
    @State private var snapshot: ActivitySnapshot?
    @State private var repair: DamagedAudit?
    @State private var refresh = UUID()
    @State private var returningTo: ActivityRecord.ID?
    @FocusState private var listFocused: Bool

    var body: some View {
        let rows = snapshot?.filtered(source: state.source, outcome: state.outcome, scope: scope) ?? []
        NavigationSplitView {
            sidebar()
        } detail: {
            VStack(spacing: 0) {
                header(count: rows.count)
                Divider()
                if let snapshot {
                    if let message = snapshot.readWarning(for: state.source) {
                        warning(message)
                    }
                    if let issue = snapshot.grantIssue, rows.contains(where: { $0.trace?.grantID != nil }) {
                        warning(issue.message)
                    }
                    if snapshot.connectionFailed, rows.contains(where: { $0.trace?.connectionID != nil }) {
                        warning(L("无法更新 MCP 连接"))
                    }
                    ForEach(snapshot.visibleLogs(for: state.source), id: \.self) { log in
                        if let preview = snapshot.damage[log] {
                            Button(log == .ssh ? L("修复签名历史…") : L("修复 CLI 与 MCP 活动记录…")) {
                                repair = preview
                            }.padding(8)
                        } else if snapshot.archived.contains(log) {
                            Label(log == .ssh ? L("较早的签名历史已损坏，原始记录已单独保留。")
                                              : L("较早的 CLI 与 MCP 活动记录已损坏，原始记录已单独保留。"),
                                  systemImage: "clock.badge.exclamationmark")
                                .font(.callout).foregroundStyle(VaultPalette.warning).padding(12)
                        }
                    }
                    if rows.isEmpty {
                        empty(snapshot)
                    } else {
                        GeometryReader { viewport in
                            VSplitView {
                                activityList(rows).frame(minHeight: 128)
                                if state.showsTimeline, let row = rows.first(where: { $0.id == state.selection }) {
                                    ActivityDetail(row: row, links: snapshot.links(for: row), manage: { target in
                                        guard state.selection == row.id, let links = selectedLinks(),
                                              links.primaryAccess == target || links.connection.map(AccessTarget.connection) == target
                                        else { return }
                                        manage(target)
                                    }, history: scope == row.selectionScope ? nil : history, details: $state.details)
                                        .id(row.id)
                                        .contentMargins(.bottom, bottomMargin, for: .scrollContent)
                                        .frame(minHeight: min(288, viewport.size.height / 2))
                                }
                            }
                        }
                    }
                } else {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background(VaultPalette.library)
        }
        .navigationSplitViewStyle(.balanced)
        .background {
            ActivityAccessShortcut(resolve: { selectedLinks()?.primaryAccess }, manage: manage)
        }
        .sheet(item: $repair) { preview in
            AuditRepairSheet(model: model, session: session, preview: preview) {
                repair = nil
                refresh = UUID()
            }
        }
        .modifier(RefreshAccessOnExpiry(expiry: snapshot?.nextExpiry, refresh: $refresh))
        .onChange(of: scope) { selectFirst() }
        .onChange(of: state.source) { selectFirst() }
        .onChange(of: state.outcome) { selectFirst() }
        .task(id: refresh) {
            guard let store = model.store else {
                snapshot = ActivitySnapshot(ssh: nil, access: nil)
                return
            }
            // Back off only the damaged log. A manual refresh starts a fresh schedule.
            var retrySSH = ContinuousClock.now
            var retryAccess = retrySSH
            while model.session == session && !session.isExpired && !Task.isCancelled {
                let now = ContinuousClock.now
                let next = await ActivitySnapshot.read(store, session: session,
                    readSSH: now >= retrySSH, readAccess: now >= retryAccess, previousDamage: snapshot?.damage ?? [:])
                guard !Task.isCancelled, model.session == session, !session.isExpired, next.boxID == session.box.id else { return }
                let filtered = next.filtered(source: state.source, outcome: state.outcome, scope: scope)
                let initial = snapshot == nil
                let previous = state.selection
                state.reconcile(filtered, initial: initial)
                if initial, state.selection == previous { returningTo = previous }
                snapshot = next
                if next.sshFailed && now >= retrySSH { retrySSH = now + .seconds(30) }
                if next.accessFailed && now >= retryAccess { retryAccess = now + .seconds(30) }
                let wake = next.sshFailed && next.accessFailed ? min(retrySSH, retryAccess) : .now + .seconds(5)
                do { try await Task.sleep(until: wake, clock: .continuous) } catch { return }
            }
        }
    }

    private func selectedLinks() -> ActivityLinks? {
        guard model.session == session, !session.isExpired, state.showsTimeline,
              let id = state.selection, let snapshot, snapshot.boxID == session.box.id,
              let row = snapshot.filtered(source: state.source, outcome: state.outcome, scope: scope)
                .first(where: { $0.id == id }) else { return nil }
        return snapshot.links(for: row)
    }

    private func activityList(_ rows: [ActivityRecord]) -> some View {
        ScrollViewReader { proxy in
            GeometryReader { geometry in
                ActivityLogTable(rows: rows, selection: $state.selection, compact: geometry.size.width < 640)
            }
            .accessibilityIdentifier("activity.list")
            .focused($listFocused)
            .task {
                guard let id = returningTo else { return }
                returningTo = nil
                await Task.yield()
                guard !Task.isCancelled, state.selection == id, model.session == session else { return }
                proxy.scrollTo(id, anchor: .center)
                listFocused = true
            }
        }
    }

    private func clearFilters() {
        cleared = true
        state.resetLogFilters()
    }

    private func selectFirst() {
        state.selection = snapshot?.filtered(source: state.source, outcome: state.outcome, scope: scope).first?.id
    }

    private func header(count: Int) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if let origin = state.scope {
                HStack {
                    Button(action: back) {
                        Label(origin.backTitle, systemImage: "chevron.left")
                    }
                    .keyboardShortcut("[", modifiers: .command)
                    .accessibilityIdentifier("activity.back")
                    if !cleared {
                        Spacer()
                        Button(L("清除筛选")) { clearFilters() }
                            .accessibilityIdentifier("activity.clear")
                    }
                }
                if !cleared {
                    Text(verbatim: origin.title).lineLimit(1).truncationMode(.middle)
                        .font(.callout.weight(.medium)).help(origin.title)
                }
            }
            HStack {
                Text(L("活动记录")).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                Text(session.box.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                if snapshot != nil {
                    Text(count.formatted()).monospacedDigit().foregroundStyle(.secondary)
                }
                Spacer()
                Toggle(isOn: $state.showsTimeline) {
                    Label(L("时间线"), systemImage: "rectangle.bottomthird.inset.filled")
                }
                .toggleStyle(.button).labelsHidden().help(L("时间线"))
                .accessibilityIdentifier("activity.timeline")
                Button(L("刷新"), systemImage: "arrow.clockwise") { refresh = UUID() }
                    .keyboardShortcut("r", modifiers: .command)
                    .labelStyle(.iconOnly).buttonStyle(.borderless).help(L("刷新"))
            }
            HStack {
                Picker(L("来源"), selection: $state.source) {
                    Text(L("全部来源")).tag(ActivitySource?.none)
                    ForEach(ActivitySource.allCases, id: \.self) { item in
                        Text(item.rawValue).tag(Optional(item))
                    }
                }.accessibilityLabel(L("来源")).accessibilityIdentifier("activity.source")
                Picker(L("结果"), selection: $state.outcome) {
                    Text(L("全部结果")).tag(ActivityOutcome?.none)
                    ForEach(ActivityOutcome.allCases, id: \.self) { item in
                        Text(item.title).tag(Optional(item))
                    }
                }.accessibilityLabel(L("结果")).accessibilityIdentifier("activity.result")
            }.labelsHidden().pickerStyle(.menu)
            if let notice = snapshot?.retentionNotice(for: state.source) {
                Text(verbatim: notice)
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }.padding(14)
    }

    private func warning(_ text: String) -> some View {
        HStack {
            Label(text, systemImage: "exclamationmark.triangle").foregroundStyle(VaultPalette.warning)
            Spacer()
            Button(L("重试")) { refresh = UUID() }
        }.font(.callout).padding(12).background(VaultPalette.warning.opacity(0.08))
    }

    private func empty(_ snapshot: ActivitySnapshot) -> some View {
        let unavailable = snapshot.readWarning(for: state.source) != nil
        return ContentUnavailableView {
            if unavailable {
                Label(L("记录读取不完整"), systemImage: "exclamationmark.triangle")
            } else if scope != nil || state.hasLogFilters {
                Label(L("没有符合条件的记录"), systemImage: "line.3.horizontal.decrease.circle")
            } else {
                Label(L("暂无活动"), systemImage: "clock")
            }
        } description: {
            if !unavailable && scope != nil && !state.hasLogFilters {
                Text(L("这里只显示关联记录。清除筛选可查看本箱全部活动。"))
            } else if !unavailable && !state.hasLogFilters {
                Text(L("本机的 SSH 签名、CLI 和 MCP 活动会显示在这里。"))
            }
        } actions: {
            if state.hasLogFilters {
                Button(scope == nil ? L("清除筛选") : L("重置来源和结果")) { state.resetLogFilters() }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct ActivityLogTable: View {
    @Environment(\.locale) private var locale
    let rows: [ActivityRecord]
    @Binding var selection: ActivityRecord.ID?
    let compact: Bool

    var body: some View {
        Table(rows, selection: $selection) {
            TableColumn(L("时间")) { row in
                let sameDay = Calendar.current.isDateInToday(row.logTime)
                let stamp: Date.FormatStyle = sameDay ? .dateTime.hour().minute().second()
                    : .dateTime.month(.defaultDigits).day().hour().minute()
                Text(row.logTime, format: stamp.locale(locale))
                    .monospacedDigit().frame(maxWidth: .infinity, alignment: .trailing)
            }.width(compact ? 90 : 116)
            TableColumn(L("来源")) { row in
                Text(row.source.rawValue).fontWeight(.medium)
            }.width(compact ? 49 : 58)
            TableColumn(L("操作与对象")) { row in
                HStack(spacing: 6) {
                    Text(row.title).layoutPriority(1)
                    if let context = row.context, !context.isEmpty {
                        Text(verbatim: context).foregroundStyle(.secondary).truncationMode(.middle)
                    }
                }.lineLimit(1).help(row.spokenSummary)
            }.width(min: 78, ideal: 168, max: .infinity)
            TableColumn(L("结果")) { row in
                Label(row.result, systemImage: row.outcome.symbol)
                    .foregroundStyle(selection == row.id ? Color.primary : row.outcome.color)
                    .lineLimit(1).help(row.spokenSummary)
            }.width(compact ? 96 : 132)
            if !compact {
                TableColumn(L("记录编号")) { row in
                    ApprovalReference(id: row.eventID)
                }.width(92)
            }
        }
        .tableStyle(.inset(alternatesRowBackgrounds: true))
        .id(compact)
    }
}

struct ActivityDetail: View {
    @Environment(\.locale) private var locale
    let row: ActivityRecord
    var links = ActivityLinks()
    var manage: ((AccessTarget) -> Void)? = nil
    var history: ((ActivityScope) -> Void)? = nil
    var details: Binding<ActivityDisclosure> = .constant(ActivityDisclosure())

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    Text(row.source.rawValue).fontWeight(.medium).foregroundStyle(.secondary)
                    Text(row.title).font(.headline)
                    Spacer(minLength: 4)
                    ApprovalReference(id: row.eventID)
                }
                Label(row.result, systemImage: row.outcome.symbol)
                    .fontWeight(.medium).foregroundStyle(row.outcome.color)
                if let explanation {
                    Text(explanation).font(.callout).foregroundStyle(.secondary)
                }
                actions
                if row.outcome != .revoked && row.outcome != .expired && !row.failedRuleRemoval {
                    VStack(alignment: .leading, spacing: 0) {
                        milestone("tray.and.arrow.down", L("收到申请"), row.trace?.started)
                        let decision = row.decisionStep
                        milestone(decision.symbol, decision.label, decision.time)
                        if row.showsExecutionResult {
                            milestone(row.outcome.symbol, row.result, row.time)
                        }
                    }
                }
                context
                Divider()
                DisclosureGroup(L("技术详情"), isExpanded: details.technical) {
                    VStack(alignment: .leading, spacing: 0) {
                        technicalFields
                    }.textSelection(.enabled)
                }
                .accessibilityIdentifier("activity.details")
                if let id = row.trace?.grantID, id != row.eventID {
                    DisclosureGroup(L("原授权申请"), isExpanded: details.original) {
                        VStack(alignment: .leading, spacing: 6) {
                            field(L("原授权申请"), id.uuidString)
                            if let original = links.original {
                                milestone("tray.and.arrow.down", L("收到申请"), original.trace?.started)
                                let approval = ActivityRecord.access(original).decisionStep
                                milestone(approval.symbol, approval.label, approval.time)
                                accessFields(original)
                            } else {
                                Text(L("当前活动记录中没有原申请。")).font(.callout).foregroundStyle(.secondary)
                            }
                        }.textSelection(.enabled)
                    }
                }
            }
            .labeledContentStyle(VaultDetailFieldStyle())
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .background(VaultPalette.detail)
        .accessibilityIdentifier("activity.detail")
    }

    private var explanation: String? {
        if row.failedRuleRemoval && row.trace?.grantID == nil {
            return L("当时的会话授权和 MCP 连接已结束。请在访问管理中核对当前规则。")
        }
        switch row {
        case .signature(let event):
            guard event.result != .signed && event.result != .refused && event.result != .unfinished else { return nil }
            return event.result.sshFailureMessage
        case .access(let event): return event.resultExplanation
        }
    }

    @ViewBuilder private var context: some View {
        switch row {
        case .signature(let event):
            summary("terminal", L("调用进程"), event.process)
            summary("key", L("公钥指纹"), event.fingerprint)
        case .access(let event):
            if let pid = event.trace?.bridgePID {
                summary("point.3.connected.trianglepath.dotted", L("调用进程"), "zv mcp · PID " + String(pid))
            }
            if event.source != "mcp_pair", event.source != "mcp_revoke", !event.argv0.isEmpty {
                summary("terminal", L("命令"), event.argv0)
            }
            if !event.cwd.isEmpty { summary("folder", L("工作目录"), event.cwd) }
            if let mode = event.commandOutputMode { summary("terminal", L("输出模式"), mode) }
            if ["zv", "mcp_run"].contains(event.source), !event.variables.isEmpty {
                let scope = CLIDeliveryPresentation(event.variables).scopeLabels
                if !scope.isEmpty { Label(scope, systemImage: "tray").font(.callout) }
            }
            if let fingerprint = event.trace?.sshFingerprint {
                summary("key", L("公钥指纹"), fingerprint)
            }
        }
    }

    private func summary(_ symbol: String, _ label: String, _ value: String) -> some View {
        Label {
            Text(verbatim: value).lineLimit(1).truncationMode(.middle)
        } icon: {
            Image(systemName: symbol).foregroundStyle(.secondary)
        }
        .font(.callout).help(value)
        .accessibilityLabel(label).accessibilityValue(Text(verbatim: value))
    }

    @ViewBuilder private var actions: some View {
        if let history, let related = links.relatedSSH {
            Button(L("查看选钥与签名")) { history(related) }
                .keyboardShortcut(.return, modifiers: [.command, .shift])
                .accessibilityIdentifier("activity.sshSelection")
        }
        if let manage, links.reviewAccess {
            Button(L("核对当前权限")) { manage(.overview) }
                .accessibilityIdentifier("activity.reviewAccess")
        }
        if let manage, links.grant != nil || links.connection != nil {
            VaultBadgeFlow {
                if let id = links.grant {
                    Button(L("查看关联授权")) { manage(.grant(id)) }
                        .accessibilityIdentifier("activity.grant")
                }
                if let id = links.connection {
                    Button(L("查看关联连接")) { manage(.connection(id)) }
                        .accessibilityIdentifier("activity.connection")
                }
            }
        }
    }

    @ViewBuilder private var technicalFields: some View {
        switch row {
        case .signature(let event):
            field(L("调用进程"), event.process)
            field(L("密钥算法"), event.keyAlgorithm)
            #if os(macOS)
            field(L("签名策略"), event.enclavePolicy.map { "SEP · " + $0.localizedLabel } ?? L("软件密钥 · 本机验证"))
            #else
            field(L("签名策略"), event.enclavePolicy.map { "SEP · " + $0.localizedLabel } ?? L("软件密钥 · 生物识别"))
            #endif
            field(L("SSH 证书"), event.usedCertificate ? L("已使用") : L("未使用"))
            field(L("公钥指纹"), event.fingerprint)
            field(L("请求"), event.requestReference)
            if let id = event.trace?.sshSelectionID {
                field(L("选钥申请编号"), id.uuidString)
                if let pid = event.trace?.bridgePID { field(L("MCP 连接"), "zv mcp · PID \(pid)") }
            }
        case .access(let event):
            accessFields(event)
        }
        if let id = row.trace?.connectionID { field(L("连接标识"), id.uuidString) }
        field(L("记录编号"), row.eventID.uuidString)
    }

    @ViewBuilder
    private func accessFields(_ event: CLIAuditEvent) -> some View {
        if let pid = event.trace?.bridgePID { field(L("调用进程"), "zv mcp · PID \(pid)") }
        if let fingerprint = event.trace?.sshFingerprint { field(L("公钥指纹"), fingerprint) }
        if event.source == "mcp_pair" || event.source == "mcp_revoke" {
            field(L("工作目录"), event.cwd)
        } else if event.result != .revoked && event.result != .paused && !ActivityRecord.access(event).failedRuleRemoval {
            field(L("命令"), event.argv0)
            if let mode = event.commandOutputMode { field(L("输出模式"), mode) }
            if let redact = event.trace?.redact { CLIOutputMode(redact: redact) }
            if !event.variables.isEmpty {
                if ["zv", "mcp_run"].contains(event.source) {
                    CLIDeliveryDetails(scope: event.variables)
                } else {
                    field(L("变量名"), event.variables.joined(separator: ", "))
                }
            }
            field(L("工作目录"), event.cwd)
            if let id = event.trace?.directoryID { field(L("目录标识"), id) }
        }
        if let item = event.item { field(L("条目编号"), item.uuidString) }
        if let tier = event.tier {
            field(L("授权范围"), tier == .once ? L("仅本次") : tier == .session ? L("本次会话") : L("始终允许"))
        }
    }

    private func milestone(_ symbol: String, _ label: String, _ date: Date?) -> some View {
        HStack(spacing: 10) {
            Group {
                if let date {
                    let today = Calendar.current.isDateInToday(date)
                    Text(date, format: Date.FormatStyle(date: today ? .omitted : .numeric, time: .standard, locale: locale))
                } else {
                    Text(L("未记录"))
                }
            }
            .monospacedDigit().foregroundStyle(.secondary)
            .frame(width: Calendar.current.isDateInToday(row.time) ? 92 : 144, alignment: .trailing)
            Image(systemName: symbol)
                .frame(width: 18).foregroundStyle(.secondary)
                .background(VaultPalette.detail)
                .padding(.vertical, 5)
                .background { Rectangle().fill(.separator).frame(width: 1) }
                .accessibilityHidden(true)
            Text(label)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }

    private func field(_ title: String, _ value: String) -> some View {
        LabeledContent(title) { Text(verbatim: value.isEmpty ? L("未记录") : value) }
    }
}
#endif
