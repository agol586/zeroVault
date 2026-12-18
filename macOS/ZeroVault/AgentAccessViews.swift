#if os(macOS)
import SwiftUI
import VaultCore

private struct AgentScopeView: View {
    let project: MCPProject
    var compact = false

    var body: some View {
        scope(L("HTTP 服务"), symbol: "globe", items: project.services)
        if !compact && !project.services.isEmpty {
            Text(L("配对后，客户端可查看这些服务的地址和允许的请求规则。"))
                .font(.callout).foregroundStyle(.secondary)
        }
        scope(L("SSH 密钥"), symbol: "key", items: project.keys)
    }

    @ViewBuilder private func scope(_ title: String, symbol: String, items: [String]) -> some View {
        if !items.isEmpty {
            let names = items.joined(separator: " · ")
            if compact {
                Label(names, systemImage: symbol).lineLimit(1)
                    .accessibilityLabel(title).accessibilityValue(Text(verbatim: names))
            } else {
                LabeledContent(title, value: names)
            }
        }
    }
}

struct AgentApprovalView: View {
    let request: CLIApprovalRequest
    let deadline: ContinuousClock.Instant?
    let answer: (CLIApprovalDecision) -> Void
    @State private var shareOutput = false

    private var pairing: Bool { request.project != nil }
    private var title: String {
        if pairing { return L("配对本机 MCP 连接？") }
        return request.http == nil ? L("允许 MCP 选用 SSH 密钥？") : L("允许 MCP 发送 HTTP 请求？")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            let pid = request.bridgePID ?? request.connection?.pid
            ApprovalHeading(title: title, subtitle: pid.map { "zv mcp · PID " + String($0) } ?? "zv mcp",
                            symbol: pairing ? "link" : "checkmark.shield", deadline: deadline, recordID: request.id)
            Text(L("仅验证本机 zv 进程，无法验证上游模型。")).font(.callout).foregroundStyle(.secondary)
            if request.http != nil {
                Label(request.cwd, systemImage: "arrow.up.right.square")
                    .font(.headline.monospaced()).textSelection(.enabled)
                if let header = request.credentialHeader {
                    Text(L("ZeroVault 将凭证写入 %@ 请求头并发送给此服务。", header))
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    LabeledContent(L("保险箱"), value: request.box.name)
                    LabeledContent(L("工作目录"), value: request.connection?.directory ?? request.cwd)
                    if let project = request.project {
                        AgentScopeView(project: project)
                    } else if let http = request.http {
                        LabeledContent(L("服务"), value: request.set)
                        LabeledContent(L("HTTP 请求"), value: http)
                        LabeledContent(L("匹配规则"), value: request.variables.joined(separator: ", "))
                        if let preview = request.requestPreview {
                            Text(L("请求详情（注入凭证前）")).font(.headline)
                            Text(verbatim: preview).font(.caption.monospaced())
                        }
                    } else {
                        LabeledContent(L("SSH 密钥"), value: request.sshKey ?? "—")
                        Text(L("完整参数")).font(.headline)
                        Text(verbatim: request.requestPreview ?? "—").font(.caption.monospaced())
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled).padding(12)
            }
            .frame(height: 174).background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
            if pairing {
                Text(L("配对后可查看以上名称，操作需另行审批。配对最长 30 分钟，锁箱或断开即失效。"))
                if request.project?.services.isEmpty == false {
                    Toggle(L("向客户端返回脱敏后的 HTTP 响应"), isOn: $shareOutput)
                    Text(L("默认只返回状态。响应可能包含业务数据并被发送到模型服务商。"))
                        .foregroundStyle(shareOutput ? Color.orange : Color.secondary)
                }
            } else {
                if request.http != nil {
                    let output = request.connection?.returnsOutput == true
                    Label(output ? L("脱敏后的响应可能包含业务数据，并被发送给模型服务商。")
                                 : L("仅回传 HTTP 状态码，不回传响应头或正文。"),
                          systemImage: output ? "exclamationmark.triangle" : "arrow.down.circle")
                        .foregroundStyle(output ? VaultPalette.warning : VaultPalette.steel)
                } else {
                    Label(L("仅允许本次选钥。签名需单独审批，MCP 仅回传执行状态。"), systemImage: "signature")
                        .fixedSize(horizontal: false, vertical: true)
                }
                if request.highRisk { Label(L("高风险操作，仅限一次"), systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
                if request.repeatableRead { Text(L("重复授权仅限此读取请求，配对到期前最多 10 次。")) }
            }
            HStack {
                Button(L("拒绝")) { answer(.deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                if request.repeatableRead { Button(L("允许重复读取")) { answer(.session) } }
                Button(pairing ? L("配对") : L("允许一次")) {
                    answer(pairing ? (shareOutput ? .pairOutput : .pairStatus) : .once)
                }.buttonStyle(.borderedProminent)
            }
        }
    }
}

extension MCPConnectionInfo {
    var process: String { "zv mcp · PID \(pid)" }
    var displayName: String { process + " · " + ApprovalReference.short(id) }
    var responseScope: String { ResponseScope.label(returnsOutput) }

    var revocationSummary: String {
        [process, directory, AccessTarget.connection(id).label, responseScope].joined(separator: "\n")
    }
}

extension CLIPrompt {
    func affectedByMCPRevocation(connectionID: UUID?) -> Bool {
        guard isMCP else { return false }
        guard let connectionID else { return true }
        guard case .approve(let request) = self else { return false }
        return request.connection?.id == connectionID
    }
}

struct ResponseScope: View {
    let returnsOutput: Bool

    static func label(_ returnsOutput: Bool) -> String {
        returnsOutput ? L("允许回传脱敏 HTTP 响应") : L("仅回传状态")
    }

    var body: some View {
        Label(Self.label(returnsOutput), systemImage: returnsOutput ? "arrow.uturn.backward" : "checkmark.circle")
            .foregroundStyle(returnsOutput ? VaultPalette.warning : Color.secondary)
    }
}

struct AgentSessionsView: View {
    let session: Session
    @ObservedObject var model: VaultWorkspace
    let access: AccessState
    var connectionID: UUID? = nil
    let history: (ActivityScope) -> Void
    let onChange: () -> Void
    private enum Confirmation: Identifiable {
        case pause, revoke(MCPConnectionInfo)
        var id: String {
            if case .revoke(let pair) = self { return pair.id.uuidString }
            return "pause"
        }
    }
    @State private var confirmation: Confirmation?
    @State private var busy = false
    @State private var failure: String?

    var body: some View {
        let visible = access.currentConnections.filter { connectionID == nil || $0.id == connectionID }
        VaultDetailSection {
            HStack {
                Label(L("MCP 连接"), systemImage: "link").font(.headline).accessibilityAddTraits(.isHeader)
                if !visible.isEmpty { Text(visible.count.formatted()).foregroundStyle(.secondary) }
                Spacer()
                if connectionID == nil, let status = access.mcp {
                    if status.paused {
                        Button(L("恢复接入")) { change(nil, pause: false) }
                    } else {
                        Button(L("暂停所有保险箱的 MCP")) { confirmation = .pause }
                    }
                }
            }
            if access.mcp?.paused == true {
                Text(L("已暂停。恢复后须重新配对。")).foregroundStyle(.secondary)
            }
            if let failure {
                Label(failure, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(VaultPalette.warning)
            }
            if access.connectionFailed {
                Label(L("无法更新 MCP 连接"), systemImage: "exclamationmark.circle")
                    .foregroundStyle(VaultPalette.warning)
                Button(L("重试"), systemImage: "arrow.clockwise", action: onChange)
            } else if access.mcp == nil {
                ProgressView().controlSize(.small)
            } else if visible.isEmpty && access.mcp?.paused == false {
                Text(connectionID == nil ? L("当前保险箱没有配对连接") : L("连接已结束")).foregroundStyle(.secondary)
            }
            ForEach(visible) { pair in
                AccessCard(title: pair.displayName, source: .mcp, directory: pair.directory,
                           expires: pair.expires, connection: true,
                           history: { history(.connection(pair.id)) }) {
                    AgentScopeView(project: pair.project, compact: true)
                    ResponseScope(returnsOutput: pair.returnsOutput)
                } details: {
                    AgentScopeView(project: pair.project)
                    LabeledContent(L("连接标识"), value: pair.id.uuidString)
                } revoke: {
                    Button(L("撤销")) { confirmation = .revoke(pair) }
                        .accessibilityLabel(L("撤销 MCP 连接，进程号 %@", String(pair.pid)))
                        .accessibilityValue(Text(verbatim: pair.revocationSummary))
                }
            }
        }
        .disabled(busy)
        .alert(item: $confirmation) { action in
            let warning = L("撤销会停止后续授权，无法撤回已发送的请求。")
            let cancel = Alert.Button.cancel(Text(L("取消")))
            switch action {
            case .pause:
                return Alert(title: Text(L("暂停所有保险箱的 MCP")), message: Text(L("暂停会撤销所有保险箱的 MCP 连接，重启应用后恢复接入。") + "\n\n" + warning),
                             primaryButton: .destructive(Text(L("暂停 MCP"))) { change(nil) }, secondaryButton: cancel)
            case .revoke(let pair):
                return Alert(title: Text(L("撤销 MCP 连接？")),
                             message: Text(verbatim: pair.revocationSummary + "\n\n" + warning),
                             primaryButton: .destructive(Text(L("撤销"))) { change(pair.id) }, secondaryButton: cancel)
            }
        }
    }

    private func change(_ id: UUID?, pause: Bool = true) {
        guard let store = model.store, session == model.session, !busy, model.recordActivity() else { return }
        busy = true
        if pause, let prompt = model.cliPrompt, prompt.affectedByMCPRevocation(connectionID: id) {
            model.cancelCLI(prompt)
        }
        Task {
            defer { busy = false }
            do {
                if let id { try await store.revokeMCP(id, session: session) }
                else { try await store.setAgentsPaused(pause, session: session) }
                failure = nil
            } catch AccessRevocationError.auditFailed {
                failure = id == nil ? L("MCP 已暂停，部分连接未能写入活动记录。") : L("连接已结束，但未能写入活动记录。")
            } catch {
                failure = L("无法更新 MCP 连接")
            }
            if session == model.session { onChange() }
        }
    }
}
#endif
