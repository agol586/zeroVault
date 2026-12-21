#if os(macOS)
import SwiftUI
import VaultCore

private struct AgentScopeView: View {
    let project: MCPProject
    var compact = false

    var body: some View {
        scope(L("SSH 密钥"), symbol: "key", items: project.keys)
        let sets = project.credentials ?? [:]
        ForEach(sets.keys.sorted(), id: \.self) { name in
            scope(name, symbol: "tray", items: sets[name] ?? [])
        }
        if !compact {
            Text(project.clean == true ? L("仅基础环境") : L("执行的命令可读取启动环境中已有的凭证。可用 zv mcp --clean-env 精简环境。"))
                .font(.callout).foregroundStyle(.secondary)
        }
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
    @State private var output = false
    @State private var reuse = false
    private var execution: Bool { request.source == "mcp_run" }

    private var pairing: Bool { request.project != nil }
    private var title: String {
        if pairing { return L("配对本机 MCP 连接？") }
        return execution ? L("允许此命令使用%@？", request.set) : L("允许 MCP 选用 SSH 密钥？")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            let pid = request.bridgePID ?? request.connection?.pid
            ApprovalHeading(title: title, subtitle: pid.map { "zv mcp · PID " + String($0) } ?? "zv mcp",
                            symbol: pairing ? "link" : "checkmark.shield", deadline: deadline, recordID: request.id)
                .lineLimit(2)
            Text(L("仅验证本机 zv 进程，无法验证上游模型。")).font(.callout).foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    LabeledContent(L("保险箱"), value: request.box.name)
                    DisclosureGroup("UUID") { Text(request.box.id.uuidString).font(.callout.monospaced()) }
                    LabeledContent(L("工作目录"), value: request.cwd)
                    if let project = request.project {
                        AgentScopeView(project: project)
                    } else {
                        Text(L("完整参数")).font(.headline)
                        Text(verbatim: request.requestPreview ?? "—").font(.caption.monospaced())
                        Text(request.connection?.project.clean == true ? L("仅基础环境") : L("父进程环境"))
                        if execution {
                            ForEach(request.selectedSets.keys.sorted(), id: \.self) { set in
                                LabeledContent(set, value: (request.selectedSets[set] ?? []).joined(separator: ", "))
                            }
                            if !request.overriddenVariables.isEmpty {
                                LabeledContent(L("覆盖同名变量"), value: request.overriddenVariables.joined(separator: ", "))
                            }
                        }
                        if let key = request.sshKey { LabeledContent(L("SSH 密钥"), value: key) }
                        if let fingerprint = request.keyFingerprint {
                            Text(verbatim: fingerprint).font(.caption.monospaced())
                            if execution { Text(L("签名需单独审批。")) }
                        }
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled).padding(12)
            }
            .frame(height: pairing ? 174 : 222).background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
            if pairing {
                Text(L("配对后可查看以上名称，操作需另行审批。配对最长 30 分钟，锁箱或断开即失效。"))
            } else if execution {
                Label(request.interpreter ? L("解释器可执行脚本。它及其子进程可读取继承的环境变量和获批的保险箱变量。仅返回状态也不限制网络访问。") : L("此命令及其子进程可读取继承的环境变量和获批的保险箱变量。仅返回状态也不限制网络访问。"),
                      systemImage: "exclamationmark.triangle").foregroundStyle(VaultPalette.warning)
                Toggle(L("仅本次返回脱敏输出"), isOn: $output)
                    .onChange(of: output) { _, enabled in if enabled { reuse = false } }
                if output {
                    Text(L("输出可能进入模型上下文并发送给模型服务商。继承的凭证和变形后的秘密可能无法脱敏。"))
                        .foregroundStyle(VaultPalette.warning)
                } else if request.allowsSession {
                    Toggle(L("本次会话允许相同命令（最长 10 分钟）"), isOn: $reuse)
                    Text(L("仅返回退出状态。只在信任程序、工作目录和插件时复用。")).font(.callout)
                } else {
                    Text(L("仅返回退出状态")).font(.callout)
                }
            } else {
                Label(L("仅允许本次选钥。签名需单独审批，MCP 仅回传执行状态。"), systemImage: "signature")
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button(L("拒绝")) { answer(.deny) }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(pairing ? L("配对") : reuse ? L("允许相同命令") : L("允许一次")) {
                    answer(pairing ? .pairStatus : output ? .onceOutput : reuse ? .session : .once)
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
    var navigation = AccessNavigation()
    let access: AccessState
    let connectionID: UUID?
    let history: (ActivityScope) -> Void
    let refresh: () -> Void
    let revoke: (MCPConnectionInfo) -> Void

    var body: some View {
        let visible = access.currentConnections.filter { connectionID == nil || $0.id == connectionID }
        VaultDetailSection {
            HStack {
                Label(L("MCP 连接"), systemImage: "link").font(.headline).accessibilityAddTraits(.isHeader)
                if !visible.isEmpty { Text(visible.count.formatted()).foregroundStyle(.secondary) }
                Spacer()
            }
            if access.mcp?.paused == true {
                Text(L("已暂停。恢复后须重新配对。")).foregroundStyle(.secondary)
            }
            if access.connectionFailed {
                Label(L("无法更新 MCP 连接"), systemImage: "exclamationmark.circle")
                    .foregroundStyle(VaultPalette.warning)
                Button(L("重试"), systemImage: "arrow.clockwise", action: refresh)
            } else if access.mcp == nil {
                ProgressView().controlSize(.small)
            } else if visible.isEmpty && access.mcp?.paused == false {
                Text(connectionID == nil ? L("当前保险箱没有配对连接") : L("连接已结束")).foregroundStyle(.secondary)
            }
            ForEach(visible) { pair in
                AccessCard(navigation: navigation, scope: .connection(pair.id),
                           targeted: connectionID == pair.id, title: pair.displayName, source: .mcp, directory: pair.directory,
                           expires: pair.expires, connection: true,
                           history: { history(.connection(pair.id)) }) {
                    AgentScopeView(project: pair.project, compact: true)
                    ResponseScope(returnsOutput: pair.returnsOutput)
                } details: {
                    AgentScopeView(project: pair.project)
                    LabeledContent(L("连接标识"), value: pair.id.uuidString)
                    let related = access.currentGrants.filter { $0.connectionID == pair.id }
                    if access.grants == nil {
                        Text(L("关联授权数量未知"))
                    } else if related.isEmpty {
                        Text(L("已配对，暂无有效授权"))
                    } else {
                        ForEach(related) { grant in
                            LabeledContent(grant.title, value: ApprovalReference.short(grant.id))
                        }
                    }
                } revoke: {
                    Button(L("断开")) { revoke(pair) }
                        .keyboardShortcut(connectionID == pair.id ? KeyboardShortcut("r", modifiers: [.command, .option]) : nil)
                        .accessibilityLabel(L("断开 MCP 连接，进程号 %@", String(pair.pid)))
                        .accessibilityValue(Text(verbatim: pair.revocationSummary))
                }
            }
        }
    }
}
#endif
