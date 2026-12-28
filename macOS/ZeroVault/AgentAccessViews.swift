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

@MainActor @ViewBuilder
private func forEachFingerprint(_ keys: [String: String]) -> some View {
    ForEach(keys.keys.sorted(), id: \.self) { name in
        LabeledContent(name, value: keys[name] ?? "").font(.caption.monospaced())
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
            if let client = request.pairingClient {
                Text(verbatim: client).font(.callout).textSelection(.enabled)
                Text(L("已核验本机客户端签名，无法验证上游模型。")).font(.callout).foregroundStyle(.secondary)
            } else {
                Text(L("仅验证本机 zv 进程，无法验证上游模型。")).font(.callout).foregroundStyle(.secondary)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    LabeledContent(L("保险箱"), value: request.box.name)
                    VaultIDRow(id: request.box.id)
                    LabeledContent(L("工作目录"), value: request.cwd)
                    if let project = request.project {
                        AgentScopeView(project: project)
                        forEachFingerprint(request.pairingKeys)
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
                if !request.pairingKeys.isEmpty {
                    Text(L("允许一次仅限下一次选钥。始终允许后，本项目可用标有指纹的密钥运行不同的 SSH 或 Git 命令，无需逐条确认命令。每次签名仍需本机验证。"))
                } else {
                    Text(L("允许查看项目声明的名称。没有可自动选用的 SSH 密钥。"))
                }
                Text(request.pairingClient == nil
                     ? L("无法验证客户端签名，只能允许一次。")
                     : L("始终允许在重启后保留，直至在访问管理中断开。环境变量和高风险密钥另行审批。"))
                    .font(.callout).foregroundStyle(.secondary)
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
                if pairing {
                    Button(L("允许一次")) { answer(.once) }
                    Button(L("始终允许")) { answer(.always) }
                        .buttonStyle(.borderedProminent).disabled(!request.allowsAlways)
                } else {
                    Button(reuse ? L("允许相同命令") : L("允许一次")) {
                        answer(output ? .onceOutput : reuse ? .session : .once)
                    }.buttonStyle(.borderedProminent)
                }
            }
        }
    }
}

extension MCPConnectionInfo {
    var process: String {
        let name = client ?? "zv mcp"
        return offline ? name + " · " + L("离线") : name + " · PID " + String(pid)
    }
    var displayName: String { process + " · " + ApprovalReference.short(id) }

    var revocationSummary: String {
        [process, directory, AccessTarget.connection(id).label].joined(separator: "\n")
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
                Text(L("已暂停。恢复接入后可复用已保存的配对。")).foregroundStyle(.secondary)
            }
            if access.connectionFailed {
                Label(L("无法更新 MCP 连接"), systemImage: "exclamationmark.circle")
                    .foregroundStyle(VaultPalette.warning)
                Button(L("重试"), systemImage: "arrow.clockwise", action: refresh)
            } else if access.mcp == nil {
                ProgressView().controlSize(.small)
            } else if access.mcp?.savedPairingsUnavailable == true {
                Label(L("无法读取已保存的配对。这里只显示已核实的在线连接。"), systemImage: "exclamationmark.circle")
                    .foregroundStyle(VaultPalette.warning)
                Button(L("重试"), systemImage: "arrow.clockwise", action: refresh)
            } else if visible.isEmpty && access.mcp?.paused == false {
                Text(connectionID == nil ? L("当前保险箱没有配对连接") : L("连接已结束")).foregroundStyle(.secondary)
            }
            ForEach(visible) { pair in
                AccessCard(navigation: navigation, scope: .connection(pair.id),
                           targeted: connectionID == pair.id, title: pair.displayName, source: .mcp, directory: pair.directory,
                           expires: nil, connection: true,
                           history: { history(.connection(pair.id)) }) {
                    Text(pair.isSaved ? L("始终允许") : L("允许一次")).font(.callout.bold())
                    AgentScopeView(project: pair.project, compact: true)
                } details: {
                    AgentScopeView(project: pair.project)
                    forEachFingerprint(pair.fingerprints)
                    LabeledContent(L("连接标识"), value: pair.id.uuidString)
                    let related = access.currentGrants.filter { $0.connectionID == pair.id }
                    if access.grants == nil {
                        Text(L("关联授权数量未知"))
                    } else if related.isEmpty && !pair.offline {
                        Text(L("已配对，暂无有效授权"))
                    } else {
                        ForEach(related) { grant in
                            LabeledContent(grant.title, value: ApprovalReference.short(grant.id))
                        }
                    }
                } revoke: {
                    Button(L("断开")) { revoke(pair) }
                        .keyboardShortcut(connectionID == pair.id ? KeyboardShortcut("r", modifiers: [.command, .option]) : nil)
                        .accessibilityLabel(pair.offline ? L("断开") : L("断开 MCP 连接，进程号 %@", String(pair.pid)))
                        .accessibilityValue(Text(verbatim: pair.revocationSummary))
                }
            }
        }
    }
}
#endif
