#if os(macOS)
import SwiftUI
import VaultCore

private struct AgentScopeView: View {
    let project: MCPProject
    var body: some View {
        if !project.services.isEmpty {
            LabeledContent(L("HTTP 服务"), value: project.services.joined(separator: " · "))
        }
        if !project.keys.isEmpty {
            LabeledContent(L("SSH 密钥"), value: project.keys.joined(separator: " · "))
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
        return request.http == nil ? L("允许使用 SSH 身份？") : L("允许 MCP 发送 HTTP 请求？")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(title, systemImage: pairing ? "link" : "checkmark.shield").font(.title3.bold())
                Spacer()
                ApprovalCountdown(deadline: deadline)
            }
            if let pid = request.bridgePID ?? request.connection?.pid {
                Text(verbatim: "zv mcp · PID \(pid)").font(.callout.monospaced())
            }
            Text(L("仅验证本机 zv 进程，无法验证上游模型。")).font(.callout).foregroundStyle(.secondary)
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
                        Text(verbatim: request.argv.debugDescription).font(.caption.monospaced())
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled).padding(12)
            }
            .frame(height: 174).background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
            if pairing {
                Text(L("配对后可查看以上能力。操作另行审批，最长 30 分钟，锁箱或断开即失效。"))
                if request.project?.services.isEmpty == false {
                    Toggle(L("允许回传脱敏 HTTP 响应"), isOn: $shareOutput)
                    Text(L("默认只返回状态。响应可能包含业务数据并被发送到模型服务商。"))
                        .foregroundStyle(shareOutput ? Color.orange : Color.secondary)
                }
            } else {
                Label(request.http != nil && request.connection?.returnsOutput == true
                      ? L("回传脱敏 HTTP 响应，可能包含业务数据") : L("仅回传状态"),
                      systemImage: "arrow.up.circle")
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

struct AgentSessionsView: View {
    let session: Session
    @ObservedObject var model: VaultWorkspace
    @State private var connections: [MCPPairing] = []
    @State private var paused = false
    @State private var failed = false
    @State private var busy = false

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label(L("MCP 连接"), systemImage: "link").font(.headline)
                    Spacer()
                    Button(paused ? L("恢复接入") : L("暂停全部")) { change(nil) }
                }
                Text(paused ? L("已暂停。恢复后须重新配对。") : L("暂停会撤销所有保险箱的 MCP 连接，重启应用后恢复接入。"))
                    .font(.caption).foregroundStyle(.secondary)
                if !connections.isEmpty {
                    Text(L("撤销会停止后续授权，无法撤回已发送的请求。")).font(.caption).foregroundStyle(.secondary)
                }
                if failed {
                    Label(L("无法更新 MCP 连接"), systemImage: "exclamationmark.circle").foregroundStyle(.orange)
                } else if connections.isEmpty && !paused {
                    Text(L("当前保险箱没有配对连接")).foregroundStyle(.secondary)
                }
                ForEach(connections) { pair in
                    Divider()
                    HStack {
                        Text(verbatim: "zv mcp · PID \(pair.pid)").monospaced()
                        Spacer()
                        Button(L("撤销")) { change(pair.id) }
                    }
                    Text(verbatim: pair.directory).textSelection(.enabled)
                    AgentScopeView(project: pair.project)
                    HStack {
                        Text(pair.returnsOutput ? L("允许回传脱敏 HTTP 响应") : L("仅回传状态"))
                        Spacer()
                        Text(L("到期"))
                        Text(pair.expires, style: .time)
                    }.font(.caption).foregroundStyle(.secondary)
                }
            }.padding(6).disabled(busy)
        }
        .task(id: session) {
            while !Task.isCancelled {
                await refresh()
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    private func refresh() async {
        guard let store = model.store else { return }
        let list = try? await store.activeMCPConnections(session)
        let stopped = await store.agentsPaused
        guard !Task.isCancelled, session == model.session else { return }
        connections = list ?? []
        paused = stopped
        if list == nil { failed = true }
    }

    private func change(_ id: UUID?) {
        guard let store = model.store, !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                if let id { try await store.revokeMCP(id, session: session) }
                else { try await store.setAgentsPaused(!paused, session: session) }
                if let prompt = model.cliPrompt, prompt.isMCP, id != nil || !paused {
                    if case .approve(let request) = prompt, id == nil || request.connection?.id == id {
                        model.answerCLI(prompt, .deny)
                    }
                }
                failed = false
            } catch { failed = true }
            await refresh()
        }
    }
}
#endif
