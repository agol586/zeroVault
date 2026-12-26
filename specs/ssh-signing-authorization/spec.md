# SSH 单次一步并行审批与 MCP 终端会话指引规格

**状态**：已实现，待交互验收 · **相关决定**：[ADR: SSH 单次一步并行审批与 MCP 终端会话指引](../../docs/adr/ssh-signing-authorization.md) · **调研笔记**：[SSH 签名授权简化与会话复用方案调研](../../docs/research/ssh-connection-reuse-and-auth.md) · **任务追踪**：[任务依赖图](../../.scratch/ssh-signing-authorization/map.md)

## 一、目标与范围

### 1.1 解决的问题

1. **消除单次签名串行两步与弹窗遮挡**：已解锁状态下，审批卡需要展示完整安全上下文（调用进程、目标、指纹、风险），而系统 Touch ID / Mac 登录密码弹窗默认出现在屏幕中央。过去「先点审批卡『允许本次』 → 再按系统 Touch ID」需要 2 步。本方案将其合并为**防遮挡并行 1 步**：审批卡在顶部或侧边展示签名关键信息，系统验证框同时在中央弹出，看清后按一次指纹即完成本次签名。
2. **明确交互式多步远端操作的正确姿势**：ZeroVault 只负责签名授权、不托管 SSH 长连接。在 MCP 英文工具说明中明确指引：当用户主动选择交互式终端工作流时，在终端 PTY 中维持单个 `ssh` / `zv ssh` 会话即可自然复用同一条 SSH 连接、减少重复握手签名。

### 1.2 明确不做的事（Non-Goals）

- **不托管、不复用、不断开 SSH TCP 连接**：不引入 `zv _ssh-mux`，不使用 `ControlMaster` / `ControlPath`。
- **不预设跨请求免弹窗签名授权缓存**：每次签名均完整执行单次审批与设备绑定校验（软件密钥 `DeviceEnvelope.unwrap` / SEP 硬件签名）。本轮仅附带一个按需运行的独立真机 `LAContext` 探针收集硬件实测数据，不在业务代码中预埋限时授权状态机。
- **不修改本机协议帧**：保持 `cli.sock` 协议与 `RunRequest.protocolVersion` 不变，MCP `prepareSSHScope` 按配对决定选钥授权，每条命令仍使用独立限钥代理。

## 二、安全与职责边界

- **只承诺签名交付边界**：所有界面与文档统一表述为「锁箱或停止本机代理后，ZeroVault 将停止交付新的 SSH 签名；不会断开已建立的远端 SSH 会话」。
- **唯一认证入口**：`VaultWorkspace` **禁止自行创建或评估第二份 `LAContext`**。唯一认证入口为真实 `SSH2_AGENTC_SIGN_REQUEST` 进入核心 `VaultStore.signSSH` → `withSensitiveContext`，创建**唯一一个 `LAContext`** 并贯穿系统身份验证与 `DeviceEnvelope.unwrap`（软件密钥）或 `deviceUnlock.signSSH`（SEP 密钥），保证只弹 **1 次**系统框。
- **零安全降级**：
  - 软件 SSH 密钥每次签名仍必须通过 `DeviceEnvelope.unwrap` 验证本箱 VEK。
  - 带 `production` 或 `high-risk` 标签的密钥（无论经普通 `agent.sock` 还是经 `zv ssh` / `zv run --ssh-key` / MCP 的限钥 `s-*.sock`）、未知用途载荷（`purpose == nil`）、未经配对授权且用户尚未主动打开的后台请求、未解锁保险箱或存在竞争弹窗/验证时，**一律不自动拉起系统验证**，回退手动点击。
  - 锁态公钥投影（`SSHAgentIdentity.publicOnly`）继续抹除标签与标题等私有元数据（`highRisk = false`）。

## 三、架构与流程图

### 3.1 信任与进程边界

```mermaid
flowchart LR
    subgraph Sandbox["macOS App Sandbox · ZeroVault.app"]
        UI["SwiftUI<br/>顶部或侧边 SSHSigningCard + 接入设置"]
        Core["VaultStore<br/>唯一 withSensitiveContext + DeviceEnvelope / SEP + 加密审计"]
        Sock["DeveloperSockets<br/>agent.sock + 限钥 s-*.sock"]
        UI <--> Core
        Core <--> Sock
    end

    subgraph UserSpace["沙盒外本机进程（同 UID）"]
        Term["终端 / 桌面应用<br/>ssh / git / zv ssh / zv gh"]
        MCP["zv mcp<br/>单次非交互 run（按配对授权选钥）"]
        PTY["终端 PTY 单会话<br/>（仅用户主动选择交互工作流时）"]
        Term -->|"签名请求"| Sock
        MCP -->|"限钥签名请求"| Sock
        PTY -.->|"仅首次握手签名"| Sock
    end

    Remote["远端 sshd / Git 服务"]
    Term <-->|"原生 SSH"| Remote
    MCP <-->|"单次 SSH"| Remote
    PTY <-->|"自管单条交互连接"| Remote
```

### 3.2 单一生命周期的一步并行审批时序

```mermaid
sequenceDiagram
    participant Client as "调用方 (ssh / git / zv / MCP)"
    participant Sock as "DeveloperSockets"
    participant WS as "VaultWorkspace (@MainActor)"
    participant Core as "VaultStore (Actor)"
    participant Sys as "macOS Touch ID / 登录密码"

    Client->>Sock: "SSH2_AGENTC_SIGN_REQUEST (13)"
    Sock->>WS: "verifyPeer 后转交 sshReply（生成 45s deadline）"
    WS->>Core: "agentReply 解析用途、highRisk、hasCompetingAuthentication"
    Core->>WS: "记录 .unfinished，请求 authorize(request)"

    alt "6 条硬门禁全部通过（并行 1 步模式）"
        WS->>WS: "顶部或侧边弹出 SSHSigningCard（保持不关，显示『等待本机验证…』+『拒绝』）"
        WS-->>Core: "立即返回 (session, parallel, deadline, endReason)"
        Core->>Sys: "withSensitiveContext(deadline) 创建唯一 LAContext 发起验证"
        alt "用户在系统框完成 Touch ID / 密码验证"
            Sys-->>Core: "验证通过（同一 LAContext）"
            Core->>Core: "同一 LAContext 执行 DeviceEnvelope.unwrap / SEP 签名"
            Core->>Core: "记录 trace.decide(.approved) 与加密审计 .signed（fail-closed）"
            Core-->>WS: "返回签名"
            WS->>WS: "复核代次、deadline 与 sshDirectory 唯一性，关闭面板"
            WS-->>Sock: "返回签名字节"
            Sock-->>Client: "SSH2_AGENT_SIGN_RESPONSE (14)"
        else "用户在审批卡点『拒绝』/ Esc"
            WS->>Core: "标记 .refused 并调用 invalidateSSHContext(request.id)"
            Core->>Sys: "LAContext.invalidate() 立即收起系统框"
            Core->>Core: "记录 trace.decide(.denied) 与加密审计 .refused"
            Core-->>WS: "抛出 SSHAgentRequest.End.refused，关闭面板"
            Sock-->>Client: "SSH_AGENT_FAILURE (5)"
        else "45s deadline 到期 / 锁箱 / 休眠 / 关普通 SSH / 客户端断开"
            WS->>Core: "标记 .timedOut 或取消任务，调用 invalidateSSHContext(request.id)"
            Core->>Sys: "LAContext.invalidate() 立即收起系统框"
            Core->>Core: "记录 .timedOut 或 .cancelled"
            Sock-->>Client: "SSH_AGENT_FAILURE (5)"
        end
    else "任一门禁不满足（回退手动 2 步模式）"
        WS->>WS: "展示常规 SSHApprovalView（未解锁先解锁，已解锁等点『允许本次』；后台入浮窗）"
        WS-->>Core: "用户点击『允许本次』后返回 (session, manual)，沿用现有行为，不传 deadline 给核心"
        Core->>Core: "记录 trace.decide(.approved)，再进 withSensitiveContext(deadline) 验证签名"
    end
```

### 3.3 一步并行审批 6 条硬门禁

```mermaid
flowchart TD
    Start["收到真实 SSH2_AGENTC_SIGN_REQUEST"] --> G1{"1. 目标箱已解锁且会话未过期？"}
    G1 -->|否| Manual["常规审批卡（手动解锁 / 确认）"]
    G1 -->|是| G2{"2. 前台、主动点开或配对已授权选钥？"}
    G2 -->|否| Inbox["仅入待审批浮窗 / 菜单栏，不抢焦点、不弹系统框"]
    G2 -->|是| G3{"3. 无竞争审批或验证？<br/>(sshSigningID/cliPrompt/panel 为空 && !busy<br/>&& !request.hasCompetingAuthentication)"}
    G3 -->|否| Inbox
    G3 -->|是| G4{"4. 签名用途可识别？<br/>(login / git / sshsig)"}
    G4 -->|否| Manual
    G4 -->|是| G5{"5. !highRisk && !requiresBiometricSetup<br/>&& 本机验证当前可用？"}
    G5 -->|否| Manual
    G5 -->|是| G6{"6. 设置已开启『审批卡自动拉起本机验证』？"}
    G6 -->|否| Manual
    G6 -->|是| Parallel["审批卡居中偏上持续展示 + 核心唯一 LAContext 并行验证<br/>（1 步完成本次签名）"]
```

## 四、界面交互设计

### 4.1 紧凑签名卡和系统验证框

- 标题展示签名用途、登录用户和已知主机，右上角为倒计时。双列展示发起应用、进程、保险箱和密钥。公钥指纹完整显示。
- 「详情」展示选钥来源（如有）、请求编号和远端会话说明。等待本机验证期间保留「拒绝」和 Esc。
- 仅已解锁的本机审批使用密钥标题。限定选钥的 SSH 套接字仍隐藏注释，锁箱后的公钥缓存不保留标题。
- 门禁未通过或卡片无法安全放置时使用完整的手动审批界面。

### 4.2 「接入设置 → SSH」新增开关

在 [SSHAndDeveloperViews.swift](../../macOS/ZeroVault/SSHAndDeveloperViews.swift) 的 SSH 设置页增加精简配置项：
- **审批卡自动拉起本机验证**（Switch，`UserDefaults` 键 `"SSHParallelAutoAuth"`，默认 `true`）
  - 说明：「保险箱已解锁、用途明确且密钥风险较低时，前台请求或你主动打开的待审批请求会自动启动本机验证。审批卡显示在屏幕顶部或侧边。」
- **边界提示**：「ZeroVault 只负责是否交付单次 SSH 签名，不托管远端连接；锁箱或停止代理不会断开已建立的远端 SSH 会话。」

## 五、模块改动细则

### 5.1 `VaultCore`（`DeveloperService.swift` + `VaultStore.swift`）

1. **`SSHAgentIdentity` 高风险标记与锁态脱敏**：
   - `SSHAgentIdentity` 新增 `public let highRisk: Bool`（默认 `false`）。
   - `VaultStore.sshCandidates(_:includeComments:)` 无论 `includeComments` 真假（同时覆盖普通 `agent.sock` 与限钥 `s-*.sock`），均填入 `highRisk: entry.isHighRisk`。
   - `SSHAgentIdentity.publicOnly` 将 `highRisk` 置为 `false`，确保锁态投影不保留标签派生信息。
2. **`SSHAgentRequest` 扩展字段**：
   - `public internal(set) var highRisk = false`（取自 `target.highRisk`）。
   - `public internal(set) var hasCompetingAuthentication = false`（构造请求时读取同箱认证状态。并行放行返回后再检查一次，出现竞争时按原编号、原截止时间回到手动队列。创建上下文前在同一 actor 执行段检查并登记，若仍有竞争则停止签名，保留原认证）。
3. **单一认证入口、共享 `deadline` 与按请求取消 `LAContext`**：
   - `SSHApprovalAuthorization`（或扩展 `authorize` 返回值）携带 `(session: Session, parallel: Bool, deadline: ContinuousClock.Instant?, endReason: (@Sendable () -> Error?)?)`。
   - `withSensitiveContext`（及 `approveSensitiveUse` / `authorize`）支持传入可选 `deadline: ContinuousClock.Instant? = nil` 和 `requestID: UUID? = nil`：
     - 未传 `deadline` 的既有调用方（查看助记词、查看私钥、生成 SEP 密钥、导出备份）保持默认 45 秒行为不变。
     - 传入 `deadline` 时，若当前时间已到达 `deadline` 直接抛出 `SSHAgentRequest.End.timedOut`；否则按剩余时长设置定时器触发 `context.invalidate()`。
     - 传入 `requestID` 时登记 `(box.id, requestID) -> Weak/Direct LAContext`，提供 `public func invalidateSSHContext(id: UUID, for box: Box)` 精确对该请求的 `LAContext` 调用 `invalidate()`（不误伤其他箱）。
4. **准确审计归类**：
   - `manual` / `selfTest` 模式：保持在 `authorize` 返回后记录 `trace.decide(.approved, at: now())`。
   - `parallel` 模式：在 `signSSH` 的系统验证与签名成功后才记录 `trace.decide(.approved, at: now())`。若 `signSSH` 抛出错误：
     - 若 `endReason?() == .refused`：记录 `trace.decide(.denied, at: now())` 与 `.refused`，并对外抛出 `SSHAgentRequest.End.refused`（不因底层取消误记为 `.cancelled` / `.appCancelled`）。
     - 若 `endReason?() == .timedOut` 或已过 `deadline`：记录 `.timedOut` 并对外抛出 `SSHAgentRequest.End.timedOut`（不误记为 `.locked`）。
     - 用户在系统 Touch ID 弹窗点「取消」或发生锁箱/断连：保持现有 `.cancelled` / `.systemCancelled` 等分类不变。

### 5.2 `macOS`（`ApprovalInbox.swift` + `VaultWorkspace.swift` + `SSHAndDeveloperViews.swift`）

1. **`ApprovalPanel.signingPanel`**：
   - **严禁移除** `makeHostingController` 中的 `controller.sizingOptions = []`。
   - 按实测窗口尺寸从 520pt 和 360pt 两种宽度依次选择。可见区域四边预留 12pt，屏幕中心上下左右各预留 180pt 给系统验证框。优先顶部居中，再检查右侧、左侧。
2. **`allowsParallelSSHAuth` 纯函数与单一并行生命周期**：
   - 抽离纯函数 `allowsParallelSSHAuth(...)` 逐项校验 6 条硬门禁，便于独立单测。
   - 6 门禁通过时：
     - 前台展示、用户主动打开和配对已授权的选钥共用门禁。只有核心在限钥范围内标记的 `pairingApproved` 可替代前台条件。请求到达时处于锁态的箱只提供脱敏密钥信息，之后即使已解锁也保持手动审批。自动展示不刷新空闲时间。
     - 并行放行仅移除 `sshWaiters`，保留原 `sshRequests` 队列名额、计时器和截止时间，计入全局四条及同进程两条的限制。`sshParallel` 记录请求和首个终止原因，拒绝、取消、超时互不覆盖。手动、并行和自测均使用请求到达时确定的 45 秒截止时间。
     - 以 `signingPanel` 展示 `SSHSigningCard`，设置 `sshPresentedID = request.id`、`sshSigningID = request.id`，**不替换为 `SSHSigningStatus`**；「拒绝」按钮与 `Esc` 在并行态走 `sshParallel` 的拒绝路径，而非 `finishSSHRequest`（此时 waiter 已不存在）。
     - 核心写入 `.signed` 前通过 `beforeDelivery` 复核目录、代次、会话和截止时间。异步目录复核期间仍可拒绝，复核返回后在同一主线程执行段检查终止原因并关闭审批卡。拒绝或超时直接关闭，不展示失败卡。核心复查会话、终止原因与截止时间后记录签名结果，工作区返回前仍检查撤销状态。
     - 立即放行 `authorize` 进入核心唯一 `withSensitiveContext(deadline: deadline, requestID: request.id)`。
     - 签名完成、拒绝、超时、锁箱（`lock` / `lockAll`）、休眠、单箱取消（`cancelSSH(for: box)` / `setOrdinarySSH(false)`）、停止代理（`stopSockets`）或客户端断连时，统一调用清理路径：若仍在途则记录对应 `endReason` 并调用 `Task { await store.invalidateSSHContext(id: request.id, for: request.box) }`，关闭面板并在队列非空时恢复待审批浮窗。
   - `initiatedByVault == true`（设置页 `ssh-add -T` 签名自测）保持现有直通逻辑不变。

### 5.3 `CLI/mcp.go`（纯英文指引与边界）

遵循 `AGENTS.md` 与 `CLI/english_only_test.go` 纯英文约束，在 [CLI/mcp.go](../../CLI/mcp.go) 的 `mcpInstructions` 与 `run` 工具说明中补充：
- ZeroVault authorizes individual SSH signatures and does not maintain persistent cross-call SSH connections; each MCP `run` with `ssh_key` executes one non-interactive command with a separate key scope. Pairing may authorize selection once or until disconnected.
- Only when the user explicitly chooses an interactive terminal workflow for multi-step remote operations, maintain a single interactive `ssh` or `zv ssh` session in the agent's own terminal (PTY) to avoid repeated handshake signatures.
- Never use a terminal PTY session to retry or bypass an MCP refusal, cancellation, revocation, or `unknown` result, and do not configure `ControlMaster` or `ControlPath`.
- Note that an external terminal PTY session runs outside MCP project scope and output withholding, and locking ZeroVault or stopping the agent only stops future signature delivery without disconnecting already-established remote SSH sessions.

**同一 MCP 配对执行两次不同命令（均带 `ssh_key`）的准确弹窗次数**：
- 仅使用普通 SSH 密钥，假设每条命令实际产生一次可识别的签名且其他门禁满足。「始终允许」只在首次配对确认一次，此后两条不同命令各触发一次本机验证。命令不要求签名时不会触发验证。
- 「允许一次」只覆盖下一次选钥，第二条命令重新请求选钥。环境变量及高风险密钥另行审批。
- 持久授权写入本机加密规则，绑定客户端签名身份、保险箱、目录、项目声明、密钥条目和修订。每次重连复查，授权不计时。锁箱、暂停、退出结束实时租约。断开删除配对及关联租约，离线也能撤销。

### 5.4 独立真机 `LAContext` 探针（不接入正式业务路径）

新增默认跳过、仅在设置环境变量 `ZV_RUN_LACONTEXT_PROBE=1` 时运行的独立真机探针测试：
1. 调用一次真实 `LAContext.evaluatePolicy(.deviceOwnerAuthentication)` 后，连续两次将该 `LAContext` 传入临时测试箱的 `DeviceEnvelope.unwrap`，记录第二次是否免弹窗成功，随后调用 `context.invalidate()` 并验证第三次解封立即失败。
2. 对临时 SEP `.userPresence` 密钥用同一已验证 `LAContext` 连续签名两次，记录第二次是否免弹窗成功，随后调用 `context.invalidate()` 并验证第三次签名立即失败。
3. 将 macOS 版本与实测结论记录到验收报告，作为后续是否需要单独设计二期缓存的客观依据。

### 5.5 明确不覆盖的边界

- 签名字节在 `sshReply` 最后一次同步复核之后交给套接字写出的极短窗口内发生的锁箱，不保证拦截：单次签名已完成，承诺范围仅为「锁箱后不再开始或交付新的签名」。
- 本方案不改变同一 UID 下其他进程直接连接 `agent.sock` 的既有校验（`verifyPeer`）。

## 六、逻辑闭环核对表

| # | 核对项 | 闭环方式 |
| --- | --- | --- |
| 1 | 会不会弹两次系统 Touch ID / 密码框？ | 不会。`VaultWorkspace` 不创建 `LAContext`，唯一入口是核心 `withSensitiveContext`，同一 `LAContext` 完成验证与 `DeviceEnvelope.unwrap` / SEP 签名。 |
| 2 | 并行期间审批卡会不会消失或被小状态卡顶掉？ | 不会。并行态保持展示 `SSHSigningCard` 直至本次签名结束，且置于屏幕顶部或侧边避开中央系统弹窗。 |
| 3 | 并行期间点审批卡「拒绝」/`Esc` 会记成什么？ | 记录请求级 `.refused` 原因并立即 `invalidateSSHContext`，系统框立刻收起，加密审计准确写入 `trace.decide(.denied)` 与 `.refused`。 |
| 4 | 45 秒超时会不会变成 45s + 45s？超时后系统框会残留吗？ | 不会。请求到达时的同一 `deadline` 传入 `withSensitiveContext`，到期立即 `context.invalidate()` 收起系统框并记为 `.timedOut`。 |
| 5 | 软件密钥安全边界有无降级？高风险密钥在 `zv ssh` / MCP 限钥路径会不会误触发自动验证？ | 零降级。软件密钥仍执行 `DeviceEnvelope.unwrap`；`sshCandidates` 无条件填充 `entry.isHighRisk`（锁态 `publicOnly` 清零），普通与限钥路径的高风险密钥均回退手动。 |
| 6 | 同箱正在查看私钥/助记词或解锁时收到 SSH 请求会顶掉原有 `LAContext` 吗？ | 不会。门禁 3 检查 `request.hasCompetingAuthentication`（核心 `authentication[box.id] != nil`），有竞争时进入待审批浮窗排队。 |
| 7 | 单箱关闭普通 SSH（`setOrdinarySSH(false)`）、锁箱或休眠能否中止在途并行验证？ | 能。`cancelSSH(for: box)`、`lock`、`lockAll` 与休眠清理路径均覆盖在途 `sshParallelActiveID` 并立即调用 `invalidateSSHContext`。 |
| 8 | MCP 说明是否纯英文且防止拒绝后绕道 PTY？ | 是。由 `TestCLIProductionStringsAreEnglishOnly` 强制纯英文，并明确限定仅用户主动选择交互终端工作流时使用 PTY、严禁在拒绝/取消/撤权/`unknown` 后绕道重试。 |

## 七、验证与验收计划

1. **自动化单元测试（mock 数据与受控 `LAContext`）**：
   - `VaultCoreTests`：`sshCandidates` 在 `includeComments == false`（限钥路径）下正确保留 `highRisk` 且 `publicOnly` 清零；`hasCompetingAuthentication` 检测正确；并行模式 `withSensitiveContext` 仅创建 1 个 `LAContext`、仅调用 1 次 `authenticate` 且将同一 `LAContext` 传入 `DeviceEnvelope.unwrap`；并行拒绝准确记为 `.refused` + `.denied`；共享 `deadline` 到期准确记为 `.timedOut` 并触发 `invalidate()`。
   - `WorkspaceTests`：6 条门禁逐项关闭均回退手动；并行态保持 `SSHSigningCard` 不被替换为 `SSHSigningStatus`；`cancelSSH(for: box)` / `setOrdinarySSH(false)` / 锁箱 / 客户端断连均取消在途并行请求并触发 `invalidateSSHContext`；`initiatedByVault`（`ssh-add -T`）自测不受影响；`LocalizationTests` 中英文键与占位符一致。
   - `CLI` Go 测试：`TestCLIProductionStringsAreEnglishOnly` 与 `mcp` 描述断言通过（含 PTY 适用前提、禁止拒绝后绕道、禁止 `ControlMaster`/`ControlPath`）。
2. **集成与端到端验证**：
   - `./scripts/test.sh` 全量通过，`python3 -B scripts/check-audit.py` 通过。
   - 同一 MCP 配对执行两次不同 `ssh_key` 命令，验证「始终允许」下每次实际签名只需一次本机验证，命令参数变化无需重新选钥。
3. **macOS 真机走查**：
   - 已解锁终端执行 `ssh` / `git fetch`：审批卡位于屏幕顶部或侧边不被遮挡，**系统 Touch ID / 密码框仅弹出 1 次**，按指纹 1 步完成，软件密钥 `DeviceEnvelope.unwrap` 正常执行。
   - 并行弹窗期间点击审批卡「拒绝」或按 `Esc`：系统 Touch ID 框立即消失，活动记录显示「已拒绝」。
   - 等待 45 秒不操作或按 `⌘L` 锁箱：系统 Touch ID 框与审批卡同步自动收起。
   - `production` 标签密钥与未知用途请求：不自动弹系统框，显示手动「允许本次」按钮。
   - 手动运行 `ZV_RUN_LACONTEXT_PROBE=1` 真机探针，记录当前 macOS 版本下的 `LAContext` 复用实测结果。
