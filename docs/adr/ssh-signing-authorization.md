# SSH 单次一步并行审批与 MCP 终端会话指引

## 状态

已确定采用**第一性原理收敛方案（只管单次签名授权、一步并行审批、MCP 交互场景指引终端 PTY、真机实测先行）**，待按任务单实施。详细规格见[规格文档](../../specs/ssh-signing-authorization/spec.md)，调研见[调研笔记](../research/ssh-connection-reuse-and-auth.md)，任务拆解见[任务依赖图](../../.scratch/ssh-signing-authorization/map.md)。

## 背景

ZeroVault 现行 SSH 签名在保险箱已解锁时仍需「审批卡点『允许本次』 → 系统 Touch ID / 登录密码框」**串行 2 步**，且审批卡居中展示会与系统验证弹窗位置冲突。审批卡承载调用进程、用途、主机、指纹等关键上下文，无法被简短的 Touch ID 弹窗替代。

此前先后评估过两类更重的方案：
1. **托管 OpenSSH `ControlMaster`（`zv _ssh-mux`）**：裸 `ControlPath` 仅靠 UID 保护无法隔离同用户调用方、`ControlMaster=no` 存在撤销后回退直连竞态、`ssh -O check` 无法证明远端存活、且 macOS App Sandbox 宿主无法可靠回收 `_ssh-mux` 崩溃遗留的孤儿 `ssh -MN`。
2. **预设「限时免弹窗签名授权缓存」**：若保留现有软件密钥 `DeviceEnvelope.unwrap` 与 SEP 硬件约束，系统是否允许以及能多长时间复用已评估的 `LAContext` 尚未在真机证实（Apple 的 `touchIDAuthenticationAllowableReuseDuration` 仅描述设备解锁复用）；在未证实前提下预先设计缓存会引入跨连接主机绑定、进程树会话追踪、上下文所有权交接与撤销竞态等大量耦合复杂度。

## 决定

### 1. 只管单次签名交付，不维护远端连接，不预设限时签名缓存

- ZeroVault **只负责决定是否交付当次 SSH 签名**，不托管、不复用、不断开外部进程已建立的远端 SSH TCP 连接。
- **100% 保持现有密码学与单次授权边界**：每次软件密钥签名仍经 `approveSensitiveUse` → `DeviceEnvelope.unwrap` 核验本箱 VEK；每次 SEP 密钥签名仍遵循该密钥自身的硬件访问约束；不引入任何跨请求免弹窗签名缓存，不修改 `cli.sock` 协议或 `RunRequest.protocolVersion`。

### 2. 单一生命周期、唯一认证入口的「一步并行审批」

- **防遮挡布局**：沿用 `ApprovalPanel`（必须保留 `controller.sizingOptions = []` 以避免 macOS 27 布局重入崩溃），通过 `signingPanel` 实测紧凑卡片尺寸。优先在屏幕顶部居中，放不下时尝试右侧、左侧和窄版卡片。为系统验证框预留屏幕中心区域，空间仍不足时回到手动审批。
- **唯一认证入口**：`VaultWorkspace` **绝不自行创建或评估第二份 `LAContext`**。唯一认证入口仍是真实 `SSH2_AGENTC_SIGN_REQUEST` 进入核心 `VaultStore.signSSH` → `withSensitiveContext`，创建**唯一一个 `LAContext`** 并贯穿身份验证与 `DeviceEnvelope.unwrap` / SEP 签名，确保只弹 **1 次**系统验证框。
- **6 条硬门禁**（全部满足才进入并行模式，任一不满足即回退现有手动点击「允许本次」流程）：
  1. 目标保险箱已解锁且会话未过期；
  2. 前台请求、用户从菜单栏 / 待审批浮窗主动点开，或本次限钥代理由有效 MCP 配对授权选钥；
  3. UI 无其他在途审批/表单（`sshSigningID == nil && cliPrompt == nil && !busy && panel == nil`），且核心目标箱无在途 `authentication[box.id]`；
  4. 签名用途可识别（`login` / `git` / `sshsig`，未知载荷强制手动）；
  5. 密钥非高风险（无 `production` / `high-risk` 标签，包括普通代理与限钥 `s-*.sock`）、无需首次生物识别登记（`!requiresBiometricSetup`），且本机验证当前可用；
  6. 设置项「审批卡自动拉起本机验证」已开启（默认开启）。
- **单一请求生命周期与准确审计**：
  - 请求从到达起共用**同一个 45 秒 `deadline`**，手动回退也只使用剩余时间。自动展示审批卡不刷新保险箱空闲时间。并行请求保留原队列名额。
  - 同箱认证在并行放行后出现时，原请求回到手动队列。核心检查同箱占用并登记上下文期间不挂起，手动签名也不得顶掉已有认证。
  - 目录异步复核期间仍可拒绝。复核后在同一主线程执行段检查首个终止原因并关闭审批卡，核心随后复查会话和期限再写入签名结果。
  - 并行期间 `ApprovalPanel` 保持展示 `SSHSigningCard`（不替换为 `SSHSigningStatus`），主操作位显示非交互「等待本机验证…」，保留「拒绝」（`Esc`）按钮。
  - 核心将 `LAContext` 关联到请求 `id`：点击「拒绝」/`Esc`、45 秒超时、锁箱、休眠、关闭该箱普通 SSH、停止代理或客户端断连时，立即针对该请求调用 `context.invalidate()` 收起系统弹窗。
  - 并行模式下 `trace.decide(.approved)` 在系统验证通过后写入；用户在并行期间主动点击「拒绝」/`Esc` 时明确记录 `trace.decide(.denied)` 与 `.refused`（不因底层取消误记为 `.cancelled`）。设置页 `ssh-add -T` 自测（`initiatedByVault == true`）保持原有免审批卡路径不变。

### 3. MCP 纯英文合规指引：交互工作流推荐终端 PTY 单会话

- 遵循 `zv` 命令行与 MCP 纯英文约定，在 `CLI/mcp.go` 的 `mcpInstructions` 与 `run` 工具说明中明确：
  - ZeroVault 只授权单次签名，不维护跨调用的 SSH 连接；MCP `run` 用于单次非交互命令。配对选择「允许一次」或「始终允许」，`prepareSSHScope` 仍为每次调用单独建立限钥代理。已授权的普通密钥可随命令参数变化自动选用，断开后删除保存的配对并结束所有关联租约。
  - **仅当用户主动选择交互式终端工作流**执行多步远端操作时，推荐在终端 PTY 中维持单个 `ssh` / `zv ssh` 交互会话以减少重复握手签名。
  - 严禁在 MCP 拒绝、取消、撤权或 `unknown` 结果后改走终端 PTY 重试或绕过；提醒不要自行配置 `ControlMaster` / `ControlPath`；明示外部终端 PTY 不受 MCP 项目范围与输出屏蔽约束，且锁箱不会断开已建立的远端会话。

### 4. 先做独立真机 `LAContext` 探针，再决定是否立项二期缓存

- 提供按环境变量显式触发的独立真机探针（不接入正式签名路径、不影响常规 CI 测试），实测同一已验证 `LAContext` 在 `DeviceEnvelope.unwrap` 与 SEP `.userPresence` 签名上的真实复用行为与 `invalidate()` 即时失效表现。是否需要二期限时签名缓存，待拿到真机实测数据并评估实际体验后再单独决策。

## 信任边界与后果

- **诚实承诺范围**：界面与文档严格表述为「锁箱或停止代理后，ZeroVault 将停止交付新的 SSH 签名；不会断开已建立的远端 SSH 会话」，不承诺阻止外部程序自行建立连接。
- **零安全边界降级**：不跳过软件密钥 `DeviceEnvelope.unwrap`，不放宽 `production`/`high-risk` 密钥、未知载荷或未经配对授权的后台请求的保护，不改变 MCP 逐命令隔离模型。

## 相关文档

- [SSH 单次一步并行审批与 MCP 终端会话指引规格](../../specs/ssh-signing-authorization/spec.md)
- [SSH 签名授权简化与会话复用方案调研](../research/ssh-connection-reuse-and-auth.md)
- [Pro 资产的存储与授权](pro-asset-storage.md)
- [MCP 命令执行与凭证交付](mcp-command-execution.md)
- [ZeroVault 架构与安全边界](../architecture.md)
