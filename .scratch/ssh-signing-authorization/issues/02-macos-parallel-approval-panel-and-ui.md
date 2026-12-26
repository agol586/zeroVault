Status: done
Blocked by: 01

# 02 · macOS 中上方审批卡、6 条硬门禁、单生命周期取消与设置界面

规格：[specs/ssh-signing-authorization/spec.md](../../../specs/ssh-signing-authorization/spec.md)（§3.2、§3.3、§4、§5.2、§6） · ADR：[docs/adr/ssh-signing-authorization.md](../../../docs/adr/ssh-signing-authorization.md) · 界面基线：[docs/design.md](../../../docs/design.md)

## 背景与目标

在 macOS 端将审批卡上移至屏幕中上方安全区以避开中央系统 Touch ID / 登录密码弹窗，严格按 6 条硬门禁判定是否进入「一步并行审批」，保持单一请求生命周期展示完整 `SSHApprovalView`（绝不在 `VaultWorkspace` 创建第二份 `LAContext`，也绝不把审批卡替换成迷你 `SSHSigningStatus`），并在拒绝、超时、锁箱、休眠、单箱关普通 SSH、停止代理或断连时立即收起系统弹窗。

## 改动范围

- `macOS/ZeroVault/ApprovalInbox.swift`
  1. `ApprovalPanel` 新增 `positionUpperCenter()`：水平居中于当前屏幕 `visibleFrame`，垂直置于中上方安全区（底边不低于 `visibleFrame.midY + 72`，顶边留出菜单栏下边距并钳制在 `visibleFrame` 内）。
  2. **硬约束**：保留 `makeHostingController` 中的 `controller.sizingOptions = []`，严禁删除或改动，防止 macOS 27 `CoreAutoLayout` 重入崩溃。
- `macOS/ZeroVault/VaultWorkspace.swift`
  1. 新增设置开关存储（`UserDefaults` 键 `"SSHParallelAutoAuth"`，默认 `true`）。
  2. 抽离可单测的纯函数 `allowsParallelSSHAuth(...)` 校验 6 条硬门禁：
     - 目标箱已解锁且会话未过期；
     - 前台请求，或用户从待审批浮窗 / 菜单栏主动点开；
     - 无竞争 UI 或核心验证（`sshSigningID == nil && cliPrompt == nil && !busy && panel == nil && !request.hasCompetingAuthentication`）；
     - `request.purpose != nil`（`login` / `git` / `sshsig`）；
     - `!request.highRisk && !request.requiresBiometricSetup` 且本机验证当前可用；
     - `sshParallelAutoAuthEnabled == true`。
  3. 并行模式单一生命周期：
     - 现有 `finishSSHRequest` 放行即移除 waiter / 计时器 / 队列并换成 `SSHSigningStatus`，并行态不得复用。新增独立登记 `sshParallel[request.id]`（request、deadline、endReason、独立 45 秒计时器），放行时将请求移出 `sshRequests` / `approvalDeadlines`，改由 `sshParallel` 参与忙碌与排队判断。
     - 门禁全过时用 `positionUpperCenter()` 展示完整 `SSHApprovalView`（并行等待态，不替换为 `SSHSigningStatus`），立即向核心返回 `(session, parallel: true, deadline, endReason)`；「拒绝」/`Esc` 走 `sshParallel` 拒绝路径。
     - 点击审批卡「拒绝」（`Esc`）、45 秒超时、`lock` / `lockAll`、系统休眠、`cancelSSH(for: box)`（含 `setOrdinarySSH(false)`）、`stopSockets` 或客户端断连（任务 `onCancel`）时，记录对应 `endReason`，异步调用 `await store.invalidateSSHContext(id: request.id, for: request.box)`，关闭当前面板并在仍有排队项时恢复待审批浮窗。
     - `initiatedByVault == true`（设置页 `ssh-add -T` 签名自测）保持现有免审批卡直通逻辑不变。
- `macOS/ZeroVault/SSHAndDeveloperViews.swift` 与本地化（`zh-Hans.lproj/Localizable.strings`、`en.lproj/Localizable.strings`）
  1. `SSHApprovalView` 支持并行等待态：主操作位显示非交互状态提示「等待本机验证…」与进度指示，左侧保留「拒绝」（`Esc`）；门禁未通过时保留原有「允许本次」按钮；补充诚实边界说明（「锁箱或停止代理后不再交付新签名，不会断开已建立会话」）。
  2. SSH 设置页新增「审批卡自动拉起本机验证」开关与单次签名职责边界提示。
  3. 补齐中英文本地化键值并保持占位符一致。
- `macOS/Tests/WorkspaceTests/`
  - 新增 `SSHParallelApprovalTests.swift` 并更新/运行 `LocalizationTests`。

## 验收条件

- [ ] `ApprovalPanel.makeHostingController` 仍保持 `controller.sizingOptions = []`，`positionUpperCenter()` 计算坐标落在 `visibleFrame` 内且底边位于中央验证框上方。
- [ ] 6 条硬门禁逐项关闭（锁态、后台请求、有竞争审批或 `hasCompetingAuthentication`、`purpose == nil`、`highRisk == true`、`requiresBiometricSetup == true`、关闭设置开关）均回退手动模式或待审批浮窗，不自动进入并行验证。
- [ ] 并行等待期间 `SSHApprovalView` 持续保持展示，不被 `SSHSigningStatus` 替换。
- [ ] 并行等待期间触发「拒绝」、45 秒超时、`lock`、`lockAll`、`cancelSSH(for: box)` / `setOrdinarySSH(false)` 或请求任务取消，均会调用 `invalidateSSHContext(id:for:)` 并正确清理面板状态。
- [ ] `initiatedByVault == true`（`ssh-add -T`）自测路径不受影响。
- [ ] `LocalizationTests` 与 `WorkspaceTests` 全量通过。

## Comments

- 2026-12-25：新建单生命周期 macOS 并行审批任务，确保 `VaultWorkspace` 零独立 `LAContext` 创建。
