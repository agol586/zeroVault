Status: done
Blocked by: None

# 01 · Core 唯一认证入口、高风险/竞争标记与并行签名审计闭环

规格：[specs/ssh-signing-authorization/spec.md](../../../specs/ssh-signing-authorization/spec.md)（§2、§3.2、§5.1、§6） · ADR：[docs/adr/ssh-signing-authorization.md](../../../docs/adr/ssh-signing-authorization.md)

## 背景与目标

为单次一步并行审批提供核心层支撑，确保**唯一认证入口**始终是 `VaultStore.signSSH` → `withSensitiveContext`（不创建第二份 `LAContext`），在普通代理与限钥 `s-*.sock` 路径下都能准确识别高风险密钥与同箱竞争验证，并在并行拒绝、超时、锁箱时立即对请求关联的 `LAContext` 执行 `invalidate()` 且写入准确加密审计。

## 改动范围

- `Core/Sources/VaultCore/DeveloperService.swift`
  1. `SSHAgentIdentity` 新增 `public let highRisk: Bool`（默认 `false`）；`VaultStore.sshCandidates(_:includeComments:)` 无论 `includeComments` 真假均填充 `highRisk: entry.isHighRisk`；`SSHAgentIdentity.publicOnly` 将 `highRisk` 置为 `false`，保证锁态公钥投影不泄露标签派生属性。
  2. `SSHAgentRequest` 新增 `public internal(set) var highRisk = false` 与 `public internal(set) var hasCompetingAuthentication = false`（在 `VaultStore` actor 内读取 `authentication[box.id] != nil`）。
  3. 扩展 `agentReply` 的授权交接类型（如 `SSHApprovalAuthorization`，同时保留便捷返回 `Session` 的重载兼容既有测试），传入 `(session, parallel: Bool, deadline: ContinuousClock.Instant?, endReason: (@Sendable () -> SSHAgentRequest.End?)?)`：
     - `parallel == false`：保持现有行为，在 `authorize` 返回后记录 `trace.decide(.approved, at: now())`。
     - `parallel == true`：将 `deadline` 与 `request.id` 透传给 `signSSH` → `approveSensitiveUse` / `withSensitiveContext`；仅在系统验证与签名成功后才记录 `trace.decide(.approved, at: now())`；若捕获错误时 `endReason?() == .refused`，记录 `trace.decide(.denied, at: now())` 并以 `SSHAgentRequest.End.refused` 记入审计与重抛；若 `endReason?() == .timedOut` 或已到 `deadline`，以 `SSHAgentRequest.End.timedOut` 记入审计与重抛。
- `Core/Sources/VaultCore/VaultStore.swift`
  1. `approveSensitiveUse`、`authorize`、`withSensitiveContext` 增加默认为空的可选参数 `deadline: ContinuousClock.Instant? = nil` 与 `requestID: UUID? = nil`（既有调用方行为 100% 不变）。
  2. 传入 `deadline` 时按剩余时长设置定时器（若剩余时长 `<= .zero` 直接抛出 `SSHAgentRequest.End.timedOut`），超时后若 `deadline != nil` 抛出 `SSHAgentRequest.End.timedOut` 而非 `VaultError.locked`。
  3. 登记请求在途 `LAContext`，新增 `public func invalidateSSHContext(id: UUID, for box: Box)`，仅在目标箱与请求 `id` 匹配时精确调用 `context.invalidate()`，并在 `withSensitiveContext` 退出时自动清理登记。
- `Core/Tests/VaultCoreTests/`
  - 使用 mock 数据与受控 `DeviceUnlock` / `LAContext` 测试桩验证上述逻辑（明确标注哪些环节使用 mock、哪些核心密码学与审计写入真实运行）。

## 验收条件

- [ ] `sshCandidates` 在 `includeComments == false`（对应 `zv ssh` / `zv run --ssh-key` / MCP 限钥套接字）时仍保留 `highRisk == true`，且 `SSHAgentIdentity.publicOnly` 中 `highRisk == false`。
- [ ] 同箱存在在途 `authentication[box.id]` 时，`agentReply` 构造的 `SSHAgentRequest.hasCompetingAuthentication == true`。
- [ ] 并行模式下执行软件密钥与 SEP 密钥签名：每次请求仅创建 **1 个** `LAContext`、仅触发 **1 次** `deviceUnlock.authenticate`，且软件密钥真实执行 `DeviceEnvelope.unwrap`（收到同一 `LAContext`）。
- [ ] 并行验证等待期间触发 `endReason == .refused` + `invalidateSSHContext(id:for:)`：底层 `LAContext` 立即被 `invalidate()`，加密审计写入 `trace.decision == .denied` 与 `result == .refused`（不误记为 `.cancelled` / `.appCancelled`）。
- [ ] 共享 `deadline` 到期：底层 `LAContext` 立即被 `invalidate()`，加密审计写入 `result == .timedOut`（不误记为 `.locked`）。
- [ ] `swift test --package-path Core` 全量通过。

## Comments

- 2026-12-25：从第一性原理收敛后新建，移除未验证的跨请求限时签名缓存与 `session-bind` 状态机，聚焦唯一认证入口与单次并行闭环。
