Status: ready-for-human
Blocked by: 02, 03

# 04 · 独立真机 `LAContext` 探针、全量回归、MCP 弹窗数 E2E 与真机走查

规格：[specs/ssh-signing-authorization/spec.md](../../../specs/ssh-signing-authorization/spec.md)（§5.4、§7） · ADR：[docs/adr/ssh-signing-authorization.md](../../../docs/adr/ssh-signing-authorization.md)

## 背景与目标

1. 完成任务 `01`–`03` 合入后的全量自动化回归与同一 MCP 配对连续两次不同命令的端到端弹窗次数校验。
2. 提供按需触发（默认跳过、不影响 CI）的独立真机 `LAContext` 探针测试，实测当前 macOS 版本下同一已验证 `LAContext` 在 `DeviceEnvelope.unwrap` 与 SEP `.userPresence` 签名上的真实复用表现及 `invalidate()` 即时阻断能力。
3. 完成 macOS 真机交互走查，实数系统 Touch ID / 密码弹窗次数。

## 改动与执行范围

1. **独立真机 `LAContext` 探针（仅 `ZV_RUN_LACONTEXT_PROBE=1` 时执行）**：
   - 在 `Core/Tests/VaultCoreTests/` 新增默认 `XCTSkipUnless(ProcessInfo.processInfo.environment["ZV_RUN_LACONTEXT_PROBE"] == "1")` 的探针测试（使用临时测试目录与 mock 测试密钥/测试载荷，调用真实 macOS `LAContext`、Keychain `DeviceEnvelope` 与 Secure Enclave）：
     - **软件设备信封路径**：一次 `evaluatePolicy(.deviceOwnerAuthentication)` 后，用同一 `LAContext` 连续调用两次 `DeviceEnvelope.unwrap`，记录第二次是否零弹窗成功；调用 `context.invalidate()` 后验证第三次解封立即失败。
     - **SEP `.userPresence` 路径**：对临时 SEP 测试密钥用同一已验证 `LAContext` 连续签名两次，记录第二次是否零弹窗成功；调用 `context.invalidate()` 后验证第三次签名立即失败。
   - 在本任务 `## Comments` 中记录 macOS 版本号与两条路径的实测结果。
2. **全量自动化与端到端弹窗次数验证**：
   - 运行 `./scripts/test.sh` 与 `python3 -B scripts/check-audit.py`。
   - 端到端测试（使用 mock 远端或本地测试 sshd/mock 载荷，真实运行 `VaultStore` + `VaultWorkspace` + 限钥套接字流程）：同一 MCP 配对连续执行两次不同的带 `ssh_key` 命令，核验每条命令均触发 `1 次 MCP 命令审批 + 1 次 SSH 签名审批`（共 `(1 + 1) × 2`）。
3. **macOS 真机人工走查清单**：
   - [ ] **单次一步并行体验**：保险箱已解锁，前台终端执行 `ssh` 或 `git fetch` → 审批卡出现在屏幕中上方不被遮挡，**系统 Touch ID / 密码框仅弹出 1 次**，按一次指纹即完成签名，软件密钥确认执行了 `DeviceEnvelope.unwrap`。
   - [ ] **并行期间主动拒绝**：弹窗出现后不按指纹，点击中上方审批卡「拒绝」或按 `Esc` → 系统 Touch ID 框立即收起，`ssh` 返回失败，活动记录为「已拒绝」（非「已取消」）。
   - [ ] **超时与锁箱联动**：弹窗出现后静置满 45 秒，以及在弹窗期间按 `⌘L` 锁箱或关闭该箱普通 SSH → 系统 Touch ID 框与审批卡同步自动收起。
   - [ ] **高风险与门禁回退**：给密钥加上 `production` 标签或关闭「审批卡自动拉起本机验证」开关后发起请求 → 不自动弹系统框，审批卡显示手动「允许本次」按钮。
   - [x] **真机探针记录**：手动运行 `ZV_RUN_LACONTEXT_PROBE=1 swift test --package-path Core --filter LAContextProbe` 并将结论归档至下方 `## Comments`。

## Comments

- 2026-12-25：新建验收与真机探针任务；待 `02`、`03` 完成后执行真机走查并记录 `LAContext` 硬件实测数据。
- 2026-12-26 在 macOS 27.3.1（26C91，arm64）运行 `LAContextProbeTests.testDeviceOwnerPresence` 通过。真实设备所有者认证一次后设 `interactionNotAllowed = true`，在同一上下文创建临时 P-256 设备信封和 Secure Enclave `.userPresence` 密钥。使用 mock 数据连续两次解封，结果均与原值一致。连续签名两次，均通过验签。调用 `invalidate()` 后首次解封和签名均失败，分别耗时约 7.89 ms 和 7.13 ms。
- 本次只验证同一上下文内的连续操作。总耗时 231.517 秒包含等待用户验证的时间，不能据此推断跨请求复用时长。已存密钥的交互弹窗次数及 MCP 端到端流程仍待验收。另启用 `ZV_TEST_REAL_SEP_SSH=1` 回归，14 项通过，交互探针按预期跳过，含真实 P-384 硬件签名与 OpenSSH 验签。
