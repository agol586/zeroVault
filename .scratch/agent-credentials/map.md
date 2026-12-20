# macOS 开发任务索引

[产品方案](../../specs/agent-credentials/spec.md) · [路线图](../../docs/implementation-roadmap.md#当前重点) · [执行边界](../../docs/adr/mcp-command-execution.md)

**04–17 已完成。** 2026-12-20 复核 14 张任务单，44 条验收条件全部通过。01–03 是上一轮联调记录。任务单保留项目的 `ready-for-human` 分诊标签，完成情况见各单验收清单。

[17 的联合验收记录](issues/17-release.md#comments)覆盖签名版联调、真实休眠唤醒、三项 Secure Enclave 测试和用户确认的 Access 与 Activity 往返操作。另列的[发布检查](../../docs/implementation-roadmap.md#待验收)包括多台 Mac 联调和正式分发，不计入本轮 44 条。

- P0 覆盖本机核心流程和凭证交付安全。04–06 验证 Vault、SSH、CLI，07–09 验证独立执行、配对及工具切换，10–12 完成凭证交付、组合调用和中断恢复。
- P1 改善日常使用。13–14 可独立推进。15–16 分别处理授权复用和脱敏输出。
- 17 是 P0 发布验收，安排在最后。每个任务自身的失败路径随任务验证，不能留到联合验收才处理。
- 08–09 同批集成，目标版本不保留旧工具兼容层。HTTP 仅涉及退出 MCP 工具入口及保护已有受限凭证。移动端、VoiceOver、沙箱和厂商适配不在范围内。

| 顺序 | 优先级 | 交付 | 前置 |
| --- | --- | --- | --- |
| 04 | P0 | [从条目详情准备项目凭证](issues/04-vault.md) | 无 |
| 05 | P0 | [用指定密钥登录并完成 Git 签名](issues/05-ssh.md) | 无 |
| 06 | P0 | [验证 CLI 环境继承与同名覆盖](issues/06-cli-env.md) | 无 |
| 07 | P0 | [验证签名执行进程的交付边界](issues/07-runner.md) | 无 |
| 08 | P0 | [配对后列出项目凭证](issues/08-catalog.md) | 无 |
| 09 | P0 | [用 MCP run 选钥执行 SSH 和 Git](issues/09-mcp-ssh.md) | [08](issues/08-catalog.md) |
| 10 | P0 | [用 MCP run 一次性注入凭证](issues/10-mcp-env.md) | [06](issues/06-cli-env.md)、[07](issues/07-runner.md)、[09](issues/09-mcp-ssh.md) |
| 11 | P0 | [组合使用多个环境变量集和 SSH 密钥](issues/11-combined.md) | [10](issues/10-mcp-env.md) |
| 12 | P0 | [验证中断恢复与审计一致性](issues/12-recovery.md) | [11](issues/11-combined.md) |
| 13 | P1 | [用 Access 卡片处理申请和管理连接](issues/13-access.md) | 无 |
| 14 | P1 | [用 Activity 日志表格和时间线追溯结果](issues/14-activity.md) | 无 |
| 15 | P1 | [精确复用并撤销 MCP 会话授权](issues/15-reuse.md) | [10](issues/10-mcp-env.md)、[13](issues/13-access.md) |
| 16 | P1 | [由用户选择返回脱敏输出](issues/16-output.md) | [10](issues/10-mcp-env.md) |
| 17 | P0 | [完成 macOS 签名版联合验收](issues/17-release.md) | [04](issues/04-vault.md)、[05](issues/05-ssh.md)、[12](issues/12-recovery.md)、[14](issues/14-activity.md)、[15](issues/15-reuse.md)、[16](issues/16-output.md) |
