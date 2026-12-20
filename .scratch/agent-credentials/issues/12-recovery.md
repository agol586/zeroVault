Status: ready-for-human

# 12 · 验证中断恢复与审计一致性

Priority: P0

Blocked by: [11](11-combined.md)

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

在审批、启动和返回结果各阶段中断 MCP 请求，重新连接后能从 Activity 查明结果，命令不会自动重跑。

## 验收条件

- [x] 真实运行签名进程和 stdio，用 mock 时序控制取消、锁箱、切箱、断开、宿主退出与重启。核对进程、授权、连接及代理清理。
- [x] 审计写入失败时不交付。已启动但无法核实结果时显示结果未知。保留原记录编号，错误和日志无 mock 秘密。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

执行进程清理已通过。签名应用的沙箱限制使宿主直接启动的进程无法读取外部项目，改用桥接进程启动执行进程。运行 `python3 -B scripts/test-signed-runner.py`，真实运行 Apple Development 签名的 Swift 测试应用、Go 桥接进程和同包 `zv _execute`。桥接进程仅传申请，测试宿主核验连接对端签名、进程和父进程，经专用 Unix 套接字交付一次性 mock 变量。分别执行撤销、断连和宿主退出，确认执行进程、命令及孙进程在 3 秒内退出。项目、申请、审批和时序使用 mock，未覆盖真实锁箱与保险箱审计。VaultCore Release 的 SignedCommandRunnerTests 另有 4 项通过，覆盖分帧、确认回执通道、过长及截断响应、背压中取消、断连和撤销。

签名版 stdio 实测取消后重试、锁箱后重新配对、重启和审计编号延续。Core 以 mock 时序驱动真实 VaultStore 与 SQLite，验证切箱、锁箱、换会话、断开后拒收迟到结果，审计写入失败不交付或不确认结果。使用 mock 凭证、认证和审批。
