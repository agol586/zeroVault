Status: ready-for-human

# 10 · 用 MCP `run` 一次性注入凭证

Priority: P0

Blocked by: [06](06-cli-env.md)、[07](07-runner.md)、[09](09-mcp-ssh.md)

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

允许 `run` 仅指定一个环境变量集。用户在 Mac 核对命令、变量名、覆盖关系和环境模式后批准一次。

## 验收条件

- [x] 真实运行两种本机测试程序，核对继承的是 `zv mcp` 的启动环境。`--clean-env`、同名覆盖与 CLI 一致。下一次调用不继承上一次注入值。
- [x] 启动前复核连接、目录、可执行文件和条目修订。审计失败或取消时不启动。仅返回退出状态，区分未启动、非零退出和结果未知。
- [x] CLI 授权不能用于 MCP。单次批准不能放行排队请求。断开或锁箱时清理进程组并丢弃迟到结果。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

签名版 scripts/test-signed-access.py 在外部项目真实执行 sh 和 awk，验证继承、覆盖、隐藏输出与 CLI 授权隔离。Go 竞态测试覆盖两种环境、非零退出、执行文件与配置变化。VaultCore Release 的 8 项 MCP 命令测试核对单次审批、审计失败、取消和迟到结果。使用 mock 凭证、项目、设备认证与审批决定，实际执行签名进程、stdio、SQLite 和子进程。
