# 02: `zv mcp` 薄服务、`.zv.toml`、内存管道与原生 SSH 注入（P2）

**What to build:** 在 Go `zv` 中交付面向 AI Agent 的原生集成能力：新增零明文仓库声明 `.zv.toml`、纯元数据查询 `zv vars --names-only`、文件型凭据内存管道 `--file-var`（`/dev/fd/N`，零磁盘落盘）与受控 SSH 代理注入 `--ssh-key`（复用 ZeroVault 原生 `SSH_AUTH_SOCK`，私钥不出库）；内置 `zv mcp`（`stdio` 传输），首批暴露 `list_capabilities` 与 `run_with_secrets`（强制 `argv` 数组、默认 `--redact`、Session 档授权绑定当前 MCP 进程生命周期），绝不提供返回明文的接口，覆盖 Claude Code / Cursor / Copilot 及 Git/SSH 场景。参考提案：`docs/proposals/04-ai-agent-secret-broker.md`。

**Blocked by:** 01: `zv run` 锁箱唤起、三档授权与安全加固（P1）

**Status:** ready-for-agent

- [ ] `.zv.toml` 与 `zv vars --names-only` 仅声明/返回变量名、服务名、SSH 密钥名与说明，任何路径不输出密钥明文
- [ ] `--file-var` 通过 `/dev/fd/N` 内存管道交付文件型凭据，执行前后磁盘无明文临时文件残留
- [ ] `--ssh-key` 注入 ZeroVault 原生 `SSH_AUTH_SOCK` 并限定暴露指定密钥，执行 `git push`/`ssh` 时走原生 SSH 弹窗与 Touch ID 签名，私钥（含硬件 Key）不出库
- [ ] `zv mcp` 仅暴露 `list_capabilities` 与 `run_with_secrets`（无 `get_secret`），审批弹窗清晰标识 MCP 来源、`argv` 与 `cwd`，Agent 退出时 MCP 进程终止且「本次会话」授权立即失效

## Comments
