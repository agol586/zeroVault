Status: done
Blocked by: None

# 03 · CLI / MCP 纯英文交互终端 PTY 单会话指引与边界约束

规格：[specs/ssh-signing-authorization/spec.md](../../../specs/ssh-signing-authorization/spec.md)（§1.1、§5.3、§6） · ADR：[docs/adr/ssh-signing-authorization.md](../../../docs/adr/ssh-signing-authorization.md) · 语言约定：[AGENTS.md](../../../AGENTS.md)

## 背景与目标

遵循「ZeroVault 只管签名、不维护远端连接」及「`zv` 命令行与 MCP 工具说明统一只使用英文」的规范，在 `CLI/mcp.go` 中向 Agent 清晰传达单次签名边界与交互式终端 PTY 单会话的最佳实践，同时堵住「MCP 拒绝后改走终端 PTY 绕过」与「私配 `ControlMaster`」两类误用。

## 改动范围

- `CLI/mcp.go`
  - 在 `mcpInstructions` 与 `run` 工具 `description` 中以纯英文补充以下 4 点语义：
    1. ZeroVault authorizes individual SSH signatures and does not maintain persistent cross-call SSH connections; each MCP `run` with `ssh_key` executes one non-interactive command subject to per-command key scope approval.
    2. Only when the user explicitly chooses an interactive terminal workflow for multi-step remote work, maintain a single interactive `ssh` or `zv ssh` session in the agent's own terminal (PTY) to avoid repeated handshake signatures.
    3. Never switch to a terminal PTY session to retry or bypass an MCP refusal, cancellation, revocation, or `unknown` result, and do not configure OpenSSH `ControlMaster` or `ControlPath`.
    4. Disclose that an external terminal PTY session runs outside MCP project scope and output withholding, and that locking ZeroVault or stopping the local agent only stops future signature delivery without disconnecting already-established remote SSH sessions.
- `CLI/mcp_request_test.go`（或新增 `CLI/mcp_instructions_test.go`）
  - 断言 `initialize` 返回的 `instructions` 与 `tools/list` 中 `run` 工具说明包含上述关键英文约束，并继续通过 `TestCLIProductionStringsAreEnglishOnly`。

## 验收条件

- [ ] `CLI/*.go` 全部非测试源码保持 0 中文字符，`TestCLIProductionStringsAreEnglishOnly` 通过。
- [ ] MCP `initialize` 的 `instructions` 与 `tools/list` 的 `run` 描述均明确包含：仅管单次签名、仅在用户主动选择交互终端工作流时使用终端 PTY 单会话、严禁在拒绝/取消/撤权/`unknown` 后绕道 PTY、严禁配置 `ControlMaster` / `ControlPath`、以及外部 PTY 的范围与锁箱不断连说明。
- [ ] `RunRequest.protocolVersion` 与 `cli.sock` 通信协议保持不变。
- [ ] `(cd CLI && go test -count=1 -timeout 20s ./...)` 全量通过。

## Comments

- 2026-12-25：新建独立 CLI/MCP 指引任务，可与 `01` 并行执行。
