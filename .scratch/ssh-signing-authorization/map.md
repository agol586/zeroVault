# SSH 单次一步并行审批与 MCP 终端会话指引 · 任务地图

规格：[specs/ssh-signing-authorization/spec.md](../../specs/ssh-signing-authorization/spec.md) · ADR：[docs/adr/ssh-signing-authorization.md](../../docs/adr/ssh-signing-authorization.md) · 调研：[docs/research/ssh-connection-reuse-and-auth.md](../../docs/research/ssh-connection-reuse-and-auth.md)

## 依赖图

```mermaid
flowchart LR
    T1["01 · Core 唯一认证入口与并行签名生命周期"] --> T2["02 · macOS 中上方审批卡、6 门禁与设置开关"]
    T3["03 · CLI / MCP 纯英文终端 PTY 指引"]
    T2 --> T4["04 · 真机 LAContext 探针、全量回归与真机验收"]
    T3 --> T4
```

## 任务总览

| 编号 | 任务 | 状态 | 前置依赖 | 主要涉及模块 |
| --- | --- | --- | --- | --- |
| [01](issues/01-core-single-entry-parallel-signing.md) | Core 唯一认证入口、高风险/竞争标记与并行签名审计闭环 | `done` | — | `DeveloperService.swift`, `VaultStore.swift`, `Core/Tests` |
| [02](issues/02-macos-parallel-approval-panel-and-ui.md) | macOS 中上方审批卡、6 条硬门禁、单生命周期取消与设置界面 | `done` | 01 | `ApprovalInbox.swift`, `VaultWorkspace.swift`, `SSHAndDeveloperViews.swift`, `.strings`, `macOS/Tests` |
| [03](issues/03-cli-mcp-english-pty-guidance.md) | CLI / MCP 纯英文交互终端 PTY 单会话指引与边界约束 | `done` | — | `CLI/mcp.go`, `CLI/*_test.go` |
| [04](issues/04-lacontext-probe-and-device-acceptance.md) | 独立真机 `LAContext` 探针、全量回归、MCP 弹窗数 E2E 与真机走查 | `ready-for-human` | 02, 03 | 探针测试, `scripts/test.sh`, `scripts/check-audit.py` |

## 执行约定

1. **并行开发路径**：`01` 与 `03` 互不依赖可并行实施；`01` 完成后推进 `02`；最后在 `04` 执行全量回归、独立真机 `LAContext` 探针与 macOS 真机走查。
2. **零协议与零安全边界降级**：不改动 `cli.sock` 协议帧与 `RunRequest.protocolVersion`，不引入 `ControlMaster` / `ControlPath`，不预设跨请求免弹窗签名授权缓存，软件密钥保留 `DeviceEnvelope.unwrap`。
