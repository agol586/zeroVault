# SSH、CLI 与 GitHub 优化实现计划（v2）

规格：[specs/ssh-cli-github/spec.md](../../specs/ssh-cli-github/spec.md)

## 执行顺序与依赖

按「先修底层安全与签名断点 → 再补 GitHub SSH 多账号 UI 与 CLI 交互体验 → 最后交付统一 `[github]` + `zv gh` 闭环」的 4 个垂直切片顺序推进，每一步均可独立编译、测试并验收（已移除 `zv git-credential`，Git 统一走 SSH）：

```mermaid
flowchart LR
    T01["01 SSH 核心修复与增强"] --> T02["02 GitHub SSH 多账号与 Git 签名 UI"]
    T01 --> T03["03 CLI 体验优化"]
    T03 --> T04["04 统一 github 配置与 zv gh 包装"]
```

| 编号 | 任务 | 主要涉及模块 | 依赖 | 状态 |
| --- | --- | --- | --- | --- |
| [01](issues/01-ssh-core-and-signing.md) | SSH 核心修复与增强（`ssh-keygen`、审批密钥标题、`zv ssh`、统一 `gpg.ssh.program` 追加、Homebrew Git、`zv doctor`） | `Core/Sources/VaultCore`、`macOS/ZeroVault`、`CLI` | 无 | `ready-for-human` |
| [02](issues/02-github-ssh-and-git-signing-ui.md) | GitHub SSH 多账号、持久 `.pub` 导出与 Git Commit 签名 UI（含 `includeIf` 与 `allowed_signers`） | `macOS/ZeroVault`、`macOS/Resources` | `01` | `ready-for-human` |
| [03](issues/03-cli-ergonomics.md) | CLI 体验优化（`zv init` 交互引导/参数/`--check`、`zv vars` 友好输出与 `--json`、`zv completion`） | `CLI` | `01` | `ready-for-human` |
| [04](issues/04-github-cli-wrapper.md) | 统一 `.zv.toml [github]` 与 `zv gh` 受控包装（联动 SSH、TTY 感知脱敏、拦截吐明文、文档与审核同步） | `CLI`、`docs` | `03` | `ready-for-human` |

## 2026-12-20 本机复验

四项均完成本机开发与自动化验证。使用临时 mock 保险箱、凭证、项目及审批，未修改用户的 Git、SSH 或云端账号配置。

- `./scripts/test.sh` 通过。VaultCore Release 379 项中 376 项通过，3 项交互硬件测试本轮跳过，[上轮真机记录](../agent-credentials/issues/17-release.md#comments)已单独验证。macOS Debug 240 项全部通过。已运行受控 OpenSSH 和 Git、钱包内存检查、Go 测试与静态检查。
- 另跑 Go 全量竞态、带控制终端的 mock gh 子进程测试，以及签名 stdio 和 Codex 客户端联调，均通过。Bash、Zsh 已运行语法检查，Fish 未安装，仅检查生成文本。
- 验收不包含真实 GitHub 登录、系统保存面板和远端推送。保留需要人工操作的[发布检查](../../docs/implementation-roadmap.md#待验收)。

## 统一验证基线

- Go 单元与竞态测试：`(cd CLI && go test -race ./...)`
- Swift 核心测试：`swift test --package-path Core`
- 完整回归：`./scripts/test.sh`
- 文档同步：更新 `docs/developer-assets.md`、`docs/product-audit.md`（并运行 `python3 scripts/check-audit.py --write`）、中英文 `Localizable.strings`。
