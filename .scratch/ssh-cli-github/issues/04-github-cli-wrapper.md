Status: ready-for-human
Blocked by: 03-cli-ergonomics.md

# 04 · 统一 `.zv.toml [github]` 与 `zv gh` 受控包装

规格：[specs/ssh-cli-github/spec.md · 模块四](../../../specs/ssh-cli-github/spec.md#模块四统一-zvtoml-github-与-zv-gh-受控包装)

## 目标

用统一的 `.zv.toml [github]` 声明段整合 GitHub 主机、Token 变量与 SSH 密钥，并提供对标 1Password Shell Plugins 的 `zv gh` 包装器，使 `gh` 无需 `~/.config/gh/hosts.yml` 明文 Token 即可按项目切换账号运行、联动 SSH 密钥、在非 TTY 场景强制脱敏、在人类 TTY 场景保留原生交互，并同步更新项目文档与审核页。

## 修改范围

1. **`.zv.toml` 增加统一 `[github]` 声明段**
   - `CLI/toml.go`：解析可选 `[github]` 表（`host`、`set`、`token_var`、`ssh_key`），严格校验小写 ASCII 域名、变量名、SSH 密钥白名单收窄一致性、拒绝未知键与重复键；纳入 `projectSnapshot` 参与 TOCTOU 复核。
2. **实现 `zv gh`**
   - 新增 `CLI/gh.go`：
     - 解析 `--vault`、`--set`、`--token-var`、`--host`、`--ssh-key`、`--no-ssh`、`--clean-env`、`--redact`，其余参数透传给 `gh`。
     - 凭据解析顺序：CLI 参数 → `.zv.toml [github]`（回退顶层 `vault` / `set` / 唯一 `ssh_key`）→ `ZV_VAULT` / `ZV_GITHUB_SET` / `ZV_GITHUB_TOKEN_VAR`。
     - 清理父环境中可能冲突的 `GH_TOKEN`/`GITHUB_TOKEN`/`GH_ENTERPRISE_TOKEN`/`GH_HOST`；通过 `delivery.renames` 将单一 `token_var` 映射为 `GH_TOKEN`（`github.com`）或 `GH_ENTERPRISE_TOKEN`（GHE），GHE 场景下同时设置非秘密变量 `GH_HOST=<host>`。
     - **SSH 联动**：解析到 `ssh_key` 且未传 `--no-ssh` 时，同步申请限钥代理并注入 `SSH_AUTH_SOCK`、`GIT_SSH_COMMAND`、`GIT_SSH_VARIANT=ssh` 及 `appendGitConfigEnv(..., "gpg.ssh.program", "/usr/bin/ssh-keygen")`，使 `gh repo clone` / `gh pr checkout` 复用同一项目 SSH 身份。
     - **TTY 感知脱敏**：`stdout` 或 `stderr` 任一非 TTY（Agent / 管道 / 脚本 / 重定向）时自动强制 `Redact = true` 且不可关闭；人类交互式 TTY 默认直通保留原生交互体验，支持显式 `--redact`。
     - **体验护栏**：拦截 `gh auth token` 与 `gh auth status -t/--show-token`（含前置标志与短选项合并变体），引导极少数需明文调试的场景改用 `zv run`。
     - 复用 `cfg.prepare`、`verifyExecutable` 与 `runChild` 执行与信号转发。
   - `CLI/main.go`：在 `dispatch` 中接入 `gh` 子命令。
3. **文档与审核页同步**
   - 更新 `docs/developer-assets.md`（补充 Git SSH 签名、`zv init`、`zv gh`、`zv completion`、持久 `.pub` 导出与多账号 `includeIf` 用法）与 `docs/product-audit.md` 测试链接（运行 `python3 scripts/check-audit.py --write`）。

## 测试与验收

- `CLI/project_test.go`：覆盖 `[github]`（`host`/`set`/`token_var`/`ssh_key`）合法配置、默认值、白名单收窄校验、非法字段与快照变更检测。
- 新增 `CLI/gh_test.go`：使用 mock `gh` 脚本与 mock broker 验证 `GH_TOKEN` 注入、GHE `GH_HOST`/`GH_ENTERPRISE_TOKEN` 注入、父环境冲突清理、联动 `ssh_key` 注入、非 TTY 强制脱敏（明文/Base64/URL/JSON 转义）、TTY 直通与 `--redact`、拦截 `gh auth token` 及 `gh auth status -t/--show-token`、TOCTOU 与退出码透传。
- 执行 `./scripts/test.sh` 全量回归并核对全部通过。

## Comments

2026-12-20 · 已核对 GitHub 项目解析、声明快照、单一 Token 注入、父环境冲突清理、SSH 联动和输出处理。修复向导和 `zv init --check` 未使用 ZV_GITHUB_SET 默认值的问题，三处共用变量集选择顺序。新增 TestInitCheckGitHubUsesWrapperSetFallback 核对可用和缺失两种情况。

与 03 联合运行的 Go 竞态检测 27 项通过。实际启动 mock gh 子进程，验证 GitHub 与企业主机环境、非终端输出脱敏、终端直通、敏感子命令拦截、超时、退出码和审批后复核。使用 mock 宿主和凭证，未登录真实 GitHub 账号。

`./scripts/test.sh`、Go 全量竞态、独立控制终端的 TestGHOutputDescriptors 和签名客户端联调均通过。详见[本机复验](../map.md#2026-12-20-本机复验)。
