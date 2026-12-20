Status: ready-for-human
Blocked by: 01-ssh-core-and-signing.md

# 03 · CLI 体验优化（init / vars / completion）

规格：[specs/ssh-cli-github/spec.md · 模块三](../../../specs/ssh-cli-github/spec.md#模块三clizv体验优化)

## 目标

降低 `.zv.toml` 接入成本（支持交互式引导与独立校验），优化 `zv vars` 日常可读性，并补齐主流 Shell 自动补全。

## 修改范围

1. **`zv init`**
   - 新增 `CLI/init.go`，支持三种模式：
     - **TTY 交互引导**：无配置写入参数且 stdin/stdout 为 TTY 时，通过只读 `describe` 列出可用箱名、变量集、变量名、SSH 密钥，引导选择并预览后生成 `.zv.toml`。
     - **全参数非交互**：支持 `--vault`、`--set`、`--vars`、`--ssh-key`、`--github-host`、`--github-set`、`--github-token-var`、`--github-ssh-key`、`--force`、`--check`。
     - **独立校验（`zv init --check`）**：不改写文件，仅校验当前目录已有 `.zv.toml` 与宿主 `describe` 清单是否一致。
   - 默认拒绝覆盖已存在 `.zv.toml`，检查非符号链接并采用原子写入，绝不写入任何秘密值。
2. **`zv vars` 友好输出**
   - `CLI/main.go`：取消 `--names-only` 强制要求（保留为无害兼容标志）；默认输出分组对齐的终端可读视图，新增 `--json` 输出原 JSON 结构；继续保证绝不输出任何秘密值。
3. **`zv completion`**
   - 新增 `CLI/completion.go`：支持 `zv completion zsh|bash|fish`，输出纯静态补全脚本，覆盖全部子命令（`run`/`vars`/`ssh`/`doctor`/`init`/`gh`/`mcp`/`completion`）与常用选项。
4. **帮助文案同步**
   - 更新 `CLI/main.go` 的 `usage` 与 `printUsage`。

## 测试与验收

- 新增 `CLI/init_test.go`、`CLI/completion_test.go` 及更新 `CLI/main_test.go`：覆盖交互式引导（mock I/O + mock broker）、参数新建、独立 `--check`、防覆盖、防符号链接、`--force`、`zv vars` 文本/JSON 输出以及三种 Shell 补全脚本。

## Comments

2026-12-20 · 已核对交互预览、参数写入、防覆盖与符号链接、只读校验、名称输出与静态补全。向导先询问箱名或读取 ZV_VAULT，再查询该箱的名称清单，遵循当前宿主按箱授权的边界，不枚举其他保险箱。补齐 `zv init --check` 对 [mcp.credentials] 各组名称和 [map] 来源的核对，错误仅提示位置。修复前四项无效声明均被错误接受，修复后逐项拒绝且不改写文件。

使用 mock 宿主、临时目录和 mock 凭证，03、04 联合运行 `go test -race -count=1 -run '^Test(Init|Completion|Vars|GH|GitHub|DoctorGitHub)' .`，27 项通过。Bash、Zsh 真实执行补全，Fish 已检查脚本结构和选项，本机未安装 Fish，未运行其解释器。
