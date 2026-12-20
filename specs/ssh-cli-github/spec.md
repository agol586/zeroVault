# ZeroVault · SSH、CLI 与 GitHub 开发者工作流优化（v2）

Status: ready-for-review

[实现与验证记录](../../.scratch/ssh-cli-github/map.md) · MCP 采用[统一调用入口](../agent-credentials/spec.md#统一调用入口)，选钥时向 `run` 传入 `ssh_key`。

macOS Alpha 规格 · [项目章程](../../docs/constitution.md) · [架构与安全边界](../../docs/architecture.md) · [竞品对照](../../docs/product-comparison.md) · [Secretive 调研](../../docs/research/secretive-ssh-agent.md)

## 实施前的背景与目标

ZeroVault 已经建立了高安全基线的本机 SSH Agent、受控 `zv` CLI 与 MCP 授权分层，但在开发者高频使用的 **SSH、CLI 与 GitHub** 闭环上，与 1Password（SSH Agent / `op` CLI / Shell Plugins）、Secretive 4.x、Bitwarden 及 Doppler/Infisical 相比仍存在明显断点：

1. **Git SSH 提交签名未打通**：`SSHRequestPurpose` 已解析 `SSHSIG` 的 `git` 命名空间，但 `DeveloperSockets.verifyPeer` 仅放行 `com.apple.ssh` 与 `com.apple.ssh-add`，拒绝了 Git 实际调用的 `/usr/bin/ssh-keygen`（`com.apple.ssh-keygen`）。此外，装有 Homebrew `openssh` 的机器上 Git 默认调用非 Apple 签名的 `ssh-keygen`，需要统一收口到 `/usr/bin/ssh-keygen`。
2. **SSH 审批上下文、多账号与共存体验不足**：`SSHApprovalView` 仅显示 `SHA256:...` 指纹，缺少用户命名的密钥条目标题；`zv ssh` 忽略 `.zv.toml` 已声明的唯一 `ssh_key`；原 MCP 选钥工具只接受 `/usr/bin/git`，不兼容常见的 Homebrew Git；`SSHPublicKeyFiles` 私有 `.pub` 文件会在切箱/停代理时清理，直接写入 `~/.ssh/config` 容易失效；`zv doctor` 未覆盖 Bitwarden/系统 `ssh-agent`、`.zv.toml` 摘要、Git 签名配置与 GitHub SSH 检查。
3. **CLI 接入与日常交互摩擦高**：缺少 `zv init`（尤其是能直接读取当前保险箱能力列表的交互引导与 `--check` 校验）；`zv vars` 强制要求 `--names-only` 且仅输出 JSON；缺少 Shell 自动补全。
4. **GitHub 凭据与多账号工作流缺少一等支持**：没有面向 `github.com`（含多账号别名与 `includeIf`）的 SSH / Commit Signing 一键配置与 `allowed_signers` 导出；也没有对标 1Password Shell Plugins 的 `zv gh` 受控包装来免除 `~/.config/gh/hosts.yml` 明文 Token，并与项目 SSH 身份联动。

本规格确立清晰的职责边界：
- **Git 传输与提交签名全部走 SSH**（私钥不出 VaultCore，走 Secure Enclave / Touch ID 与逐次审批）；
- **GitHub API / PR / Issue / Actions 全部走 `zv gh`**（统一 `.zv.toml [github]`，按项目切换账号并可联动 SSH 密钥）；
- **不在本次范围内**：HTTP 代理（`http_request`）与 Git HTTPS 凭据助手（`zv git-credential`——不新增明文输出到 stdout 的 HTTPS PAT 通道，避免与 `zv run` 授权面交叉）。

## 核心原则与设计取舍

沿用 ZeroVault 核心产品原则：**一次授权，有限复用，逐次审计，随时撤销。**

| 决策项 | 结论 | 理由与竞品对照 |
| --- | --- | --- |
| SSH 签名审批策略 | **保持逐次审批**，补齐密钥标题、用途和 `ssh-keygen` 支持 | 不引入 Secretive/1Password 式的跨请求限时免批窗口，守住「一次签名一次确认」基线，同时大幅降低识别成本 |
| Git 传输与凭据策略 | **Git 全部走 SSH；暂不做 `zv git-credential`** | 充分发挥 ZeroVault 硬件/SEP SSH 优势，避免在 stdout 暴露明文 PAT 及与 `zv run` 目录级授权串用 |
| CLI 输出脱敏策略 | **`zv run` 默认不脱敏**；**`zv gh` 在非 TTY（Agent/管道/脚本）强制 `--redact`，人类 TTY 终端默认保留原生交互且支持显式 `--redact`** | 兼顾 Agent/脚本场景零明文外泄与人类终端 `gh pr create` 交互向导/彩色表格体验（避免普通管道破坏 `isatty`） |
| `zv init` 交互形态 | **支持 TTY 交互引导（调用只读 `describe` 列出真实箱/集/密钥）+ 全参数非交互 + `--check` 校验** | 对标 `doppler setup` / `infisical init`，不靠记忆手敲 8 个参数，同时适合脚本与 CI |
| HTTP 代理范围 | **不在本次范围内** | `http_request` 规则复杂且独立演进，本轮聚焦 SSH / CLI / GitHub |
| Alpha 阶段兼容性 | 允许按需演进 `.zv.toml`、协议版本和 UI，不维护旧版兼容层 | 遵循[Alpha 阶段兼容策略](../../docs/constitution.md#alpha-阶段兼容策略)，但须保证当前版本数据完整性与失败恢复 |

---

## 模块一：SSH 核心修复与增强

### 1.1 放行 `com.apple.ssh-keygen` 以打通 Git SSH 签名

- **现状缺陷**：`Core/Sources/VaultCore/DeveloperSockets.swift` 的 `verifyPeer` 当前仅检查 `com.apple.ssh`（限钥代理）和 `com.apple.ssh` / `com.apple.ssh-add`（普通代理）。Git 执行 `git commit -S` / `git tag -s` 时调用 `/usr/bin/ssh-keygen -Y sign`，其 Apple 代码签名标识为 `com.apple.ssh-keygen`，被直接拒绝。
- **变更**：
  - 普通代理（`agent.sock`）允许的 Apple 签名标识扩展为：`["com.apple.ssh", "com.apple.ssh-add", "com.apple.ssh-keygen"]`。
  - 单密钥受限代理（`scopedSocket`）允许的 Apple 签名标识扩展为：`["com.apple.ssh", "com.apple.ssh-keygen"]`（仍拒绝 `com.apple.ssh-add`）。
  - 仅接受 `anchor apple and identifier "..."` 验证通过的系统二进制，保持 `getpeereid` 同用户与 `LOCAL_PEERTOKEN` 审计令牌核验不变。
  - `SSHRequestPurpose.parse` 保持对 `SSHSIG`（`git` 与通用命名空间）及 `publickey-hostbound-v00@openssh.com` 的解析；审批卡与审计事件区分 `ssh` / `ssh-keygen` / `ssh-add` 调用进程名。

### 1.2 SSH 审批卡补充密钥名称上下文

- **现状缺陷**：`SSHAgentIdentity` 和 `SSHAgentRequest` 未携带条目标题，用户在 `SSHApprovalView` 只能对照 43 字符的 `SHA256:...` 指纹，难以快速辨认「工作号 / 个人号 / 生产部署」。
- **变更**：
  - `SSHAgentIdentity` 增加 `title: String`（对应 `entry.title`；`publicOnly` 与 `comment` 一致地将其清空为 `""`，确保锁箱后不在内存或未解锁界面保留解密条目标题）。
  - `SSHAgentRequest` 增加 `keyTitle: String?`（仅在已解锁即 `revealComments == true` 时经 `sshApprovalLabel` 规范化填充，过滤控制/方向字符，防止恶意名称欺骗）与 `usedCertificate: Bool`。
  - `SSHApprovalView` 在已解锁状态下于「保险箱」与「公钥指纹」之间显著展示「密钥名称」（如 `github-work`，证书场景标注「`%@（证书）`」）；锁箱状态下仅展示保险箱名、用途、`SHA256:...` 指纹与证书标记（解锁后的 Touch ID 系统提示仍通过 `sshSigningReason` 展示条目标题），严守锁箱不泄露条目标题的隐私边界。

### 1.3 `zv ssh`、Homebrew Git 与 `gpg.ssh.program` 统一收口

- **`zv ssh` 默认读取 `.zv.toml` 的唯一 `ssh_key`**：
  - `CLI/ssh.go` 中 `--key` 从强制改为可选：未显式传 `--key` 时，从当前目录向上查找 `.zv.toml`；若声明了**唯一**一把 `ssh_key`，自动选中该密钥并转换为 `run --ssh-key <key>`（沿用现有逻辑自动清空默认变量集，避免意外请求环境变量）；若未声明或声明了多把密钥，返回明确提示要求指定 `--key`。
  - 显式传入 `--key` 时，继续执行 `.zv.toml` 白名单校验。
- **统一的 `appendGitConfigEnv` 注入 `gpg.ssh.program=/usr/bin/ssh-keygen`**：
  - 避免装有 Homebrew `openssh` 的机器上 Git 调用 `/opt/homebrew/bin/ssh-keygen` 导致 `verifyPeer` 拒签。
  - 在 `CLI` 中提取公共辅助函数 `appendGitConfigEnv(env, "gpg.ssh.program", "/usr/bin/ssh-keygen")`：读取现有 `GIT_CONFIG_COUNT`（合法非负整数 `n`），在其后追加 `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` 并更新 `GIT_CONFIG_COUNT=<n+1>`，**绝不覆盖用户已设置的 `GIT_CONFIG_KEY_0..n-1`**。
  - **同时应用于 `zv run --ssh-key ... -- git ...`（`scopedEnv`）、MCP `run` 选钥调用（`git`）以及联动 SSH 密钥的 `zv gh`**。
- **兼容 Homebrew 安装的 `git`（MCP `run` 选钥调用与 Swift `AgentPolicy`）**：
  - `ssh` 仍严格限定为 Apple 系统 `/usr/bin/ssh`。
  - `git` 因 `resolveCommand` 会执行 `filepath.EvalSymlinks`，Homebrew 的 `/opt/homebrew/bin/git` 与 `/usr/local/bin/git` 实际解析为 `/opt/homebrew/Cellar/git/<version>/bin/git` 或 `/usr/local/Cellar/git/<version>/bin/git`。
  - Go 端（`CLI/mcp_request.go`）与 Swift 端（`Core/Sources/VaultCore/AgentAccess/AgentPolicy.swift`）同步放行严格受控的 Git 路径集合：`/usr/bin/git`、`/opt/homebrew/bin/git`、`/usr/local/bin/git` 以及单段版本目录的 `/opt/homebrew/Cellar/git/<seg>/bin/git`、`/usr/local/Cellar/git/<seg>/bin/git`（禁止 `.`、`..`、多段路径和控制字符），Go 端额外核验普通文件且非全局可写（`Perm() & 0o002 == 0`）。
  - 由此打通 **AI Agent 经 MCP `run` 选钥后执行 `git commit -S` 并在用户 Touch ID 审批下完成提交签名**的差异化闭环（Agent 全程不接触私钥）。

### 1.4 增强 `zv doctor`

- 在现有代理套接字（ZeroVault / Secretive / 1Password）与 `~/.ssh/config` 诊断基础上，增加只读诊断项（严格保持不连接代理、不读取私钥、**不打印本地绝对路径与原始配置值**，确保诊断文本可安全粘贴反馈）：
  1. **更多常见代理检测**：补充检测 Bitwarden SSH Agent（`~/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock`、`~/.bitwarden-ssh-agent.sock`）与 macOS 系统 `launchd` `SSH_AUTH_SOCK`（`/private/tmp/com.apple.launchd.*`、`/tmp/com.apple.launchd.*`）。
  2. **当前目录 `.zv.toml` 体检**：若存在项目配置，验证语法、展示生效的 `vault` / `set` / `vars` 数量 / `ssh_key` / `[github]`（仅列名称与主机名，不连宿主、不暴露任何值）。
  3. **Git SSH 签名与 GitHub 配置体检**（通过 `git config --get` 只读查询，不修改任何配置）：
     - 检查 `gpg.format` 是否为 `ssh`；
     - 检查 `user.signingkey` 是否已配置（同时识别 `key::` / `ssh-` / `sk-ssh-` 内联公钥字面量与本地文件路径，仅对文件路径展开 `~` 并验证可读性，且不回显路径）；
     - 检查 `gpg.ssh.program` 是否指向 `/usr/bin/ssh-keygen`（或未覆盖时提示可能被 Homebrew `openssh` 影响）；
     - 检查 `gpg.ssh.allowedSignersFile` 是否已配置且可读；
     - 检查 `~/.ssh/config` 中 `Host github.com` / `Host github.com-*` 是否被前置 `Host *` 的 `IdentityAgent` 抢先覆盖，并给出明确修复提示。

---

## 模块二：GitHub SSH 多账号与 Git Commit 签名闭环

### 2.1 解决 `.pub` 生命周期矛盾与多账号配置

- **现状矛盾**：`SSHPublicKeyFiles` 在代理私有目录下维护的 `ssh-identities/<box-uuid>/<item-uuid>.pub` 会在**切箱或停止代理时被清除**。
  - 对 **Git Commit 签名**：OpenSSH / Git 2.34+ 原生支持内联 `key::<public-key>` 字面量（`user.signingkey = key::ssh-ed25519 AAAA...`），完全不依赖磁盘 `.pub` 文件，切箱/停代理零影响。
  - 对 **OpenSSH `Host github.com-*` 登录**：OpenSSH 的 `IdentityFile` 不支持 `key::`，必须指向磁盘 `.pub` 文件。若指向 ZeroVault 私有临时目录，用户切箱或重启代理后 `ssh git@github.com` 就会报 `No such file or directory`。
- **方案设计**：
  1. **支持导出持久公钥文件（仅公钥，零秘密）**：在 SSH 条目详情页提供「导出公钥（`.pub`）…」操作（通过 macOS `NSSavePanel` 默认建议 `~/.ssh/<安全文件名>.pub`），同时允许直接复制公钥文本。明确说明：私有容器内的 `.pub` 仅适合临时跟随当前箱；用于长期 `~/.ssh/config` 多账号选钥时，建议导出到 `~/.ssh/`（公钥非秘密，切箱与停代理后仍稳定可用）。
  2. **提供 `allowed_signers` 条目复制**：在 UI 详情页按当前公钥生成可直接追加到 `~/.config/git/allowed_signers` 的条目（`<email> namespaces="git" <key-type> <base64>`，从合法邮箱格式的公钥注释自动提取邮箱，否则用占位邮箱），支持 `git log --show-signature` 本地验签。

### 2.2 macOS UI 一键配置面板（SSH 与 GitHub）

在 `SSHAgentSetup`（`macOS/ZeroVault/SSHAndDeveloperViews.swift`）和 SSH 条目详情页（`macOS/ZeroVault/EntryDetailViews.swift`）提供四类即抄即用的配置片段（均做规范化转义，拒绝换行或 `${` 注入）：

1. **通用 OpenSSH 主机配置**（保留现有，优化注释说明）。
2. **GitHub SSH 多账号配置**：生成 `Host github.com`（或自定义别名如 `Host github.com-work`、`HostName github.com`、`User git`、`IdentityAgent "<agent.sock>"`、`IdentityFile "~/.ssh/<key>.pub"`、`IdentitiesOnly yes`），默认使用稳定的 `~/.ssh/<key>.pub` 占位或用户刚导出的 `.pub` 路径，并清晰提示置于 `Host *` 之前。
3. **Git SSH Commit 签名配置（全局单账号 + 按目录多账号）**：
   - **全局模式**：基于 `key::<public-key>` 字面量的 `git config --global` 命令片段（`gpg.format ssh`、`user.signingkey "key::..."`、`gpg.ssh.program /usr/bin/ssh-keygen`、`commit.gpgsign true`）。
   - **多账号按目录模式（`includeIf`）**：生成 `~/.gitconfig` 的 `[includeIf "gitdir:~/work/"]` + 对应子配置（`user.signingkey = key::...`、`gpg.format = ssh`、`gpg.ssh.program = /usr/bin/ssh-keygen`、`commit.gpgsign = true`），彻底解决同一台 Mac 上个人号/工作号提交签名切换问题。
4. **本地验签 `allowed_signers` 行**：一键复制并提示在 GitHub Settings → SSH and GPG keys 中分别登记 Authentication Key 与 Signing Key。

---

## 模块三：CLI（`zv`）体验优化

### 3.1 `zv init` 项目配置脚手架（交互引导 + 非交互 + `--check`）

- **目标**：对标 Doppler `doppler setup` / Infisical `infisical init`，兼顾人类初次接入的零记忆交互引导与脚本/CI 的纯参数用法。
- **三种运行模式**：
  1. **TTY 交互引导模式**（标准输入与标准输出均为终端，且未显式传入配置写入参数时）：
     - 先通过本机 `cli.sock` 调用只读 `describe`（仅返回名称清单，绝不触碰任何秘密值、不创建授权）；
     - 依次引导选择 `vault`、可选 `set` / `vars`、`ssh_key` 以及是否配置 `[github]`（`host`、`set`、`token_var`、`ssh_key`）；
     - 预览将写入的零明文 `.zv.toml` 内容，确认后写入。
  2. **非交互参数模式**（任意脚本/CI 或显式传入配置参数时）：
     - `zv init [--vault 箱名] [--set 变量集] [--vars A,B] [--ssh-key 名称] [--github-host 域名] [--github-set 变量集] [--github-token-var 变量名] [--github-ssh-key 密钥名] [--check] [--force]`
     - 若传入 `--check`，写入前调用 `describe` 校验所引用的 `vault`、`set`、`vars`、`ssh_key`、`[github].set`、`[github].token_var`、`[github].ssh_key` 是否真实存在。
  3. **独立校验模式**（`zv init --check` 且未传入新配置参数）：
     - 读取当前目录已有 `.zv.toml`，联网调用本机 `describe` 逐项核对声明的箱名、变量集、变量名、SSH 密钥和 `[github]` 引用是否存在或重名冲突，**不修改文件**，校验失败返回非零退出码。
- **安全与失败恢复**：
  - 若目标目录已存在 `.zv.toml`，默认拒绝覆盖（防止意外破坏安全收窄配置），需显式传 `--force` 才覆写；
  - 写入前检查目标路径与父路径不是符号链接，采用同目录临时文件 + 原子 `rename` 替换，失败保留原文件不变；
  - 生成的标准 `.zv.toml` 仅包含名称引用与简短注释，绝不写入任何密钥值。

### 3.2 `zv vars` 友好输出与参数简化

- **现状痛点**：当前必须输入 `zv vars --names-only`，且输出固定为 JSON。
- **变更**：
  - `zv vars` 默认即只输出名称（`--names-only` 保留作为无害可选标志，兼容既有文档与习惯，始终绝不返回任何变量值）。
  - 默认输出清晰的人类可读分组视图（按 Vault / 变量集 / 服务 / SSH 密钥分组列出名称）；新增 `--json` 标志输出原有结构化 JSON（`capabilityView`），便于脚本和自动化消费。

### 3.3 Shell 自动补全（`zv completion`）

- 新增 `zv completion zsh|bash|fish`，将对应 Shell 的补全脚本输出到标准输出，覆盖所有子命令（`run`、`vars`、`ssh`、`doctor`、`init`、`gh`、`mcp`、`completion`）与常用选项标志。
- 补全脚本纯静态生成，不连接宿主、不触发解锁或弹窗。

---

## 模块四：统一 `.zv.toml [github]` 与 `zv gh` 受控包装

### 4.1 `.zv.toml` 扩展：统一 `[github]` 零明文声明段

为避免把 GitHub Token 写死在 `~/.config/gh/hosts.yml`，允许项目在 `.zv.toml` 中可选声明 `[github]`（纯名称引用，零明文，继续受 64 KiB、非符号链接、精确字段校验约束）：

```toml
vault = "Work"
set = "dev"
ssh_key = "github-work"

[github]
host = "github.com"          # 可选，默认 github.com；支持 GHE 域名（规范化小写 ASCII 主机名）
set = "github-auth"          # 可选，缺省回退顶层 set
token_var = "GITHUB_TOKEN"   # 必需（声明 [github] 时），仅变量名
ssh_key = "github-work"      # 可选，缺省回退顶层唯一 ssh_key，供 zv gh 派生 git 时复用
```

校验规则：
- `host` 必须为合法 ASCII 域名主机名（全小写规范化，不含协议、路径、端口、用户信息、空白或控制字符，默认 `github.com`）。
- `token_var` 必须匹配 `varName` 且不以 `ZV_HTTP_` 开头。
- `ssh_key` 若提供，须满足 `validScopeName`；若顶层同时声明了 `ssh_key` 白名单，则 `[github].ssh_key` 必须落在顶层白名单内（防止绕过项目密钥收窄）。
- 未知键、重复键、`http-only` 标记的条目一律拒绝；`[github]` 纳入 `projectSnapshot` 参与 TOCTOU 复核。

### 4.2 GitHub CLI 受控包装：`zv gh`

- **定位**：对标 1Password Shell Plugins（`op plugin run -- gh`），使开发者无需在 `~/.config/gh/hosts.yml` 保存明文 Token，即可安全运行 `gh pr` / `gh issue` / `gh run` / `gh api` / `gh repo clone` 等命令，并支持按项目 `.zv.toml` 自动切换多账号（个人号 vs 工作号 / GHE）。
- **用法**：
  ```sh
  zv gh [--vault 箱名] [--set 变量集] [--token-var 变量名] [--host github.com]
        [--ssh-key 密钥名 | --no-ssh] [--clean-env] [--redact] [--] <gh 子命令与参数>
  ```
- **解析优先级**：命令行参数 → 当前目录 `.zv.toml` 的 `[github]`（回退顶层 `vault` / `set` / 唯一 `ssh_key`）→ 环境变量（`ZV_VAULT` / `ZV_GITHUB_SET` / `ZV_GITHUB_TOKEN_VAR`）。
- **安全与执行边界**：
  1. **定位 `gh` 可执行文件**：通过 `resolveCommand("gh", cwd)` 解析实际二进制并在执行前 `verifyExecutable` 做 TOCTOU 复核；若未安装 `gh`，返回清晰错误提示。
  2. **自动环境变量注入与冲突清理**：
     - 在注入授权变量前清理父环境中可能造成账号混淆的冲突变量（`GH_TOKEN`、`GITHUB_TOKEN`、`GH_ENTERPRISE_TOKEN`、`GH_HOST`），并支持配合 `--clean-env`；
     - 当 `host == "github.com"` 时，通过 `delivery.renames` 将单一 `<token_var>` 映射为 `GH_TOKEN=<token>`；
     - 当 `host != "github.com"`（GitHub Enterprise）时，通过 `delivery.renames` 将单一 `<token_var>` 映射为 `GH_ENTERPRISE_TOKEN=<token>`，并在子进程环境中设置非秘密变量 `GH_HOST=<host>`。
  3. **联动项目 SSH 密钥（解决 `gh repo clone` / `gh pr checkout` 断点）**：
     - 若解析到有效的 `ssh_key`（来自 `--ssh-key`、`[github].ssh_key` 或顶层唯一 `ssh_key`）且未传 `--no-ssh`，则在同一次请求中同时申请单密钥限钥代理，注入 `SSH_AUTH_SOCK`、`GIT_SSH_COMMAND`（强制 `/usr/bin/ssh` + `agentOptions`）、`GIT_SSH_VARIANT=ssh` 与 `appendGitConfigEnv(..., "gpg.ssh.program", "/usr/bin/ssh-keygen")`。
     - 当 `gh` 内部调用 `git` → `/usr/bin/ssh` 时，由 `scopedSocket` 校验 `com.apple.ssh` / `com.apple.ssh-keygen` 并走独立 SSH 签名审批。
  4. **TTY 感知的脱敏策略（兼顾防泄密与原生交互）**：
     - **非 TTY 场景**（`stdout` 或 `stderr` 任一不是终端，例如 Agent 调用、管道 `zv gh api ... | jq`、重定向日志文件、CI 脚本）：**自动强制 `redact = true`**，将 `stdout`/`stderr` 中出现的明文、Base64、URL 编码与 JSON 转义形式的 Token 自动替换为 `[REDACTED:<token_var>]`，不可静默关闭。
     - **人类交互式 TTY 场景**（`stdout` 与 `stderr` 均为终端）：默认直通终端以保留 `gh` 原生交互向导（`gh pr create`）、颜色、进度条与 pager；若用户显式传入 `--redact`，则同样强制启用脱敏。
     - VaultCore 的 `CLIScope` 本身包含 `redact: Bool`，因此非 TTY 脱敏授权与交互式非脱敏授权严格区分，互不串用。
  5. **拦截常见吐明文子命令（体验护栏）**：
     - 拒绝直接打印明文 Token 的常见 `gh` 子命令：`gh auth token` 以及 `gh auth status -t` / `gh auth status --show-token`（支持识别前置全局参数或合并短选项如 `-ht`）。
     - 报错提示「为防止凭据泄露，`zv gh` 禁止直接导出明文 Token；如确有本机调试需求，请改用 `zv run` 显式授权运行」。
  6. **审批与审计**：
     - 通过现有 `cli.sock` 发起 `run` 请求（只申请单个 `token_var`、`delivery.renames` 映射为 `GH_TOKEN` 或 `GH_ENTERPRISE_TOKEN`，可选附带 `sshKey`），无需破坏 VaultCore 现有权限模型，即可原生支持：
       - 审批卡展示目标命令（`gh ...`）、完整参数、目录标识、输出模式（脱敏/直通）与关联 SSH 密钥；
       - `high-risk` / `production` 标签禁止「始终允许」，`http-only` 标签直接禁止明文交付；
       - Activity 完整审计、Access 查看与随时撤销。

---

## 信任边界、威胁模型与失败恢复

| 风险点 | 威胁与边界 | 防护与失败恢复 |
| --- | --- | --- |
| 放行 `com.apple.ssh-keygen` | 恶意进程冒充签名客户端请求 SSH 签名 | 仅放行 `anchor apple and identifier "com.apple.ssh-keygen"`；每次签名仍要求用户审批与硬件/生物识别验证；`SSHRequestPurpose` 解析 `SSHSIG` 命名空间供核对 |
| 放宽 MCP `run` 选钥调用的 `git` 路径 | 不可信二进制伪装 `git` 借用限钥代理 | 仅接受显式受控路径（`/usr/bin/git`、`/opt/homebrew/bin/git`、`/usr/local/bin/git` 及单段版本的 `/opt/homebrew/Cellar/git/<seg>/bin/git`、`/usr/local/Cellar/git/<seg>/bin/git`），核验普通文件且非全局可写；`GIT_SSH_COMMAND` 强制 `/usr/bin/ssh`，`appendGitConfigEnv` 追加 `gpg.ssh.program=/usr/bin/ssh-keygen`；审批卡展示完整解析路径 |
| 导出持久 `.pub` 公钥文件 | 用户误以为导出了私钥或被写入非法路径 | 仅导出公开的 OpenSSH 公钥单行文本（零私钥材料），由用户经系统 `NSSavePanel` 显式选定路径；SSH 签名仍强制经 ZeroVault 代理审批 |
| `zv gh` 被 Agent 诱导读取明文 | Agent 运行 `zv gh auth token`、`gh auth status -t` 或让 `gh api` 回显头信息 | 拦截 `gh auth token` 与 `gh auth status -t/--show-token`（体验护栏）；**非 TTY 场景强制 `--redact`** 覆盖多种编码（真实输出防线）；审批卡呈现完整参数与来源；`high-risk`/`production` 禁用始终允许；撤销授权后立即停止后续请求 |
| `zv gh` 交互模式直通 TTY | 人类用户在终端执行非脱敏 `gh` 时手动打印 Token | 仅在 `stdout` 与 `stderr` 均为真实 TTY 时允许默认直通；与非 TTY `redact=true` 授权在 `CLIScope` 中完全隔离，且随时可用 `--redact` 强制脱敏 |
| `zv init` 破坏现有 `.zv.toml` 或跟随符号链接 | 误覆盖已有安全收窄配置或写入仓库外文件 | 默认拒绝覆盖已存在文件（需 `--force`）；检查非符号链接并原子替换；`describe` 只读名称不触发解锁之外的秘密交付；失败保留原文件不变 |
| 审计写入失败 / 锁箱 / 配置中途篡改 | 交付前条件变化或审计缺失导致无记录放行 | 沿用 VaultCore 既有事务规则（审计失败拒绝交付）与 CLI `projectSnapshot.verify` / `verifyExecutable` 复核 |

---

## 验证与验收矩阵

所有测试仅使用 **mock 数据**（临时目录、临时密钥、mock 套接字与 mock 子进程脚本），禁止包含真实 Token 或私钥。

### 1. 自动化测试（真实运行核心逻辑 + mock 依赖）

- **Swift (`Core/Tests/VaultCoreTests/`)**：
  - `verifyPeer` 放行 `com.apple.ssh-keygen`（普通代理与限钥代理），真实调用本机 `/usr/bin/ssh-keygen -Y sign` 对 mock 文件经 Agent 完成签名并由 `/usr/bin/ssh-keygen -Y verify` 验签通过。
  - `SSHAgentRequest` 携带规范化后的 `keyTitle`（解锁展示 / 锁箱清空 / 过滤控制字符）及 `usedCertificate`。
  - `AgentPolicy.accepts` 对受控 `git` 路径（含单段 Cellar 路径）放行、对穿越或任意其他路径拒绝。
  - `SSHAgentSetup`（macOS `WorkspaceTests`）生成通用、GitHub 多账号、Git Commit Signing（全局 `key::...` 与 `includeIf`）及 `allowed_signers` 片段，拒绝含换行/`${` 的非法路径，验证中英文 `Localizable.strings` 键一致。
- **Go (`CLI/`)**：
  - `ssh_test.go`：`zv ssh` 自动使用 `.zv.toml` 唯一 `ssh_key` 与多把/缺失报错；`appendGitConfigEnv` 追加而不覆盖已有 `GIT_CONFIG_COUNT`；`isAllowedMCPSSHExecutable` 白名单；`zv doctor` 检测 Bitwarden/系统代理、`.zv.toml` 摘要与 Git/GitHub 配置（使用 mock 目录与 mock `git`，断言不泄露本地路径）。
  - `init_test.go`：`zv init` 新建、防覆盖、防符号链接、`--force` 原子覆盖、交互模式 mock I/O、`--check` 独立校验与 mock broker 交互。
  - `main_test.go`：`zv vars` 默认可读输出、`--json`、兼容 `--names-only`、绝不输出值。
  - `completion_test.go`：`zv completion zsh|bash|fish` 输出有效脚本。
  - `project_test.go`：`.zv.toml` `[github]` 字段解析（`host`/`set`/`token_var`/`ssh_key`）、默认值、白名单收窄校验、非法字段与快照变更检测。
  - `gh_test.go`：`zv gh` 注入 `GH_TOKEN` / `GH_ENTERPRISE_TOKEN` + `GH_HOST`、父环境冲突清理、联动 `ssh_key` 注入 `SSH_AUTH_SOCK`/`GIT_SSH_COMMAND`/`gpg.ssh.program`、非 TTY 强制脱敏（明文/Base64/URL/JSON 转义）、TTY 默认直通与 `--redact`、拦截 `gh auth token` 及 `gh auth status -t/--show-token`、TOCTOU 检查。
- **全量回归**：执行 `./scripts/test.sh`（覆盖 Swift VaultCore Release、Workspace Debug、Go 测试与静态检查）。

### 2. 真机 / 本机签名验收（实现后执行）

- 在本机已签名开发版 ZeroVault 上用 mock 仓库真实执行：`git commit -S` 唤起 ZeroVault 审批卡（显示「密钥名称」与「Git 签名」），Touch ID 通过后 `git verify-commit HEAD` 验证通过。
- 在装有 Homebrew `git` 与 `openssh` 的环境下验证 `zv run --ssh-key ... -- git commit -S` 与 MCP `run` 选钥签名提交均自动走 `/usr/bin/ssh-keygen`。
- 用 mock `gh` 或测试 Token 验证 `zv gh` 在无 `~/.config/gh/hosts.yml` 下运行（人类 TTY 交互与管道强制脱敏）、联动项目 SSH 密钥以及阻断 `auth token` / `auth status -t`。
