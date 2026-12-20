Status: ready-for-human

# 01 · SSH 核心修复与增强

规格：[specs/ssh-cli-github/spec.md · 模块一](../../../specs/ssh-cli-github/spec.md#模块一ssh-核心修复与增强)

## 目标

打通 Git SSH 提交签名链路，补齐 SSH 审批卡上下文，修复 `zv ssh` 与 Homebrew Git 的体验问题，并扩展 `zv doctor` 诊断能力。

## 修改范围

1. **放行 `com.apple.ssh-keygen`**
   - `Core/Sources/VaultCore/DeveloperSockets.swift`：`verifyPeer` 普通代理允许 `com.apple.ssh` / `com.apple.ssh-add` / `com.apple.ssh-keygen`，限钥代理允许 `com.apple.ssh` / `com.apple.ssh-keygen`。
   - `Core/Sources/VaultCore/DeveloperService.swift`：确保 `sshSigningReason` 与审计进程名对 `com.apple.ssh-keygen` 友好显示。
2. **SSH 审批卡展示密钥名称**
   - `Core/Sources/VaultCore/DeveloperService.swift`：`SSHAgentIdentity` 增加 `title: String`（`publicOnly` 清空为 `""`，严守锁箱不暴露条目标题），`SSHAgentRequest` 增加 `keyTitle: String?`（仅在 `revealComments == true` 时经 `sshApprovalLabel` 过滤）与 `usedCertificate: Bool`。
   - `macOS/ZeroVault/SSHAndDeveloperViews.swift`、`macOS/Resources/{en,zh-Hans}.lproj/Localizable.strings`：在 `SSHApprovalView` 已解锁状态下展示「密钥名称」及证书标记。
3. **`zv ssh`、统一 `gpg.ssh.program` 与 Homebrew Git 兼容**
   - `CLI/ssh.go`：`--key` 可选，省略时从当前目录 `.zv.toml` 读取唯一 `ssh_key`；多把或缺失时给出清晰指引。
   - `CLI/ssh.go`、`CLI/main.go`、`CLI/mcp_request.go`：抽离公共 `appendGitConfigEnv(env, "gpg.ssh.program", "/usr/bin/ssh-keygen")`（按既有 `GIT_CONFIG_COUNT` 追加索引，绝不覆盖用户配置），同步应用于 `zv run --ssh-key -- git ...` 与 MCP `run` 选钥调用。
   - `CLI/mcp_request.go`、`Core/Sources/VaultCore/AgentAccess/AgentPolicy.swift`：MCP `run` 选钥时允许受控 `git` 路径（`/usr/bin/git`、`/opt/homebrew/bin/git`、`/usr/local/bin/git` 及 `EvalSymlinks` 后的单段版本 `/opt/homebrew/Cellar/git/<seg>/bin/git`、`/usr/local/Cellar/git/<seg>/bin/git`），核验非全局可写普通文件，强制 `GIT_SSH_COMMAND` 指向 `/usr/bin/ssh`。
4. **增强 `zv doctor`**
   - `CLI/ssh.go`：增加 Bitwarden / 系统 `launchd` `SSH_AUTH_SOCK` 检测、当前目录 `.zv.toml` 只读摘要检查、Git SSH 签名配置（`gpg.format`、`user.signingkey` 同时识别 `key::`/`ssh-`/`sk-ssh-` 字面量与文件路径、`gpg.ssh.program`、`gpg.ssh.allowedSignersFile`）与 `~/.ssh/config` 中 `github.com` 冲突提示（严守不输出本地绝对路径与原始配置值）。

## 测试与验收

- Swift 测试：真实调用 `/usr/bin/ssh-keygen -Y sign` + `-Y verify` 经 Agent（普通代理与限钥代理）签名并验签 mock 数据；验证 `SSHAgentRequest.keyTitle`（解锁展示/锁箱清空与控制字符过滤）及 `usedCertificate`；验证 `AgentPolicy.accepts` 放行受控 Git 路径（含 Cellar 单段路径）并拒绝遍历或非受控路径。
- Go 测试：`zv ssh` 读取 `.zv.toml` 唯一 `ssh_key` 的正反用例；`appendGitConfigEnv` 在已有 `GIT_CONFIG_COUNT` 下追加且不覆盖；`isAllowedMCPSSHExecutable` 白名单校验；`zv doctor` 使用 mock 目录和 mock `git` 覆盖新增诊断项且不泄露本地路径。

## Comments

2026-12-20 · 核对两类代理的客户端签名校验、锁箱标题隐藏、证书标记、Git 签名程序与 Homebrew 路径限制。MCP 使用统一的 `run` 工具并传入 `ssh_key`。诊断增加 MCP 声明数量，配对和诊断共用范围校验，避免打印原始变量名或路径。

VaultCore Release 真实运行系统 ssh-keygen，经普通和限钥代理分别签名、验签。受控 OpenSSH 登录、Git 拉取和提交签名通过。Go 全量竞态与静态检查通过。使用临时 mock 密钥、项目和审批，未改动用户的 Git 或 SSH 配置。
