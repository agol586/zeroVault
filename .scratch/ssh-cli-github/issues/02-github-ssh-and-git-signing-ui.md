Status: ready-for-human
Blocked by: 01-ssh-core-and-signing.md

# 02 · GitHub SSH 多账号、持久 `.pub` 导出与 Git Commit 签名 UI

规格：[specs/ssh-cli-github/spec.md · 模块二](../../../specs/ssh-cli-github/spec.md#模块二github-ssh-多账号与-git-commit-签名闭环)

## 目标

让开发者在 ZeroVault macOS 客户端内一键完成 GitHub SSH 多账号登录（支持持久 `.pub` 公钥导出，不因切箱或重启代理断链）与 Git SSH Commit Signing（全局单账号与 `includeIf` 多账号）配置。

## 修改范围

1. **配置片段生成器**
   - `macOS/ZeroVault/SSHAndDeveloperViews.swift`：扩展 `SSHAgentSetup`，提供：
     - `githubSnippet(agent:alias:publicKeyPath:certificatePath:)`：生成 `Host github.com`（或自定义别名 + `HostName github.com`）、`User git`、`IdentityAgent`、`IdentityFile`、`IdentitiesOnly yes`，优先使用用户导出的稳定 `~/.ssh/<key>.pub` 路径。
     - `gitSigningSnippet(publicKeyLine:)`：生成基于 `key::<public-key>` 字面量的 `git config --global` 命令片段（`gpg.format ssh`、`user.signingkey`、`gpg.ssh.program /usr/bin/ssh-keygen`、`commit.gpgsign true`），不受代理重启清理 `.pub` 文件影响。
     - `gitMultiAccountSigningSnippet(directory:profileName:publicKeyLine:)`：生成 `~/.gitconfig` 的 `[includeIf "gitdir:<dir>/"]` 与对应子配置片段，解决同一台 Mac 个人号/工作号切换。
     - `allowedSignersLine(email:publicKeyLine:)`：从合法邮箱注释提取或使用占位邮箱生成标准 `allowed_signers` 条目。
2. **SSH 条目详情页与持久 `.pub` 导出**
   - `macOS/ZeroVault/EntryDetailViews.swift`：在 SSH 密钥详情区提供「导出公钥（`.pub`）…」（`NSSavePanel` 仅写出单行公钥文本，零私钥材料），以及「复制 GitHub SSH 配置」「复制 Git 签名配置（全局 / 多账号 `includeIf`）」「复制 `allowed_signers`」操作，清晰提示在 GitHub 按 Authentication Key / Signing Key 登记。
   - `macOS/Resources/{en,zh-Hans}.lproj/Localizable.strings`：补齐中英文文案。

## 测试与验收

- macOS `WorkspaceTests`：覆盖 `SSHAgentSetup` 四类片段生成、特殊字符转义、拒绝含换行或 `${` 的非法路径。
- 验证 `LocalizationTests` 中英文文案键与占位符完全一致。

## Comments

2026-12-20 · 已核对 SSH 条目详情的单行公钥导出、GitHub 主机别名、全局签名、多账号配置和本地验签入口。修复 Git 签名配置拒绝 ECDSA 公钥的问题。新增测试使用临时生成的 P-256 密钥和 mock P-384 公钥，确认三种签名片段均不含公钥注释。

运行 `swift test --package-path macOS --filter 'SSHAgentSetupTests|LocalizationTests'`，SSH 配置 8 项、本地化 8 项全部通过。真实调用 Swift 配置生成器和本地化资源，未操作系统保存面板、修改用户 Git 配置或连接 GitHub。
