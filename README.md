# ZeroVault

ZeroVault 是本地加密保险箱，当前处于 Alpha 阶段。Mac 解锁后可在侧栏顶部或用 ⌘1、⌘2、⌘3 切换工作区。

**切换 Alpha 构建前，请用原版本导出并验证加密备份。** 当前构建需要本机修订清单。没有清单的保险箱会保留原文件并隐藏条目。请将已验证的备份[恢复为独立副本](docs/vault-format.md#备份与恢复)。

- **Vault · 保险箱**　保存密码、SSH 密钥、通行密钥和助记词。从 SSH 和环境变量条目查看权限与活动。
- **Access · 访问管理**　审批 SSH、CLI 和 MCP 申请，管理连接，追溯并撤销有效授权。
- **Activity · 活动记录**　按来源和结果筛选本箱记录，查看具体申请，跳转到仍有效的授权。

## 开始使用

支持 macOS 15、iOS 18 和 iPadOS 18 及以上版本。构建 Mac 版需要 Go 1.27 或更高版本（使用标准库 `encoding/json/v2`）。首次打开 Xcode 工程或直接运行 SwiftPM 前，在仓库根目录执行 `python3 -B scripts/prepare-dependencies.py`。脚本下载固定版本的 Argon2、Trezor Crypto 和 libcrux，校验后存放在 `~/Library/Caches/ZeroVault`。仓库仅保留版本、文件清单、许可证和本地修正，生成的依赖链接由 Git 忽略。Mac 版首次构建前还需执行 `(cd CLI && go mod download)` 缓存锁定的 TOML 解析库。Xcode 构建保持离线，回归脚本会自动准备依赖。

1. 在 Xcode 打开工程，选 `ZeroVault` scheme 和目标设备，按 `⌘R`。[ZeroVault.xcodeproj](macOS/ZeroVault.xcodeproj)
2. 创建保险箱并设置主密码。解锁后点「新建条目」，用「登录凭据」保存账号和密码，用「机密信息」保存 API Key、Token、恢复码或多行文本。
3. 要导出或恢复 `.zvbackup`，打开右上角的「保险箱操作」，在「备份与恢复」分组中选择操作。[合并和独立恢复](docs/vault-format.md#备份与恢复)

在 Mac 上试界面时，可给 Debug 版加 `--tag-sample` 或 `--pro-sample`。这两个示例箱的密码分别是 `tag-demo-passphrase` 和 `pro-demo-passphrase`，示例钱包使用占位地址。

在 Debug 版打开「保险箱操作 → 在 DefaultVault 生成各类型示例条目」。首次点击会创建独立的 `DefaultVault`，示例箱初始口令为 `default-vault-demo-passphrase`。每次点击都会追加一批带批次编号的 mock 条目，每种类型 2–5 条。

## 文档

- 用法和配置。[SSH、CLI、MCP 与系统填充](docs/developer-assets.md) · [云同步](docs/cloud-sync.md) · [Mac 共享保险箱](docs/shared-vault/README.md) · [界面与快捷键](docs/design.md)
- 故障恢复。[本机快捷解锁失效](docs/vault-format.md#设备信封) · [本机活动记录损坏](docs/developer-assets.md#本机活动记录损坏时) · [从加密备份恢复](docs/vault-format.md#备份与恢复)
- 产品规划。[Vault、Access、Activity](specs/agent-credentials/spec.md) · [路线图与验收](docs/implementation-roadmap.md)
- 实现与审核。[架构](docs/architecture.md) · [术语](GLOSSARY.md) · [功能与界面审核](docs/product-audit.md)
- 发布验收。[本机构建与分发验收](docs/release/README.md)
- 开发约定。[项目章程](docs/constitution.md) · [Codex 开发环境](docs/agents/setup.md)
