# ZeroVault

ZeroVault 是一个还在开发中的本地加密保险箱，可以存密码、SSH 密钥、通行密钥和助记词。个人箱可以选择 iCloud 或 Google Drive 同步，每个箱绑定一个后端。

## 开始使用

支持 macOS 15、iOS 18 和 iPadOS 18 及以上版本。构建 Mac 版前要装 Go。首次打开 Xcode 工程或直接运行 SwiftPM 前，在仓库根目录执行 `./scripts/prepare-libcrux.sh`，获取已锁定的 ML-DSA-44 构建依赖。全量回归脚本会自动执行这一步。

1. 在 Xcode 打开工程，选 `ZeroVault` scheme 和目标设备，按 `⌘R`。[ZeroVault.xcodeproj](macOS/ZeroVault.xcodeproj)
2. 创建保险箱并设置主密码。解锁后点「新建条目」，先保存一条登录凭据或笔记。
3. 要导出或恢复 `.zvbackup`，打开右上角的「保险箱操作」，在「备份与恢复」分组中选择操作。[合并和独立恢复](docs/vault-format.md#备份与恢复)

在 Mac 上试界面时，可给 Debug 版加 `--tag-sample` 或 `--pro-sample`。这两个示例箱的密码分别是 `tag-demo-passphrase` 和 `pro-demo-passphrase`，示例钱包使用占位地址。

在 Debug 版打开「保险箱操作 → 在 DefaultVault 生成各类型示例条目」。首次点击会创建独立的 `DefaultVault`，示例箱初始口令为 `default-vault-demo-passphrase`。每次点击都会追加一批带批次编号的合成条目，每种类型 2–5 条。

## 文档

- 用法和配置。[SSH、CLI 与系统填充](docs/developer-assets.md) · [云同步](docs/cloud-sync.md) · [Mac 共享保险箱](docs/shared-vault/README.md) · [界面与快捷键](docs/design.md)
- 故障恢复。[本机快捷解锁失效](docs/vault-format.md#设备信封) · [SSH 签名历史损坏](docs/developer-assets.md#签名历史损坏时) · [从加密备份恢复](docs/vault-format.md#备份与恢复)
- 产品规划。[Vault、Access、Activity](specs/agent-credentials/spec.md) · [路线图与验收](docs/implementation-roadmap.md)
- 实现与审核。[架构](docs/architecture.md) · [术语](GLOSSARY.md) · [功能与界面审核](docs/product-audit.md)
- 发布验收。[本机候选版本与分发流程图](docs/release/README.md)
- 开发约定。[项目章程](docs/constitution.md) · [Codex 开发环境](docs/agents/setup.md)
