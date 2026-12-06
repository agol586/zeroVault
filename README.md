# ZeroVault

ZeroVault 是一个还在开发中的本地加密保险箱，可以存密码、SSH 密钥、通行密钥和助记词。想在多台设备上使用同一个箱时，可以给它打开 iCloud 同步。

## 开始使用

支持 macOS 14、iOS 17 和 iPadOS 17 及以上版本。构建 Mac 版前要装 Go。首次打开 Xcode 工程或直接运行 SwiftPM 前，在仓库根目录执行 `./scripts/prepare-libcrux.sh`，获取已锁定的 ML-DSA-44 构建依赖。全量回归脚本会自动执行这一步。

1. 在 Xcode 打开工程，选 `ZeroVault` scheme 和目标设备，按 `⌘R`。[ZeroVault.xcodeproj](macOS/ZeroVault.xcodeproj)
2. 创建保险箱并设置主密码。解锁后点「新建条目」，先保存一条登录凭据或笔记。
3. 要导出或恢复 `.zvbackup`，打开右上角的「保险箱操作」，在「备份与恢复」分组中选择操作。[合并和独立恢复](docs/offline-format.md#备份与恢复)

在 Mac 上试界面时，可给 Debug 版加 `--tag-sample` 或 `--pro-sample`。这两个示例箱的密码分别是 `tag-demo-passphrase` 和 `pro-demo-passphrase`，示例钱包使用占位地址。

## 文档

- 用法和配置。[SSH、CLI 与系统填充](docs/developer-assets.md) · [iCloud 同步](docs/cloud-sync.md) · [界面与快捷键](docs/design.md)
- 实现和测试。[架构](docs/architecture.md) · [术语](GLOSSARY.md) · [验证与待办](docs/implementation-roadmap.md)
- 开发约定。[项目章程](.specify/memory/constitution.md) · [Codex 开发环境](docs/agents/setup.md)
