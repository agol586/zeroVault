# ZeroVault

ZeroVault 面向开发者与重度安全用户，目标是在 macOS、iOS 和 iPadOS 上提供原生的密钥保险库。用户可离线管理资产、使用设备生物识别解锁，并选择通过 iCloud 在自己的设备间同步客户端加密的记录。

当前可运行 **原生开发版**，包含离线保险箱、开发者资产和 macOS 本机代理。macOS 构建还需要 Go（可执行文件位于 PATH、Homebrew 或 /usr/local/go/bin）。使用 Xcode 打开 [ZeroVault 工程](macOS/ZeroVault.xcodeproj)，选择 **ZeroVault → My Mac** 后按 **⌘R**。同一 scheme 支持 iPhone/iPad，最低系统目标分别为 macOS 14、iOS/iPadOS 17。macOS 菜单栏的「保险箱」可直接切箱、搜索、锁定和恢复文件备份。

1. 从空库创建「工作」，设置主密码并解锁，保存一项登录凭据或安全笔记。
2. 退出后重开，用同一主密码解锁。打开工具栏的「备份与恢复 → 导出当前箱备份」，用当前主密码或已启用的生物识别验证身份，设置独立备份口令，在系统面板中保存 `.zvbackup`。
3. 在首页、侧边栏或「备份与恢复」中选择「从备份恢复」，打开文件，验证备份口令后核对箱名、来源 ID 和涉及的条目。恢复到新设备可设置新的主密码。同名同源合并保留冲突，同名异源需要为独立副本命名。若忘记本机箱的主密码，或本机条目损坏导致合并失败，可在输入备份口令时选择「恢复为独立副本」，另取箱名恢复备份中的条目和历史。
4. 解锁后点「新建条目」，可保存 SSH 私钥、公钥或用户证书、TOTP、API Token、实体密钥、助记词和环境变量集。系统填充和 iCloud 需要团队签名配置，操作与支持格式见[开发者资产与系统填充](docs/developer-assets.md)和[逐箱同步](docs/cloud-sync.md)。

启用 iCloud 的签名构建可在「保险箱操作 → iCloud 同步」逐箱开启同步，另一台设备使用相同 iCloud 账号，按原箱名和主密码下载。签名团队和容器配置见[逐箱同步](docs/cloud-sync.md)。

在条目详情打开「版本历史」可恢复旧版本。「筛选条目 → 已删除条目」可找回误删内容。收藏、类型、冲突筛选和搜索局限于当前箱。macOS 菜单栏的盾牌图标可打开、切换或锁定保险箱。

在条目编辑页可输入多个标签，用中文或英文逗号分隔，或从已有标签中勾选。同一条目可同时出现在多个侧边栏分组。「无标签」列出待整理的条目。标签随当前保险箱的条目加密、备份和恢复。

在 macOS 的 Debug 构建中，用启动参数 `--tag-sample` 可打开独立的「工程团队 · 示例」保险箱，每次启动重新生成五条合成数据，示例主密码为 `tag-demo-passphrase`。Xcode 的 `ZeroVaultTagUITests` scheme 可在 My Mac 上运行标签交互测试（⌘U）。

在 macOS Debug 构建中，启动参数 `--pro-sample` 会打开独立的「ZeroVault Pro · 示例」保险箱，每次启动生成新的合成条目，示例主密码为 `pro-demo-passphrase`。设备具备 Secure Enclave 和已录入的生物识别时，会创建 `MacBook Pro M4 — Production Bastion` 示例 SSH 密钥。`Main Cold Treasury (24-Word BIP-39)` 仅展示无效的占位地址。示例中已关闭钱包生成与助记词录入。⌘N 新建钱包，⌘K 打开命令面板，⌘L 锁定保险箱。

共享核心与测试位于 [Core](Core)。运行 `swift test -c release --package-path Core` 验证持久化、口令信封、具名恢复、同步冲突、SSH 代理和通行密钥。在 macOS 上运行 `cd CLI && go test ./...` 可验证 CLI 错误输入和对端身份检查。生物识别使用设备信封；真实指纹、移动端和跨物理设备验收进度见[分阶段实现计划](docs/implementation-roadmap.md)。当前开发构建尚未做发布签名与公证。

## 开发入口

- [架构与安全边界](docs/architecture.md)记录 Swift 与 Go 的模块职责、密钥生命周期、同步与恢复，以及分阶段交付目标。
- [领域术语](GLOSSARY.md)统一保险库、信封、修订、冲突和授权等概念。
- [界面与用户操作设计](docs/design.md)说明三端导航、逐箱操作、备份恢复和授权反馈。也可打开[早期网页交互草图](docs/vault-interaction-prototype.html)试走核心流程。
- [分阶段实现计划](docs/implementation-roadmap.md)对应各阶段的工程交付和用户验收场景。
- [项目章程](.specify/memory/constitution.md)约束后续规格、实现和验收。
- [Codex 开发环境](docs/agents/setup.md)记录已选工具和安装验证方式。
