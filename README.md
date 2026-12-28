# ZeroVault

ZeroVault 是本地加密保险箱，当前处于 Alpha 阶段。Mac 解锁后可在侧栏顶部或用 ⌘1、⌘2、⌘3 切换工作区。

**切换 Alpha 构建前，请用原版本导出并验证加密备份。** 当前构建需要本机修订清单。没有清单的保险箱会保留原文件并隐藏条目。请将已验证的备份[恢复为独立副本](docs/vault-format.md#备份与恢复)。

- **Vault · 保险箱**　保存密码、SSH 密钥、通行密钥和助记词。从 SSH 密钥和环境变量集查看关联授权与活动记录。
- **Access · 访问管理**　处理 SSH、CLI 和 MCP 申请，管理有效授权和 MCP 连接。
- **Activity · 活动记录**　在日志表格筛选申请，在时间线核对批准、执行与中断结果。

**[当前规划](docs/implementation-roadmap.md#当前重点)**　优先完善 macOS 密钥与凭证管理，通过 SSH Agent 为 SSH 和 Git 签名，让 CLI 和 MCP 使用获批的环境变量集和 SSH 密钥。本轮不安排移动端或 VoiceOver。

## 在 Mac 上接入开发工具

本分支的普通入口一次解锁一个保险箱。侧栏底部的「本机代理」和「iCloud」在全部锁定时也能打开。多个保险箱同时解锁仅供[隔离验收](docs/developer-assets.md#多保险箱与全局服务)，尚未发布。

从 SSH 密钥或环境变量集详情复制项目声明，在侧栏「本机代理」启动监听。用 [`zv run`](docs/developer-assets.md#环境变量与项目配置) 运行终端命令，或让本地 MCP 客户端启动 [`zv mcp`](docs/developer-assets.md#mcp-服务)。两者默认继承各自的启动环境，获批的保险箱变量覆盖同名值。需要精简环境时添加 `--clean-env`。

[MCP 模型调用规范](docs/developer-assets.md#mcp-模型调用规范)可直接放进项目指令。已知凭证名称时直接调用 `run`，名称未知时用 `list_credentials` 查询。配对后可按项目申请环境变量集、SSH 密钥或两者。仅向可信程序授权，获批命令及其子进程可以读取明文变量。SSH 私钥留在保险箱中，签名另行审批。

## 开始使用

Mac 版需要搭载 Apple 芯片并运行 macOS 15 或更新版本。支持 iOS 18 和 iPadOS 18 及以上版本。构建 Mac 版需要 Go 1.27 或更高版本（使用标准库 `encoding/json/v2`）。首次打开 Xcode 工程或直接运行 SwiftPM 前，在仓库根目录执行 `python3 -B scripts/prepare-dependencies.py`。脚本下载固定版本的 Argon2、Trezor Crypto 和 libcrux，校验后存放在 `~/Library/Caches/ZeroVault`。仓库仅保留版本、文件清单、许可证和本地修正，生成的依赖链接由 Git 忽略。Mac 版首次构建前还需执行 `(cd CLI && go mod download)` 缓存锁定的 TOML 解析库。Xcode 构建保持离线，回归脚本会自动准备依赖。

1. 在 Xcode 打开工程，选 `ZeroVault` scheme 和目标设备，按 `⌘R`。[ZeroVault.xcodeproj](macOS/ZeroVault.xcodeproj)
2. 创建保险箱并设置主密码。解锁后点「新建条目」，用「登录凭据」保存账号和密码，用「私密文本」保存 API Key、Token、恢复码或多行文本。
3. 在 Mac 上，打开右上角「… → 导出加密备份…」保存 `.zvbackup`。恢复时选择菜单栏「保险箱 → 从备份恢复…」。[合并和独立恢复](docs/vault-format.md#备份与恢复)

在 Mac 上试界面时，给 Debug 版加 `--library-sample`，会在临时目录新建并打开含全部九类 mock 条目的 `DefaultVault`，锁定后用 `default-vault-demo-passphrase` 解锁。每次启动都生成新箱，请勿存放真实资料。

也可给 Debug 版加 `--tag-sample` 或 `--pro-sample`。这两个示例箱的密码分别是 `tag-demo-passphrase` 和 `pro-demo-passphrase`，示例钱包使用占位地址。

在 Mac 的 Debug 版打开菜单栏「开发 → 在 DefaultVault 生成各类型示例条目」。首次点击会创建独立的 `DefaultVault`，示例箱初始口令为 `default-vault-demo-passphrase`。每次点击都会追加一批带批次编号的 mock 条目，每种类型 2–5 条。

## 文档

- 用法和配置。[SSH、CLI、MCP 与系统填充](docs/developer-assets.md) · [云同步](docs/cloud-sync.md) · [Mac 共享保险箱](docs/shared-vault/README.md) · [界面与快捷键](docs/design.md)
- 故障恢复。[本机快捷解锁失效](docs/vault-format.md#设备信封) · [本机活动记录损坏](docs/developer-assets.md#本机活动记录损坏时) · [从加密备份恢复](docs/vault-format.md#备份与恢复)
- 产品规划。[Vault、Access、Activity](specs/agent-credentials/spec.md) · [路线图与验收](docs/implementation-roadmap.md)
- 实现与审核。[架构](docs/architecture.md) · [术语](GLOSSARY.md) · [功能与界面审核](docs/product-audit.md)
- 发布验收。[macOS 签名、公证与发布](docs/release/README.md#发布-macos-新版本) · [本机构建与分发验收](docs/release/README.md#复现本机验收)
- 开发约定。[项目章程](docs/constitution.md) · [Codex 开发环境](docs/agents/setup.md)
