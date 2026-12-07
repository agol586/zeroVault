# ZeroVault 与六款凭据工具的对照

**2026-12-03 · 当前开发版。** ZeroVault 最值得保留的两项能力，是断网时仍能编辑保险箱，以及凭一份独立口令备份恢复条目、删除记录和冲突历史。对于在多台 Mac 上使用同一把软件 SSH 私钥的开发者，这能保留既有公钥身份。ZeroVault 和 Secretive 都支持用 Secure Enclave 将 SSH 私钥绑定到原设备。[保险箱格式](vault-format.md) · [恢复测试](../Core/Tests/VaultCoreTests/VaultStoreTests.swift) · [ZeroVault SEP 密钥](adr/pro-asset-storage.md#sep-密钥) · [Secretive 的密钥与恢复说明](https://github.com/maxgoedjen/secretive#backups-and-transfers-to-new-machines)

## 按实际工作流程比较

| 产品 | 已有能力 | 与 ZeroVault 的取舍 |
| --- | --- | --- |
| Apple「密码」 | 密码、通行密钥和验证码可直接用于系统填充，家庭或可信联系人可使用共享群组。iCloud 钥匙串支持通过受信任设备或账号恢复流程在新设备上继续使用。 | 日常登录和多人共享优先考虑系统入口。ZeroVault 的优势是独立命名的箱、可单独带走的加密备份，以及同箱管理 SSH、API Token 和环境变量。其系统填充仍待签名真机验收。[Apple 使用指南](https://support.apple.com/en-euro/guide/passwords/mchl901b1b95/3.0/mac/27) · [钥匙串恢复](https://support.apple.com/guide/iphone/passwords-devices-iph82d6721b2/27/ios/27) · [ZeroVault 开发者资产](developer-assets.md) |
| 1Password | SSH Agent 可按请求或按进程会话批准，官方列入 Agent 的 SSH 条目支持 Ed25519、RSA。`op run` 解析字段级秘密引用，默认遮蔽标准输出和标准错误中的秘密。 | ZeroVault 的 Agent 还支持 ECDSA P-256。`zv run` 让用户核对命令、目录、箱和变量名，再把整组变量交给进程。当前直接调用 `exec`，目标程序可把值写进日志；真实授权后的进程交付仍待验。[Agent 支持的密钥](https://www.1password.dev/ssh/agent) · [授权时效](https://www.1password.dev/ssh/agent/security) · [op run](https://www.1password.dev/cli/reference/commands/run) · [zv 实现](../CLI/main.go) |
| Strongbox | 可直接读写既有 KeePass 数据库。macOS Pro 的 SSH Agent 使用 KeePass 2.x 库内的私钥，可在访问前请求批准。Strongbox 还为数据库保存本机备份。 | 已经使用 KDBX 或需要其他兼容客户端接手时，Strongbox 更省迁移工作。ZeroVault 使用逐箱 SQLite 和专用 `.zvbackup`，恢复预览区分同源合并、异源另存，并支持在原箱损坏时独立恢复。[官方指南](https://strongboxsafe.com/wp-content/uploads/2023/02/Getting-Started-With-Strongbox-updated-2023-02-22.pdf) · [SSH Agent](https://strongbox.reamaze.com/kb/ssh-agent/ssh-agent) · [本机备份](https://strongbox.reamaze.com/kb/faqs/does-strongbox-store-backups-how-can-i-export-them) · [ZeroVault 备份格式](vault-format.md) |
| Bitwarden | 桌面 SSH Agent 覆盖 Windows、macOS 和 Linux。加密导出可绑定原账号，也可指定独立密码后导入其他账号。官方将已解锁客户端的断网模式定义为只读。 | 独立口令导出是双方共有能力。ZeroVault 在断网现场可继续新建、修改、删除条目并导出备份；Bitwarden 的桌面代理覆盖更多操作系统。[离线行为](https://bitwarden.com/en-gb/help/using-bitwarden-offline/) · [加密导出](https://bitwarden.com/help/encrypted-export/) · [桌面 Agent](https://bitwarden.com/help/ssh-agent/) · [ZeroVault 保险箱测试](../Core/Tests/VaultCoreTests/VaultStoreTests.swift) |
| KeePass 2.x | 可自行保管数据库文件，以主密码、密钥文件等组合解锁。同步两个副本时，主要按修改时间选择当前条目，并把碰撞的另一版收入历史。 | ZeroVault 使用修订的父子关系，保留并列的末端供用户选择；解决冲突时，新修订承接所有分支。在用户需知道“哪两次离线修改发生冲突”时，这一点比单看最后修改时间更有用。[KeePass 主密钥](https://keepass.info/help/base/keys.html) · [KeePass 同步规则](https://keepass.info/help/v2/sync.html) · [ZeroVault 修订与合并](vault-format.md) |
| Secretive 4.0 | SSH 私钥可绑定 Mac 的 Secure Enclave，访问可要求 Touch ID 或 Apple Watch，也可用兼容智能卡签名。4.0 增加待处理请求列表、SSH 证书界面和基于 `known_hosts` 的主机查找。 | ZeroVault 的软件 SSH 私钥可随加密备份迁移。两款工具的 SEP 私钥都需要原设备签名。ZeroVault 的签名提示显示本机调用进程、短指纹和请求标识。远端主机请在 SSH 客户端核对。[Secretive 官方说明](https://github.com/maxgoedjen/secretive) · [4.0 发布说明](https://github.com/maxgoedjen/secretive/releases/tag/v4.0.0) · [ZeroVault SEP 密钥](adr/pro-asset-storage.md#sep-密钥) · [SSH 授权说明](developer-assets.md#ssh-与-cli) |

## 换一台 Mac，SSH 身份怎样恢复

| 原来的身份 | 手里需要有什么 | 换机后的结果 |
| --- | --- | --- |
| ZeroVault 箱内的软件 SSH 私钥 | 含该私钥的有效 `.zvbackup` 和独立备份口令。 | 可离线建箱、设置新主密码，继续使用原公钥；新设备重新启用生物识别。拿到备份和备份口令的人也有相同恢复能力。[保险箱格式与恢复边界](vault-format.md) |
| ZeroVault 或 Secretive 的 Secure Enclave 私钥 | 保留旧 Mac 可继续用原私钥签名。为应对旧机彻底丢失，可预先向服务登记另一把公钥，或保留服务管理员恢复入口。 | 原私钥由原设备持有。新 Mac 需要生成新身份，再通过备用入口登记新公钥、撤销旧公钥。ZeroVault 的备份可以恢复密钥档案，原身份的签名依然只能在原设备上进行。[ZeroVault SEP 密钥](adr/pro-asset-storage.md#sep-密钥) · [Secretive 换机说明](https://github.com/maxgoedjen/secretive#backups-and-transfers-to-new-machines) |
| 智能卡上的 SSH 私钥 | 原卡、兼容的读卡环境，以及该卡要求的认证条件。 | 私钥随原卡使用。ZeroVault 现有的实体密钥档案可以记录服务、PIN、PUK 和恢复码；恢复档案后，卡内私钥仍由原卡持有。[Secretive 智能卡支持](https://github.com/maxgoedjen/secretive#support-for-smart-cards-too) · [ZeroVault 资产定义](developer-assets.md) |

**可借鉴之处。** 先在 SSH 条目和备份预览中写清“备份可恢复此私钥”或“需原设备／原卡签名”，让用户在换机前就能确认备用入口。授权体验可借鉴 Secretive 的待处理请求列表，以公钥指纹和本机调用方区分同时到来的请求。按主机选用两个 Agent 可作为过渡方案，OpenSSH 的 `Host` 与 `IdentityAgent` 可选择相应套接字；这保留了原有硬件身份，也能单独试用 ZeroVault 的可恢复软件身份。[Secretive 4.0](https://github.com/maxgoedjen/secretive/releases/tag/v4.0.0) · [OpenSSH IdentityAgent](https://man.openbsd.org/ssh_config#IdentityAgent)

## 当前验证到哪里

本轮 **28 项 Swift 核心测试和 Go CLI 测试通过**。核心用例覆盖离线读写与恢复回滚、合成同步分支、SSH 签名及通行密钥验签；系统 `ssh-add` 已实际列出合成公钥，并在锁箱后失去访问。仍待签名真机确认的是 Secure Enclave 的真实生物识别授权、双机 CloudKit 与推送、SSH 请求获批后的实际登录、CLI 获批后目标进程收到变量，以及浏览器和 App 内的 AutoFill。竞品能力按各家官方资料核对。[验收记录](implementation-roadmap.md) · [核心用例](../Core/Tests/VaultCoreTests) · [CLI 用例](../CLI)
