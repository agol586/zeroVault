# ZeroVault 架构与安全边界

ZeroVault 计划采用 Swift 和 SwiftUI 构建原生 Apple 平台应用；Go 用于 macOS 命令行和适用的进程外协议适配。应用以本地加密保险库为基础，CloudKit 仅用于可选同步。首轮最低平台目标为 macOS 14、iOS 17、iPadOS 17，具体扩展能力按系统版本验证。

## 模块职责

| 模块 | 职责 |
| --- | --- |
| 保险库核心（Swift） | 管理密钥信封、条目加密、修订关系、权限与会话生命周期。通过接口访问存储和平台能力。 |
| 本地持久化（Swift） | 在事务中保存密文、修订、待同步操作和恢复状态。锁定期间可处理密文。 |
| Apple 平台适配（Swift） | 接入 Keychain、Secure Enclave、系统生命周期事件、CloudKit 和 AuthenticationServices。 |
| 客户端（SwiftUI） | 管理资产、确认敏感操作、查看同步状态、解决冲突和导入导出备份。 |
| SSH Agent 与 `zv`（macOS，Go / Swift） | Go 负责 `zv` 与可独立运行的协议适配，Swift 授权服务持有保险库会话并执行签名或释放选定秘密。 |

资产类型、同步、备份与平台集成采用显式注册的模块。首批扩展随应用签名交付。进程外模块通过版本化协议请求范围受限的操作。插件接口禁止读取 VEK、取得整库明文或绕过用户授权。

## 密钥生命周期

1. 创建保险库时，以系统密码学随机源独立生成 128 位盐和 256 位 VEK。Argon2id 将主密码派生为 256 位包裹密钥，仅用于主密码信封。密码修改使用新盐重包裹 VEK，条目密文保持原样。KDF 参数随格式版本保存，按支持设备实测确定，并在读取不可信文件时检查资源上限。[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)
2. 条目各自采用 AEAD。首版候选为 AES-256-GCM，XChaCha20-Poly1305 保留为格式评审选项。格式规范需明确类型、版本、标识和修订绑定方式、nonce 唯一性及测试向量；认证失败的记录单独隔离。
3. 生物识别启用前先完成主密码解锁。使用 Secure Enclave 生成设备专属的 P-256 私钥保护设备信封，在 Data Protection Keychain 设置设备本地访问约束与 `.biometryCurrentSet`。生物识别变动、硬件不可用或设备信封失效时，回退主密码。解密权限通过受约束的硬件密钥操作取得。[Apple Secure Enclave 指南](https://developer.apple.com/documentation/Security/protecting-keys-with-the-secure-enclave)、[Apple 生物识别约束](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)
4. 设备锁定、睡眠、手动锁定或空闲超时会撤销会话、取消待批准请求并清理敏感缓冲区。空闲超时初始目标为 5 分钟。针对可控的敏感缓冲区检查 `mlock` 的结果，释放前用 `memset_s` 或平台等效方法显式清零。限制 Swift、Go 和系统 API 边界的明文拷贝，并在内存审计中检查运行时与系统 API 可能产生的复制。

历史信封及其旧密码仍可解开其中同一把 VEK，因此泄露恢复需要评估独立的 VEK 轮换与重加密。客户端加密保护内容的机密性和完整性，服务中断、密文删除、回滚以及已解锁设备被控制仍需单独建模。

## 同步与恢复

- 每个条目用不透明 ID 映射到 CloudKit Private Database 自定义记录区的 `CKRecord`。上传应用层密文和同步必需的元数据。标题、资产类型、域名、用户名、备注和秘密保留在密文内。CloudKit 仍可观察记录数量、尺寸、系统时间和访问活动。[Apple CKSyncEngine 文档](https://developer.apple.com/documentation/CloudKit/CKSyncEngine-5sie5)、[Apple 记录区文档](https://developer.apple.com/documentation/cloudkit/ckrecordzone)
- 使用 `CKSyncEngine` 推送与拉取增量，本地持久化引擎状态与待同步操作。应用负责账号切换、幂等重试与提交边界，避免崩溃后丢失已接受修订或把旧账号队列推送到新账号。
- 并发更新，以及离线修改与删除相遇时，保留各方加密修订。CloudKit 返回 `serverRecordChanged` 时先在本地持久化双方版本，并同步待解决的加密修订。用户合并后提交承接各分支的新修订。同步规格需定义墓碑与冲突历史的清理条件。
- `.zvbackup` 是独立的离线恢复格式。首版目标采用独立盐和 Argon2id 派生备份密钥，用 AES-256-GCM 保护版本化快照。恢复时先验证整个快照，再以事务写入，保留用户已有数据，并验证跨设备、离线及错误口令路径。

## 资产与使用入口

| 资产 | 计划支持 |
| --- | --- |
| 密码与 TOTP | 系统凭据扩展按系统版本支持密码和验证码自动填充或复制。本地执行弱密码和复用审计；泄露审计采用用户主动启用的哈希前缀查询，纯离线模式继续支持本地检查。[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) |
| SSH 密钥 | 导入与生成 Ed25519、ECDSA、RSA 密钥，支持公钥与证书。macOS Agent 通过受保护的 Unix socket 接入 `SSH_AUTH_SOCK`，批准后在本机签名，仅返回签名结果。协议规格覆盖本机调用方、请求大小、锁定期间拒绝和 Agent 转发策略。[RFC 9987](https://www.rfc-editor.org/rfc/rfc9987.html) |
| 通行密钥与实体硬件密钥 | 使用 `ASCredentialProviderViewController` 接入通行密钥注册和断言。实体 YubiKey / SoloKey 档案加密记录序列号、PIN、PUK、恢复码与服务清单。软件通行密钥和实体密钥各自具有不同的证明、传输和平台能力，按系统接口验收。[Apple 凭据扩展文档](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller) |
| 笔记与开发者机密 | 加密存储 Markdown、API Token、BIP-39 助记词及环境变量集。`zv run -- npm start` 经本机批准后将选定环境变量交给指定子进程。秘密可能被该进程读取、继承或输出，授权范围以运行命令及所选变量集为界。 |

进程间鉴权和用户确认属于同一授权流程。SSH Agent 不信任未经验证的客户端提示。CLI、日志和同步状态应避免输出秘密，凭据扩展只可获取完成当前请求所需的明文。

## 建议交付顺序

先交付可离线创建、使用和恢复的具名保险箱，再逐箱加入生物识别、iCloud 同步、开发者入口与系统凭据扩展。阶段依赖、同名恢复规则和验收条件以[分阶段实现计划](implementation-roadmap.md)为准。用户操作与跨设备布局见[界面设计](design.md)。

参考实现与行为以公开代码、官方文档和协议标准为准。Bitwarden iOS 可用于研究 Swift 扩展组织，1Password 与 Strongbox 可用于研究本地 SSH Agent 的授权体验和 socket 集成。采用任何外部代码前核对其许可证。[Bitwarden iOS 自动填充扩展](https://github.com/bitwarden/ios/tree/main/BitwardenAutoFillExtension)、[1Password SSH Agent](https://www.1password.dev/ssh/agent)、[Strongbox SSH Agent](https://strongbox.reamaze.com/kb/ssh-agent/ssh-agent)
