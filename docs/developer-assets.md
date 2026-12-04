# 使用开发者资产和系统填充

## 从 macOS 试用

1. 解锁「工作」，新建「SSH 私钥」，选择「软件密钥」和 Ed25519。生成后可填写邮箱或名字作为公钥注释。导入带注释的 OpenSSH 密钥时会带入已有注释。注释可随时编辑，显示、复制公钥及 `/usr/bin/ssh-add -L` 都会带上已填写的注释。另建「环境变量集」并命名为「开发」，输入一行 `APP_MODE=fixture`。
2. 在软件 SSH 密钥详情点击「启用生物识别以签名」，输入主密码完成本箱设置。随后点击「模拟 git push / SSH 签名」，由系统 ssh-add 发起挑战并验签。每次软件密钥签名会请求生物识别并验证本箱设备信封。录入信息变化导致信封失效时，可在「保险箱操作」中重新设置本箱生物识别。
3. 要从终端调用代理，打开「本机 SSH 与 CLI」查看两条套接字路径及所附 `zv` 的路径。把 `SSH_AUTH_SOCK` 设为窗口所示的值，运行 `/usr/bin/ssh-add -L` 查看公钥。使用系统 SSH 连接自己的服务时，在本机核对箱名、条目和签名请求。用户证书可作为同一条 SSH 私钥的可选字段保存。已保存的私钥只读，轮换密钥时新建条目。
4. 把 `ZV_SOCKET` 设为窗口所示的 CLI 套接字，把应用内的 `zv` 所在目录加入当前终端的 PATH，再运行下面的示例。若已设置 `ZV_VAULT`、`ZV_SET`，可以使用简写 `zv run -- 命令`。

```sh
zv run --vault 工作 --set 开发 -- /bin/sh -c 'test "$APP_MODE" = fixture'
```

命令成功时以 0 退出。授权面板显示解析后的可执行文件、参数、目录、保险箱、变量集和变量名。变量值进入所批准进程的环境，该进程及其后代可以读取或自行记录这些值。锁箱或切箱会关闭代理并撤销未完成的授权；已启动的外部进程拥有自己的环境。

| 资产 | 当前行为 |
| --- | --- |
| SSH | 生成 Ed25519、ECDSA P-256、RSA 3072。导入 Ed25519 种子、未加密 OpenSSH Ed25519/P-256、P-256 PEM、PKCS#1 RSA PEM，以及未加密的 PKCS#8 Ed25519、RSA 和 P-256 私钥。可通过文件面板导入私钥和配套用户证书。选择「SSH 公钥或用户证书」可独立保存公开材料并查看指纹。SSH Agent 只列出有私钥的身份。RSA 签名使用 SHA-256/512。套接字校验本机 UID 和进程签名，接受系统 ssh、ssh-add，CLI 则验证宿主二进制中固定的已签名 `zv` 身份，并在交付前重新校验对端。签名授权显示本地请求进程，不能据此识别远端主机。 |
| TOTP | 输入 Base32 或 otpauth TOTP 地址，支持 SHA-1/256/512。复制使用本机剪贴板，最长 30 秒，验证码临近到期时缩短有效期。 |
| 安全笔记、API Token | 笔记支持 Markdown 标题、列表、引用、行内样式和等宽代码块。Token 输入时遮挡，可单独复制。 |
| 实体安全密钥、助记词 | 记录序列号、绑定服务、PIN、PUK 与恢复码。查看受保护字段时逐次授权。助记词按 BIP-39 校验词数与校验和，每次显示一个词，支持英文、简体中文、繁体中文。词表及许可证随 Swift 包分发。[上游词表](https://github.com/trezor/python-mnemonic/tree/d4b106cdec196202d44628026fcb8fedc8ea50c1/src/mnemonic/wordlist) |
| 登录密码 | 在条目编辑器的「生成随机密码」中选择 24 位字母数字，或加入符号。密码通过系统随机源在本机生成，使用大写字母、小写字母和数字。复制后可到网站设置新密码，再保存条目。取消编辑可保留原密码。 |
| 密码审计 | 在本机识别少于 12 个字符、跨条目复用，以及整串由重复片段或连续字母、数字构成的密码。重复检查识别长度 1 至 4 的片段至少重复 3 次，序列支持顺序、逆序和循环，两种检查均从 6 个字符开始。点选审计结果可打开对应条目。本地泄露检查使用用户选定的 SHA-1 前缀目录，只读取对应的五位大写十六进制文件（如 `ABCDE.txt`），支持后缀或完整哈希加出现次数。文件缺失、损坏或超过 4 MiB 时提示未完成。选择联网查询时，客户端将 SHA-1 的前五位发送到启用响应填充的范围接口，在本地匹配余下部分。服务可见请求来源与前缀。[Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) |

宿主在编译时固定所附 `zv` 各架构的签名摘要。CLI 校验服务端 bundle 的签名与嵌套代码，并核对运行中的对端及签名团队。命令文件在审批期间发生可观察的变化时，CLI 取消执行。仍应仅为信任的命令和工作目录授权。

## 配置 Apple 系统能力

默认构建使用本地开发标识。连接系统填充与 iCloud 时，在开发团队注册宿主 App ID 及其 `.credentials` 扩展 App ID，使两者的描述文件都包含 AutoFill Credential Provider、同一 App Group 和共享 Keychain Group。为宿主另外配置 CloudKit 私有容器与推送。用项目级构建设置或本地 xcconfig 给两个目标传入团队真实标识。

| 构建设置 | 取值 |
| --- | --- |
| DEVELOPMENT_TEAM、ZV_MAC_IDENTITY | 开发团队 ID 与 macOS 开发签名身份（例如 Apple Development） |
| ZV_APP_IDENTIFIER | 宿主 App ID 的 Bundle Identifier |
| ZV_APP_GROUP、ZV_KEYCHAIN_GROUP | 已注册的 App Group 标识、含团队前缀的共享钥匙串组全名 |
| ZV_CLOUD_CONTAINER、ZV_PUSH_ENVIRONMENT | iCloud 容器标识，以及与描述文件匹配的 development 或 production |
| ZV_HOST_ENTITLEMENTS | macOS 填 Signing/Host.entitlements；iOS 用按 SDK 区分的设置填 Signing/Host-iOS.entitlements |
| ZV_PROVIDER_ENTITLEMENTS | Signing/CredentialProvider.entitlements |

系统设置中启用 ZeroVault 为自动填充提供者，再在解锁的箱中选择「启用本箱系统填充」。登录与验证码条目需填写服务域名。系统获得匹配所需的域名、账号和凭据标识；扩展中的秘密副本使用逐箱设备授权加密。扩展仅发布无冲突的匹配条目。通行密钥支持 ES256 注册和断言，注册先持久化到共享加密目录，再回传给系统；宿主解锁后导入该修订。可跨设备同步的软件通行密钥使用 none attestation。依赖物理安全密钥证明或特定认证器的服务有独立要求。

在签名设备上按顺序验收密码填充、取消、注册通行密钥、宿主退出后登录、删除凭据以及跨箱同域选择。系统验证码填充需要 macOS 15 或 iOS/iPadOS 18 及以上。开发版的命令行回归只覆盖本地协议、加密和持久化；浏览器与系统设置里的完整交互需要已签名的设备。[Apple 凭据扩展](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller)
