# ZeroVault 后量子支持实施方案

**提案草稿 · 2026-12-06** · [功能规格](spec.md)

整个 Alpha 采用**单一 V1 格式**。设备信封用算法字段区分 P-256 和 ML-KEM，跨设备迁移和同步以运行同一 Alpha 为前提。首期交付逐箱的 **Secure Enclave ML-KEM-768 设备授权**，第二期支持 **SSH 后量子用户身份签名**，第三期支持 **ML-DSA 通行密钥**。两项签名可并行验证，发布各自取决于协议互操作和异构设备测试。

## 技术背景与影响范围

- `VaultCore` 负责密钥和授权。宿主 App 与 AuthenticationServices 扩展共用核心库。SSH Agent 在 Swift 内处理签名和本机请求，Go CLI 通过现有受限接口获取获批数据。存储使用 SQLite、钥匙串和 CloudKit 私有数据库。 [架构](../../docs/architecture.md)
- 当前设备信封用 Secure Enclave P-256，主密码信封用 Argon2id 派生包裹密钥，修订用 256 位 VEK 做 AES-256-GCM 认证加密。设备信封只在本机保存，更换本机授权算法只需重包根密钥或该用途的密钥材料。授权状态按设备和用途显示。 [离线格式](../../docs/offline-format.md#设备信封) · [NIST 后量子密码 FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)
- 当前宿主 target 声明 macOS／iOS 26.6，工程级默认和 `VaultCore` 包声明 macOS 14／iOS 17。阶段 0 核对宿主、扩展和包的实际构建目标。ML-KEM／ML-DSA 需检查系统可用性，并验证具体硬件和访问约束。 [Xcode 工程](../../macOS/ZeroVault.xcodeproj/project.pbxproj) · [包配置](../../Core/Package.swift) · [Apple CryptoKit 后量子示例](https://developer.apple.com/documentation/CryptoKit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows)

## 代码架构与模块扩展

| 模块 | 拟调整的接口和职责 |
| --- | --- |
| [DeviceEnvelope / DeviceUnlockOperations](../../Core/Sources/VaultCore/DeviceEnvelope.swift) | 复用现有硬件操作的注入点。核心按箱和用途创建、打开、检查信封。V1 格式校验、算法分派、派生和 AEAD 校验集中在此。统一返回本机可用及当前启用的算法，供宿主和扩展使用。 |
| [OfflineStore](../../Core/Sources/VaultCore/OfflineStore.swift) | 沿用逐箱授权和会话校验。由保险库核心核对主密码，编排每项本机授权的启用、更换和错误恢复。SwiftUI 读取状态，并从现有设置入口发起操作。 |
| [ProviderStore](../../Core/Sources/VaultCore/ProviderStore.swift) | 增加单独的凭据副本信封替换操作。宿主通过现有 `hostWrap` 取得副本密钥，扩展依旧只通过自身设备信封解封该副本，使用记录代次控制并发。 |
| [SSHIdentity](../../Core/Sources/VaultCore/SSHIdentity.swift) 与 [Agent](../../Core/Sources/VaultCore/DeveloperService.swift) | 新算法的密钥解析、签名和 SSH 编码集中在 `SSHIdentity`。Agent 继续按对端、当前会话、条目修订和请求授权。公钥列出和签名共用相同的算法定义，防止两条路径对密钥格式的判断分离。 |
| [VaultPasskey](../../Core/Sources/VaultCore/Passkey.swift) 与 [凭据扩展](../../macOS/CredentialProvider/CredentialProviderController.swift) | 通行密钥记录携带签名算法。扩展在注册时传递网站允许的算法，由核心选择可用方案。公钥编码、签名和验证输入的构造由核心负责，登录使用凭据存储的算法。 |
| [条目模型](../../Core/Sources/VaultCore/Model.swift)、[同步](../../Core/Sources/VaultCore/SyncStore.swift) 与 [备份](../../Core/Sources/VaultCore/OfflineStore.swift) | V1 签名条目携带算法标识和凭据载荷。读取条目、验证修订和判断本机能否签名是各自独立的操作。数据验证和备份恢复复用现有认证与事务，签名实现可用性只影响使用和发布凭据。 |

模块接口以现有调用方为准。设备信封统一版本分派和错误语义，SSH 与 WebAuthn 分别拥有各自的算法标识和编码。只有在后续签名实现确实共享硬件密钥生命周期时，再从 [EnclaveSigningKey](../../Core/Sources/VaultCore/EnclaveSigningKey.swift) 提炼共用接口。

### 设备信封与迁移契约

- **V1 格式。** `version` 固定为 `1`，新信封总是写入字符串 `algorithm`。此前缺少该字段的 V1 信封按 P-256 读取。V1 的 `peer` 字节字段承载算法对应的封装数据，P-256 存临时对端公钥，拟接入的 ML-KEM-768 存 KEM 密文。读取保留未知算法标识和载荷，解封时再判断本机支持。解封须检查载荷并通过 AEAD 认证。新增算法的派生与认证数据应绑定版本、算法、箱 ID 和用途。 [Apple 密钥接口](https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768/privatekey) · [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
- **用途和访问约束。** 生物识别与 AutoFill 使用 `.biometryCurrentSet`，Mac 登录密码授权使用 `.userPresence`。两者保持设备绑定和 `.privateKeyUsage`。登录和生物识别信封可包裹 VEK，查看 SSH 私钥的信封只包裹专用验证值，AutoFill 信封只包裹凭据副本密钥。每种用途分别验证，后台和扩展均遵守各自的授权上下文。
- **主库事务。** 用户确认主密码后，逐个为所选用途创建并实际解封信封，核对材料。沿用 `updateUnlockSettings`，在事务外完成系统授权，再核对会话、主密码信封和原授权记录后一次替换。保留原确认周期和未启用状态。失败或竞争时保留仍有效的授权。
- **凭据库事务。** 扩展只发布本机可用信封的凭据副本。重新启用系统填充时，宿主用 `hostWrap` 解出原副本密钥，替换该箱的外层信封。写入前核对待替换的信封、副本密钥与当前 `generation`。先把待导入注册提交到主库，再清除待导入标记。主库和凭据库独立提交，设置中按实际结果显示并允许重试失败的一边。后续若支持对仍可用的信封主动轮换算法，应在通行密钥签名返回前复验本次解封的代次。
- **设备间迁移与恢复。** 下载同步箱先用主密码，恢复备份先用备份口令。目的设备随后按能力创建自己的 V1 本机信封，选择 ML-KEM 或 P-256。缺少硬件授权能力时使用主密码，系统填充保持未启用。已创建的信封按所记录的算法解封，失败时回到主密码与重新授权流程。

### 签名条目与协议契约

- **SSH。** 传输密钥交换由 `ssh` 和 `sshd` 协商，实际协商结果单独验证。用户签名以 OpenSSH 10.6 启用的 `ssh-mldsa44-ed25519` 为目标。本机 OpenSSH 10.5p1 列出了 ML-KEM 密钥交换和带 `@openssh.com` 后缀的实验签名，因此验收使用可识别正式标识的固定构建。当前 Apple SDK 的 CryptoKit 接口提供 ML-DSA-65／87，阶段 0 验证可在核心进程内调用、支持 ML-DSA-44 和上下文参数的经审查实现，OpenSSL EVP 是候选。先交付用户公钥登录，确保公钥、私钥导入和复合签名编码与目标 OpenSSH 互通。新公钥登记成功后，由用户撤销旧公钥。 [OpenSSH 后量子密钥交换](https://www.openssh.org/pq.html) · [OpenSSH 10.6](https://www.openssh.org/releasenotes.html#10.6) · [IETF SSH 复合签名草案](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs) · [OpenSSL EVP ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
- **通行密钥。** 新记录的 `algorithm` 写入 COSE 整数，原先无标识的 V1 记录按 ES256（`-7`）读取。保留未知标识及其凭据载荷，设备绑定按存储形态判定。创建时与网站请求及设备能力取交集，登录时按已登记算法签名。首个后量子候选是 ML-DSA-65（`-49`），接入时用现有支持长字节串的 CBOR 编码，按 RFC 9964 输出 AKP 公钥。SEP 签名单独验收。原 ES256 凭据在网站支持后重新登记。 [WebAuthn 算法协商](https://www.w3.org/TR/webauthn-3/#dictdef-publickeycredentialparameters) · [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html#section-8.1.1) · [Apple 凭据注册算法列表](https://developer.apple.com/documentation/authenticationservices/aspasskeycredentialrequest/supportedalgorithms)
- **跨设备保真。** 同一 Alpha 在所有受支持设备上都能读取凭据元数据并校验载荷结构。设备缺少签名实现或本机密钥时，保留凭据密文、算法和修订，详情显示不可用原因，Agent 和 AutoFill 跳过对应条目。可移植凭据在具备所需算法的设备上恢复后可再使用。设备绑定凭据在其他设备仅呈现档案，即使两台均支持该算法也须在原设备签名。不同设备对同一凭据的本机可用状态留在本地，合并时只比较条目与修订。 [现有 SEP 编码决定](../../docs/adr/pro-asset-storage.md#sep-密钥) · [同步提交](../../docs/cloud-sync.md#提交与兼容)

## 实现阶段与退出条件

| 阶段 | 交付 | 进入发布的条件 |
| --- | --- | --- |
| 0 · 平台与互操作验证 | 用合成数据验证 Apple 的 ML-KEM 解封、ACL 及扩展进程访问。记录构建目标、系统和机型。确认 OpenSSH 的实际构建、可用的 ML-DSA-44 依赖、以及 WebAuthn 测试网站和浏览器组合。 | 每条路径都有已复现的支持组合和明确的错误表现。V1 载荷、算法绑定和异构设备行为记录为 ADR。签名互操作未验证可独立延期。 |
| 1 · 设备信封 | 实现 V1 的 P-256 和 ML-KEM 两种算法载荷，接入逐箱设备授权及凭据副本信封替换。设置页显示使用中的算法和恢复状态。 | 两种算法的创建与解封、取消、重试及异构设备的同步和备份恢复通过。各设备上的四种用途按实际能力显示并通过真机授权。 |
| 2 · SSH 签名 | 接入复合签名实现与密钥条目，验证 Agent 列出、签名和服务器公钥登记。 | 独立实现能验签，经 ZeroVault Agent 实际登录成功。现有 SSH 类型和授权回收通过。算法不可用的设备仍能同步、备份并保留凭据。 |
| 3 · 通行密钥 | 加入算法协商、COSE 编码、签名和扩展注册流程，验证软件与 SEP 模式。 | 在宣布支持的组合上完成注册和登录，复验 ES256 与待导入注册恢复。软件凭据可在支持同一算法的设备上恢复使用，设备绑定凭据在异机保留档案。 |

## 验收测试

自动化在 Mac 上运行 `./scripts/test.sh`，用现有 VaultCore、工作区和 Go CLI 套件做全量回归。以系统替身覆盖状态机和故障注入，以签名真机验证 ACL 和跨进程行为。保存构建版本、系统、机型、启用算法、步骤与结果；运行日志和夹具仅用合成数据。 [现有测试入口](../../scripts/test.sh) · [真机验证基线](../../docs/implementation-roadmap.md#待验收)

| 验收项 | 操作与通过标准 | 环境 |
| --- | --- | --- |
| 信封格式和认证 | 新记录显式写算法，已有未标记 V1 信封按 P-256 读取。未知算法原样往返，解封失败后用主密码重新启用目标授权。拒绝类型错误的标识和认证失败的载荷。接入 ML-KEM 后验证被修改的箱 ID、用途、版本、KEM 密文或认证标签。 | VaultCore |
| 本机授权与撤销 | 各自覆盖启用、更换算法、取消、主动锁定、休眠、认证超时、并发改密／撤销、提交失败和重启。任何失败后，主密码有效且已提交数据完整。重新录入指纹或面容后按既有策略重新授权。 | 状态机测试 + 配备 Touch ID 的 Mac、Face ID 的 iPhone、声明支持的 iPad |
| Mac 登录密码与 SSH 查看 | 两条授权单开、同开、分别撤销。过期按主密码确认。SSH 查看信封只能核对专用验证值，无法据此建立解锁会话。回归依赖设备授权的软件 SSH 签名、敏感备份导出及钱包操作。 | VaultCore + Mac 真机 |
| AutoFill 和并发注册 | 更换本机授权算法前后填充密码、TOTP 并使用通行密钥。不可用信封只影响该箱，重新启用后该箱可继续发布。跳过不支持的通行密钥，同箱其他凭据仍可填充。保持更换算法、注册和禁用的并发检查。在主库写入后、清除待导入标记前重启，待导入记录只入库一次。 | ProviderTests + 带团队签名的宿主和扩展 |
| 异构设备同步与恢复 | 以同一 Alpha 运行 A（ML-KEM）和 B（仅 P-256），双向下载和恢复同一个箱。两端创建算法不同的 V1 本机信封，核查同步和备份中无本机信封。覆盖缺少可用硬件、离线冲突与重放、恢复失败及重试。 | OfflineTests、CloudSyncTests + 两台签名 CloudKit 设备，缺少硬件的场景用设备或替身补充 |
| 凭据跨设备验证 | 在 A 创建可移植后量子凭据，经 B 同步、修改非密钥元数据、备份并恢复回 A，核对凭据 ID、公钥、算法与原载荷。B 无相应算法时保持条目可见且不列入 SSH Agent／AutoFill，普通凭据仍可用。另验设备绑定凭据在第二台支持同一算法的设备上仍不可签名。 | 同一 Alpha 的异构设备 + SSH／WebAuthn 测试端 |
| SSH 互操作与授权 | 用 `ssh -Q kex`、`ssh -Q key` 确认构建能力，用测试连接日志记录实际的 KEX 和用户签名算法。使用实际的 `ssh`／`sshd` 验证新公钥登录。覆盖被修改的签名、多身份列表和报文上限，以及取消、锁定、超时或修改修订后 Agent 拒绝签名。用现有 Ed25519／ECDSA／RSA 做回归。 | DeveloperTests + 本地测试 sshd + 目标 OpenSSH 构建 |
| WebAuthn 互操作 | 网站分别提供仅 ES256、仅 ML-DSA 以及两者。在通过的组合中完成注册与登录，并让独立验证器验签。验证大于 255 字节的 CBOR 载荷、错误 RP 或挑战、系统不支持及再次注册。另一台设备只能查看设备绑定凭据档案。 | ProviderTests + 测试网站、目标浏览器与签名真机 |

发布说明逐项标明实测能力、支持范围和恢复路径。主密码离线恢复、最小权限、锁定撤销，以及 V1 数据完整性和失败恢复作为各阶段共同的章程检查项。 [项目章程](../../.specify/memory/constitution.md)
