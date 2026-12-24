# Pro 资产的存储与授权

## SEP 密钥

SEP SSH 密钥和已登记的设备绑定通行密钥由原设备的 Secure Enclave 签名。加密修订保留 SSH 或通行密钥类型，包含公钥和设备密封引用。实体密钥的恢复文本不参与条目类型判断。软件与硬件通行密钥都用 none attestation；软件凭据在系统凭据扩展中设置 `BE+BS`（`0x18`），扩展不再提供 SEP 通行密钥注册。[同机恢复与异机同步](../vault-format.md#sep-在恢复和同步后的行为) · [macOS 设备所有者验证与通行密钥 ADR](macos-device-owner-auth-and-passkey-backup.md)

## V1 算法标识与设备能力

V1 设备信封和通行密钥必须提供 `algorithm`。缺失时拒绝解封或签名。

解码保存算法标识及载荷，签名和解封各自在执行前检查本机支持。不可用的通行密钥仍可随修订同步和备份，系统填充跳过不可用项。不可用的本机设备信封由用户重新授权替换。重设系统填充时，宿主用解锁会话访问原凭据副本密钥，再创建新的设备信封，保留待导入的凭据。

### 设备信封的 ML-KEM-768 套件

V1 的 `sep-mlkem768` 在 `protectedKey` 保存 SEP 的密封私钥表示，在 `peer` 保存 1088 字节的封装密文。绑定串为 `ZeroVault/device/1/sep-mlkem768/<UUID>/<purpose>` 的 UTF-8 字节。UUID 使用 Foundation 的大写带连字符形式，无结尾斜杠或换行。以解封共享秘密为 HKDF-SHA256 输入，使用空盐、绑定串作为 info，派生 32 字节密钥。`wrapped` 是 CryptoKit AES-256-GCM 的 combined 表示，认证数据使用同一绑定串。用途由调用方指定，编码为 `biometric-unlock`、`mac-unlock`、`ssh-private-key` 或 `autofill`。以其他用途解封时认证失败。P-256 沿用原派生和认证域。[固定派生夹具](../../Core/Tests/VaultCoreTests/MLKEMEnvelopeTests.swift)

按用途设置访问约束，重新打开密封引用并核对解出的 VEK、SSH 验证值或 AutoFill 副本密钥后提交。Mac 设置还复核会话、主密码信封和原授权记录。其他设备或用途若仍可解开同一 VEK，其保护强度单独评估。

## SSH 授权

SEP SSH 密钥创建时固定访问约束。旧记录以及已登记的硬件通行密钥使用 `.biometryCurrentSet`。Mac 上新建的 SEP SSH 密钥统一使用 `.userPresence`，以便合盖或无 Touch ID 时使用登录密码。代理逐次验证密钥的策略，并使用同一授权上下文签名。

P-384 SSH 密钥与 P-256 采用一致的设备密封模型，不写入系统钥匙串：由 Security.framework 的 Secure Enclave token 生成非持久化密钥，条目保存 `sep-p384:` 引用（含不透明 token 对象引用 `toid`、公开点、设备名与签名策略）。保存与签名前均通过 `toid` 重新打开密钥并校验 token 与公开点；签名采用 `ecdsa-sha2-nistp384`（SHA-384 + 两个 SSH `mpint`）。[RFC 5656](https://www.rfc-editor.org/rfc/rfc5656#section-3.1.2) · [Secretive P-384 实现](https://github.com/maxgoedjen/secretive/blob/v4.1.0/Sources/Packages/Sources/SecureEnclaveSecretKit/BackportP384.swift)

备份和同步直接使用同一修订格式。原设备无法再打开密封引用时，档案保留公钥，需重新生成并登记。

软件 SSH 签名要求本机验证（macOS 为设备所有者验证）与本箱 VEK。代理在返回签名前核对会话和条目修订。锁箱后保留本机监听和可用身份的公钥投影，原连接和授权会回收。前台终端的有效签名请求可唤起新的解锁和逐次授权，后台请求等待用户从菜单栏打开。CLI 秘密交付仍仅接受已解锁会话。切箱或显式停止代理结束监听。软件私钥的查看与复制使用独立授权。[设备信封](../vault-format.md#设备信封)

### 本机 SSH 签名历史

每箱 SQLite 的独立表保存最近 100 次匹配到唯一密钥的请求结果。CryptoKit HKDF-SHA256 从本机钥匙串保护的目录密钥派生审计专用密钥，域包含格式版本和箱 UUID。AES-GCM 验证该域和记录；读取接口还核验解锁会话。该密钥与保险库根密钥独立，使锁态也能记录拒绝、超时和取消。签名用途只保存[请求格式分类](../../Core/Sources/VaultCore/SSHRequestPurpose.swift)。解析出的登录名、主机名、自定义命名空间、签名消息、签名值与私钥不写入历史。审计事务失败时签名请求失败，原有密文保留。历史不进入 iCloud 或备份，旧箱按需创建审计表。

## CLI 和 MCP 授权提交

审批与系统验证可以挂起。返回后由 VaultStore 复核会话、修订和撤销状态，再同步提交授权和审计。长期规则与交付记录共用 SQLite 事务，会话授权在审计提交后更新。失败时拒绝交付，不产生新权限。撤销按相反顺序处理，先停止访问，再记录结果。审计失败时保留撤销效果并提示用户核对。

锁箱和替换解锁会话共用清理路径。MCP 命令按连接和授权编号核对有效性。取消在途申请后丢弃迟到结果，已交付的凭证无法收回。[命令执行与凭证交付](mcp-command-execution.md) · [故障与撤销测试](../../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift)

## 离线钱包

一个加密的 `seed` 修订里保存 12 词或 24 词的 BIP-39 助记词，以及 ETH、BTC 和 SOL 的主网收款地址。附加口令为空。ETH 地址用 EIP-55，BTC 用 BIP-84，SOL 用 SLIP-0010 路径 `m/44'/501'/0'/0'`。生成和派生使用系统随机源和固定版本的 Trezor Crypto，算完清零种子字节和 C 层派生的私钥节点。[第三方源码清单](../../Core/Sources/CWallet/UPSTREAM.md)

保存钱包或验证恢复信息前，先验证本箱设备信封。收款地址索引只接受当前箱内无冲突的最新修订。核心按批次读取当前版本，从助记词重新派生三条链的地址，逐字节核对后返回派生结果。读取失败时允许重新加载，核对不符时停用该条目的收款地址。搜索、详情和复制共用核验结果，锁箱或切箱时清空。查看助记词要先通过本机验证（macOS 为设备所有者验证），再按住按钮。[钱包回归](../../Core/Tests/VaultCoreTests/WalletTests.swift)
