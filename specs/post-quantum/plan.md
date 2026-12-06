# 后量子支持 · 架构方案

VaultCore 已在提交 `84e44df` 抽象设备信封、SSH 和通行密钥接口，当前设备信封使用 P-256，通行密钥使用 ES256。首个新增实现是 SEP ML-KEM-768。保险箱条目继续由随机 256 位根密钥（VEK）和 AES-256-GCM 保护，主密码和备份口令继续使用 Argon2id。[现有离线格式](../../docs/offline-format.md)

## 本机设备信封

拟以 `sep-mlkem768` 标识 ML-KEM-768、HKDF-SHA256 和 AES-256-GCM 的固定组合。`protectedKey` 保存 SEP 密封的私钥表示，`peer` 保存 1088 字节 KEM 密文，`wrapped` 保存认证加密后的材料。将 V1、算法、箱 ID 和调用方预期用途按固定编码绑定到密钥派生和 AEAD 认证数据。在 ADR 和测试夹具中固定此编码。P-256 沿用原有编码和认证域。[设备信封接口](../../Core/Sources/VaultCore/DeviceEnvelopeCrypto.swift)

| 授权用途 | 包裹材料 | 系统访问约束 |
| --- | --- | --- |
| Touch ID／Face ID 解锁 | 本箱 VEK | `.biometryCurrentSet` |
| Mac 登录密码解锁 | 本箱 VEK | `.userPresence` |
| Mac 授权查看软件 SSH 私钥 | 专用验证值 | `.userPresence` |
| 系统 AutoFill | 本箱凭据副本密钥 | `.biometryCurrentSet` |

各用途保留 `WhenUnlockedThisDeviceOnly` 和 `.privateKeyUsage`。设置页显示本机对当前用途已登记的算法。设备提供 API、设备能执行该算法、用户批准本次操作，是三个独立判断。

## 接入与提交

1. **创建。** `DeviceUnlockOperations` 将算法和预期用途传入 `DeviceEnvelopeKeyEstablishment`。主密码确认后，在事务外创建信封，用本次系统授权重新打开密钥、解封并核对材料。等长无效 KEM 密文可能仍产生共享秘密，因此必须通过 AEAD 认证。
2. **替换。** `OfflineStore` 在事务内复核会话、主密码信封和原授权记录再提交。允许显式替换仍可用的信封。并发改密、撤销或锁箱时放弃过期结果。[本机授权](../../Core/Sources/VaultCore/DeviceEnvelope.swift)
3. **重设 AutoFill。** 宿主通过 `hostWrap` 取回原凭据副本密钥并重包。主库提交待导入注册后，扩展库才能清除标记。写入和返回断言前复核相应授权代次。两个库各自提交，失败后可重试。[ProviderStore](../../Core/Sources/VaultCore/ProviderStore.swift)
4. **扩展签名。** SSH 的密钥格式和签名分别接入 `SSHKeyFormat`、`SSHSigningKey`。通行密钥接入 `PasskeySigning`，注册按网站偏好选择本机支持的算法，断言使用已登记的算法。SEP ML-DSA 需独立的密封引用和公钥表示，现有引用使用 P-256 公钥点。[SSH 签名](../../Core/Sources/VaultCore/SSHSigning.swift) · [通行密钥](../../Core/Sources/VaultCore/PasskeyCrypto.swift) · [SEP 签名引用](../../Core/Sources/VaultCore/EnclaveSigningKey.swift)

同步和备份保留凭据及修订，本机设备授权留在本机。存储端保留未知算法，Agent 和 AutoFill 在列出或使用身份时检查本机能力。[V1 架构决策](../../docs/adr/pro-asset-storage.md#v1-算法标识与设备能力)

升级只覆盖本次更换的授权用途。其他设备或用途若仍可用 P-256 解出同一 VEK，该入口仍影响整箱安全。怀疑旧材料已泄露时，须另行评估轮换 VEK 和重加密。[算法研究](research.md) · [实施与验收](tasks.md)
