# 后量子支持 · 架构方案

Alpha 为四种设备授权提供独立的 SEP ML-KEM-768 信封。保险箱继续用 VEK 和 AES-256-GCM 加密，主密码和备份口令继续使用 Argon2id。其他授权入口仍可解开同一 VEK，轮换根密钥须单独处理。[Alpha 规格](spec.md) · [各用途的密钥与访问约束](../../docs/vault-format.md#设备信封)

## 实现边界

| 模块 | 职责 |
| --- | --- |
| [设备信封](../../Core/Sources/VaultCore/DeviceEnvelopeCrypto.swift) | 按算法和预期用途选择 P-256 或 ML-KEM-768。ML-KEM 解封还须通过 AEAD 认证。字段、绑定串和派生参数见[套件编码](../../docs/adr/pro-asset-storage.md#设备信封的-ml-kem-768-套件)。 |
| [本机授权](../../Core/Sources/VaultCore/DeviceEnvelope.swift) | 确认主密码和系统授权，在事务外创建信封并核对解出的 VEK。提交前复核会话、主密码信封和原授权记录，防止并发锁箱、改密或撤销后写回。 |
| [AutoFill](../../Core/Sources/VaultCore/ProviderStore.swift) | 按凭据判断本机可用性，按箱发布加密副本。重新授权时从 `hostWrap` 取回原副本密钥并重包。主库提交注册后才清除待导入标记。凭据变化时拒绝过期断言。 |
| [通行密钥](../../Core/Sources/VaultCore/PasskeyCrypto.swift) | 注册按网站偏好选择本机可用算法，断言使用凭据记录的算法。支持 ES256 和 ML-DSA-65。ML-DSA 软件凭据保存种子，SEP 凭据保存原始公钥和本机密封引用。 |
| [SSH](../../Core/Sources/VaultCore/SSHSigning.swift) | 密钥格式接入 `SSHKeyFormat`，签名接入 `SSHSigningKey`。复合身份由 libcrux ML-DSA-44 和 CryptoKit Ed25519 签名。密钥交换由 SSH 客户端和服务器协商。 |

硬件通行密钥协商 ML-DSA-65 前，先以禁止交互的临时上下文生成并重开一把该算法的 SEP 密钥，核对公钥。探测失败时继续检查网站列出的后续算法，软件凭据独立按网站偏好协商。

新 V1 记录显式写入算法。同步和备份传递加密修订，快捷解锁授权留在本机。两台设备是否支持同一算法、是否持有凭据绑定的 SEP、用户是否批准本次操作，分别判断。[恢复和同步场景](../../docs/vault-format.md#sep-在恢复和同步后的行为)

[算法选型依据](research.md) · [实施任务和发布验收](tasks.md)
