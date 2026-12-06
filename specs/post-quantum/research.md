# 后量子算法选型依据

核对日期为 2026-12-06。设备信封和 SSH 传输使用密钥建立算法，SSH 用户身份和通行密钥使用签名算法。前者应对今天留存密文、未来尝试解密的风险，后者应对未来伪造身份签名的风险。[NIST 迁移指南](https://csrc.nist.gov/pubs/ir/8547/final)

## 本机信封选 ML-KEM-768

| 参数集 | NIST 安全类别 | 公钥 | 封装密文 |
| --- | --- | --- | --- |
| ML-KEM-512 | 1 | 800 字节 | 768 字节 |
| ML-KEM-768 | 3 | 1184 字节 | 1088 字节 |
| ML-KEM-1024 | 5 | 1568 字节 | 1568 字节 |

Apple 为 768 和 1024 提供 SEP 接口。768 可沿用硬件私钥和系统授权，比 1024 每个信封少 480 字节封装密文。KEM 产生共享秘密，VaultCore 用它派生包裹密钥，对 VEK 等材料做认证加密。ML-KEM 对部分无效密文采用隐式拒绝，只有认证解密成功才能接受明文。[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [Apple SEP ML-KEM-768](https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768/privatekey)

X-Wing 将 ML-KEM-768 与 X25519 组合。CryptoKit 为它提供独立接口；本机信封需要的是 SEP 私钥和按用途授权。若把同一 VEK 分别包裹给两个算法，任何一条可用路径都能解开它。混合 KEM 的组合和编码应遵循相应规范。[Apple X-Wing](https://developer.apple.com/documentation/cryptokit/xwingmlkem768x25519) · [NIST SP 800-227 §4.6](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf#page=35)

**平台证据。** 本地 Xcode 27.2 已对 macOS 14／iOS 17 编译目标完成类型检查，在 26.0 可用性保护下可引用 SEP ML-KEM-768 的封装、持久引用重开和解封 API，以及 SEP ML-DSA-65 签名 API。通用 SEP 可用性无法证明具体机型、访问约束或扩展进程可完成操作，须以签名构建实测。[Apple 后量子工作流](https://developer.apple.com/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows)

## SSH 传输和身份验证

- **传输。** 目标 KEX 为 `mlkem768x25519-sha256`。客户端与服务器完成协商，Agent 负责后续用户签名。握手日志中的 KEX、服务器主机密钥和用户身份算法各自说明不同的保护范围。[OpenSSH 后量子说明](https://www.openssh.org/pq.html) · [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html)
- **用户签名。** 目标为 OpenSSH 10.6 的 `ssh-mldsa44-ed25519`。本机 10.5p1 仅列带 `@openssh.com` 后缀的实验签名标识。实现需固定目标构建，核对复合公钥编码、签名输入、ML-DSA 上下文和双组件验证。草案中的裸复合公钥为 1344 字节，签名为 2484 字节，SSH 帧另计。[OpenSSH 10.6](https://www.openssh.org/txt/release-10.6) · [IETF SSH 复合签名草案](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01)
- **实现依赖。** 此次核对的 Apple SDK 提供 ML-DSA-65／87，缺少 ML-DSA-44。Alpha 固定使用 OpenSSH 10.6p1 分发的 libcrux 可移植 C 实现处理 ML-DSA-44，经 CryptoKit 生成 Ed25519 组件。升级时需复跑 OpenSSH 双组件验签和登录测试。[源码版本与许可证](../../Core/Sources/CMLDSA44/UPSTREAM.md)

## 通行密钥选 ML-DSA-65

RFC 9964 定义 COSE 算法 `-49`。注册公钥使用 AKP（`kty = 7`），标签 `-1` 保存 1952 字节原始公钥。断言对 `authenticatorData || clientDataHash` 签名，ML-DSA 上下文为空，原始签名为 3309 字节。软件种子按私钥保护。SEP 实现保存本机密封引用。[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html#section-3) · [WebAuthn 断言](https://www.w3.org/TR/webauthn-3/#sctn-op-get-assertion) · [Apple SEP ML-DSA-65](https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa65/privatekey)

AuthenticationServices 的注册请求可以传入算法列表。能表达整数标识只证明 API 可表示该值。仍需观察浏览器和系统将网站提供的 `-49` 传给扩展，网站保存 AKP 公钥并用其验证后续登录。已登记凭据由其自身算法决定如何签名。[Apple supportedAlgorithms](https://developer.apple.com/documentation/authenticationservices/aspasskeycredentialrequest/supportedalgorithms) · [WebAuthn 注册参数](https://www.w3.org/TR/webauthn-3/#dom-publickeycredentialcreationoptions-pubkeycredparams)

## 其他候选的取舍

HQC 提供不同于格的 KEM 安全假设，可在标准与平台接口成熟后复评。SLH-DSA 已标准化，但签名体积较大，缺少本项目目标协议和 SDK 的直接接入路径。有状态哈希签名（LMS／XMSS）要求签名索引永不重用，与多设备并发、备份回滚及独立恢复的语义冲突。[NIST HQC 选型](https://csrc.nist.gov/pubs/ir/8545/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final)
