# Secretive 与 ZeroVault 的 SSH Agent 对照

**Secretive 将 SSH 身份托管给硬件并由独立登录项提供签名；ZeroVault 将 SSH 身份纳入加密保险箱，由当前箱、修订状态与本次授权共同控制签名。**

- 上游基准：[Secretive v4.1.0](https://github.com/maxgoedjen/secretive/releases/tag/v4.1.0) / [`main@4a54399`](https://github.com/maxgoedjen/secretive/commit/4a5439939ac42916ed1470f2c5a236a11737004a)（2026-12-09，源码核对，未实机运行）
- 本地基准：ZeroVault `9304b8f`（含三层 SEP 重构；真机验收见[待验收](../implementation-roadmap.md#待验收)）

## Secretive 架构要点

- **独立登录项与 XPC 隔离：** 管理应用经 `SMAppService.loginItem` 注册后台 `SecretAgent.app`，两者经同一 Keychain access group 共享密钥与设置。高风险操作拆分到 4 个独立 XPC 服务：`SecretAgentInputParser`（沙盒解析 agent 请求）、`SecretAgentHostsfileReader`（无沙盒，仅读 `~/.ssh/known_hosts`）、`SecretiveCertificateParser`、`SecretiveUpdater`。`XPCTypedSession`（`~Copyable`）在 Release 构建校验对端 Team ID。[Agent 入口](https://github.com/maxgoedjen/secretive/blob/v4.1.0/Sources/SecretAgent/App.swift) · [XPC 封装](https://github.com/maxgoedjen/secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Sources/XPCWrappers/XPCTypedSession.swift)
- **进程加固与配置保护：** 12 个本地 SPM 模块启用 Swift 6、`.strictMemorySafety()` 与 `-warnings-as-errors`，全目标统一启用 Enhanced Security v2（`hardened-heap`、`checked-allocations`、`dyld-ro`、`no-tagged-receive`）。敏感策略由 `SettingsKit` 存数据保护钥匙串而非 `UserDefaults`。[Package.swift](https://github.com/maxgoedjen/secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Package.swift) · [SettingsStore](https://github.com/maxgoedjen/secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Sources/SettingsKit/SettingsStore.swift)
- **密钥后端与授权：** Secure Enclave 默认新建 ECDSA P-384（`BackportP384`），并支持 P-256 及 macOS 26+ 硬件 ML-DSA-65/87；另有 CryptoTokenKit 智能卡后端。认证先调用 `canEvaluatePolicy`（吞掉主动取消产生的 `kLAErrorAppCancel`）并按策略区分纯生物/用户在场；`4a54399` 已将「首次解锁后」的底层 SEP ACL 与钥匙串统一为 `AfterFirstUnlockThisDeviceOnly`。[SecureEnclaveStore](https://github.com/maxgoedjen/secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Sources/SecureEnclaveSecretKit/SecureEnclaveStore.swift) · [AuthenticationHandler](https://github.com/maxgoedjen/secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Sources/SecretAgentKit/AuthenticationHandler.swift)
- **审批上下文与已知缺陷：** 按对端 PID 追溯发起图形应用，结合载荷解析展示 SSH 登录目标（查 `known_hosts`）或 `SSHSIG` 命名空间，支持批量审批与基于 `CLOCK_MONOTONIC` 的限时授权；但 `session-bind@openssh.com` 目前仍禁用。截至 `v4.1.0`，上游开放 PR 暴露了拆包解析失败（maxgoedjen/secretive#878）、批量审批误删等待项（maxgoedjen/secretive#899）以及客户端断连回写触发 `SIGPIPE`（maxgoedjen/secretive#900）。

## 核心实现对照

| 维度 | Secretive (`v4.1.0` / `4a54399`) | ZeroVault |
| --- | --- | --- |
| 生命周期与套接字 | 独立登录项常驻；单次 `availableData` 直接解析，等待审批时不侦测断连。[SocketController](https://github.com/maxgoedjen/secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Sources/SecretAgentKit/SocketController.swift) | 解锁后可启动 `agent.sock` 和 `cli.sock`。[VaultWorkspace.startSockets](../../macOS/ZeroVault/VaultWorkspace.swift) 管理生命周期。[DeveloperSockets.acceptConnection](../../Core/Sources/VaultCore/DeveloperSockets.swift) 限制帧长为 256 KiB，启用 `SO_NOSIGPIPE`，审批期间检测断连并取消请求。 |
| 调用方校验与转发 | 追踪父进程用于展示；支持常规转发，未启用 `session-bind`。 | [verifyPeer](../../Core/Sources/VaultCore/DeveloperSockets.swift) 校验同一用户和进程签名。普通代理接受 Apple 的 `ssh` 和 `ssh-add`，单密钥代理只接受 Apple 的 `ssh`。检测到转发标记就断连。`zv` 使用独立套接字并校验签名摘要。 |
| 审批与审计 | 逐密钥策略 + 批量审批 + 限时授权；策略存钥匙串，签名后发通知。 | 外部签名逐次批准，锁箱时可在审批中解锁。[waitForSSHApproval](../../macOS/ZeroVault/VaultWorkspace.swift) 最多同时等待 4 个请求，每个限时 45 秒。[DeveloperService](../../Core/Sources/VaultCore/DeveloperService.swift) 复核会话和条目修订，每箱加密保留最近 100 条签名记录。 |
| 证书与公开文件 | 证书独立存钥匙串，按公钥关联多份；维护 `.pub` / `-cert.pub` 供 OpenSSH 选钥。 | 私钥条目可附匹配证书，Agent 仅发布当前箱无冲突且本机可用身份，并由 `SSHPublicKeyFiles` 在私有目录发布/清理按箱 `.pub` / `-cert.pub`。[SSHPublicKeyFiles](../../Core/Sources/VaultCore/SSHPublicKeyFiles.swift) · [SSHIdentity.certificateBlob](../../Core/Sources/VaultCore/SSHIdentity.swift) |
| 算法与恢复 | SEP（默认 P-384、P-256、macOS 26 ML-DSA-65/87）与智能卡，换机需新建并重新登记公钥。 | SEP 支持 P-256 / P-384（三层抽象：[SecureEnclaveP384](../../Core/Sources/VaultCore/SecureEnclaveP384.swift) / [EnclaveSigningKey](../../Core/Sources/VaultCore/EnclaveSigningKey.swift) / [SSHSigning](../../Core/Sources/VaultCore/SSHSigning.swift)），密封引用随条目加密存储不依赖钥匙串；软件 Ed25519 / P-256 / RSA / `ssh-mldsa44-ed25519` 备份恢复可沿用原身份。[备份与 SEP](../vault-format.md#sep-在恢复和同步后的行为) |

## 后量子 SSH 现状

Secretive 的 `ssh-mldsa-65` / `ssh-mldsa-87` 为 SEP 纯 ML-DSA 用户签名（来自 [IETF 草案](https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/)；社区另有 maxgoedjen/secretive#902 探索 `mldsa87-p384`）。ZeroVault 的 `ssh-mldsa44-ed25519` 为软件复合签名，SEP ML-DSA-65 用于 WebAuthn 通行密钥。本机 Apple OpenSSH 10.5p1 与项目 OpenSSH Portable 10.6p1 均未支持纯 ML-DSA 标识；未来若新增 SEP 后量子 SSH 算法，需以实际两端互操作为前提。[SSHCompositeKey](../../Core/Sources/VaultCore/SSHCompositeKey.swift) · [互操作测试](../../Core/Tests/VaultCoreTests/CompositeSSHInteropTests.swift)

## 后续可借鉴项

1. **补齐审批上下文：** 在现有进程、指纹与请求标识旁展示发起图形应用、已识别的 `SSHSIG` 命名空间或本机 `known_hosts` 主机名（仅作展示辅助，不替代现有对端校验与单次批准）。
2. **引入复杂载荷解析时用 XPC 隔离：** 将新增 OpenSSH 载荷解析放入无 VEK / 无签名权限的沙盒 XPC 进程，Release 校验签名要求，保留宿主内的对端校验、授权与断连取消路径。
3. **安全基线加固：** 评估启用 Enhanced Security v2 entitlements 与 `.strictMemorySafety()`；未来若新增影响授权边界的开关，存数据保护钥匙串而非 `UserDefaults`；授权复用窗口统一使用 `CLOCK_MONOTONIC`，可取消的 `LAContext` 先做 `canEvaluatePolicy` 防护。
