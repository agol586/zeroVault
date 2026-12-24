# ADR：macOS 统一设备所有者验证与通行密钥备份标志

**状态**：已采纳 · **日期**：2026-12-24

## 背景

1. **无 Touch ID / 合盖 Mac 受阻**：此前 macOS 上的基础设备信封（`.biometricUnlock`）、系统自动填充信封（`.autoFill`）及新建硬件 SSH 密钥默认使用 `.biometryCurrentSet` 与 `.deviceOwnerAuthenticationWithBiometrics`。在 Mac mini 或合盖 MacBook 上，解锁、查看助记词、导出备份、访问软件 SSH 私钥、自动填充和通行密钥注册均无法完成。
2. **通行密钥注册被系统拒绝（`AuthorizationError Code=14`）**：2026-12-23 真机验收（macOS 27.3.1 / Chrome 159）中，Apple `AuthenticationServices` 凭据提供扩展拒绝了仅设置 `BE=1`（`0x08`）的软件通行密钥和 `BE=0/BS=0` 的 SEP 硬件通行密钥。Apple 凭据提供扩展框架要求第三方注册时同时设置 `BE=1` 与 `BS=1`（`0x18`）。若在扩展中阻塞等待云端实时确认，则纯本地箱和离线状态无法注册，且 30 秒跨进程等待容易超时留下孤儿凭据。

## 决定

### 1. macOS 统一设备所有者验证（`.userPresence` + `.deviceOwnerAuthentication`）
- macOS 上 `.biometricUnlock`、`.autoFill`、`.macUnlock`、`.sshPrivateKey` 均使用 `.userPresence` 访问控制，授权策略统一为 `.deviceOwnerAuthentication`（系统优先调用 Touch ID，不可用时回退 Mac 登录密码）；iOS 保持 `.biometryCurrentSet`。
- `DeviceEnvelope` 记录 `allowsDevicePassword: Bool?`（创建 `.userPresence` 信封时置为 `true`）。已有仅生物识别的旧信封（`allowsDevicePassword != true`）在保险箱设置、环境检测与凭据扩展中明确提示凭主密码重新登记。
- macOS 新建 SEP 硬件 SSH 密钥统一采用 `.deviceOwner` 策略；已创建的旧 `.biometrics` 硬件私钥因 ACL 不可变，保留原设备与 Touch ID 约束。

### 2. 软件通行密钥本地即时注册与 `BE+BS` 标志
- 软件通行密钥在注册（`0x5d`）与断言（`0x1d`）中统一设置 `BE+BS`（`0x18`），扩展验证设备所有者后即写入加密待导入记录、刷新系统索引并答复系统，不阻塞等待云同步。
- 主应用按保险箱自身配置异步完成云同步或由用户导出独立加密备份，并在界面中按同步域显示实际状态。
- macOS 与 iOS 系统凭据提供扩展均不再提供 SEP 设备绑定通行密钥注册；实体 FIDO2 安全密钥由浏览器与系统栈直接交互，ZeroVault 仅管理其资产与恢复信息。

## 威胁模型、失败路径与兼容性影响

- **Mac 登录密码暴露面**：改为 `.userPresence` 后，掌握 Mac 登录密码者可解开已登记的本机设备信封，且系统不再因 Touch ID 指纹集合变更自动失效该信封。缓解措施：逐箱显式开启、需输入主密码登记、保留主密码定期确认周期，且密钥仍受本机 Secure Enclave 保护，不离开本机。
- **离线/纯本地箱上报 `BS=1`**：对未开启云同步的本地箱，扩展按 Apple 框架要求向网站上报 `BS=1`（`0x18`），但此时尚未存在第二份远端副本。缓解措施：主应用界面清晰标示保险箱为「本地加密/未同步」状态，引导用户开启云同步或导出加密备份。
- **失败路径**：
  - 设备所有者验证不可用或取消时，扩展/主应用不写入待导入记录、不解封秘密，保留原有状态并提示确认 Mac 登录密码可用后重试。
  - 旧 `.biometryCurrentSet` 自动填充信封在 macOS 扩展发起通行密钥注册时被拦截，不会静默失败，明确引导用户在保险箱设置中重新登记。
- **兼容性**：遵循 Alpha 兼容策略，不迁移旧仅生物识别信封的 Secure Enclave 私钥；旧信封通过主密码重新登记生成新信封。
