# SSH 签名授权简化与会话复用方案调研

**业界处理「减少 SSH 授权摩擦」分为 3 类范式。在 ZeroVault「只管签名、不维护连接、不降低设备绑定安全边界」的原则下，最优解是直接将单次签名的「看审批卡 + 按系统验证」合并为单一生命周期的 1 步并行交互，并在用户主动选择交互终端工作流时利用终端 PTY 维持单条 `ssh` 会话；任何「限时免弹窗签名缓存」必须在真机实测清 macOS `LAContext` 与设备信封 / SEP 的真实复用事实后再决定是否单独立项，不在未验证假设上预先堆叠状态机。**

- 调研日期：2026-12-25
- 仓库对照：[Secretive 与 ZeroVault 的 SSH Agent 对照](secretive-ssh-agent.md) · [Pro 资产的存储与授权](../adr/pro-asset-storage.md) · [架构与安全边界](../architecture.md)

## 一、业界 3 类主流范式与物理边界

| 范式 | 代表实现 | 解决的问题 | 物理边界与代价 |
| --- | --- | --- | --- |
| **1. 纯 Agent 签名交互优化**<br>（只管签名，不管连接） | [1Password SSH Agent](https://developer.1password.com/docs/ssh/agent/)<br>[Secretive v4.1.0](https://github.com/maxgoedjen/secretive/releases/tag/v4.1.0) | 保留所有 OpenSSH 客户端、`ProxyJump`、`scp`、`rsync` 与后量子复合密钥的原生兼容；通过简化单次验证或按会话缓存减少打断 | Agent 只能决定**是否交付签名**，**不能断开已经建立的远端 TCP 会话**；每次新建 SSH 连接仍走原生握手 |
| **2. OpenSSH 本地多路复用**<br>（`/usr/bin/ssh -MN` + `ControlPath`） | OpenSSH [`ControlMaster`](https://man.openbsd.org/ssh_config.5#ControlMaster) / [`PROTOCOL.mux`](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.mux) | 同主机后续命令共享同一条 SSH 连接，无需再次签名 | [`mux.c`](https://github.com/openssh/openssh-portable/blob/master/mux.c) 仅用 `getpeereid()` 校验同 UID，**无法隔离同 macOS 用户下的不同调用方**；`ControlMaster=no` 在套接字消失时会静默回退直连；`ssh -O check`（`MUX_C_ALIVE_CHECK`）只证明本地主控存活；macOS 无 `PR_SET_PDEATHSIG` 且 App Sandbox 宿主无法强杀孤儿 `ssh -MN` |
| **3. 控制面 + 数据面本地代理**<br>（受控进程内存持有传输，按句柄开 Channel） | [HashiCorp Boundary](https://developer.hashicorp.com/boundary/docs/concepts/session)<br>[Teleport `tsh`](https://goteleport.com/docs/architecture/)<br>[Cloudflare `cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)<br>[AWS SSM](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html) | 同时做到调用方隔离、撤销/崩溃即断远端 TCP、带超时开真实 Channel | 需要独立数据面代理接管全部流量；在 Go 中用 `golang.org/x/crypto/ssh` 自建连接池复杂度高，复杂 `ProxyJump`/`scp`/后量子 `ssh-mldsa44-ed25519` 仍需回退单次 `/usr/bin/ssh`，且上游 `x/crypto/ssh/agent` 对 host-bound 扩展仍在推进中（[golang/go#77146](https://github.com/golang/go/issues/77146)） |

## 二、决定本方案收敛方向的 3 个核心事实

### 1. 单次签名的真正摩擦来自「审批卡与 Touch ID 串行拆成两步且互相遮挡」

- 审批卡承载调用进程、发起应用、目标账号、`known_hosts` 主机、密钥指纹与风险提示，这些信息无法塞进 macOS Touch ID 系统弹窗，因此**审批卡必须保留**。
- 但「阅读审批卡上下文」与「按 Touch ID / 输入 Mac 登录密码」在语义上属于**同一次单次授权的两面**，原先拆成「先点『允许本次』 → 再弹 Touch ID」才造成 2 步打断。
- 将审批卡上移至屏幕中上方，同时由核心现有的唯一 `withSensitiveContext` 入口直接拉起位于屏幕中央的系统验证框，即可在不降低任何密码学边界的前提下把高频单次签名降为 **1 步**。

### 2. Apple `LAContext` 文档不能用来假定「签名上下文可免弹窗复用 5 分钟」

- Apple 官方文档中 [`LAContext.touchIDAuthenticationAllowableReuseDuration`](https://developer.apple.com/documentation/LocalAuthentication/LAContext/touchIDAuthenticationAllowableReuseDuration?changes=l_7_1&language=objc)（上限 `LATouchIDAuthenticationMaximumAllowableReuseDuration` = 300 秒）描述的是**复用近期使用 Touch ID 解锁设备的结果**，**并非承诺一个已评估过的签名 `LAContext` 实例可在软件密钥 `DeviceEnvelope.unwrap` 或 Secure Enclave `SecKey` 签名中持续静默复用 5 分钟**。
- ZeroVault 现有软件 SSH 签名通过 `approveSensitiveUse` 解封设备信封核验本箱 VEK（[VaultStore.swift](../../Core/Sources/VaultCore/VaultStore.swift)）。若未经实测就设计「限时免弹窗签名缓存」，要么被迫悄悄跳过 `DeviceEnvelope.unwrap`（降低现有安全边界），要么在未知硬件约束上堆叠复杂的上下文交接、主机绑定验签和撤销锁。
- 因此，**先用独立真机探针测清客观硬件行为，不在本轮预设或实现限时签名授权缓存**。

### 3. 连续交互场景最自然的「减少签名次数」方式是终端 PTY 单会话

- OpenSSH 交互式终端会话天然就是一条长连接：首次握手签 1 次名，后续在该终端会话内执行任意多条远端命令均无需再次签名，既不产生裸 `ControlPath` 暴露，也不留后台孤儿 `ssh -MN`。
- 对于 MCP：ZeroVault 的 `prepareSSHScope`（[CLIAuthorization.swift](../../Core/Sources/VaultCore/CLIAuthorization.swift)）按设计对每次 MCP `run` 维持逐命令选钥审批边界。当**用户主动选择交互式终端工作流**时，由 Agent 在自己的终端 PTY 中保持单个 `ssh` / `zv ssh` 会话即可自然减少握手签名次数（但绝不能作为 MCP 拒绝、取消或撤权后的绕过路径）。
