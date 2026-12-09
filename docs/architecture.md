# ZeroVault 架构与安全边界

## 模块职责

| 模块 | 职责 |
| --- | --- |
| [VaultCore](../Core/Sources/VaultCore) | 持有密钥和解锁会话，负责修订加密、事务、备份和同步。 |
| [SwiftUI 客户端](../macOS/ZeroVault) | 浏览和编辑条目，确认操作、处理冲突。 |
| SSH Agent 与 [Go CLI](../CLI) | 核验本机进程，把请求交给 Swift 授权服务。Agent 返回签名，CLI 把选定变量交给获批的进程。 |
| 系统凭据扩展 | 按箱保存加密的凭据副本，向系统填充匹配的密码、通行密钥或验证码。 |

## 密钥与授权

- 每个箱有自己的根密钥（VEK）。主密码经 Argon2id 派生后用于包裹 VEK。改主密码时更新信封，条目修订仍由原 VEK 通过 AES-256-GCM 加密。[保险箱格式](vault-format.md)
- 快捷解锁、查看软件 SSH 私钥和 SEP 签名分别授权。SSH 查看权限只核对已解锁会话中的专用验证值。SEP 签名使用密钥创建时的访问约束。[设备信封](vault-format.md#设备信封) · [SSH 授权](adr/pro-asset-storage.md#ssh-授权)
- 手动锁定、锁屏、睡眠或空闲超时会结束会话，取消挂起的授权，并清零存放在锁页中的 VEK。内存审计还需覆盖 SwiftUI 字符串和系统框架创建的临时副本。
- 每次授权对应一个会话和一个请求。进程间只传递签名或获批的数据。禁止在日志或诊断记录里写入秘密。[开发者资产与系统填充](developer-assets.md)

## 同步与恢复

- CloudKit 私有数据库收到的是密文和同步元数据。标题、类型、域名、账号和秘密都在密文里。CloudKit 仍能看到记录数量、大小、时间和访问活动。章程也允许 Google Drive 作为零知识同步后端，每箱同一时间只有一个活跃后端，目前尚未实现。[逐箱同步](cloud-sync.md)
- 备份有独立口令。恢复前验完整份备份和修订图。同源合并保留并发分支，恢复为独立副本会生成新身份和新 VEK。[备份与恢复](vault-format.md#备份与恢复)
- 旧密码还可能通过旧信封打开同一把 VEK。怀疑密钥泄露时，要评估轮换 VEK 和重加密的需要。服务中断、密文删除、回滚和已解锁设备被控制都要单独考虑。

[核心状态机与闭环审计](core-state-machines/README.md) · [领域术语](../GLOSSARY.md) · [架构决策](adr/pro-asset-storage.md) · [验证与待办](implementation-roadmap.md)
