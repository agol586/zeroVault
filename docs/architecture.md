# ZeroVault 架构与安全边界

## 模块职责

| 模块 | 职责 |
| --- | --- |
| [VaultCore](../Core/Sources/VaultCore) | 持有密钥和解锁会话，负责修订加密、事务、备份和同步。 |
| [SwiftUI 客户端](../macOS/ZeroVault) | 浏览和编辑条目，确认操作、处理冲突。 |
| SSH Agent 与 [Go CLI](../CLI) | 核验本机进程，把请求交给 Swift 授权服务。Agent 返回签名，CLI 把选定变量交给获批的进程。 |
| [MCP 授权](#mcp-授权分层) | 校验桥接进程与配对范围，隔离普通 CLI 的明文交付接口。 |
| 系统凭据扩展 | 按箱保存加密的凭据副本，向系统填充匹配的密码、通行密钥或验证码。 |

新建时，VaultCore 先原子写入保险箱，再撤销旧会话并返回新会话。工作区用返回值更新目录、清空旧箱的界面状态并进入新箱。恢复与云端导入同样以已提交的箱为准。浏览目录可以跳过无法读取的文件。自动判断备份合并目标需要完整目录。用户明确选择独立副本时，核心验证备份、创建新身份与密钥，并在写入时检查箱名是否被占用。条目分组和标签在修订变化时更新，侧栏、列表与详情共用同一组数据。[首次打开与目录恢复](design.md#首次打开与目录恢复)

通行密钥注册时，VaultCore 生成凭据 ID 和公开的证明对象，再提交加密的待导入记录。扩展用这两项公开数据完成系统注册。生成证明失败时可以重试，本次请求不会写入待导入记录。系统在提交后中断的情况仍需签名设备验证。

## 密钥与授权

- 每个箱有自己的根密钥（VEK）。主密码经 Argon2id 派生后用于包裹 VEK。改主密码时更新信封，条目修订仍由原 VEK 通过 AES-256-GCM 加密。[保险箱格式](vault-format.md)
- 快捷解锁、查看软件 SSH 私钥和 SEP 签名分别授权。SSH 查看权限只核对已解锁会话中的专用验证值。SEP 签名使用密钥创建时的访问约束。[设备信封](vault-format.md#设备信封) · [SSH 授权](adr/pro-asset-storage.md#ssh-授权)
- 手动锁定、锁屏、睡眠或空闲超时会结束会话，取消挂起的授权，并清零存放在锁页中的 VEK。内存审计还需覆盖 SwiftUI 字符串和系统框架创建的临时副本。
- 每次授权对应一个会话和一个请求。进程间只传递签名或获批的数据。禁止在日志或诊断记录里写入秘密。[开发者资产与系统填充](developer-assets.md)
- 本机快捷授权密文未通过认证时，客户端只展示重置范围并收集主密码。VaultCore 比对会话、主密码和损坏记录的指纹，事务提交后撤销待处理认证。[设备授权恢复](vault-format.md#设备信封)

## 同步与恢复

- 个人箱可同步到 CloudKit 私有数据库或 Google Drive 应用数据目录，每个箱绑定一个后端。云端收到密文和同步元数据，可观察记录数量、大小、时间和访问活动。标题、类型、域名、账号和秘密都在密文里。发布范围按签名真机验收确认。[逐箱同步](cloud-sync.md)
- macOS 只读共享将 CloudKit 账号权限与签名目录中的设备权限分别检查。个人箱保存管理资料，本机钥匙串保护设备身份。Owner 的密文待办在远端回读一致后才提交；Viewer 在线校验签名目录和修订后开放只读内容。[成员撤权与失败重试](shared-vault/README.md)
- 备份有独立口令。恢复前验完整份备份和修订图。同源合并保留并发分支，恢复为独立副本会生成新身份和新 VEK。[备份与恢复](vault-format.md#备份与恢复)
- 旧密码还可能通过旧信封打开同一把 VEK。怀疑密钥泄露时，要评估轮换 VEK 和重加密的需要。服务中断、密文删除、回滚和已解锁设备被控制都要单独考虑。

[核心状态机与闭环审计](core-state-machines/README.md) · [领域术语](../GLOSSARY.md) · [设备密钥决策](adr/pro-asset-storage.md) · [共享箱发布与撤权决策](adr/shared-vault-publication.md) · [验证与待办](implementation-roadmap.md)

## MCP 授权分层

```mermaid
flowchart LR
    A[外部 Agent] <-->|stdio| B[Go MCP 工具]
    P[项目声明] --> B
    B <-->|本机协议 v2| C[签名与连接校验]
    C --> V[VaultStore 授权与会话]
    U[macOS 配对和审批] <-->|确认或撤销| V
    V --> D[本机加密审计]
    V --> H[Swift HTTP 代理]
    V --> K[限钥 SSH 代理]
    H -->|状态或脱敏响应| C
    K -->|签名| S[系统 SSH]
    S -->|退出状态| B
```

- **入口**　[Go MCP](../CLI/mcp.go) 解析 stdio 工具调用。[请求层](../CLI/mcp_request.go) 解析真实目录和设备号、目录号，读取项目声明。它持有的 `mcpBroker` 接口没有获取变量值的方法。
- **身份与会话**　[本机套接字](../Core/Sources/VaultCore/DeveloperSockets.swift) 核验进程签名与 PID。CLI 和 MCP 共用本机协议 v2，必须明确指定来源和操作。[会话管理](../Core/Sources/VaultCore/AgentAccess/AgentSession.swift) 由 VaultStore 串行管理连接、配对、限次授权与撤销。用户批准项目快照后，应用才登记连接并回复配对确认。解锁与配对共用 120 秒，后续 HTTP 请求独立计时 150 秒。
- **决策与执行**　[策略](../Core/Sources/VaultCore/AgentAccess/AgentPolicy.swift) 校验请求形状和限次读取资格。[授权服务](../Core/Sources/VaultCore/CLIAuthorization.swift) 核对条目修订并写本机加密审计。HTTP 凭证在 Swift 内注入，SSH 继续依赖独立的签名策略。
- **交互与结果**　[配对和会话面板](../macOS/ZeroVault/AgentAccessViews.swift) 展示来源、项目和回传范围。HTTP 状态模式在 Swift 端移除正文。Go 丢弃命令输出，仅传递退出状态。参见[操作与撤销流程](developer-assets.md#mcp-服务)。

项目绑定按请求核对目录及能力声明，不监控文件的实时变化，也不提供进程或网络沙盒。配对不持久化。
