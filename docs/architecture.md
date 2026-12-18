# ZeroVault 架构与安全边界

[Mac 访问管理](#访问管理与活动记录) · [现有模块](#模块职责)

## 模块职责

| 模块 | 职责 |
| --- | --- |
| [VaultCore](../Core/Sources/VaultCore) | 持有密钥和解锁会话，负责修订加密、事务、备份和同步。 |
| [备份编解码](../Core/Sources/VaultCore/BackupArchive.swift) | 验证备份格式和修订图。恢复预览只保留索引后的历史，需要原箱密钥时由 [SessionKey](../Core/Sources/VaultCore/SessionKey.swift) 保管。目标校验与事务提交由 VaultStore 负责。 |
| [SwiftUI 客户端](../macOS/ZeroVault) | 浏览和编辑条目，确认操作、处理冲突。[云端界面](../macOS/ZeroVault/CloudVaultViews.swift)负责账号选择、逐箱同步和按 ID 导入。 |
| SSH Agent 与 [Go CLI](../CLI) | 核验本机进程，把请求交给 Swift 授权服务。Agent 返回签名，CLI 把选定变量交给获批的进程。 |
| [MCP 授权](#mcp-授权分层) | 校验桥接进程与配对范围，隔离普通 CLI 的明文交付接口。 |
| [受限 HTTP 请求](../Core/Sources/VaultCore/BoundedHTTPClient.swift) | 泄露查询、Google Drive 和 Agent 代理共用传输层。禁用自动重定向、缓存、Cookie 和系统凭据存储。按调用方上限接收响应，只有 Agent 代理可返回标注截断的结果。 |
| 系统凭据扩展 | 只索引已授权的个人箱。设备认证前后核对凭据修订与授权，密码和验证码按需填充，通行密钥仅用于签名。 |

新建、恢复和云端导入成功提交后，工作区再更新目录和会话。侧栏、列表和详情共用条目索引。浏览时可跳过不可读文件，自动判断备份合并目标需要完整目录。[首次打开与目录恢复](design.md#首次打开与目录恢复)

通行密钥注册先生成凭据 ID 和公开证明，再写入加密的待导入记录，最后由扩展答复系统。主应用导入时保留登记时间，与同步摘要一起提交后再清除待导入标记。提交后系统中断的场景待真机验收。

### 机密信息与登录凭据

[条目表单](../macOS/ZeroVault/VaultForm.swift)共用名称、URI、凭据值、备注和标签。[VaultCore](../Core/Sources/VaultCore/Model.swift)按类型校验地址。URI 不授予访问权。个人箱的机密信息、登录凭据与共享笔记草稿彼此独立，已保存条目不能在编辑器中更换类型。

```mermaid
flowchart LR
    editor["新建或编辑"] --> secret["机密信息 Secret"]
    editor --> login["登录凭据 Login"]
    secret --> vault["加密修订"]
    login --> vault
    vault --> backup["加密备份与同步"]
    vault --> gate{"登录凭据有域名、箱已授权且无冲突？"}
    gate -->|是| provider["系统填充索引<br/>排除完整 URI、备注和标签"]
    gate -->|否| local["不登记自动填充"]
    draft["共享笔记草稿"] --> confirm["所有者选择并确认发布"]
    confirm --> shared["独立共享副本"]
```

## 密钥与授权

- 每个箱有自己的根密钥（VEK）。主密码经 Argon2id 派生后用于包裹 VEK。改主密码只更新信封，条目仍由原 VEK 通过 AES-256-GCM 加密。[保险箱格式](vault-format.md)
- [工作区](../macOS/ZeroVault/VaultWorkspace.swift)将建箱、改密和生物识别验证绑定到发起操作的表单和会话。解锁请求只对当前锁定页面有效。锁箱或切箱后，即使回到同一箱也须重新验证。关闭表单会取消请求，核心在写入前检查取消状态。改密一旦提交，原会话必须锁定。
- 快捷解锁、查看软件 SSH 私钥和 SEP 签名分别授权。SSH 查看权限只核对已解锁会话中的专用验证值。SEP 签名使用密钥创建时的访问约束。[设备信封](vault-format.md#设备信封) · [SSH 授权](adr/pro-asset-storage.md#ssh-授权)
- 工作区使用 `ContinuousClock` 计算空闲时间，系统日期变化不会延长会话。手动锁定、锁屏、睡眠或空闲超时会结束会话，取消挂起的授权，并清零存放在锁页中的 VEK。内存审计还需覆盖 SwiftUI 字符串和系统框架创建的临时副本。
- iOS 场景失焦时用独立窗口遮挡弹窗与菜单，进入后台时锁箱。恢复前台只移除遮挡，已锁定的保险箱仍需解锁。
- 每次授权对应一个会话和一个请求。进程间只传递签名或获批的数据。禁止在日志或诊断记录里写入秘密。[开发者资产与系统填充](developer-assets.md)
- 本机快捷授权密文未通过认证时，客户端只展示重置范围并收集主密码。VaultCore 比对会话、主密码和损坏记录的指纹，事务提交后撤销待处理认证。[设备授权恢复](vault-format.md#设备信封)

## 同步与恢复

- 每个个人箱绑定一个后端。[同步协调器](../Core/Sources/VaultCore/SyncBackend.swift)统一按名称或 ID 匹配保险箱。后端读取清单和修订，保险箱核心验证身份、处理改密冲突并提交同步进度。CloudKit 和 Google Drive 只接收密文和同步元数据，可观察数量、大小和访问时间。[逐箱同步](cloud-sync.md)
- [修订存储](../Core/Sources/VaultCore/RevisionStore.swift) 统一认证和写入本机修订。浏览时隔离历史不完整的条目，写入、备份和同步要求完整历史。[History](../Core/Sources/VaultCore/Model.swift) 校验父子关系并生成上传顺序。后端按顺序组批，收到的数据由 [SyncStore](../Core/Sources/VaultCore/SyncStore.swift) 再次核对本机历史，原子提交修订、主密码信封和进度。
- macOS 只读共享将 CloudKit 账号权限与签名目录中的设备权限分别检查。个人箱保存管理资料，本机钥匙串保护设备身份。Owner 的密文待办在远端回读一致后才提交；Viewer 在线校验签名目录和修订后开放只读内容。[成员撤权与失败重试](shared-vault/README.md)
- [备份与恢复计划](../Core/Sources/VaultCore/BackupArchive.swift)负责验档和计算待写入修订。界面只接收预览。合并时在目标库事务内重算计划并核对会话、修订和预览。保留并发分支，独立副本使用新身份和新 VEK。[备份与恢复](vault-format.md#备份与恢复)
- 旧密码还可能通过旧信封打开同一把 VEK。怀疑密钥泄露时，要评估轮换 VEK 和重加密的需要。服务中断、密文删除、回滚和已解锁设备被控制都要单独考虑。

[核心状态机与闭环审计](core-state-machines/README.md) · [领域术语](../GLOSSARY.md) · [设备密钥决策](adr/pro-asset-storage.md) · [共享箱发布与撤权决策](adr/shared-vault-publication.md) · [路线图与验收](implementation-roadmap.md)

## MCP 授权分层

```mermaid
flowchart LR
    A[外部 Agent] <-->|stdio| B[Go MCP 工具]
    P[项目声明] --> B
    B <-->|本机协议| C[签名与连接校验]
    C --> V[VaultStore 授权与会话]
    V -->|连接摘要和审批请求| U[macOS 访问管理]
    U -->|审批决定或撤销编号| V
    V --> D[本机加密审计]
    V --> H[Swift HTTP 代理]
    V -->|选钥申请编号| K[限钥 SSH 代理]
    H -->|状态或脱敏响应| C
    K -->|逐次审批| R[SSH 签名]
    R -->|签名结果与选钥申请编号| D
    R -->|签名| S[系统 SSH]
    S -->|退出状态| B
```

- **入口**　[stdio 调度](../CLI/mcp_stream.go)串行执行工具，最多排队 8 条。回复由单独的写入任务按序发送。输出阻塞时暂停调度，继续按编号处理取消和断连。待写回复超过 8 条时终止连接。[请求层](../CLI/mcp_request.go)核对项目目录和能力声明，使用的 `mcpBroker` 接口没有获取变量值的方法。
- **输入与展示**　Go 子命令共用 `flag.FlagSet` 和安全错误提示。[协议编解码](../CLI/wire.go)统一使用 `encoding/json/v2`。发往宿主的请求在连接前校验 UTF-8，保留省略与显式空值的区别。读取 MCP 请求和宿主响应时拒绝重复字段、未知字段和无效空值。Swift 通过 [AccessJSON](../Core/Sources/VaultCore/AgentAccess/AgentPolicy.swift) 生成审批预览，执行仍使用原始请求。
- **身份与会话**　[本机套接字](../Core/Sources/VaultCore/DeveloperSockets.swift)核验进程签名与 PID。[Go 客户端](../CLI/broker.go)与 [Swift 宿主](../Core/Sources/VaultCore/DeveloperService.swift)使用相同协议版本，请求须指定来源和操作。[会话管理](../Core/Sources/VaultCore/AgentAccess/AgentSession.swift)在用户批准项目快照后登记连接。解锁与配对共用 120 秒，后续 HTTP 请求独立计时 150 秒。
- **决策与执行**　[策略](../Core/Sources/VaultCore/AgentAccess/AgentPolicy.swift) 校验请求形状和限次读取资格。[授权服务](../Core/Sources/VaultCore/CLIAuthorization.swift) 核对条目修订并写本机加密审计。HTTP 凭证在 Swift 内注入，SSH 继续依赖独立的签名策略。
- **交互与结果**　[配对和会话面板](../macOS/ZeroVault/AgentAccessViews.swift) 展示来源、项目和回传范围。HTTP 状态模式在 Swift 端移除正文。Go 丢弃命令输出，仅传递退出状态。参见[操作与撤销流程](developer-assets.md#mcp-服务)。

项目绑定按请求核对目录及能力声明，不监控文件的实时变化，也不提供进程或网络沙盒。配对不持久化。套接字验证进程后，将原配对传给能力查询、SSH 和 HTTP。读取宿主会话后复核配对编号与会话，旧请求不能按租约重新绑定或触发解锁。

## 访问管理与活动记录

[macOS V1 规划](../specs/agent-credentials/spec.md)沿用现有 Swift 和 Go 模块。三个工作区共用当前箱与解锁会话，无需拆分进程。Swift 核心负责授权，界面展示核心生成的操作摘要。各接入方式保留独立策略。

### 申请与交付

下图以 CLI 变量交付与 MCP 请求为例。SSH 签名见[密钥授权](adr/pro-asset-storage.md#ssh-授权)。

```mermaid
flowchart TD
    A[核验来源、会话和申请范围] --> B{需要解锁或审批？}
    B -->|是| C[先记录待处理申请]
    C -->|写入成功| D[等待用户操作]
    C -->|写入失败| F[拒绝交付]
    D -->|拒绝、取消或超时| F
    D -->|解锁后重新核验| A
    D -->|批准| V
    B -->|无需再次审批| V[复核会话、范围与修订]
    V -->|已失效或名称冲突| F
    V -->|有效| G[提交授权与审计]
    G -->|重复授权或写入失败| F
    G -->|成功| H[执行并复核交付范围]
    H --> E[按申请编号更新本机审计]
    F -->|审计可写| E
```

CLI 和 MCP 以条目类型和名称查找能力。列表隐藏存在修订冲突、名称无效或同类重名的条目。审批后须按同一名称重新定位到原修订，才能交付变量、代发 HTTP 或开放限钥代理。[限钥代理](../Core/Sources/VaultCore/AgentAccess/SSHAgentScope.swift)绑定解锁会话、条目和修订，MCP 还绑定原配对。接收请求和返回签名前均复核范围。HTTP 在授权提交成功后才扣减请求额度。[撤权与重试](developer-assets.md#mcp-服务)

**审批与复用**　倒计时从首次入队开始，单次批准只恢复对应编号的请求。CLI 请求触发解锁时，已有同范围授权也须单次确认。创建可复用授权前再次核对范围，重叠审批只保留先提交的一条，后提交的请求不交付。MCP 在解锁前按请求编号和规范化箱名登记待配对申请。客户端取消配对时，桥接进程用取消通知划分前后两批请求。旧队列不能重新配对，新请求可立即排队。调用套接字先关闭写入端，等宿主清理审批卡并断开，最多等待 1 秒。全部撤销只取消本箱待配对和待审批的 CLI 请求，全局暂停取消所有箱的待配对。单独撤销 MCP 读取授权时，按授权编号取消传输并丢弃迟到响应，保留其他授权和配对。

**授权提交**　[授权服务](../Core/Sources/VaultCore/CLIAuthorization.swift)在审计落盘后发布权限。系统时间与单调时钟任一达到期限即失效。Access 和 Activity 在读取规则或历史前先清理到期权限，同批 CLI 授权共用一次审计写入。读取或审计失败都不会恢复已清理的权限。[事务和失败恢复](adr/pro-asset-storage.md#cli-和-mcp-授权提交)

**交付边界**　[HTTP 代理](../Core/Sources/VaultCore/HTTPProxy.swift)用独立队列限制并发 DNS 查询。取消请求会立即结束等待，已开始的系统查询自行结束，结果丢弃。仅状态模式下不缓存响应正文。允许回传时按原始字节匹配，超出 1 MiB 的预读区仅用于补全匹配。脱敏和 UTF-8 修复后的正文也限制在 1 MiB 内，截断时保留完整的 Unicode 标量和脱敏标记，并设置 `truncated`。CLI 与 HTTP 均覆盖 JSON 中斜杠和 HTML 特殊字符的常用转义组合。传输失败时不透传可能含请求数据的错误对象。[CLI](../CLI/main.go)按原变量名构建[脱敏规则](../CLI/redact.go)，标准输出和错误输出共用规则、分别缓冲。[变量交付](../Core/Sources/VaultCore/EnvironmentSet.swift)统一生成和解析授权范围。审批、授权和审计使用同一组名称，映射、管道、继承范围与输出模式均参与授权匹配。

### 查询与撤销

```mermaid
flowchart TD
    A[Activity 读取申请记录] --> B{关联权限仍有效？}
    B -->|否或无法核实| C[保留历史，隐藏失效入口]
    B -->|是| D[Access 查询当前权限]
    V[Vault 条目] -->|条目编号| D
    V -->|条目编号| A
    D -->|授权或连接编号| A
    D -->|用户确认| E[撤销指定权限或连接]
    E -->|成功| F[更新权限并记录撤销结果]
    E -->|规则删除失败| G[提示失败并核对当前权限]
    G -->|重试| D
    D -->|到期| H[清理到期权限和关联传输]
    H --> I[记录到期事件]
```

**有效权限**　[Access](../macOS/ZeroVault/AccessWorkspace.swift) 和 [Activity](../macOS/ZeroVault/ActivityWorkspace.swift) 在最近的授权或连接到期时主动刷新。授权先到期时保留有效连接入口。断连后隐藏关联权限，保留历史。重新配对不能沿用旧连接编号。撤销由 VaultStore 按编号执行，先停止使用，再写审计。

**历史查询**　SSH 与 CLI／MCP 分别读取、独立报告错误。Activity 按来源和事件编号去重，按时间排序。条目用 UUID 筛选，授权同时核对授权编号和所属连接编号。保留上限取自 VaultCore，先判断是否达到上限，再筛选。原申请移出历史不会撤销授权。Access 与 Activity 共用授权快照。长期规则不可读时仍按当前修订、连接和期限核对会话授权。审批、授权卡与连接列表共用 `MCPConnectionInfo`。配对租约及其会话留在 VaultCore，界面只能按编号申请撤销。锁箱、切箱或会话变化后丢弃旧查询结果。

### 审计与恢复

**事件关联**　CLI 和 MCP 弹出解锁提示前先写入目标箱，后续审批和结果按同一个 UUID 更新。工作区按窗口编号管理决定与倒计时。[窗口展示](../macOS/ZeroVault/ApprovalInbox.swift)复用当前卡片，关闭时释放内容。解锁与审批共用申请编号，窗口编号各自独立。中途退出时保留「结果未知」。[AccessTrace](../Core/Sources/VaultCore/AccessTrace.swift) 保存申请时间、决定与关联编号，最终结果由各通道记录。会话授权和长期规则沿用首次申请编号，供复用和撤销时核对。桥接进程号来自套接字对端，只用于展示。配对通过后才记录连接编号，HTTP 项目目录与服务地址分别保存。限钥代理把选钥申请编号带入每次独立的 SSH 签名记录。Activity 同时匹配申请、条目和连接编号。普通代理不关联选钥记录。历史编号不参与授权。

[本机审计](../Core/Sources/VaultCore/LocalAudit.swift)按箱加密摘要，排除秘密、完整参数、请求体、响应和对话。敏感发送和交付前复核授权，审计失败时停止交付，仍允许撤销。[修复](developer-assets.md#本机活动记录损坏时)只归档并重建受损历史，保留当前授权。修复或重启均不重放请求。
