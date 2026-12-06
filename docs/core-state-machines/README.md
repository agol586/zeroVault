# ZeroVault 核心状态机与闭环审计

以 `main` 的 `3117c57` 为基线。核心流程有明确的成功、拒绝与回收路径，仍有四处恢复缺口，分别涉及 iCloud 硬删除、通行密钥注册回执中断、本机授权配置损坏和 SSH 审计损坏。

## 状态机

| 状态图 | 核验的状态与边界 | Archify 图源 |
| --- | --- | --- |
| [保险箱会话与本机授权](session.svg) | 创建和解锁、会话替换、设备授权取消和撤销、主密码回退、锁屏与空闲锁定。 | [JSON](session.json) |
| [条目修订、删除与冲突](revisions.svg) | 当前末端校验、加密事务、删除墓碑、历史恢复、冲突合并和重放。 | [JSON](revisions.json) |
| [加密备份与恢复](backup.svg) | 再次授权导出、备份预校验、同源合并、独立副本、过期预览重算、取消清理。 | [JSON](backup.json) |
| [iCloud 逐箱同步](cloud.svg) | 账号与逐箱状态、密文交换、改密冲突、可信游标、提交和订阅、云端硬删除。 | [JSON](cloud.json) |
| [SSH Agent 签名请求](ssh.svg) | 请求排队和批准、软件与 SEP 签名、拒绝和超时、锁定回收、审计和回复。 | [JSON](ssh.json) |
| [zv 命令环境授权](cli.svg) | 双向对端校验、单条命令范围、当前修订复核、终止和执行。 | [JSON](cli.json) |
| [系统填充与通行密钥注册](autofill.svg) | 投影授权与撤销、系统填充、注册持久化、宿主导入和系统回执。 | [JSON](autofill.json) |

## 仍有缺口的分支

| 分支 | 当前行为与恢复边界 |
| --- | --- |
| **已同步的云端记录被外部硬删除** | 找不到已确认的清单，或收到本区修订及区域被硬删除的事件时，本轮拒绝提交并保留本机库。暂停会清除暂存批次并更换同步代次，但保留清单指纹、已确认修订和可信游标。临时合成测试验证，暂停再启用仍保留已确认状态与游标，即使选择保留本机密码也会拒绝缺失的清单。同一个箱缺少重建云端副本的状态转换。条目内的正常删除写墓碑，仍可同步和恢复历史。[云端事件处理](../../Core/Sources/VaultCore/CloudVaultSync.swift#L256) · [暂停与清单校验](../../Core/Sources/VaultCore/SyncStore.swift#L98) |
| **通行密钥已落盘，系统未收到注册回执** | 扩展先写入加密的待导入修订。取消或视图离开会推进请求代次，阻止过期完成回调；宿主仍会导入待导入修订。持久化状态缺少区分系统已收到成功与系统未完成注册的字段或补偿转换。现有回归验证了待导入记录在没有系统回执参与时仍可重放。系统端取消后的结果需在签名扩展上复验。[扩展注册回调](../../macOS/CredentialProvider/CredentialProviderController.swift#L216) · [注册写入](../../Core/Sources/VaultCore/ProviderStore.swift#L156) · [宿主导入](../../Core/Sources/VaultCore/ProviderStore.swift#L298) · [重放测试](../../Core/Tests/VaultCoreTests/ProviderTests.swift#L345) |
| **本机授权配置损坏** | 主密码解锁仍可访问条目，现有快捷授权配置读取和更新都依赖旧记录成功解码。临时合成测试验证，主密码解锁成功后，现有设置仍会拒绝更新并保留损坏记录。设置界面缺少就地重置入口。[本机授权设置](../../Core/Sources/VaultCore/DeviceEnvelope.swift#L187) · [主密码回退测试](../../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L498) · [项目验收记录](../implementation-roadmap.md#本机授权审计) |
| **SSH 审计损坏后无法恢复签名** | 回包前必须成功追加审计记录。审计记录为空或认证失败时，原密文保留，该箱的签名请求持续失败，历史界面只提示暂时无法读取。现有回归以合成数据确认拒绝及原库字节不变。应用缺少同箱恢复入口。[签名回包前的审计写入](../../Core/Sources/VaultCore/DeveloperService.swift#L185) · [历史界面](../../macOS/ZeroVault/OfflineWindow.swift#L3895) · [损坏审计回归](../../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L704) |

## 已核实的回路与终点

- **解锁与锁箱。** 每次成功解锁生成新令牌。设备解锁在异步认证后复查上下文与信封。锁箱撤销上下文与令牌，释放时清零受保护的密钥页。取消后可从锁页重新发起。macOS 工作区关闭窗口后仍会检查空闲。[令牌与设备认证](../../Core/Sources/VaultCore/OfflineStore.swift#L192) · [会话回收](../../Core/Sources/VaultCore/OfflineStore.swift#L303) · [密钥页](../../Core/Sources/VaultCore/SessionKey.swift#L23) · [无窗口空闲锁定用例](../../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L258)
- **写入与冲突。** 写入要求父集等于条目当前全部末端。冲突分支可以核对后合并，删除以空值修订记录，历史恢复附加新修订。失败时主库事务回滚。系统填充投影使用单独的数据库，编辑前先使受影响的索引失效，下一次装载内容时可重建。[保存入口](../../Core/Sources/VaultCore/OfflineStore.swift#L408) · [事务](../../Core/Sources/VaultCore/Database.swift#L21) · [投影刷新](../../Core/Sources/VaultCore/OfflineStore.swift#L351)
- **备份恢复。** 失效的确认不会写库。「重新核对目标」按最新修订生成预览，用户可以再次确认。瞬时写入失败会回滚，独立副本用新箱 ID 和新 VEK，取消会释放临时会话。恢复后切换到另一个箱会关闭旧箱的 Agent。[界面重算](../../macOS/ZeroVault/OfflineWindow.swift#L3061) · [事务与清理](../../Core/Sources/VaultCore/OfflineStore.swift#L559) · [恢复切箱](../../macOS/ZeroVault/OfflineWindow.swift#L490) · [过期预览和事务失败用例](../../Core/Tests/VaultCoreTests/OfflineTests.swift#L463)
- **同步提交。** 锁定推送只暂存密文。修订、主密码信封、确认集合与可信游标在同一主库事务提交。订阅发生在提交之后，订阅失败时界面显示错误，下一轮使用已提交的游标继续。双方改密可选择保留一份信封，账号切换可切回原账号。[暂存与事务](../../Core/Sources/VaultCore/SyncStore.swift#L83) · [提交后订阅](../../Core/Sources/VaultCore/CloudVaultSync.swift#L100) · [本机提交回归](../../Core/Tests/VaultCoreTests/CloudSyncTests.swift#L164)
- **SSH 与 CLI 请求。** 锁箱会撤销会话并断开旧连接，同时保留已启动的 Agent 来接收新请求。切箱或停用代理会关闭监听。受信的 SSH 客户端可在锁箱后读取可用公钥，新签名仍需单次批准和密钥原有的系统授权。锁箱后 CLI 无会话可用。CLI 在获批后复核目标文件再交接执行。[Agent 规格](../../specs/ssh-agent-approval/spec.md) · [锁箱与切箱](../../macOS/ZeroVault/OfflineWindow.swift#L468) · [等待清理](../../macOS/ZeroVault/OfflineWindow.swift#L254) · [签名与审计](../../Core/Sources/VaultCore/DeveloperService.swift#L161) · [空审计记录回归](../../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L704) · [CLI 执行](../../CLI/main.go#L120)
- **系统填充。** 认证后复核条目和投影信封，通行密钥断言完成后再复查。宿主先提交注册修订再清除待导入标记，中断后按修订 ID 重放。[扩展读取与断言](../../Core/Sources/VaultCore/ProviderStore.swift#L118) · [宿主提交](../../Core/Sources/VaultCore/ProviderStore.swift#L298)

## 验证范围

- 源码、图证据与回归均固定到远端已确认的 `3117c57c6819ee43070d40ee553bcc8fcabfa602`。图聚焦会话、修订、跨边界授权与持久化。
- 图模型包含 **35 个状态、47 条转换**。逐张检查入口可达性、主路径转换存在、声明的终点集合，以及从各状态可达入口或声明的终点。云端硬删除明确标为无应用内恢复转换的终点。七张交互图通过 Archify 3.3.4 的浏览器自动检查后导出为本页链接的 SVG。
- 仓库完整回归在干净检出中运行。另用两个临时合成测试复核云端清单缺失与本机授权配置损坏。签名设备上的 Touch ID、Face ID、真实 SEP、跨设备 CloudKit 推送和系统凭据扩展回执仍待端到端验收。[项目真机验收清单](../implementation-roadmap.md#待验收)

| 套件 | 结果 |
| --- | --- |
| VaultCore | 93 个用例，91 通过，2 跳过。跳过项是需指定 OpenSSH 10.6p1 的互通用例，以及需交互式设备注册的 SEP 用例。 |
| macOS 工作区 | 29 个用例全部通过。恢复切箱关闭旧 Agent 和无窗口空闲锁定用例均通过。 |
| Go CLI | 3 个用例通过，包括未授权 socket 和授权期间文件变化。 |
| 补充闭环验证 | 2 项通过。验证暂停再启用后仍拒绝缺失清单，以及主密码解锁后仍无法用现有设置替换损坏的授权配置。 |
