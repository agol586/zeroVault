# 云同步运行说明

**多保险箱设计稿**　[全局 iCloud 服务](../specs/multi-vault/spec.md#全局服务与逐箱权限)在零会话时也能检查账号、发现云端保险箱和暂存已绑定箱的密文。侧栏底部显示连接状态，箱名下显示[各箱同步进度](../specs/multi-vault/spec.md#icloud-与其他同步后端)。检查更新不等于完成同步。当前版本操作见下文。

本页区分仓库现有能力与[首版交付约定](proposals/05-google-drive-sync-and-shared-ui.md)。个人箱现有 iCloud、Google Drive 同步实现。macOS 的「共享保险箱」从已解锁的个人箱进入，使用 iCloud 的私有只读邀请。双 Mac 系统邀请及云端权限仍待签名真机验收。

[Mac 共享邀请与撤权验收](shared-vault/README.md#mac-真机验收)

## 签名构建

给宿主 App ID 关联 CloudKit 容器并启用推送。同一同步环境使用匹配的团队、容器和分发配置。发布前把使用的记录类型部署到生产环境。[Apple CloudKit 配置](https://developer.apple.com/documentation/cloudkit/enabling-cloudkit-in-your-app)

### CloudKit schema 流程

记录类型以 [CloudKitSchema.ckdb](../macOS/Signing/CloudKitSchema.ckdb) 为准。Debug 和 Release 使用两个容器，两个容器的 schema 必须与该文件一致。

1. 改 schema 时先改该文件。
2. 在 CloudKit Console 分别进入两个容器的 Development，用 Import Schema 导入该文件。
3. 在 Release 容器点 Deploy Schema Changes，部署到 Production。Production 只能由 Deploy 修改，不能直接导入。
4. 发布前导出 Production 的 schema，与该文件对比。有差异时不发布。

Production 缺少记录类型时，首次同步报 `Cannot create new type ... in production schema`。Production 一旦部署，记录类型和字段不能删除，新增前先确认确有需要。`cloudkit.share` 由系统生成，不在文件中，需先在 Development 成功创建一次分享再部署。

在本机 `macOS/Signing/Cloud.local.xcconfig` 中启用系统填充和 CloudKit。两个目标使用同一团队，保留项目按构建配置选择的 Bundle ID。

```xcconfig
DEVELOPMENT_TEAM = Y9L4G2WAGN
#include "Development.xcconfig"
```

| 构建 | 宿主 | CloudKit 容器 | 云环境 / 推送 |
| --- | --- | --- | --- |
| Debug | ZeroVault Dev | `iCloud.agol586.zerovault.dev` | Development / development |
| Release | ZeroVault | `iCloud.agol586.zerovault` | Production / production |

只给宿主关联对应容器。扩展与宿主共享同一环境的 App Group 和钥匙串组。Release 构建还需匹配的分发身份和描述文件。[签名基线](implementation-roadmap.md#待验收)

在 Google Cloud 项目启用 Drive API，为签名宿主的 Bundle ID 注册 iOS 类型 OAuth Client ID。发布构建注入正式项目的各平台客户端，开发构建可在 `Cloud.local.xcconfig` 配置独立测试项目。以下为正式版示例，开发版将变量前缀 `ZV_GOOGLE_DRIVE_` 改为 `ZV_GOOGLE_DRIVE_DEV_`，未设置时不会沿用正式版配置。

```xcconfig
ZV_GOOGLE_DRIVE_MAC_CLIENT_ID = 1234-example-mac.apps.googleusercontent.com
ZV_GOOGLE_DRIVE_MAC_CALLBACK_SCHEME = com.googleusercontent.apps.1234-example-mac
ZV_GOOGLE_DRIVE_IOS_CLIENT_ID = 1234-example-ios.apps.googleusercontent.com
ZV_GOOGLE_DRIVE_IOS_CALLBACK_SCHEME = com.googleusercontent.apps.1234-example-ios
```

macOS Debug 使用 `agol586.zerovault.dev`，Release 使用 `agol586.zerovault`。旧的 `com.agol586.zerovault` 客户端不能用来确认新标识的注册状态。开发版在 `macOS/Signing/Cloud.local.xcconfig` 中只需设置 `ZV_GOOGLE_DRIVE_DEV_MAC_CLIENT_ID`，Xcode 默认从该 ID 生成回调。若手动设置 `ZV_GOOGLE_DRIVE_DEV_MAC_CALLBACK_SCHEME`，它必须与开发客户端的反转 ID 匹配。Debug 不继承 Release 的回调。

Mac 在「云同步 → 云账号」连接 Google Drive，使用 PKCE 和 `drive.appdata`，令牌仅存本机 Keychain。令牌交换和 Drive 数据请求不跟随重定向，分段上传只接受同一主机的 HTTPS 标准端口。构建缺少匹配配置时页面显示 Google Drive 不可用。[Google 的 Apple 平台客户端与回调配置](https://developers.google.com/identity/sign-in/ios/api-access)

## 个人箱同步

[个人箱同步体验提案](proposals/06-personal-sync-experience.md)比较两个服务的能力及简化流程，附可交互的 mock 原型。以下描述当前实现。

Mac 侧栏「云同步」打开「云账号」，列出本机保险箱、所用服务、条目数和同步状态。状态为未开启、待同步／正在同步、已同步（含时间）、已暂停或需处理。离线或锁定是原因，不代表同步已完成；有未上传的修订时显示待同步。[保险箱改名](adr/vault-lifecycle.md)后，重新解锁并完成同步，其他设备在同步后更新名称。遇到本机重名时不会覆盖其他箱，解决重名后请重试同步。点箱名下方的状态或右上角「保险箱同步」，可查看当前箱详情和适用的处理操作。

在已解锁的箱上启用同步，先确认其他设备选择同一服务。iCloud 是默认推荐的服务，也是共享保险箱目前支持的唯一服务。选择 Google Drive 时，可在本箱页登录并继续首次同步；锁箱、切箱、暂停或账号再次变化都会使该次续作失效。已绑定的箱通过折叠的「更换同步服务…」查看迁移步骤，不会因选择另一个服务而改变原箱绑定。iCloud 使用 CloudKit 私有区，Drive 使用隐藏的 `appDataFolder`。两个后端都只保存已认证加密的箱内容和同步元数据。标题、账号、域名和凭据留在密文里。云端仍可观察对象数量、大小和活动时间。

在另一台设备登录相同的云账号，打开「从云端添加保险箱」，验证主密码。同名箱显示短 ID，也可复制完整 ID 与源设备「保险箱详情」核对。若本机已有同名异源箱，输入未使用的本机名称即可直接导入。在本机重命名使用别名的保险箱只会更改别名，远端改名也会保留本机别名。别名只保存在本机，不更改云端名称、保险箱 ID 或修订图。导入仍核对 UUID、账号和修订图，并在发布前检查本机重名。Drive 有并发改密时，可用任一当前分支的主密码导入，首次同步仍需解决冲突。暂停或换号后可继续本机使用，连回原账号和命名空间后恢复同步。

上传前先校验本机密文和完整历史。父修订缺失、跨条目引用或成环时停止上传。iCloud 和 Drive 都按父修订在前的顺序组批。收到的修订通过验证后，与游标一起提交。

同步或同源备份合并成功提交后，依赖旧修订的本机 SSH、CLI 和 MCP 活跃授权会失效，并合并为一条重新审批提示。提交失败不提前撤销授权，未受影响的授权和 MCP 连接仍可用。

- 同时编辑或删改保留冲突分支，不影响其他条目同步。所有末端均为删除时，在「已删除」中显示一条，恢复时合并全部末端。冲突条目在选择并保存版本后恢复自动填充。若较新格式无法安全合入现有条目，保留该条目的本机版本，其他条目照常提交；游标留在可重放的位置。
- [主密码冲突](core-state-machines/README.md#主密码冲突)只在本次解锁中确认。所选主密码用于各设备下次解锁。若云端有多个新密码，请在使用目标密码的设备上选择「保留本机主密码」。
- CloudKit 锁箱推送只暂存密文。Drive 单独保存已确认的清单分支，增量游标过期后会全量重验。已确认的清单消失时暂停同步，保留本机密码、条目和最后可信进度。[个人同步契约](proposals/02-pluggable-sync-backends.md)

### 切换云端与回退

[迁移和删除的状态、完整性约束与恢复路径](sync-recovery.md)

1. 在「保险箱同步」选择目标服务并确认。迁移保留同一个保险箱 ID 和修订图。客户端先同步源箱，再写入由箱密钥派生的签名密钥认证的迁移记录；记录包含箱、两端账号命名空间和新的代次。原云保留历史但不再接受客户端开启新的写入。
2. 目标云在迁移期间不开放普通同步。迁移设备上传后回读并验证清单和修订，再开放目标。迁移设备会在源云停写后补拉已经在途的修订；如果请求在切换后才落到源云，发起该请求的设备不会在见到停写标记后确认写入，其本机改动可以在连接目标云时合并。
3. 断网或退出后，在发起设备上选择「继续完成迁移」。目标尚未开放且仅有本机已知数据时可选择「撤销停写、回到原云」；一旦目标开始开放或发现未知改动，不允许直接回退。迁移期间不能改名、从本机移除保险箱或删除旧云副本。同步收到的改名会延后应用。
4. 其他设备看到旧云停写后，选择「连接并合并本地改动」。目标开放后，应用将本机离线改动按同一修订图合并，不需要导入新箱。合并主密码时使用本机上次确认的基准。

Drive 按代次和阶段命名迁移记录。同代并发停写时，先验证每条记录的签名，再按迁移 ID 选定顺序。已确认的目标停写记录优先于迟到的源端停写记录。相互矛盾的最终决定会阻止继续迁移。

曾开放并保留历史的目标副本不能被盲目复用。如果要在迁移完成后切回历史所在的后端，先在当前活跃箱收齐改动并导出加密备份，再[恢复为独立副本](vault-format.md#备份与恢复)。

### 删除云端副本或从本机移除

删除云端副本会永久移除预检范围内的同步条目和历史。**未下载的改动会丢失。** 请先在其他设备暂停同步，核对本机数据和加密备份。

1. 解锁目标箱，在「保险箱同步」点「删除云端副本…」。应用只读核对原账号下的对象，显示保险箱 ID、账号和对象数。
2. 输入本箱主密码并确认。应用等待本机在途同步结束，重新核对预检，再暂停本箱同步、保存删除快照并按快照删除。取消、口令不对或预检已变化都不会暂停本箱。
3. 删除如果中断，原账号联网且本箱解锁后会自动只读核对。确认已空才解绑；原快照有残留可明确选择「继续清理」；新对象、版本变化或未知控制对象不纳入原删除任务。发现上述变化时，选择「停止删除…」并确认，应用会保留当前云端对象并恢复删除前的同步设置。已删除的对象不会自动还原。若仍要删除，请先同步，再重新预检并确认。核实快照完全一致且本机历史完整后，可取消删除并恢复任务开始前的同步状态。

iCloud 只删除快照中的记录 ID，不删除整个区域。CloudKit 不提供按记录变更标签执行条件删除；同一记录在最后一次检查与删除之间被他机原地更新仍有竞态，所以需要先暂停其他设备。Drive 清理按文件 ID 和版本，不按文件名批量删除。未能核实账号或结果时，本机保留历史及删除进度。

「从本机移除…」只把本机保险箱移到废纸篓，不改变云端。应用检查已确认的修订和清单元数据（包括箱名和主密码信封），未开启同步或存在未确认改动时，会提示先同步或先导出加密备份。无法核实本机历史时不移除。

### 同步失败与重试

连续编辑合并后自动同步；解锁、唤醒或网络恢复会重新检查。临时断网或限流在后台指数退避，服务端要求的等待时间最多按一小时计算，手动同步可立即重试，不弹出错误提示。Drive 空闲时每五分钟检查一次，复用同一账号下版本未变且已验证的不可变清单；发出写入前仍重新核对远端清单、已确认修订和控制对象。主密码冲突、授权失效、空间不足或数据校验失败时，停止自动重试，处理后在「保险箱同步」中重试。切换账号后重新检查绑定，不向新账号写入旧箱。

重新开启同步会从本机历史重建进度。若只提示部分条目格式暂不支持，应用会隐藏相关条目，保留其历史并照常同步和备份。不要为此删除云端副本。

导入列表按箱检查清单，格式不支持的箱会单独列出。其他箱可正常导入。

格式错误提示会区分本机数据、云端清单和云端条目历史。保留原箱，先核对各设备的应用版本，再手动检查。Alpha 版本间不保证互读。若要恢复，使用已验证的加密备份恢复为独立副本。删除云端副本无法修复本机格式问题。

### 云端副本丢失

同步报告已确认的记录或区域缺失时，先检查原账号和服务状态。确认副本已丢失后保留暂停中的原箱和最后可信游标，不自动重传。可选择「改为仅本机使用」来解除绑定，或用有效加密备份恢复为独立副本，核对历史后再为新箱开启同步。加密备份编码后上限为 64 MiB，超限或验证失败时保留原箱和已有备份。若找不到有效副本，无法找回仅存在于已丢失云端的改动。[现有硬删除边界](core-state-machines/README.md#失败恢复边界)

## macOS 只读共享首版约定

共享箱使用 CloudKit。Apple ID 获得只读邀请后，每台 Mac 仍需单独配对。Viewer 在线核验成员目录后才能读取已发布的安全笔记。共享内容不进入系统 AutoFill。

Owner 发布的是独立副本。移出设备并轮换密钥后，旧设备仍可能保留已取得的内容。停止分享会保留个人原件和云端区域。个人备份中的管理密钥无法还原共享区历史。

[创建、加入、撤权与重试](shared-vault/README.md) · [发布与撤权决策](adr/shared-vault-publication.md) · [共享协议](proposals/03-team-shared-vaults.md)
