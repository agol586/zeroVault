# 云同步运行说明

**多保险箱设计稿**　[全局 iCloud 服务](../specs/multi-vault/spec.md#全局服务与逐箱权限)在零会话时也能检查账号、发现云端保险箱和暂存已绑定箱的密文。侧栏底部显示连接状态，箱名下显示[各箱同步进度](../specs/multi-vault/spec.md#icloud-与其他同步后端)。检查更新不等于完成同步。当前版本操作见下文。

本页区分仓库现有能力与[首版交付约定](proposals/05-google-drive-sync-and-shared-ui.md)。个人箱现有 iCloud、Google Drive 同步实现。macOS 的「共享保险箱」从已解锁的个人箱进入，使用 iCloud 的私有只读邀请。双 Mac 系统邀请及云端权限仍待签名真机验收。

[Mac 共享邀请与撤权验收](shared-vault/README.md#mac-真机验收)

## 签名构建

给宿主 App ID 关联 CloudKit 容器并启用推送。同一同步环境使用匹配的团队、容器和分发配置。发布前把使用的记录类型部署到生产环境。[Apple CloudKit 配置](https://developer.apple.com/documentation/cloudkit/enabling-cloudkit-in-your-app)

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

Mac 侧栏「云同步」打开「云账号」，列出本机所有保险箱，包括未配置同步的箱。已配置的箱显示所用服务、当前本机条目数和上次成功同步时间。[保险箱改名](adr/vault-lifecycle.md)后，重新解锁并完成同步，其他设备在同步后更新名称。遇到本机重名时不会覆盖其他箱，解决重名后请重试同步。离线编辑会改变条目数，成功提交同步后才会更新同步时间。未导入的云端保险箱需通过「从云端添加保险箱」查找。点箱名下方的状态或右上角「保险箱同步」直接进入同一窗口的「保险箱同步」页，查看当前箱的最后修改时间和同步状态。

在已解锁的箱上启用同步。iCloud 使用 CloudKit 私有区，Drive 使用隐藏的 `appDataFolder`。两个后端都只保存已认证加密的箱内容和同步元数据。标题、账号、域名和凭据留在密文里。云端仍可观察对象数量、大小和活动时间。

在另一台设备登录相同的云账号，打开「从云端添加保险箱」，验证主密码。若有同名箱，请在源设备的「保险箱同步」中核对完整的保险箱 ID，再点「导入」。导入先核对 UUID 和修订图。Drive 有并发改密时，可用任一当前分支的主密码导入。首次同步仍需解决冲突。已在本机的箱可以显式切换，同名异源箱可用源设备备份另名恢复。暂停或换号后可继续本机使用，连回原账号和命名空间后恢复同步。

上传前先校验本机密文和完整历史。父修订缺失、跨条目引用或成环时停止上传。iCloud 和 Drive 都按父修订在前的顺序组批。收到的修订通过验证后，与游标一起提交。

- 同时编辑保留冲突分支，删除写入墓碑。[主密码冲突](core-state-machines/README.md#主密码冲突)只在本次解锁中确认。若云端有多个新密码，请在使用目标密码的设备上选择「保留本机主密码」。
- CloudKit 锁箱推送只暂存密文。Drive 单独保存已确认的清单分支。应用无法使用增量进度时会回退到全量检查。已确认的清单消失时暂停同步，保留本机密码、条目和最后可信进度。[个人同步契约](proposals/02-pluggable-sync-backends.md)

### 首版迁移与回退

1. 先请其他设备暂停编辑，确认源设备最后一次同步成功，所需改动已到本机，再导出加密备份。
2. 选择「恢复为独立副本」并另取箱名，核对内容和历史，在新箱上启用目标后端。成功后通知其他设备选用新箱，原箱、云端副本和备份作为回退来源保留。
3. 目标同步失败可重试或继续用原箱。目标已有新改动时，先暂停其他设备编辑，确认目标端改动已收齐再备份。要带回这些改动，选择「恢复为独立副本」并在新箱启用原后端。若还有未收齐的改动，继续保留目标箱和目标设备上的副本供核对。

首版迁移以新 UUID 和新 VEK 为界。Core 已有本机就地重绑和回退，但这两个操作不会自动协调其他设备。[备份与独立恢复](vault-format.md#备份与恢复)

### 删除当前箱的 Google Drive 副本

**这是永久删除。** 本机保险箱、已导出的备份和其他设备上的本机数据保留。尚未下载的云端更改会丢失。请先在各设备完成同步，暂停其他设备的同步，并验证加密备份。

1. 解锁目标箱，打开「管理保险箱 → 管理云同步」，选择已绑定的 Google Drive，暂停本箱同步。
2. 在「高级操作」选择「删除 Google Drive 副本…」。核对箱名、完整保险箱 ID 和账号标识，输入本箱主密码并确认。
3. 删除成功后，本箱同步保持关闭。如需重新上传，请手动启用同步。只想移除此 Mac 上的本机文件时，请使用「从本机移除」，不要删除云端副本。

[Google 应用数据目录](https://developers.google.com/workspace/drive/api/guides/appdata)不支持移入垃圾箱。[files.delete](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/delete)支持已有的 `drive.appdata` 权限，按文件 ID 永久删除。无需申请整个云盘的读写权限。

ZeroVault 在当前绑定的账号和应用目录中按保险箱 UUID [分页列举文件](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/list)。核对路径、文件类型和应用属性后，先删除清单，再删除修订。仅处理这次列举的文件。由于[批量请求不保证执行顺序](https://developers.google.com/workspace/drive/api/guides/performance#batch-requests)，每次删除都等待上一次请求完成。最后重查目标箱，确认没有残留才清除本机同步绑定。

**中断后请先核对。** 网络中断、切换账号、锁箱或 [404 响应](https://developers.google.com/workspace/drive/api/guides/handle-errors#404_errors)都可能导致无法确认结果。部分文件可能已经永久删除。使用原账号打开「核对 Google Drive 副本」，这一步只查询。若仍有文件，进入「继续删除 Google Drive 副本」状态。此时仍保留本机数据和绑定，阻止恢复同步及本机移除。再次确认并完成清理后才可重新启用同步。其他设备若仍在上传，核对后也可能产生新文件。

### 删除当前箱的 iCloud 副本

删除会永久移除该个人箱在当前 iCloud 账号下的条目和历史。**未下载的改动会丢失。** 先在其他设备暂停同步，核对本机数据和加密备份。本机历史不完整时，应用会阻止删除和同步。修复本机文件后点「重新读取条目」，或用已验证的备份恢复为独立副本。

1. 解锁目标箱，打开「保险箱同步 → iCloud」，选择「暂停此保险箱的同步」。
2. 点「删除 iCloud 副本…」，核对箱名和完整的保险箱 ID，输入本箱主密码并确认。取消会保持暂停。
3. 完成后本机数据仍在。需要重新上传时，手动选择「为此保险箱启用同步」。

应用按当前账号和箱 UUID 定位私有区，无需解析云端清单。此操作仅适用于仍有本机原箱的 iCloud 个人副本。

```mermaid
flowchart TD
    A[本箱已暂停] --> B{账号和本箱授权有效？}
    B -->|否| C[保留本机数据和暂停状态]
    B -->|是| V{本机历史完整？}
    V -->|否| C
    V -->|是| D[请求删除本箱私有区]
    D --> E{确认已删除或区域不存在？}
    E -->|否| C
    E -->|是| F{会话与绑定仍有效且本机历史完整？}
    F -->|否| C
    F -->|是| G[解除同步绑定，保留本机条目]
    G --> I[手动开启同步]
    I --> J{本机密文认证和历史校验通过？}
    J -->|否| K[停止开启，保留原箱]
    J -->|是| L[按历史顺序上传原密文，隐藏不支持的条目]
    C --> H[核对账号和本机历史后重试]
    H --> B
```

请求发出后如果锁箱、换号、断网或本机历史受损，云端可能已完成删除。本机未确认时保留绑定和进度。

### 同步失败与重试

临时断网或服务中断后，保存条目和定期检查仍会触发同步。主密码冲突、授权失效、空间不足或数据校验失败时，本次解锁期间停止自动重试。处理问题后手动重试。切换账号后重新检查绑定。

重新开启同步会从本机历史重建进度。若只提示部分条目格式暂不支持，应用会隐藏相关条目，保留其历史并照常同步和备份。不要为此删除云端副本。

导入列表按箱检查清单，格式不支持的箱会单独列出。其他箱可正常导入。

格式错误提示会区分本机数据、云端清单和云端条目历史。保留原箱，先核对各设备的应用版本，再手动检查。Alpha 版本间不保证互读。若要恢复，使用已验证的加密备份恢复为独立副本。删除云端副本无法修复本机格式问题。

### 云端副本丢失

同步报告已确认的记录或区域缺失时，先检查原账号和服务状态。确认副本已丢失后保留暂停中的原箱和最后可信游标。能打开最新完整本机箱时导出新备份，也可使用已有的有效备份。恢复为独立副本并核对历史，然后对新箱启用同步。加密备份编码后上限为 64 MiB，超限或验证失败时保留原箱和已有备份。若找不到有效副本，无法找回仅存在于已丢失云端的改动。[现有硬删除边界](core-state-machines/README.md#失败恢复边界)

## macOS 只读共享首版约定

共享箱使用 CloudKit。Apple ID 获得只读邀请后，每台 Mac 仍需单独配对。Viewer 在线核验成员目录后才能读取已发布的安全笔记。共享内容不进入系统 AutoFill。

Owner 发布的是独立副本。移出设备并轮换密钥后，旧设备仍可能保留已取得的内容。停止分享会保留个人原件和云端区域。个人备份中的管理密钥无法还原共享区历史。

[创建、加入、撤权与重试](shared-vault/README.md) · [发布与撤权决策](adr/shared-vault-publication.md) · [共享协议](proposals/03-team-shared-vaults.md)
