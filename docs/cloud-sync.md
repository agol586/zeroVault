# 云同步运行说明

本页区分仓库现有能力与[首版交付约定](proposals/05-google-drive-sync-and-shared-ui.md)。个人箱现有 iCloud、Google Drive 同步实现。macOS 的「共享保险箱」从已解锁的个人箱进入，使用 iCloud 的私有只读邀请。双 Mac 系统邀请及云端权限仍待签名真机验收。

macOS Debug 构建提供原生邀请验收入口，仅使用合成标记。[双 Mac 签名验收步骤](../.scratch/sync-architecture-and-shared-ui/issues/03-shared-vault-oauth-scope-and-channel-api.md#双-mac-真机验收)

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

回调 scheme 必须与同平台客户端的反转 ID 匹配。App 在「保险箱操作 → 云账号」连接 Google Drive，使用 PKCE 和 `drive.appdata`，令牌仅存本机 Keychain。构建缺少匹配配置时页面显示 Google Drive 不可用。[Google 的 Apple 平台客户端与回调配置](https://developers.google.com/identity/sign-in/ios/api-access)

## 个人箱同步

在已解锁的箱上启用同步。iCloud 使用 CloudKit 私有区，Drive 使用隐藏的 `appDataFolder`。两个后端都只保存已认证加密的箱内容和同步元数据。标题、账号、域名和凭据留在密文里。云端仍可观察对象数量、大小和活动时间。

在另一台设备连接同一命名空间，通过云端导入输入该箱主密码。导入先核对 UUID 和修订图。已在本机的箱可以显式切换，同名异源箱可用源设备备份另名恢复。暂停或换号后可继续本机使用，连回原账号和命名空间后恢复同步。

两个设备同时改一条条目时保留冲突分支，删除使用墓碑。并发改主密码时在当前箱解决信封冲突。CloudKit 锁箱推送只暂存密文，Drive 使用变化游标和全量重验。两者均验证后把修订与游标一次提交。Drive 在本机记录已确认的清单哈希。若该清单消失而旧版仍在，同步会暂停，保留本机当前密码、条目和最后可信进度。[个人同步契约](proposals/02-pluggable-sync-backends.md)

### 首版迁移与回退

1. 先请其他设备暂停编辑，确认源设备最后一次同步成功，所需改动已到本机，再导出加密备份。
2. 选择「恢复为独立副本」并另取箱名，核对内容和历史，在新箱上启用目标后端。成功后通知其他设备选用新箱，原箱、云端副本和备份作为回退来源保留。
3. 目标同步失败可重试或继续用原箱。目标已有新改动时，先暂停其他设备编辑，确认目标端改动已收齐再备份。要带回这些改动，选择「恢复为独立副本」并在新箱启用原后端。若还有未收齐的改动，继续保留目标箱和目标设备上的副本供核对。

首版迁移以新 UUID 和新 VEK 为界。Core 已有本机就地重绑和回退，但这两个操作不会自动协调其他设备。[备份与独立恢复](vault-format.md#备份与恢复)

### 云端副本丢失

同步报告已确认的记录或区域缺失时，先检查原账号和服务状态。确认副本已丢失后保留暂停中的原箱和最后可信游标。能打开最新完整本机箱时导出新备份，也可使用已有的有效备份。恢复为独立副本并核对历史，然后对新箱启用同步。加密备份编码后上限为 64 MiB，超限或验证失败时保留原箱和已有备份。若找不到有效副本，无法找回仅存在于已丢失云端的改动。[现有硬删除边界](core-state-machines/README.md#审计基线中有缺口的分支)

## macOS 只读共享首版约定

共享箱使用 CloudKit。Apple ID 获得只读邀请后，每台 Mac 仍需单独配对。Viewer 在线核验成员目录后才能读取已发布的安全笔记。共享内容不进入系统 AutoFill。

Owner 发布的是独立副本。移出设备并轮换密钥后，旧设备仍可能保留已取得的内容。停止分享会保留个人原件和云端区域。个人备份中的管理密钥无法还原共享区历史。

[创建、加入、撤权与重试](shared-vault/README.md) · [发布与撤权决策](adr/shared-vault-publication.md) · [共享协议](proposals/03-team-shared-vaults.md)
