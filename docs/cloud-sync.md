# 云同步运行说明

本页区分仓库现有能力与[首版交付约定](proposals/05-google-drive-sync-and-shared-ui.md)。个人箱现有 iCloud、Google Drive 同步实现。macOS 只读共享的 Core 协议和 CloudKit 通道已存在，产品入口和签名真机验收由任务 03 至 06 交付。

macOS Debug 构建提供原生邀请验收入口，仅使用合成标记。[双 Mac 签名验收步骤](../.scratch/sync-architecture-and-shared-ui/issues/03-shared-vault-oauth-scope-and-channel-api.md#双-mac-真机验收)

## 签名构建

给宿主 App ID 关联 CloudKit 容器并启用推送。同一同步环境使用匹配的团队、容器和分发配置。发布前把使用的记录类型部署到生产环境。[Apple CloudKit 配置](https://developer.apple.com/documentation/cloudkit/enabling-cloudkit-in-your-app)

本机构建可用 `macOS/Signing/Cloud.local.xcconfig`，配置开发团队、Bundle ID 和需要的容器。以下示例使用占位值。

```xcconfig
#include "CloudKit.xcconfig"
DEVELOPMENT_TEAM = YOUR_TEAM_ID
ZV_APP_IDENTIFIER = com.example.ZeroVault
```

默认容器是 `iCloud.$(ZV_APP_IDENTIFIER)`，可通过 `ZV_CLOUD_CONTAINER` 指定。核对 `ZV_PUSH_ENVIRONMENT` 和分发描述文件。[签名基线](implementation-roadmap.md#待验收)

在 Google Cloud 项目启用 Drive API，为签名宿主的 Bundle ID 注册 iOS 类型 OAuth Client ID。发布构建注入正式项目的各平台客户端，开发构建可在 `Cloud.local.xcconfig` 配置独立测试项目。以下值仅为示例。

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

两个设备同时改一条条目时保留冲突分支，删除使用墓碑。并发改主密码时在当前箱解决信封冲突。CloudKit 锁箱推送只暂存密文，Drive 使用变化游标和全量重验。两者均验证后把修订与游标一次提交。已确认远端内容缺失时保留本机数据和最后可信进度。[个人同步契约](proposals/02-pluggable-sync-backends.md)

### 首版迁移与回退

1. 先请其他设备暂停编辑，确认源设备最后一次同步成功，所需改动已到本机，再导出加密备份。
2. 选择「恢复为独立副本」并另取箱名，核对内容和历史，在新箱上启用目标后端。成功后通知其他设备选用新箱，原箱、云端副本和备份作为回退来源保留。
3. 目标同步失败可重试或继续用原箱。目标已有新改动时，先暂停其他设备编辑，确认目标端改动已收齐再备份。要带回这些改动，选择「恢复为独立副本」并在新箱启用原后端。若还有未收齐的改动，继续保留目标箱和目标设备上的副本供核对。

首版迁移以新 UUID 和新 VEK 为界。Core 已有本机就地重绑和回退，但这两个操作不会自动协调其他设备。[备份与独立恢复](vault-format.md#备份与恢复)

### 云端副本丢失

同步报告已确认的记录或区域缺失时，先检查原账号和服务状态。确认副本已丢失后保留暂停中的原箱和最后可信游标。能打开最新完整本机箱时导出新备份，也可使用已有的有效备份。恢复为独立副本并核对历史，然后对新箱启用同步。加密备份编码后上限为 64 MiB，超限或验证失败时保留原箱和已有备份。若找不到有效副本，无法找回仅存在于已丢失云端的改动。[现有硬删除边界](core-state-machines/README.md#审计基线中有缺口的分支)

## macOS 只读共享首版约定

以下是计划中的用户流程。工作区已具备配对组件和 Debug 共享验收页，创建、加入及成员管理的正式产品入口仍待接入。[功能与界面审核](product-audit.md)

1. Owner 在原指定 Mac 解锁个人箱并建箱，以系统面板发私有只读邀请。Viewer 点击系统邀请，再与 Owner 双向核对配对码，批准后才能在线只读打开。
2. Owner 从个人箱复制允许共享的安全笔记，个人原件保留。Viewer 刷新可读取已发布的新条目。发布响应丢失时重试复用原签名密文。共享按全量历史设容量预算，到预算后仍可读和移除成员。
3. 移出设备后，应用先确认签名目录与新 epoch，再提示处理不再需要的 Apple ID 分享权限。Viewer 若先失去云端访问会关闭会话并显示暂不可访问，已经取得的旧内容仍可能被保留。
4. 停止分享时，Owner 暂停发布，在原生面板撤销 `CKShare`。回读确认后共享箱退役，个人原件和云端 Zone 保留。结果不明时继续暂停，恢复连接后复查。明确取消且确认云端分享仍在时可继续发布。Owner 设备永久丢失时，用个人原件另建并重新邀请。个人备份中的管理密钥本身不包含旧共享区的修订。

Viewer 可移除本机缓存而保留信任头，设备更换走重新配对。锁箱、睡眠、超时、换号和授权异常时回收会话。恢复连接后先在线重验。首版共享凭据不进入系统 AutoFill。[共享协议](proposals/03-team-shared-vaults.md) · [真机验收任务](proposals/05-google-drive-sync-and-shared-ui.md#四任务与验收)
