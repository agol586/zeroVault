# iCloud 逐箱同步

## 签名构建

给宿主 App ID 关联已注册的 CloudKit 容器，并启用 Push Notifications。两端用同一个开发团队、容器和 CloudKit 环境。[Apple CloudKit 配置说明](https://developer.apple.com/documentation/cloudkit/enabling-cloudkit-in-your-app)

在本机建 `macOS/Signing/Cloud.local.xcconfig`，换成自己的 Team ID 和 Bundle ID，再用 Xcode 的 `ZeroVault` scheme 运行。

```xcconfig
#include "CloudKit.xcconfig"
DEVELOPMENT_TEAM = YOUR_TEAM_ID
ZV_APP_IDENTIFIER = com.example.ZeroVault
```

默认容器是 `iCloud.$(ZV_APP_IDENTIFIER)`，要换容器就设 `ZV_CLOUD_CONTAINER`。发布前把 schema 部署到生产环境，核对 `ZV_PUSH_ENVIRONMENT` 与分发描述文件。以前用本地开发版建的箱，可以导出备份，再用团队签名版恢复。[AutoFill 签名](developer-assets.md#配置-apple-系统能力)

## 开启与下载

1. 解锁保险箱，在「保险箱操作 → iCloud 同步」点「为本箱开启同步」。编辑后会发起同步，解锁期间也会定期检查。要手动触发就点「立即同步」。
2. 在另一台设备上登录同一 iCloud 账号，选「从 iCloud 下载保险箱」，输入原箱名和主密码。
3. 暂停后可以继续在本机用这个箱。如果同步提示账号不符，切回原账号再试。

## 提交与兼容

每个箱的同步状态绑定 iCloud 账号、容器和箱 ID。CloudKit 私有区每条修订存一份密文，删除也写成修订。两端同时改同一条目时，保留两个版本。清单包含主密码信封，箱名和信封指纹由 VEK 认证加密。两端同时改主密码时，由用户选保留哪份信封。

`CKSyncEngine` 可以先在后台暂存密文。箱解锁后再核对账号、验证整批修订，最后用同一个事务写入修订和游标。切账号、停用同步或撤销会话后，这一轮不能提交。

每条最多 16 MiB，每轮最多 64 MiB 和 16,384 条。后台暂存和前台拉取共用上限，重复记录只算一次。超过上限时，当前箱的数据和游标照旧。

开发 schema 用 `ZVManifest.payload`（Bytes），修订用 `ZVRevision.payload`（Bytes）或 `ZVRevision.asset`（Asset）。[推送与跨设备验收](implementation-roadmap.md#待验收)

## Google Drive 后端与迁移

- `GoogleDriveSyncBackend` 把个人箱对象存放在 `appDataFolder`（仅 `drive.appdata` 权限，OAuth 2.0 + PKCE）。Token 只存 Keychain（`WhenUnlockedThisDeviceOnly`），不进入 SQLite、日志、备份或同步密文。
- 命名空间绑定 `permissionId` 与根目录 ID，不绑定 Token；切换 Google 账号会以账号不符拦截。
- 增量拉取使用 `changes.list` 游标（存于 `SyncState.checkpoint`）；游标失效时先取新游标再全量列举。已存在的同名修订会回读，由提交事务认证并比对，不重复上传。
- 单箱单活跃后端。`SyncCoordinator.migrate` 在解锁且无主密码冲突时重绑后端并分批上传，可中断续传；旧后端远端数据保留，`rollbackBackend` 可回退。
