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

## 共享传输通道（任务 04）

`SharedVaultChannel` 在 `SharedObjectStore`（CloudKit Shared Database 的 `CKShare` 区域、Drive 普通共享文件夹）之上提供共享保险箱的传输契约：

- 对象不可变：同名对象必须字节相同，否则拒绝；旧 `epoch` 的修订永不覆盖（`e/<epoch>/r/<uuid>` 按 epoch 分别保存），低于 `epochFloor` 的写入被拒绝。
- `ext/<object-id>` 外置对象单条 ≤ 16 MiB，拉取按条数与总字节数有界。
- 清单版本不是 1 或 2 时读写均抛 `VaultError.version`，不静默忽略（个人箱同步同样适用）。
- Drive：个人箱仍只用 `drive.appdata` 与 `appDataFolder`；创建或加入共享箱时才增量申请 `drive.file`（`include_granted_scopes`），未授权时抛 `scopeRequired`。共享文件夹命名为 `ZeroVault-<uuid>`，增量使用 `changes.list`，游标失效时全量列举。
- CloudKit：共享区域前缀为 `ZeroVaultS1-`（与个人箱 `ZeroVault1-` 区分），通过 `recordZoneChanges` 增量拉取；创建时生成区域级 `CKShare`。
- 限制：`drive.file` 下加入者需通过 Picker 授权共享文件夹并提供文件夹 ID；CloudKit 共享路径未经真机验证；UI 尚未接入。

## 只读共享箱（Owner + Viewer）

`SharedVault.swift` 在共享通道之上提供密码学层，不新增数据库：

- Owner 管理签名私钥（Ed25519）以 `zerovault-shared-admin:<vault-id>` 条目存放在 Owner 个人箱，随个人箱同步与 `.zvbackup` 恢复；新设备据此取回密钥环并继续管理。
- 成员目录存于 `ext/dir-<seq>`，由 Owner 签名，带递增 `seq` 与前一目录哈希链；Viewer 钉扎 Owner 公钥指纹（带外核对），目录倒退、分叉、断链或指纹不符一律拒绝，未知高版本直接报版本错误。
- 共享箱密钥按 epoch 用 HPKE（X25519）封装给各成员设备；目录对每代密钥签发承诺值。
- 修订位于 `e/<epoch>/r/<id>`，带作者签名；Viewer 或未知作者的写入被拒绝。
- 共享箱拒绝硬件 Key（SEP SSH、设备绑定通行密钥），请保存在个人箱。
- 移出成员会推进 `epoch + 1`，以新密钥重写活跃条目；旧明文无法撤回，`SharedRotationReport.notice` 提示轮换上游密码或 Token。

### Editor 角色

- Owner 可添加 `editor`；Editor 可新增、查看、编辑条目，每条修订都带作者设备签名，所有客户端验签。
- 非 Owner 签名的墓碑（删除）修订在验签时直接拒绝，即使存储层允许写入也无法逻辑删除条目。
- Editor 与 Owner 并发编辑按修订图保留双分支，不静默覆盖；`SharedHistory.rollback` 以新修订把任意历史版本内容恢复到所有当前头之上，历史保持不可变。

### 扫码加人与 AutoFill

- `SharedPairing` 编码/解析带校验和的二维码载荷：Owner 邀请（指纹钉扎）与设备公钥。二维码只是传输；双方还须核对 `checkCode`（20 位十六进制分组），不一致或被篡改一律拒绝。成员新增设备同样由新设备出示二维码，Owner 核对后 `add`。
- `SharedAutoFill` 在内存持有已解锁共享箱的登录/TOTP 身份（硬件 Key 除外），`publish(to:)` 将其以 catalog 密钥加密写入 `ProviderStore` 的独立 `.shared` 文件（零明文落盘），AutoFill 扩展经 `identities()`/`value()` 跨进程读取；锁箱或被移出（`load` 失败）时调用 `clear(from:)` 同时清空内存、扩展侧缓存与系统候选。限制：共享箱通行密钥暂不进入扩展（仅登录/TOTP）；扩展侧沿用现有用户验证流程，共享条目不经设备信封再包装。
- 修订作者角色按修订所属 `epoch` 的已验签历史目录校验：被移出的 Editor 旧 epoch 合法历史仍可验证，新 epoch 写入一律拒绝；需拉取完整目录序列。
- macOS 提供 `SharedPairingCodeView` / `SharedPairingEntryView`（中英文本地化）。

限制：成员设备私钥的 Keychain 持久化、相机扫码与导航接入、共享箱凭据在 AutoFill 扩展内的取值授权尚未实现；仅支持单个 Owner 设备角色之外的 Viewer/Editor 添加。
