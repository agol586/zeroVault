# 阶段 3 · 逐箱同步规格

开启同步时绑定 CloudKit 容器、当前账号与箱 ID。自定义区名只包含随机箱 ID。每个修订有独立、不可变的记录，墓碑沿用修订格式。多个末端保留为冲突，继续使用现有版本选择器处理。数据面使用 CKSyncEngine；本地保存已确认上传的 ID 及增量游标。只有在整个批次通过认证、修订图完整且数据库事务提交后，才能推进游标。载荷按 16 MiB 每条、64 MiB 和 16,384 条每轮限制。后台暂存与随后前台收到的数据共用读取预算，重传同一条记录只计算一次。超限时保留本机数据和原有游标。

云端清单包含可移植的主密码信封和经 VEK 认证加密的箱名及信封指纹。新设备输入箱名及主密码打开同一份清单。清单更新使用 CloudKit 变更标签进行条件写入。两台设备同时改密时保留各自信封，提示用户选取要使用的版本。账号切换、停用或会话撤销后，旧轮次不得提交到本机。

先验收两个隔离的本地目录，覆盖首次下载、离线分支、删除对编辑、重复投递、错账号、坏密文及改密。再用已配置容器的签名构建和两台同账号设备验收网络、重开与账号切换。

## 签名构建与试用

在 Xcode 为宿主 App ID 关联已注册的 CloudKit 容器与 Push Notifications，并让两端使用同一个团队、容器和 CloudKit 环境。开发构建需要有效的 Apple Development 签名。内嵌扩展的标识为宿主 Bundle ID 加 `.credentials`。[Apple 的 CloudKit 配置说明](https://developer.apple.com/documentation/cloudkit/enabling-cloudkit-in-your-app)

工程会读取本机的 `macOS/Signing/Cloud.local.xcconfig`。取得标识后创建该文件，将下面两处示例值换为团队实际值，再用 ZeroVault scheme 运行。

```xcconfig
#include "CloudKit.xcconfig"
DEVELOPMENT_TEAM = YOUR_TEAM_ID
ZV_APP_IDENTIFIER = com.example.ZeroVault
```

配置默认使用 `iCloud.$(ZV_APP_IDENTIFIER)`。若已注册的容器名称不同，在同一文件里设置 `ZV_CLOUD_CONTAINER`。此配置为宿主选择对应平台的 CloudKit 和开发推送权限，提供自动填充的完整配置另见[系统能力签名](developer-assets.md#配置-apple-系统能力)。分发构建的推送环境应与分发描述文件匹配。使用本机配置文件前创建的离线开发箱可通过加密文件备份迁移至团队签名应用。

在「保险箱操作 → iCloud 同步」为已解锁的箱开启同步。另一台设备可在首次启动页选择「从 iCloud 下载保险箱」，或在同步面板输入原箱名和主密码。新增、编辑、删除、收藏或恢复历史版本后会请求同步，正在传输时会合并后续请求。解锁期间每分钟补查，也可点「立即同步」。暂停只停止本机传输。账号不符时暂停提交，切回原账号后重试。应用为已同步的箱注册区域静默订阅。系统投递后可暂存该区密文；只有再次解锁、核对账号并验证整批修订后才推进正式游标。系统钥匙串在锁屏时可能不可用，此时由下次解锁同步补取。推送投递和跨设备传播仍需签名真机验收。CloudKit 开发环境使用 ZVManifest / payload (Bytes)、ZVRevision / payload (Bytes) 或 asset (Asset)，发布前部署相同 schema 到生产环境。
