# 03: Google Drive 个人箱同步与 iCloud ↔ Google Drive 迁移

**What to build:** 为个人保险箱接入 Google Drive 同步后端：通过 OAuth 2.0 + PKCE 获取最小权限（`drive.appdata`），将 Token 仅存本机 Keychain，以稳定的 Google 用户 ID + 根目录 ID 绑定同步命名空间；实现基于 `changes.list` 的增量拉取、游标失效全量兜底、同名修订回读解密比对、有界分批收发，以及 iCloud 与 Google Drive 之间可断点续传的单箱切换迁移（保留旧远端数据供回滚）。参考提案：`docs/proposals/02-pluggable-sync-backends.md`。

**Blocked by:** 01: 修订项目章程允许 Google Drive 同步, 02: 同步协议抽象与不可变清单兼容（CloudKit 零回归）

**Status:** ready-for-agent

- [ ] 用户可在 macOS/iOS 完成 Google Drive OAuth 登录并同步个人箱，Token 仅存 Keychain 且不进入数据库、日志或备份
- [ ] Token 过期刷新平滑续传；切换为其他 Google 账号时按账号不符安全拦截，不覆盖本地库
- [ ] 上传同名修订时强制回读解密并按修订历史规则比对，篡改或冲突直接拒绝并保留原有本地库
- [ ] 双设备间新增、编辑、删除（墓碑）、并发编辑与并发改主密码冲突均可正确收敛
- [ ] iCloud ↔ Google Drive 迁移支持有界分批与中断续传，迁移完成后不自动删除旧后端远端数据

## Comments
