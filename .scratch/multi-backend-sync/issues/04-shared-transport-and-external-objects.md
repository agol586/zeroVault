Status: ready-for-human

# 04: 共享传输通道与外置目录支持（CloudKit CKShare + Drive 共享文件夹）

**What to build:** 在多后端同步层补齐共享保险箱所需的传输与对象能力：支持 `e/<epoch>/r/<uuid>` 密钥代际路径、`ext/<object-id>` 外置大对象读写与严格高版本拒绝门槛；打通 CloudKit Shared Database（`CKShare`）与 Google Drive 普通共享文件夹（按需增量授权 `drive.file`）的发现与增量交换。参考提案：`docs/proposals/02-pluggable-sync-backends.md`。

**Blocked by:** 03: Google Drive 个人箱同步与 iCloud ↔ Google Drive 迁移

## 原验收条件

- [x] 同步层支持跨 `epoch` 路径与超过 16 KiB 的 `ext/` 外置对象有界收发，不覆盖旧 `epoch` 修订
- **原方案已替代** Google Drive 仅在创建或加入共享箱时按需增量申请 `drive.file` 权限，个人箱继续隔离在 `appDataFolder`
- **原方案已替代** CloudKit `CKShare` 与 Google Drive 共享文件夹均可发现远端共享箱并完成增量同步交换
- [x] 旧版客户端或未启用共享版本的解析器遇到未知高版本共享清单时直接拒绝读写，不做静默忽略

## Comments

2026-12-20 · 以[首版方案 05](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md)为准。SharedChannelTests 7 项、CloudKitShareCreationTests 14 项通过，覆盖跨代对象隔离、外置对象上限和私有分享创建。SharedVaultTests 的 testUnknownDirectoryVersionIsRejected 通过。首版共享仅开放 CloudKit，Google Drive 仅用于个人箱，不申请共享文件夹权限。真实系统邀请与撤权见[签名验收任务](../../sync-architecture-and-shared-ui/issues/03-shared-vault-oauth-scope-and-channel-api.md)。

本轮自动化使用 mock 数据和本机测试环境，未连接真实云端账号。
