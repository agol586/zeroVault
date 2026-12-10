# 03 抽象共享传输与设备密钥接口，实现 CloudKitSharedTransport

**交付** 在 `VaultCore` 建立后端无关的共享抽象层（`SharedTransportProvider`、`SharedDeviceIdentityStore`，复用现有 `SharedObjectStore` / `SharedVaultChannel`），首版落地 `CloudKitSharedTransport`（基于现有 `CloudKitSharedStore` + `CKShare` Zone 共享），为后续扩展 R2/S3/WebDAV/Git 留好零侵入接缝。

**规格** [四层解耦架构与可扩展接口](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#二四层解耦架构与可扩展接口)

**Blocked by:** 无（可与 01/02 并行或在其后执行）

**Status:** ready-for-agent

- [ ] 定义 `SharedTransportProvider` 协议（命名空间校验、创建共享位置、触发/接受后端分享邀请、列举可见 `SharedVaultRef`、构造 `SharedVaultChannel`），不暴露任何 CloudKit 专属类型给上层编排与 UI。
- [ ] 实现 `CloudKitSharedTransport`（与 `CloudKitBackend` 共享同一 `CKContainer` 实例，协议独立）：在 `macOS/ZeroVault/Info.plist` 启用 `CKSharingSupported = true`；`ZeroVaultS1-<uuid>` Zone 与私有 `CKShare`（`publicPermission = .none`）创建支持幂等重试与回读复用；支持 macOS 原生 `NSSharingService(.cloudSharing)` 邀请、系统回调 `userDidAcceptCloudKitShareWith` 及粘贴链接 `shareMetadata(for:)` + `CKAcceptSharesOperation` 接收。
- [ ] 定义 `SharedDeviceIdentityStore` 协议并实现 `KeychainSharedDeviceIdentityStore`（`WhenUnlockedThisDeviceOnly` + `SecAccessControl` 用户存在/生物识别保护）及测试用内存实现。
- [ ] 单元测试覆盖 `SharedTransportProvider` 契约、内存传输适配器、`KeychainSharedDeviceIdentityStore` 读写与 `CloudKitSharedStore` 不可变对象幂等发布。

## Comments
