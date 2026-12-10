# 03: 打通 SharedVault Core 层增量 OAuth 授权、传输通道暴露与设备私钥持久化

**What to build:** 补齐 `VaultCore` 共享箱进入真实应用层前的三处 API 断点：
1. `GoogleDriveVaultSync` 新增 `authorizeSharing(clientID:redirectURI:)`（以 `[.appData, .file]` + `include_granted_scopes=true` 增量授权）及 `hasSharingScope() -> Bool`；
2. `GoogleDriveVaultSync` 与 `CloudVaultSync` 对外暴露 `sharedChannel(_:epochFloor:)`，并为 Google Drive 增加按分享链接或 Folder ID 解析并校验 `SharedVaultRef` 的方法（提取 folder ID、查询 `capabilities(canAddChildren)` 与目录名 `ZeroVault-<uuid>`）；
3. 为 `SharedDeviceIdentity` 提供 `KeychainSharedDeviceIdentityStore`（`WhenUnlockedThisDeviceOnly`，按需生成并读取本机设备 X25519/Ed25519 密钥对，绝不落 SQLite、日志或备份）。

**Blocked by:** 01: 修复 Google OAuth 密码器串扰清空问题并展示已登录账号信息

**Status:** ready-for-agent

- [ ] 个人箱登录仍仅申请 `drive.appdata`；仅在用户触发共享箱功能时增量申请 `drive.file`，授权后 `hasSharingScope()` 返回 `true` 且保留原 `drive.appdata` 能力
- [ ] `GoogleDriveVaultSync` 支持通过完整 Drive 文件夹 URL 或纯 Folder ID 解析 `SharedVaultRef` 并正确识别只读/可写权限（`canAddChildren`）；非法 ID、非共享箱文件夹，或不同自建 OAuth Client ID 下因 `drive.file` 隔离导致的 404 均返回可区分的明确错误
- [ ] `GoogleDriveSyncBackend` 在全量列举共享目录返回空时二次探测 `files.get(folderId)`，区分「空目录」与「访问权限被撤销/文件夹被删除」
- [ ] 同 OAuth Client ID 下 `sharedVaults()` 可自动列举他人共享给当前 Google 账号的 `ZeroVault-<uuid>` 文件夹（区分已加入与待加入）
- [ ] `GoogleDriveVaultSync` 与 `CloudVaultSync` 均可通过公开 API 获取 `SharedVaultChannel`
- [ ] `KeychainSharedDeviceIdentityStore` 使用 `WhenUnlockedThisDeviceOnly` + `SecAccessControl`（用户存在/生物识别门禁）持久化本机设备私钥，支持创建、读取、复用，并有单元测试覆盖

## Comments
