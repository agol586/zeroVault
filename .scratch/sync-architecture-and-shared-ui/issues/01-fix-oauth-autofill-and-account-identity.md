# 01: 修复 Google OAuth 密码器串扰清空问题并展示已登录账号信息

**What to build:** 修复触发密码器输入主密码时清空 Google OAuth 客户端 ID 与登录态的缺陷，引入内置默认 Google OAuth Client ID 机制，并在 UI 明确展示当前已登录的 Google 账号身份。
1. 支持从 `Info.plist` 读取构建期注入的默认 Client ID（`ZVGoogleDriveClientID` / `ZV_GOOGLE_DRIVE_CLIENT_ID`），并将用户自定义 Client ID 收纳到「高级」折叠区，采用显式「编辑/保存/恢复默认」模式（已登录时默认只读折叠，移除 `onChange` 即时覆写 `UserDefaults` 与重置 `googleDriveSignedIn` 的逻辑）；
2. 在 `GoogleDriveSyncBackend` / `GoogleDriveVaultSync` 增加独立的非致命 `accountProfile()` 查询（`about?fields=user(emailAddress,displayName,permissionId)`）并仅在内存中展示。

**Blocked by:** 无

**Status:** ready-for-agent

- [ ] 支持构建期默认 Client ID（`ZV_GOOGLE_DRIVE_CLIENT_ID` -> `Info.plist` `ZVGoogleDriveClientID`）与「高级：自定义 OAuth Client ID」覆盖/恢复默认；未配置构建期默认值时仍可通过高级区手动填写
- [ ] 已配置且已登录 Google Drive 时，`clientID` 以只读摘要展示，不与主密码 `SecureField` 同处可编辑表单；在主密码框触发系统/第三方密码器自动填充不会篡改或清空 `GoogleDriveClientID` 与登录态
- [ ] 修改 `clientID` 需显式进入编辑态并点击保存，未保存或格式无效时不覆写 `UserDefaults`、不销毁现有 Keychain Token
- [ ] `GoogleDriveVaultSync` 提供独立的非致命 `accountProfile()` 账号摘要查询（`emailAddress` / `displayName` 均为可选，缺失时降级为脱敏 `permissionId`，绝不修改 `probeNamespace()` 也不阻断同步，不写入 SQLite、日志或备份），登录成功及重启恢复会话后界面可见当前 Google 账号标识
- [ ] 单元测试覆盖 `configureGoogleDrive` 边界情况与账号摘要解析（含缺失邮箱降级场景）

## Comments
