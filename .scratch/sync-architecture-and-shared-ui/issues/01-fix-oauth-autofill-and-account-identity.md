# 01 首发云账号配置与切换

**交付** 发布构建使用目标平台的 Google OAuth Client ID 和原生回调。全局账号页提供连接、退出和账号摘要。个人 Drive 只使用 `drive.appdata`。

**规格** [连接与导入](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#连接与导入)

**Blocked by:** 无

**Status:** ready-for-human

- [x] 各平台从构建配置读取 iOS 类型 Client ID 及匹配回调。发布界面移除 Client ID 输入框。缺少配置时只提示 Drive 不可用。开发构建可用独立测试项目。Drive 不提供共享能力，同步清理 `GoogleDriveAuth` 的 `.file` / `include_granted_scopes` 及 `GoogleDriveSyncBackend` 遗留的 `drive.file` 共享代码。
- [x] PKCE 首次连接验证授权、命名空间和可刷新凭据。正常刷新未返回新 refresh token 时沿用同账号旧值。账号摘要仅在内存显示，失败降级为脱敏标识。
- [x] Google 换号先验证候选连接，失败保留原会话。确认换号或退出时作废旧代次。网络重试、Keychain 保存或清除、数据提交均核对账号和代次。覆盖旧刷新晚到成功、晚到失败及上传途中换号。
- [x] `CKAccountChanged` 到达后先禁止旧代次提交并通知共享会话回收，再探测账号。覆盖返回结果与本地提交之间的换号。原绑定、游标和本机数据保留，原命名空间恢复后继续同步。
- [ ] 在干净安装的签名真机上，用发布候选配置验证首次 Drive 连接、重启后刷新、取消、账号切换、退出及重连。触发密码器填充时云账号配置和会话保持稳定。

## Comments

- 已接入构建期 Google OAuth 配置、独立云账号页及 Core 账号代次校验。合成测试覆盖旧刷新结果、请求重试和旧轮次落盘。本地 macOS、iOS 模拟器及通用 iOS 设备构建产物均已检查 Client ID 与回调 scheme。签名真机的首次连接、换号、重连待验收。

- 2026-12-13 本机验证覆盖 PKCE 和回调、候选账号失败保留原凭据、旧刷新成功或失败晚到，以及换号后的上传重试。向通知中心投递合成 `CKAccountChanged`，在 SQLite 提交前触发账号代次切换并核对回滚，再用新代次提交。工作区验证了缺少配置和回调不匹配时禁用 Drive。真实系统登录、实际 Keychain 跨重启与 AutoFill 交互仍由上面的签名设备项验收。[Drive 回归](../../../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift) · [账号提交回归](../../../Core/Tests/VaultCoreTests/SyncBackendTests.swift) · [工作区配置](../../../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift)
