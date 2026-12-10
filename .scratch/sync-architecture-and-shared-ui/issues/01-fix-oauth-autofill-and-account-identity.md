# 01 首发 Google Drive 个人配置与账号状态

**交付** 从构建配置加载 iOS 类型无 Secret 的 Google OAuth Client ID 和原生回调，Google Drive 专注个人箱（`drive.appdata`，`sharedVaults = false`）。全局云账号页提供连接、退出和账号摘要，移除 Client ID 输入框。

**规格** [个人云同步设计](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#三个人云同步设计里程碑-1)

**Blocked by:** 无

**Status:** ready-for-agent

- [ ] 签名构建注入 iOS 类型 OAuth Client ID 与 `com.googleusercontent.apps.<ID>:/oauth2redirect` 回调，开发构建可通过本地构建配置指定独立测试项目；配置缺失或无效时仅提示 Drive 不可用。
- [ ] `GoogleDriveAuth` 仅请求 `drive.appdata`（移除 `GoogleDriveScope.file` 与 `include_granted_scopes`），清理 `GoogleDriveSyncBackend.swift` 中遗留的 `drive.file` 共享文件夹死代码；严格校验 Token 响应中的实际 `scope` 与 `refresh_token`，防 Partial Grant 或静默降级；`GoogleDriveSyncBackend` 明确 `capabilities.sharedVaults = false`。
- [ ] 账号摘要（`accountProfile()`）独立于 `probeNamespace()` 且仅在内存显示，邮箱/名称缺失或失败时降级为脱敏标识，不阻断个人同步。
- [ ] 连接或换号核对授权与命名空间后再提交；取消、拒绝、部分授权或验证失败保留原连接；确认换号或退出后作废旧请求、保留本机数据/绑定/游标，重连原命名空间可恢复。
- [ ] 自动化测试覆盖 scope 校验、账号摘要降级与换号竞态；签名真机验收干净安装、登录回调、重启刷新、密码器填充不串扰与换号重连。

## Comments
