# 02 拆分个人云同步入口、本机元数据与云端导入

**交付** 全局云账号、当前箱同步、从云端添加各有独立入口；仅存本机的 `SyncState` 补充 `lastSyncedAt` 与 `itemCount`（双后端通用、零知识不上传）；复用现有 CloudKit 和 Drive 个人箱同步、迁移与备份恢复。

**规格** [个人云同步设计](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#三个人云同步设计里程碑-1)

**Blocked by:** [01](01-fix-oauth-autofill-and-account-identity.md)

**Status:** ready-for-agent

- [ ] 仅「当前箱同步页」随锁箱或切箱关闭；浏览全局账号与后端列表不静默改默认同步偏好。单箱页保留启用、暂停、立即同步、后端迁移和主密码冲突处理。
- [ ] `SyncState`（仅存本机 SQLite `cloud_state`，绝不上传云端）向后兼容新增 `lastSyncedAt: Date?` 与 `itemCount: Int?`：`itemCount` 统计活跃条目数（`value != nil`，排除删除墓碑），本机增删保存刷新 `itemCount`，同步提交成功刷新 `lastSyncedAt` 与 `itemCount`。
- [ ] 监听系统 `CKAccountChanged` 通知，iCloud 退出或切换账号时与 Google Drive 换号同等处理（暂停个人同步、保留本地绑定与游标）。
- [ ] 侧边栏与空库引导页提供「从云端添加」。iCloud、Drive 统一按 UUID 比对：已在本机的箱显示「本机名称 + 记录数 + 最后同步时间」并可切换；未导入的箱验证主密码前只显示短 ID；输入主密码只匹配可解开的箱。
- [ ] 同名不同 UUID 提示名称冲突并保留双方，引导源设备走既有加密备份另名恢复；导入 B 时先复核命名空间与修订图再单事务提交，A 保持解锁，由用户显式决定是否切换。
- [ ] 单元测试与 `WorkspaceTests` 覆盖错误密码、同 UUID 并发导入、下载中断与换号竞态；签名真机验收双设备同步、多主密码 A/B 导入与迁移回退后，个人里程碑可独立发布。

## Comments
