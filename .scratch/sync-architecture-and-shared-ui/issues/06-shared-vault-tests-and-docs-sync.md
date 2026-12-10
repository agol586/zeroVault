# 06 完成自动化测试、签名真机验收与文档同步

**交付** 汇总个人云同步里程碑的真机记录，完成 macOS CloudKit 只读共享箱的双账号真机验收，并按最终分层架构更新项目文档与 ADR。

**规格** [里程碑与任务拆分](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#六里程碑与任务拆分)

**Blocked by:** [02](02-split-cloud-account-vault-sync-and-cloud-import.md) 和 [05](05-shared-vault-macos-ui-and-pairing-flow.md)

**Status:** ready-for-agent

- [ ] 个人云同步里程碑（01 + 02）独立汇总真机验收记录：iCloud 与 Google Drive 干净安装、授权刷新、密码器填充不串扰、换号重连、多主密码 A/B 导入、本机元数据展示与迁移回退。
- [ ] macOS 共享箱真机验收（两台签名 Mac + 两个 Apple ID + 合成数据）：CloudKit `CKShare` 创建、接受分享、20 位核对码双向配对、Viewer 打开并读取后续新增条目、单对象轮换移除与重新邀请。
- [ ] 真机覆盖目录发布中断重试、撤销 CKShare 参与者与恢复、锁屏/睡眠回收会话与重启重验；核对剩余成员可读旧历史与新条目，已移出设备无法读取新 epoch。
- [ ] `VaultCoreTests` 与 `WorkspaceTests` 覆盖所有故障分支与后端无关传输契约测试。
- [ ] 更新 `docs/cloud-sync.md`、`docs/architecture.md` 与相关 ADR，明确 Google Drive 专注个人箱、共享箱走分层抽象（首版 CloudKit、后续可扩展 R2/S3/Git）的架构决策。

## Comments
