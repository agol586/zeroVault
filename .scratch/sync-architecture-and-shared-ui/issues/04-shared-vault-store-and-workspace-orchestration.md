# 04 实现后端无关 SharedVaultStore、单对象轮换与会话回收

**交付** 在 `SharedTransportProvider` 与 `SharedDeviceIdentityStore` 之上构建完全后端无关的 `SharedVaultStore` 编排层与内存 `SharedSession`；精简 `SharedVaultOwner.remove` 为单对象轮换；首版支持单 Owner 写、Viewer 只读。

**规格** [macOS 只读共享箱设计](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#四macos-只读共享箱设计里程碑-2)

**Blocked by:** [03](03-shared-vault-oauth-scope-and-channel-api.md)

**Status:** ready-for-agent

- [ ] `SharedVaultStore` 仅依赖 `SharedTransportProvider` 与 `SharedDeviceIdentityStore`（零 CloudKit 耦合）；注册表按 `(backend, namespace, location, vaultID)` 绑定，持久化 `SharedTrust`、**完整已验签历史目录链（至少每个出现过的 epoch 的最新目录，启动时重放恢复 `SharedEpochDirectories` 以验签旧修订）**、本地显示名、加密缓存、游标及本机元数据（`itemCount` / `lastSyncedAt`）。
- [ ] 管理密钥（`SharedAdminKey`）保存在 Owner 个人箱；建箱与批准先本地持久化待发目录字节，经 `SharedVaultChannel` 不可变发布并回读确认后才对外提供邀请或标记完成；拒绝 Viewer 写入、硬件 Key、旧目录倒退与目录分叉。
- [ ] 精简 `SharedVaultOwner.remove` 为单对象原子轮换：移除前提交待发变更并暂停写入，仅发布 1 份推进 `epoch + 1` 的签名目录（旧对象原地保留，返回 `SharedRotationReport` 提醒轮换上游凭据），丢失响应先回读再幂等重试，链冲突则暂停写入。
- [ ] 严格区分状态：仅已验签最新目录移除了本设备才标记「已移出」；网络失联、权限暂不可用或验签异常时关闭会话并保留信任与游标，恢复后按完整目录链重验。
- [ ] 打开共享箱、回前台与手动刷新时在线复核；手动锁定、退出共享箱、锁屏、睡眠、超时或换号（含 `CKAccountChanged`）立即回收 `SharedSession`、清零密钥缓冲区、取消挂起任务并丢弃迟到结果；首版不发布至 AutoFill。
- [ ] 基于内存 `SharedTransportProvider` 的自动化测试全覆盖建箱重试、待批准、单对象轮换中断与恢复、撤销/失联区分、锁定竞态与历史读取。

## Comments
