# 04: 实现 SharedVaultStore 本地编排与 VaultWorkspace 共享箱生命周期

**What to build:** 在 `VaultCore` 与 `macOS/ZeroVault/VaultWorkspace.swift` 之间补齐共享保险箱的完整应用编排层：
- 持久化本机共享箱注册表（`vaultID`、`name`、`backend`、`location`、`role`、`SharedTrust` 钉扎状态、增量 `checkpoint`、仅存本机的元数据摘要 `itemCount`/`lastModifiedAt`/`lastSyncedAt` 与本地加密缓存）；
- 实现 Owner 端闭环：从当前已解锁个人箱读写 `SharedAdminKey` → 创建远端共享目录 → 发布初始目录 `ext/dir-1` → 添加/移出成员（Editor/Viewer）→ 轮换 epoch 并重写活跃条目 → 返回 `SharedRotationReport`；
- 实现 Member（Editor/Viewer）端闭环：校验 `SharedInvite` 与 20 位 `checkCode` → 钉扎 `SharedTrust` → 拉取并验证完整目录链与历史作者签名 → 按 epoch 解密条目 → Editor 新增/编辑并签名发布（拒绝墓碑删除与硬件 Key）；
- 在 `VaultWorkspace` 接入共享箱列表、选中、同步、编辑、锁箱/移出清理（同步调用 `SharedAutoFill.clear`）。

**Blocked by:** 03: 打通 SharedVault Core 层增量 OAuth 授权、传输通道暴露与设备私钥持久化

**Status:** ready-for-agent

- [ ] Owner 可基于已解锁个人箱创建共享箱，`SharedAdminKey` 正确写入个人箱条目，换设备同步/恢复个人箱后可继续管理该共享箱
- [ ] 编排层显式建模共享箱加入状态机：`discoveredPendingInvite`（已发现待核对邀请）→ `awaitingOwnerApproval`（已钉扎指纹，等待 Owner 加入目录）→ `active`（已加入可用）→ `revoked`（已被移出或目录权限撤销），已登录 GD 收到他人共享时零干扰个人箱
- [ ] 运行时仅持有内存 `SharedSession`（经 `SharedDeviceIdentity` 访问控制解锁），`model.lock()` / 锁屏 / 睡眠 / 空闲超时同步销毁 `SharedSession`、清零内存密钥并调用 `SharedAutoFill.clear`；支持为 Viewer/Editor 保存与修改本地显示名称（兼容 `SharedDirectoryPayload` v1）
- [ ] Viewer/Editor 通过 `SharedInvite` + `checkCode` 加入后，目录验签、倒退/分叉/断链检测、角色权限（Viewer 不可写、Editor 不可删、全角色禁硬件 Key）均在编排层严格生效；当 ZeroVault 角色为 `Editor` 但远端 `writable == false` 时暴露明确的只读权限冲突状态
- [ ] 移出成员后自动推进 `epoch + 1` 并重加密活跃条目，被移出设备或 Drive 权限被撤销的设备再次同步时切换为 `revoked` 并清理本地共享会话与 `SharedAutoFill` 缓存
- [ ] 集成测试覆盖 Owner + Editor + Viewer 在共享通道上的发现、配对、等待批准、协作编辑、并发分支、移出轮换与锁箱回收完整流程

## Comments
