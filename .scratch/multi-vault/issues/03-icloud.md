Status: ready-for-human

# 03 · 零解锁检查 iCloud 与导入

Priority: P0

Blocked by: 无

[任务索引](../map.md) · [产品方案](../../../specs/multi-vault/spec.md) · [架构提案](../../../docs/adr/multi-vault-sessions.md) · [界面方案](../../../docs/design.md#全局服务与锁定页)

## 交付目标

欢迎页能检查账号、查找云端箱并用目标箱主密码导入。

## 验收条件

- [x] 首次打开应用，未选箱也能检查账号并主动发现候选箱。不自动导入或启用其他箱同步。
- [x] 用隔离 mock 云账号发现同名箱，用户可核对完整 ID。主密码正确且身份与历史验证通过才发布到本机目录。
- [x] 断网、换号、错误口令和中途取消时保留原目录和会话。代理故障不影响云端添加。

## Comments

2026-12-21 · 实现和本机自动化验收通过。启动时独立检查 iCloud 账号，侧栏和云账号页显示连接状态。云账号页支持重试及主动添加，固定以 iCloud 打开，导入前显示完整 UUID。旧检查结果不能覆盖新结果。

- macOS WorkspaceIntegrationTests 的账号、同名箱、首次添加、目录与会话保护等 8 项通过。真实执行 SwiftUI 工作区和本机存储，账号探测使用 mock，未启动代理。
- Core SyncBackendTests 的 iCloud 导入、身份切换、事务发布和历史验证 4 项通过。使用 mock CloudKit 后端，真实运行密码验证、同步协调器、密文读写、会话检查和 SQLite 提交。覆盖同名不同 ID、错误密码、断网、换号、取消、损坏修订及成功重试。
- 中英文资源语法检查通过。未连接个人 iCloud，签名双 Mac 真实服务验收见 [21](21-two-macs.md)。
