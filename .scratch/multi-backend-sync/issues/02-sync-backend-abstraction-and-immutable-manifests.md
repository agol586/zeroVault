# 02: 同步协议抽象与不可变清单兼容（CloudKit 零回归）

**What to build:** 解除同步存储层对 iCloud/CloudKit 的硬编码耦合，引入面向「整轮交换、发现、后台暂存」的后端无关同步协议、统一错误分类与通用发现凭据模型，同时落地不可变清单对象的兼容读写能力，并将现有 CloudKit 同步适配到新协议下，保证既有 iCloud 同步行为零回归。参考提案：`docs/proposals/02-pluggable-sync-backends.md`。

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] 同步协议与错误分类不再包含 iCloud 专属假设，可供 UI 状态模型与多后端实现直接复用
- [ ] 发现接口同时支持个人主密码凭据与共享邀请凭据，并为多后端预留 `e/<epoch>/` 与 `ext/` 对象契约
- [ ] 不可变清单图能兼容读取旧版单清单并正确识别双末端主密码并发冲突
- [ ] 现有 CloudKit 推送唤醒、锁箱后台暂存、暂停/恢复、网络中断续传与主密码冲突恢复测试全部通过，零回归

## Comments
