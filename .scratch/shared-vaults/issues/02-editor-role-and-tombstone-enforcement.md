Status: wontfix

# 02: 开放 Editor 角色（CRU 不可删 + 历史回滚）

**What to build:** 为共享保险箱开放 `editor` 角色并落地修订作者设备签名校验：`editor` 可新增、查看与编辑条目，但客户端验签强制拒绝非 Owner 签名的墓碑删除修订（`isTombstone == true`），并发编辑按修订图保留双分支，并提供历史版本一键回滚能力防误改。参考提案：`docs/proposals/03-team-shared-vaults.md`。

**Blocked by:** 01: 只读共享箱闭环（Owner + Viewer + 硬件 Key 拦截 + Epoch 轮换）

## 原验收条件

- **原方案已替代** 每条共享箱修订均附带作者设备签名；`owner` 可完整 CRUD（含墓碑删除），`editor` 可新增与编辑
- [x] 非 `owner` 签名的墓碑删除修订在所有客户端验签时直接拒绝合入，即使存储层具备写权限也无法逻辑删除条目
- **原方案已替代** `editor` 与 `owner` 并发编辑同一条目时保留双分支冲突界面，不静默覆盖，并支持从不可变历史一键回滚任意历史版本

## Comments

2026-12-20 · 以[首版方案 05](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md)为准。首版限定单台 Owner Mac 发布和 Viewer 在线只读，暂不开放 Editor。SharedVaultTests 中 testEditorWritesButCannotDeleteAndBranchesAndRollbackWork 和 testRemovedEditorHistoryStaysVerifiableButNewEpochWritesAreRejected 通过，仅验证底层规则，未交付编辑与冲突回滚界面。

本轮自动化使用 mock 数据和本机测试环境，未连接真实云端账号。
