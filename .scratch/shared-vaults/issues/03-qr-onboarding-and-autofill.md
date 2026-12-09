# 03: 共享箱扫码加人与 AutoFill 集成

**What to build:** 完善共享保险箱的成员日常使用体验：提供扫码添加成员与成员添加新设备的带外公钥核验引导流，并将已解锁的共享箱凭据接入系统 AutoFill。参考提案：`docs/proposals/03-team-shared-vaults.md`。

**Blocked by:** 02: 开放 Editor 角色（CRU 不可删 + 历史回滚）

**Status:** ready-for-agent

- [ ] 成员与 Owner 可通过二维码扫描完成设备公钥与 Owner 指纹的带外核验并加入共享箱或新增设备
- [ ] 共享箱中的登录与通行凭据可正常出现在系统 AutoFill 候选中，移出成员或锁箱后不再可用

## Comments
