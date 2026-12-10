# 06: 端到端回归测试与同步文档更新

**What to build:** 补齐个人多箱 Google Drive 同步与共享保险箱端到端测试，并同步更新项目文档以反映实际已实现的能力与剩余限制。

**Blocked by:** 02: 拆清「全局云账号 / 单箱同步 / 从云端添加箱」三层 UI 架构并修复跨箱下载行为, 05: 接入 macOS 共享保险箱界面、扫码配对与成员管理流程

**Status:** ready-for-agent

- [ ] `swift test`（`VaultCoreTests` + `WorkspaceTests`）全部通过，覆盖：OAuth Client ID 防误清、多箱不同主密码发现/导入不锁当前箱、Drive `drive.file` 增量授权、按链接加入共享箱、Owner/Editor/Viewer 协作与移出轮换
- [ ] 更新 `docs/cloud-sync.md` 与 `docs/architecture.md`，修正「Google Drive 尚未实现」「SharedVault UI 尚未接入」等过时表述并如实记录当前边界（如相机扫码、CloudKit 真机验证状态）

## Comments
