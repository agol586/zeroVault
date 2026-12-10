# 05: 接入 macOS 共享保险箱界面、扫码配对与成员管理流程

**What to build:** 为 macOS 客户端补齐共享保险箱的完整 UI 并接通现有孤立组件 `SharedPairingViews.swift`：
- 侧边栏新增「共享保险箱」分区（与「个人保险箱」清晰区分，展示角色徽章 Owner/Editor/Viewer 与同步状态）；
- **创建共享箱向导**：选择后端（Google Drive 缺 `drive.file` 时引导一键增量授权）、输入名称、创建后展示共享文件夹链接/ID 与 `SharedPairingCodeView`（邀请二维码 + 20 位核对码）；
- **加入共享箱向导**：输入 Drive 分享链接/Folder ID → 通过 `SharedPairingEntryView` 核对邀请载荷与 20 位核对码 → 展示本机设备公钥二维码与核对码供 Owner 添加；
- **成员与角色管理**：Owner 查看成员列表、扫描/粘贴添加 Editor/Viewer、移出成员并醒目展示 `SharedRotationReport.notice`；
- **条目编辑约束**：Viewer 只读、Editor 隐藏/禁用删除操作、所有共享箱禁止添加硬件 Key（SEP SSH / 设备绑定 Passkey）并给出清晰引导。

**Blocked by:** 02: 拆清「全局云账号 / 单箱同步 / 从云端添加箱」三层 UI 架构并修复跨箱下载行为, 04: 实现 SharedVaultStore 本地编排与 VaultWorkspace 共享箱生命周期

**Status:** ready-for-agent

- [ ] 侧边栏清晰区分个人箱与共享箱，展示已发现待加入/等待 Owner 批准/已加入/已移出状态，切换共享箱不破坏个人箱同步绑定与主密码体系
- [ ] `SharedPairingCodeView` 与 `SharedPairingEntryView` 正式接入创建/加入/加设备流程，核对码不一致时阻止继续；处于「等待 Owner 批准」状态时展示本机设备配对码并提供「刷新检查」按钮
- [ ] Google Drive 共享箱在未授 `drive.file` 权限时能平滑引导增量授权，无需退出重登个人账号；遇到不同 OAuth Client ID 导致的 404 时给出明确说明
- [ ] 当 ZeroVault 角色为 `Editor` 但 Google Drive 文件夹仅只读时，界面顶部提示「Drive 文件夹为只读，请联系 Owner 开放编辑权限」并禁用写入操作
- [ ] 移出成员后界面明确提示「旧明文无法撤回，请轮换上游密码或 Token」
- [ ] 中英文本地化文案完整，遵循 `docs/design.md` 设计基线

## Comments
