# 05 接入 macOS 共享建箱、发布与退役

**交付** 只读共享首版提供一个原生邀请入口和一个条目复制入口。复用已验证的 AppKit 流程及现有粘贴核对码组件。

**规格** [macOS 只读共享箱](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#三macos-只读共享箱)

**Blocked by:** [02](02-split-cloud-account-vault-sync-and-cloud-import.md) 和 [04](04-shared-vault-store-and-workspace-orchestration.md)

**Status:** ready-for-human

- [ ] Owner 从已解锁个人箱建箱，初始目录回读后才发原生私有只读邀请。Viewer 点击邀请后完成双向核对，待批准时可刷新。加入前告知已有共享历史可读取。
- [ ] Owner 可将一条安全笔记复制到共享箱并查看待发布、已确认或可重试状态。原件保留，后续编辑原件不自动传播。Viewer 在线只读查看和复制。
- [ ] 区分设备移出与账号撤权。轮换确认后再提示移除不再需要的 Apple ID 云端权限及按需轮换上游凭据。显示待批准、已移出、暂不可访问和退役状态。
- [ ] Owner 可在原生面板停止分享。结果不明时继续暂停发布且可重试复查，明确取消且分享仍在时可继续发布。确认退役后保留个人原件和 Zone。Viewer 可移除本机缓存。支持中英文、键盘操作和 VoiceOver。[设计基线](../../../docs/design.md)

## Comments

- 2026-12-13，模拟建箱、批准、发布笔记和移出设备时的写入回执丢失。工作区根据原待办和已验签目录区分四类操作。重新打开后可核对目标设备，重试批准成功后显示对应结果。过期的批准操作不能重试后续笔记发布。中英文界面均在合成工作区复验。[工作区回归](../../../macOS/Tests/WorkspaceTests/SharedVaultWorkspaceTests.swift)

- 2026-12-13，补测连续邀请、接受时重复投递、失败后立即重试及换号通知晚到。个人箱锁定会关闭配对会话；解锁后可以继续处理同一 iCloud 账号的待办。系统投递与真实账号切换保留在[签名 Mac 验收表](../../../docs/shared-vault/README.md#mac-真机验收)。[工作区回归](../../../macOS/Tests/WorkspaceTests/SharedVaultWorkspaceTests.swift)

- 2026-12-13：Mac 工作区现在提供创建、加入、成员审批、移出及退役入口，已挂载正式 SwiftUI 界面并运行跨 Owner/Viewer 的本地工作区回归。签名真机验收待执行，步骤及预期见[操作说明与验收表](../../../docs/shared-vault/README.md#mac-真机验收)。
