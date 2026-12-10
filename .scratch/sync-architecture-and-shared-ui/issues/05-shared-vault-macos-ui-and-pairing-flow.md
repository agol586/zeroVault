# 05 接入 macOS 共享建箱、发布与退役

**交付** 只读共享首版提供一个原生邀请入口和一个条目复制入口。复用已验证的 AppKit 流程及现有粘贴核对码组件。

**规格** [macOS 只读共享箱](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#三macos-只读共享箱)

**Blocked by:** [02](02-split-cloud-account-vault-sync-and-cloud-import.md) 和 [04](04-shared-vault-store-and-workspace-orchestration.md)

**Status:** ready-for-agent

- [ ] Owner 从已解锁个人箱建箱，初始目录回读后才发原生私有只读邀请。Viewer 点击邀请后完成双向核对，待批准时可刷新。加入前告知已有共享历史可读取。
- [ ] Owner 可将一条安全笔记复制到共享箱并查看待发布、已确认或可重试状态。原件保留，后续编辑原件不自动传播。Viewer 在线只读查看和复制。
- [ ] 区分设备移出与账号撤权。轮换确认后再提示移除不再需要的 Apple ID 云端权限及按需轮换上游凭据。显示待批准、已移出、暂不可访问和退役状态。
- [ ] Owner 可在原生面板停止分享。结果不明时继续暂停发布且可重试复查，明确取消且分享仍在时可继续发布。确认退役后保留个人原件和 Zone。Viewer 可移除本机缓存。支持中英文、键盘操作和 VoiceOver。[设计基线](../../../docs/design.md)

## Comments
