# 05 接入 macOS 共享箱创建、加入、只读查看与成员管理

**交付** 在 macOS 界面通过 `SharedVaultStore` 抽象接入只读共享箱（首版后端为 CloudKit `CKShare`），复用现有 `SharedPairingViews` 核对码组件，保持界面层与具体云后端解耦。

**规格** [macOS 只读共享箱设计](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#四macos-只读共享箱设计里程碑-2)

**Blocked by:** [02](02-split-cloud-account-vault-sync-and-cloud-import.md) 和 [04](04-shared-vault-store-and-workspace-orchestration.md)

**Status:** ready-for-agent

- [ ] 侧边栏区分「个人保险箱」与「共享保险箱」，展示待批准、可用、暂不可访问或已移出状态；关闭共享会话或遇到共享错误不影响当前个人箱及同步绑定。
- [ ] 创建向导要求解锁 Owner 个人箱，调用 macOS 原生 `NSSharingService(.cloudSharing)` 私有邀请指定 Apple ID（仅查看），同时展示 `SharedInvite` 与 20 位核对码；提示将原始资料保留在个人箱中。
- [ ] 加入向导支持通过系统点击邀请回调（`userDidAcceptCloudKitShareWith`）或粘贴分享链接接受分享并校验箱 UUID，接入 `SharedPairingCodeView` / `SharedPairingEntryView` 完成 20 位核对码双向核对、本地显示名设置与待批准刷新；加入时提示 v1 包含共享历史读取权。
- [ ] Viewer 仅开放只读浏览与复制；Owner 提供批准、移除成员与轮换状态/重试反馈，移除确认后提示撤销不再需要的云端分享参与者并按需轮换上游凭据。
- [ ] 补齐中英文文案，验证键盘导航、VoiceOver、核对码错误和权限提示，遵循 [设计基线](../../../docs/design.md)。

## Comments
