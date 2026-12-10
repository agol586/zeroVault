# 03 验证 macOS CloudKit 私有只读邀请

**交付** 复用 `CloudKitSharedStore` 与 `SharedVaultChannel`。AppKit 负责系统分享面板与接受回调。先在两台签名 Mac、两个 Apple ID 上证明一条原生邀请路径可用。

**规格** [账号邀请和设备批准](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#账号邀请和设备批准)

**Blocked by:** 无

**Status:** ready-for-agent

- [ ] 同一签名团队、容器及已部署记录类型。启用 `CKSharingSupported`。确定共享 Zone 与私有 `CKShare` 的稳定标识，并验证创建响应丢失后回读、复用同一区域和分享。
- [ ] 原生分享面板显式限制私有和只读，回读保存后的分享与参与者实际权限。Viewer 点击系统邀请、核对容器及区域后接受，已接受邀请可重开，CloudKit 拒绝 Viewer 修改。验证重新打开管理面板仍维持私有只读。
- [ ] Viewer 读取已有和后续新增对象。Owner 从管理面板停止分享后，Viewer 云端访问失效。记录系统版本、签名构建、前置条件、步骤和结果。
- [ ] 任务 04 仅在以上真机路径通过后启动。未通过时记录原因并延后共享，个人同步可独立发布。

## Comments
