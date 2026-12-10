# 03 验证 macOS CloudKit 私有只读邀请

**交付** 复用 `CloudKitSharedStore` 与 `SharedVaultChannel`。AppKit 负责系统分享面板与接受回调。先在两台签名 Mac、两个 Apple ID 上证明一条原生邀请路径可用。

**规格** [账号邀请和设备批准](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#账号邀请和设备批准)

**Blocked by:** 无

**Status:** ready-for-human

- [ ] 同一签名团队、容器及已部署记录类型。启用 `CKSharingSupported`。确定共享 Zone 与私有 `CKShare` 的稳定标识，并验证创建响应丢失后回读、复用同一区域和分享。
- [ ] 原生分享面板显式限制私有和只读，回读保存后的分享与参与者实际权限。Viewer 点击系统邀请、核对容器及区域后接受，已接受邀请可重开，CloudKit 拒绝 Viewer 修改。验证重新打开管理面板仍维持私有只读。
- [ ] Viewer 读取已有和后续新增对象。Owner 从管理面板停止分享后，Viewer 云端访问失效。记录系统版本、签名构建、前置条件、步骤和结果。
- [ ] 任务 04 仅在以上真机路径通过后启动。未通过时记录原因并延后共享，个人同步可独立发布。

## Comments

- macOS Debug 已接入原生私有只读面板和系统接受回调。Core 复用固定标识的 Zone 和私有 CKShare，合成测试覆盖重复创建、回执丢失、取消后重试及公开分享拒绝。本机没有有效签名身份。系统面板与回调、双 Apple ID 读写和撤销等待签名真机验收。

## 双 Mac 真机验收

### 准备

- Mac A 用 Owner 测试 Apple ID，Mac B 用另一个 Viewer 测试 Apple ID。两台都安装同一提交的签名 **macOS Debug** 构建，使用同一开发团队、Bundle ID、CloudKit 容器和环境。若机器有其他同 Bundle ID 的 ZeroVault，先退出那些实例，确保系统链接打开的是本次构建。
- 在所选 CloudKit 环境准备 `ZVObject`，其中 `payload` 为 Bytes，`asset` 为 Asset。检查宿主具有 CloudKit 签名权利，构建产物的 `Info.plist` 中 `CKSharingSupported` 为布尔值 `true`。生产环境先部署实际使用的记录类型。[签名配置](../../../docs/cloud-sync.md#签名构建)
- 全程使用「保险箱操作 → CloudKit 共享验收」。该入口只在 macOS Debug 构建提供，上传固定合成标记，不需要打开个人保险箱。通过系统面板发送邀请，只选本次测试的 Viewer。记录测试账号代号，不在结果中粘贴邀请链接或完整账号标识。

### 步骤与预期

| 操作 | 通过条件 |
| --- | --- |
| 1. Mac A 点「创建或继续共享测试…」。记录界面上的测试箱 UUID。先关闭系统面板，再点同一按钮。 | 两次使用相同 UUID 和 Zone，初始标记回读成功，只生成一份私有 Zone 级分享。面板只能选择指定人员和只读。 |
| 2. Mac A 从系统面板给 Mac B 的测试 Apple ID 发送邀请。回到验收页点「复查云端分享状态」，再打开「管理现有分享…」。 | 云端回读显示私有只读，并显示一位非 Owner 参加者。重新打开的面板仍维持指定人员与只读。 |
| 3. 退出 Mac B 上的 ZeroVault，点击系统收到的邀请，随后在自动打开的验收页点「接受私有只读邀请」。已接受后再点击同一邀请一次。 | 系统冷启动回调进入验收页。Mac B 的测试箱 UUID 与 A 相同，客户端确认 CloudKit 中当前参加者是已接受的只读成员。再次打开同一邀请可以继续读取。 |
| 4. Mac B 点「读取云端标记」，再点「验证云端拒绝 Viewer 写入」。 | 显示已读取初始标记。写入测试只有收到 CloudKit 权限拒绝时通过，普通网络失败不计为通过。 |
| 5. Mac A 点「发布后续标记」，待回读成功后，Mac B 再点「读取云端标记」。 | Mac B 在同一共享区读到初始和后续两个标记，无需重新授权。 |
| 6. Mac A 打开「管理现有分享…」，在原生面板停止分享，再点「复查云端分享状态」。Mac B 先点「读取云端标记」，再重开原邀请。 | A 回读确认分享记录已停止，保留原 Zone。B 收到共享区已不可访问、记录已不存在或权限拒绝，原邀请也无法恢复访问。遇到网络或账号错误时恢复环境后重试。若需要下一轮，A 先点「准备下一轮测试」，再让 App 生成新 UUID。 |

创建的取消和模拟丢失回执由自动化覆盖，真机步骤 1 验证同一区域重开。系统回调、实际邀请权限、后续读取与撤销以真机结果为准。[Apple 原生分享选项](https://developer.apple.com/documentation/CloudKit/CKAllowedSharingOptions) · [macOS 接受回调](https://developer.apple.com/documentation/AppKit/NSApplicationDelegate/application%28_%3AuserDidAcceptCloudKitShareWith%3A%29)

### 结果记录与放行

记录两台 Mac 的系统版本、签名构建提交、团队与容器代号、环境、本次测试 UUID，以及步骤 1–6 的预期、实际结果及通过状态。当前双 Mac 结果待记录。两台机器落实同一试验后，只有 1–6 全通过才启动 04；05、06 继续遵守各自的依赖。
