# 03 验证 macOS CloudKit 私有只读邀请

**交付** 复用 `CloudKitSharedStore` 与 `SharedVaultChannel`。AppKit 负责系统分享面板与接受回调。先在两台签名 Mac、两个 Apple ID 上证明一条原生邀请路径可用。

**规格** [账号邀请和设备批准](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md#账号邀请和设备批准)

**Blocked by:** 无

**Status:** ready-for-human

- [ ] 同一签名团队、容器及已部署记录类型。启用 `CKSharingSupported`。确定共享 Zone 与私有 `CKShare` 的稳定标识，并验证创建响应丢失后回读、复用同一区域和分享。
- [ ] 原生分享面板显式限制私有和只读，回读保存后的分享与参与者实际权限。Viewer 点击系统邀请、核对容器及区域后接受，已接受邀请可重开，CloudKit 拒绝 Viewer 修改。验证重新打开管理面板仍维持私有只读。
- [ ] Viewer 读取已有和后续新增对象。Owner 从管理面板停止分享后，Viewer 云端访问失效。记录系统版本、签名构建、前置条件、步骤和结果。
- [ ] 以上真机路径通过后才接入 04 的 CloudKit 产品流程。未通过时记录原因并延后共享，个人同步可独立发布。

## Comments

- macOS Debug 已接入原生私有只读面板和系统接受回调。Core 复用固定标识的 Zone 和私有 CKShare。初次创建中断后可继续使用原 UUID；Viewer 重试时先刷新 CloudKit 邀请状态，已接受则直接回读。系统面板与回调、双 Apple ID 读写和撤销等待签名真机验收。

## 双 Mac 真机验收

### 构建签名 Debug 版

1. 在构建 Mac 安装 Xcode 和 Go。在 Xcode → Settings → Accounts 登录有权限的开发团队账号。确认 `security find-identity -v -p codesigning` 能列出该团队的有效 `Apple Development` 身份。在 Apple Developer 注册两台 Mac，选用已启用 iCloud（CloudKit）和 Push Notifications 的测试 App ID，并关联测试容器。[Apple 开发描述文件指南](https://developer.apple.com/help/account/provisioning-profiles/create-a-development-provisioning-profile/) · [Apple iCloud 配置](https://developer.apple.com/documentation/xcode/configuring-icloud-services)
2. 在仓库根目录确认当前提交包含任务 03 的邀请实现和重试修复，记录 `git rev-parse HEAD` 的输出。用 `git status --short` 核对构建输入，若代码或工程文件有未提交改动，同时保存构建时的补丁。在 `macOS/Signing/Cloud.local.xcconfig` 填入如下配置，换成团队已注册的值。已有本地配置时合并这些设置。该文件已被 Git 忽略。[项目签名配置](../../../docs/cloud-sync.md#签名构建)

   ```xcconfig
   #include "CloudKit.xcconfig"
   DEVELOPMENT_TEAM = YOUR_TEAM_ID
   ZV_APP_IDENTIFIER = com.example.zerovault-test
   ZV_CLOUD_CONTAINER = iCloud.com.example.zerovault-test
   ```

3. 确认 Xcode 的 `ZeroVault` 和 `ZeroVaultCredentials` 两个 target 都从本地配置继承同一个 `DEVELOPMENT_TEAM`。可以在 Build Settings → Levels 查看解析值，若 target 自己设置了 Team，清掉覆盖值。然后在仓库根目录运行以下命令。`-allowProvisioningUpdates` 允许 Xcode 更新开发描述文件。构建 Mac 和测试 Mac 架构不同时，将目标改为 `-destination 'generic/platform=macOS'` 并加上 `ONLY_ACTIVE_ARCH=NO`。[Xcode 设置优先级](https://developer.apple.com/documentation/xcode/configuring-the-build-settings-of-a-target/)

   ```sh
   ./scripts/prepare-libcrux.sh && \
     xcodebuild -project macOS/ZeroVault.xcodeproj -scheme ZeroVault \
       -configuration Debug -destination 'platform=macOS' \
       -derivedDataPath "$PWD/.build/ck03" -allowProvisioningUpdates build
   ```

4. 检查签名和产物。签名应显示 `Apple Development` 与预期 `TeamIdentifier`。签名权利应包含 `CloudKit` 服务与测试容器，`ZeroVaultCloudContainer` 应与签名中的容器匹配，`CKSharingSupported` 应输出 `true`。在 Xcode 中核对开发描述文件覆盖两台测试 Mac，并按实际 CloudKit 环境记录 `Development` 或 `Production`。默认按 Development 验收。[Apple CloudKit 环境说明](https://developer.apple.com/documentation/cloudkit/ckcontainer)

   ```sh
   app="$PWD/.build/ck03/Build/Products/Debug/ZeroVault.app"
   codesign --verify --deep --strict "$app"
   codesign --display --verbose=4 --entitlements - "$app"
   plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist"
   plutil -extract ZeroVaultCloudContainer raw -o - "$app/Contents/Info.plist"
   plutil -extract CKSharingSupported raw -expect bool -o - "$app/Contents/Info.plist"
   ```

### 真机准备

- 将同一份签名 `ZeroVault.app` 安装到两台 Mac。Mac A 在系统设置登录 Owner 测试 Apple ID，Mac B 登录另一个 Viewer 测试 Apple ID，两台都开启 iCloud Drive。使用 **CloudKit Development** 时，两个账号都要有签名开发团队的 Development 容器访问权限。Owner 只邀请 Mac B 当前登录的账号。两账号可来自不同的 Apple 家庭。先退出同 Bundle ID 的其他构建，各自打开本次安装的 App 一次，让系统识别邀请的接收 App。[Apple CloudKit 环境说明](https://developer.apple.com/icloud/cloudkit/designing/) · [Apple 共享验收示例](https://developer.apple.com/documentation/cloudkit/sharing-cloudkit-data-with-other-icloud-users)
- 在 CloudKit Console 的测试容器和所选环境中确认 `ZVObject` 包含 `payload`（Bytes）和 `asset`（Asset）。若选择 Production，先在 Development 成功创建一次分享，再确认 `cloudkit.share` 与 `ZVObject` 都已部署到 Production。[Apple DTS 说明](https://developer.apple.com/forums/thread/841618)
- 打开「保险箱操作 → CloudKit 共享验收」。入口使用固定合成标记，无需打开个人保险箱。系统面板只邀请本次测试的 Viewer。记录可用账号代号和脱敏截图，省略完整 Apple ID 和邀请链接。

### 步骤与预期

| 操作 | 通过条件 |
| --- | --- |
| 1. Mac A 点「创建或继续共享测试…」。记录界面上的测试箱 UUID。先关闭系统面板，再点同一按钮。 | 两次使用相同 UUID 和 Zone，初始标记回读成功，只生成一份私有 Zone 级分享。面板只能选择指定人员和只读。 |
| 2. Mac A 从系统面板给 Mac B 的测试 Apple ID 发送邀请。回到验收页点「复查云端分享状态」，再打开「管理现有分享…」。 | 云端回读显示私有只读，并显示一位非 Owner 参加者。重新打开的面板仍维持指定人员与只读。 |
| 3. 退出 Mac B 上的 ZeroVault，点击系统收到的邀请，随后在自动打开的验收页点「接受私有只读邀请」。已接受后再点击同一邀请一次。 | 系统冷启动回调进入验收页。Mac B 的测试箱 UUID 与 A 相同，客户端确认 CloudKit 中当前参加者是已接受的只读成员。再次打开同一邀请可以继续读取。 |
| 4. Mac B 点「读取云端标记」，再点「验证云端拒绝 Viewer 写入」。 | 显示已读取初始标记。写入测试只有收到 CloudKit 权限拒绝时通过，普通网络失败不计为通过。 |
| 5. Mac A 点「发布后续标记」，待回读成功后，Mac B 再点「读取云端标记」。 | Mac B 在同一共享区读到初始和后续两个标记，无需重新授权。 |
| 6. Mac A 打开「管理现有分享…」，在原生面板停止分享，再点「复查云端分享状态」。Mac B 先点「读取云端标记」，再重开原邀请。 | A 回读确认分享记录已停止，保留原 Zone。B 收到共享区已不可访问、记录已不存在或权限拒绝，原邀请也无法恢复访问。遇到网络或账号错误时恢复环境后重试。若需要下一轮，A 先点「准备下一轮测试」，再让 App 生成新 UUID。 |

真机遇到中断时保留本轮 UUID。若步骤 1 已建 Zone 但尚未建立分享，复查会提示可继续使用原测试箱，恢复网络后重试。若步骤 3 接受后回读失败，恢复网络后可在同一验收页再次点击接受，App 会刷新邀请状态后继续。模拟创建回执丢失和接受后回读失败由自动化覆盖。[Apple 原生分享选项](https://developer.apple.com/documentation/CloudKit/CKAllowedSharingOptions) · [macOS 接受回调](https://developer.apple.com/documentation/AppKit/NSApplicationDelegate/application%28_%3AuserDidAcceptCloudKitShareWith%3A%29)

### 结果记录与放行

**当前结论** 待验收。填写一轮结果时使用同一构建和测试箱 UUID。每步填写「通过」「失败」或「未执行」，失败时记下报错、出现在哪台 Mac 和复测结果。

#### 双 Mac 验收记录模板

| 环境项 | 实际记录 |
| --- | --- |
| 验收日期、执行人 | |
| Mac A（Owner） macOS 版本、架构、账号代号 | |
| Mac B（Viewer） macOS 版本、架构、账号代号 | |
| 签名 Debug 构建提交 SHA、构建补丁（如有）、Xcode 版本 | |
| Team ID 或团队代号、Bundle ID、CloudKit 容器及环境 | |
| 两个 iCloud 账号都已开启 iCloud Drive，使用 Development 时均可访问该环境 | |
| 两台使用同一产物，签名、CloudKit 权利和 `CKSharingSupported` 已核对 | |
| `ZVObject` 及字段已确认 | |
| 本轮测试箱 UUID（对照两台） | |

| 步骤 | 预期 | 实际结果或证据 | 判定 |
| --- | --- | --- | --- |
| 1 · A 创建并重开 | 同一 UUID 和 Zone，初始标记回读，面板限定指定人员与只读 | | |
| 2 · A 邀请并重开管理面板 | 云端回读一位非 Owner 只读参加者，面板限制保留 | | |
| 3 · B 冷启动接受并重开邀请 | 回调打开验收页，同一 UUID，已接受且只读，重开后仍可读取 | | |
| 4 · B 读取并尝试写入 | 能读初始标记，CloudKit 明确拒绝写入 | | |
| 5 · A 发布后续标记 | B 读到两个标记，无需重新授权 | | |
| 6 · A 停止分享 | A 确认分享已停止且 Zone 保留，B 读失败且原邀请无法恢复访问 | | |

**本轮结论** 待填写（通过／失败／未完成）。

**阻塞与复测** 待填写（失败步骤、原因、复测日期与结果）。

缺少第二台 Mac 时，04 可先用本地模拟存储验证 Core。六步全通过并留存记录后，04 才接入 CloudKit 生产流程。05、06 继续遵守各自任务单的依赖。
