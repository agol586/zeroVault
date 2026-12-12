# ZeroVault 0.3（构建 3）本机候选

2026-12-12 在 macOS 27.2.1、Xcode 27.2 和 Go 1.27.4 上构建。此次候选覆盖本机离线功能和授权修复。生产分发、跨设备同步和系统填充的真机验收另行记录。

![从合成回归和 Release 构建，到签名设备验证，再分别完成 Mac 与移动端分发验收](readiness.svg)

**本次交付到图中的「Release 构建」。** 流程图展示仓库已有的验收要求。签名设备阶段需要用合成资料实测生物识别、跨设备恢复与同步、系统填充、窄屏和 VoiceOver。[流程图源](readiness.json) · [真机用例](../implementation-roadmap.md#待验收)

| 验证对象 | 本次结果 |
| --- | --- |
| VaultCore | 189 项，185 通过。OpenSSH 10.6p1 互通用例和 3 项真实 SEP 用例按环境条件跳过。 |
| Mac 工作区与 CLI | 工作区 52 项通过，含原生修复表单、锁定与快捷授权。Go CLI 22 项通过。 |
| macOS Release | 通用宿主、凭据扩展和 `zv` 均含 arm64 和 x86_64。使用 ad-hoc 本机签名，ZIP 解压后复验。 |
| iOS / iPadOS Release | iphoneos SDK 编译 arm64 宿主与凭据扩展。本机无移动设备或已安装的模拟器运行时。 |

## 复现本机验收

在仓库根目录运行以下命令。Xcode 的 Archive 动作会为归档生成权限；普通 Release Build 在此环境中仍会为调试注入 `get-task-allow`。

```sh
./scripts/test.sh
xcodebuild -project macOS/ZeroVault.xcodeproj -scheme ZeroVault -configuration Release \
  -destination 'generic/platform=macOS' -archivePath build/local/ZeroVault.xcarchive \
  CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= archive
./scripts/verify-macos-release.sh build/local/ZeroVault.xcarchive/Products/Applications/ZeroVault.app --local
xcodebuild -project macOS/ZeroVault.xcodeproj -scheme ZeroVault -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath build/production-iOS CODE_SIGNING_ALLOWED=NO build
```

Mac 本机检查核对包内组件、嵌套签名和所有架构，确认宿主和扩展启用 App Sandbox 且关闭调试权限。使用 Developer ID 导出并完成公证后，对最终分发包解压出的应用运行 `./scripts/verify-macos-release.sh /path/to/ZeroVault.app TEAM_ID`。此模式还会核对三个组件的团队与签名证书类型，并运行 macOS 分发策略检查。本机候选在发行身份这一步被按预期拒绝。[Apple 公证问题排查](https://developer.apple.com/documentation/security/resolving-common-notarization-issues)

## 本机授权修复

用主密码打开保险箱，在「保险箱操作」选择「修复本机解锁设置」。这个入口仅在箱内授权密文未通过认证时出现。确认页列出会被关闭的快捷方式。提交时如果会话结束或另一窗口已修好记录，核心会拒绝旧请求。重置成功后可重新登记本机授权。[恢复范围与旧信封处理](../vault-format.md#设备信封)
