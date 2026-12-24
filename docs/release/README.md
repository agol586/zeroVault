# ZeroVault 构建与分发验收

![本机回归、Release 构建、签名设备和分发验收](readiness.svg)

本机编译、开发签名、设备验证和正式分发分别验收。当前进度见[路线图](../implementation-roadmap.md#当前重点)，硬件与系统交互见[真机用例](../implementation-roadmap.md#待验收)。[流程图源](readiness.json)

## 发布 macOS 新版本

使用搭载 Apple 芯片的 Mac，在仓库根目录运行 [release_macos.py](../../scripts/release_macos.py)。`build` 会向 Apple 提交公证，只有 `publish` 会写入 GitHub。脚本不修改工作区版本号、不提交代码、不创建或推送标签。

### 准备发布机

- 安装完整 Xcode、Python 3.9+ 和[项目要求的 Go](../../README.md#开始使用)。确认 `xcodebuild -version` 指向所用 Xcode。首次构建执行 `(cd CLI && go mod download)`，归档阶段的 Go 构建禁用代理下载。
- 在 Xcode 登录团队 `Y9L4G2WAGN`，确保本机可使用 Apple Development 身份归档，账号有权使用云托管 Developer ID Application 签名，主应用与扩展已配置[系统能力](../developer-assets.md#配置-apple-系统能力)。v0.5 使用 Xcode 自动签名与公证，无需手动创建 Developer ID 证书或保存公证密码。若权限不足，请团队账户持有人核对云签名权限。
- 如需 Google Drive，在发布机配置[正式版 Mac OAuth 客户端](../cloud-sync.md#个人箱同步)。`check` 和 `build` 读取本机 Xcode 的 macOS Release 设置，显示 Google Drive 是否已配置。打包时只将公开客户端 ID 和配套回调写入临时签名配置，并在两次归档后核验。
- 发布到 `agol586/zeroVault` 还需 GitHub CLI。可用 `brew install gh` 安装，运行 `gh auth login` 后用 `gh auth status` 确认账号有仓库发布权限。

### 构建与公证

以 v0.9 为例，在 [Xcode 工程](../../macOS/ZeroVault.xcodeproj/project.pbxproj) 中同步更新主应用和扩展的 Debug、Release 配置，设 `MARKETING_VERSION = 0.9`，递增 `CURRENT_PROJECT_VERSION`（例如 12）。运行 `./scripts/test.sh`，检查并提交本次发布的修改，再执行以下命令。已有标签时跳过第一行。

```sh
git tag -a v0.9 -m 'ZeroVault v0.9'
./scripts/release_macos.py check v0.9
./scripts/release_macos.py build v0.9
```

`check` 离线核对本地标签的 macOS arm64 设置，以及主应用和扩展的 Release 版本号与构建号。只构建受信任的标签。脚本在 `build/release-v0.9-*` 中展开标签提交，生成独立签名配置。保留输出中 `Release directory` 的完整路径，后续命令用它设置 `work`。

第一次归档取得 Developer ID 签名的 `zv`，第二次归档把它的 CDHash 写入宿主。脚本检查生产权限、内嵌 CLI 身份和资源，通过 mock 套接字验证 CLI、SSH 与 MCP 后才提交公证。Xcode 取回带票据的应用后，脚本打包、重新解压并执行完整分发检查。只发布通过验证的 `ZeroVault-v0.9-macOS-arm64.zip`，校验值见同目录的 `SHA256.txt`。

### 发布到 GitHub

把下面的路径换成实际目录，在 Markdown 文件中写好本次变更与 Alpha 版升级前导出并验证加密备份的提醒。脚本会追加文件名、签名说明和 SHA-256。

```sh
work='build/release-v0.9-实际后缀'
git push origin main refs/tags/v0.9
./scripts/release_macos.py publish "$work" --notes "$HOME/ZeroVault-v0.9.md"
```

发布前会复验 ZIP 并检查远端标签指向同一提交。新版本先创建草稿，上传后核对 GitHub 摘要与实际下载内容，再公开并再次下载验证。已有同名发布或草稿时停止，先检查已有附件与说明。

只有明确要替换同一标签的公开包和完整发布说明时才追加 `--replace`。脚本保存原发布元数据到 `previous-*.json`，用临时文件名上传并验证新包，切换文件名并更新说明，最终复核通过后才删除旧附件。操作中断时检查 GitHub 上的文件名、摘要与说明，可能留有草稿或临时附件。不要用 `--replace` 处理未发布的草稿。

### 中断与复验

- 查看工作目录中对应阶段的日志。归档看 `First.log`、`Release.log`，签名看 `signing-pass.log`、`signed.log`，公证看 `upload.log`、`receipt.log`。日志和归档仅留在本机。
- 已提交公证后若等待超时，保留原目录，运行 `./scripts/release_macos.py finish "$work"`。默认最多轮询 1200 秒，追加 `--timeout 0` 只尝试一次。此命令不会重新上传。若 Apple 拒绝，先检查原因，修复后重新构建。
- 对可信 ZIP 执行 `./scripts/release_macos.py verify v0.9 "$work/ZeroVault-v0.9-macOS-arm64.zip"`，将输出的 SHA-256 与发布页对照。验证会运行包内 CLI。核验已安装应用可执行 `./scripts/verify-macos-release.sh /Applications/ZeroVault.app Y9L4G2WAGN`。

## 复现本机验收

[本机全量回归](../implementation-roadmap.md#自动化验证)验证 macOS 和 iOS 的 Debug 开发签名，并构建无签名 Release。

- 两个平台均核对宿主与扩展的版本、标识、容器和中英文资源。只允许打包 ZeroVault 凭据扩展，检查 AutoFill 入口和密码、通行密钥、验证码声明。
- 宿主和扩展按 `CFBundleExecutable` 定位入口。它们和 Mac 内嵌的 `zv` 都须是包内可执行文件，路径不能经过符号链接。
- Mac 另检查[内嵌 CLI 身份](../../scripts/verify-bundled-cli.py)，通过 mock 套接字验证默认路径、MCP 握手、参数拒绝与恢复。macOS 宿主、扩展和 CLI 均须仅包含 arm64。

单独核对 Mac 归档时，先按[项目入口](../../README.md)准备依赖，再在仓库根目录执行以下命令。

```sh
xcodebuild -project macOS/ZeroVault.xcodeproj -scheme ZeroVault -configuration Release \
  -destination 'generic/platform=macOS' -archivePath build/local/ZeroVault.xcarchive \
  CODE_SIGNING_ALLOWED=NO archive
app=build/local/ZeroVault.xcarchive/Products/Applications/ZeroVault.app
./scripts/verify_signing.py "$app" Y9L4G2WAGN --bundle agol586.zerovault --metadata-only
./scripts/verify-macos-release.sh "$app" --unsigned
```

这两步只检查归档的元数据、可执行文件、架构与 CLI 身份。实际权限需检查签名，填充与撤权需在系统选择器中验证。

## 签名验收

| Mac 产物 | 运行 `./scripts/verify-macos-release.sh /path/to/ZeroVault.app` 时追加 | 验收范围 |
| --- | --- | --- |
| 本机签名归档 | `--local` | arm64 架构、内嵌 CLI、嵌套签名和下方沙盒权限。此模式不核对分发团队或公证。 |
| Developer ID 导出并公证后，从分发包解压的应用 | `TEAM_ID` | 另查三个组件的团队与证书、主应用和扩展的描述文件、共享组、AutoFill、生产 CloudKit 和推送环境，核对强化运行时与安全时间戳，验证公证票据、系统分发策略与 Gatekeeper。 |

检查主应用和扩展是否启用沙盒、关闭调试。主应用须允许网络连接与监听、读写用户选定的文件。扩展不得继承这些权限或云与推送权限。

单独重签 `zv` 可能改变 CDHash，导致宿主拒绝 CLI 和 MCP 请求。若不匹配，用最终签名身份重新构建内嵌 CLI 和宿主。[Apple 公证问题排查](https://developer.apple.com/documentation/security/resolving-common-notarization-issues)
