# ZeroVault 构建与分发验收

![本机回归、Release 构建、签名设备和分发验收](readiness.svg)

本机编译、开发签名、设备验证和正式分发分别验收。当前进度见[路线图](../implementation-roadmap.md#当前重点)，硬件与系统交互见[真机用例](../implementation-roadmap.md#待验收)。[流程图源](readiness.json)

## 复现本机验收

[本机全量回归](../implementation-roadmap.md#自动化验证)验证 macOS 和 iOS 的 Debug 开发签名，并构建无签名 Release。

- 两个平台均核对宿主与扩展的版本、标识、容器和中英文资源。只允许打包 ZeroVault 凭据扩展，检查 AutoFill 入口和密码、通行密钥、验证码声明。
- 宿主和扩展按 `CFBundleExecutable` 定位入口。它们和 Mac 内嵌的 `zv` 都须是包内可执行文件，路径不能经过符号链接。
- Mac 另检查[内嵌 CLI 身份](../../scripts/verify-bundled-cli.py)，通过 mock 套接字验证默认路径、MCP 握手、参数拒绝与恢复。Release 还核对宿主、扩展和 CLI 是否均含 arm64 与 x86_64。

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
| 本机签名归档 | `--local` | 双架构、内嵌 CLI、嵌套签名和下方沙盒权限。此模式不核对分发团队或公证。 |
| Developer ID 导出并公证后，从分发包解压的应用 | `TEAM_ID` | 另查三个组件的团队与证书、主应用和扩展的描述文件、共享组、AutoFill、生产 CloudKit 和推送环境，最后执行系统分发策略检查。 |

逐架构检查主应用和扩展是否启用沙盒、关闭调试。主应用须允许网络连接与监听、读写用户选定的文件。扩展不得继承这些权限或云与推送权限。

单独重签 `zv` 可能改变 CDHash，导致宿主拒绝 CLI 和 MCP 请求。若不匹配，用最终签名身份重新构建内嵌 CLI 和宿主。[Apple 公证问题排查](https://developer.apple.com/documentation/security/resolving-common-notarization-issues)
