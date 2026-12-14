# ZeroVault 功能与界面审核

2026-12-13，在 macOS 27.2.1、Xcode 27.2 上使用合成数据、临时保险箱和模拟账号验证。Mac 界面检查使用隐藏的原生窗口和菜单。iOS 完成编译检查，尚未在模拟器或真机运行。

## 本轮验证结果

| 范围 | 结果 |
| --- | --- |
| VaultCore Release | 223 项通过，3 项需要真实 Secure Enclave 交互 |
| macOS 工作区 | Debug 96 项、Release 95 项通过。生成示例数据仅在 Debug 测试。英文解锁专项 3 项通过 |
| Go CLI | 全量测试、竞态检测和 `go vet` 通过 |
| 应用与凭据扩展 | macOS、iOS 无签名 Release 构建通过 |

[运行回归](implementation-roadmap.md#自动化验证) · [真机验收清单](implementation-roadmap.md#待验收) · [发布验收记录](release/README.md)

## 入口与验证

| 流程 | 本机核对的行为 |
| --- | --- |
| [建箱与解锁](../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift) | 损坏文件不阻塞健康箱。错误口令和取消认证后可重试。到达锁定期限后的首次输入不能续期。无窗口时也会自动锁定。 |
| [条目与历史](../macOS/Tests/WorkspaceTests/LibraryTests.swift) | 搜索优先显示命中的冲突分支，复制前需选择版本。保存和恢复后能看到选中项。删除使用已保存标题，历史操作标明删除。 |
| [安全健康度](../macOS/Tests/WorkspaceTests/LibraryTests.swift) | 区分空密码、短密码与复用。检查同名条目标识、修订变化及锁箱后泄露查询失效。 |
| [MFA 与动态验证码](../Core/Tests/VaultCoreTests/DeveloperTests.swift) | 核对服务域名和账号的匹配条件、窄屏布局、周期交界的复制与到期提示。 |
| [钱包与剪贴板](../macOS/Tests/WorkspaceTests/LibraryTests.swift) | 覆盖三条链的宽窄布局、地址不匹配、草稿替换失败和重新授权。外部复制后停止旧倒计时，保留新内容。 |
| [备份与恢复](../macOS/Tests/WorkspaceTests/BackupExportTests.swift) | 读取取消后可立即重试。取消导出时丢弃文档，旧回调不影响新导出。合并与独立恢复保留原件。 |
| [个人同步](cloud-sync.md) | 重开后保留暂停状态，设置读取失败可重试。离线修改使上次同步成功状态失效。切箱与换号隔离旧请求，导入结果在当前窗口显示。 |
| [Mac 共享箱](shared-vault/README.md) | 创建、加入、批准与移出设备、笔记发布、缓存重验和停止分享。模拟回执丢失后可重试。 |
| [系统填充](../Core/Tests/VaultCoreTests/ProviderTests.swift) | 核对密码、验证码、通行密钥注册和回执重放。临时 Mac 窗口验证关闭后控制器释放、旧按钮失效。 |
| [SSH 与开发者工具](developer-assets.md) | 核对签名历史修复、OpenSSH 互通、长路径解锁窗口及代理重启后丢弃旧文件选择。CLI 覆盖变量目标冲突、空范围拒绝和输出脱敏。MCP 覆盖项目配对、限次读取、拒绝变量注入、回传范围与在途撤销。 |
| [菜单与语言](../macOS/Tests/WorkspaceTests/MenuTests.swift) | 覆盖菜单命令、外观、中英文切换、设备授权理由与格式化参数。 |

## 交付边界

真实邀请投递、服务器撤权和系统认证仍需[签名设备验证](shared-vault/README.md#mac-真机验收)。[MCP HTTP 代理](developer-assets.md#mcp-服务)放行后，系统连接时可能再次解析地址。第三方密码库仅做集成与互通验证，未进行独立密码学审计。
