Status: ready-for-human

# 19 · 多箱整体验收与回退演练

Priority: P0

Blocked by: [08 · 处理账号切换与云端删除](08-binding.md)、[14 · 同步变更与在途授权联调](14-revocation.md)、[16 · 重排切箱面板和右上角菜单](16-menus.md)、[17 · 访问管理与跨箱审批](17-access.md)、[18 · 活动记录按箱追溯](18-activity.md)

[任务索引](../map.md) · [产品方案](../../../specs/multi-vault/spec.md) · [架构提案](../../../docs/adr/multi-vault-sessions.md) · [界面方案](../../../docs/design.md#全局服务与锁定页)

## 交付目标

在候选构建贯通全锁启动、双项目并发、换号恢复和关闭多箱模式。

## 验收条件

- [x] 用同一候选构建串联全锁启动、两项目并行、同步变更、账号切换及重启。核对逐箱数据、审计和权限，无错误交付。
- [x] 演练关闭多箱入口，先全锁再回单箱。保留绑定、可信进度和历史，故障后可继续本机使用并补拉。
- [x] 记录回归结果、mock 边界和未通过项，更新使用指南及架构决定。列明两项真机验收的构建标识，未通过前不开放发布。

## Comments

2026-12-21 · 第七批自动化验收通过，发布仍关闭。[20](20-signed-mac.md) 与 [21](21-two-macs.md) 的真实系统交互尚未执行。

### 候选构建 MV19-1901

- 0.5.1 (1901)，开发包 agol586.zerovault.dev，Apple Development 团队 Y9L4G2WAGN，arm64 和 x86_64。macOS 27.2.1 (26B131)，Xcode 27.3 (27C47)。基于 27a0c97 及工作区未提交改动，构建号仅在本次 Xcode 命令中覆盖。
- 本机文件 `build/multi-vault/ZeroVault-MV19-1901-macOS-dev.zip`，SHA-256 为 `65c9ee3aa2d30540c8c7d6a4032e0ff8c303ecaf1b02a222cebba3734f0d0a0f`。本机进入 `build/multi-vault` 后可运行 `shasum -a 256 -c ZeroVault-MV19-1901.sha256` 核对。
- 20 和 21 必须用同一签名包。主应用与扩展的开发描述文件各只登记一台设备。第二台 Mac 尚未验证。若需更新描述文件，重新构建并记录新编号及校验值，用新包重跑 19、20、21，不能拼接不同构建的结论。
- 仅在隔离的 macOS 用户和测试 Apple 账号中使用。主窗口和推送共用开发容器中的 `ZeroVault/MultiVaultAcceptance/Vaults`。多箱偏好在开发 App Group 中，云容器为 iCloud.agol586.zerovault.dev。开发身份、自动填充扩展与本机代理仍可能和其他开发版共用资源。不要在日常账户启动验收版。

### 验证范围

- 使用相同源码与候选编译条件的 SwiftPM 工作区测试构建，全量 275 项通过。用同一测试二进制连续 3 轮执行[双项目联调](../../../macOS/Tests/WorkspaceTests/MultiVaultIntegrationTests.swift)与[回退演练](../../../macOS/Tests/WorkspaceTests/MultiVaultRollbackTests.swift)，每轮两项均通过。普通 Debug 回退专项另有 9 项通过。
- 全锁启动后交错处理两项目配对与命令审批。两个箱使用同名同编号条目，验证各自交付。换号后拒绝旧提交与新账号接管，切回原账号补拉。B 替换后丢弃迟到结果，A 继续有效。重新打开临时库，核对历史、游标、审计归属和无残余连接或授权。
- 故障回退使用「设置 → 停用多箱测试… → 全部锁定并停用」。先清理全部会话和待审批，再关闭入口。旧确认与迟到配对无效，重启保持单箱。检查两个箱的绑定、游标和历史。损坏补拉被拒，仍可本机写入并在重试后合并。日常「切换时锁定原箱…」保留当前箱，不作为故障回退。
- 真实运行临时 SQLite、加密修订提交、工作区、AppKit 菜单和本机监听。客户端身份、云端传输、账号事件、设备认证和命令结果使用 mock。工作区重启通过新建实例和重开数据库验证。另对签名包及解压副本检查签名、扩展、内嵌工具双架构身份，真实运行内嵌 zv 与 mock 套接字的参数、SSH、CLI、MCP 握手及重试测试。没有启动签名应用连接个人账号。
- Core Release 404 项，401 项通过，3 项需真实安全隔区交互。OpenSSH 10.6p1 和 Git 双箱登录签名通过。Go 全量、go vet、竞态检测、资源与审计链接检查通过。日志位于 `build/multi-vault/19*.log`。
