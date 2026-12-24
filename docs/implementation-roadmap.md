# ZeroVault 路线图与验收

**一次授权，有限复用，逐次审计，随时撤销。**

[产品方案](../specs/agent-credentials/spec.md#核心产品原则) · [界面](design.md#三大工作区) · [架构](architecture.md#访问管理与活动记录) · [真机待办](#待验收)

> 本轮规划聚焦 **macOS**。iOS、iPadOS 等移动端和 VoiceOver 均不纳入本轮设计、开发或验收。现有版本行为见[开发者指南](developer-assets.md#mcp-服务)。

## 当前重点

### 1. 候选验收：macOS 多保险箱同时解锁
- 规格与任务见 [macOS 多保险箱同时解锁](../specs/multi-vault/spec.md) 与 [多保险箱开发任务](../.scratch/multi-vault/map.md)。
- 普通入口仍使用单箱策略。[19 · 整体验收](../.scratch/multi-vault/issues/19-integration.md) 与 [20 · 签名 Mac 本机验收](../.scratch/multi-vault/issues/20-signed-mac.md)（MV19-1901）已通过；[21 · 双 Mac 验收](../.scratch/multi-vault/issues/21-two-macs.md)因暂缺第二台 Mac 暂停，两项真机验收均通过前不开放多箱发布。[实施与验收顺序](../specs/multi-vault/spec.md#实施与验收顺序)

### 2. 近期已完成交付（2026-12-24 · `v0.7` 之后）
- **macOS 本机身份验证统一**：解锁、敏感内容查看、系统自动填充、SSH 签名与新硬件 SSH 密钥统一采用设备所有者验证（Touch ID 优先 + Mac 登录密码回退）；旧仅生物识别信封解封失败时提示重新登记并补齐本地化。[ADR](adr/macos-device-owner-auth-and-passkey-backup.md)
- **软件通行密钥离线注册与自动导入**：凭据扩展直接本地注册软件通行密钥（`BE+BS`），不再阻塞于云同步在线；主应用定时与切回前台时自动导入待入库通行密钥；移除扩展中的 SEP 通行密钥注册。
- **登录凭据与界面精简**：将动态验证码（TOTP）合并进登录凭据并移除私密文本/登录的备注字段；全应用折叠面板支持整行点击；简化新建/导入 SSH 密钥（默认 ECDSA P-256、横向胶囊切换、行内导入图标）与随机生成按钮；精简 macOS 左侧边栏上部与中部分组。

---

## V2 候选规划

V1 与多保险箱验收后按反馈择一推进。共享、云同步和钱包本轮不扩展。

| 优先级 | 方向 | 核心目标与边界 |
| --- | --- | --- |
| P1 | **浏览器扩展（Safari Web Extension / Chromium）** | 弥补 macOS 系统 AutoFill 扩展未对第三方开放 `ASSavePasswordRequest` / `ASGeneratePasswordsRequest`（`API_UNAVAILABLE(macos)`）的缺口；实现网页登录/注册/改密自动提示保存、密码框内联强密码生成、以及 Safari / Chrome / Edge 一致的内联登录与 TOTP 填充。扩展不持有主密钥、不持久化明文，经配对的本机受限通道与宿主通信，校验 origin 且锁箱即失效。 |
| P2 | **系统凭据扩展补强** | 在现有 `ZeroVaultCredentials` 扩展中按需接入 macOS 已开放的 `ProvidesTextToInsert`（任意输入框填充私密文本）与 `SupportsCredentialUpdate`（网站凭据变更通知）。 |
| P3 | **左侧边栏底栏与桌面细节打磨** | 评估将左侧边栏底部的本机代理、云同步、设置收拢为紧凑单行状态栏，释放更多纵向空间。 |
| P4 | **生态与工作流扩展** | 更多客户端与厂商原生接入、浏览器隔离登录、专用任务模板。若支持 GitHub CI 持续跟踪，仅由本机调度，其他请求不能借用批准或获取结果。 |

---

## 已完成里程碑（V1 · 2026-12-18）

上一轮 [SSH、CLI 与 MCP 开发任务](../.scratch/agent-credentials/map.md) 已完成全部开发与自动化回归，并完成核心联合验收。

| 顺序 | 交付 | 验收要点 |
| --- | --- | --- |
| 01 | Activity 统一列表 | 按来源和结果筛选、查看详情。单一数据源失败时保留其他记录，锁箱与切箱无残留 |
| 02 | 权限申请详情 | 新记录区分批准后失败、拒绝、超时、复用和撤销。审计写入失败不放行，重启不重放 |
| 03 | Access 统一入口 | 从 Vault 查条目权限与活动，从 Access 追溯关联请求，从 Activity 定位有效授权并撤销。保留后台提醒和锁态 SSH 审批 |
| 04 | 减少重复确认 | 同一申请只打开一张卡。并发请求不能借用单次批准，复用可查依据。验证断连、撤销、换箱和修订变化 |
| 05 | CLI 交付 | 审批前明确目标和子进程明文权限。用 mock 标记检查非授权输出、错误与日志 |
| 06 | 联合验收 | 签名开发版验证 SSH、CLI 和一个 MCP 客户端，覆盖合盖恢复、重启、中英文和键盘操作 |

### 已通过的核心模块验收
- **Access · 访问管理**（3/3）：多条 mock 申请聚焦与焦点稳定；窄窗口区分复用范围、环境模式、输出风险与到期时间，单条撤销与断连隔离；并发状态变更失效保护与往返 Activity 恢复状态。
- **Activity · 活动记录**（2/2）：SSH/CLI/MCP 倒序表格与正序时间线、中断签名状态准确；键盘导航、刷新保选、跳转 Access 往返恢复，且无审批/撤销操作。
- **MCP 本机执行**（7/7）：首次使用、组合调用隔离、授权复用边界、脱敏输出与防泄露、中断恢复与进程组清理、继承启动环境（默认）与 `--clean-env` 精简环境。[联合验收记录](../.scratch/agent-credentials/issues/17-release.md#comments) · [SSH/CLI/GitHub 验证](../.scratch/ssh-cli-github/map.md)

---

## 自动化验证

在 Mac 上从仓库根目录运行 [测试脚本](../scripts/test.sh)。[按功能查测试和恢复场景](product-audit.md) · [发布验收流程](release/README.md)

| 命令 | 检查范围 |
| --- | --- |
| `./scripts/test.sh` | 审核页测试链接、钱包内存与地址派生、VaultCore Release、工作区 Debug、Go 测试和静态检查 |
| `./scripts/test.sh --full` | 另跑工作区 Release、Go 竞态检查、[签名联调](developer-assets.md#本机签名联调)及 [macOS 和 iOS 构建检查](release/README.md#复现本机验收) |

[审核页](product-audit.md)用 Markdown 引用 `[说明][测试函数名]` 定位 Swift 和 Go 测试。移动或新增引用后运行 `python3 scripts/check-audit.py --write` 更新行号。

全量回归使用 macOS 26 或更新版本、[开发签名配置](developer-assets.md#配置-apple-系统能力)和支持 ML-DSA-65 的 Node（可用 `ZV_NODE` 指定路径）。SSH 互通回归需将 `ZV_OPENSSH_DIR` 指向已校验 SHA-256 并编译的 OpenSSH portable 10.6p1 目录（`./configure --without-openssl && make -j4 ssh ssh-keygen sshd sshd-session sshd-auth`）。[OpenSSH 官方校验值](https://www.openssh.org/txt/release-10.6) · [测试入口](../Core/Tests/VaultCoreTests/CompositeSSHInteropTests.swift)

### macOS 补充回归记录（2026-12-20）
在 macOS 27.2.1 上使用隔离 mock 数据复验，工作区 Debug 244 项、Release 243 项全部通过，并完成签名命令面板、SSH 文件读取、敏感详情 20 秒预览、签名宿主执行进程清理、双架构归档资源与 `verify-macos-release.sh --local` 检查。

---

## 待验收

在签名设备上使用 mock 数据，记录系统版本、签名配置、步骤和结果。[发布验收流程](release/README.md)

### 单机人工走查（代码与自动化单测已过，待真机签收）
- [ ] **桌面客户端**　在桌面界面点停止，核对待审批卡关闭且允许重试。
- [ ] **合盖与硬件**　外接显示器合盖时核对普通本机验证平滑回退至 Mac 登录密码；旧仅生物识别信封提示凭主密码重新登记；仅限 Touch ID 的 SEP 密钥在开盖或接入已配对 Touch ID 键盘后恢复操作入口，未自动批准且过期申请不可继续。验证真实取消、系统中断与重试并核对 Activity 记录。
- [ ] **命令面板与全量快捷键**　在签名应用中用 ⌘K 保持鼠标静止，核对增删匹配项时的选中与回车行为；中英文切换工作区（侧栏与 ⌘1–3），走查全套快捷键（`⇧⌘Return`、`⌘Return`、`⌥⌘R`、`Esc`、`⌘[`）与焦点顺序。
- [ ] **SSH 文件导入**　选择 mock 私钥、公钥及配套证书（含无私钥先导证书与有私钥配对校验），核对取消、覆盖提示、锁箱或关闭表单后迟到结果不写入。
- [ ] **敏感详情与钱包/安全健康度**　本机验证（Touch ID 或 Mac 登录密码）后查看 mock 恢复信息、助记词和软件 SSH 私钥，验证离开详情、切后台或 20 秒到期后隐藏并清理剪贴板；验证钱包切换词数保留原稿与重新授权、同名登录条目账号辨识、内置动态验证码与离线泄露查询锁箱/取消。
- [ ] **系统填充故障边界与备份异常**　验证历史受损暂停自动填充、修复后恢复与按原 ID 重建后旧建议失效；验证备份文件选择器取消切换、合并与独立副本、导出锁箱与磁盘写满恢复。

### 双 Mac / 多设备验收（受硬件条件阻塞，待第二台 Mac 就绪）
- [ ] **21 · 多保险箱双 Mac 验收**　使用同一候选签名包与隔离测试账号，验证双机 CloudKit 推送、漏推补拉、换号隔离与备份恢复。[21 · 双 Mac](../.scratch/multi-vault/issues/21-two-macs.md)
- [ ] **个人同步与 iCloud 副本删除**　验证跨设备推送更新、换号清理、暂停/恢复离线编辑、双机冲突与同时改密；验证 [iCloud 副本删除](cloud-sync.md#删除当前箱的-icloud-副本) 取消、错误密码、断网重试与另一台设备核对。[逐箱同步](cloud-sync.md)
- [ ] **共享箱多机验收**　两台/三台 Mac 验证共享箱冷启动邀请、配对、只读权限、撤权、停止分享与断网重试。[双机与三机验收表](shared-vault/README.md#mac-真机验收)

---

## 已完成的真机与签名验证

- [x] **本轮实机验证（2026-12-24）**　在签名 Release 版完成旧仅生物识别信封 Re-enroll 重登记、软件通行密钥本地离线注册及主应用自动导入验证。
- [x] **多保险箱单机验收（2026-12-21 · MV19-1901）**　在隔离用户 `zvtest1` 完成冷启动、双项目 CLI、两条 MCP 连接、双终端 SSH/Git、应用内本机认证、系统自动填充及撤权、全锁、关窗、锁屏与睡眠唤醒、代理停启恢复。[19 · 整体验收](../.scratch/multi-vault/issues/19-integration.md) · [20 · 签名 Mac](../.scratch/multi-vault/issues/20-signed-mac.md)
- [x] **Secure Enclave 硬件测试（2026-12-20）**　P-384 重开授权、OpenSSH 代理签名、原设备恢复通行密钥签名三项均在实机执行通过（`ZV_TEST_REAL_SEP=1 ZV_TEST_REAL_SEP_SSH=1`）。
- [x] **06 · 联合验收核心项（2026-12-18 / 12-20）**　在 macOS 27.2.1（开发签名 `Y9L4G2WAGN`、Codex `0.179.0-alpha.5.1`）完成常规 Dev 配对复用、连接撤销与项目隔离、AppKit 确认框、隔离签名联调、对话中断与锁箱、应用重启恢复，以及 Access/Activity 往返与方向键导航确认。[17 · 联合验收](../.scratch/agent-credentials/issues/17-release.md)
- [x] **macOS 分发（v0.5）**　[ZeroVault v0.5](https://github.com/agol586/zeroVault/releases/tag/v0.5) 通过 Developer ID 签名、Apple 公证、双架构 ZIP 校验与 Gatekeeper 检查。[发布步骤](release/README.md#发布-macos-新版本)
- [x] **本机开发签名与容器联调（2026-12-14）**　验证开发签名、App Group / 共享钥匙串、内嵌 CLI、`iCloud.agol586.zerovault.dev` 读写与订阅、以及密码/通行密钥/TOTP 系统填充索引回读。
