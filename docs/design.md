# ZeroVault 设计基线

界面采用系统导航、控件和 SF Symbols，支持键盘、VoiceOver、降低透明度和减弱动态效果。[Apple macOS 设计指南](https://developer.apple.com/design/human-interface-guidelines/designing-for-macos)

[Mac 工作区规划](#三大工作区) · [现有工作区](#工作区)

## 工作区

- Mac 三栏分别用于切箱与筛选、搜索与新建、查看详情。切箱会锁定原箱。iPhone 逐页导航，iPad 随窗口宽度调整布局。[NavigationSplitView](https://developer.apple.com/documentation/swiftui/navigationsplitview)
- 列表优先显示标题、类型和摘要，支持右键上下文菜单快捷复制与管理；激活的筛选条件以可移除胶囊显示。类型用文字、图标和颜色区分。详情统一以卡片层级展示完整内容和安全域。SSH 详情还提供公钥、指纹、签名和审计。
- 搜索、标签和收藏限于当前箱。搜索和命令面板支持硬件序列号及已验证的钱包地址，命令面板区分快捷操作与条目并显示快捷键提示。侧栏按硬件与软件区分 SSH，合列环境变量与 API Token，底部显示连接状态。
- 欢迎页和「保险箱操作」可新建或恢复。Mac 的外观设置适用于所有箱和页面。列表使用平面底色，工具栏、确认和底部悬浮反馈在支持的 macOS 版本采用 Liquid Glass。降低透明度时使用不透明控件。[Apple Liquid Glass 指南](https://developer.apple.com/documentation/technologyoverviews/adopting-liquid-glass)

Mac 快捷键包括 `⌘N` 新建条目、`⇧⌘N` 新建保险箱、`⌘F` 搜索（`Esc` 清空并退出聚焦）、`⌘K` 打开命令面板和 `⌘L` 锁定。表单用 `Return` 确认、`Esc` 取消。

### 首次打开与目录恢复

```mermaid
flowchart TD
    scan["读取本机目录"] -->|目录不可用| retry["显示原因，重新载入"]
    retry --> scan
    scan -->|目录为空| welcome["欢迎页"]
    scan -->|所有文件均无法读取| files["查看文件名，检查文件可用性"]
    files -->|重新载入| scan
    files -->|有有效备份| copy["输入备份口令，为独立副本设置箱名和主密码"]
    copy --> locked
    welcome --> create["创建保险箱"]
    welcome -->|恢复备份或从云端导入| locked["选中本机保险箱，等待解锁"]
    scan -->|有可读的箱| locked
    locked -->|解锁成功| verify["校验并读取条目"]
    create -->|名称冲突或写入失败| edit["保留原会话，在表单中重试"]
    edit --> create
    create -->|成功| empty["显示创建第一个条目的入口"]
    verify -->|无修订| empty
    verify -->|有完整条目| library["显示完整条目"]
    verify -->|仅有删除记录| deleted["查看已删除条目及其历史"]
    verify -->|全部无法验证| damaged["保留原库，提供重读和备份恢复"]
    damaged -->|重新读取| verify
    damaged -->|有有效备份| copy
```

部分箱文件无法读取时，其余箱照常可用。在侧栏展开文件名即可定位受影响的文件。「保险箱操作 → 重新载入保险箱目录」会保留仍然可读的当前箱及会话。部分条目未通过校验时，列表会持续提示，并可重新读取。

## 表单与敏感操作

- 「保险箱操作 → 本机解锁设置」可逐箱开启 Mac 登录密码。默认空闲 5 分钟锁定，主密码确认周期可选 14 天、30 天或不定期。[设备信封](vault-format.md#设备信封)
- 编辑和授权时显示箱名与条目。保存核对会话和修订，放弃编辑先确认。恢复备份先验口令，再预览结果。[备份与恢复](vault-format.md#备份与恢复)
- 新建条目时，切换类型若会丢弃内容，先确认并保留标题与标签。钱包更换词数、重新生成或切换导入方式前提示替换已有草稿。生成失败保留原稿，成功后需重新验证才能查看。
- 密码、PIN 和助记词默认遮蔽。钱包地址核对后可复制，助记词通过生物识别后按住查看，松开隐藏。锁定时关闭敏感视图并撤销待批准请求。[Pro 资产授权](adr/pro-asset-storage.md)
- Mac 在保险箱锁定时也能展示前台 SSH 签名请求。请求显示调用进程和公钥指纹，并提供拒绝操作。后台 SSH 请求可从浮动提醒、菜单栏或侧栏的「待审批」打开。
- 同箱内的登录条目按域名和账号匹配 TOTP。唯一匹配时显示当期及下期验证码，复制的当期码到期后清理。

## App 图标

App 图标和欢迎页共用 Z 字转盘。资源目录包含 macOS 尺寸以及 iPhone、iPad 的默认、深色和着色版本。修改后从仓库根目录重新生成 PNG。

```sh
mkdir -p build
swiftc macOS/ZeroVault/VaultMark.swift scripts/generate-app-icons.swift -o build/generate-app-icons
build/generate-app-icons
```

## 界面验收

- 用键盘和 VoiceOver 走一遍主要操作，再试大字号、深色、窄窗和 iPad 分屏。错误、冲突和锁定要有文字说明。移动端主要按钮的触控区域至少为 44 × 44 pt。
- 试一下切箱、搜索无结果、取消和中断。锁屏、休眠或超时后，详情要收起，临时明文要清除，未批准的请求要关闭。[路线图与验收](implementation-roadmap.md)

[历史交互原型](vault-interaction-prototype.html)可查看早期流程。

## 三大工作区

[macOS V1 规划](../specs/agent-credentials/spec.md)沿用三栏布局。侧栏顶部切换保险箱，设置保留在应用菜单。切换工作区保留列表位置，锁箱或切箱清除选中项、详情与关联筛选。

| 工作区 | 侧栏与列表 | 详情与跳转 |
| --- | --- | --- |
| Vault · 保险箱 | 通过分类、收藏、标签或搜索查找条目 | 编辑凭证，按条目查看权限或活动 |
| Access · 访问管理 | 待审批、当前连接、有效权限、接入方式 | 优先展示待审批申请，否则展示有效权限。核对范围后批准、拒绝或撤销 |
| Activity · 活动记录 | 全部活动、权限申请、凭证使用、授权变更 | 查看申请、决定、执行和终止时间线。跳转 Access 管理仍有效的权限 |

### 首个交付页面

[阶段 01](implementation-roadmap.md#当前重点)只展示当前箱已有的活动。下表是合成示例，选中的是第一条记录。

| 侧栏 | 活动列表 · 今天 · 全部来源 | SSH 签名未完成 |
| --- | --- | --- |
| 当前箱 Demo | **10:08　SSH　系统中断验证** | 调用进程 ssh-add |
| 活动记录 | 10:04　CLI　已拒绝 | 公钥指纹 SHA256:示例 |
| | 09:58　MCP　配对已批准 | 请重新发起签名请求 |

按时间倒序排列，可按来源和结果筛选。状态使用文字和图标，长路径和指纹可在详情中完整查看。窄窗口支持返回列表，VoiceOver 读出来源、动作与结果。

- 无记录时显示「暂无活动」。筛选无结果时提供「清除筛选」。
- 读取失败时标明受影响的来源并提供重试，保留其他可读记录。缺失字段显示「未记录」。
- 从条目或连接跳转时显示可清除的筛选条件，返回后恢复原选中项。历史只读，撤销须在 Access 确认。

### 现有入口去向

| 现有入口 | 目标位置 |
| --- | --- |
| 本机 SSH、CLI 与 MCP | Access → 接入方式，保留配置说明和诊断 |
| 菜单栏、浮窗和侧栏提醒 | Access → 待审批，重复打开定位到原请求，保留锁态 SSH 审批 |
| MCP 连接 | Access → 当前连接。全局暂停明确标为「暂停所有保险箱的 MCP」 |
| zv 始终允许规则 | Access → 有效权限，区分持久规则与会话授权 |
| SSH 签名历史、CLI 与 MCP 活动 | Activity，保留条目直达入口和历史修复路径 |
