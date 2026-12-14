# ZeroVault 设计基线

界面采用系统导航、控件和 SF Symbols，支持键盘、VoiceOver、降低透明度和减弱动态效果。[Apple macOS 设计指南](https://developer.apple.com/design/human-interface-guidelines/designing-for-macos)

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
- Mac 在保险箱锁定时也能展示前台 SSH 签名请求。请求显示调用进程和公钥指纹，并提供拒绝操作。后台 SSH 请求在菜单栏待确认菜单处理。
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
- 试一下切箱、搜索无结果、取消和中断。锁屏、休眠或超时后，详情要收起，临时明文要清除，未批准的请求要关闭。[验证与待办](implementation-roadmap.md)

[历史交互原型](vault-interaction-prototype.html)可查看早期流程。
