# ZeroVault 设计基线

采用系统控件、导航和 SF Symbols，支持键盘、VoiceOver 和降低透明度。[Apple macOS 设计指南](https://developer.apple.com/design/human-interface-guidelines/designing-for-macos)

## 工作区

- Mac 使用三栏，左侧切箱和筛选，中栏搜索和新建条目，右侧查看详情。切换保险箱会锁定原箱。iPhone 逐页导航，iPad 随窗口宽度切换布局。[NavigationSplitView](https://developer.apple.com/documentation/swiftui/navigationsplitview)
- 欢迎页可以新建或恢复。工具栏的「保险箱操作」提供新建入口，并单列「备份与恢复」。外观选择适用于所有箱，在欢迎页和锁定页也可使用。
- 搜索、标签和收藏限于当前箱。搜索框和命令面板可匹配硬件序列号及已验证的钱包地址。侧栏区分硬件与软件 SSH，合并显示环境变量与 API Token，底部固定连接状态。
- 详情先显示标题和安全域。硬件密钥标记为 SEP，软件条目按本箱同步状态标记。SSH 详情展示公钥、指纹、签名和审计。密码生成器和健康度审计在右侧打开。
- 列表与详情使用平面底色和细分隔线。macOS 26 的工具栏、确认按钮和操作反馈使用 Liquid Glass。旧版或降低透明度时使用系统材质或不透明控件。[Apple Liquid Glass 指南](https://developer.apple.com/documentation/technologyoverviews/adopting-liquid-glass)

Mac 上用 `⌘N` 新建条目，`⇧⌘N` 新建保险箱，`⌘F` 搜索，`⌘K` 命令面板，`⌘L` 锁定。表单用 `Return` 确认，`Esc` 取消。

## 表单与敏感操作

- 在「保险箱操作 → 本机解锁设置」里逐箱开启 Mac 登录密码，需确认主密码和系统身份。主密码确认周期可选 14 天、30 天或不定期，默认不定期。空闲锁定默认 5 分钟，可单独调整。[设备信封](offline-format.md#设备信封)
- 编辑和授权时显示箱名与条目，保存时核对会话和修订，放弃未保存的编辑前提示确认。恢复备份先验证口令，再预览合并或新建结果。[备份与恢复](offline-format.md#备份与恢复)
- 密码、PIN 和助记词默认遮蔽。钱包地址核对后可复制，助记词通过生物识别后按住查看，松开隐藏。锁定时关闭敏感视图并撤销待批准请求。[Pro 资产授权](adr/pro-asset-storage.md)
- 同箱内的登录条目按域名和账号匹配 TOTP。唯一匹配时显示当期及下期验证码，复制的当期码到期后清理。

## 界面验收

- 用键盘和 VoiceOver 走一遍主要操作，再试大字号、深色、窄窗和 iPad 分屏。错误、冲突和锁定要有文字说明。移动端主要按钮的触控区域至少为 44 × 44 pt。
- 试一下切箱、搜索无结果、取消和中断。锁屏、休眠或超时后，详情要收起，临时明文要清除，未批准的请求要关闭。[验证与待办](implementation-roadmap.md)

[历史交互原型](vault-interaction-prototype.html)使用内存示例。当前行为以原生客户端为准。
