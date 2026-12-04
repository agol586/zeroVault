# ZeroVault 设计基线

沿用系统控件、导航和 SF Symbols。少做动效，列表留出扫读所需的间距。用 UI UX Pro Max 核对原生布局和无障碍，用 Taste Skill 看 Web 原型。[Apple macOS 设计指南](https://developer.apple.com/design/human-interface-guidelines/designing-for-macos)

## 工作区

- Mac 上用三栏。左边选箱和筛选，中间浏览条目，右边看详情。iPhone 逐页进入，iPad 的布局随窗口宽度切换。[NavigationSplitView](https://developer.apple.com/documentation/swiftui/navigationsplitview)
- Mac 列表与详情用平面底色和细分隔线。macOS 26 起，系统工具栏、侧栏操作区、确认按钮和操作反馈使用 Liquid Glass。旧版和启用降低透明度时使用系统材质或不透明控件。[Apple Liquid Glass 指南](https://developer.apple.com/documentation/technologyoverviews/adopting-liquid-glass)
- 第一次打开时可以新建箱或恢复备份。锁定页只显示当前箱的解锁入口。空箱提供新建入口，搜不到结果时可以清除筛选。搜索、标签、类型和收藏都限于当前箱。
- 条目先显示标题。宽列的安全徽章靠右，窄列把徽章放到类型下方。侧栏的图标、文字和计数各自对齐，整行可点。详情标签可以换行，签名按钮在窄列移到标题下面。
- `SEP` 对应本机硬件密钥。软件条目随当前箱的状态显示「本机加密」或 `iCloud CloudKit E2EE`。侧栏保留密码生成器和安全健康度入口。

Mac 上按 `⌘N` 新建条目、`⇧⌘N` 新建保险箱、`⌘F` 搜索、`⌘K` 打开命令面板、`⌘L` 锁定。表单里用 `Return` 确认，`Esc` 取消。

## 表单与敏感操作

- 编辑或授权时显示箱名和条目。保存前重新检查会话和修订。关掉未保存的表单时，询问是继续编辑还是放弃。
- 密码、PIN 和助记词默认遮蔽。锁定时关掉这些视图并撤销等待中的授权。默认空闲 5 分钟锁定，可逐箱调整。
- 恢复时先验证备份口令，再显示真实箱名和将要恢复的内容。预览中写明要合并还是另建箱，并说明遇到的冲突和怎么处理。[备份与恢复](offline-format.md#备份与恢复)
- SSH 详情显示公钥、指纹和签名按钮。钱包地址核对后可以复制。查看助记词时先通过生物识别，再按住按钮或空格键，松开就遮蔽。[Pro 资产授权](adr/pro-asset-storage.md)

## 界面验收

- 用键盘和 VoiceOver 走一遍主要操作，再试大字号、深色、窄窗和 iPad 分屏。错误、冲突和锁定要有文字说明。移动端主要按钮的触控区域至少为 44 × 44 pt。
- 试一下切箱、搜索无结果、取消和中断。锁屏、休眠或超时后，详情要收起，临时明文要清除，未批准的请求要关闭。[验证与待办](implementation-roadmap.md)

[历史交互原型](vault-interaction-prototype.html)使用内存示例。当前行为以原生客户端为准。
