# 03: 工具栏图标化与非关键说明 Tips 化

**What to build:** 保持现有侧栏、详情卡片布局与 macOS 搜索框不变，将工具栏与操作菜单优先收敛为 SF Symbol 图标配合清晰提示；对界面说明文字做严格分级收纳——错误提示、名称不可改警告、软件 SSH 私钥访问指引与安全确认保持常驻，仅将次要背景说明移入 Tips（macOS 用 tooltip/popover，iOS 用 44×44pt 信息按钮）。参考提案：`docs/proposals/01-ui-native-typography-and-status.md`。

**Blocked by:** 02: 双平台字号实测校准

**Status:** ready-for-agent

- [ ] 工具栏与常用操作优先以清晰 SF Symbol + tooltip 表达，减少纯文字按钮拥挤
- [ ] 错误提示、箱名不可改警告、私钥访问指引与安全确认文字保持常驻，不隐藏进 Tips
- [ ] 次要说明文字移入 Tips 后，macOS 支持悬停/点击查看，iOS/iPadOS 触控区不小于 44×44pt 且具清晰无障碍标签
- [ ] 键盘快捷键（`⌘N`/`⌘F`/`Esc`/`⌘K`/`⌘L`）与 VoiceOver 导航无回归

## Comments
