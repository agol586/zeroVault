Status: ready-for-human
Blocked by: 02-typography-calibration.md

# 03 · macOS 工具栏图标与帮助提示

[设计基线](../../../docs/design.md#状态反馈)

在 macOS 工具栏使用 SF Symbols 和帮助提示，错误与必要安全说明保留可见正文。

## 验收条件

- [x] 工具栏新建、命令面板和锁定操作带有图标与悬停提示。
- [x] 保留错误、箱名创建后固定、软件 SSH 私钥访问条件和敏感操作确认文字。
- [x] 次要说明支持悬停或点击查看，命令面板键盘选项在结果更新后保持定位。
- [ ] 在可见窗口核对悬停与弹出提示，以及 ⌘N、⌘F、Esc、⌘K 和 ⌘L 的完整操作链。

## Comments

2026-12-20 · 按当前 macOS 范围复核。核对 VaultWindow 工具栏、VaultInfoTip、VaultForm 建箱提示和 EntryDetailViews 的私钥访问指引。使用 mock 数据，testPaletteMarksEntriesWithSubtitlesAndPreservesShortcuts、testPaletteNavigationSurvivesInsertionAndDeletion 和 testPaletteWindowRoutesKeysAfterResultChanges 通过。命令面板测试不代表全部快捷键通过人工验收。
