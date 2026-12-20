Status: ready-for-human
Blocked by: 01-status-feedback-and-contrast.md

# 02 · macOS 系统字号与窄窗口布局

[设计基线](../../../docs/design.md#状态反馈)

使用系统语义字体，核对 macOS 侧栏、列表副标题、详情字段和状态条正文的可读性。

## 验收条件

- [x] 列表标题、副标题和反馈正文采用系统字号，工作区没有 .caption2 正文。
- [x] 自动化核对窄窗口验证码卡片和活动记录详情布局。
- [ ] 在实际窗口对照系统应用，核对默认与大字号、深色模式下文字、截断和遮挡。

## Comments

2026-12-20 · 按当前 macOS 范围复核。核对 VaultWindow+EntryList 的标题和摘要、VaultWindow 的反馈正文。使用 mock 数据，testSecurityReviewAndCodeCardFitNarrowSheets、testActivityDetailFitsNarrowWindow 和 testActivityTableHidesOnlyTheReferenceAtNarrowWidth 通过。窗口布局测试未覆盖所有界面的实际观感。
