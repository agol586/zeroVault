# 02: 双平台字号实测校准

**What to build:** 在 macOS 15+ 与 iOS 18+（标准字号与系统大字号）实测核心界面的文字可读性与截断情况，将承载主要信息的偏小 `.caption`/`.caption2`（列表副标题、详情字段标签、状态条正文等）升级为合适的系统语义字号，仅保留角标/计数使用 `.caption`，不引入硬编码 pt 或重型自定义字号层。参考提案：`docs/proposals/01-ui-native-typography-and-status.md`。

**Blocked by:** 01: 状态反馈分层、配色对比度与图标着色（对齐 macOS 15 / iOS 18）

**Status:** ready-for-agent

- [ ] macOS 15+ 上侧栏、列表副标题、详情字段标签与状态条正文观感与系统原生应用一致，不再显得被缩小
- [ ] 保持系统语义字体（不引入硬编码 pt），清理正文中的 `.caption2` 用法
- [ ] iOS 18+ 标准与大字号、深色模式、macOS 窄窗与 iPad 分屏下无异常截断或遮挡，TOTP 验证码卡片展示正常

## Comments
