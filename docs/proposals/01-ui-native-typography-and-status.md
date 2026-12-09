# 提案 01：macOS/iOS 原生字号、状态反馈与界面收敛

## 1. 已拍板决策与核心结论

- **最低支持版本**：对齐到 2024 年版本 **macOS 15 / iOS 18**（保留 Liquid Glass `#available` 回退与旧材质兼容）。
- **底部状态条**：保持**悬浮样式（`.overlay`）**并配合列表/详情底部滚动留白防遮挡；**常态连接/同步状态仅留在侧栏底部，不在底栏重复展示**。
- **侧栏与整体对比度**：**保留现有自绘侧栏**（不迁原生 `List`）与详情卡片层级（不改 `Form`）；重点**提高整体颜色对比度并给图标恢复清晰的语义/类型着色**，解决整体发灰问题。
- **字号偏小根因**：全仓无全局缩放写法，根因是 133 处 `.font(` 中有 70 处落在 `.caption`/`.caption2`；采用系统语义字号实测校准，不另造重型 Token 层。
- **状态条核心缺陷**：操作提示（`message`）与同步状态（`cloudStatus`）混用同一裸字符串通道，既无图标/语义色，也存在仅 `cloudStatus` 非空时**无法关闭**的 bug；且 `SSHAndDeveloperViews` 依赖 `cloudStatus` 展示主密码冲突恢复按钮——必须拆为「持久同步状态」与「瞬时操作反馈」两个正交模型。

---

## 2. 现状与代码证据

| 观察点 | 代码位置 | 核实结论 |
|---|---|---|
| 全局缩放排查 | 全仓 `macOS/ZeroVault/*.swift` | `scaleEffect`、`dynamicTypeSize`、`sizeCategory`、`legibilityWeight`、`Font.custom` 均为 **0 处**。 |
| 小字号分布 | 全仓 Swift UI 源码 | 133 处 `.font(` 中 **70 处**为 `.caption`/`.caption2`，在 macOS 上解析偏小，视觉发虚。 |
| 状态条耦合与关闭 bug | `macOS/ZeroVault/VaultWindow.swift:408-423` | `model.message ?? model.cloudStatus` 渲染无图标/无语义色纯文本；关闭按钮包在 `if model.message != nil` 内，单独 `cloudStatus` 报错**无法关闭**。 |
| 同步状态无严重度分层 | `macOS/ZeroVault/VaultWorkspace.swift:649-660` | 同步中/成功/失败全部写入 `cloudStatus: String?`，且缺少按消息 ID 取消旧定时器的机制。 |
| 主密码冲突耦合 | `macOS/ZeroVault/SSHAndDeveloperViews.swift:44-46` | 比对 `model.cloudStatus == VaultSyncError.passwords.localizedDescription` 才展示「选择要保留的主密码…」按钮。 |
| 最低版本声明不一致 | `README.md:7`、`macOS/Package.swift:8` vs Xcode 工程 | 原声明 macOS 14 / iOS 17 与 26.6 混杂，统一对齐为 **macOS 15 / iOS 18**。 |
| 颜色与图标发灰 | `VaultPresentation.swift:4-23,42-60`、`VaultWindow+Sidebar.swift:212` | `accent`（`#41515e`）、`steel`（`#4b5b69`/`#b0bfcc`）、`teal`（`#425f58`/`#9dbab0`）饱和度过低，侧栏与徽章大量图标用 `.secondary` 或低饱和 `steel`。 |
| 跨平台编译边界 | `VaultPresentation.swift:292-342` | `VaultFloatingSurface` 位于 `#if os(macOS)` 内，iOS 侧需单独适配材质回退。 |

---

## 3. 设计方案

### 3.1 分离「持久同步/冲突状态」与「瞬时操作反馈」（对齐 02 多后端）

```swift
/// 持久状态（后端无关，同时适配 iCloud 与 Google Drive）：不自动消失
enum VaultSyncState: Equatable {
    case idle
    case syncing(vaultName: String)
    case synced(vaultName: String, at: Date)
    case paused
    case passwordConflict                              // 直接驱动主密码冲突恢复入口
    case error(kind: SyncErrorKind, message: String)   // 对齐 02 错误分类
}

/// 瞬时反馈：操作结果、警告、剪贴板倒计时等
struct WorkspaceToast: Identifiable, Equatable {
    enum Severity { case info, success, warning, error }
    let id: UUID
    let severity: Severity
    let text: String
    let autoDismissAfter: Duration? // warning/error 默认为 nil，需人工确认或状态解除
}
```

- **展示去重与防遮挡**：
  - 常态连接/同步状态（已连接、已同步、同步中、已暂停）**仅在侧栏底部展示**；
  - 底部悬浮条（`.overlay`）仅展示：① 高严重度可操作异常（`passwordConflict` / `error`，带「解决冲突」「重试」与关闭按钮；关闭悬浮条不解除持久故障，侧栏底部仍标红可重新唤起）；② 瞬时操作反馈（`WorkspaceToast`）与剪贴板倒计时；
  - 列表与详情底部预留滚动留白（scroll content inset），悬浮条不永久遮挡末行；
  - `SSHAndDeveloperViews.swift:44` 改为判断 `model.syncState == .passwordConflict`，消除对本地化字符串的耦合；
  - 切箱、锁定或新提示触发时按 `id` 取消旧定时器，避免误清最新提示。
- **语义图标、材质与可访问性**：
  - 图标须经 **macOS 15 / iOS 18** 实测存在：`syncing` 用 `ProgressView().controlSize(.small)` + 系统蓝；`success` 用 `checkmark.circle.fill` + 高对比绿；`warning` 用 `exclamationmark.triangle.fill` + `.orange`；`error`/`passwordConflict` 用 `exclamationmark.octagon.fill` + `.red`；
  - 高版本保留 Liquid Glass，macOS 15 / iOS 18 及开启「降低透明度」时使用高对比度不透明卡片 + 清晰描边与阴影；
  - VoiceOver 仅在状态切换且严重度为 `warning`/`error` 或操作结果变化时播报，**禁止**剪贴板倒计时逐秒播报。

### 3.2 整体颜色对比度与图标着色增强
1. **调色板去灰提对比（`VaultPresentation.swift:4-23`）**：提高 `accent`、`steel`、`teal`、`brass` 及条目类型色在浅/深色模式下的饱和度与明度反差，满足 WCAG AA 对比度；加强三栏底色、卡片边框与分隔线层次。
2. **图标着色分层**：侧栏分组、条目类型图标（登录、通行密钥、TOTP、SSH、钱包、Token、环境变量）、安全域与状态图标均按**语义色或类型色**着色；仅禁用态、未解锁占位与次级装饰用中性灰。微调 `VaultBadge` 填充与描边透明度提升辨识度。

### 3.3 字号校准与克制的图标/Tips 收纳
- **字号实测升级（保持系统语义字体，不硬编码 pt）**：在 macOS 15+ / iOS 18+ 实测截屏后，将承载核心信息的 `.caption`（列表副标题、详情字段标签、状态条正文）提升至 `.footnote`/`.callout`（必要时 `#if os(macOS)` 区分），仅角标/计数保留 `.caption`，清理正文中的 `.caption2`。
- **工具栏与 Tips 分级**：工具栏优先使用 SF Symbol + `Label` + `.help()`；**常驻文字**保留错误提示、名称不可改警告（`VaultForm.swift:559-561`）、私钥前置指引（`EntryDetailViews.swift:234-249`）与安全确认；仅将次要概念解释移入 Tips（macOS 用 `.help()`/`info.circle` popover，iOS 用 44×44pt `info.circle` 按钮）。
- **保持现状**：保留现有侧栏、详情卡片布局与 macOS 搜索框（保住 `⌘F`/`Esc` 焦点行为）。

---

## 4. 分阶段实施建议

1. **PR 1（高优先级）**：拆分 `VaultSyncState` 与 `WorkspaceToast`、去重底栏常态同步文案、修复关闭与主密码冲突耦合、按 ID 取消定时器；提升 `VaultPalette` 对比度与图标着色；统一对齐 `macOS 15 / iOS 18` 部署目标声明。
2. **PR 2**：双平台实测校准字号，将关键 `.caption`/`.caption2` 升级为合适系统语义字号。
3. **PR 3**：工具栏图标化与非关键说明移入 Tips（双平台触控区与无障碍验收）。

---

## 5. 验收标准

- 同步报错时执行“复制/保存”，瞬时提示消失后**同步报错与主密码冲突恢复入口仍可见可操作**；常态同步状态仅在侧栏底部显示，底栏不重复；
- 连续多条提示不会出现旧定时器误清；切箱/锁定时清空瞬时提示；底栏不永久遮挡末行内容；
- 浅/深色模式下图标具有清晰语义/类型着色与高对比度，不再整体发灰；
- **macOS 15+ 与 iOS 18+** 正常构建运行，无缺失 SF Symbol，降低透明度、VoiceOver、大字号、窄窗、iPad 分屏与快捷键（`⌘N`/`⌘F`/`Esc`/`⌘K`/`⌘L`）及 TOTP 卡片均无回归。
