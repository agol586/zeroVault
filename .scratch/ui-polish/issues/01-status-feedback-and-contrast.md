Status: ready-for-human

# 01 · 状态反馈、配色与图标

[设计基线](../../../docs/design.md#状态反馈)

在 macOS 上分开显示持久同步状态和短时操作反馈。保留可恢复的错误入口，使用语义配色并为浮条预留滚动空间。

## 验收条件

- [x] 侧栏显示常态连接与同步状态。浮条仅显示操作反馈和需处理的异常。
- [x] 旧计时器不会清除新提示，关闭短提示不清除同步错误，锁箱清理旧状态。
- [x] 主密码冲突入口按状态判断。关闭异常浮条保留同步状态，侧栏可重新打开。列表和详情预留滚动空间。
- [ ] 在实际窗口连续保存和复制，核对冲突恢复入口、末行滚动与浮条关闭。
- [ ] 实测浅色、深色、增强对比度和降低透明度下的可读性，核对图标语义着色、WCAG AA 对比度和 macOS 15 可用性回退。

## Comments

2026-12-20 · 按当前 macOS 范围复核。核对 VaultWorkspace 的提示编号与同步状态、VaultWindow 的浮条和侧栏入口、VaultWindow+Detail 的底部留白。使用 mock 数据，testStaleToastTimerDoesNotClearNewerToast、testPausedVaultRestoresItsStatusWithoutHidingConnectionFailure 和 testFavoritePersistsAndLockClearsThePreviousVaultStatus 均已通过。自动化未测量屏幕对比度。
