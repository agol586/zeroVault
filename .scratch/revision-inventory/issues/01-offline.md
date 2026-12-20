Status: ready-for-human

[离线历史完整性](../../../specs/pro-vault/spec.md)

## Comments

同一事务写入整批修订和加密清单，覆盖离线删除、缺失、替换、中断和重试。

2026-12-20 · [VaultStoreTests](../../../Core/Tests/VaultCoreTests/VaultStoreTests.swift) 中以下 5 项回归通过。真实运行本机 SQLite 事务、加密清单和备份合并，使用临时 mock 保险箱与条目。删除或修改后，损坏或移除最新修订均不会暴露旧值。缺失、损坏或替换清单时拒绝写入，恢复后可读。用 mock 错误中断修订和清单写入，核对回滚、取消和重试。

- `testDamagedOrMissingTipCannotExposeAnEarlierCredential`
- `testOfflineInventoryRejectsLossDamageAndSubstitutionUntilRestored`
- `testMergeWriteFailurePreservesTargetAndAllowsRetry`
- `testCancelledMergePreservesTargetPreviewAndCanRetry`
- `testCancellationAfterFirstMergeWriteRollsBackSQLiteAndRetries`
