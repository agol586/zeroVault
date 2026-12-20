Status: ready-for-human

[本机重建与旧授权](../../../specs/pro-vault/spec.md)

## Comments

验证备份和云端重建不会继承旧授权，待导入凭据保留至入库。

2026-12-20 · [ProviderTests](../../../Core/Tests/VaultCoreTests/ProviderTests.swift) 中以下 2 项回归通过。真实运行本机备份恢复和云端导入逻辑，使用 mock 保险箱、云端数据及设备密钥封装。同源重建使旧会话和授权失效，旧选择无法触发认证。重新解锁后导入待处理的通行密钥，入库后清空待导入记录。不同箱密钥复用原 ID 时拒绝重建，独立副本不改变原授权及待导入记录。未连接真实云端账号。

- `testRebuildingVaultRetiresLocalAccessAndPreservesPendingPasskey`
- `testRestoreWithDifferentVaultKeyCannotRemoveProviderJournal`
