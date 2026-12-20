Status: ready-for-human

[本机历史与 AutoFill](../../../specs/pro-vault/spec.md)

## Comments

验证跨连接的暂停、撤权和恢复。

2026-12-20 · [ProviderTests](../../../Core/Tests/VaultCoreTests/ProviderTests.swift) 中以下 3 项回归通过。真实运行两个 ProviderStore 连接和临时 SQLite 索引，使用 mock 凭据、设备密钥封装和签名回调。历史受损时只暂停对应保险箱，旧选择不能填充、签名或注册，签名期间暂停会丢弃结果。索引写入失败时报告刷新失败，原索引可能仍可见，重试后才暂停。修复后恢复已授权索引，主动撤权保持生效。未操作 macOS 系统填充开关。

- `testUnverifiedHistorySuspendsOnlyItsProviderAndRecoversPendingRegistration`
- `testSuspendingProviderDuringSigningDiscardsTheResult`
- `testRevokingAutoFillWithDamagedHistoryPreservesPendingRegistration`
