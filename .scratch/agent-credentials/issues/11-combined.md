Status: ready-for-human

# 11 · 组合使用多个环境变量集和 SSH 密钥

Priority: P0

Blocked by: [10](10-mcp-env.md)

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

一次申请中核对所有变量映射及可选的 SSH 密钥指纹，全部准备成功后才启动命令。

## 验收条件

- [x] 分别演示多个环境变量集、一个环境变量集加密钥。重复选择、名称碰撞、选钥失败或条目变更时整体拒绝并释放资源。
- [x] 真实核对限钥代理仅暴露指定身份，签名仍须独立批准。取消执行后关闭代理并记录实际进度。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

签名版 stdio 实际执行多组变量的 sh 与同时使用环境变量和限钥代理的 Git，核对 socket 存在且未交付其他变量。Core 使用临时 Ed25519 和 mock 宿主复核所有修订，Go 拒绝重名、重复与无效选择。限钥身份和独立签名另由 05 与 scopedAgentReply 测试覆盖。
