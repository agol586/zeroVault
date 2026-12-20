Status: ready-for-human

# 06 · 验证 CLI 环境继承与同名覆盖

Priority: P0

Blocked by: 无

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

沿用 `zv run` 的默认继承和 `--clean-env`，统一审批预览、变量交付与实际子进程环境。

## 验收条件

- [x] 真实运行两个测试程序，验证仅获批的保险箱变量覆盖同名继承值。精简环境只保留基础变量和获批变量，父进程不变。
- [x] 覆盖保留字段、仅限 HTTP 的条目和重复映射均拒绝。切换模式不能复用旧授权，审批和日志不含变量值。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

2026-12-20 · 开发和自动化验证完成，签名版联合验收见 17。现有环境构造逻辑已满足默认继承和同名覆盖，补齐 CLI 帮助、中英文审批提示与子进程回归。

- CLI 全量 go test -count=1 ./... 和 go vet ./... 通过。新增 TestRunEnvironmentMatchesApprovedDelivery 用 mock 授权服务与变量，真实运行 /bin/sh 和 /usr/bin/awk，验证两种环境模式、映射覆盖、未选变量及父进程不变。
- VaultCore Release 五项授权测试通过。使用 mock 凭证和审批决定，真实执行交付校验、授权匹配、审批预览及审计读写，覆盖保留目标、重复映射、仅限 HTTP 的条目、环境模式变更和明文排除。
- 工作区 Debug 的 testCLIDeliverySummaryKeepsSourceAndDestinationInOrder 与中英文本地化文件校验通过，真实运行审批展示模型，未手动操作签名版窗口。
