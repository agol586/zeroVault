Status: ready-for-human

# 08 · 配对后列出项目凭证

Priority: P0

Blocked by: 无

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

从条目复制 MCP 项目声明，配对只确认可申请范围。`list_credentials` 仅返回已声明、获准且唯一的环境变量集和 SSH 密钥的名称与类型。

## 验收条件

- [x] 通过真实 stdio 验证缺失、重名、冲突、仅限 HTTP 和未声明条目均不可用。更换项目或扩大声明需重新配对。
- [x] 启动时固定继承启动环境或精简环境，默认配对提示继承风险。客户端不能按调用覆盖模式。取消配对后旧队列不得再次弹窗。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

已通过 Go 项目与 MCP 流回归、VaultCore Release 6 项、macOS Debug 3 项。真实运行签名宿主及 zv mcp stdio，项目声明仅返回 demo 和指定 SSH 密钥，声明中缺少所需变量的环境变量集被隐藏。用 mock 数据验证重复名称、仅限 HTTP、声明变更与取消配对。真实验证独立剪贴板中的声明无变量值。
