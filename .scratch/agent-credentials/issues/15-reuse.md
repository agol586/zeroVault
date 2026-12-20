Status: ready-for-human

# 15 · 精确复用并撤销 MCP 会话授权

Priority: P1

Blocked by: [10](10-mcp-env.md)、[13](13-access.md)

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [授权复用](../../../specs/agent-credentials/spec.md#mcp-命令审批与授权复用) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

默认仅允许一次。用户明确选择本次会话允许相同命令后，在原配对和解锁会话内有限复用，Access 可单独撤销。

## 验收条件

- [x] 按规格逐项改变程序身份、参数、目录、项目声明、条目修订、变量映射、密钥或环境模式，验证不复用。脚本、解释器和高风险条目逐次确认。
- [x] 按方案建议验证最长 10 分钟、不续期、锁箱失效。拒绝跨连接和 CLI 复用。撤销时取消在途请求，Activity 可追溯初始授权。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

签名版真实运行相同的 /usr/bin/true 两次并从 Access 使用的接口单独撤销，核对复用编号、撤销后再次请求失败。Core Release 的 9 项命令与 4 项通道测试通过，逐项变化目录、项目、映射、参数字节、文件身份、连接、修订、密钥与环境，mock 时钟验证第 599 秒复用、第 600 秒失效，拒收撤销后的结果。使用 mock 凭证和审批。首版仅符合条件的系统二进制程序允许复用。
