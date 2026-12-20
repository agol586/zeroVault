Status: ready-for-human

# 09 · 用 MCP `run` 选钥执行 SSH 和 Git

Priority: P0

Blocked by: [08](08-catalog.md)

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

以仅选 SSH 密钥的 `run` 替换 `run_ssh`，同步更新宿主和内嵌 CLI。目标工具清单仅含 `list_credentials` 和 `run`。

## 验收条件

- [x] 真实运行 stdio、Git 与限钥代理，确认完整参数及独立签名审批。默认仅返回退出状态，继承的代理配置不能绕过选钥。
- [x] 旧工具和 HTTP 代发请求在入口拒绝，协议不匹配不执行。保留仅限 HTTP 条目的交付限制，不影响同步等网络功能。更新工具发现和签名联调。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

已切换本机协议 v7，工具仅 list_credentials 和 run。Go 全量竞态与 vet 通过，真实运行 git --version、MCP stdio、签名宿主、限钥代理和 OpenSSH。使用 mock 保险箱、审批和设备认证，验证工具发现、旧入口拒绝、取消重试、配对和锁箱重启。签名构建首次联调发现脚本将 zv vars 文本当作 JSON，改用 --json 后重跑 restart 与 panels 均通过。
