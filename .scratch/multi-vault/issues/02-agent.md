Status: ready-for-human

# 02 · 零解锁启动本机代理

Priority: P0

Blocked by: 无

[任务索引](../map.md) · [产品方案](../../../specs/multi-vault/spec.md) · [架构提案](../../../docs/adr/multi-vault-sessions.md) · [界面方案](../../../docs/design.md#全局服务与锁定页)

## 交付目标

没有选中箱时也能启停代理、诊断连接和复制 SSH、CLI、MCP 接入配置。

## 验收条件

- [x] 无箱、全锁、断网时均能启动和诊断监听。普通 SSH 枚举为空，CLI 与 MCP 不返回凭证清单。
- [x] 覆盖端点占用与重试。未确认接入前不启动，开启随应用启动后可冷启动，手动停止后切箱或唤醒不会重启。
- [x] 停用关闭旧连接、临时选钥文件与待处理请求，已解锁箱仍可编辑，重新启动不恢复旧授权。

## Comments

2026-12-21 · 本机代理只依赖保险箱目录服务。首次启动默认关闭，设置中可选择随应用启动。未解锁时可查看状态、重试和复制 SSH、CLI、MCP 配置。停止代理清理待处理请求、临时文件、会话授权和 MCP 配对，保留编辑会话和启动偏好。

- Core 的 CLIAuthorizationTests.testStoppingDeveloperAccessRetiresTransientGrantsAndPairs 通过。使用 mock 凭证和审批，实际执行会话授权、配对、撤销和重新审批。
- macOS 使用临时目录、独立启动偏好和 mock 保险箱，真实运行 Unix 套接字、OpenSSH、SwiftUI 与授权服务。唤醒使用 mock 通知，CLI 与 MCP 使用服务接口。未切换系统网络或连接个人保险箱，签名版实机联调见 [20](20-signed-mac.md)。
- macOS 全量测试 252 项通过，覆盖启动偏好、无箱枚举与清单拒绝、端点占用与重试、单箱锁定、全锁、切箱、唤醒、停止取消解锁及重启后拒绝旧连接。中英文资源通过 plutil 检查。
- 追加全锁旧公钥签名回归后，重编译运行代理相关 12 项测试全部通过。使用真实 ssh-add -L 检查空枚举，ssh-add -T 验证全锁后旧公钥签名失败且不产生解锁提示。
