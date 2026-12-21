Status: ready-for-human

# 12 · CLI 项目固定保险箱

Priority: P1

Blocked by: [10 · 从锁态请求定位并解锁目标箱](10-request.md)

[任务索引](../map.md) · [产品方案](../../../specs/multi-vault/spec.md) · [架构提案](../../../docs/adr/multi-vault-sessions.md) · [界面方案](../../../docs/design.md#全局服务与锁定页)

## 交付目标

CLI 先验证项目选箱与限钥交付，MCP 复用同一范围检查。两个终端可并行使用不同箱的同名 mock 凭证。

## 验收条件

- [x] 两个项目使用同名条目，验证项目、调用方和 UUID 绑定。参数不突破声明，缺失目标、跨箱混选、同名替换或旧修订不得沿用授权。
- [x] 用 mock 数据核对默认继承、同名覆盖和 --clean-env。受限变量、保留字段冲突及无效映射必须拒绝。
- [x] 选钥只给本次限钥代理，失败不回退普通代理。未选钥的命令不因环境继承自动取得签名权限。锁定 A 后 B 继续运行。

## Comments

2026-12-21 · 自动化验收通过。CLI 与 MCP 共用项目保险箱范围检查。CLI 校验项目声明的变量集、变量、文件来源和密钥，GitHub 专用范围也限制命令行覆盖。审批可展开 UUID。变量和限钥代理由同一次请求交付，绑定同一会话、调用方、目录及两项修订。选钥失败时拒绝启动。未选钥时即使继承普通代理地址，签名仍需独立授权。

- CLI 的 go test -count=1 ./...、go vet ./... 和 go test -race ./... 通过。两个临时项目并行启动真实 shell 子进程，使用 mock 授权服务和同名 mock 变量，核对继承、同名覆盖和 --clean-env。
- Core Release 的 CLIAuthorizationTests 与 MCPCommandTests 共 120 项通过。真实运行本机存储与会话校验，使用 mock 保险箱、调用方和审批，验证跨箱混选拒绝、修订失效及锁 A 后 B 的限钥范围继续有效。签名客户端与系统交互留给 [20](20-signed-mac.md)。
