Status: wontfix

[当前规格](../../../specs/agent-credentials/spec.md) · [验收记录](../../agent-credentials/issues/17-release.md#comments)

# 03: `zv mcp` 轻量化 `http_request` 代理（密钥不出 Swift 核心，P3）

**原提案（已取消）** 在 Swift 核心实现受控 HTTPS 转发执行器，并在 `zv mcp` 中暴露第三个工具 `http_request`：由 Swift 直接注入认证头并发起固定上游 HTTPS 请求（全程走既有 UDS 通道，零本地监听端口、零占位 token 重放风险），校验上游 TLS、方法/路径白名单、防 `Host`/认证头覆盖、拒绝跨白名单域 3xx 重定向与内网 SSRF，并对响应做脱敏与大小限制；同时为条目增加「仅限 API 代理（HTTP Only）」保护标记，阻止旧版 `zv run` 与 `run_with_secrets` 旁路明文交付。

**Blocked by:** 02: `zv mcp` 薄服务、`.zv.toml`、内存管道与原生 SSH 注入（P2）

- `zv mcp` 的 `http_request` 可端到端完成 GitHub 等外部 REST API 调用，长期 Token 全程不离开 Swift 核心，且无任何本地 TCP 监听端口
- 指向非白名单方法/路径、恶意 `Host`/认证头覆盖、跨白名单域 3xx 重定向或内网地址的请求均被拒绝
- 标记为「仅限 API 代理」的条目被 `zv run` 与 `run_with_secrets` 拒绝明文交付
- 复用锁箱唤起、三档授权（按服务 + 方法/路径白名单 + 速率/次数约束）与防泄密加密审计（不记录原始 Authorization 头与 query），并在目标发行签名构建上验证 Sandbox `network.client` 权限

## Comments

2026-12-20 · 用户确认不做 HTTP 请求代理与审批。受限条目仍禁止普通凭证交付。工具清单及旧入口拒绝测试见[产品审计](../../../docs/product-audit.md)。
