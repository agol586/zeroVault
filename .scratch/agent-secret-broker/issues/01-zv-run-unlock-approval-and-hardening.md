Status: ready-for-human

[当前规格](../../../specs/agent-credentials/spec.md) · [验收记录](../../agent-credentials/issues/17-release.md#comments)

# 01: `zv run` 锁箱唤起、三档授权与安全加固（P1）

**What to build:** 升级本机 CLI 授权与执行链路：当保险箱锁定且收到 `zv run` 请求时，对齐 SSH 体验唤起前台解锁与确认弹窗；提供「允许一次 / 本次会话 / 始终允许」三档授权（其中「始终允许」仅在已解锁状态生效、严格绑定 `cwd` 与变量子集，高危/生产标签禁用「始终允许」，并在访问管理中集中撤销）；`zv run` 新增 `--vars` 子集交付、`--redact` 实时输出脱敏、`--clean-env` 与 `--map`；为所有环境变量释放与拒绝事件补齐 HKDF 加密持久化审计（写入失败默认拒绝放行，密钥修订变更后默认重审）。

**Blocked by:** None (can start immediately)

- [x] 保险箱锁定状态下运行 `zv run` 能唤起前台解锁与授权确认，无需手动切回 App 解锁重跑
- [x] 三档授权完整生效：「一次」单次有效；「本次会话」按 `cwd` + 短 TTL 生效且锁箱立即失效；「始终允许」锁箱后不静默放行、严格受 `cwd` 与变量子集约束，且在访问管理确认撤销后立即生效
- [x] 带有 `production` / `high-risk` 标记的条目在弹窗中禁用「始终允许」，强制人工确认
- [x] `--vars` 仅注入声明的变量子集；`--clean-env` 隔离无关宿主环境；`--map SRC=DST` 正确重映射；`--redact` 稳定将子进程输出中的密钥明文及 Base64/URL-encoded 形态替换为 `[REDACTED:<VAR_NAME>]`
- [x] 加密审计记录完整元数据但不含任何密钥明文或敏感参数；审计写入失败时拒绝放行；条目修订变更后已授权规则要求重新审批

## Comments

2026-12-20 · 当前版本在 Access 管理授权。使用 mock 项目、凭证及设备认证，真实运行工作区、VaultCore、CLI 和子进程。测试覆盖锁箱续接、三档授权、目录和条目修订复核、高风险标签、输出脱敏及审计写入失败。见[产品审计](../../../docs/product-audit.md)。
