Status: ready-for-human

# 17 · 完成 macOS 签名版联合验收

Priority: P0

Blocked by: [04](04-vault.md)、[05](05-ssh.md)、[12](12-recovery.md)、[14](14-activity.md)、[15](15-reuse.md)、[16](16-output.md)

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

从保存项目凭证到实际调用、撤销和历史追溯，在同一签名构建走通并更新使用指南。

## 验收条件

- [x] 使用 mock 凭证，真实运行 macOS 应用、OpenSSH、Git、CLI 和一个 MCP 客户端。记录硬件认证真实执行与 mock 的边界及未验证项。
- [ ] 验证组合调用切换输出模式须重新审批，撤销期间无迟到输出，Access 与 Activity 往返定位一致。核对重启、休眠、锁箱和切箱恢复。
- [ ] 核对工具清单、两种环境模式、项目配置示例和 CLI 与 MCP 的授权差异。记录自动化回归结果和人工验收结论。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

2026-12-20 · 签名开发版自动化通过，待人工验收。使用临时项目、mock 保险箱、凭证、审批、模型及设备认证，不接触用户保险箱。实际执行以下检查。

- `python3 -B scripts/test-signed-access.py` 使用 Apple Development 签名的 Mac 宿主和内嵌 CLI，运行 OpenSSH、Git、sh、awk 和 MCP stdio。验证名称清单、两种启动环境、同名覆盖、组合选钥、相同参数从仅状态切换到单次脱敏输出须重新审批、撤销期间无迟到结果、单独撤销会话授权、锁箱、重启及审计编号延续。
- 加 `--codex` 后使用独立临时配置启动真实 Codex app-server，验证工具发现、配对和选钥超时、同一对话重连、原生审批窗口及 Activity 关联。本机 mock 模型的 5 次客户端审批中断 2 次，核对 3 次可见结果。
- `python3 -B scripts/test-signed-runner.py` 验证独立执行进程身份和中断清理。OpenSSH 登录、Git 拉取与签名验签另由 05 的受控 sshd 实测。
- VaultCore Release 全量 375 项，372 通过，3 项真实硬件测试跳过。随后新增授权范围逐项变化测试，命令及通道定向复测 13 项全过。macOS 237 项全过。CLI 的 `go test -race -count=1 ./...` 和 `go vet ./...` 通过。产品审计链接及 Git 空白检查通过。
- Access 与 Activity 的定位、窄窗口和恢复行为由 Workspace 测试覆盖，切箱和休眠后计时由真实状态逻辑及 mock 时序覆盖。保留两项人工验收，需真机合盖唤醒、Touch ID 与 Secure Enclave，核对中英文窄窗口、键盘焦点、Access 与 Activity 往返位置以及实际切箱时的审批状态。尚无人工签收结论。

### 2026-12-20 · 并行审查后复验

已修复修订复核期间的取消、组合授权撤销后的签名回传、到期后时钟回拨、交付缓冲区清理、保留变量声明及审批与活动展示问题。授权详情的完整参数预览仅保留在当前会话。测试索引见[产品审计](../../../docs/product-audit.md)。

- Core Release 共 379 项，376 项通过，3 项需真实硬件认证，已跳过。实际运行受控 OpenSSH 与 Git。macOS 共 237 项通过，长标题调整后另复测窗口布局和快捷键。
- Go 全量竞态、静态检查、签名执行进程清理、签名宿主 stdio 和隔离配置的 Codex 客户端联调通过。使用 mock 凭证、模型、设备认证与审批，实际运行签名程序、子进程和套接字。保留原人工验收项。
