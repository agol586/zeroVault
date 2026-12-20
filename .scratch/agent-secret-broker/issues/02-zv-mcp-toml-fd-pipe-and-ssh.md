Status: ready-for-human

[当前规格](../../../specs/agent-credentials/spec.md) · [验收记录](../../agent-credentials/issues/17-release.md#comments)

# 02: `zv mcp` 薄服务、`.zv.toml`、内存管道与原生 SSH 注入（P2）

按现行规格提供项目声明、名称查询、CLI 文件管道和 MCP 限钥调用。原提案的工具名及默认返回输出规则已由统一入口替代。

**Blocked by:** 01: `zv run` 锁箱唤起、三档授权与安全加固（P1）

- [x] `.zv.toml` 与 `zv vars --names-only` 仅声明/返回变量集、变量名、SSH 密钥名等元数据，任何路径不输出密钥明文
- [x] `--file-var` 通过 `/dev/fd/N` 内存管道交付文件型凭据，执行前后磁盘无明文临时文件残留
- [x] `--ssh-key` 通过限钥代理签名，子进程不能取得私钥。SSH 签名另行审批。
- [x] MCP 仅开放 `list_credentials` 和 `run`，命令默认仅返回退出状态。连接结束时撤销该连接上的授权。

## Comments

2026-12-20 · `TestFileVarUsesPipeAndLeavesNoFiles` 使用 mock 数据验证匿名管道交付。真实运行受控 SSH、Git、签名宿主和 Codex 客户端，核对工具清单、审批、中断、撤销和重连。文件管道仅供 CLI 使用。
