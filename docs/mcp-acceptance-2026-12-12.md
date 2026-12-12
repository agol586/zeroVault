# DefaultVault MCP 真机验收

**本次三个 MCP 工具的功能验收通过。** 修复版已在 DefaultVault 实测能力发现、变量注入与项目映射，以及获批的真实 HTTPS 请求。以下记录保留了首次失败及其复测条件。

2026-12-12，macOS 27.2.1（26B131）。使用本机已构建的 ZeroVault Debug 应用（ad hoc 签名）和应用内的 `Contents/Helpers/zv mcp`。客户端经 stdio 发送 JSON-RPC 请求，宿主通过 DefaultVault 的本机代理处理。MCP 服务自报版本为 0.2.0。自动化回归在工作区版本 `84faf09` 上执行。

| 检查 | 实测结果 |
| --- | --- |
| 协议和工具发现 | `initialize`、`ping`、`tools/list` 成功。服务器列出下述三个工具。 |
| `list_capabilities` | 明确指定 DefaultVault 后返回两个 Demo 环境变量集、五个变量名、六个 SSH 身份。首次查询的服务清单为空。返回内容仅含名称和元数据。 |
| `run_with_secrets` | 选取 Demo 集成测试环境的两个变量。子进程验证了显式变量映射、通过管道读取文件变量、原变量名未注入，以及默认清理父进程的测试变量。退出码为 0，标准输出精确匹配 `[REDACTED:ACCEPT_FILTER]` 加换行，脱敏计数为 1。 |
| 标准错误和退出状态 | 在仅含基础变量及合成标记的父环境中显式传 `clean_env=false`。子进程读到父进程标记，向标准错误写入 Demo 变量后以 7 退出。工具返回 `isError=true`、退出码 7 和标准错误中的脱敏标记，标准输出为空。 |
| `run_with_secrets` 的 SSH 选项 | 指定 Demo Ed25519 身份后，子进程验证 `SSH_AUTH_SOCK` 指向 Unix 套接字。本项覆盖套接字交付，远端 SSH 登录和硬件签名未实测。 |
| 项目级变量映射 | **修复后真机通过。** 在工作目录的 `.zv.toml` 中声明 `FILTER = "PROJECT_FILTER"`，调用时省略 `map`。相同的 DefaultVault 条目、项目配置和子进程检查，旧版返回 `original-name`，重建并启动修复版后返回 `mapped`，确认子进程按目标名读到了预期合成值。 |
| 项目能力过滤 | 在同一临时项目调用 `list_capabilities`，仅返回所选环境变量集中的 `FILTER`。请求未在项目中声明的 HTTP 服务时，MCP 返回明确的配置错误。 |
| HTTP 服务创建与发现 | 在 ZeroVault 原生界面向 DefaultVault 保存了一个名为 `MCP-Acceptance` 的环境变量集，含四个合成配置项。随后通过 `list_capabilities` 读回服务，核对上游为 `https://httpbin.org`，规则为 `GET /get`。条目保留在箱中供复测。 |
| `http_request` | 不存在的服务、规则外路径及解析到受限网段的上游均被拒绝。Postman Echo 解析到公网地址时，获批的请求返回 HTTP 200，查询参数、自定义头和认证头脱敏均验证通过。 |

关闭代理时，三个工具均返回连接错误。另已验证命令缺少参数和 HTTP 服务名为空时，MCP 返回工具错误。

Go CLI 全部 21 个用例通过，其中 7 个直接测试 MCP。Swift `CLIAuthorizationTests` 全部 22 个用例通过，覆盖授权期限与撤销、限钥、审计失败、HTTP 注入与脱敏、限流和拒绝路径。Swift HTTP 用例使用测试传输层。

映射修复后的 Go 套件共 22 个测试，全部通过。新增回归覆盖项目默认映射、调用参数覆盖、变量子集和仅以文件传递的变量。修复版 macOS Debug 构建与签名校验通过。重新调用合成 HTTP 服务仍收到「请求未获授权」，当时系统 DNS 仍返回上述受限地址。

换域名复测时，在 DefaultVault 编辑同一条 `MCP-Acceptance`，将上游改为 `https://postman-echo.com`。从 MCP 读回新上游及 `GET /get` 规则后，实际调用 `http_request` 返回「请求未获授权」。系统 DNS 返回 `198.18.0.251` 和 `::ffff:198.18.0.251`，同属地址策略拒绝范围。未取得上游响应。条目当前保留 Postman Echo 配置。

## 公网成功路径复测

1. 经用户授权，在 Shadowrocket 临时为 `postman-echo.com` 启用真实 DNS。系统解析返回 `162.159.142.41`。通过 `list_capabilities` 核对 DefaultVault 内的 `MCP-Acceptance` 上游与 `GET /get` 规则。
2. 通过正式的 `zv mcp` 调用 `http_request`，发送随机查询值和自定义请求头。Postman Echo 返回 HTTP 200。客户端逐项断言查询值匹配本次请求、普通头值匹配、回显的 `X-ZV-Fixture` 精确匹配 `[REDACTED:TEST_VALUE]`，以及整份 MCP 响应不含合成凭证明文。全部通过。
3. 删除临时单域配置，保存并重新打开配置核对。系统 DNS 再次返回 `198.18.0.251`。在这一网络状态下，预期行为是拒绝访问该上游。

仓库中另有可离线重跑的 `testApprovedHTTPRoundTripRedactsEchoedCredential`。它使用合成保险箱和进程内回显服务检查正确的认证头、随机标记、HTTP 状态、响应脱敏与放行审计。运行命令为 `swift test -c release --package-path Core --filter testApprovedHTTPRoundTripRedactsEchoedCredential`。
