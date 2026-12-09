# 提案 04：面向 AI Agent 的受控秘密执行与 MCP 能力代理

## 1. 已拍板决策与核心结论

- **双模式互补（统一收口在 `zv` + `zv mcp`）**：
  1. **本地 CLI 场景（方案 A：`zv run` / MCP `run_with_secrets`）**：仅向短生命周期叶子命令注入 `--vars` 最小子集，叠加 `--redact` 输出实时脱敏、零明文 `.zv.toml`、`--clean-env`/`--map` 与 `/dev/fd/N` 内存文件管道；
  2. **外部 API 场景（轻量方案 B：MCP `http_request`）**：由 Swift `VaultCore` 直接注入认证头并发起固定上游 HTTPS 请求——**零本地监听端口、零占位 token 重放风险、密钥绝不出 Swift 核心**。
- **统一信任与授权底座**：两条路径 100% 复用 `zv` ↔ Swift `VaultCore` 的 UDS + `LOCAL_PEERTOKEN` 校验、**锁箱唤起解锁**、**三档授权（一次 / 本次会话 / 始终 + 护栏）**与 HKDF 加密审计（写入失败 fail-closed；密钥轮换后默认重审）。
- **铁律**：绝不提供返回密钥明文的接口（无 `get_secret`），绝不写明文临时文件（`docs/constitution.md` 第四原则）。

---

## 2. 现状与代码证据

| 现有机制 | 代码位置 | 可复用程度与真实缺口 |
|---|---|---|
| 本机进程核验 (`verifyPeer`) | `Core/Sources/VaultCore/DeveloperSockets.swift:252-278` | 已校验同 UID、`LOCAL_PEERTOKEN`、PID 与 `zv` cdhash；`zv mcp` 作为 `zv` 子命令可直接复用。 |
| 锁箱行为 | `Core/Sources/VaultCore/DeveloperSockets.swift:232` | 当前锁箱时 CLI 请求直接报错，未像 SSH 那样唤起前台解锁与确认。 |
| `zv run` 交付与审批 | `Core/Sources/VaultCore/DeveloperService.swift:260-274` | 审批已展示 `argv`、目录、箱/集/变量名；缺口：无持久化审计、无 `--vars` 子集、无 `--redact` 与 `.zv.toml`。 |
| 超时与并发槽位 | `VaultWorkspace.swift:217-227`、`VaultStore.swift:270-285`、`DeveloperSockets.swift:46,204-206` | SSH 待审批 45s（队列上限 4）；CLI/socket 50s（连接槽位 8）。锁箱唤起需协调超时。 |
| HKDF 加密审计 | `Core/Sources/VaultCore/DeveloperService.swift:98-108,119-127` | 现有 SSH 审计按箱 HKDF 加密，可扩展独立的有界 CLI/MCP 审计通道。 |
| App Sandbox 出站网络 | `macOS/ZeroVault.xcodeproj/project.pbxproj:377-384` | P3 `http_request` 与提案 02 Google Drive 同步共用 `com.apple.security.network.client` 出站权限（**无需 `network.server`**）。 |

---

## 3. 核心能力设计

### 3.1 锁箱唤起与三档授权（Once / Session / Always）
- **锁箱唤起**：改变 `DeveloperSockets.swift:232` 锁箱直接报错的做法；收到 `zv run`/`zv mcp` 请求时复用 SSH 前台弹窗与菜单栏队列，展示来源（CLI/MCP）、操作类型、`argv` 或目标服务/路径、`cwd` 及变量名，Touch ID / 密码一次完成解锁与放行。
- **三档授权与护栏**：
  1. **允许一次（Once）**：仅放行本次调用（默认档）。
  2. **本次会话（Session）**：
     - 对 **`zv mcp`**：绑定当前长驻 `zv mcp` 进程/UDS 连接生命周期（Agent 退出即自动失效）+ 范围与最大次数；
     - 对单次 **`zv run`**：绑定 `cwd` + 变量子集 + 短 TTL；锁箱立即失效。
  3. **始终允许（Always，带强制护栏）**：
     - **锁箱不静默放行**（仅保险箱已解锁时免弹窗，锁箱后回退为先解锁）；
     - **严格范围绑定**：`run_with_secrets` 绑定「`cwd` + 箱/条目 + 变量子集」（可选命令前缀）；`http_request` 绑定「服务 + 方法/路径白名单 + 速率/次数上限」；
     - **生产 / 高危标签强制锁死 Once**：带 `production` / `high-risk` 标记的条目禁用「始终允许」；
     - **解释器风险提示与一键撤销**：对 `node`/`python3`/`sh` 提示同解释器脚本风险；设置页集中展示所有规则并支持一键撤销。

### 3.2 `zv run` 增强（方案 A）
1. **最小子集注入（`--vars`）**：仅向单次叶子命令注入声明的变量。
2. **输出实时脱敏（`--redact`，MCP 默认强制开启）**：流式拦截子进程 `stdout`/`stderr`，将注入密钥明文及 Base64/URL-encoded 形态替换为 `[REDACTED:<VAR_NAME>]`。
3. **零明文仓库声明（`.zv.toml`）**：可提交 Git，仅声明 `vault`/`set`/`vars`/映射、允许的 `services` 与 `ssh_key` 名称，不含任何密钥值。
4. **纯元数据查询（`zv vars --names-only`）**：仅返回可用变量名、服务名、SSH 密钥名与说明。
5. **环境隔离与重映射（`--clean-env` / `--map SRC=DST`）**：清理无关宿主环境变量、按需重映射变量名避免重复存储。
6. **文件型凭据内存管道（`--file-var ENV=KEY`）**：经匿名管道注入 `/dev/fd/N`，进程退出即销毁，零磁盘落盘。
7. **受控 SSH 代理注入（`--ssh-key <name>`）**：复用 ZeroVault 现有原生 `SSH_AUTH_SOCK`（仅放行 Apple 签名 `ssh`，支持 SEP 硬件签名与锁箱唤起），只为当前叶子命令注入代理环境变量并限定暴露指定 SSH 密钥，**SSH 私钥（含硬件 Key）全程不出库**。

### 3.3 薄 MCP Server（`zv mcp`：3 个极简工具）
Go `zv` 内置 `zv mcp`（`stdio`），100% 复用 UDS 通道与授权审计，**严禁提供 `get_secret`**：

| MCP Tool | 模式 | 入参 | 密钥是否离开 Swift | 返回内容 |
|---|---|---|---|---|
| **`list_capabilities`** | 元数据 | `cwd?`、`vault?`、`set?` | 否 | 可用变量名、已配置 HTTP 服务名、SSH 密钥名与描述（零明文） |
| **`run_with_secrets`** | 方案 A + 原生 SSH | `argv: string[]`、`vars?`、`ssh_key?`、`cwd`、`map?`、`file_vars?`、`clean_env?` | 环境变量仅入短命叶子子进程；**SSH 私钥绝不出库** | 已 `--redact` 脱敏的 `{ exit_code, stdout, stderr, redacted_count }`（强制 `argv` 数组，禁 shell 拼接） |
| **`http_request`** | 轻量方案 B | `service`、`method`、`path`、`query?`、`headers?`、`body?` | **绝不离开 Swift 核心** | 经 Swift 注入认证头转发固定上游 HTTPS 后的脱敏 `{ status, headers, body }` |

- **典型场景复用**：
  - **GitHub**：调 GitHub API 走 `http_request(service="github", ...)`（Token 不出库，支持方法/路径白名单）；跑 `gh` CLI 或 HTTPS `git` 走 `run_with_secrets` + `--map`（写权限 Token 可标为高危锁死 Once）；
  - **SSH / Git over SSH**：`run_with_secrets(argv=["git", "push", ...], ssh_key="work-ed25519")` 自动接入 ZeroVault 原生 SSH Agent 与 Touch ID 签名确认，无需在 MCP 中另建 SSH 协议。
- **`http_request` 安全约束**：固定 `https://` Base URL + 认证注入模板 + 方法/路径白名单；校验上游 TLS、禁止覆盖 `Host`/认证头、拒绝跨白名单域 3xx 重定向与内网 SSRF；标记为「仅限 API 代理（HTTP Only）」的条目拒绝被 `zv run`/`run_with_secrets` 明文交付。

### 3.4 防泄密加密审计
- 记录时间戳、来源（`zv_run`/`zv_mcp_run`/`zv_mcp_http`）、结果、授权档位、箱/条目 ID、变量名或服务名 + 允许路由模板、`argv[0]`、`cwd`、状态码与脱敏次数；**严禁记录密钥明文、`Authorization` 头、完整参数值或原始 query**。
- 独立有界加密环形存储；写入失败 fail-closed；审批返回后放行前二次核对解锁状态、条目修订未变更且规则未撤销。

---

## 4. 威胁模型与诚实边界

| 威胁 | `run_with_secrets`（方案 A） | `http_request`（轻量方案 B） | 残余风险 |
|---|---|---|---|
| **明文落盘 / 误提交** | **消除**（无 `.env`，文件凭据走 `/dev/fd/N`） | **消除** | 用户手动粘贴仍不可防 |
| **密钥进 LLM 上下文** | **显著缓解**（`--redact` 脱敏输出与常见编码） | **物理阻断**（密钥不出 Swift） | 方案 A 子进程刻意拆分字符打印可绕过脱敏 |
| **Prompt Injection** | 弹窗明示 `argv`/`cwd`/变量名 + 高危强制 Once | **降级为白名单内受限调用** | 无法根除；白名单内单次恶意调用仍依赖人工把关 |
| **同解释器脚本冒充** | 审批上下文展示完整 `argv`/`cwd` + 风险提示 | 同左 | 同用户信任域下 OS 无法仅凭解释器区分脚本良恶 |

---

## 5. 分阶段实施与验收标准

1. **P1（基础闭环）**：Swift 锁箱唤起、三档授权（含 `cwd`/高危护栏与一键撤销）+ `zv run`（`--vars`/`--redact`/`--clean-env`/`--map`）+ HKDF 加密审计（fail-closed）。
2. **P2（Agent 原生体验）**：`zv vars --names-only`、`.zv.toml`、`--file-var`（`/dev/fd/N`）、`--ssh-key`（复用原生 `SSH_AUTH_SOCK`）+ `zv mcp`（`list_capabilities` + `run_with_secrets`）。
3. **P3（密钥不出库）**：Swift 受控 HTTPS 转发执行器（验证 Sandbox `network.client`）+ 「仅限 API 代理」防旁路标记 + `zv mcp` 新增 `http_request`。

**验收标准**：锁箱唤起与三档授权（含 `zv mcp` 进程退出即失活、锁箱失活、高危禁 Always、一键撤销）全部生效；`--redact` 稳定脱敏明文与 Base64；`--file-var` 零落盘；MCP 任意路径零未脱敏明文；`http_request` 拒绝非白名单/重定向/SSRF 且无本地监听端口；审计无明文且 fail-closed；密钥修订变更后要求重审。
 