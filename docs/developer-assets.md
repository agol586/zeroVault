# 开发者资产与系统填充

## SSH 与 CLI

1. 新建「SSH 私钥」时默认是「生成」，可以选软件密钥或 SEP。已有私钥就切到「导入」，粘贴或选择文件。切换来源或存储方式前，若已有私钥或证书草稿，需确认清除。公钥注释可填邮箱或名字，导入 OpenSSH 密钥时会带入原注释。换私钥时另建条目。
2. 新建 SEP 密钥默认使用 P-256。支持 P-384 的设备可在「生成算法」里选 P-384。在 Mac 上，「签名策略」可选「仅 Touch ID」或「Touch ID 或 Mac 登录密码」。后者支持合盖工作时签名。已有 SEP 密钥保留创建时的策略。若要更换，创建新密钥，先在服务器登记新公钥并验证连接。点「模拟 git push / SSH 签名」可让系统 `ssh-add -T` 向本机代理请求签名并验签。
3. 软件 SSH 密钥默认通过本箱生物识别授权。在「保险箱操作 → 本机解锁设置」可单独开启「允许用 Mac 登录密码查看或复制软件 SSH 私钥」。每次查看或复制都要重新通过系统验证，预览最长保留 20 秒。该权限只用于查看和复制。
4. 要从终端使用，在「本机 SSH 与 CLI」启动代理，使用下方的单次命令或按主机选择代理。要单独查看 ZeroVault 公钥和注释，运行 `SSH_AUTH_SOCK="窗口显示的代理路径" /usr/bin/ssh-add -L`。可点「生成 OpenSSH 选钥文件」，然后在 SSH 私钥详情复制 `IdentityFile` 和 `CertificateFile` 路径。若只希望客户端向该主机提供所配置的身份，可在对应的 `Host` 配置里加 `IdentitiesOnly yes`。应用按当前箱刷新文件，锁箱保留，切箱或停止代理时清除。
5. 代理启用后，锁箱仍能接收 SSH 请求。前台终端请求会显示调用进程与公钥指纹，选择解锁并允许本次签名。需要时按密钥配置继续系统验证。后台请求在菜单栏「SSH 待确认」里打开。待确认超过 45 秒或客户端断开时，请求结束。
6. 解锁后在 SSH 密钥详情查看该密钥的记录，或在「本机 SSH 与 CLI → 查看 SSH 签名历史」查看当前箱的全部记录。记录包含时间、本地进程、请求标识、指纹、密钥算法、授权方式和结果。证书请求另有标记。全箱最近 100 条结果在本机加密保存，锁箱和退出应用后仍可查询。升级前的会话记录没有历史文件。

授权窗口会显示可识别的发起应用、SSH 登录账号或 Git 签名用途。如果签名请求带有主机公钥，且本机 `known_hosts` 中只有一个匹配的主机名，窗口也会显示该名称。可以通过「载入 known_hosts…」选择沙盒外的文件，代理停止后清除已载入的内容。选择文件期间若锁箱或重启代理，请重新选择文件。远端主机仍请在 SSH 客户端核对。选钥文件只写公钥和证书，省略行尾注释。证书仍包含它自身的身份字段。

可以生成 Ed25519、ECDSA P-256、RSA 3072 和 ML-DSA-44 + Ed25519 软件密钥。导入支持 Ed25519 种子、未加密的 OpenSSH Ed25519、P-256 和 `ssh-mldsa44-ed25519`、P-256 PEM、PKCS#1 RSA，以及未加密的 PKCS#8 Ed25519/RSA/P-256。用户证书可附在对应的私钥条目上，公钥和证书也可单独保存。RSA 签名用 SHA-256 或 SHA-512。复合身份经 Agent 登录需要 Apple 签名的系统 SSH 客户端和服务器都支持标准标识 `ssh-mldsa44-ed25519`。

### 多个 SSH 代理共存

在「本机 SSH 与 CLI」启动代理，使用同一版本随附的 `zv`。开发版与正式版各有自己的套接字。已有 Secretive 或 1Password 的默认配置可以保留。以下命令不会写入 SSH 或 Git 配置。

```sh
zv doctor
zv ssh --vault DefaultVault --key deploy user@example.invalid
zv ssh --vault DefaultVault --key deploy -- -p 2222 user@example.invalid
zv run --vault DefaultVault --ssh-key deploy -- git fetch
```

将示例中的箱名、密钥条目标题和主机换成实际值。同一箱内的密钥标题应唯一。箱名也可由 `.zv.toml` 或 `ZV_VAULT` 指定。`zv ssh` 遵守项目的 `ssh_key` 清单，不注入环境变量集。把 SSH 选项放在 `--` 后。

- **检查环境**　`zv doctor` 只检查常用套接字路径并提示 `~/.ssh/config` 中可能冲突的指令。它不连接代理、不读取密钥，也不执行或展开 `Match` 和 `Include`。检测到路径不保证代理正在响应。
- **单次选钥**　`zv ssh` 直接调用 `/usr/bin/ssh`。带单密钥授权的 `zv run` 直接启动系统 SSH 或 Git 时，同样让客户端优先使用本次的 `SSH_AUTH_SOCK`，允许代理提供所选身份，跳过默认私钥文件和旧的复用连接。Git 子进程临时使用 `GIT_SSH_COMMAND` 和 `GIT_SSH_VARIANT`。通过脚本或其他客户端间接启动 SSH 时只注入套接字。选钥范围只约束 ZeroVault 代理，显式配置的其他 `IdentityFile` 和其他登录方式仍可能生效。
- **固定主机**　在「与其他 SSH 代理共存」复制配置。要绑定具体密钥，先生成 OpenSSH 选钥文件，再到密钥详情复制含 `IdentityFile` 的配置。将 `example.invalid` 改成主机别名，放在匹配的 `Host *` 或包含默认规则的 `Include` 之前。OpenSSH 对 `IdentityAgent` 采用第一个匹配值。

### 环境变量与项目配置

用 `zv` 时，把 `ZV_SOCKET` 设为 CLI 套接字路径，把应用里的 `zv` 所在目录加到 `PATH`。`zv --help` 可查看参数。试下面的命令前，在「工作」箱中建一个叫「开发」的环境变量集，填入 `APP_MODE=fixture`。也可以用 `ZV_VAULT` 和 `ZV_SET` 传箱名和变量集名。

```sh
zv run --vault 工作 --set 开发 -- /bin/sh -c 'test "$APP_MODE" = fixture'
```

批准前可以核对命令、参数、工作目录、箱名、变量集和变量名。获批的进程和它启动的子进程都能读到这些变量。切箱会停止代理，已启动进程的环境仍由该进程持有。

`zv run` 的选项：

| 选项 | 作用 |
|---|---|
| `--vars A,B` | 只注入变量集中的这些变量，不存在的变量名会被拒绝。省略时注入整组。 |
| `--map SRC=DST` | 把已授权的变量 `SRC` 以 `DST` 名称交给进程，可重复。 |
| `--clean-env` | 只保留 `PATH`、`HOME`、`USER`、`SHELL`、`TERM`、`LANG` 等基础环境和已授权变量。 |
| `--redact` | 由 `zv` 作为父进程运行命令，把标准输出和标准错误中的注入值及其 Base64、URL 编码形式替换为 `[REDACTED:变量名]`。退出码和信号会转发。 |

锁箱时请求会唤起 ZeroVault 前台解锁，随后总会弹出确认。确认有三档：

- **允许一次**：只放行这一次请求。
- **本次会话**：10 分钟内，同一目录和同一变量子集免再确认。锁箱即失效。
- **始终允许**：只在箱已解锁时生效，严格绑定目录、条目和变量子集，设置页可查看并撤销。命令是解释器或启动器（如 `sh`、`python`、`node`、`env`）时会给出风险提示。条目带 `production` 或 `high-risk` 标签时，禁用「始终允许」，已有规则也不再生效。

CLI 和 MCP 的「本次会话」与「始终允许」只对批准时的条目修订生效。轮换密钥或再次编辑该条目后，下次使用须重新确认。升级前保存的授权若缺少修订号，也须重新确认。

每次放行或拒绝都会写入本箱加密、有界（最近 200 条）的审计，记录时间、来源、结果、授权档位、箱和条目、变量名、`argv[0]` 与目录，不记录变量值和完整参数。审计写入失败时不放行。批准返回后，放行前会再核对箱仍已解锁、条目修订未变且规则未撤销。

宿主在编译时记录随应用交付的 `zv` 签名摘要，给出变量前再核验对端。CLI 会验证宿主和嵌套代码的签名，并核对运行中的进程和签名团队。CLI 也会复核命令文件的身份、大小、权限和修改时间，发现变化就退出。

### 项目声明、文件变量与 SSH 密钥

仓库根目录的 `.zv.toml` 只声明名称，不含任何密钥值。`zv run` 和 `zv mcp` 会从当前目录向上查找（止于 `$HOME`）。未知键或形似密钥的键会被拒绝。

```toml
vault = "团队箱"
set = "dev"
vars = ["API_TOKEN", "DB_PASSWORD"]
services = ["github"]
ssh_key = "deploy"

[map]
API_TOKEN = "TOKEN"
```

命令行选项优先于 `.zv.toml`，后者优先于 `ZV_VAULT`、`ZV_SET`。查找配置时，只有文件不存在才继续向父目录查找。遇到其他文件系统错误会直接报错。

显式传入空的 `--vars` 会报错。`vars = []` 表示项目默认选取零个普通变量。只需要文件变量时可用 `--file-var` 指定。`services = []` 和 `ssh_key = []` 分别关闭项目内的 HTTP 服务调用和按名称选取 SSH 密钥。

| 命令或选项 | 作用 |
|---|---|
| `zv vars --names-only` | 只返回可用变量名、服务名、SSH 密钥名和说明。无需批准，不返回值。 |
| `--file-var ENV=KEY` | 经内存匿名管道把 `KEY` 的值以 `/dev/fd/N` 交给子进程，并把路径写入 `ENV`。不写磁盘，管道只能读一次，进程退出即销毁。值同样参与 `--redact`。 |
| `--ssh-key NAME` | 只给叶子命令注入范围受限的 `SSH_AUTH_SOCK`，仅暴露该名称的密钥。只放行 Apple 签名的 `ssh`，签名仍走硬件密钥与锁箱唤起，私钥不出库。`.zv.toml` 声明了 `ssh_key` 时只能选其中之一。 |

普通变量映射后的名称与文件变量的目标名称不能重复。指定 SSH 密钥时，`SSH_AUTH_SOCK` 留给代理。CLI 与 MCP 会在申请授权前检查显式选择，整组注入则在取得变量后、启动命令前检查。

限钥套接字随命令的控制连接关闭。宿主同时断开该套接字已接受的 SSH 连接，并取消仍在等待的审批。普通 Agent 继续支持系统 `ssh-add` 枚举和验签。

### MCP 服务

`zv mcp` 是通过 stdio 与 Agent 通信的 MCP 服务，复用与 `zv run` 相同的本机通道、锁箱唤起、三档授权和加密审计，来源标记为 `MCP`。锁箱时，解锁窗口标明 MCP 来源。查询能力清单时还会显示项目目录和选定的变量集。请求使用 JSON-RPC 2.0，ID 为字符串或整数。格式错误的请求不会进入工具处理，下一行仍可继续。工具不提供密钥明文读取。

| 工具 | 作用 |
|---|---|
| `list_capabilities(cwd?, vault?, set?)` | 只返回可用变量名、服务名、SSH 密钥名和说明。 |
| `run_with_secrets(argv, cwd, vars?, ssh_key?, map?, file_vars?, clean_env?)` | `argv` 必须是数组，不经过 shell。含路径分隔符的相对命令按 `cwd` 查找，单独的命令名仍查找 `PATH`。始终脱敏输出，`clean_env` 默认为 true。输出约 1 MiB 截断，10 分钟超时。 |
| `http_request(service, method, path, query?, headers?, body?, cwd?)` | 由 ZeroVault 注入认证头并向固定的上游 HTTPS 地址发请求，凭证不离开保险库核心。响应已脱敏，最多 1 MiB。 |

命令确认窗口显示来源、完整参数及工作目录。HTTP 确认窗口列出服务、方法、请求路径和命中的规则。「本次会话」绑定长驻的 `zv mcp` 进程。Agent 退出、连接断开或锁箱即失效，最长 8 小时、最多 50 次。「始终允许」规则按来源区分。

```mermaid
flowchart TD
    C[执行命令] --> V{解析普通变量与文件变量}
    V -->|显式请求的范围为空| D[拒绝请求]
    V -->|范围有效| A[核对命令、目录及变量名]
    H[发送 HTTP 请求] --> R{服务、目标与规则允许}
    R -->|否| D
    R -->|是| B[核对服务、方法、路径及规则]
    A --> P{已有有效授权或用户批准}
    B --> P
    P -->|否| D
    P -->|是| F{复查会话与条目并写入审计}
    F -->|失败| D
    F -->|成功| S[按范围交付变量或代发请求]
```

#### HTTP 代理服务

服务就是一个环境变量集，集的标题是服务名，用保留变量声明上游和规则：

```
GITHUB_TOKEN=<令牌>
ZV_HTTP_BASE=https://api.github.com
ZV_HTTP_AUTH=Authorization: Bearer {GITHUB_TOKEN}
ZV_HTTP_ALLOW=GET /repos/*, POST /repos/acme/app/issues
ZV_HTTP_RATE=30
```

- `ZV_HTTP_BASE` 只能是 443 端口的 `https://主机[/前缀]`，不含用户信息、查询和片段。`ZV_HTTP_AUTH` 是 `头名: 模板`，模板用 `{变量名}` 引用同一集中的变量。`ZV_HTTP_ALLOW` 是 `方法 路径` 列表，路径末尾可用 `*` 做前缀匹配。`ZV_HTTP_RATE` 是每分钟请求数，1–600，默认 30。
- 请求必须命中允许列表。调用方不能设置 `Host`、认证头、`Cookie` 等保留头；路径含 `..`、`?`、`#` 或 `\` 时拒绝。
- 主机名解析到内网、回环、链路本地等地址时拒绝；重定向不自动跟随，指向其他主机或非 HTTPS 时拒绝并审计。响应中的 `Set-Cookie`、认证头会丢弃，凭证的明文、Base64 与 URL 编码形态替换为 `[REDACTED:名称]`。
- 授权按服务 + 命中的规则 + 上游来源绑定，三档授权与锁箱唤起同 `run_with_secrets`；审计只记录方法、路径、规则和结果，不记录认证头、查询串或请求体。
- 给条目加标签 `http-only`，它就只能经 `http_request` 使用：`zv run` 与 `run_with_secrets` 会拒绝交付明文，`list_capabilities` 也不再列出它的变量名。`ZV_HTTP_*` 配置变量从不随明文交付。
- 通信全程走已有的本机套接字，不监听任何本地端口。macOS 宿主 App 已启用沙盒的「传出网络连接」（`com.apple.security.network.client`，工程设置 `ENABLE_OUTGOING_NETWORK_CONNECTIONS`），测试会检查该设置。

已知限制：主机名在放行前解析一次，系统连接时会再解析，无法完全排除 DNS 重绑定；响应按 UTF-8 文本处理；审计在发出请求前写入，网络失败不会再写一条。

客户端配置都使用同一条命令，需要时用 `env` 指定 `ZV_VAULT`、`ZV_SET`：

```json
{ "mcpServers": { "zerovault": { "command": "zv", "args": ["mcp"] } } }
```

- Claude Desktop：写入 `claude_desktop_config.json` 的 `mcpServers`。Claude Code：`claude mcp add zerovault -- zv mcp`。
- Cursor：写入 `.cursor/mcp.json`，格式同上。
- VS Code / Copilot：写入 `.vscode/mcp.json`，顶层键为 `servers`，并加 `"type": "stdio"`。
- Codex：`~/.codex/config.toml` 中 `[mcp_servers.zerovault]`，`command = "zv"`，`args = ["mcp"]`。

### 签名历史损坏时

Mac 上打开「保险箱操作 → 本机 SSH 与 CLI → 查看 SSH 签名历史」。如果当前箱的历史密文未通过验证，Agent 会拒绝返回签名。选择「修复签名历史」并输入当前主密码，应用会将损坏的原始字节单独保存在本机箱内，并建立新的加密历史。修复后重新发起原来的 SSH 操作，每次签名仍须获批。全箱和单条密钥的历史都会提示此前存在中断。

```mermaid
flowchart TD
    A[签名历史未通过验证] --> B[暂停返回签名]
    B --> C[从条目或全箱历史确认修复范围]
    C --> D{会话、主密码和原始记录核对通过}
    D -->|否| E[保留当前记录，重新核对]
    D -->|是| F[同一事务保留原件并建立新历史]
    F -->|写入失败| B
    F -->|提交成功| G[重新发起 SSH 请求并逐次授权]
```

此入口处理的是本机历史密文的认证失败。文件读取失败或历史版本超出当前应用支持范围时，会显示读取错误。[存储与恢复规格](../specs/ssh-audit-recovery/spec.md)

## 密码与其他资产

- **密码审计**会标出短于 12 字符、重复使用，或整串由重复片段或连续序列组成的密码。未保存密码的登录条目单独标记，不参与复用统计和泄露查询。离线泄露检查按 SHA-1 的前五位找本地文件，单文件最多 4 MiB。选联网检查时，应用只把哈希前缀发给查询服务，在本机匹配后缀。[Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
- **MFA 匹配**使用服务域名和账号。安全健康度会引导你先补全缺失信息，再添加动态验证码。匹配仅表示本箱有对应记录，网站是否启用 MFA 需另行确认。
- **TOTP** 支持 Base32 或 `otpauth://totp`，可用 SHA-1、SHA-256 或 SHA-512。复制的验证码在当期结束时清理，最长保留 30 秒。
- **钱包**的收款地址在本机核对。搜索和详情共用同一修订的核验结果。核验失败时不显示或复制收款地址，锁箱后清空结果。
- **其他资产**包括 Markdown 笔记、API Token、实体密钥档案和 BIP-39 助记词。实体密钥的 PIN 与恢复码、钱包助记词需要逐次授权。[Pro 资产授权](adr/pro-asset-storage.md)

## 配置 Apple 系统能力

Debug 的 ZeroVault Dev 使用 `agol586.zerovault.dev`，Release 的 ZeroVault 使用 `agol586.zerovault`。凭据扩展在对应标识后追加 `.credentials`。配置系统填充时，给两个目标各注册一个 App ID，启用 AutoFill Credential Provider，并加入同一个 App Group 和 Keychain Group。要用 iCloud，再配宿主的同步权限。[iCloud 签名](cloud-sync.md#签名构建)

同时启用系统填充和 CloudKit 开发权限时，在本机的 `macOS/Signing/Cloud.local.xcconfig` 中保留已有 OAuth 配置，设置 `DEVELOPMENT_TEAM`，再加入 `#include "Development.xcconfig"`。团队须与 Xcode 两个目标一致。该模板按 Debug 和 Release 分别选择开发和生产推送环境，适用于 App ID 前缀等于团队 ID 的项目。

- 主应用和扩展在同一平台共用 App Group。iOS 使用 `group.<主应用 Bundle ID>`，macOS 使用[团队前缀](https://developer.apple.com/documentation/xcode/accessing-app-group-containers) `<团队 ID>.<主应用 Bundle ID>`。两个平台的共享钥匙串组为 `<团队 ID>.<主应用 Bundle ID>.autofill`。每个目标仍保留各自的默认钥匙串组。
- 只有主应用使用 `iCloud.<主应用 Bundle ID>`、CloudKit 和开发推送权限。开发签名需要为主应用、扩展分别配置描述文件。
- 构建后在 Mac 上运行 `scripts/verify-development-signing.py "<ZeroVault Dev.app 路径>" <团队 ID>`。验签脚本默认检查 `agol586.zerovault.dev`，其他标识需追加 `--bundle <主应用 Bundle ID>`。检查包括两份签名、描述文件、运行时标识及 Mac 内嵌 CLI 的签名。无签名编译无法验证权限。

使用过 `local.zerovault.offline` 开发版时，先在旧版导出加密备份，再在正式版恢复并重新启用本机解锁和系统填充。需要重新构建旧版以读取原沙盒时，可将 `ZV_APP_IDENTIFIER` 覆盖为 `local.zerovault.offline`。[备份与恢复](vault-format.md#备份与恢复)

| 构建设置 | 用途 |
| --- | --- |
| `DEVELOPMENT_TEAM`、`ZV_MAC_IDENTITY` | 开发团队和 macOS 签名身份 |
| `ZV_APP_IDENTIFIER` | 宿主 Bundle ID，扩展在其后追加 `.credentials` |
| `ZV_APP_GROUP`、`ZV_KEYCHAIN_GROUP` | App Group 和含团队前缀的 Keychain Group |
| `ZV_HOST_ENTITLEMENTS` | 只启用系统填充时，宿主和扩展均使用 `Signing/CredentialProvider.entitlements`。同时启用 CloudKit 时，宿主使用 `Signing/Host.entitlements`（macOS）或 `Signing/Host-iOS.entitlements`（iOS），并配置云容器及推送环境。 |
| `ZV_PROVIDER_ENTITLEMENTS` | `Signing/CredentialProvider.entitlements` |

先在系统设置里启用 ZeroVault 自动填充，再在解锁的箱里打开「本箱系统填充」，选择设备信封算法并输入当前保险箱主密码。给登录和 TOTP 条目填上对应的域名。系统只能看到匹配且没有冲突的条目，扩展里的秘密副本受本箱设备授权保护。通行密钥支持 ES256。在 macOS 26 或 iOS 26 及以上，扩展也能处理网站提供的 ML-DSA-65（`-49`），浏览器端支持情况见[后量子验收记录](../specs/post-quantum/tasks.md#0310-实施与验收状态)。系统验证码填充需要 macOS 15 或 iOS/iPadOS 18 及以上。[真机验收](implementation-roadmap.md#待验收)
