# 开发者资产与系统填充

## SSH 与 CLI

### 添加 SSH 密钥

新建「SSH 私钥」，选择「生成」或「导入」。已有私钥可粘贴或选文件。文件限 256 KiB 的 UTF-8 文本。覆盖未保存内容前会请你确认，取消或校验失败会保留草稿。导入 OpenSSH 密钥时会带入公钥注释。编辑注释不会改写原始 OpenSSH 私钥文件中的注释。

| 密钥 | 签名验证 |
| --- | --- |
| 软件密钥 | 先为本箱启用生物识别，签名需要 Touch ID |
| Secure Enclave（SEP） | 默认 P-256，支持时可选 P-384。Mac 上可选「仅 Touch ID」或「Touch ID 或 Mac 登录密码」，后者支持合盖签名 |

更换私钥或 SEP 签名策略时，新建条目并在服务器登记新公钥，验证连接后再停用旧密钥。查看或复制软件私钥每次都要验证，预览最长 20 秒。「保险箱操作 → 本机解锁设置」可允许用 Mac 登录密码查看或复制，签名策略保持不变。

可以生成 Ed25519、ECDSA P-256、RSA 3072 和 ML-DSA-44 + Ed25519 软件密钥。导入支持 Ed25519 种子、未加密的 OpenSSH Ed25519、P-256 和 `ssh-mldsa44-ed25519`、P-256 PEM、PKCS#1 RSA，以及未加密的 PKCS#8 Ed25519/RSA/P-256。用户证书可附在对应的私钥条目上，公钥和证书也可单独保存。RSA 签名用 SHA-256 或 SHA-512。复合身份经 Agent 登录需要 Apple 签名的系统 SSH 客户端和服务器都支持标准标识 `ssh-mldsa44-ed25519`。

### 使用与审批 SSH

1. 在「访问管理 → 接入设置」启动代理。打开 SSH 密钥详情，点「验证本机 SSH 签名」用系统 `ssh-add -T` 请求签名并验签。终端连接见[多个 SSH 代理共存](#多个-ssh-代理共存)。
2. 在审批卡核对调用进程、指纹和用途（SSH 登录、Git 签名、其他 SSHSIG 签名或未知）。证书请求另有标记。锁箱时先解锁。后台浮窗只显示数量和最短剩余时间，隐藏浮窗不会拒绝请求。点浮窗或菜单栏「待审批」打开单条请求或列表。客户端断开或满 45 秒后请求结束，重新打开窗口不会延时。
3. Touch ID 不可用时，开盖或连接已配对的 Touch ID 键盘，等待自动检测或点「重新检测 Touch ID」。恢复后仍需批准。若从审批窗口进入设置启用生物识别，或验证被中断，请重新运行命令。
4. 在密钥详情点「查看条目活动」，或在「活动记录」按 SSH 筛选全箱。请求编号前 8 位对应[活动记录](#活动记录)，后半段是请求摘要。相同内容重试时摘要相同，每次单独审批。

**主机核对**　请求带有主机公钥且本机 `known_hosts` 只有一个匹配名称时，审批卡会显示该名称。在「接入设置 → SSH」的「已知主机」一行点「载入文件…」，选择沙盒外的 known_hosts 文件，选择期间若锁箱或重启代理，请重新选择。停止代理会清除载入内容。仍需在 SSH 客户端核对远端主机。

**公钥和证书**　在「接入设置 → SSH」复制 `SSH_AUTH_SOCK` 的完整路径。解锁后运行 `SSH_AUTH_SOCK="复制的代理路径" /usr/bin/ssh-add -L` 查看公钥和注释。OpenSSH 密钥选择文件省略行尾注释，证书保留自身身份字段。锁箱保留文件，切箱或停止代理时清除。

**密钥没有列出**　在「接入设置 → SSH」检查提示。无法解析的密钥或证书只影响所在条目。相同公钥或相同证书对应多个条目时，代理不会替你选择。先核对指纹、证书和版本冲突。解决后列表自动刷新，再运行原命令。仅修改标题无法消除重复公钥。

### 访问管理

解锁后按 ⌘2 打开「访问管理」。待审批请求排在最前，点选请求可核对范围。锁箱时仍可从浮窗或菜单栏处理 SSH 请求。

- **查权限**　在环境变量条目点「查看条目权限」，或从活动详情点「查看关联授权」或「查看对应连接」。只有有效的授权和连接才显示入口。返回时保留原选择。SSH 签名逐次验证。
- **自动到期**　CLI 会话授权最长 10 分钟，MCP 配对最长 30 分钟。即使长期授权读取失败，也会先清理已到期的授权和连接。回拨时间不会恢复这些权限。MCP 配对到期会取消传输，丢弃迟到的响应。在活动记录按「已到期」筛选，CLI 记录可通过「最初的授权请求」追溯。记录时间是应用检测到到期的时间。
- **单独撤销**　核对目录、变量或服务规则。同项目有多个 MCP 客户端时，在授权卡和确认框核对进程、连接编号和回传范围。撤销读取授权保留配对，撤销连接会终止它的所有授权。[取消与重试](#mcp-服务)
- **批量操作**　「全部撤销」清除当前箱的长期授权、会话授权和 MCP 连接，取消本箱待配对申请。即使只有配对连接也能操作。「暂停所有保险箱的 MCP 接入」会断开所有箱的连接并取消待配对申请。恢复接入或重启应用后需重新配对。已发送的请求和已交付的凭证无法收回。
- **撤销失败**　长期授权删除失败时仍可能生效。打开失败记录，点「查看关联授权」核对单条规则。长期授权不可读时，仍可查看和撤销已核实的会话授权。若要清除不可读的规则，在「访问管理」总览确认「全部撤销」，这也会结束本箱的会话授权和 MCP 连接。已经结束的会话和连接不会恢复。
- **审计写入失败**　已撤销的权限不会恢复。暂停 MCP 时所有连接仍会断开，各箱分别记录结果。

### 活动记录

解锁后按 ⌘3 打开「活动记录」，按来源和结果筛选。点「查看关联活动」追溯授权或 MCP 连接。条目活动包含单条授权撤销和 CLI 会话到期。批量撤销在全箱活动中查看。按 ⌘1 回到保险箱。CLI 和 MCP 的待审批列表、解锁窗口和审批窗口显示同一条记录编号的前 8 位，点开活动详情可核对完整编号。每台设备按箱保留最近 100 条 SSH 签名记录，CLI 与 MCP 共用最近 200 条记录。达到上限时，筛选栏显示对应的保留范围。

用 ↑ / ↓ 选行，⌘Return 查看关联授权。若只有连接，打开对应连接。撤销失败且无法定位单条授权时，⌘Return 打开「查看当前权限」。按 ⌘[ 返回原记录，⌘R 刷新。

在单条关联授权页按 ⌥⌘R 打开撤销确认框，Esc 取消。此快捷键不适用于全部撤销。

从限钥代理的选钥或签名记录按 ⇧⌘Return 查看同一次选钥的签名申请，包括拒绝和中断。仅在保留的历史中有相关记录时显示入口。查看 MCP 连接的关联活动时，选钥归入 MCP，后续签名归入 SSH。

| 要核对什么 | 在详情中查看 |
| --- | --- |
| 申请是否获批 | 解锁时点「拒绝」也会记录决定时间。超时或策略拦截等没有审批决定的请求显示「未记录」。批准后仍可能因验证中断、条目变更或连接撤销而失败。 |
| 谁复用了授权 | 「最初的授权请求」显示编号、申请和批准时间。原记录移出历史后仅保留编号，有效权限仍可撤销。MCP 按连接编号追溯配对，进程号可能重复。配对未通过时无连接编号。 |
| 为什么没放行 | 撤销或暂停取消的待审批请求归入「取消或中断」。「失败」包括验证失败和审批队列已满。队列满时未作审批决定，请先处理待审批请求再重试。「已拒绝」还包括限流和仅限 HTTP 代理。 |
| 能否重试 | 「未向客户端返回响应」表示已收到 HTTP 响应，客户端没有拿到结果。HTTP 超时也可能已执行，重试前先核对远端状态。解锁或审批时退出会留下「结果未知」，重启不会重试。 |
| 交付了什么 | 「选择 SSH 密钥」记录公钥指纹，签名单独审批。用途来自客户端请求，签名成功无法证明远端操作成功。CLI 放行也无法证明命令执行成功。HTTP 记录项目目录、服务地址、回传范围和已知状态码，省略请求正文与响应内容。 |
| 查询了哪些信息 | `zv vars` 显示「查看可用名称」，`list_capabilities` 显示「查看可用服务和密钥」。两者都不创建可复用授权，历史不保存返回的名称列表。 |

部分来源读取失败时，其他记录仍可查。点「重试」重新读取。若无法读取 zv 授权记录，请到访问管理核对当前权限。另见[活动记录修复](#本机活动记录损坏时)。

### 多个 SSH 代理共存

在「访问管理 → 接入设置」启动代理，使用同一版本随附的 `zv`。开发版与正式版各有自己的套接字。已有 Secretive、1Password 或 Bitwarden 的默认配置可以保留。以下命令不会写入 SSH 或 Git 配置。

```sh
zv doctor
zv ssh user@example.invalid
zv ssh --vault DefaultVault --key deploy user@example.invalid
zv ssh --vault DefaultVault --key deploy -- -p 2222 user@example.invalid
zv run --vault DefaultVault --ssh-key deploy -- git fetch
```

将示例中的箱名、密钥条目标题和主机换成实际值。同一箱内的密钥标题应唯一。箱名也可由 `.zv.toml` 或 `ZV_VAULT` 指定。`zv ssh` 遵守项目的 `ssh_key` 清单，不注入环境变量集。项目只声明一把密钥时可省略 `--key`，未声明或有多把时请显式指定。把 SSH 选项放在 `--` 后。

- **检查环境**　`zv doctor` 核对 `SSH_AUTH_SOCK` 与已知套接字是否指向同一文件，支持符号链接。ZeroVault 的 `ZV_SOCKET` 应指向 `cli.sock`，SSH 代理使用 `agent.sock`。可识别 Secretive、1Password、Bitwarden 的常见路径与 macOS launchd 系统代理路径。保留其他默认代理时可直接用 `zv ssh`。
- **检查项目和签名**　`zv doctor` 显示脱敏的 `.zv.toml` 和 `[github]` 摘要，通过 `git config --get` 检查签名格式、内联公钥或密钥路径、系统签名程序和验签文件。遇到前置 `Host *` 的代理设置可能覆盖 GitHub 主机段时，会提示调整顺序。
- **判断冲突**　按提示行号检查 `~/.ssh/config`。除 `IdentityAgent` 和 `IdentitiesOnly` 外，`ControlPath` 可能复用现有连接，`IdentityFile` 可能指定额外身份。诊断不打印路径值、不连接代理、不读取密钥，也不展开 `Match` 或 `Include`。匹配路径不能证明代理身份或可用性。
- **单次选钥**　`zv ssh` 直接调用 `/usr/bin/ssh`。带单密钥授权的 `zv run` 直接启动系统 SSH 或 Git 时，同样让客户端优先使用本次的 `SSH_AUTH_SOCK`，允许代理提供所选身份，跳过默认私钥文件和旧的复用连接。Git 子进程临时使用 `GIT_SSH_COMMAND` 和 `GIT_SSH_VARIANT`。通过 `zv run` 启动脚本再调用 SSH 时只注入套接字。选钥范围只约束 ZeroVault 代理，显式配置的其他 `IdentityFile` 和其他登录方式仍可能生效。
- **固定主机**　在「与其他 SSH 代理一起使用」复制配置。要绑定具体密钥，先生成 OpenSSH 密钥选择文件，再到密钥详情复制 `IdentityFile` 和配套的 `CertificateFile` 路径。只提供已配置的身份时，设置 `IdentitiesOnly yes`。将 `example.invalid` 改成主机别名，放在匹配的 `Host *` 或包含默认规则的 `Include` 之前。OpenSSH 对 `IdentityAgent` 采用第一个匹配值。

### GitHub 多账号与 Git 提交签名

打开 SSH 密钥详情的「GitHub SSH 与 Git 提交签名」。登录仓库和签名提交可分别配置。若两者使用同一公钥，在 [GitHub 的 SSH and GPG keys 设置](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/adding-a-new-ssh-key-to-your-github-account)分别登记为 Authentication Key 和 Signing Key。

**按主机选登录密钥**　点「导出公钥（.pub）…」，例如保存为 `~/.ssh/github-work.pub`。导出文件只含公钥，切箱或停止代理后仍保留。代理自动生成的选钥文件会被清理，长期配置请使用导出文件。换钥后也要更新公钥文件和远端登记。

填入别名 `github.com-work`，点「复制 GitHub SSH 配置」，把内容放在 `~/.ssh/config` 的 `Host *` 之前。核对 `IdentityFile` 指向刚导出的文件，`IdentityAgent` 使用接入设置中的实际路径。个人账号另配别名和公钥。在仓库远程地址中使用相应别名，例如 `git@github.com-work:mock-org/mock-repo.git`。

```sshconfig
Host github.com-work
    HostName github.com
    User git
    IdentityAgent "/mock/agent.sock"
    IdentityFile "~/.ssh/github-work.pub"
    IdentitiesOnly yes
```

**按仓库选签名密钥**　单账号可点「复制 Git 签名配置（全局）」，核对后在终端运行。多账号点「复制多账号 Git 签名配置（includeIf）」，按文件名分开粘贴。以下示例只让 `~/work/` 下的仓库使用工作身份。将邮箱和 mock 公钥替换为自己的信息。

```gitconfig
# ~/.gitconfig
[includeIf "gitdir:~/work/"]
    path = ~/.gitconfig-work

# ~/.gitconfig-work
[user]
    email = work@example.invalid
    signingkey = key::ssh-ed25519 MOCK_PUBLIC_KEY
[gpg]
    format = ssh
[gpg "ssh"]
    program = /usr/bin/ssh-keygen
[commit]
    gpgsign = true
```

[Git 的 `key::` 写法](https://git-scm.com/docs/git-config)直接指定公钥，签名无需读取 `.pub`。OpenSSH 的 `IdentityFile` 仍需文件路径。签名时让 Git 进程的 `SSH_AUTH_SOCK` 指向 ZeroVault，或通过 `zv run --ssh-key github-work -- git …` 单次选钥。SSH 配置中的 `IdentityAgent` 只影响 SSH 连接。代理核验 Apple 签名的 `/usr/bin/ssh-keygen`（`com.apple.ssh-keygen`），请保留上面的程序路径，避免调用 Homebrew OpenSSH。审批时核对密钥标题、指纹和「Git 签名」用途。

**本地验签**　点「复制 allowed_signers 行」，核对邮箱、用途和公钥后追加到 `~/.config/git/allowed_signers`。若显示占位邮箱，先替换。只添加你信任的签名者。示例行是 `work@example.invalid namespaces="git" ssh-ed25519 MOCK_PUBLIC_KEY`。

```sh
git config --global gpg.ssh.allowedSignersFile "$HOME/.config/git/allowed_signers"
git log -1 --show-signature
git verify-commit HEAD
```

**Homebrew Git**　MCP 的 `run_ssh` 允许 `/usr/bin/ssh`、`/usr/bin/git`、`/opt/homebrew/bin/git` 和 `/usr/local/bin/git`，以及后两个前缀下的 `Cellar/git/<版本>/bin/git`（版本只能占一层目录）。解析符号链接后检查路径，拒绝其他用户可任意写入的文件。限钥模式下，直接启动 Git 的 `zv run`、MCP 和下文的 `zv gh` 通过 `GIT_CONFIG_COUNT` 追加 `gpg.ssh.program=/usr/bin/ssh-keygen`，保留已继承的配置项，退出后不改本地 Git 配置。

### 环境变量与项目配置

打开「访问管理 → 接入设置 → CLI」，复制「添加到 PATH 的目录」并加入 `PATH`。`zv` 默认连接同一版本的 CLI 套接字，只有自定义路径才需设置 `ZV_SOCKET`。用 `zv doctor` 检查版本标识和套接字，用 `zv --help` 查看参数。

箱名和变量集按命令行、`.zv.toml`、环境变量（`ZV_VAULT`、`ZV_SET`）的顺序读取。省略选项才会使用默认值，显式传入空名称会停止请求。在「工作」箱的「开发」变量集中填入 `APP_MODE=fixture`，再试以下命令。

```sh
zv run --vault 工作 --set 开发 -- /bin/sh -c 'test "$APP_MODE" = fixture'
```

命令行只填写变量名。命令可能留在终端历史或 Agent 对话中。审批时核对命令、参数、目录、箱名和变量范围。参数中的方向控制符会显示为 `\u202E` 等转义文本，子进程仍收到原值。遇到不认识的参数请拒绝。

箱名、变量集和 SSH 密钥名称须为非空单行文本，最多 256 个 UTF-8 字节。名称含控制或格式字符、参数含无效 UTF-8 时，CLI 在发起审批前停止。同类条目重名时，`zv vars` 和 MCP 会隐藏该名称。请在保险箱中改名后重试。

| 选项 | 作用 |
|---|---|
| `--vars A,B` | 只注入指定的普通变量，缺项时拒绝。省略时采用项目的 `vars`，未配置时默认整组。使用 `--file-var` 时默认不注入普通变量。 |
| `--map SRC=DST` | 把已授权的变量 `SRC` 以 `DST` 名称交给进程，可重复。 |
| `--clean-env` | 只保留 `PATH`、`HOME`、`USER`、`SHELL`、`TERM`、`LANG` 等基础环境和已授权变量。 |
| `--redact` | 将标准输出和错误中的已知凭证、Base64、常用 URL 编码和 JSON 转义形式替换为 `[REDACTED:变量名]`，转发退出码与信号。 |

**只向可信命令授权。** 默认输出可能经 Agent 发往模型服务商。脱敏无法阻止子进程写文件、联网或自行变换编码。

锁箱时先解锁，再确认请求。

- **允许一次**　仅限当前申请。并发请求分别确认。
- **本次会话**　最多 10 分钟，锁箱或重新解锁即失效。
- **始终允许**　仅在已解锁时生效。带 `production` 或 `high-risk` 标签的条目不可选。

**其他命令也能复用**同一工作目录、条目修订、变量交付方式、输出模式和 SSH 选钥范围的授权，包括解释器启动的脚本。复用不限定 Agent 对话。「首次申请授权的命令」仅说明来源。需要逐次核对时，先在访问管理中撤销已有授权，再选「允许一次」。

如果 CLI 请求触发了解锁，已有匹配授权时仍须确认本次请求。此时只显示「拒绝」和「允许一次」，两者都保留原授权。

工作目录同时核对路径原始字节和目录标识。标识由签名 CLI 根据设备号、文件编号、代次和创建时间计算。同一路径换成新目录或符号链接改指其他目录，必须重新审批。编辑原目录内的文件不会改变目录标识。

宿主交付前复核签名、会话、修订和授权。审计写入失败时不放行，也不新增可复用权限。[活动记录](#活动记录)保留命令路径、经变量集校验的来源和目标名称、管道及环境选项。无效变量列表、完整参数和变量值不会写入历史。

`zv run`、`zv ssh`、`zv gh` 和 `zv vars` 收到结果后复核工作目录和项目声明。配置变化会停止启动或隐藏清单，只改注释不影响流程。启动前还会复核命令文件的身份、大小、权限和修改时间。因此即使宿主记录「已放行」，CLI 仍可能在执行前停止。

### 项目声明、文件变量与 SSH 密钥

仓库根目录的 `.zv.toml` 只声明名称，不含任何密钥值。请使用不超过 64 KiB 的普通文件。`zv run`、`zv ssh`、`zv gh`、`zv vars` 和 `zv mcp` 先解析目录软链接，再从实际工作目录向上查找，遇到 `$HOME` 或根目录时停止。配置文件不能是符号链接。CLI 和 MCP 共用 TOML 解析器，字段名区分大小写，未知字段和重复键会被拒绝。

```toml
vault = "团队箱"
set = "dev"
vars = ["API_TOKEN", "DB_PASSWORD"]
services = ["github"]
ssh_key = "deploy"

[map]
API_TOKEN = "TOKEN"
```

查找配置时，只有文件不存在才继续向父目录查找。遇到其他文件系统错误会直接报错。

显式传入空的 `--vars` 会报错。`vars = []` 表示项目默认选取零个普通变量。`services = []` 和 `ssh_key = []` 分别关闭项目内的 HTTP 服务调用和按名称选取 SSH 密钥。

| 命令或选项 | 作用 |
|---|---|
| `zv vars`、`zv vars --json` | 只返回保险箱、变量集、变量、服务和 SSH 密钥的名称。无需批准，不含服务地址、规则或密钥指纹。 |
| `--file-var ENV=KEY` | 把匿名管道路径 `/dev/fd/N` 写入 `ENV`。值参与 `--redact`。子进程可继承描述符，已读数据不能回读。 |
| `--ssh-key NAME` | 只给叶子命令注入范围受限的 `SSH_AUTH_SOCK`，仅暴露该名称的密钥。只放行 Apple 签名的 `ssh` 和 `ssh-keygen`，签名仍须逐次审批，私钥不出库。`.zv.toml` 声明了 `ssh_key` 时只能选其中之一。 |

`--map` 从变量集原名直接映射到目标名。每个来源只能映射一次，目标不能与其他变量或管道路径重名。宿主在审批前检查所有目标，包括整组注入和文件管道。

`zv run` 单独指定 `--ssh-key` 时不读取默认变量集。要同时映射变量，请加上 `--set`，用 `--vars` 限定范围。代理保留 `SSH_AUTH_SOCK`，直接启动 Git 时还保留 `GIT_SSH_COMMAND` 和 `GIT_SSH_VARIANT`。

单独使用 `--file-var TOKEN_FILE=TOKEN` 时忽略项目默认变量和映射。需要混合交付时显式追加 `--vars A,B`。增加普通变量、改名或切换 `--clean-env` 都需要重新审批。父进程已有的环境变量仍按 `--clean-env` 处理。

限钥代理只列出获准的公钥和证书，省略附加注释。锁箱、改名或重新导入同一密钥后，请重新运行命令。命令的控制连接关闭时，宿主断开关联的代理连接并取消待审批请求。这不会注销已经登录的远程会话。普通代理仍支持系统 `ssh-add` 枚举和验签。

### 初始化项目与命令补全

先运行 `zv vars --vault Work`，按组查看可用的变量集、变量、服务和 SSH 密钥名称。加 `--set dev` 可指定变量集，脚本使用 `--json`。两种格式都只显示名称，已有项目声明会收窄清单。

在项目根目录运行 `zv init`。终端向导会询问箱名，向宿主查询名称，依次选择变量集、变量和密钥，还可添加 GitHub 配置。最后预览文件，输入 `y` 确认写入。非交互环境请直接指定参数。以下示例生成下一节的声明。

```sh
zv init --vault Work --set dev --vars APP_MODE --ssh-key github-work \
  --github-host github.com --github-set github-auth \
  --github-token-var WORK_TOKEN --github-ssh-key github-work --check
```

- **仅校验**　单独运行 `zv init --check`，只核对当前目录的 `.zv.toml` 与宿主名称清单，不沿用父目录配置，不写文件。
- **生成前校验**　指定配置参数时，加入 `--check` 才向宿主核对名称，校验通过后写入。默认拒绝覆盖，`--force` 会整体替换已有普通文件。请先保留要继续使用的设置。符号链接不能作为写入目标。
- **命令补全**　`zv completion zsh|bash|fish` 输出静态脚本，不查询保险箱。按当前 shell 选一行加载，zsh 需先初始化 `compinit`。

```sh
source <(zv completion zsh)
source <(zv completion bash)
zv completion fish | source
```

### 用 zv gh 运行 GitHub CLI

将 `gh` 加入 `PATH`，在保险箱的环境变量集中保存 Token。在 `.zv.toml` 只写变量名，无需把 Token 写入 `~/.config/gh/hosts.yml`。工作和个人项目可以分别选择箱、变量集和 SSH 密钥。

```toml
vault = "Work"
set = "dev"
vars = ["APP_MODE"]
ssh_key = "github-work"

[github]
host = "github.com"
set = "github-auth"
token_var = "WORK_TOKEN"
ssh_key = "github-work"
```

```sh
zv gh auth status
zv gh pr create -t "更新文档"
zv gh --no-ssh -- -R mock-org/mock-repo issue list
zv gh --redact pr checkout 42
zv gh --host ghe.example.com --set enterprise --token-var ENTERPRISE_TOKEN --timeout 30s api user
```

把 `zv` 选项放在首个子命令前。遇到第一个位置参数或分隔符 `--` 后，余下参数原样交给 `gh`。要传入 `gh` 自己的前置选项，可像上例一样使用 `--`。`--timeout` 接受正时长，默认不限时，适合给非交互命令设置运行时限。

| 选项 | 省略时按顺序查找 |
| --- | --- |
| `--vault` | 顶层 `vault`、`ZV_VAULT` |
| `--set` | `[github].set`、顶层 `set`、`ZV_GITHUB_SET` |
| `--token-var` | `[github].token_var`、`ZV_GITHUB_TOKEN_VAR`。声明了 `[github]` 就必须填写 `token_var`，不能以 `ZV_HTTP_` 开头。 |
| `--host` | `[github].host`、`github.com`。使用 ASCII 主机名，自动转为小写，省略协议、端口和路径。 |
| `--ssh-key` | `[github].ssh_key`、顶层唯一的 `ssh_key`。顶层有清单时只能选其中一把。 |

**只交付一个变量**　按上述项目配置运行 `zv gh auth status` 时，仅申请 `github-auth` 中的 `WORK_TOKEN`，忽略顶层 `vars` 与 `[map]`。带 `http-only` 标签的变量集不能交付。子进程清除继承的来源变量、`GH_TOKEN`、`GITHUB_TOKEN`、`GH_ENTERPRISE_TOKEN`、`GITHUB_ENTERPRISE_TOKEN` 和 `GH_HOST`，再按主机设置[GitHub CLI 环境变量](https://cli.github.com/manual/gh_help_environment)。`--clean-env` 进一步限制继承范围。

- `github.com` 使用 `GH_TOKEN`，不设置 `GH_HOST`。
- GitHub Enterprise Server 使用 `GH_ENTERPRISE_TOKEN` 和 `GH_HOST=<主机名>`。请核对仓库远程地址与传给 `gh` 的目标，`GH_HOST` 提供默认主机，不限制网络访问。

**联动 SSH**　选中密钥时，`gh repo clone`、`gh pr checkout` 等派生的 Git 进程可通过 `SSH_AUTH_SOCK` 使用限钥代理。`GIT_SSH_COMMAND` 指向带代理选项的 `/usr/bin/ssh`，`GIT_SSH_VARIANT=ssh`。使用 SSH 传输时仍须单独批准签名。`--no-ssh` 跳过本次选钥，已有的系统 SSH 设置仍可能生效。

**输出与审批**　标准输出和错误输出都连接终端时，默认直通，保留向导、颜色和分页。需要脱敏时加 `--redact`。任一路接入管道、重定向到文件或由非终端的 Agent 捕获时，两路都强制脱敏。明文、Base64、常用 URL 编码和 JSON 转义形式会替换为 `[REDACTED:WORK_TOKEN]`。直通与脱敏分别授权。

`zv gh` 在申请凭证前拒绝 `auth token` 和带 `-t`、`--show-token` 的 `auth status`，包括 `-ht` 等组合选项。`pr create -t` 仍可指定标题。只向可信的 `gh`、扩展和子命令授权。获批进程可读取 Token，脱敏无法阻止写文件、联网或其他形式的输出。

### MCP 服务

1. 在 Mac 的「访问管理 → 接入设置」启动代理。选择 MCP，将「命令」的完整路径和「启动参数」`mcp` 分别填入客户端的本地 stdio 配置。
2. 在[项目配置](#项目声明文件变量与-ssh-密钥)中声明保险箱及所需的 `services` 或 `ssh_key`。若没有出现配对窗口，先将 `.zv.toml` 的 `vault` 与「访问管理」顶部的保险箱名称逐字核对，再确认 MCP 未暂停。
3. 核对配对窗口中的进程、目录、箱名和申请范围。配对仅验证本机 zv 进程，无法识别上游模型。

**为什么还会有两次确认？** 客户端决定能否调用工具，ZeroVault 决定能否连接保险箱或使用指定凭证。复用配对或读取授权可以减少 ZeroVault 弹窗，客户端仍可能逐次询问。Activity 记录到达本机代理的申请，客户端在交给代理前拦下的调用不会出现在这里。

工具说明会提醒 Agent 在同一项目和保险箱内沿用当前连接和项目目录，已知所需能力时直接调用目标工具。连接能否保持由客户端决定。拒绝、取消或撤权后，Agent 应等待用户明确要求重试。

| 工具 | 操作 | 返回给 Agent |
| --- | --- | --- |
| `list_capabilities` | 查看可用服务和密钥 | 服务名、地址、规则及 SSH 密钥名 |
| `http_request` | 代发 HTTPS 请求 | 默认仅状态码。配对时可开启脱敏正文和有限响应头 |
| `run_ssh` | 使用指定身份运行系统 ssh、系统 Git 或允许的 Homebrew Git，每次确认完整参数 | 仅退出状态 |

MCP 省略可选的 `cwd` 时使用启动目录。显式传空目录或空箱名时不会发起配对。MCP 不交付变量和文件。GitHub Token 等凭证放在 HTTP 服务条目中。`zv mcp` 按配对确认的范围校验 HTTP 响应，字段缺失或越界时丢弃结果。开启响应回传后，业务数据仍可能发往模型服务商。Agent 已有的终端、登录和其他代理权限不受配对限制。

只有精确匹配的低风险 GET 或 HEAD，且没有查询、附加头和请求体，才可以复用授权。最多读取 10 次，含首次。次数用完后，新请求需要重新审批。仍在执行的请求可从 Access 撤销，已发出的请求无法收回。GET 和 HEAD 必须省略 `body`。其他 HTTP 请求和 SSH 命令逐次审批。

**取消、撤权和重试**

| 操作 | 对当前请求的影响 | 下次调用 |
| --- | --- | --- |
| 客户端取消单次调用 | 移除对应排队请求或取消本次操作，丢弃迟到结果 | 已完成的配对保留 |
| 在 Access 撤销一条读取授权 | 取消使用该授权的 HTTP 传输，其他授权不受影响 | 保留连接，再次读取需审批 |
| 撤销连接、锁箱、暂停或连接到期 | 停止关联传输，结束限钥代理。因撤权终止的 SSH 或 Git 不返回退出码 | 恢复服务后重新配对 |
| 拒绝或取消配对 | 已排队的请求不会再次弹窗 | 可立即发起新请求重新配对 |

只有配对可以请求解锁。已发送的请求和已写出的数据无法收回。超时或断连后，先核对远端状态再决定是否重试。

```mermaid
flowchart TD
    A[核对项目声明] --> B{已有有效配对？}
    B -->|否| P[确认项目和回传权限]
    P -->|拒绝或取消| X[停止本批请求，关闭审批卡]
    X -->|客户端主动重试| A
    P -->|批准| C
    B -->|是| C{调用类型}
    C -->|查询| L[仅列项目声明的可用能力]
    C -->|HTTP| D[审批或复用有效读取授权]
    C -->|SSH| K[逐条确认命令和密钥]
    K --> E
    D --> E{复核与审计通过？}
    E -->|否| F[停止执行，不新增授权]
    E -->|通过，HTTP| G[代发请求并限制回传内容]
    E -->|通过，SSH| S[启动限钥 SSH 或 Git]
    S --> T{命令及同组任务已退出？}
    T -->|失败或已撤权| I[丢弃结果]
    T -->|是| H
    G --> R{传输期间撤权或取消？}
    R -->|是| I
    R -->|否| H{连接和项目仍有效？}
    L --> H
    H -->|否| I
    H -->|是| J[按配对范围返回结果]
```

**协议边界**　`notifications/cancelled` 按 `requestId` 的类型和值匹配。重复或拼错的字段无效。标准输入关闭、写入失败、回复积压超限或收到 `SIGTERM`、`SIGINT`、`SIGHUP` 时，桥接进程取消调用并清空队列。

MCP 为每次 SSH 或 Git 命令创建独立进程组。命令结束、超时或授权撤销时清理同组后台任务，无法确认退出时不返回命令结果。另建会话或脱离该组的进程不在清理范围内，仍需核对获批的命令和项目。

配对后、启动 SSH 和交付前，`zv mcp` 复核目录、声明文件路径、箱名、服务和密钥清单。变化时停止操作或丢弃结果。只有宿主能关联已验证连接的范围变化，才会在 Activity 显示「配对范围已更改，连接已断开」。[批量撤销](#访问管理) · [授权分层](architecture.md#mcp-授权分层)

#### 本机签名联调

在已配置开发签名的 Mac 上，从仓库根目录运行 [`python3 scripts/test-signed-access.py`](../scripts/test-signed-access.py)。脚本构建独立的 Debug 测试入口，使用临时保险箱和 mock 数据，设备认证与审批决定也用 mock。无需打开个人保险箱或连接远程 SSH 主机。握手时核对 MCP 服务版本与宿主版本一致。

| 入口 | 自动验收范围 |
| --- | --- |
| SSH 与 CLI | 真实 OpenSSH 签名验签、内置 `zv` 的代理选择、错误参数与审计脱敏、Git SSH 配置冲突 |
| 授权 | 审批期间修改变量映射，或复用前更换交付方式、替换同路径项目，均不得沿用旧授权 |
| MCP | 非法字段不触发配对或取消。输出阻塞时仍能取消。拒绝配对后排队请求不再弹窗，主动重试才创建连接编号 |
| MCP 审批窗口 | 真实工作区创建透明 AppKit 窗口。配对和 SSH 选钥各取消一次并立即重试，客户端不等待测试宿主确认旧窗口已关闭。再次查看待审批时复用原窗口和倒计时。取消后移除审批内容，旧窗口操作无效 |
| 锁箱重连 | 保持客户端运行，锁箱后再次查询项目。解锁和配对分两张卡，共用一个申请编号。重连后核对新连接编号和旧记录 |
| MCP HTTP | 同一项目的两条连接分别只收状态和接收脱敏正文。审批中取消后立即重试。撤销第一条授权后，第二条仍可复用，第一条需重新审批。核对服务清单、剩余次数，以及请求、连接与授权编号 |
| 撤权与重启 | 撤权后不能复用。宿主退出时待审批命令不执行，重启后保留审计、清空授权，原进程重新配对 |

HTTP 联调用 mock DNS 和上游，验证凭证注入、响应头过滤和正文脱敏。审批中取消的请求不会发给上游。传输中撤销读取授权时，上游已经收到请求，即使随后返回成功，客户端也只能收到失败提示。再次手动申请须重新批准。

重启签名宿主前保留两条连接和两份读取授权。重新打开同一个 mock 箱，核对审计摘要未变、连接与授权均为空。原来允许回传正文的客户端重新配对后只允许查看状态。连续读取两次，第一次重新审批，第二次复用。Activity 的两条新记录应指向同一份新授权，旧记录没有有效权限入口。

**可选客户端联调**　两个客户端都运行审批窗口、锁箱重连和 HTTP 流程。窗口前置、点击与读屏由[桌面验收](implementation-roadmap.md#待验收)核对。SDK 测试需使用已安装 MCP SDK 的 Python 环境。

| 命令 | 取消方式与范围 |
| --- | --- |
| `python3 scripts/test-signed-access.py --mcp-sdk` | Python MCP SDK 2.3.0 取消调用任务，由 SDK 发送通知 |
| `python3 -B scripts/test-signed-access.py --codex` | 先用 3 秒工具超时验证清理与重试，再通过本机 [mock 模型](../scripts/codex_turns.py) 发起对话，在配对、SSH 选钥和 HTTP 审批期间调用 `turn/interrupt`，逐次核对回传内容 |

Codex 联调使用临时 `CODEX_HOME`、只读线程和回环地址，测试模型只返回预定的工具调用。每次客户端确认只对本轮指定工具和完整 mock 参数生效，不记住许可。工具超时和主动停止分别验收，主动停止须收到中断应答和对话中断事件，重试不等待旧卡关闭。客户端实际点击仍需单独验证。实验性接口验证版本为 `0.179.0-alpha.5.1`。

#### HTTP 代理服务

环境变量集的标题就是服务名。每行写一个 `NAME=value`，变量名不能重复。第一个等号之后的空格和等号都属于值。编辑已有变量集时，点击「显示并编辑变量值」才会显示明文。以下示例用保留变量声明上游和规则。

```
GITHUB_TOKEN=<令牌>
ZV_HTTP_BASE=https://api.github.com
ZV_HTTP_AUTH=Authorization: Bearer {GITHUB_TOKEN}
ZV_HTTP_ALLOW=GET /repos/*, POST /repos/acme/app/issues
ZV_HTTP_RATE=30
```

- `ZV_HTTP_BASE` 只能是 443 端口的 `https://主机[/前缀]`，不含用户信息、查询和片段。`ZV_HTTP_AUTH` 是 `头名: 模板`，模板用 `{变量名}` 引用同一集中的非空变量。只展开一次，变量值中的花括号按原文发送。模板和展开后的头值各限 4096 字节。`ZV_HTTP_ALLOW` 是 `方法 路径` 列表，路径末尾可用 `*` 做前缀匹配。`ZV_HTTP_RATE` 是每分钟请求数，1–600，默认 30。授权提交失败不占额度。
- 审批卡显示目标服务、认证头名称、注入前的请求和回传范围。默认只回传 HTTP 状态码。允许回传响应时，业务数据可能进入模型上下文。
- 服务前缀、规则和请求路径使用相同的 URL 路径格式。以单个 `/` 开头，空格写作 `%20`，按原始编码匹配。拒绝嵌套编码、点路径段和混入路径的查询或片段。查询参数单独传入。
- 请求必须命中允许列表。调用方不能设置 `Host`、认证头、`Cookie` 等保留头。
- 每次请求先检查所有解析地址，交互审批后再次检查。解析失败或包含内网、回环、链路本地等地址时拒绝。IPv4 映射地址和标准 NAT64 前缀内嵌的 IPv4 地址沿用同一规则。
- 重定向不自动跟随，指向其他主机或非 HTTPS 时拒绝并审计。仅允许回传 `Content-Type` 和 `Retry-After` 两个响应头。响应头和正文会过滤明文、Base64、常见 URL 编码和 JSON 转义形式，不能保证识别任意变换。
- 授权绑定本次配对、服务修订、上游地址和命中规则。审计保留决定、匹配规则和响应状态，不写入认证头、查询串、响应正文或请求体。
- 在编辑器打开「仅限 HTTP 代理」会添加 `http-only` 标签，禁止 `zv run` 和 `zv gh` 读取变量。关闭后，获批进程可读取明文。关闭此限制或移除最后一个高风险标签时，保存前会列出放宽的权限。恢复历史版本和解决冲突时也会与全部当前分支比较。`ZV_HTTP_*` 仅供配置使用，不计入变量数，也不会交给进程。
- 响应按 UTF-8 处理。系统连接时可能再次解析地址，无法完全排除 DNS 重绑定。放行记录不代表服务器已成功处理。

客户端配置都使用同一条命令，项目没有指定箱名时可用 `env` 指定 `ZV_VAULT`：

```json
{ "mcpServers": { "zerovault": { "command": "zv", "args": ["mcp"] } } }
```

- Claude Desktop：写入 `claude_desktop_config.json` 的 `mcpServers`。Claude Code：`claude mcp add zerovault -- zv mcp`。
- Cursor：写入 `.cursor/mcp.json`，格式同上。
- VS Code / Copilot：写入 `.vscode/mcp.json`，顶层键为 `servers`，并加 `"type": "stdio"`。
- Codex 可运行 `codex mcp add zerovault -- zv mcp`。如果客户端找不到 `zv`，请使用「访问管理 → 接入设置 → MCP」中的命令路径。

### 本机活动记录损坏时

Mac 上打开「活动记录」，选择出现警告的来源。SSH 签名历史独立保存，CLI 和 MCP 共用一份记录。某份记录无法验证时，依赖它的请求会失败，另一份仍可查看。

确认箱名与修复范围后输入本箱主密码。修复会保留损坏原件，另起加密记录，并持续提示历史中断。**已有授权和连接保持不变**。如需撤销，请前往「访问管理」。

```mermaid
flowchart TD
    A[读取失败] --> B{历史密文验证失败}
    B -->|否| C[检查存储或版本后重试]
    B -->|是| D[选择修复并输入主密码]
    D --> E{会话、主密码和原件核对通过}
    E -->|否| F[保留当前记录，重新核对]
    E -->|是| G[同一事务归档原件并建立新历史]
    G -->|写入失败| F
    G -->|提交成功| H[重新发起请求，按当前策略审批]
```

[存储与恢复规格](../specs/ssh-audit-recovery/spec.md)

## 密码与其他资产

- **密码审计**标出短于 12 字符、跨条目复用、重复片段和连续序列。空密码单独标记，不参与复用统计和泄露查询。
- **泄露查询**在本机匹配 SHA-1 后缀。离线时选择包含五位大写前缀文件（如 `ABCDE.txt`）的目录，每行写入 `后缀:次数` 或 `完整哈希:次数`。仅在主动联网查询时向 [Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords) 发送前五位。每次最多读取 4 MiB，重复哈希、格式错误、读取期间文件变更或请求跳转会中止检查。未收录仍有泄露风险。
- **MFA 匹配**使用服务域名和账号。安全健康度会引导你先补全缺失信息，再添加动态验证码。匹配仅表示本箱有对应记录，网站是否启用 MFA 需另行确认。
- **TOTP** 支持 ASCII Base32 密钥或 `otpauth://totp`，可用 SHA-1、SHA-256 或 SHA-512。复制的验证码在当期结束时清理，最长保留 30 秒。
- **钱包**的收款地址在本机核对。搜索和详情共用同一修订的核验结果。核验失败时不显示或复制收款地址，锁箱后清空结果。
- **机密信息（Secret）**保存 API Key、Token 和多行文本。URI 只供查阅，不启用自动填充，不授权 CLI、MCP 或外部服务访问。需要在受控命令或 HTTP 请求中使用的变量仍通过环境变量集配置。
- **登录凭据（Login）**可填域名或完整 HTTP/HTTPS 地址。自动填充和验证码匹配只使用规范化域名。完整 URI 和备注留在保险箱内。
- **其他资产**包括共享笔记草稿、实体密钥档案和 BIP-39 助记词。实体密钥的 PIN 与恢复码、钱包助记词需要逐次授权。[Pro 资产授权](adr/pro-asset-storage.md)

## 配置 Apple 系统能力

Debug 的 ZeroVault Dev 使用 `agol586.zerovault.dev`，Release 的 ZeroVault 使用 `agol586.zerovault`。凭据扩展在对应标识后追加 `.credentials`。配置系统填充时，给两个目标各注册一个 App ID，启用 AutoFill Credential Provider，并加入同一个 App Group 和 Keychain Group。要用 iCloud，再配宿主的同步权限。[iCloud 签名](cloud-sync.md#签名构建)

同时启用系统填充和 CloudKit 开发权限时，在本机的 `macOS/Signing/Cloud.local.xcconfig` 中保留已有 OAuth 配置，设置 `DEVELOPMENT_TEAM`，再加入 `#include "Development.xcconfig"`。团队须与 Xcode 两个目标一致。该模板按 Debug 和 Release 分别选择开发和生产推送环境，适用于 App ID 前缀等于团队 ID 的项目。

- 主应用和扩展在同一平台共用 App Group。iOS 使用 `group.<主应用 Bundle ID>`，macOS 使用[团队前缀](https://developer.apple.com/documentation/xcode/accessing-app-group-containers) `<团队 ID>.<主应用 Bundle ID>`。两个平台的共享钥匙串组为 `<团队 ID>.<主应用 Bundle ID>.autofill`。每个目标仍保留各自的默认钥匙串组。
- 只有主应用使用 `iCloud.<主应用 Bundle ID>`、CloudKit 和开发推送权限。开发签名需要为主应用、扩展分别配置描述文件。
- 构建后在 Mac 上运行 `scripts/verify_signing.py "<ZeroVault Dev.app 路径>" <团队 ID>`。验签脚本默认检查 `agol586.zerovault.dev`，其他标识需追加 `--bundle <主应用 Bundle ID>`。检查宿主、扩展和内嵌 CLI 的签名，以及描述文件和运行时标识。开发版仅使用自己的 App Group、钥匙串组和 CloudKit 容器。Mac 宿主与扩展均须开启沙盒，扩展不申请网络、推送或云权限。无签名编译无法验证权限。

开发版与正式版的容器独立。跨容器迁移请使用加密备份，恢复后重新启用本机解锁和系统填充。[备份与恢复](vault-format.md#备份与恢复)

| 构建设置 | 用途 |
| --- | --- |
| `DEVELOPMENT_TEAM`、`ZV_MAC_IDENTITY` | 开发团队和 macOS 签名身份 |
| `ZV_APP_IDENTIFIER` | 宿主 Bundle ID，扩展在其后追加 `.credentials` |
| `ZV_APP_GROUP`、`ZV_KEYCHAIN_GROUP` | App Group 和含团队前缀的 Keychain Group |
| `ZV_HOST_ENTITLEMENTS` | 只启用系统填充时，宿主和扩展均使用 `Signing/CredentialProvider.entitlements`。同时启用 CloudKit 时，宿主使用 `Signing/Host.entitlements`（macOS）或 `Signing/Host-iOS.entitlements`（iOS），并配置云容器及推送环境。 |
| `ZV_PROVIDER_ENTITLEMENTS` | `Signing/CredentialProvider.entitlements` |

### 启用系统填充

1. 在系统设置中启用 ZeroVault 自动填充。
2. 解锁保险箱，打开「保险箱操作 → 系统支持情况」。在「系统自动填充」旁点「启用…」，选择算法并输入本箱主密码。已登记的箱可在「切换…」中停用。系统开关和当前箱的授权分别生效。使用时还需生物识别可用。若建议未更新，可选择「重新检测」重新提交已授权的索引。
3. 为登录和 TOTP 条目填写服务域名。解决版本冲突后，条目才会重新参与匹配。

系统建议索引包含域名、账号和记录标识。通行密钥还包含凭据 ID 和用户句柄。扩展中的秘密副本由本箱设备授权保护。

通行密钥支持 ES256。在 macOS 26 或 iOS 26 及以上，扩展也能处理网站提供的 ML-DSA-65（`-49`），浏览器端支持情况见[后量子验收记录](../specs/post-quantum/tasks.md#0310-实施与验收状态)。系统验证码填充需要 macOS 15 或 iOS/iPadOS 18 及以上。[真机验收](implementation-roadmap.md#待验收)
