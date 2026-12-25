# ZeroVault 开发约定

- 先阅读 [项目入口](README.md)、[项目章程](docs/constitution.md)和相关[架构约定](docs/architecture.md)。这些文档描述项目目标。已有行为以代码和验证结果为依据。
- Swift 负责保险库授权与 Apple 平台集成。Go 工具经范围受限的接口调用本机授权服务。将秘密及密钥生命周期控制集中到保险库核心。
- 开发和审查遵循 [Alpha 阶段兼容策略](docs/constitution.md#alpha-阶段兼容策略)。允许调整数据结构、协议和审计格式，不维护旧版兼容层或历史迁移代码。仅影响旧版读写或程序降级的问题不列为缺陷。
- 涉及密文格式、同步提交、备份和认证的变更须验证当前版本的数据完整性与失败恢复。示例和测试只使用 mock 数据。描述测试时统一用 mock 指代模拟数据或行为，并说明哪些环节真实运行。
- 外部库使用依赖管理器或固定版本和校验值的仓库外缓存，不直接复制第三方源码提交到仓库。
- 参数解析、JSON 编解码和文本转义优先使用标准库，在协议边界统一校验。避免按命令、字段或单个字符累加特例。
- 界面设计使用[项目设计基线](docs/design.md)。Codex 工具的安装和验证见[开发环境](docs/agents/setup.md)。
- `zv` 命令行工具的参数、帮助、错误提示、诊断输出与 MCP 工具说明统一只使用英文，不包含中文。

## Agent skills

### Issue tracker

项目任务使用本地 Markdown。见 [任务记录约定](docs/agents/issue-tracker.md)。

### Triage labels

使用 Matt Pocock 技能的五个默认状态。见 [任务分诊状态](docs/agents/triage-labels.md)。

### Domain docs

项目使用单一领域上下文。见 [领域文档约定](docs/agents/domain.md)。

### Ponytail

编码与代码评审可配合 [Ponytail](.agents/skills/ponytail/SKILL.md) 遵循复用与最小完整变更原则，保持 Matt 技能作为默认工作流入口。

<!-- CODEGRAPH_START -->
## CodeGraph

In repositories indexed by CodeGraph (a `.codegraph/` directory exists at the repo root), reach for it BEFORE grep/find or reading files when you need to understand or locate code:

- **MCP tool** (when available): `codegraph_explore` answers most code questions in one call — the relevant symbols' verbatim source plus the call paths between them, including dynamic-dispatch hops grep can't follow. Name a file or symbol in the query to read its current line-numbered source. If it's listed but deferred, load it by name via tool search.
- **Shell** (always works): `codegraph explore "<symbol names or question>"` prints the same output.

If there is no `.codegraph/` directory, skip CodeGraph entirely — indexing is the user's decision.
<!-- CODEGRAPH_END -->
