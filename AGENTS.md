# ZeroVault 开发约定

- 先阅读 [项目入口](README.md)、[项目章程](.specify/memory/constitution.md)和相关[架构约定](docs/architecture.md)。这些文档描述项目目标。已有行为以代码和验证结果为依据。
- Swift 负责保险库授权与 Apple 平台集成。Go 工具经范围受限的接口调用本机授权服务。将秘密及密钥生命周期控制集中到保险库核心。
- 涉及密文格式、同步提交、备份和认证的变更要覆盖兼容性与失败恢复，示例和测试只使用合成数据。
- 界面设计使用[项目设计基线](docs/design.md)。Codex 工具的安装和验证见[开发环境](docs/agents/setup.md)。

## Agent skills

### Issue tracker

项目任务使用本地 Markdown。见 [任务记录约定](docs/agents/issue-tracker.md)。

### Triage labels

使用 Matt Pocock 技能的五个默认状态。见 [任务分诊状态](docs/agents/triage-labels.md)。

### Domain docs

项目使用单一领域上下文。见 [领域文档约定](docs/agents/domain.md)。

<!-- CODEGRAPH_START -->
## CodeGraph

分析源码前先检查 `codegraph status`。索引包含源码时，优先用 `codegraph_explore` 或 `codegraph explore "<文件或符号>"` 确认入口与调用关系。索引为空时使用文件工具。
<!-- CODEGRAPH_END -->
