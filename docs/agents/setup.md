# Codex 开发环境

ZeroVault 使用 Agent Skill Setup 安装 Codex 项目技能。仓库保存来源清单、项目配置和 Spec Kit 章程，技能目录、工具模板与 CodeGraph 索引在本机生成。

首次安装使用本机已有的 Specify 1.2.2 与 CodeGraph 1.6.3。Matt Pocock、Archify、UI UX Pro Max 和 Taste Skill 从本机的上游快照部署。来源清单涵盖其中由 `skills` CLI 管理的三个包。此次联网校验遇到 npm 连接重置和 GitHub TLS 超时，技能以本地已验证版本为准。

| 组件 | 项目路径与验证 |
| --- | --- |
| GitHub Spec Kit | `.specify/` 和 `.agents/skills/speckit-*/`。运行 `specify version`、`specify integration list`，确认 Codex 集成与章程模板可解析。 |
| Matt Pocock’s skills | `.agents/skills/`、`skills-lock.json` 与本目录中的任务、分诊和领域配置。 |
| CodeGraph | `.codex/config.toml`、`codegraph.json` 和本地 `.codegraph/`。运行 `codegraph init` 或 `codegraph sync`、`codegraph status`。索引范围排除随工具交付的脚本。 |
| Archify | `.agents/skills/archify/`。运行 `node .agents/skills/archify/bin/archify.mjs doctor`。架构图源及生成页面与相关说明一起放在 `docs/`。 |
| UI UX Pro Max | `.agents/skills/ui-ux-pro-max/` 及其伴随技能。运行 `python3 .agents/skills/ui-ux-pro-max/scripts/search.py "accessibility keyboard navigation" --domain ux`。 |
| Taste Skill | `.agents/skills/design-taste-frontend/`。适用范围见[设计基线](../design.md)。 |

启动新 Codex 会话后，项目级技能可从 `.agents/skills/` 发现。CodeGraph 的 MCP 配置还要求在 Codex 中信任该工作区，并确保 `codegraph` 位于 Codex 进程的 `PATH`。有应用源码后可用 `codegraph explore "<符号>"` 验证实际代码检索。

后续维护可使用 Agent Skill Setup 的安装器先查看目录，再补齐安装。下列命令从 ZeroVault 根目录运行，使用已安装在 `~/.agents/skills` 的技能。

```sh
ZV_SETUP="$HOME/.agents/skills/agent-skill-setup/source/scripts/setup.py"
python3 "$ZV_SETUP" list --project "$PWD" --agent codex
python3 "$ZV_SETUP" install --project "$PWD" --agent codex --yes --dry-run
python3 "$ZV_SETUP" install --project "$PWD" --agent codex --yes
```
