# Codex 开发环境

用 Agent Skill Setup 安装项目技能。仓库里有 `skills-lock.json`、项目配置和 Spec Kit 章程。技能、工具模板和 CodeGraph 索引在本机生成。

| 组件 | 项目路径与验证 |
| --- | --- |
| GitHub Spec Kit | `.specify/` 和 `.agents/skills/speckit-*/`。用 `specify version` 和 `specify integration list` 查看版本和 Codex 集成。 |
| Matt Pocock’s skills | `.agents/skills/`、`skills-lock.json` 与本目录中的任务、分诊和领域配置。 |
| CodeGraph | `.codex/config.toml`、`codegraph.json` 和本地 `.codegraph/`。运行 `codegraph init` 或 `codegraph sync`、`codegraph status`。索引范围排除随工具交付的脚本。 |
| Archify | `.agents/skills/archify/`。运行 `node .agents/skills/archify/bin/archify.mjs doctor`。架构图源及生成页面与相关说明一起放在 `docs/`。 |
| UI UX Pro Max | `.agents/skills/ui-ux-pro-max/` 及其伴随技能。运行 `python3 .agents/skills/ui-ux-pro-max/scripts/search.py "accessibility keyboard navigation" --domain ux`。 |
| Taste Skill | `.agents/skills/design-taste-frontend/`。适用范围见[设计基线](../design.md)。 |

装好后开一个新的 Codex 会话。要用 CodeGraph MCP，先信任工作区，确认 Codex 的 `PATH` 能找到 `codegraph`，再用 `codegraph explore "<符号>"` 试查一个符号。

在仓库根目录先看安装列表和预演结果，再执行安装。

```sh
ZV_SETUP="$HOME/.agents/skills/agent-skill-setup/source/scripts/setup.py"
python3 "$ZV_SETUP" list --project "$PWD" --agent codex
python3 "$ZV_SETUP" install --project "$PWD" --agent codex --yes --dry-run
python3 "$ZV_SETUP" install --project "$PWD" --agent codex --yes
```
