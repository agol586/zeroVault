# 任务记录

当前采用本地 Markdown。Spec Kit 的项目规格维护在 `specs/<feature>/spec.md`，本地任务链接到对应规格。

- 每项工作使用 `.scratch/<feature>/`，任务逐条写入 `issues/<NN>-<slug>.md`，从 `01` 编号。
- 在任务文件顶部的 `Status:` 行记录[分诊状态](triage-labels.md)，在 `## Comments` 下追加讨论记录。
- 工程技能要求发布或读取任务时，直接操作对应 Markdown 文件。研究或原型的索引可保存在同一工作目录的 `map.md`，依赖使用 `Blocked by:` 记录。
