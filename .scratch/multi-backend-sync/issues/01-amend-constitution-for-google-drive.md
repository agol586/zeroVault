Status: ready-for-human

# 01: 修订项目章程允许 Google Drive 加密同步

**What to build:** 按项目治理流程修订项目章程中关于同步后端的条款，将仅限 CloudKit Private Database 扩展为允许经客户端认证加密（零知识）的 CloudKit 与 Google Drive 后端，为后续 Google Drive 同步实现解除章程前置阻塞。参考提案：`docs/proposals/02-pluggable-sync-backends.md`。

**Blocked by:** None (can start immediately)

## 原验收条件

- [x] 修订章程同步条款，明确允许客户端认证加密的 CloudKit 与 Google Drive 后端，并保留单箱单活跃后端与版本独立演进原则
- [ ] 经维护者确认合入，后续 Google Drive 同步实现不再违背章程

## Comments

2026-12-20 · 以[首版方案 05](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md)为准。项目[章程](../../../docs/constitution.md#架构约束) 1.1.0 已允许 CloudKit 和 Google Drive，明确单箱单后端以及协议、密文格式和备份格式独立演进。维护者确认与合入记录未核实。
