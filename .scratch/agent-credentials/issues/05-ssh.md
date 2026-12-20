Status: ready-for-human

# 05 · 用指定密钥登录并完成 Git 签名

Priority: P0

Blocked by: 无

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

从密钥详情验证 SSH Agent，再用同一把密钥完成 SSH 登录、Git 拉取和提交签名。

## 验收条件

- [x] 在 Mac 真实运行 OpenSSH 和 Git，使用 mock 密钥、本机测试仓库和受控 SSH 服务。核对选钥指纹、用途及签名验证结果。
- [x] 拒绝签名、取消设备认证或锁箱后不返回签名，不回退到其他身份。Activity 分开记录批准和签名结果。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

2026-12-20 · 自动化验收通过，待人工复核。macOS 27.2 上指定 ZV_OPENSSH_DIR 为 OpenSSH 10.6p1 构建，运行 Core 的 testGitAndLoginWithScopedAgent、testSystemSSHKeygenSignsAndVerifiesThroughBothAgents、testCompositeAgentRefusesCancelledChangedAndLockedRequests 和 testLockedSSHRequestUsesFreshApprovalAndPersistsEncryptedOutcomes。4 项通过，0 跳过。

新增联调真实执行密钥详情使用的 testSignature、系统 ssh-add、ssh、ssh-keygen、Git 提交与验签、SSH 登录及 git fetch。受控 sshd 使用标准输入输出，不监听网络。临时仓库、主机和用户密钥、授权决定与设备认证使用 mock。核对同一密钥指纹、限钥申请编号、用途、审计决定及结果。拒绝、认证取消和锁箱由独立的 VaultCore 测试验证。未点击应用界面或使用真实 Touch ID。未指定 OpenSSH 构建时跳过新增联调。
