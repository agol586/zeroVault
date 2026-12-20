Status: ready-for-human

# 01: 只读共享箱闭环（Owner + Viewer + 硬件 Key 拦截 + Epoch 轮换）

**What to build:** 实现「Owner 主导 + 箱级权限」的只读共享保险箱闭环：Owner 创建共享箱（专属 Ed25519 管理签名私钥存放在 Owner 个人主箱内，支持换机恢复），通过远端设备公钥（X25519）封装共享箱密钥并签发带版本号与哈希链的防回滚成员目录；Viewer 通过带外核对并钉扎 Owner 公钥指纹加入（同时支持 CloudKit `CKShare` 与 Google Drive 共享文件夹）；共享箱内禁止新建或移入硬件 Key；Owner 移出成员时推进 `epoch + 1` 并用新密钥重写活跃条目到新 `epoch` 路径，同时提示轮换受影响上游凭据。参考提案：`docs/proposals/03-team-shared-vaults.md`。

**Blocked by:** multi-backend-sync/04: 共享传输通道与外置目录支持（CloudKit CKShare + Drive 共享文件夹）

## 原验收条件

- **原方案已替代** Owner 可在 iCloud 或 Google Drive 上创建共享箱，管理签名私钥随 Owner 个人箱同步/备份，换机后仍可正常管理共享箱
- [x] Viewer 核对并钉扎 Owner 公钥指纹后可解密阅读与复制条目，无需共享主密码；任何 Viewer 签名写入或目录版本号回滚均被客户端拒绝
- **原方案已替代** 共享箱中新建硬件 Key（SEP SSH / 设备绑定通行密钥）或从个人箱移入硬件 Key 均被拦截并引导至个人箱
- **原方案已替代** Owner 移出成员后推进 `epoch + 1`，被移出成员无法解密后续新修订；界面明确提示旧明文不可撤回，需轮换上游密码/Token

## Comments

2026-12-20 · 以[首版方案 05](../../../docs/proposals/05-google-drive-sync-and-shared-ui.md)为准。SharedVaultTests 13 项、SharedWorkflowTests 12 项、SharedVaultWorkspaceTests 11 项通过，覆盖目录回滚拒绝、硬件密钥拦截、复制安全笔记、移除设备与密钥轮换。首版限原 Owner Mac 发布。Viewer 在线只读，旧历史保留，后续修订使用新密钥。管理密钥备份不授予新设备发布权。真实账号权限和轮换待[双机与三机验收](../../../docs/shared-vault/README.md#mac-真机验收)。

本轮自动化使用 mock 数据和本机测试环境，未连接真实云端账号。
