# 提案 03：共享保险箱方案（Owner 主导 + 箱级权限）

## 1. 已拍板决策与核心结论

- **共享形态**：采用 **「Owner 主导 + 箱级三角色」** 模型，按**分箱**做隔离（同箱条目共享一把 `SharedVEK`，不做条目级 ACL）：
  - **`owner`**：唯一管理者——成员管理、密钥轮换、删箱，以及条目完整 CRUD（**唯一允许签发墓碑删除修订的角色**）；
  - **`editor`**：条目 CRU（新建、查看、编辑），**禁止删除条目**（客户端验签拒绝非 Owner 墓碑修订，误改可从不可变历史回滚）；
  - **`viewer`**：纯只读（查看、复制、AutoFill）。
- **同步后端**：仅支持 **iCloud（CloudKit `CKShare`）** 与 **Google Drive（共享文件夹 `drive.file`）**。
- **硬件 Key 边界**：**共享箱禁止新建或移入硬件 Key**（SEP SSH 密钥 / 设备绑定通行密钥），UI 直接引导放回个人箱。
- **撤销底线**：移出成员推进 `epoch + 1` 阻断后续新修改，但无法抹除其已解密的历史明文，需配合轮换上游密码/Token。

---

## 2. 现状与代码证据

| 现有约束 | 代码位置 | 对共享箱的影响 |
|---|---|---|
| 单箱单 VEK、单主密码信封 | `Core/Sources/VaultCore/VaultStore.swift:40-44,116-124` | 共享箱改用独立 `SharedVEK` 并按成员设备公钥分别封装，**绝不共享主密码**。 |
| 修订无作者签名 | `Core/Sources/VaultCore/Model.swift:250-255` | 共享箱修订附加作者设备签名，用密码学区分角色并阻断 `editor` 签发墓碑删除。 |
| `DeviceEnvelopeCrypto` 不可直接复用 | `Core/Sources/VaultCore/DeviceEnvelopeCrypto.swift:34-78` | 现有封装在封装端新建本机 SEP 私钥，不接受远端公钥；需新建面向远端公钥（X25519）的 recipient 封装协议。 |
| 清单仅认证 `master` 摘要 | `Core/Sources/VaultCore/SyncStore.swift:34-61` | 共享箱使用显式 manifest v2，覆盖 Owner 签名、成员目录、角色、`dirSeq`、前序哈希与 `epoch`。 |
| SEP 硬件密封特性 | `docs/vault-format.md:44-59` | 硬件私钥不可离机，在共享箱中对其他成员永久不可用，因此直接禁用。 |

---

## 3. 双通道共享架构（iCloud + Google Drive）

| 通道 | 底层机制 | 存储层权限 | 客户端密码学层（一致） |
|---|---|---|---|
| **iCloud（CloudKit）** | `CKShare` + Shared Database | `.readOnly`（`viewer`）/ `.readWrite`（`owner` 与 `editor`）+ 推送唤醒 | Owner 签名目录 + 成员设备公钥封装 `SharedVEK` + 作者签名 + 仅 Owner 可签墓碑 |
| **Google Drive** | 普通共享文件夹（`drive.file`） | `reader` / `writer` / `owner` + `changes.list` 增量拉取 | 同上；非授权/非 Owner 签名的目录或墓碑修订一律被客户端拒绝 |

> **存储层 vs 密码学层分工**：CloudKit 的 `.readWrite` 与 Drive 的 `writer` 均无法在服务端区分「允许写但不允许删文件」，因此**逻辑删除（墓碑）由客户端验签强制拦截**；若恶意 `editor` 在存储层物理删对象，Owner 及其他成员仍受本地不可变 SQLite 历史与 `.zvbackup` 保底。

---

## 4. 密码学与安全协议设计

### 4.1 身份与换机恢复（防死锁）
- **Owner 管理签名私钥（Ed25519）**：每个共享箱生成专属管理签名私钥，保存在 **Owner 个人主箱**内，随个人同步和 `.zvbackup` 恢复；Owner 换机只需解锁个人箱，不会锁死共享箱。
- **成员设备密钥**：每台成员设备生成独立密钥对（X25519 加密 + Ed25519 签名），经 Owner 带外核验设备公钥二维码/指纹后写入目录。

### 4.2 单一信任根、签名目录与防回滚
- **信任根钉扎**：成员加入时带外核对并钉扎 **Owner 公钥指纹 + `vaultID`**（对应 02 的 `VaultDiscoveryCredential.sharedInvite`）。
- **签名目录（存放于 02 的 `ext/<dir-object>`，不受 16 KiB 上限约束）**：每次成员变动或轮换产生新目录，由 Owner 签名覆盖 `domain || vaultID || dirSeq || prevDirHash || epoch || ownerPubKey || members[deviceID, encPubKey, signPubKey, role]`。
- **防回滚与版本门槛**：客户端持久化已见最高 `dirSeq` 与 `prevDirHash`，拒绝倒退或断链；旧版个人客户端遇到 manifest v2 共享箱**直接拒绝读写**。

### 4.3 角色强制与 Key Epoch 轮换
- **作者签名**：每条共享修订由作者设备私钥签名（覆盖 `vaultID || epoch || revisionID || parentIDs || isTombstone || ciphertextHash`）：
  - `owner`：允许全部读写与 `isTombstone == true`；
  - `editor`：仅允许 `isTombstone == false`；非 Owner 墓碑修订被所有客户端直接拒绝；并发编辑保留双分支，历史不可变可一键回滚；
  - `viewer`：只读，任何写入签名均被拒绝。
- **移出成员轮换（对齐 02）**：Owner 发布 `dirSeq + 1` 并推进 `epoch + 1`，用新 `SharedVEK` 为剩余成员重新封装，活跃条目写入新路径 `e/<epoch+1>/r/<uuid>`（不覆盖旧对象）；客户端拒绝旧 `epoch` 新写入，UI 提示 Owner 轮换受影响的上游密码/Token。

### 4.4 条目边界
- **允许**：登录凭据、TOTP、安全笔记、API Token、环境变量、明确允许共享的软件 SSH 密钥。
- **禁止**：硬件 Key（SEP SSH / 设备绑定通行密钥，新建与移入均拦截并引导至个人箱）、本机生物识别/设备解锁信封、共享主密码。

---

## 5. 对 02 号方案的依赖与分阶段实施

**前置依赖**：提案 02 的 `P0`（章程修订）、`P1`（同步抽象 + 不可变清单）、`P2`（Google Drive 基础）与 `P3`（`CKShare`、`drive.file` 共享文件夹、`e/<epoch>/` 与 `ext/` 布局）。

1. **阶段 1（只读共享 `owner + viewer`）**：落地远端公钥封装、Owner 签名目录、信任根钉扎、硬件 Key 拦截与 `epoch` 轮换，在 `CKShare` 与 Google Drive 共享文件夹跑通发布→订阅→移出轮换。
2. **阶段 2（开放 `editor`：CRU 不可删）**：开启作者签名校验、客户端拦截非 Owner 墓碑修订、并发分支冲突 UI 与历史版本一键回滚。
3. **阶段 3（体验完善）**：扫码加成员/加设备流程与共享箱 AutoFill 集成。
