# 提案 02：多后端加密同步架构（iCloud + Google Drive）

## 1. 已拍板决策与核心结论

- **后端范围**：仅支持 **iCloud（CloudKit）** 与 **Google Drive**；单箱仅绑定一个活跃后端，**不做双写**。
- **章程前置**：`docs/constitution.md:28` 当前限定同步对象进入 CloudKit Private Database；接入 Google Drive 前**必须先修订该条款**。
- **不可变清单协议**：将清单改为不可变对象（`manifests/<manifest-hash>.json`），彻底解除对后端原子 `If-Match` CAS 的依赖，同时原生契合 CloudKit 与 Google Drive。
- **Google Drive 个人箱 vs 共享箱**：个人箱放 `appDataFolder`（`drive.appdata`，隐藏防误删）；共享箱（提案 03）因 `appDataFolder` 不可共享，使用普通共享文件夹（`drive.file`），叠加客户端签名校验。
- **抽象边界**：`SyncBackend` 以「整轮交换（`exchange`）+ 发现（`discover`）+ 后台暂存（`stage`）」为边界，完整保留 `CKSyncEngine` 的推送与锁箱暂存语义。

---

## 2. 现状与代码证据

| 模块/机制 | 代码位置 | 核实事实 |
|---|---|---|
| `SyncStore` 耦合边界 | `Core/Sources/VaultCore/SyncStore.swift:1-32,83-92` | 未 `import CloudKit`，`SyncState.checkpoint` 为 `Data?`，修订/清单/游标同事务提交；但直接引用 `CloudRevisionBuffer` 且 `VaultSyncError` 文案写死 iCloud。 |
| `CKSyncEngine` 收发模型 | `Core/Sources/VaultCore/CloudVaultSync.swift:192-221,261` | `checkpoint` 存 `CKSyncEngine.State.Serialization` JSON；单条 16 MiB、每轮 64 MiB / 16,384 条为接收缓冲区上限；当前 `exchange` 要求全部待发项确认才返回。 |
| 账号绑定与提交校验 | `Core/Sources/VaultCore/CloudVaultSync.swift:29-36,130-160,290-295` | 同步状态绑定容器与 iCloud 用户；提交前二次核对状态，账号变更或会话撤销则拒绝提交。 |
| 同修订 ID 密文字节不一致 | `Core/Sources/VaultCore/VaultStore.swift:119-123,141-150`、`Model.swift:287-293` | AES-GCM 随机 nonce 且首次导入/规范化会重加密同 ID 修订——遇到远端同名对象**必须回读解密比对**，不能直接当幂等成功。 |
| 清单 v1 | `Core/Sources/VaultCore/SyncStore.swift:34-61` | 仅包含 `master` 信封与 VEK 加密认证的 `identity`。 |

---

## 3. 双后端对比与同步铁律

| 维度 | **iCloud / CloudKit（默认）** | **Google Drive（新增）** |
|---|---|---|
| **认证与凭证** | 系统 Apple ID（零配置） | OAuth 2.0 + PKCE（`ASWebAuthenticationSession`），Token 仅存 Keychain（`WhenUnlockedThisDeviceOnly`） |
| **最小权限 Scope** | CloudKit 容器权限 | 个人箱：`drive.appdata`；共享箱：`drive.file`（按需增量授权） |
| **增量拉取** | 推送通知 + `CKSyncEngine` change token | `changes.list`（`startPageToken`）+ 游标失效时全量列举兜底 |
| **共享箱承载（03）** | CloudKit Shared Database（`CKShare`） | Google Drive 共享文件夹（权限 + 客户端签名强校验） |

**所有后端共享 5 条契约**：① 上传前客户端 AEAD 加密（服务端零知识）；② 删除写墓碑、并发保留双分支、父闭包完整才发布；③ 并发改主密码保留冲突交由用户 `PasswordChoice`；④ 核对命名空间 → 整批验签 → 单事务提交，失败保底；⑤ 同步协议、密文格式与备份格式版本独立演进。

---

## 4. 架构设计

### 4.1 协议抽象（对齐 01 状态展示与 03 共享箱发现）

```swift
public enum SyncBackendKind: String, Codable, Sendable {
    case cloudKit
    case googleDrive
}

public enum SyncErrorKind: String, Sendable {
    case retryable, auth, conflict, quota, permanent // 供 01 VaultSyncState 直接消费
}

public enum VaultDiscoveryCredential: Sendable {
    case masterPassword(String)                       // 个人箱
    case sharedInvite(ownerFingerprint: Data)         // 共享箱（03）
}

public protocol SyncBackend: Sendable {
    var kind: SyncBackendKind { get }
    var capabilities: SyncBackendCapabilities { get }

    /// 稳定命名空间（CloudKit: container+user；Google Drive: google-sub + rootFolderID）
    func probeNamespace() async throws -> SyncNamespace
    func discover(name: String, credential: VaultDiscoveryCredential) async throws -> DiscoveredVault
    func stageBackground(box: Box, state: SyncState) async throws -> SyncDelta?
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit) async throws -> SyncExchangeResult
}
```

- **命名空间与令牌解耦**：`SyncState` 绑定 `google-sub` + 根目录 ID，**不绑定 Access/Refresh Token**；Token 刷新平滑续传，切换 Google 账号则按账号不符拦截。Token 绝不进入 SQLite、日志、`.zvbackup` 或同步密文。

### 4.2 对象布局与不可变清单契约（对齐 03）

```text
<vault-root>/v2/vaults/<vault-hash>/
  manifests/<manifest-hash>.json  # 不可变清单对象（含父清单哈希，无覆盖竞态）
  e/<epoch>/r/<revision-uuid>     # 不可变修订密文（个人箱默认 epoch=0；03 轮换写 epoch+1）
  ext/<object-id>                 # 外置大对象（承载 03 成员目录，解除 16 KiB 上限）
```

1. **不可变清单**：每次改主密码或 03 推进目录写入新清单；客户端构建清单有向图，单末端收敛，双末端走 `PasswordChoice` 写合并清单。
2. **增量与兜底**：常规走 `changes.list`（`pageToken` 存 `SyncState.checkpoint`）；首次发现/游标失效走 `vault-root` 全量列举求差（分页 `nextPageToken` 不作永久水位）。
3. **同名修订回读校验**：远端已存在同名 `e/<epoch>/r/<uuid>` 时，必须回读 → AEAD 解密 → 按 `History.insert` 比对，一致/兼容才确认，冲突/篡改拒绝提交。
4. **有界分批**：单条 ≤ 16 MiB，单轮收发 ≤ 64 MiB / 16,384 条；上传按父→子拓扑分批确认，接收按父闭包完整后单事务提交。
5. **严格版本门槛**：清单与修订显式声明格式版本；旧客户端遇到不识别的共享箱版本直接拒绝读写。

---

## 5. 迁移与 CLI 边界

- **iCloud ↔ Google Drive 迁移**：解锁且无未解决冲突 → 暂停旧后端 → 完成目标后端认证与命名空间探测 → 重置 `confirmed` 按有界父闭包分批上传（断点续传）→ 首轮完整校验提交后保留旧远端数据供回滚。
- **CLI 边界**：同步编排与解密提交留在 Swift `VaultCore`，Go CLI 不直连 CloudKit 或 Google Drive。

---

## 6. 分阶段实施建议

1. **P0（前置治理）**：修订 `docs/constitution.md:28` 允许经客户端认证加密的 CloudKit 与 Google Drive 后端。
2. **P1（零回归抽象）**：解除 `SyncStore` 的 iCloud 耦合，引入 `SyncBackend`、`SyncErrorKind`、不可变清单兼容读取与 `CloudKitBackend` 适配；完成双机真实 CloudKit 推送、锁箱暂存、暂停、中断与冲突验收。
3. **P2（Google Drive 个人箱）**：接入 OAuth PKCE（`drive.appdata`）、`GoogleDriveSyncBackend`、`changes.list`、同名回读校验与有界迁移。
4. **P3（共享通道）**：配合提案 03 落地 `drive.file` 增量授权、Google Drive 共享文件夹与 CloudKit `CKShare` 及 `ext/` 对象支持。
