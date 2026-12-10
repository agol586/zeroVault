# 个人云同步与 macOS 共享箱分层架构方案

## 一、产品边界与核心决策

1. **后端职责清晰分离**
   - **Google Drive：专注个人箱同步（`drive.appdata`），放弃共享箱。**
     - 原因：Google `drive.file` 属于「按用户 × 按文件」授权，无法稳定支持跨账号共享文件夹内持续新增密文修订对象（Picker 选文件夹也不递归授权新文件），而升级 `drive.readonly`/`drive` 会触发 Restricted Scope 与高额 CASA 审计。
   - **iCloud CloudKit：同时支持个人箱（Private Database）与 macOS 共享箱（`CKShare` Shared Database）。**
     - 仓库已具备 `CloudKitSharedStore`（`ZeroVaultS1-<uuid>` Zone 级 `CKShare`），原生支持跨 Apple ID 读取已有与后续新增对象，零 CASA 审计、零 Picker、零自建服务端。
   - **架构分层与接口抽象**：所有共享密码学、注册表、会话管理与 UI 均只依赖抽象协议（`SharedTransportProvider` / `SharedObjectStore`），**不耦合 CloudKit**；未来引入 Cloudflare Workers + R2、S3/WebDAV 或 Git 私有仓库作为跨平台团队共享后端时，只需新增一个传输适配器即可零侵入接入。
2. **首版交付范围（聚焦可控）**
   - **里程碑 1（个人云同步，可独立发布）**：iCloud + Google Drive 个人箱同步，每箱独立主密码、VEK 与同步绑定，保持单活跃后端、迁移断点续传与回退；移除可被密码器误填的 Client ID 输入框；拆分全局云账号、当前箱同步与从云端添加三层入口。
   - **里程碑 2（macOS 只读共享箱）**：单台 Owner Mac 写入管理 + 受邀 Viewer Mac 在线解锁只读查看；复用共享 v1 签名成员目录、HPKE 密钥封装与 20 位核对码；配对使用复制/粘贴，首版共享凭据不进入 AutoFill。后续扩展 Editor、多端管理、跨平台后端（R2/S3）与共享 AutoFill 各自按需演进。

---

## 二、四层解耦架构与可扩展接口

```mermaid
flowchart TB
    subgraph L4["4. 界面层（macOS / SwiftUI）"]
        UI1["全局云账号页<br/>（iCloud / Google Drive 连接与摘要）"]
        UI2["当前个人箱同步页<br/>（开关 / 迁移 / 主密码冲突）"]
        UI3["从云端添加个人箱<br/>（UUID 比对 + 零知识导入）"]
        UI4["macOS 共享箱视图<br/>（建箱 / 配对 / 只读浏览 / 成员管理）"]
    end

    subgraph L3["3. 应用编排与会话层（VaultWorkspace + Store）"]
        Acct["CloudAccountCoordinator<br/>账号连接 / 换号作废在途请求 / 摘要"]
        PStore["VaultStore + SyncStore<br/>单箱 VEK / 本地 SyncState(itemCount, lastSyncedAt)"]
        SStore["SharedVaultStore + SharedSession<br/>注册表 / 信任钉扎 / 单对象轮换 / 锁箱回收"]
    end

    subgraph L2["2. 密码学与通道契约层（VaultCore · 后端无关）"]
        PCrypto["个人箱：Argon2id + VEK + 修订图 DAG"]
        SCrypto["共享箱：SharedVaultOwner / SharedVaultMember<br/>SharedTrust / SharedKeyring(HPKE) / SharedVaultChannel"]
        DevKey["SharedDeviceIdentityStore 协议<br/>（默认 Keychain + SecAccessControl）"]
    end

    subgraph L1["1. 传输与存储抽象层（可插拔后端）"]
        SyncProto["SyncBackend 协议（个人箱）"]
        ShareProto["SharedTransportProvider + SharedObjectStore 协议（共享箱）"]
        CK["CloudKitBackend<br/>个人 + CKShare 共享（首版）"]
        GD["GoogleDriveSyncBackend<br/>仅个人 drive.appdata（sharedVaults = false）"]
        Future["未来扩展（零改动上层）<br/>R2 / S3 / WebDAV / Git 私有库"]
    end

    UI1 --> Acct
    UI2 --> PStore
    UI3 --> PStore
    UI4 --> SStore

    Acct --> SyncProto
    PStore --> PCrypto --> SyncProto
    SStore --> SCrypto --> ShareProto
    SStore --> DevKey

    SyncProto --> CK
    SyncProto --> GD
    SyncProto -.扩展.-> Future
    ShareProto --> CK
    ShareProto -.扩展.-> Future
```

### 核心接口抽象（扩展契约）

| 抽象协议 / 组件 | 所在层 | 职责边界 | 首版实现 | 未来扩展方式 |
| --- | --- | --- | --- | --- |
| `SyncBackend`（已有） | 传输层 | 个人箱命名空间校验、清单列举、修订交换、后台拉取 | `CloudKitBackend`、`GoogleDriveSyncBackend` | 新增 R2/S3/WebDAV 实现 |
| `SharedObjectStore`（已有） | 传输层 | 共享位置内不可变对象的 `list` / `read` / `find` / `create` | `CloudKitSharedStore` | 只需实现 4 个字节读写方法 |
| `SharedTransportProvider`（新增） | 传输层 | 共享账号命名空间校验、创建共享位置、生成/接受后端分享邀请、列举 `SharedVaultRef`、构造 `SharedVaultChannel` | `CloudKitSharedTransport`（封装 `CKShare` + `CKAcceptSharesOperation`） | 新增后端只需实现分享授权与工厂方法，上层零改动 |
| `SharedDeviceIdentityStore`（新增） | 密码学层 | 本机 X25519/Ed25519 设备密钥对的持久化与访问控制 | `KeychainSharedDeviceIdentityStore`（`WhenUnlockedThisDeviceOnly` + `SecAccessControl`） | 测试用内存实现；跨平台可替换系统钥匙库 |
| `SharedVaultStore`（新增） | 编排层 | 按 `(backend, namespace, location, vaultID)` 绑定注册表、持久化 `SharedTrust` + 目录链 + 加密缓存 + 游标 | 唯一实现（完全后端无关） | 无需为新后端重写 |

---

## 三、个人云同步设计（里程碑 1）

```mermaid
flowchart TD
    Start["个人云同步"] --> Account["全局云账号"]
    Start --> Vault["当前箱同步"]
    Start --> Import["从云端添加"]

    Account -->|"登录或换号"| Verify["核对 scope、刷新凭据和账号命名空间"]
    Verify -->|"首次登录或原账号重连成功"| Connected["启用已验证的连接"]
    Verify -->|"取消、拒绝、部分授权或校验失败"| Keep["保留原连接"]
    Verify -->|"新账号验证通过并确认"| Pause["作废旧请求，暂停原箱同步，保留本机绑定"]
    Account -->|"退出"| Pause
    Pause --> Reconnect["连回原命名空间后恢复"]

    Vault --> Controls["管理已解锁箱的同步、迁移与主密码冲突"]
    Vault -->|"锁箱或切箱"| Close["关闭单箱同步页"]
    Controls -->|"迁移中断"| Resume["按已保存进度续传，或回退至原后端"]

    Import --> Compare["选择已连接后端并按 UUID 比对"]
    Compare -->|"同 UUID（本机已有）"| LocalInfo["显示本机名 + 记录数 + 最后同步时间，可切换"]
    Compare -->|"待导入（云端独有）"| Password["显示短 ID → 输入目标箱主密码"]
    Password -->|"有匹配"| Check["复核命名空间、UUID、名称和修订图"]
    Password -->|"无匹配"| Retry["显示原因，保留现有箱，可重试"]
    Check -->|"同名、不同 UUID"| Conflict["提示名称冲突，保留双方（源设备可用备份另名恢复）"]
    Check -->|"通过"| Commit["事务提交导入，当前箱保持解锁"]
    Commit --> Switch["用户显式决定是否切换"]
```

### 关键细节与已核实边界
1. **Google Drive OAuth 首发配置（彻底根治密码器串扰）**
   - 构建期通过 `macOS/Signing/Defaults.xcconfig` / `Cloud.local.xcconfig` 注入 **iOS 类型 OAuth Client ID**（RFC 8252 公共客户端、无 `client_secret`）与 `com.googleusercontent.apps.<ID>:/oauth2redirect` 回调，配合 macOS/iOS 原生 `ASWebAuthenticationSession` + PKCE（`S256`）。开发构建可使用本地配置指向独立测试 GCP 项目。
   - **移除发布界面中的 Client ID 输入框**，全局账号页仅保留连接、退出和账号摘要；缺少有效构建配置时提示 Google Drive 不可用。
   - **修复 `GoogleDriveAuth.swift` 遗留问题并清理死代码**：仅申请 `drive.appdata`，移除 `GoogleDriveScope.file`、`include_granted_scopes=true` 及 `GoogleDriveSyncBackend.swift` 中遗留的 `drive.file` 共享文件夹代码；Token 交换时严格校验响应包含所需 `scope` 与 `refresh_token`，防止 Partial Grant 或静默降级。
   - 账号摘要（`about?fields=user(emailAddress,displayName,permissionId)`）作为独立非致命查询，仅存内存展示；缺失或失败时降级为脱敏 `permissionId`，不阻断 `probeNamespace()` 与同步。
   - `GoogleDriveSyncBackend` 明确设置 `capabilities.sharedVaults = false`。
2. **三层界面分离与窗口生命周期**
   - **全局云账号页**与**从云端添加页**均不随 `model.epoch`（锁箱/切箱）关闭；仅**当前箱同步页**随锁箱/切箱关闭；浏览其他后端不静默修改默认同步偏好。
   - 换号、退出或监听到系统 `CKAccountChanged`（iCloud 账号退出/切换）前先核对新凭据；确认或生效后作废旧账号在途请求，保留本机数据、绑定与游标，旧箱暂停同步并提示重连原账号后恢复。
3. **本机元数据展示（零知识安全、双后端一致）**
   - 仅存本机 SQLite `cloud_state` 的 `SyncState` 向后兼容新增可选字段 `lastSyncedAt: Date?` 与 `itemCount: Int?`（**绝不上传云端**）：`itemCount` 统计活跃条目数（`value != nil`，排除删除墓碑），本机增删保存时刷新 `itemCount`，同步提交成功时刷新 `lastSyncedAt` 与 `itemCount`。
   - 「从云端添加」按 UUID 比对本地与远端：已在本机的箱显示「本机名称 + 记录数 + 最后同步时间」并提供切换；云端未导入的箱在验证主密码前只显示短 ID；导入 Vault B 不静默锁当前已解锁的 Vault A；同名不同 UUID 提示名称冲突并引导通过加密备份另名恢复。

---

## 四、macOS 只读共享箱设计（里程碑 2）

```mermaid
sequenceDiagram
    participant O as Owner (Mac A)
    participant T as SharedTransportProvider<br/>(首版：CloudKit CKShare)
    participant V as Viewer (Mac B)

    Note over O,V: 业务与密码学只依赖 SharedTransportProvider + SharedObjectStore

    O->>O: 解锁个人箱，保存 SharedAdminKey 与共享箱 UUID
    O->>T: 创建共享 Zone (ZeroVaultS1-UUID) 与私有 CKShare，发布并回读初始目录 ext/dir-1
    O->>T: 调用 macOS 原生 NSSharingService(.cloudSharing) 邀请指定 Apple ID（仅查看）
    O-->>V: 系统发出私有 CKShare 邀请 + 可信渠道发送 SharedInvite 与 20 位核对码
    V->>T: 点击邀请（userDidAcceptCloudKitShareWith）或粘贴链接 → CKAcceptSharesOperation 接受分享
    V->>V: 校验位置与箱 UUID，带外核对 20 位码 → 钉扎 Owner 指纹（SharedTrust）
    V-->>O: 发送本机 SharedDevicePublicKeys + 20 位核对码
    O->>O: 带外核对 Viewer 核对码
    O->>T: 发布并回读批准目录 ext/dir-2（HPKE 封装 keyring）
    V->>T: 刷新拉取并验签目录链 → 解包 epoch 密钥 → 打开只读共享箱

    opt Owner 移除 Viewer（单对象原子轮换）
        O->>O: 提交待发布条目并暂停本箱写入，持久化新目录字节
        O->>T: 仅发布 1 份新签名目录 ext/dir-3（移出设备 + epoch + 1 新密钥）
        Note over O,T: 旧 epoch 密文原地保留，不批量重写；后续新写入使用新 epoch
        O->>O: 回读校验确认后恢复写入，提示撤销不再需要的 CKShare 参与者与上游凭据
    end

    V->>T: 打开 / 回前台 / 手动刷新时在线复核目录
    alt 已验签最新目录移除了本设备
        V->>V: 回收 SharedSession、清零密钥，标记「已移出」
    else 暂不可访问、iCloud 失联或校验失败
        V->>V: 关闭会话，保留信任记录与游标，恢复连接后重新校验
    else 校验通过
        V->>V: 保持或恢复只读访问
    end
```

### 关键设计约束
1. **macOS 原生私有分享与系统接缝（CloudKit 首版）**
   - `macOS/ZeroVault/Info.plist` 启用 `CKSharingSupported = true`；`CloudKitSharedTransport` 与 `CloudKitBackend` 复用同一 `CKContainer` 实例，但协议完全独立。
   - `CKShare` 保持 `publicPermission = .none`（私有邀请）；创建共享 Zone 与 `CKShare` 支持幂等重试（若已存在则回读复用）。
   - Owner 侧通过 macOS 原生 `NSSharingService(named: .cloudSharing)` 邀请指定 Apple ID（只读权限）并管理参与者；Viewer 侧支持系统点击邀请回调（`NSApplicationDelegate.application(_:userDidAcceptCloudKitShareWith:)`）以及粘贴链接后经 `container.shareMetadata(for:)` + `CKAcceptSharesOperation` 接受分享。
2. **单对象原子轮换与完整历史目录链持久化**
   - 移出 Viewer 时，先完成待发布条目并暂停本箱写入，仅发布 **1 份** 推进 `epoch + 1` 的新签名目录（向剩余成员封装含历史与新 epoch 的 `SharedKeyring`），旧密文对象原地保留，后续写入使用新 epoch。
   - 精简 `SharedVaultOwner.remove`：仅接收 `liveTitles: [String]` 生成 `SharedRotationReport.notice`，不再输出批量重加密修订；发送前本地持久化待发目录字节，超时或响应丢失先回读确认再幂等重试，遇分叉/断链暂停写入并保留现场。
   - **完整历史目录链持久化**：因 `SharedRevisionCodec.open` 校验每条历史修订时需按其 `epoch` 查找对应的已验签目录（`SharedEpochDirectories`），本地注册表必须持久化完整历史目录链（至少每个出现过的 `epoch` 的最新已验签目录），重启重建 `SharedSession` 时先重放目录链再增量拉取。
3. **本地密钥门禁与会话生命周期**
   - `SharedDeviceIdentity` 通过 `KeychainSharedDeviceIdentityStore` 存入 Keychain（`WhenUnlockedThisDeviceOnly` + `SecAccessControl` 用户存在/生物识别保护），运行时仅持有内存 `SharedSession`。
   - 手动锁定、退出共享箱、锁屏、睡眠、空闲超时或切换/退出云账号（含 `CKAccountChanged`）时，立即回收 `SharedSession`、清零可控密钥缓冲区、取消挂起认证与同步任务并丢弃迟到结果。首版共享凭据不进入系统 AutoFill。
4. **撤销与暂时失联严格区分**
   - 仅当**已验签的最新目录移除了本设备**才标记「已移出」（再次加入须经 Owner 重新批准更高序号目录）。
   - 网络中断、iCloud 账号不可用、CKShare 暂不可访问或目录校验异常时，关闭当前会话但**保留信任记录、目录链、加密缓存与最后成功游标**，恢复后用完整目录链重新校验。
5. **本地显示名与透明告知**
   - 兼容现有 `SharedDirectoryPayload` v1（不含明文箱名），Viewer 加入时设置本地显示名并支持本地重命名。
   - 建箱时提示将原始资料保留在个人箱中；加入时提示 v1 会授予共享历史的读取权；移出后提示撤销 CKShare 参与者并按需轮换上游密码/Token。

---

## 五、信任边界与失败恢复

| 场景 | 信任边界 | 失败与恢复策略 |
| --- | --- | --- |
| 密码器自动填充 | 发布版无 Client ID 输入框 | 零串扰，不会篡改账号配置或登录态 |
| Google Partial Grant / 换号失败 | 核对实际返回 `scope`、`refresh_token`、命名空间后再提交 | 保留原 Keychain Token 与个人连接；换号确认后丢弃旧在途请求 |
| 跨箱导入与同名冲突 | 每箱独立 VEK，UUID 区分唯一身份 | 导入 B 保持 A 解锁；同 UUID 引导切换；同名不同 UUID 保留双方并引导备份另名恢复 |
| 共享箱设备私钥与会话 | Keychain `SecAccessControl` + 内存 `SharedSession` | 锁箱/锁屏/睡眠/超时/换号立即清零会话并取消挂起任务 |
| 目录发布中断或冲突 | 单对象发布 + 发送前持久化字节 + 不可变对象幂等校验 | 响应丢失先回读，缺失则用原字节重试；分叉/断链暂停写入等待核对 |
| 共享暂不可访问 vs 确认为已移出 | 目录链验签为唯一裁决依据 | 未验签移除前仅关闭会话并保留信任/游标；验签确认移除后立即清零并标「已移出」 |

---

## 六、里程碑与任务拆分

| 里程碑 | 任务单 | 交付与验收门槛 |
| --- | --- | --- |
| **里程碑 1：个人云同步**（可独立发布） | [01 首发 Google Drive 配置与账号状态](../../.scratch/sync-architecture-and-shared-ui/issues/01-fix-oauth-autofill-and-account-identity.md) → [02 拆分个人云同步入口与云端导入](../../.scratch/sync-architecture-and-shared-ui/issues/02-split-cloud-account-vault-sync-and-cloud-import.md) | 修复密码器清空、iOS 类型无 Secret OAuth 配置、三层 UI 拆分、本机元数据展示、多主密码无损导入；经签名真机验收后可独立发布 |
| **里程碑 2：macOS 只读共享箱**（分层抽象 + CloudKit 首版） | [03 共享传输抽象与 CloudKitSharedTransport](../../.scratch/sync-architecture-and-shared-ui/issues/03-shared-vault-oauth-scope-and-channel-api.md) → [04 SharedVaultStore 与单对象轮换](../../.scratch/sync-architecture-and-shared-ui/issues/04-shared-vault-store-and-workspace-orchestration.md) → [05 macOS 共享箱界面与配对流程](../../.scratch/sync-architecture-and-shared-ui/issues/05-shared-vault-macos-ui-and-pairing-flow.md) → [06 自动化测试、真机验收与文档同步](../../.scratch/sync-architecture-and-shared-ui/issues/06-shared-vault-tests-and-docs-sync.md) | 抽象 `SharedTransportProvider` 与 `SharedDeviceIdentityStore`，首版走 CloudKit `CKShare`；两台签名 Mac + 两个 Apple ID 完成建箱、分享、双向配对、只读查看、新增同步、移除轮换与锁箱回收真机验收 |
