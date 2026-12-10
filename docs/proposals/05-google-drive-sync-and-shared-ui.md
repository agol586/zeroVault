# Google Drive 同步架构重构与 SharedVault 端到端落地最终方案

## 一、核心架构决策（已确认）

1. **内置官方 Google OAuth Client ID + 高级自定义覆盖**
   - 沿用项目现有 `macOS/Signing/Defaults.xcconfig` / `Cloud.local.xcconfig` 约定，新增构建期变量 `ZV_GOOGLE_DRIVE_CLIENT_ID` → 注入 `Info.plist`（`ZVGoogleDriveClientID`）；
   - 普通用户零配置直连 Google Drive 登录；**「高级」折叠区保留自定义 Client ID 覆盖**（供自托管/团队私有部署），采用显式「编辑 / 保存 / 恢复默认」，彻底杜绝密码器自动填充串扰。
   - **安全与隔离本质**：OAuth Client ID 仅标识「ZeroVault 应用」，不含 Client Secret（RFC 8252 Public Client + PKCE `S256` + `ASWebAuthenticationSession`）。每个用户用自己的 Google 账号登录，Token 仅存本机 Keychain，数据 100% 落在各自网盘，用户间及开发者均不可见。
   - **个人箱与共享箱共用同一 Client ID（增量 Scope）**：个人箱仅申请 `drive.appdata`（隐藏 `appDataFolder`），启用共享箱时才通过 `include_granted_scopes=true` 增量追加 `drive.file`（普通 `ZeroVault-<uuid>` 文件夹）。因同属一个官方 Client ID，共享方分享文件夹后，接收方可自动发现，无跨 App 404 问题。
   - **成本与合规基线**：`drive.appdata` 与 `drive.file` 均为非敏感 Scope（无需 CASA 审计）；需完成 Google OAuth Production Brand Verification（隐私政策页面 + 独立 Debug/Release GCP 项目 + Per-User Quota 限流保护）；Apple 4.8 豁免（非账号登录）；零开发者服务器、非 GDPR Data Processor。

2. **四层清晰边界（彻底解耦）**
   - **第 1 层：全局云账号管理（App 级）** — iCloud / Google Drive 账号状态、非致命 `accountProfile()` 身份展示、Scope 状态与 `drive.file` 增量授权、高级 Client ID 覆盖；不随 `model.epoch` 关闭。
   - **第 2 层：当前个人保险箱同步设置（Per-Vault 级）** — 仅管当前已解锁 Vault 的同步开关、立即同步、后端迁移与主密码冲突；不混入 OAuth 编辑或其他箱查找；仅本弹窗随 `model.epoch` 关闭。
   - **第 3 层：从云端添加个人保险箱（全局入口）** — 挂在侧边栏「添加保险箱」与引导页；**先免密按 UUID 比对**本地 `store.list()` 与远端 `remoteManifests()` 并展示关键元数据，再按主密码零知识发现未导入箱；导入 Vault B 仅追加列表并询问是否切换，不静默锁定当前 Vault A。
   - **第 4 层：共享保险箱（SharedVault · 独立密钥与协同体系）** — 独立设备密钥（Keychain `WhenUnlockedThisDeviceOnly` + `SecAccessControl`）、内存 `SharedSession` 随 `model.lock()` 同步清零、双向 20 位核对码配对、HPKE 分发 epoch 密钥、完整成员状态机与 Drive 权限冲突处理。

---

## 二、架构与流程全景图

### 1. Client ID、OAuth 权限与存储隔离

```mermaid
flowchart TB
    subgraph Config["1. OAuth Client ID 来源（公共客户端，无 Secret）"]
        Official["内置官方 Client ID（默认）<br/>ZV_GOOGLE_DRIVE_CLIENT_ID -> Info.plist"]
        Custom["高级：自定义 Client ID 覆盖<br/>UserDefaults（显式编辑/保存）"]
    end

    subgraph Auth["2. 用户 Google OAuth（直连 Google，无开发者服务器）"]
        PKCE["ASWebAuthenticationSession + PKCE (S256)"]
        Token["本机 Keychain 单条 Token<br/>(WhenUnlockedThisDeviceOnly)"]
    end

    subgraph Drive["3. 用户自己的 Google Drive（按 Scope 与目录严格隔离）"]
        subgraph Personal["个人箱 · Scope: drive.appdata（首次登录即授）"]
            AppData["隐藏 appDataFolder/"]
            VA["zv2/VaultA-UUID/<br/>独立 VEK-A + 主密码 A"]
            VB["zv2/VaultB-UUID/<br/>独立 VEK-B + 主密码 B"]
            AppData --> VA
            AppData --> VB
        end

        subgraph Shared["共享箱 · 增量追加 Scope: + drive.file（启用共享时才授）"]
            Folder["普通共享文件夹 ZeroVault-SharedUUID/"]
            Dir["ext/dir-seq（Owner 签名目录 + HPKE 密钥包）"]
            Rev["e/epoch/r/rev-id（作者签名 + epoch 密文）"]
            Folder --> Dir
            Folder --> Rev
        end
    end

    Official --> PKCE
    Custom -.覆盖.-> PKCE
    PKCE --> Token
    Token -->|"drive.appdata"| AppData
    Token -.增量授权 include_granted_scopes=true.-> Folder
```

### 2. SharedVault 跨用户协作时序

```mermaid
sequenceDiagram
    autonumber
    participant A as Owner A (ZeroVault)
    participant GD as Google Drive (同一官方 Client ID)
    participant B as Member B (ZeroVault)

    Note over A,B: 前提：A、B 各自已登录个人同步（仅 drive.appdata，个人箱完全隔离）

    rect rgb(35, 55, 75)
    Note over A,GD: 阶段 1：Owner A 创建共享箱
    A->>GD: 增量授权 drive.file（升级同一份 Token）
    A->>A: 生成 SharedAdminKey 存入 A 个人箱<br/>生成本机 SharedDeviceIdentity 存入 Keychain
    A->>GD: 创建 ZeroVault-SharedUUID + 发布 ext/dir-1
    A->>GD: 在 Google Drive 将该文件夹共享给 B
    end

    rect rgb(45, 65, 55)
    Note over A,B: 阶段 2：Member B 发现与双向核对（此时 B 无法解密）
    B->>GD: 增量授权 drive.file
    GD-->>B: sharedVaults() 自动发现 ZeroVault-SharedUUID（待配对）
    A-->>B: 线下/可信渠道发 SharedInvite 二维码 + 20 位核对码
    B->>B: 核对 20 位码 -> 钉扎 SharedTrust -> 等待 Owner 批准
    B-->>A: 发 B 设备公钥二维码 + 20 位核对码
    end

    rect rgb(60, 50, 75)
    Note over A,B: 阶段 3：Owner A 批准与协作
    A->>A: 核对 B 核对码 -> 赋予 Editor/Viewer -> HPKE 封装 epoch 密钥
    A->>GD: 发布 ext/dir-2（签名链指向 dir-1）
    B->>GD: 拉取并验签 ext/dir-1..2 -> 解包 epoch 密钥 -> 已加入可用
    end

    rect rgb(75, 45, 45)
    Note over A,B: 阶段 4：移出成员（轮换）
    A->>GD: 移出 B -> epoch + 1 重加密活跃条目 -> 发布 ext/dir-3
    B->>GD: 刷新检测到 notMember 或 Drive 权限撤销（files.get 复核）
    B->>B: 切入 revoked -> 清零内存密钥 + 清理 SharedAutoFill
    end
```

### 3. 同 Client ID 与不同自建 Client ID 的共享互通对比

```mermaid
flowchart LR
    Q{"A 与 B 使用的<br/>OAuth Client ID 是否相同？"}
    Q -->|"相同<br/>(内置官方 ID 或同团队自建 ID)"| Same["drive.file 允许访问同应用创建的共享目录"]
    Same --> Auto["B 端 sharedVaults() 自动发现<br/>ZeroVault-SharedUUID<br/>无需 Google Picker"]

    Q -->|"不同<br/>(A、B 各自在 GCP 建了不同 ID)"| Diff["Google drive.file 按 App 隔离"]
    Diff --> Fail["B 端即使粘贴 Folder ID<br/>Drive API 仍返回 404"]
    Fail --> Fix["只能改用同一 Client ID<br/>或额外接入 Web Google Picker"]
```

---

## 三、待解决的原始问题清单

1. **密码器自动填充清空 Google 账号状态**：`CloudSettings.googleDriveContent` 将「OAuth 客户端 ID」`TextField` 与「查找云端保险箱」`SecureField` 放在同一 `Form` 中；触发密码器填充主密码时，上方 `clientID` 被误当作用户名覆盖/清空，触发 `.onChange` 立即写入 `UserDefaults` 并将 `googleDrive = nil`、`googleDriveSignedIn = false`。
2. **层级边界混淆（全局 vs 单箱 vs 导入）**：底层已实现「全局 OAuth 账号 + 逐箱独立 `SyncState`/VEK/主密码」，但 UI 把全局账号配置、当前箱同步设置、按主密码从云端导入新箱揉在同一个挂在当前箱名下的 `CloudSettings` 弹窗中。
3. **跨箱发现与破坏性切换**：在 Vault A 打开云同步弹窗输入 Vault B 的主密码查找并下载后，UI 直接调用 `model.select(box)` 静默 `lock()` 当前正在使用的 Vault A 并强行切换。
4. **SharedVault 链路未跑通**：`VaultCore` 仅有密码学与传输层的单元测试；缺少 `drive.file` 增量授权入口、Drive 加入者 Folder ID/链接解析、`sharedChannel` 公开接口、设备私钥 Keychain 持久化、`VaultWorkspace` 编排层以及全部 macOS 界面（`SharedPairingViews.swift` 目前为 0 引用孤立视图）。

---

## 四、四层目标架构细则

### 第 1 层：全局云账号管理（App 级）
- **职责**：管理同步后端的账号级凭据与权限状态，与具体某个 Vault 解耦。
  - **iCloud**：展示容器与系统账号状态。
  - **Google Drive**：
    - OAuth Client ID 采用「查看态 + 显式编辑/保存」模式（支持内置默认 Client ID + 高级自定义覆盖），移除 `onChange` 即时覆盖 `UserDefaults` 与重置登录态；
    - 展示当前已登录 Google 账号信息：保持 `probeNamespace()` 仅查 `permissionId` 不受影响，新增独立非致命 `accountProfile()`（`emailAddress` / `displayName` 均可选，缺失时降级为脱敏 `permissionId`，仅内存展示、不落 SQLite/日志/备份）；
    - 展示当前已授权的 Scope 状态（`drive.appdata` 个人箱 / `drive.file` 共享箱），支持按需触发 `drive.file` 增量授权。
  - **窗口生命周期**：全局云账号弹窗不随 `model.epoch`（锁箱/切箱）强制关闭；切换查看不同后端状态不静默修改默认同步偏好。

### 第 2 层：当前个人保险箱同步设置（Per-Vault 级）
- **入口**：当前已解锁 Vault 的操作菜单 / 侧边栏同步状态项（仅本弹窗随 `model.epoch` 关闭）。
- **职责**：仅管理**当前箱**的同步生命周期（开启同步、暂停同步、立即同步、iCloud ↔ Google Drive 迁移、本箱主密码冲突解决）。
- **多箱不同主密码原则**：每箱独立 VEK 与主密码信封，同步过程仅使用当前已解锁会话的 VEK，不涉及任何其他 Vault 的主密码。
- **隔离约束**：本视图内绝不混入 OAuth Client ID 编辑表单，也不混入「从云端查找其他保险箱」的主密码输入表单。

### 第 3 层：从云端添加个人保险箱（全局入口）
- **入口**：侧边栏底部「添加保险箱」操作区（与「新建保险箱」「从备份恢复」并列）以及空库/未解锁引导页（不随 `model.epoch` 强制关闭）。
- **职责**：选择已登录的云后端（iCloud / Google Drive），先**免密按 UUID 比对**展示云端概况与关键元数据，再通过独立表单输入某箱主密码进行零知识发现与导入。
- **云端 Vault 列表关键元数据（零知识安全，不修改密文格式）**：

| Vault 状态 | 记录数 | 最后修改时间 | 同步时间 |
| --- | --- | --- | --- |
| **已在本机的个人箱 / 已加入的共享箱** | 精确**记录数**（本地 `SyncState.itemCount` / 共享注册表缓存，仅存本机 SQLite，绝不上传） | 本地最新条目修改时间（与云端 `modifiedTime` 取新） | **最后同步时间**（`SyncState.lastSyncedAt`，每次同步提交后写入） |
| **云端未导入的加密箱（免密阶段）** | 诚实显示 **N 个云端修订**（因零知识加密且修订含更新/删除，不伪装为活跃条目数；导入解锁后立即显示精确记录数） | Google Drive `files.list` 附带 `modifiedTime` 聚合的**云端最后修改时间** | 标注「未导入本机」 |

- **跨箱与多主密码交互**：
  - 明确提示「因零知识加密，每次输入主密码仅解开匹配该密码的未导入保险箱」；
  - 下载 Vault B 成功后仅加入 `model.boxes` 列表，弹出明确提示「已添加「Vault B」，是否立即切换？」，**不静默锁定当前正在使用的 Vault A**；
  - 若匹配到的箱已在本机，显示「本机已有」并提供可选的「切换」操作。

### 第 4 层：共享保险箱（SharedVault · 独立密钥与协同体系）
- **密钥与解锁门禁（对齐章程原则一、二）**：
  - 本机设备密钥对（`SharedDeviceIdentity`：X25519 + Ed25519）持久化在 Keychain（`WhenUnlockedThisDeviceOnly` + `SecAccessControl` 用户存在/生物识别保护），运行时仅持有内存 `SharedSession`；
  - `model.lock()`、锁屏、睡眠、空闲超时必须同步销毁 `SharedSession`、清零内存密钥并调用 `SharedAutoFill.clear`；
  - Owner 管理签名私钥（`SharedAdminKey`）继续存于 Owner 个人箱条目（`zerovault-shared-admin:<vault-id>`），随个人箱同步与备份迁移。
- **箱名处理（兼容现有 v1 协议）**：
  - 现有 `SharedDirectoryPayload` v1 与 `SharedInvite` 不含明文箱名；短期保持密文格式零破坏，加入向导允许 Viewer/Editor 设置本地显示名称（默认 `共享箱 · <uuid前6位>`）并支持本地重命名。
- **传输、发现与 `drive.file` 边界**：
  - **与个人箱零干扰**：个人箱在隐藏 `appDataFolder`（`drive.appdata`），共享箱在普通 Drive 文件夹 `ZeroVault-<uuid>`（`drive.file`），存储、游标、密钥完全隔离。
  - **增量授权**：个人登录仅申请 `drive.appdata`；仅在创建/加入/扫描共享箱时触发 `authorizeSharing` 增量申请 `drive.file`（`include_granted_scopes=true`）。
  - **同 Client ID vs 自建 BYO Client ID**：
    - 双方使用同一 OAuth Client ID（推荐应用内置官方 Client ID）时，`sharedVaults()` 可直接自动发现他人共享来的 `ZeroVault-<uuid>` 文件夹，展示为「待加入的共享保险箱」；
    - 双方使用不同自建 Client ID 时，Google `drive.file` 按 OAuth App 隔离，即使粘贴 Folder ID 也会返回 404；API 解析需识别该错误并向用户给出明确指引。
  - **取消共享探测**：全量 `files.list` 返回空或缺失已知 `ext/dir-<seq>` 时，必须二次探测 `files.get(folderId)`，避免把「权限被撤销/文件夹被删」误判为空保险箱。
  - CloudKit：复用现有 `CloudKitSharedStore`。
- **加入者端到端状态机（已登录 GD 后收到他人共享）**：
  1. `未授权共享权限`：仅有 `drive.appdata`，看不到共享文件夹 → 点击「发现/加入共享箱」触发 `drive.file` 增量授权；
  2. `已发现 / 待配对`：看到远端 `ZeroVault-<uuid>`（自动发现或粘贴链接/Folder ID），尚未钉扎 `SharedTrust` → 无法解密，引导扫描/粘贴 Owner 邀请并核对 20 位 `checkCode`；
  3. `已钉扎 / 等待 Owner 批准`：已钉扎 `ownerFingerprint`，但远端目录尚未包含本机设备公钥（`notMember`）→ 展示本机设备公钥二维码与核对码发给 Owner，支持刷新检查；
  4. `已加入 / 可用`：Owner 将本机加入目录并发布新 `ext/dir-<seq>` → 拉取目录链验签通过、解出 epoch 密钥、解密条目。若 ZeroVault 角色为 `Editor` 但 Drive 文件夹为只读（`canAddChildren == false`），可读不可写并明确提示联系 Owner 在 Drive 开放编辑权限；若 Drive 可写但 ZeroVault 角色为 `Viewer`，密码学层强制禁写；
  5. `已被移出`：Owner 移出并推进 `epoch + 1` 或取消 Drive 文件夹共享 → 刷新检测到 `notMember`/`keyUnavailable`/目录不可访问，立即清零内存密钥并调用 `SharedAutoFill.clear`，界面展示已移出状态。
- **本地编排（`SharedVaultStore` + `VaultWorkspace`）**：
  - 持久化共享箱注册表（`vaultID`、`localName`、`backend`、`location`、`role`、`SharedTrust` 钉扎状态、加入阶段状态、增量 `checkpoint`，以及仅存本机的元数据摘要 `itemCount`、`lastModifiedAt`、`lastSyncedAt`）；
  - 统一驱动创建、自动发现待加入、配对加入、拉取目录链验签、按 epoch 解密修订、Editor/Owner 写入、Owner 删条目与移出成员（推进 `epoch + 1` 并返回 `SharedRotationReport.notice`）；
  - 锁箱或成员被移出时清理内存密钥并调用 `SharedAutoFill.clear`。
- **macOS UI**：
  - 侧边栏区分「个人保险箱」与「共享保险箱」（含「待加入 / 等待批准 / 已移出」状态展示）；
  - 接入 `SharedPairingCodeView` / `SharedPairingEntryView` 完成建箱、加箱与核对码确认；
  - 成员管理面板（Owner 增删成员、设 Editor/Viewer 角色、展示轮换提醒）；
  - 角色权限、Drive 只读冲突与硬件 Key 禁止提示。

---

## 五、信任边界与失败恢复

| 场景 | 信任边界 | 失败与恢复路径 |
| --- | --- | --- |
| 密码器误填 / 非法 Client ID | OAuth 配置不与密码框同表单 | 拒绝覆盖 `UserDefaults`，保留 Keychain Token，原登录态不受影响 |
| 账号 profile 查询失败 | `accountProfile()` 独立于 `probeNamespace()` | 降级显示脱敏 `permissionId`，不阻断个人同步 |
| 个人箱跨箱下载 | 每箱独立 VEK，UUID 免密区分本地/远端 | 导入仅追加列表，不强锁当前已解锁箱 |
| 共享箱本地解锁 | `SharedDeviceIdentity` 受 Keychain 访问控制，内存仅持 `SharedSession` | 锁箱/锁屏/睡眠立即清零会话与 `SharedAutoFill` |
| 共享文件夹权限撤销 | 全量列举为空时以 `files.get(folderId)` 复核 | 识别权限撤销/删除并切入 `revoked`，清零本地会话，不误当作空库 |
| 跨自建 Client ID 404 | `drive.file` 按 OAuth App 隔离 | 明确提示共用同一 OAuth Client ID，不静默重试或污染状态 |

---

## 六、里程碑与任务拆分

### 里程碑 1：个人 Google Drive 同步止血与三层架构重构（可独立验收发布）
- [01-fix-oauth-autofill-and-account-identity.md](../../.scratch/sync-architecture-and-shared-ui/issues/01-fix-oauth-autofill-and-account-identity.md)（内置官方 Client ID + 高级自定义、修复密码器清空、非致命账号摘要）
- [02-split-cloud-account-vault-sync-and-cloud-import.md](../../.scratch/sync-architecture-and-shared-ui/issues/02-split-cloud-account-vault-sync-and-cloud-import.md)（三层 UI 拆分 + 免密 UUID 区分与关键元数据展示 + 非破坏性导入）

### 里程碑 2：SharedVault 端到端打通与 macOS 界面接入
- [03-shared-vault-oauth-scope-and-channel-api.md](../../.scratch/sync-architecture-and-shared-ui/issues/03-shared-vault-oauth-scope-and-channel-api.md)（增量授权 + 通道暴露 + `files.get` 撤销探测 + Keychain 门禁设备私钥）
- [04-shared-vault-store-and-workspace-orchestration.md](../../.scratch/sync-architecture-and-shared-ui/issues/04-shared-vault-store-and-workspace-orchestration.md)（注册表 + 加入状态机 + `SharedSession` 锁箱清理 + 本地显示名与元数据）
- [05-shared-vault-macos-ui-and-pairing-flow.md](../../.scratch/sync-architecture-and-shared-ui/issues/05-shared-vault-macos-ui-and-pairing-flow.md)（侧边栏分区 + 建箱/加箱/配对/成员管理 + 只读权限冲突提示）
- [06-shared-vault-tests-and-docs-sync.md](../../.scratch/sync-architecture-and-shared-ui/issues/06-shared-vault-tests-and-docs-sync.md)（SharedVault 端到端测试 + 文档同步更新）
