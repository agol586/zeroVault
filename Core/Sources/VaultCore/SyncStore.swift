import Foundation
import CryptoKit

public enum SyncFormatIssue: LocalizedError, Equatable, Sendable {
    case localVault, remoteManifest, remoteRevision

    public var errorDescription: String? {
        switch self {
        case .localVault: "当前版本无法读取本机保险箱的部分数据。"
        case .remoteManifest: "当前版本无法读取云端保险箱的同步清单。"
        case .remoteRevision: "当前版本无法读取云端的部分条目历史。"
        }
    }
}

public enum VaultSyncError: LocalizedError, Equatable {
    case scopeRequired, configuration, account, signedOut, restricted, accountUnavailable, disabled, missing, remoteDataLost, interrupted, record, sizeLimit, unsupported, authRequired, storageFull, migration
    case passwords(SyncPasswordConflict)
    public var kind: SyncErrorKind {
        switch self {
        case .account, .signedOut, .restricted, .authRequired, .scopeRequired: .auth
        case .accountUnavailable, .interrupted: .retryable
        case .passwords: .conflict
        case .sizeLimit, .storageFull: .quota
        case .configuration, .disabled, .missing, .remoteDataLost, .record, .unsupported, .migration: .permanent
        }
    }
    public var errorDescription: String? {
        switch self {
        case .configuration: "同步服务尚未正确配置。"
        case .account: "同步账号与本箱绑定的账号不一致。请切回原账号。"
        case .signedOut: "请在系统设置中登录 iCloud，再重试同步。"
        case .restricted: "此设备的 iCloud 访问受到限制，请检查系统设置。"
        case .accountUnavailable: "暂时无法确认 iCloud 账号状态，请稍后重试。"
        case .disabled: "此保险箱已暂停同步。"
        case .missing: "未找到匹配的云端保险箱，请核对箱名和主密码。"
        case .remoteDataLost: "云端副本缺少已同步的记录。同步已暂停，本机数据已保留。请从加密备份恢复为独立副本，再为新箱启用同步。"
        case .passwords(let conflict) where !conflict.canUseCloud:
            "云端有多个主密码版本。可保留本机主密码，或在使用目标主密码的设备上解决冲突。"
        case .passwords: "两端的主密码信封不同。请选择保留本机或云端主密码，再次同步。"
        case .interrupted: "同步中断，已保留本机记录。可重新同步。"
        case .record: "云端记录无效或已被外部删除。已保留本机数据。"
        case .sizeLimit: "云端记录或本轮同步的数据超出大小上限。已保留本机数据和同步进度。"
        case .unsupported: "当前同步后端暂不支持此操作。"
        case .scopeRequired: "共享保险箱需要额外的 Google Drive 授权。请在创建或加入共享箱时授权。"
        case .authRequired: "Google 账号授权已失效，请重新登录后再同步。"
        case .storageFull: "云端存储空间不足。已保留本机数据和同步进度。"
        case .migration: "此保险箱无法迁移同步后端。请先解决冲突并保持解锁。"
        }
    }
}

/// A choice only applies to the password changes reviewed in this unlock and binding.
public struct SyncPasswordConflict: Equatable, Sendable {
    let session: Session
    let generation: UUID
    let local: Data
    let alternatives: Set<Data>
    fileprivate var cloudDigest: Data? { alternatives.count == 1 ? alternatives.first : nil }
    public var canUseCloud: Bool { cloudDigest != nil }
}

public enum PasswordChoice: Sendable {
    case automatic, local(SyncPasswordConflict), cloud(SyncPasswordConflict)
}

public struct VaultSyncSummary: Equatable, Sendable {
    let generation: UUID
    public var canRemoveCloudCopy: Bool { !enabled && !remoteMissing }
    public let backend: SyncBackendKind
    public let enabled: Bool
    public let itemCount: Int?
    public let lastModifiedAt: Date?
    public let lastSyncedAt: Date?
    public let remoteMissing: Bool
    public let removalPending: Bool
    public let removalIncomplete: Bool
    public let accountLabel: String
}

/// Remote account space the vault was bound to before a backend migration; its remote data is never deleted.
struct PreviousSyncBinding: Codable, Equatable {
    let backend: SyncBackendKind
    let account: String
}

struct SyncState: Codable, Equatable {
    let account: String
    /// `nil` marks states written before backends existed; they are CloudKit.
    var backend: SyncBackendKind?
    var previous: PreviousSyncBinding?
    var enabled = true
    var checkpoint: Data?
    var confirmed = Set<UUID>()
    // Immutable Drive manifests must survive even if the incremental cursor expires.
    var confirmedManifests: Set<Data>?
    var pendingName: Data?
    var masterDigest: Data?
    var generation = UUID()
    var itemCount: Int?
    var lastModifiedAt: Date?
    var lastSyncedAt: Date?
    var remoteMissing: Bool?
    var removalPending: Bool?
    var removalIncomplete: Bool?
    var removalInProgress: Bool { removalPending == true || removalIncomplete == true }

    var acceptsCloudPush: Bool { enabled && remoteMissing != true && (backend ?? .cloudKit) == .cloudKit }

    func matchesProgress(_ expected: Self) -> Bool {
        var state = self
        state.itemCount = expected.itemCount
        state.lastModifiedAt = expected.lastModifiedAt
        state.lastSyncedAt = expected.lastSyncedAt
        return state == expected
    }

    mutating func updateSummary(_ history: History) {
        let hidden = history.sharedAdministrationItems.union(history.unavailableItems)
        itemCount = Set(history.heads().filter { $0.value != nil && !hidden.contains($0.item) }.map(\.item)).count
        lastModifiedAt = history.byID.values.lazy.filter { !hidden.contains($0.item) }.compactMap(\.createdAt).max()
    }
}

/// Version 1 is the single mutable record. Version 2 adds authenticated parent hashes so manifests can be immutable objects.
struct CloudManifest: Codable {
    struct Identity: Codable {
        let box: Box
        let digest: Data
    }
    static let maxBytes = 16 * 1024
    static let maxParents = 16
    let version: Int
    let master: Envelope
    let identity: Data
    let parents: [Data]?

    static func digest(_ master: Envelope) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try Data(SHA256.hash(data: encoder.encode(master)))
    }
    private static func domain(version: Int, id: UUID, parents: [Data]?) -> String {
        guard version == 2 else { return "cloud-manifest/1/" + id.uuidString }
        return "cloud-manifest/2/" + id.uuidString + "/" + (parents ?? []).map(\.hexString).joined(separator: ",")
    }
    /// Pass `parents` (possibly empty) to create an immutable version 2 manifest; omit it for the version 1 record.
    init(box: Box, master: Envelope, key: SymmetricKey, parents: [Data]? = nil) throws {
        let parents = parents.map { Array(Set($0)).sorted { $0.lexicographicallyPrecedes($1) } }
        guard parents.map({ $0.count <= Self.maxParents && $0.allSatisfy { $0.count == 32 } }) ?? true else { throw VaultError.invalid }
        version = parents == nil ? 1 : 2
        self.master = master
        self.parents = parents
        let metadata = try Identity(box: box, digest: Self.digest(master))
        identity = try Cipher.seal(JSONEncoder().encode(metadata), key: key, domain: Self.domain(version: version, id: box.id, parents: parents))
    }
    private static let supportedVersions = 1...2

    // Authenticated metadata alone cannot guarantee that this client can open the new master.
    func validateFormat() throws {
        guard Self.supportedVersions.contains(version) else { throw VaultError.version }
        try master.validateFormat()
        guard let wrapped = try? AES.GCM.SealedBox(combined: master.sealed),
              wrapped.ciphertext.count == 32 else { throw VaultError.invalid }
        guard version == 2 || parents == nil else { throw VaultError.invalid }
        if version == 2 {
            guard let parents, parents.count <= Self.maxParents, parents.allSatisfy({ $0.count == 32 }),
                  parents == Array(Set(parents)).sorted(by: { $0.lexicographicallyPrecedes($1) }) else { throw VaultError.invalid }
        }
    }

    func verify(id: UUID, key: SymmetricKey) throws -> Box {
        try validateFormat()
        let data = try Cipher.open(identity, key: key, domain: Self.domain(version: version, id: id, parents: parents))
        let proof = try JSONDecoder().decode(Identity.self, from: data)
        guard proof.box.id == id, proof.digest == (try Self.digest(master)),
              try VaultName.display(proof.box.name) == proof.box.name else { throw VaultError.invalid }
        return proof.box
    }
    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(self)
    }
    /// Content address used as the `manifests/<hash>.json` object name.
    func hash() throws -> Data { try Data(SHA256.hash(data: encoded())) }
    static func decode(_ bytes: Data) throws -> CloudManifest {
        guard bytes.count <= maxBytes else { throw VaultSyncError.sizeLimit }
        struct Probe: Decodable { let version: Int }
        // Unknown (higher) versions are refused outright instead of being skipped or half-parsed.
        guard let probe = try? JSONDecoder().decode(Probe.self, from: bytes) else { throw VaultSyncError.record }
        guard supportedVersions.contains(probe.version) else { throw VaultError.version }
        let manifest = try JSONDecoder().decode(CloudManifest.self, from: bytes)
        try manifest.validateFormat()
        return manifest
    }

    static func decode(_ bytes: Data, hash expected: Data) throws -> CloudManifest {
        let manifest = try decode(bytes)
        guard try manifest.hash() == expected else { throw VaultSyncError.record }
        return manifest
    }
}

/// Directed graph of immutable manifests. A single head converges; several heads are concurrent master-password changes.
struct ManifestGraph {
    private(set) var nodes: [Data: CloudManifest] = [:]

    mutating func insert(_ manifest: CloudManifest) throws {
        try manifest.validateFormat()
        nodes[try manifest.hash()] = manifest
    }
    /// Heads ordered by hash. Every referenced parent must be present before the graph is usable.
    func heads() throws -> [CloudManifest] {
        var referenced = Set<Data>()
        for node in nodes.values {
            for parent in node.parents ?? [] {
                guard nodes[parent] != nil else { throw VaultSyncError.record }
                referenced.insert(parent)
            }
        }
        return nodes.filter { !referenced.contains($0.key) }.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map(\.value)
    }
}

struct ManifestResolution {
    let action: MasterAction
    /// The manifest whose master envelope the vault commits.
    let selected: CloudManifest
    /// New immutable manifest to publish (it merges every head); nil when nothing needs writing.
    let publish: CloudManifest?
}

struct SyncOffer {
    let box: Box
    let state: SyncState
    let manifest: CloudManifest
    let pending: [UUID: Data]
    /// `pending` keys with parents before children.
    let order: [UUID]
    let inbox: SyncDelta?
}

struct SyncDelta: Codable {
    var records: [UUID: Data] = [:]
    var acknowledged = Set<UUID>()
    var manifestChanged: Bool?
    var checkpoint: Data?
}

enum MasterAction { case keep, upload, download }

extension VaultStore {
    private func inboxDomain(_ box: Box, _ state: SyncState) -> String {
        "cloud-inbox/1/" + box.id.uuidString + "/" + state.generation.uuidString + "/" + state.account
    }
    func pendingCloudUpdates(account: String) throws -> Set<UUID> {
        let catalog = try catalog()
        return Set(catalog.boxes.compactMap { box -> UUID? in
            do {
                let db = try Database(url(box.name))
                return try db.readSnapshot {
                    guard try db.hasCloudInbox(), let state = try syncBinding(box, in: db).state,
                          state.acceptsCloudPush, state.account == account else { return nil }
                    return box.id
                }
            } catch { return nil } // One unreadable vault must not hide other pending updates.
        })
    }

    func stageIncoming(_ delta: SyncDelta, box: Box, state: SyncState, validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let db = try Database(url(box.name))
        try db.transaction(account: validateAccount) {
            guard try syncBinding(box, in: db).state?.matchesProgress(state) == true, state.acceptsCloudPush else { throw VaultSyncError.disabled }
            guard delta.acknowledged.isEmpty, delta.checkpoint != nil else { throw VaultSyncError.record }
            _ = try CloudRevisionBuffer(records: delta.records)
            let payload = try JSONEncoder().encode(delta)
            try db.put("cloud-inbox", Cipher.seal(payload, key: directoryKey, domain: inboxDomain(box, state)))
        }
    }

    // A name locates a file, but only its header identifies the vault for this request.
    func syncBinding(_ box: Box, in db: Database) throws -> (header: Header, state: SyncState?) {
        let header = try readHeader(db, box: box)
        let state = try db.cloudState().map { try JSONDecoder().decode(SyncState.self, from: $0) }
        return (header, state)
    }

    func syncState(_ box: Box) throws -> SyncState? {
        try syncBinding(box, in: Database(url(box.name))).state
    }
    public func syncEnabled(_ box: Box) throws -> Bool { try syncState(box)?.enabled == true }
    public func syncBackend(_ box: Box) throws -> SyncBackendKind? { try syncState(box).map { $0.backend ?? .cloudKit } }
    public func syncSummary(_ box: Box) throws -> VaultSyncSummary? {
        try syncState(box).map { state in
            VaultSyncSummary(generation: state.generation, backend: state.backend ?? .cloudKit, enabled: state.enabled,
                             itemCount: state.itemCount, lastModifiedAt: state.lastModifiedAt,
                             lastSyncedAt: state.lastSyncedAt, remoteMissing: state.remoteMissing == true,
                             removalPending: state.removalPending == true, removalIncomplete: state.removalIncomplete == true, accountLabel: String(state.account.prefix(8)))
        }
    }

    func updateSyncSummary(_ graph: History, in db: Database) throws {
        guard let data = try db.cloudState() else { return }
        var state = try JSONDecoder().decode(SyncState.self, from: data)
        state.updateSummary(graph)
        try db.setCloudState(JSONEncoder().encode(state))
    }

    func recordRemoteLoss(_ box: Box, state: SyncState, validateAccount: SyncAccountValidation) throws {
        let db = try Database(url(box.name))
        try db.transaction(account: validateAccount) {
            try validateAccount()
            guard var current = try syncBinding(box, in: db).state else { throw VaultSyncError.disabled }
            guard current.matchesProgress(state), current.enabled else { throw VaultSyncError.disabled }
            current.enabled = false
            current.remoteMissing = true
            current.generation = UUID()
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(current))
        }
    }

    public func pauseSync(_ box: Box) throws {
        guard !removingCloudCopies.contains(box.id) else { throw VaultError.changed }
        let db = try Database(url(box.name))
        try db.transaction {
            guard var state = try syncBinding(box, in: db).state else { return }
            try db.remove("cloud-inbox")
            state.enabled = false
            state.generation = UUID()
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }
    func enableSync(_ session: Session, account: String, backend: SyncBackendKind = .cloudKit, validateAccount: SyncAccountValidation = .unrestricted) throws {
        guard !removingCloudCopies.contains(session.box.id) else { throw VaultError.changed }
        try validateAccount()
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction(account: validateAccount) {
            let old = try syncBinding(session.box, in: db).state
            guard old == nil || (old?.account == account && (old?.backend ?? .cloudKit) == backend) else { throw VaultSyncError.account }
            var state = old ?? SyncState(account: account, backend: backend == .cloudKit ? nil : backend)
            guard !state.removalInProgress else { throw VaultSyncError.interrupted }
            guard state.remoteMissing != true else { throw VaultSyncError.remoteDataLost }
            if !state.enabled { state.generation = UUID() }
            state.enabled = true
            if old?.enabled != true || state.itemCount == nil { state.updateSummary(try history(db, session.box, vek)) }
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    /// Atomically rebinds the vault to another backend. Progress restarts from nothing confirmed, so the
    /// next passes upload in bounded batches and resume from whatever already landed.
    func switchBackend(_ session: Session, to backend: SyncBackendKind, account: String,
                       validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction(account: validateAccount) {
            guard let old = try syncBinding(session.box, in: db).state else { throw VaultSyncError.migration }
            guard old.enabled, (old.backend ?? .cloudKit) != backend else { throw VaultSyncError.migration }
            _ = try history(db, session.box, vek)
            try db.remove("cloud-inbox")
            var state = SyncState(account: account, backend: backend == .cloudKit ? nil : backend)
            state.previous = PreviousSyncBinding(backend: old.backend ?? .cloudKit, account: old.account)
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }
    /// Returns to the previous binding; its remote data was kept untouched by the migration.
    func rollbackBackend(_ session: Session) throws {
        guard !removingCloudCopies.contains(session.box.id) else { throw VaultError.changed }
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction {
            guard let binding = try syncBinding(session.box, in: db).state, !binding.removalInProgress,
                  let previous = binding.previous else { throw VaultSyncError.migration }
            _ = try history(db, session.box, vek)
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(SyncState(account: previous.account, backend: previous.backend == .cloudKit ? nil : previous.backend)))
        }
    }
    public struct LocalRemovalPreview: Equatable, Sendable {
        public enum Risk: Sendable { case noConfirmedCopy, missing, deleting, unconfirmedChanges, synced }
        public let risk: Risk
        public let unconfirmed: Int
        let generation: UUID?
        let session: Session
        let revisionIDs: Set<UUID>
    }

    public func localRemovalPreview(_ session: Session) throws -> LocalRemovalPreview {
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        return try db.readSnapshot {
            let state = try syncBinding(session.box, in: db).state
            let graph = try history(db, session.box, vek)
            let confirmed = state?.confirmed ?? []
            let count = graph.byID.keys.count { !confirmed.contains($0) }
            let risk: LocalRemovalPreview.Risk
            if state?.removalInProgress == true { risk = .deleting }
            else if state?.remoteMissing == true { risk = .missing }
            else if state?.lastSyncedAt == nil { risk = .noConfirmedCopy }
            else if count > 0 { risk = .unconfirmedChanges }
            else { risk = .synced }
            return LocalRemovalPreview(risk: risk, unconfirmed: count, generation: state?.generation,
                                       session: session, revisionIDs: Set(graph.byID.keys))
        }
    }

    func offer(_ session: Session, account: String, backend: SyncBackendKind = .cloudKit) throws -> SyncOffer {
        let vek = try key(session)
        let box = session.box
        let db = try Database(url(box.name))
        let (header, binding) = try syncBinding(box, in: db)
        guard let state = binding else { throw VaultSyncError.disabled }
        guard state.account == account, (state.backend ?? .cloudKit) == backend else { throw VaultSyncError.account }
        guard state.remoteMissing != true else { throw VaultSyncError.remoteDataLost }
        guard state.enabled else { throw VaultSyncError.disabled }
        var pending: [UUID: Data] = [:]
        let order = try validatedHistory(db, box, vek) { id, data in
            try Task.checkCancellation()
            if !state.confirmed.contains(id) { pending[id] = data }
        }.order.filter { pending[$0] != nil }
        var inbox: SyncDelta?
        if let data = try db.optional("cloud-inbox") {
            inbox = try? JSONDecoder().decode(SyncDelta.self, from: Cipher.open(data, key: directoryKey, domain: inboxDomain(box, state)))
        }
        return try SyncOffer(box: box, state: state, manifest: CloudManifest(box: box, master: header.master, key: vek), pending: pending, order: order, inbox: inbox)
    }
    func decide(_ remote: CloudManifest?, offer: SyncOffer, session: Session, choice: PasswordChoice) throws -> MasterAction {
        try resolve(remote.map { [$0] } ?? [], offer: offer, session: session, choice: choice, immutable: false).action
    }
    func resolve(_ heads: [CloudManifest], offer: SyncOffer, session: Session, choice: PasswordChoice, immutable: Bool) throws -> ManifestResolution {
        let vek = try key(session)
        guard !heads.isEmpty else {
            guard offer.state.masterDigest == nil else { throw VaultSyncError.remoteDataLost }
            guard case .automatic = choice else { throw VaultError.changed }
            return ManifestResolution(action: .upload, selected: offer.manifest,
                                      publish: immutable ? try CloudManifest(box: session.box, master: offer.manifest.master, key: vek, parents: []) : nil)
        }
        var digests: [(digest: Data, manifest: CloudManifest)] = []
        let names = try heads.map { try $0.verify(id: session.box.id, key: vek) }
        let winner = try resolvedName([session.box] + names)
        for head in heads {
            digests.append((try CloudManifest.digest(head.master), head))
        }
        let parents = try heads.map { try $0.hash() }
        // Resolve the password separately so a concurrent password rotation survives a rename.
        func select(_ manifest: CloudManifest, action: MasterAction) throws -> ManifestResolution {
            let write = action == .upload || names.contains(where: { $0 != winner }) || (immutable && heads.count > 1)
            guard write else { return ManifestResolution(action: action, selected: manifest, publish: nil) }
            let next = try CloudManifest(box: winner, master: manifest.master, key: vek, parents: immutable ? parents : nil)
            return ManifestResolution(action: immutable ? action : .upload, selected: next, publish: immutable ? next : nil)
        }
        let local = try CloudManifest.digest(offer.manifest.master)
        let state = offer.state.masterDigest
        let distinct = Set(digests.map(\.digest))
        func download(_ digest: Data) throws -> ManifestResolution {
            guard let chosen = digests.first(where: { $0.digest == digest })?.manifest else { throw VaultSyncError.record }
            return try select(chosen, action: .download)
        }
        func upload() throws -> ManifestResolution {
            try select(offer.manifest, action: .upload)
        }
        // Ignore branches that still carry the last committed password or the local one.
        let alternatives = distinct.filter { $0 != state && $0 != local }
        if !alternatives.isEmpty && (local != state || alternatives.count > 1) {
            let conflict = SyncPasswordConflict(session: session, generation: offer.state.generation,
                                                local: local, alternatives: alternatives)
            switch choice {
            case .local(let reviewed) where reviewed == conflict:
                return try upload()
            case .cloud(let reviewed) where reviewed == conflict:
                if let selected = conflict.cloudDigest { return try download(selected) }
            default: break
            }
            throw VaultSyncError.passwords(conflict)
        }

        // A confirmation for a conflict that disappeared must not trigger a different write.
        guard case .automatic = choice else { throw VaultError.changed }
        if distinct == [local] {
            return try select(digests[0].manifest, action: .keep)
        }
        if let only = alternatives.first { return try download(only) }
        return try upload()
    }
    func commit(_ delta: SyncDelta, manifest: CloudManifest, offer: SyncOffer, session: Session, validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let key = try key(session)
        // The AutoFill index commits separately. Reject malformed acknowledgements before touching it.
        guard delta.acknowledged.isSubset(of: Set(offer.pending.keys)) else { throw VaultError.invalid }
        _ = try CloudRevisionBuffer(records: delta.records)
        let box = session.box
        let resolved = try manifest.verify(id: box.id, key: key)
        guard resolved == box || (resolved.nameRevision != nil && box.precedesName(of: resolved)) else { throw VaultError.authentication }
        let db = try Database(url(box.name))
        // Session expiry and cancellation may happen on another thread during a large merge.
        let commitGate = SyncAccountValidation { publish in
            try validateAccount {
                try Task.checkCancellation()
                guard !session.isExpired else { throw VaultError.locked }
                try publish()
            }
        }
        var updatedHeads: [Revision]?
        try db.transaction(account: commitGate) {
            let (h, binding) = try syncBinding(box, in: db)
            guard var state = binding, state.matchesProgress(offer.state) else { throw VaultError.changed }
            guard try CloudManifest.digest(h.master) == CloudManifest.digest(offer.manifest.master) else { throw VaultError.changed }
            let local = try history(db, box, key)
            var graph = local
            let committed = Set(local.byID.keys)
            var changedItems = Set<UUID>()
            try withRevisionBatch(in: db, box: box, key: key) { write in
                for (id, encrypted) in delta.records {
                    try Task.checkCancellation()
                    guard !session.isExpired else { throw VaultError.locked }
                    let revision: Revision
                    do { revision = try decodeRevision(id.uuidString, encrypted, box: box, key: key) }
                    catch VaultError.version { throw SyncFormatIssue.remoteRevision }
                    if graph.byID[id] == nil { changedItems.insert(revision.item) }
                    if try graph.insert(revision) {
                        try write(revision, encrypted)
                    }
                }
            }
            try graph.validate()
            do { try local.validateMergeVisibility(delta.records.keys.compactMap { graph.byID[$0] }) }
            catch VaultError.version { throw SyncFormatIssue.remoteRevision }
            try Task.checkCancellation()
            guard isCurrentSession(session) else { throw VaultError.locked }
            try provider?.invalidate(box, items: changedItems, committed: committed)
            try db.put("header", JSONEncoder().encode(Header(version: 1, id: box.id, master: manifest.master)))
            if state.backend == .googleDrive { state.confirmedManifests = [try manifest.hash()] }
            state.pendingName = resolved == box ? nil : try manifest.encoded()
            state.masterDigest = try CloudManifest.digest(manifest.master)
            try db.remove("cloud-inbox")
            state.confirmed.formUnion(delta.records.keys)
            state.confirmed.formUnion(delta.acknowledged)
            state.checkpoint = delta.checkpoint
            state.generation = UUID()
            state.lastSyncedAt = Date()
            state.updateSummary(graph)
            try db.setCloudState(JSONEncoder().encode(state))
            if !changedItems.isEmpty, cliGrants[session]?.isEmpty == false { updatedHeads = graph.visibleHeads() }
        }
        // Publish revocation only after the authenticated graph and cursor commit.
        // In-flight runners check their grant on every channel poll.
        if let updatedHeads {
            let entries = Self.unconflicted(updatedHeads)
            let sets = entries.filter { $0.value?.kind == .environment }.named.mapValues(\.id)
            let keys = entries.filter { $0.value?.kind == .ssh }.named.mapValues(\.id)
            let revisions = Set(sets.values)
            cliGrants[session]?.removeAll { grant in
                if !revisions.contains(grant.revision) { return true }
                if let name = grant.sshKey, keys[name] != (grant.command?.keyRevision ?? grant.location.sshRevision) { return true }
                return grant.command?.revisions.contains { sets[$0.key] != $0.value } == true
            }
        }
    }

    private func resolvedName(_ names: [Box]) throws -> Box {
        guard let winner = names.max(by: { $0.precedesName(of: $1) }) else { throw VaultSyncError.record }
        guard winner.nameRevision != nil || names.allSatisfy({ $0.name == winner.name }) else { throw VaultError.invalid }
        return winner
    }

    private func importedIdentity(id: UUID, key: SymmetricKey, manifest: CloudManifest, heads: [CloudManifest]) throws -> Box {
        let selected = try manifest.verify(id: id, key: key)
        let others = try heads.map { try $0.verify(id: id, key: key) }
        return try resolvedName([selected] + others)
    }

    func openCloudBox(id: UUID, name: String? = nil, password: String, manifest: CloudManifest,
                      heads: [CloudManifest] = []) throws -> Box {
        try Task.checkCancellation()
        let key = try cloudKey(id: id, password: password, manifest: manifest)
        let box = try importedIdentity(id: id, key: key, manifest: manifest, heads: heads)
        if let name, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            guard VaultName.key(box.name) == VaultName.key(try VaultName.display(name)) else { throw VaultError.authentication }
        }
        return box
    }
    private func cloudKey(id: UUID, password: String, manifest: CloudManifest) throws -> SymmetricKey {
        try manifest.validateFormat()
        var bytes = try manifest.master.open(password: password, domain: masterDomain(id))
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard bytes.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: bytes)
    }
    func importCloudBox(id: UUID, name: String, password: String, manifest: CloudManifest, heads: [CloudManifest] = [],
                        delta: SyncDelta, account: String,
                        backend: SyncBackendKind = .cloudKit, validateAccount: SyncAccountValidation = .unrestricted) throws -> Box {
        try Task.checkCancellation()
        try validateAccount()
        _ = try CloudRevisionBuffer(records: delta.records)
        let key = try cloudKey(id: id, password: password, manifest: manifest)
        let box = try importedIdentity(id: id, key: key, manifest: manifest, heads: heads)
        guard VaultName.key(box.name) == VaultName.key(name) else { throw VaultError.authentication }
        guard try !list().contains(where: { $0.conflictsInCatalog(with: box) }) else { throw VaultError.duplicate }
        var graph = History()
        for (id, encrypted) in delta.records {
            try graph.insert(decodeRevision(id.uuidString, encrypted, box: box, key: key))
        }
        try graph.validate()
        var state = SyncState(account: account, backend: backend == .cloudKit ? nil : backend)
        // Successfully opening one branch is not agreement on a common password.
        let selected = try CloudManifest.digest(manifest.master)
        state.masterDigest = selected
        if backend == .googleDrive {
            var confirmed: Set<Data> = [try manifest.hash()]
            for head in heads {
                guard confirmed.insert(try head.hash()).inserted else { continue }
                if try CloudManifest.digest(head.master) != selected { state.masterDigest = nil }
            }
            state.confirmedManifests = confirmed
        }
        state.confirmed = Set(delta.records.keys)
        state.checkpoint = delta.checkpoint
        state.lastSyncedAt = Date()
        state.updateSummary(graph)
        try validateAccount()
        try publish(box, password: password, key: key, revisions: Array(graph.byID.values), importedMaster: manifest.master,
                    sync: state, reusingIdentity: true, validateAccount: validateAccount)
        return box
    }
}

extension VaultStore {
    func removePersonalCopy(_ session: Session, paused: VaultSyncSummary, password: String, account: String,
                            backend: SyncBackendKind, validateAccount: SyncAccountValidation,
                            exists: @Sendable (UUID) async throws -> Bool,
                            delete: @Sendable (UUID) async throws -> Void) async throws {
        let box = session.box
        let db = try Database(url(box.name))
        let (header, binding) = try syncBinding(box, in: db)
        guard paused.canRemoveCloudCopy, var state = binding, paused.removalPending == (state.removalPending == true),
              !state.enabled, state.remoteMissing != true, paused.backend == backend, (state.backend ?? .cloudKit) == backend,
              state.generation == paused.generation else { throw VaultError.changed }
        guard state.account == account else { throw VaultSyncError.account }
        let currentKey = try key(session)
        guard try masterKey(header.master, for: box, password: password) == currentKey else { throw VaultError.authentication }
        // Do not delete a possible recovery source while local history is incomplete.
        _ = try history(db, box, currentKey)
        guard removingCloudCopies.insert(box.id).inserted else { throw VaultError.changed }
        defer { removingCloudCopies.remove(box.id) }
        try Task.checkCancellation()
        try validateAccount()
        let guardedCommit = SyncAccountValidation { publish in
            try validateAccount {
                guard !session.isExpired else { throw VaultError.locked }
                try publish()
            }
        }
        let stillExists: Bool
        if paused.removalPending {
            // A retry is a read only. A remaining copy requires a new explicit confirmation.
            stillExists = try await exists(box.id)
        } else {
            // Persist intent before the network call, including the first upload with no checkpoint.
            try db.transaction(account: guardedCommit) {
                guard try syncBinding(box, in: db).state?.matchesProgress(state) == true else { throw VaultError.changed }
                state.removalIncomplete = nil
                state.removalPending = true
                try db.setCloudState(JSONEncoder().encode(state))
            }
            _ = try key(session)
            try validateAccount()
            try await delete(box.id)
            stillExists = false
        }

        // Never discard progress for another account or a newly enabled binding.
        _ = try key(session)
        try db.transaction(account: guardedCommit) {
            guard try syncBinding(box, in: db).state?.matchesProgress(state) == true else { throw VaultError.changed }
            _ = try history(db, box, currentKey)
            if stillExists {
                guard var current = try syncBinding(box, in: db).state else { throw VaultError.changed }
                current.removalPending = nil
                // Unlike a CloudKit zone, a Drive copy can exist with missing manifests.
                if backend == .googleDrive { current.removalIncomplete = true }
                current.generation = UUID()
                try db.setCloudState(JSONEncoder().encode(current))
            } else {
                try db.clearCloudState()
            }
            _ = try key(session)
        }
    }
}
