import Foundation
import CryptoKit

public enum VaultSyncError: LocalizedError {
    case scopeRequired, configuration, account, signedOut, restricted, accountUnavailable, disabled, missing, remoteDataLost, passwords, interrupted, record, sizeLimit, unsupported, authRequired, storageFull, migration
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

public enum PasswordChoice { case automatic, local, cloud }

public struct VaultSyncSummary: Equatable, Sendable {
    public let backend: SyncBackendKind
    public let enabled: Bool
    public let itemCount: Int?
    public let lastModifiedAt: Date?
    public let lastSyncedAt: Date?
    public let remoteMissing: Bool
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
    var masterDigest: Data?
    var generation = UUID()
    var itemCount: Int?
    var lastModifiedAt: Date?
    var lastSyncedAt: Date?
    var remoteMissing: Bool?

    func matchesProgress(_ expected: Self) -> Bool {
        var state = self
        state.itemCount = expected.itemCount
        state.lastModifiedAt = expected.lastModifiedAt
        state.lastSyncedAt = expected.lastSyncedAt
        return state == expected
    }

    mutating func updateSummary(_ history: History) {
        let hidden = history.sharedAdministrationItems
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
    var isSupported: Bool { version == 1 || version == 2 }
    func verify(id: UUID, key: SymmetricKey) throws -> Box {
        guard isSupported else { throw VaultError.version }
        guard version == 2 || parents == nil else { throw VaultError.invalid }
        if version == 2 {
            guard let parents, parents.count <= Self.maxParents, parents.allSatisfy({ $0.count == 32 }),
                  parents == Array(Set(parents)).sorted(by: { $0.lexicographicallyPrecedes($1) }) else { throw VaultError.invalid }
        }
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
    /// Reads an object whose name must equal its content hash; version 1 records are addressed the same way.
    static func decode(_ bytes: Data, hash expected: Data) throws -> CloudManifest {
        guard bytes.count <= maxBytes else { throw VaultSyncError.sizeLimit }
        struct Probe: Decodable { let version: Int }
        // Unknown (higher) versions are refused outright instead of being skipped or half-parsed.
        guard let probe = try? JSONDecoder().decode(Probe.self, from: bytes) else { throw VaultSyncError.record }
        guard probe.version == 1 || probe.version == 2 else { throw VaultError.version }
        let manifest = try JSONDecoder().decode(CloudManifest.self, from: bytes)
        guard try manifest.hash() == expected else { throw VaultSyncError.record }
        return manifest
    }
}

/// Directed graph of immutable manifests. A single head converges; several heads are concurrent master-password changes.
struct ManifestGraph {
    private(set) var nodes: [Data: CloudManifest] = [:]

    mutating func insert(_ manifest: CloudManifest) throws {
        guard manifest.isSupported else { throw VaultError.version }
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
    var order: [UUID] = []
    var inbox: SyncDelta?
}

struct SyncDelta: Codable {
    var records: [UUID: Data] = [:]
    var acknowledged = Set<UUID>()
    var checkpoint: Data?
}

enum MasterAction { case keep, upload, download }

extension VaultStore {
    private func inboxDomain(_ box: Box, _ state: SyncState) -> String {
        "cloud-inbox/1/" + box.id.uuidString + "/" + state.generation.uuidString + "/" + state.account
    }
    func stageIncoming(_ delta: SyncDelta, box: Box, state: SyncState, validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let db = try Database(url(box.name))
        try db.transaction(account: validateAccount) {
            guard let bytes = try db.cloudState(), try JSONDecoder().decode(SyncState.self, from: bytes).matchesProgress(state), state.enabled else { throw VaultSyncError.disabled }
            guard delta.acknowledged.isEmpty, delta.checkpoint != nil else { throw VaultSyncError.record }
            _ = try CloudRevisionBuffer(records: delta.records)
            let payload = try JSONEncoder().encode(delta)
            try db.put("cloud-inbox", Cipher.seal(payload, key: directoryKey, domain: inboxDomain(box, state)))
        }
    }
    func syncState(_ box: Box) throws -> SyncState? {
        try Database(url(box.name)).cloudState().map { try JSONDecoder().decode(SyncState.self, from: $0) }
    }
    public func syncEnabled(_ box: Box) throws -> Bool { try syncState(box)?.enabled == true }
    public func syncBackend(_ box: Box) throws -> SyncBackendKind? { try syncState(box).map { $0.backend ?? .cloudKit } }
    public func syncSummary(_ box: Box) throws -> VaultSyncSummary? {
        try syncState(box).map { state in
            VaultSyncSummary(backend: state.backend ?? .cloudKit, enabled: state.enabled,
                             itemCount: state.itemCount, lastModifiedAt: state.lastModifiedAt,
                             lastSyncedAt: state.lastSyncedAt, remoteMissing: state.remoteMissing == true)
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
            guard let data = try db.cloudState() else { throw VaultSyncError.disabled }
            var current = try JSONDecoder().decode(SyncState.self, from: data)
            guard current.matchesProgress(state), current.enabled else { throw VaultSyncError.disabled }
            current.enabled = false
            current.remoteMissing = true
            current.generation = UUID()
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(current))
        }
    }

    public func pauseSync(_ box: Box) throws {
        let db = try Database(url(box.name))
        try db.transaction {
            guard let data = try db.cloudState() else { return }
            var state = try JSONDecoder().decode(SyncState.self, from: data)
            try db.remove("cloud-inbox")
            state.enabled = false
            state.generation = UUID()
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }
    func enableSync(_ session: Session, account: String, backend: SyncBackendKind = .cloudKit, validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let vek = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction(account: validateAccount) {
            let old = try db.cloudState().map { try JSONDecoder().decode(SyncState.self, from: $0) }
            guard old == nil || (old?.account == account && (old?.backend ?? .cloudKit) == backend) else { throw VaultSyncError.account }
            var state = old ?? SyncState(account: account, backend: backend == .cloudKit ? nil : backend)
            guard state.remoteMissing != true else { throw VaultSyncError.remoteDataLost }
            if !state.enabled { state.generation = UUID() }
            state.enabled = true
            if state.itemCount == nil { state.updateSummary(try history(db, session.box, vek)) }
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    /// Atomically rebinds the vault to another backend. Progress restarts from nothing confirmed, so the
    /// next passes upload in bounded batches and resume from whatever already landed.
    func switchBackend(_ session: Session, to backend: SyncBackendKind, account: String,
                       validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        _ = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction(account: validateAccount) {
            guard let data = try db.cloudState() else { throw VaultSyncError.migration }
            let old = try JSONDecoder().decode(SyncState.self, from: data)
            guard old.enabled, (old.backend ?? .cloudKit) != backend else { throw VaultSyncError.migration }
            try db.remove("cloud-inbox")
            var state = SyncState(account: account, backend: backend == .cloudKit ? nil : backend)
            state.previous = PreviousSyncBinding(backend: old.backend ?? .cloudKit, account: old.account)
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }
    /// Returns to the previous binding; its remote data was kept untouched by the migration.
    func rollbackBackend(_ session: Session) throws {
        _ = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction {
            guard let data = try db.cloudState(), let previous = try JSONDecoder().decode(SyncState.self, from: data).previous else { throw VaultSyncError.migration }
            try db.remove("cloud-inbox")
            try db.setCloudState(JSONEncoder().encode(SyncState(account: previous.account, backend: previous.backend == .cloudKit ? nil : previous.backend)))
        }
    }
    func offer(_ session: Session, account: String, backend: SyncBackendKind = .cloudKit) throws -> SyncOffer {
        let vek = try key(session)
        let box = session.box
        guard let state = try syncState(box) else { throw VaultSyncError.disabled }
        guard state.account == account, (state.backend ?? .cloudKit) == backend else { throw VaultSyncError.account }
        guard state.remoteMissing != true else { throw VaultSyncError.remoteDataLost }
        guard state.enabled else { throw VaultSyncError.disabled }
        let db = try Database(url(box.name))
        let header = try readHeader(db, box: box)
        var pending: [UUID: Data] = [:]
        var parents: [UUID: Set<UUID>] = [:]
        try db.revisions { name, data in
            guard let id = UUID(uuidString: name) else { throw VaultError.invalid }
            if !state.confirmed.contains(id) {
                // Normalize SEP rows produced by early builds before their first upload.
                let compatible = try cloudCompatibleRevision(name, data, box: box, key: vek)
                pending[id] = compatible
                parents[id] = try decodeRevision(name, compatible, box: box, key: vek).parents
            }
        }
        var order: [UUID] = []
        var placed = Set<UUID>()
        var remaining = pending.keys.sorted { $0.uuidString < $1.uuidString }
        while !remaining.isEmpty {
            let ready = remaining.filter { parents[$0, default: []].allSatisfy { placed.contains($0) || pending[$0] == nil } }
            guard !ready.isEmpty else { throw VaultError.invalid }
            order += ready
            placed.formUnion(ready)
            remaining.removeAll { placed.contains($0) }
        }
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
            return ManifestResolution(action: .upload, selected: offer.manifest,
                                      publish: immutable ? try CloudManifest(box: session.box, master: offer.manifest.master, key: vek, parents: []) : nil)
        }
        var digests: [(digest: Data, manifest: CloudManifest)] = []
        for head in heads {
            guard try head.verify(id: session.box.id, key: vek) == session.box else { throw VaultError.invalid }
            digests.append((try CloudManifest.digest(head.master), head))
        }
        let parents = try heads.map { try $0.hash() }
        func merged(_ master: Envelope) throws -> CloudManifest {
            try CloudManifest(box: session.box, master: master, key: vek, parents: parents)
        }
        let local = try CloudManifest.digest(offer.manifest.master)
        let state = offer.state.masterDigest
        let distinct = Set(digests.map(\.digest))
        func download(_ digest: Data) throws -> ManifestResolution {
            let chosen = digests.last { $0.digest == digest }!.manifest
            return ManifestResolution(action: .download, selected: chosen, publish: immutable && heads.count > 1 ? try merged(chosen.master) : nil)
        }
        func upload() throws -> ManifestResolution {
            if immutable { let next = try merged(offer.manifest.master); return ManifestResolution(action: .upload, selected: next, publish: next) }
            return ManifestResolution(action: .upload, selected: offer.manifest, publish: nil)
        }
        if distinct == [local] {
            return ManifestResolution(action: .keep, selected: digests[0].manifest,
                                      publish: immutable && heads.count > 1 ? try merged(offer.manifest.master) : nil)
        }
        if let state, distinct == [state] { return try upload() }
        let changed = state.map { distinct.subtracting([$0]) } ?? distinct
        if local == state, changed.count == 1, let only = changed.first { return try download(only) }
        switch choice {
        case .automatic: throw VaultSyncError.passwords
        case .local: return try upload()
        case .cloud:
            guard let other = digests.last(where: { $0.digest != local }) else { throw VaultSyncError.passwords }
            return try download(other.digest)
        }
    }
    func commit(_ delta: SyncDelta, manifest: CloudManifest, offer: SyncOffer, session: Session, validateAccount: SyncAccountValidation = .unrestricted) throws {
        try validateAccount()
        let key = try key(session)
        _ = try CloudRevisionBuffer(records: delta.records)
        let box = session.box
        guard try manifest.verify(id: box.id, key: key) == box else { throw VaultError.authentication }
        let db = try Database(url(box.name))
        try db.transaction(account: validateAccount) {
            guard let data = try db.cloudState() else { throw VaultError.changed }
            var state = try JSONDecoder().decode(SyncState.self, from: data)
            guard state.matchesProgress(offer.state) else { throw VaultError.changed }
            let h = try readHeader(db, box: box)
            guard try CloudManifest.digest(h.master) == CloudManifest.digest(offer.manifest.master) else { throw VaultError.changed }
            let local = try history(db, box, key)
            var graph = local
            let committed = Set(local.byID.keys)
            var changedItems = Set<UUID>()
            for (id, encrypted) in delta.records {
                let revision = try decodeRevision(id.uuidString, encrypted, box: box, key: key)
                if graph.byID[id] == nil { changedItems.insert(revision.item) }
                if try graph.insert(revision) { try db.put(id.uuidString, encrypted) }
            }
            try graph.validate()
            try local.validatePrivateKeyEdits(delta.records.keys.compactMap { graph.byID[$0] })
            try provider?.invalidate(box, items: changedItems, committed: committed)
            guard delta.acknowledged.isSubset(of: Set(offer.pending.keys)) else { throw VaultError.invalid }
            try db.put("header", JSONEncoder().encode(Header(version: 1, id: box.id, master: manifest.master)))
            state.masterDigest = try CloudManifest.digest(manifest.master)
            try db.remove("cloud-inbox")
            state.confirmed.formUnion(delta.records.keys)
            state.confirmed.formUnion(delta.acknowledged)
            state.checkpoint = delta.checkpoint
            state.generation = UUID()
            state.lastSyncedAt = Date()
            state.updateSummary(graph)
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    func openCloudBox(id: UUID, name: String? = nil, password: String, manifest: CloudManifest) throws -> Box {
        try Task.checkCancellation()
        let key = try cloudKey(id: id, password: password, manifest: manifest)
        let box = try manifest.verify(id: id, key: key)
        if let name, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            guard VaultName.key(box.name) == VaultName.key(try VaultName.display(name)) else { throw VaultError.authentication }
        }
        return box
    }
    private func cloudKey(id: UUID, password: String, manifest: CloudManifest) throws -> SymmetricKey {
        guard manifest.isSupported else { throw VaultError.version }
        var bytes = try manifest.master.open(password: password, domain: masterDomain(id))
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard bytes.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: bytes)
    }
    func importCloudBox(id: UUID, name: String, password: String, manifest: CloudManifest, delta: SyncDelta, account: String,
                        backend: SyncBackendKind = .cloudKit, validateAccount: SyncAccountValidation = .unrestricted) throws -> Box {
        try Task.checkCancellation()
        try validateAccount()
        _ = try CloudRevisionBuffer(records: delta.records)
        let key = try cloudKey(id: id, password: password, manifest: manifest)
        let box = try manifest.verify(id: id, key: key)
        guard VaultName.key(box.name) == VaultName.key(name) else { throw VaultError.authentication }
        guard try !list().contains(where: { $0.id == id || VaultName.key($0.name) == VaultName.key(name) }) else { throw VaultError.duplicate }
        var graph = History()
        for (id, encrypted) in delta.records {
            try graph.insert(decodeRevision(id.uuidString, encrypted, box: box, key: key))
        }
        try graph.validate()
        var state = SyncState(account: account, backend: backend == .cloudKit ? nil : backend)
        state.masterDigest = try CloudManifest.digest(manifest.master)
        state.confirmed = Set(delta.records.keys)
        state.checkpoint = delta.checkpoint
        state.lastSyncedAt = Date()
        state.updateSummary(graph)
        try validateAccount()
        try publish(box, password: password, key: key, revisions: Array(graph.byID.values), importedMaster: manifest.master, sync: state, validateAccount: validateAccount)
        return box
    }
}
