import Foundation
import CryptoKit

public enum VaultSyncError: LocalizedError {
    case configuration, account, signedOut, restricted, accountUnavailable, disabled, missing, passwords, interrupted, record, sizeLimit
    public var errorDescription: String? {
        switch self {
        case .configuration: "此构建尚未配置 iCloud 容器。"
        case .account: "iCloud 账号与本箱绑定的账号不一致。请切回原账号。"
        case .signedOut: "请在系统设置中登录 iCloud，再重试同步。"
        case .restricted: "此设备的 iCloud 访问受到限制，请检查系统设置。"
        case .accountUnavailable: "暂时无法确认 iCloud 账号状态，请稍后重试。"
        case .disabled: "此保险箱已暂停同步。"
        case .missing: "未找到匹配的云端保险箱，请核对箱名和主密码。"
        case .passwords: "两端的主密码信封不同。请选择保留本机或云端主密码，再次同步。"
        case .interrupted: "同步中断，已保留本机记录。可重新同步。"
        case .record: "云端记录无效或已被外部删除。已保留本机数据。"
        case .sizeLimit: "云端记录或本轮同步的数据超出大小上限。已保留本机数据和同步进度。"
        }
    }
}

public enum PasswordChoice { case automatic, local, cloud }

struct SyncState: Codable, Equatable {
    let account: String
    var enabled = true
    var checkpoint: Data?
    var confirmed = Set<UUID>()
    var masterDigest: Data?
    var generation = UUID()
}

struct CloudManifest: Codable {
    struct Identity: Codable {
        let box: Box
        let digest: Data
    }
    let version: Int
    let master: Envelope
    let identity: Data

    static func digest(_ master: Envelope) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try Data(SHA256.hash(data: encoder.encode(master)))
    }
    init(box: Box, master: Envelope, key: SymmetricKey) throws {
        version = 1
        self.master = master
        let metadata = try Identity(box: box, digest: Self.digest(master))
        identity = try Cipher.seal(JSONEncoder().encode(metadata), key: key, domain: "cloud-manifest/1/" + box.id.uuidString)
    }
    func verify(id: UUID, key: SymmetricKey) throws -> Box {
        guard version == 1 else { throw VaultError.version }
        let data = try Cipher.open(identity, key: key, domain: "cloud-manifest/1/" + id.uuidString)
        let proof = try JSONDecoder().decode(Identity.self, from: data)
        guard proof.box.id == id, proof.digest == (try Self.digest(master)),
              try VaultName.display(proof.box.name) == proof.box.name else { throw VaultError.invalid }
        return proof.box
    }
}

struct SyncOffer {
    let state: SyncState
    let manifest: CloudManifest
    let pending: [UUID: Data]
    var inbox: SyncDelta?
}

struct SyncDelta: Codable {
    var records: [UUID: Data] = [:]
    var acknowledged = Set<UUID>()
    var checkpoint: Data?
}

enum MasterAction { case keep, upload, download }

extension OfflineStore {
    private func inboxDomain(_ box: Box, _ state: SyncState) -> String {
        "cloud-inbox/1/" + box.id.uuidString + "/" + state.generation.uuidString + "/" + state.account
    }
    func stageIncoming(_ delta: SyncDelta, box: Box, state: SyncState) throws {
        let db = try Database(url(box.name))
        try db.transaction {
            guard let bytes = try db.cloudState(), try JSONDecoder().decode(SyncState.self, from: bytes) == state, state.enabled else { throw VaultSyncError.disabled }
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
    func enableSync(_ session: Session, account: String) throws {
        _ = try key(session)
        let db = try Database(url(session.box.name))
        try db.transaction {
            let old = try db.cloudState().map { try JSONDecoder().decode(SyncState.self, from: $0) }
            guard old?.account == nil || old?.account == account else { throw VaultSyncError.account }
            var state = old ?? SyncState(account: account)
            if !state.enabled { state.generation = UUID() }
            state.enabled = true
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    func offer(_ session: Session, account: String) throws -> SyncOffer {
        let vek = try key(session)
        let box = session.box
        guard let state = try syncState(box), state.enabled else { throw VaultSyncError.disabled }
        guard state.account == account else { throw VaultSyncError.account }
        let db = try Database(url(box.name))
        let header = try readHeader(db, box: box)
        var pending: [UUID: Data] = [:]
        try db.revisions { name, data in
            guard let id = UUID(uuidString: name) else { throw VaultError.invalid }
            if !state.confirmed.contains(id) {
                // Normalize SEP rows produced by early builds before their first upload.
                pending[id] = try cloudCompatibleRevision(name, data, box: box, key: vek)
            }
        }
        var inbox: SyncDelta?
        if let data = try db.optional("cloud-inbox") {
            inbox = try? JSONDecoder().decode(SyncDelta.self, from: Cipher.open(data, key: directoryKey, domain: inboxDomain(box, state)))
        }
        return try SyncOffer(state: state, manifest: CloudManifest(box: box, master: header.master, key: vek), pending: pending, inbox: inbox)
    }
    func decide(_ remote: CloudManifest?, offer: SyncOffer, session: Session, choice: PasswordChoice) throws -> MasterAction {
        let vek = try key(session)
        guard let remote else {
            guard offer.state.masterDigest == nil else { throw VaultSyncError.record }
            return .upload
        }
        guard try remote.verify(id: session.box.id, key: vek) == session.box else { throw VaultError.invalid }
        let localDigest = try CloudManifest.digest(offer.manifest.master)
        let remoteDigest = try CloudManifest.digest(remote.master)
        if localDigest == remoteDigest { return .keep }
        if remoteDigest == offer.state.masterDigest { return .upload }
        if localDigest == offer.state.masterDigest { return .download }
        switch choice {
        case .automatic: throw VaultSyncError.passwords
        case .local: return .upload
        case .cloud: return .download
        }
    }
    func commit(_ delta: SyncDelta, manifest: CloudManifest, offer: SyncOffer, session: Session) throws {
        let key = try key(session)
        _ = try CloudRevisionBuffer(records: delta.records)
        let box = session.box
        guard try manifest.verify(id: box.id, key: key) == box else { throw VaultError.authentication }
        let db = try Database(url(box.name))
        try db.transaction {
            guard let data = try db.cloudState(), try JSONDecoder().decode(SyncState.self, from: data) == offer.state else { throw VaultError.changed }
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
            var state = offer.state
            state.masterDigest = try CloudManifest.digest(manifest.master)
            try db.remove("cloud-inbox")
            state.confirmed.formUnion(delta.records.keys)
            state.confirmed.formUnion(delta.acknowledged)
            state.checkpoint = delta.checkpoint
            state.generation = UUID()
            try db.setCloudState(JSONEncoder().encode(state))
        }
    }

    func openCloudBox(id: UUID, name: String, password: String, manifest: CloudManifest) throws -> Box {
        try Task.checkCancellation()
        let key = try cloudKey(id: id, name: name, password: password, manifest: manifest)
        return try manifest.verify(id: id, key: key)
    }
    private func cloudKey(id: UUID, name: String, password: String, manifest: CloudManifest) throws -> SymmetricKey {
        guard manifest.version == 1 else { throw VaultError.version }
        let domain = masterDomain(Box(id: id, name: try VaultName.display(name)))
        var bytes = try manifest.master.open(password: password, domain: domain)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard bytes.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: bytes)
    }
    func importCloudBox(id: UUID, name: String, password: String, manifest: CloudManifest, delta: SyncDelta, account: String) throws -> Box {
        try Task.checkCancellation()
        _ = try CloudRevisionBuffer(records: delta.records)
        let key = try cloudKey(id: id, name: name, password: password, manifest: manifest)
        let box = try manifest.verify(id: id, key: key)
        guard VaultName.key(box.name) == VaultName.key(name) else { throw VaultError.authentication }
        guard try !list().contains(where: { $0.id == id || VaultName.key($0.name) == VaultName.key(name) }) else { throw VaultError.duplicate }
        var graph = History()
        for (id, encrypted) in delta.records {
            try graph.insert(decodeRevision(id.uuidString, encrypted, box: box, key: key))
        }
        try graph.validate()
        var state = SyncState(account: account)
        state.masterDigest = try CloudManifest.digest(manifest.master)
        state.confirmed = Set(delta.records.keys)
        state.checkpoint = delta.checkpoint
        try publish(box, password: password, key: key, revisions: Array(graph.byID.values), importedMaster: manifest.master, sync: state)
        return box
    }
}
