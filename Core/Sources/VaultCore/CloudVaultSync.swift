import CloudKit
import CryptoKit
import Foundation

/// One explicitly scoped pass. Each successful pass commits its cursor together with the imported revisions.
public actor CloudVaultSync {
    private var subscriptions = Set<String>()
    private let container: CKContainer
    private let identifier: String
    private let store: OfflineStore
    private let prefix = "ZeroVault1-"
    public init(containerID: String, store: OfflineStore) throws {
        guard containerID.hasPrefix("iCloud."), !containerID.contains("$") else { throw VaultSyncError.configuration }
        self.identifier = containerID
        self.container = CKContainer(identifier: containerID)
        self.store = store
    }
    private var database: CKDatabase { container.privateCloudDatabase }
    static func requireAvailableAccount(_ status: CKAccountStatus) throws {
        switch status {
        case .available: return
        case .noAccount: throw VaultSyncError.signedOut
        case .restricted: throw VaultSyncError.restricted
        case .couldNotDetermine, .temporarilyUnavailable: throw VaultSyncError.accountUnavailable
        @unknown default: throw VaultSyncError.accountUnavailable
        }
    }
    private func account() async throws -> String {
        try Task.checkCancellation()
        try Self.requireAvailableAccount(await container.accountStatus())
        let record = try await container.userRecordID()
        return SHA256.hash(data: Data((identifier + "/" + record.recordName).utf8)).map { String(format: "%02x", $0) }.joined()
    }
    private func check(_ expected: String) async throws {
        guard try await account() == expected else { throw VaultSyncError.account }
    }
    private func manifest(in zone: CKRecordZone.ID) async throws -> (CKRecord, CloudManifest)? {
        let id = CKRecord.ID(recordName: "manifest", zoneID: zone)
        do {
            let record = try await database.record(for: id)
            guard record.recordType == "ZVManifest", let bytes = record["payload"] as? Data else { throw VaultSyncError.record }
            return try (record, JSONDecoder().decode(CloudManifest.self, from: bytes))
        } catch let error as CKError where error.code == .unknownItem || error.code == .zoneNotFound { return nil }
    }
    private func subscribe(zone: CKRecordZone.ID, account: String) async throws {
        let key = account + "/" + zone.zoneName
        guard !subscriptions.contains(key) else { return }
        let subscription = CKRecordZoneSubscription(zoneID: zone, subscriptionID: "zv-push-" + zone.zoneName)
        let info = CKSubscription.NotificationInfo()
        info.shouldSendContentAvailable = true
        subscription.notificationInfo = info
        try await check(account)
        do { _ = try await database.subscription(for: subscription.subscriptionID) }
        catch let error as CKError where error.code == .unknownItem {
            _ = try await database.save(subscription)
        }
        subscriptions.insert(key)
    }
    /// While locked, stage only ciphertext. The committed cursor advances after authentication on unlock.
    public func receivePush(zoneName: String) async throws -> Bool {
        guard zoneName.hasPrefix(prefix), let id = UUID(uuidString: String(zoneName.dropFirst(prefix.count))),
              let box = try await store.list().first(where: { $0.id == id }),
              let state = try await store.syncState(box), state.enabled else { return false }
        try await check(state.account)
        let zone = CKRecordZone.ID(zoneName: zoneName)
        let round = RevisionExchange(zone: zone, outgoing: [:]) { [self] in
            try await check(state.account)
            guard try await store.syncState(box) == state else { throw VaultSyncError.disabled }
        }
        let delta = try await round.exchange(database: database, checkpoint: state.checkpoint)
        try await check(state.account)
        try await store.stageIncoming(delta, box: box, state: state)
        return !delta.records.isEmpty
    }
    public func synchronize(_ session: Session, enable: Bool = false, passwordChoice: PasswordChoice = .automatic) async throws {
        let identity = try await account()
        if enable { try await store.enableSync(session, account: identity) }
        let offer = try await store.offer(session, account: identity)
        let zone = CKRecordZone(zoneName: prefix + session.box.id.uuidString)
        let remote = try await manifest(in: zone.zoneID)
        let action = try await store.decide(remote?.1, offer: offer, session: session, choice: passwordChoice)
        let selected: CloudManifest
        if action == .upload {
            try await check(identity)
            try await store.validateSync(session, state: offer.state)
            if remote == nil { _ = try await database.save(zone) }
            let record = remote?.0 ?? CKRecord(recordType: "ZVManifest", recordID: .init(recordName: "manifest", zoneID: zone.zoneID))
            record["payload"] = try JSONEncoder().encode(offer.manifest)
            try await check(identity)
            let result = try await database.modifyRecords(saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged)
            guard let saved = result.saveResults[record.recordID] else { throw VaultSyncError.interrupted }
            _ = try saved.get()
            selected = offer.manifest
        } else {
            guard let remote else { throw VaultSyncError.record }
            selected = remote.1
        }
        let round = RevisionExchange(zone: zone.zoneID, outgoing: offer.pending) { [self] in
            try await check(identity)
            try await store.validateSync(session, state: offer.state)
        }
        var delta = try await round.exchange(database: database, checkpoint: offer.inbox?.checkpoint ?? offer.state.checkpoint)
        if let inbox = offer.inbox {
            try delta.records.merge(inbox.records) { a, b in
                guard a == b else { throw VaultSyncError.record }
                return a
            }
        }
        try await check(identity)
        try await store.commit(delta, manifest: selected, offer: offer, session: session)
        try await subscribe(zone: zone.zoneID, account: identity)
    }
    public func download(name: String, password: String) async throws -> Box {
        let identity = try await account()
        let zones = try await database.allRecordZones()
        var match: (UUID, CKRecordZone.ID, CloudManifest)?
        for zone in zones where zone.zoneID.zoneName.hasPrefix(prefix) {
            guard let id = UUID(uuidString: String(zone.zoneID.zoneName.dropFirst(prefix.count))),
                  let (_, remote) = try await manifest(in: zone.zoneID) else { continue }
            do {
                _ = try await store.openCloudBox(id: id, name: name, password: password, manifest: remote)
                guard match == nil else { throw VaultError.duplicate }
                match = (id, zone.zoneID, remote)
            } catch VaultError.authentication { continue }
        }
        guard let (id, zone, remote) = match else { throw VaultSyncError.missing }
        let round = RevisionExchange(zone: zone, outgoing: [:]) { [self] in try await check(identity) }
        let delta = try await round.exchange(database: database, checkpoint: nil)
        try await check(identity)
        return try await store.importCloudBox(id: id, name: name, password: password, manifest: remote, delta: delta, account: identity)
    }
}

private actor RevisionExchange: CKSyncEngineDelegate {
    let zone: CKRecordZone.ID
    let outgoing: [UUID: Data]
    let validate: @Sendable () async throws -> Void
    private var delta = SyncDelta()
    private var failure: Error?
    private var assets: [URL] = []

    init(zone: CKRecordZone.ID, outgoing: [UUID: Data], validate: @escaping @Sendable () async throws -> Void) {
        self.zone = zone
        self.outgoing = outgoing
        self.validate = validate
    }
    func exchange(database: CKDatabase, checkpoint: Data?) async throws -> SyncDelta {
        defer { for file in assets { try? FileManager.default.removeItem(at: file) } }
        let previous = try checkpoint.map { try JSONDecoder().decode(CKSyncEngine.State.Serialization.self, from: $0) }
        var config = CKSyncEngine.Configuration(database: database, stateSerialization: previous, delegate: self)
        config.automaticallySync = false
        let engine = CKSyncEngine(config)
        delta.checkpoint = checkpoint
        try await validate()
        try await engine.fetchChanges(.init(scope: .zoneIDs([zone])))
        if let failure { throw failure }
        try await validate()
        let saves = outgoing.keys.filter { delta.records[$0] == nil }.map {
            CKSyncEngine.PendingRecordZoneChange.saveRecord(.init(recordName: $0.uuidString, zoneID: zone))
        }
        // SQLite's immutable revisions and confirmed set are authoritative after a crash.
        engine.state.remove(pendingRecordZoneChanges: engine.state.pendingRecordZoneChanges)
        if !saves.isEmpty {
            engine.state.add(pendingRecordZoneChanges: saves)
            try await engine.sendChanges(.init(scope: .zoneIDs([zone])))
        }
        if let failure { throw failure }
        guard Set(outgoing.keys).isSubset(of: Set(delta.records.keys).union(delta.acknowledged)) else { throw VaultSyncError.interrupted }
        return delta
    }
    func nextRecordZoneChangeBatch(_ context: CKSyncEngine.SendChangesContext, syncEngine: CKSyncEngine) async -> CKSyncEngine.RecordZoneChangeBatch? {
        do {
            if let failure { throw failure }
            try await validate()
            var records: [CKRecord] = []
            for change in syncEngine.state.pendingRecordZoneChanges where context.options.scope.contains(change) {
                guard case .saveRecord(let id) = change, id.zoneID == zone,
                      let uuid = UUID(uuidString: id.recordName), let data = outgoing[uuid] else { throw VaultSyncError.record }
                let record = CKRecord(recordType: "ZVRevision", recordID: id)
                if data.count > 256 * 1024 {
                    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                    try data.write(to: url, options: .atomic)
                    assets.append(url)
                    record["asset"] = CKAsset(fileURL: url)
                } else { record["payload"] = data }
                records.append(record)
                if records.count == 100 { break }
            }
            return records.isEmpty ? nil : .init(recordsToSave: records)
        } catch { failure = error; return nil }
    }
    private func receive(_ record: CKRecord) throws {
        guard record.recordID.zoneID == zone else { throw VaultSyncError.record }
        if record.recordID.recordName == "manifest", record.recordType == "ZVManifest" { return }
        guard record.recordType == "ZVRevision", let id = UUID(uuidString: record.recordID.recordName) else { throw VaultSyncError.record }
        let bytes: Data
        if let data = record["payload"] as? Data { bytes = data }
        else if let url = (record["asset"] as? CKAsset)?.fileURL { bytes = try Data(contentsOf: url) }
        else { throw VaultSyncError.record }
        if let existing = delta.records[id], existing != bytes { throw VaultSyncError.record }
        delta.records[id] = bytes
    }
    func handleEvent(_ event: CKSyncEngine.Event, syncEngine: CKSyncEngine) async {
        do {
            switch event {
            case .stateUpdate(let update):
                delta.checkpoint = try JSONEncoder().encode(update.stateSerialization)
            case .accountChange(let change):
                if case .signIn = change.changeType { try await validate() }
                else { throw VaultSyncError.account }
            case .fetchedRecordZoneChanges(let changes):
                guard !changes.deletions.contains(where: { $0.recordID.zoneID == zone }) else { throw VaultSyncError.record }
                for modification in changes.modifications where modification.record.recordID.zoneID == zone {
                    try receive(modification.record)
                }
            case .fetchedDatabaseChanges(let changes):
                if changes.deletions.contains(where: { $0.zoneID == zone }) { throw VaultSyncError.record }
            case .sentRecordZoneChanges(let changes):
                for saved in changes.savedRecords {
                    guard saved.recordID.zoneID == zone, let id = UUID(uuidString: saved.recordID.recordName) else { throw VaultSyncError.record }
                    delta.acknowledged.insert(id)
                }
                for failed in changes.failedRecordSaves {
                    guard failed.error.code == .serverRecordChanged, let server = failed.error.serverRecord else { throw failed.error }
                    try receive(server)
                    syncEngine.state.remove(pendingRecordZoneChanges: [.saveRecord(server.recordID)])
                }
            case .didFetchRecordZoneChanges(let result):
                if let error = result.error { throw error }
            default: break
            }
        } catch { failure = error }
    }
}

extension OfflineStore {
    func validateSync(_ session: Session, state: SyncState) throws {
        _ = try key(session)
        guard let current = try syncState(session.box), current.enabled, current.generation == state.generation,
              current.account == state.account else { throw VaultSyncError.disabled }
    }
}
