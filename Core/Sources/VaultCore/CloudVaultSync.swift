import CloudKit
import Security
import CryptoKit
import Darwin
import Foundation
import os

private enum CloudKitAccountGeneration {
    static let value = OSAllocatedUnfairLock(initialState: UUID())
    static let observe: Void = {
        _ = NotificationCenter.default.addObserver(forName: .CKAccountChanged, object: nil, queue: nil) { _ in
            value.withLock { $0 = UUID() }
            NotificationCenter.default.post(name: CloudVaultSync.accountDidChangeNotification, object: nil)
        }
    }()
}

/// CloudKit implementation of `SyncBackend`: one private-database zone per vault and a single mutable manifest record.
actor CloudKitBackend: SyncBackend {
    nonisolated let kind = SyncBackendKind.cloudKit
    nonisolated let capabilities = SyncBackendCapabilities(pushNotifications: true, incrementalCursor: true,
                                                           immutableManifests: false, externalObjects: false, limit: .standard,
                                                           sharedVaults: true)
    private var subscriptions = Set<String>()
    let container: CKContainer
    private let identifier: String
    static let prefix = "ZeroVault1-"
    private var prefix: String { Self.prefix }
    init(containerID: String) throws {
        guard containerID.hasPrefix("iCloud."), !containerID.contains("$") else { throw VaultSyncError.configuration }
        #if os(macOS)
        guard let task = SecTaskCreateFromSelf(nil),
              let environment = SecTaskCopyValueForEntitlement(task, "com.apple.developer.icloud-container-environment" as CFString, nil) as? String
        else { throw VaultSyncError.configuration }
        self.identifier = try Self.namespaceContainer(containerID, environment: environment)
        #else
        self.identifier = containerID
        #endif
        self.container = CKContainer(identifier: containerID)
        _ = CloudKitAccountGeneration.observe
    }
    static func namespaceContainer(_ container: String, environment: String) throws -> String {
        switch environment {
        case "Production": return container
        case "Development": return "Development/" + container
        default: throw VaultSyncError.configuration
        }
    }
    nonisolated func accountValidator() -> SyncAccountValidation {
        CloudVaultSync.accountValidator()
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
    func probeNamespace() async throws -> SyncNamespace {
        let validateAccount = accountValidator()
        try Task.checkCancellation()
        try Self.requireAvailableAccount(await container.accountStatus())
        let record = try await container.userRecordID()
        try validateAccount()
        let id = SHA256.hash(data: Data((identifier + "/" + record.recordName).utf8)).map { String(format: "%02x", $0) }.joined()
        return SyncNamespace(kind: .cloudKit, id: id)
    }
    private func check(_ expected: String) async throws {
        guard try await probeNamespace().id == expected else { throw VaultSyncError.account }
    }
    static func boxID(zoneName: String) -> UUID? {
        guard let id = UUID(uuidString: String(zoneName.dropFirst(prefix.count))), zoneName == prefix + id.uuidString else { return nil }
        return id
    }
    private func manifest(in zone: CKRecordZone.ID) async throws -> (CKRecord, CloudManifest)? {
        let id = CKRecord.ID(recordName: "manifest", zoneID: zone)
        do {
            let record = try await database.record(for: id)
            guard record.recordType == "ZVManifest", let bytes = record["payload"] as? Data else { throw VaultSyncError.record }
            return (record, try CloudManifest.decode(bytes))
        } catch let error as CKError where error.code == .unknownItem || error.code == .zoneNotFound { return nil }
    }
    func personalInventory(_ vault: UUID, account: String) async throws -> CloudCopyInventory {
        try await personalInventory(vault, account: account, since: nil, retaining: [:]).inventory
    }

    private func personalInventory(_ vault: UUID, account: String, since: CKServerChangeToken?,
                                   retaining previous: [String: String]) async throws -> (inventory: CloudCopyInventory, token: CKServerChangeToken?) {
        let zone = CKRecordZone.ID(zoneName: prefix + vault.uuidString)
        var objects = previous
        var control = Set<String>()
        var token = since
        do {
            while true {
                try await check(account)
                let page = try await database.recordZoneChanges(inZoneWith: zone, since: token, desiredKeys: [], resultsLimit: 200)
                for (id, result) in page.modificationResultsByID {
                    let record = try result.get().record
                    let name = id.recordName
                    if (name == "manifest" && record.recordType == "ZVManifest") ||
                        (UUID(uuidString: name)?.uuidString == name && record.recordType == "ZVRevision") {
                        guard let tag = record.recordChangeTag else { throw VaultSyncError.record }
                        control.remove(name)
                        objects[name] = tag
                    } else {
                        objects[name] = nil
                        control.insert(name)
                    }
                }
                for deletion in page.deletions {
                    objects[deletion.recordID.recordName] = nil
                    control.remove(deletion.recordID.recordName)
                }
                guard objects.count + control.count <= 4 * CloudRevisionBuffer.countLimit else { throw VaultSyncError.sizeLimit }
                token = page.changeToken
                if !page.moreComing { break }
            }
        } catch let error as CKError where error.code == .zoneNotFound {
            return (CloudCopyInventory(objects: [:], hasControlObjects: false), nil)
        }
        return (CloudCopyInventory(objects: objects, hasControlObjects: !control.isEmpty), token)
    }

    func deletePersonalRecords(_ vault: UUID, expected: [String: String], account: String,
                               validate: SyncAccountValidation) async throws {
        let zone = CKRecordZone.ID(zoneName: prefix + vault.uuidString)
        let names = expected.keys.sorted { ($0 == "manifest" ? 0 : 1, $0) < ($1 == "manifest" ? 0 : 1, $1) }
        var token: CKServerChangeToken?
        var remaining: [String: String] = [:]
        for offset in stride(from: 0, to: names.count, by: 100) {
            let (current, checkpoint) = try await personalInventory(vault, account: account, since: token, retaining: remaining)
            guard !current.hasControlObjects, current.objects.allSatisfy({ expected[$0.key] == $0.value }) else { throw VaultError.changed }
            token = checkpoint
            remaining = current.objects
            let ids = names[offset..<min(offset + 100, names.count)].filter { current.objects[$0] != nil }
                .map { CKRecord.ID(recordName: $0, zoneID: zone) }
            guard !ids.isEmpty else { continue }
            try Task.checkCancellation()
            try validate()
            let result = try await database.modifyRecords(saving: [], deleting: ids, atomically: false)
            for id in ids {
                guard let deleted = result.deleteResults[id] else { throw VaultSyncError.interrupted }
                do { try deleted.get() }
                catch let error as CKError where error.code == .unknownItem {}
                remaining[id.recordName] = nil
            }
        }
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
    func didCommit(box: Box, state: SyncState) async throws {
        try await subscribe(zone: CKRecordZone.ID(zoneName: prefix + box.id.uuidString), account: state.account)
    }
    // A fresh engine and buffer are required after expiry. Never carry a partial page into a full snapshot.
    static func recoveringExpiredCursor(_ checkpoint: Data?, fetch: (Data?) async throws -> SyncDelta) async throws -> SyncDelta {
        do { return try await fetch(checkpoint) }
        catch let error as CKError where error.code == .changeTokenExpired && checkpoint != nil {
            try Task.checkCancellation()
            return try await fetch(nil)
        }
    }
    /// While locked, stage only ciphertext. The committed cursor advances after authentication on unlock.
    func stageBackground(box: Box, state: SyncState, validate: @escaping @Sendable () async throws -> Void) async throws -> SyncDelta {
        try await check(state.account)
        let zone = CKRecordZone.ID(zoneName: prefix + box.id.uuidString)
        return try await Self.recoveringExpiredCursor(state.checkpoint) { checkpoint in
            let round = try RevisionExchange(zone: zone, state: state, limit: capabilities.limit) { [self] in
                try await check(state.account)
                try await validate()
            }
            return try await round.exchange(database: database, checkpoint: checkpoint)
        }
    }
    func exchange(offer: SyncOffer, batchLimit: SyncBatchLimit,
                  validate: @escaping @Sendable () async throws -> Void,
                  resolve: @Sendable ([CloudManifest]) async throws -> ManifestResolution) async throws -> SyncExchangeResult {
        let identity = offer.state.account
        let zone = CKRecordZone(zoneName: prefix + offer.box.id.uuidString)
        let remote = try await manifest(in: zone.zoneID)
        let resolution = try await resolve(remote.map { [$0.1] } ?? [])
        let publishManifest: @Sendable () async throws -> Void = { [self] in
            guard resolution.action == .upload else { return }
            try await check(identity)
            try await validate()
            if remote == nil {
                try await offer.authorizeWrite()
                if try await !personalZoneExists(zone.zoneID, account: identity) { _ = try await database.save(zone) }
            }
            let record = remote?.0 ?? CKRecord(recordType: "ZVManifest", recordID: .init(recordName: "manifest", zoneID: zone.zoneID))
            record["payload"] = try JSONEncoder().encode(resolution.selected)
            try await check(identity)
            try await validate()
            try await offer.authorizeWrite()
            let result = try await database.modifyRecords(saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged)
            guard let saved = result.saveResults[record.recordID] else { throw VaultSyncError.interrupted }
            _ = try saved.get()
        }
        if remote == nil { try await publishManifest() }
        let delta = try await Self.recoveringExpiredCursor(offer.inbox?.checkpoint ?? offer.state.checkpoint) { checkpoint in
            let round = try RevisionExchange(zone: zone.zoneID, offer: offer, useInbox: checkpoint != nil, limit: batchLimit) { [self] in
                try await check(identity)
                try await validate()
            }
            return try await round.exchange(database: database, checkpoint: checkpoint) {
                if remote != nil { try await publishManifest() }
            }
        }
        return SyncExchangeResult(delta: delta, manifest: resolution.selected)
    }
    func remoteManifests() async throws -> RemoteManifests {
        var result = RemoteManifests()
        for zone in try await database.allRecordZones() {
            guard let id = Self.boxID(zoneName: zone.zoneID.zoneName) else { continue }
            try await result.load(id) {
                guard let (_, remote) = try await manifest(in: zone.zoneID) else { return [] }
                return [remote]
            }
        }
        return result
    }
    func fetchVault(id: UUID) async throws -> SyncDelta {
        let identity = try await probeNamespace().id
        let zone = CKRecordZone.ID(zoneName: prefix + id.uuidString)
        let round = try RevisionExchange(zone: zone, limit: capabilities.limit) { [self] in try await check(identity) }
        return try await round.exchange(database: database, checkpoint: nil)
    }

    private static let migrationName = "sync-migration"
    private static let migrationType = "ZVMigration"

    private func migrationJournal(vault: UUID) async throws -> (CKRecord?, [MigrationRecord]) {
        let zone = CKRecordZone.ID(zoneName: prefix + vault.uuidString)
        let id = CKRecord.ID(recordName: Self.migrationName, zoneID: zone)
        do {
            let record = try await database.record(for: id)
            guard record.recordType == Self.migrationType, let payload = record["payload"] as? Data,
                  payload.count <= MigrationRecord.maxBytes else { throw VaultSyncError.record }
            return (record, try JSONDecoder().decode([MigrationRecord].self, from: payload))
        } catch let error as CKError where error.code == .unknownItem || error.code == .zoneNotFound {
            return (nil, [])
        }
    }

    func migrationRecords(vault: UUID, account: String) async throws -> [MigrationRecord] {
        try await check(account)
        return try await migrationJournal(vault: vault).1
    }

    func publishMigration(_ entry: MigrationRecord, validate: @Sendable () async throws -> Void) async throws {
        let zone = CKRecordZone.ID(zoneName: prefix + entry.move.vault.uuidString)
        let (existing, journal) = try await migrationJournal(vault: entry.move.vault)
        if journal.contains(entry) { return }
        try await validate()
        if existing == nil, entry.binding == entry.move.target,
           try await !personalZoneExists(zone, account: entry.binding.account) {
            _ = try await database.save(CKRecordZone(zoneID: zone))
        }
        let record = existing ?? CKRecord(recordType: Self.migrationType, recordID: .init(recordName: Self.migrationName, zoneID: zone))
        let payload = try JSONEncoder().encode(journal + [entry])
        guard journal.count < MigrationRecord.maxRecords, payload.count <= MigrationRecord.maxBytes else { throw VaultSyncError.sizeLimit }
        record["payload"] = payload
        try await validate()
        let result = try await database.modifyRecords(saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged)
        guard let saved = result.saveResults[record.recordID] else { throw VaultSyncError.interrupted }
        _ = try saved.get()
    }

    private func personalZoneExists(_ zone: CKRecordZone.ID, account: String) async throws -> Bool {
        try await check(account)
        do {
            let result = try await database.recordZone(for: zone)
            guard result.zoneID == zone else { throw VaultSyncError.interrupted }
            return true
        } catch let error as CKError where error.code == .zoneNotFound {
            subscriptions.remove(account + "/" + zone.zoneName)
            return false
        }
    }

    func migrationSnapshot(vault: UUID) async throws -> MigrationSnapshot {
        let zone = CKRecordZone.ID(zoneName: prefix + vault.uuidString)
        let account = try await probeNamespace().id
        guard try await personalZoneExists(zone, account: account) else { return MigrationSnapshot(heads: [], delta: SyncDelta()) }
        let head = try await manifest(in: zone)?.1
        return try await MigrationSnapshot(heads: head.map { [$0] } ?? [], delta: fetchVault(id: vault))
    }
}

/// Public CloudKit entry point used by the app; orchestration lives in `SyncCoordinator`.
public actor CloudVaultSync {
    public nonisolated static let accountDidChangeNotification = Notification.Name("ZeroVault.CloudKitAccountDidChange")
    public nonisolated static func accountGeneration() -> UUID {
        _ = CloudKitAccountGeneration.observe
        return CloudKitAccountGeneration.value.withLock { $0 }
    }
    nonisolated static func accountValidator(expecting expected: UUID? = nil) -> SyncAccountValidation {
        let generation = expected ?? CloudVaultSync.accountGeneration()
        return SyncAccountValidation { publish in
            try CloudKitAccountGeneration.value.withLockUnchecked { current in
                try Task.checkCancellation()
                guard current == generation else { throw VaultSyncError.account }
                try publish()
            }
        }
    }
    private let backend: CloudKitBackend
    private let coordinator: SyncCoordinator
    private let store: VaultStore
    public init(containerID: String, store: VaultStore) throws {
        backend = try CloudKitBackend(containerID: containerID)
        coordinator = SyncCoordinator(backend: backend, store: store)
        self.store = store
    }
    static func requireAvailableAccount(_ status: CKAccountStatus) throws { try CloudKitBackend.requireAvailableAccount(status) }
    public func accountSnapshot() async throws -> (summary: String, pending: Set<UUID>) {
        let validate = backend.accountValidator()
        let account = try await backend.probeNamespace().id
        let pending = try await store.pendingCloudUpdates(account: account)
        try validate()
        return (String(account.prefix(8)), pending)
    }
    public func inspectPersonalCopy(_ session: Session, reviewed: VaultSyncSummary) async throws -> CloudCopyInventory {
        let account = try await store.cloudCopyAccount(session, reviewed: reviewed)
        return try await backend.personalInventory(session.box.id, account: account)
    }

    public func deletePersonalCopy(_ session: Session, reviewed: VaultSyncSummary, password: String,
                                   inventory: CloudCopyInventory) async throws -> CloudCopyRecovery {
        let validate = backend.accountValidator()
        let account = try await store.cloudCopyAccount(session, reviewed: reviewed)
        try await coordinator.requireWritable(session, account: account)
        let vault = session.box.id
        return try await store.deleteCloudCopy(session, reviewed: reviewed, password: password, expected: inventory,
                                               account: account, validateAccount: validate, inspect: { [backend] in
            try await backend.personalInventory(vault, account: account)
        }, delete: { [backend, coordinator] in
            try await coordinator.requireWritable(session, account: account)
            try await backend.deletePersonalRecords(vault, expected: $0, account: account, validate: validate)
        })
    }

    public func recoverPersonalCopy(_ session: Session, reviewed: VaultSyncSummary) async throws -> CloudCopyRecovery {
        let validate = backend.accountValidator()
        let account = try await store.cloudCopyAccount(session, reviewed: reviewed)
        return try await store.recoverCloudCopy(session, reviewed: reviewed, account: account, validateAccount: validate) { [backend] in
            try await backend.personalInventory(session.box.id, account: account)
        }
    }

    public func cancelPersonalCopyRemoval(_ session: Session, reviewed: VaultSyncSummary,
                                          stopChangedRemoval: Bool = false, accountGeneration: UUID? = nil) async throws {
        let validate = Self.accountValidator(expecting: accountGeneration)
        try validate()
        let account = try await store.cloudCopyAccount(session, reviewed: reviewed)
        try await store.cancelCloudCopyRemoval(session, reviewed: reviewed, account: account, validateAccount: validate,
                                               stopChangedRemoval: stopChangedRemoval) { [backend] in
            try await backend.personalInventory(session.box.id, account: account)
        }
    }

    public func receivePush(zoneName: String) async throws -> Bool {
        guard let id = CloudKitBackend.boxID(zoneName: zoneName) else { return false }
        return try await coordinator.receivePush(boxID: id)
    }
    public func synchronize(_ session: Session, enable: Bool = false, passwordChoice: PasswordChoice = .automatic,
                            accountGeneration: UUID? = nil) async throws {
        try await coordinator.synchronize(session, enable: enable, passwordChoice: passwordChoice,
                                          validateAccount: Self.accountValidator(expecting: accountGeneration))
    }
    func migrate(_ session: Session, to target: SyncCoordinator) async throws {
        try await coordinator.migrate(session, to: target)
    }
    /// Moves a vault bound to Google Drive onto iCloud; call again after an interruption to resume.
    public func migrate(_ session: Session, from drive: GoogleDriveVaultSync) async throws {
        try await drive.migrate(session, to: coordinator)
    }

    public func cancelMigration(_ session: Session, from drive: GoogleDriveVaultSync) async throws {
        try await drive.cancelMigration(session, to: coordinator)
    }

    func cancelMigration(_ session: Session, to target: SyncCoordinator) async throws {
        try await coordinator.cancelMigration(session, to: target)
    }
    /// Shared vault zones visible to this account (own zones and zones shared through `CKShare`).
    public func sharedVaults() async throws -> [SharedVaultRef] { try await coordinator.sharedVaults() }
    public func createSharedVault(id: UUID) async throws -> SharedVaultRef { try await coordinator.createSharedVault(id: id) }
    #if os(macOS)
    public nonisolated static func isVaultInvitation(_ metadata: CKShare.Metadata) -> Bool {
        metadata.participantRole == .privateUser && metadata.participantPermission == .readOnly &&
            (try? CloudKitSharing.validateReadOnlyShare(metadata.share, type: CloudKitSharing.shareType)) != nil
    }
    public func createSharedVault(id: UUID, account: String) async throws -> SharedVaultRef {
        try await backend.createSharedVault(id: id, expected: account)
    }
    public func sharedAccount(_ expected: String? = nil) async throws -> SharedVaultAccount {
        try await backend.sharedAccount(expected)
    }
    public func sharedConnection(_ ref: SharedVaultRef) async throws -> SharedVaultConnection {
        try await backend.sharedConnection(ref)
    }
    public func sharedInvitation(_ ref: SharedVaultRef, account: String) async throws -> CloudKitVaultInvitation {
        try await backend.invitation(ref, account: account)
    }
    public func acceptSharedInvitation(_ metadata: CKShare.Metadata, generation: UUID) async throws -> SharedVaultRef {
        try await backend.acceptShare(metadata, accountGeneration: generation, type: CloudKitSharing.shareType)
    }
    public func recoveredOwnerRef(_ invite: SharedInvite, account: String) async throws -> SharedVaultRef {
        try await backend.recoveredOwnerRef(invite, account: account)
    }
    public func ownerShareExists(_ ref: SharedVaultRef, account: String) async throws -> Bool {
        try await backend.ownerShareExists(ref, account: account)
    }
    public func stopSharedVault(_ ref: SharedVaultRef, account: String) async throws {
        try await backend.stopShare(ref, account: account)
    }
    public func sharedVaultIsActive(_ ref: SharedVaultRef, account: String) async throws -> Bool {
        try await backend.isActive(ref, account: account)
    }
    #endif
    #if DEBUG && os(macOS)
    public nonisolated static func isProbeInvitation(_ metadata: CKShare.Metadata) -> Bool {
        (try? CloudKitSharing.validateReadOnlyShare(metadata.share, type: CloudKitSharing.probeType)) != nil
    }
    public nonisolated func shareProbeTransport() -> CloudKitShareProbeTransport { .init(backend: backend) }
    #endif
    public func remoteVaultCatalog() async throws -> CloudVaultCatalog { try await coordinator.remoteVaultCatalog() }
    public func discoverVaults(password: String) async throws -> CloudVaultDiscovery {
        try await coordinator.discoverVaults(password: password)
    }
    public func download(vaultID: UUID, password: String, localName: String? = nil) async throws -> Box {
        try await coordinator.download(vaultID: vaultID, password: password, localName: localName)
    }
    public func download(name: String, password: String) async throws -> Box {
        try await coordinator.download(name: name, credential: .masterPassword(password))
    }
}

actor RevisionExchange: CKSyncEngineDelegate {
    let zone: CKRecordZone.ID
    private let outgoing: [UUID: Data]
    private let order: [UUID]
    private let syncState: SyncState?
    private let authorizeWrite: @Sendable () async throws -> Void
    let validate: @Sendable () async throws -> Void
    private var delta = SyncDelta()
    private var received: CloudRevisionBuffer
    private var failure: Error?
    private var assets: [URL] = []

    init(zone: CKRecordZone.ID, offer: SyncOffer? = nil, useInbox: Bool = true, initialRecords: [UUID: Data] = [:], state: SyncState? = nil, limit: SyncBatchLimit,
         validate: @escaping @Sendable () async throws -> Void) throws {
        self.zone = zone
        outgoing = offer?.pending ?? [:]
        order = offer?.order ?? []
        syncState = offer?.state ?? state
        authorizeWrite = offer?.authorizeWrite ?? { @Sendable in }
        self.validate = validate
        received = try CloudRevisionBuffer(records: useInbox ? offer?.inbox?.records ?? initialRecords : initialRecords, limit: limit)
    }
    func exchange(database: CKDatabase, checkpoint: Data?,
                  beforeSending: @Sendable () async throws -> Void = {}) async throws -> SyncDelta {
        defer { for file in assets { try? FileManager.default.removeItem(at: file) } }
        let previous = try checkpoint.map { try JSONDecoder().decode(CKSyncEngine.State.Serialization.self, from: $0) }
        var config = CKSyncEngine.Configuration(database: database, stateSerialization: previous, delegate: self)
        config.automaticallySync = false
        let engine = CKSyncEngine(config)
        delta.checkpoint = checkpoint
        try await validate()
        try await engine.fetchChanges(.init(scope: .zoneIDs([zone])))
        try await prepareToSend(fullSnapshot: checkpoint == nil, beforeSending: beforeSending)
        try await validate()
        let saves = order.filter { received.records[$0] == nil }.map {
            CKSyncEngine.PendingRecordZoneChange.saveRecord(.init(recordName: $0.uuidString, zoneID: zone))
        }
        // SQLite's immutable revisions and confirmed set are authoritative after a crash.
        engine.state.remove(pendingRecordZoneChanges: engine.state.pendingRecordZoneChanges)
        if !saves.isEmpty {
            engine.state.add(pendingRecordZoneChanges: saves)
            try await engine.sendChanges(.init(scope: .zoneIDs([zone])))
        }
        if let failure { throw failure }
        delta.records = received.records
        guard Set(outgoing.keys).isSubset(of: Set(delta.records.keys).union(delta.acknowledged)) else { throw VaultSyncError.interrupted }
        return delta
    }

    func prepareToSend(fullSnapshot: Bool, beforeSending: @Sendable () async throws -> Void) async throws {
        if let failure { throw failure }
        if fullSnapshot, let confirmed = syncState?.confirmed, !confirmed.isSubset(of: received.records.keys) {
            throw VaultSyncError.remoteDataLost
        }
        try await beforeSending()
    }

    func nextRecordZoneChangeBatch(_ context: CKSyncEngine.SendChangesContext, syncEngine: CKSyncEngine) async -> CKSyncEngine.RecordZoneChangeBatch? {
        do {
            if let failure { throw failure }
            try await validate()
            try await authorizeWrite()
            let changes = syncEngine.state.pendingRecordZoneChanges.filter { context.options.scope.contains($0) }
            let records = try recordsToSave(changes)
            return records.isEmpty ? nil : .init(recordsToSave: records)
        } catch { failure = error; return nil }
    }

    /// Engine callbacks may reorder pending changes. Preserve the validated parent-first order across batches.
    func recordsToSave(_ changes: [CKSyncEngine.PendingRecordZoneChange]) throws -> [CKRecord] {
        var pending: [UUID: CKRecord.ID] = [:]
        for change in changes {
            guard case .saveRecord(let id) = change, id.zoneID == zone,
                  let uuid = UUID(uuidString: id.recordName), outgoing[uuid] != nil else { throw VaultSyncError.record }
            pending[uuid] = id
        }
        var records: [CKRecord] = []
        for uuid in order {
            guard let id = pending[uuid], let data = outgoing[uuid] else { continue }
            guard data.count <= CloudRevisionBuffer.recordLimit else { throw VaultSyncError.sizeLimit }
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
        return records
    }

    private func receive(_ record: CKRecord) throws {
        guard record.recordID.zoneID == zone else { throw VaultSyncError.record }
        if (record.recordID.recordName == "manifest" && record.recordType == "ZVManifest")
            || (record.recordID.recordName == "sync-migration" && record.recordType == "ZVMigration") {
            delta.manifestChanged = true
            return
        }
        guard record.recordType == "ZVRevision", let id = UUID(uuidString: record.recordID.recordName) else { throw VaultSyncError.record }
        try received.insert(id) { capacity in
            if let data = record["payload"] as? Data { return data }
            if let url = (record["asset"] as? CKAsset)?.fileURL { return try CloudRevisionBuffer.readAsset(url, limit: capacity) }
            throw VaultSyncError.record
        }
    }
    func handleEvent(_ event: CKSyncEngine.Event, syncEngine: CKSyncEngine) async {
        guard failure == nil else { return }
        do {
            switch event {
            case .stateUpdate(let update):
                delta.checkpoint = try JSONEncoder().encode(update.stateSerialization)
            case .accountChange(let change):
                if case .signIn = change.changeType { try await validate() }
                else { throw VaultSyncError.account }
            case .fetchedRecordZoneChanges(let changes):
                for deletion in changes.deletions where deletion.recordID.zoneID == zone {
                    let name = deletion.recordID.recordName
                    if (name == "manifest" && syncState?.masterDigest != nil)
                        || UUID(uuidString: name).map({ syncState?.confirmed.contains($0) == true }) == true {
                        throw VaultSyncError.remoteDataLost
                    }
                    throw VaultSyncError.record
                }
                for modification in changes.modifications where modification.record.recordID.zoneID == zone {
                    try receive(modification.record)
                }
            case .fetchedDatabaseChanges(let changes):
                if changes.deletions.contains(where: { $0.zoneID == zone }) {
                    throw syncState?.masterDigest != nil ? VaultSyncError.remoteDataLost : VaultSyncError.record
                }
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
                if let error = result.error {
                    if error.code == .zoneNotFound, syncState?.masterDigest != nil { throw VaultSyncError.remoteDataLost }
                    throw error
                }
            default: break
            }
        } catch { failure = error }
    }
}

extension VaultStore {
    func validateSync(_ session: Session, state: SyncState) throws {
        _ = try key(session)
        guard let current = try syncState(session.box), current.enabled, current.generation == state.generation,
              current.account == state.account else { throw VaultSyncError.disabled }
    }
}
