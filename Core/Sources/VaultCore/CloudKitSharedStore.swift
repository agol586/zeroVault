import CloudKit
import Foundation

extension SyncObjectPath {
    /// CloudKit record names; `r-<epoch>-<uuid>` keeps each epoch's revision a distinct record.
    var recordName: String {
        switch self {
        case .manifest(let hash): return "m-" + hash.hexString
        case .revision(let epoch, let id): return "r-\(epoch)-" + id.uuidString
        case .external(let id): return "x-" + id
        }
    }

    init?(recordName name: String) {
        if name.hasPrefix("m-") {
            let hex = name.dropFirst(2)
            guard hex.count == 64, let hash = Data(hexString: String(hex)) else { return nil }
            self = .manifest(hash: hash)
        } else if name.hasPrefix("r-") {
            let parts = name.dropFirst(2).split(separator: "-", maxSplits: 1)
            guard parts.count == 2, let epoch = UInt32(parts[0]), String(epoch) == parts[0],
                  let id = UUID(uuidString: String(parts[1])), id.uuidString == parts[1] else { return nil }
            self = .revision(epoch: epoch, id: id)
        } else if name.hasPrefix("x-") {
            self.init(path: "ext/" + name.dropFirst(2))
        } else { return nil }
    }
}

/// Shared vault zones, owned by one account and shared through a zone-wide `CKShare`.
enum CloudKitSharing {
    /// Distinct from the personal `ZeroVault1-` zones, so personal discovery never sees a shared vault.
    static let prefix = "ZeroVaultS1-"
    static let assetThreshold = 256 * 1024

    static func zoneName(_ vault: UUID) -> String { prefix + vault.uuidString }
    static func vault(zoneName: String) -> UUID? {
        guard zoneName.hasPrefix(prefix), let id = UUID(uuidString: String(zoneName.dropFirst(prefix.count))),
              id.uuidString == zoneName.dropFirst(prefix.count) else { return nil }
        return id
    }
    /// `<private|shared>/<zone>/<owner>`
    static func location(shared: Bool, zone: CKRecordZone.ID) -> String { (shared ? "shared/" : "private/") + zone.zoneName + "/" + zone.ownerName }
    static func parse(_ location: String) -> (shared: Bool, zone: CKRecordZone.ID)? {
        let parts = location.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[0] == "private" || parts[0] == "shared", vault(zoneName: parts[1]) != nil, !parts[2].isEmpty else { return nil }
        return (parts[0] == "shared", CKRecordZone.ID(zoneName: parts[1], ownerName: parts[2]))
    }

    static func confirmPrivateShare(
        vault id: UUID,
        fetchZone: (CKRecordZone.ID) async throws -> CKRecordZone,
        saveZone: (CKRecordZone) async throws -> CKRecordZone,
        fetchRecord: (CKRecord.ID) async throws -> CKRecord,
        saveRecord: (CKRecord) async throws -> CKRecord
    ) async throws -> CKShare {
        let zoneID = CKRecordZone.ID(zoneName: zoneName(id))
        let zone = try await fetchOrCreate(missing: .zoneNotFound) {
            try await fetchZone(zoneID)
        } create: {
            _ = try await saveZone(CKRecordZone(zoneID: zoneID))
        }
        guard zone.zoneID == zoneID else { throw VaultSyncError.record }

        let shareID = CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zoneID)
        let record = try await fetchOrCreate(missing: .unknownItem) {
            try await fetchRecord(shareID)
        } create: {
            let share = CKShare(recordZoneID: zoneID)
            share.publicPermission = .none
            _ = try await saveRecord(share)
        }
        try Task.checkCancellation()
        guard let share = record as? CKShare, share.recordID == shareID,
              share.publicPermission == .none else { throw VaultSyncError.record }
        return share
    }

    private static func fetchOrCreate<T>(missing: CKError.Code, fetch: () async throws -> T,
                                         create: () async throws -> Void) async throws -> T {
        try Task.checkCancellation()
        do { return try await fetch() }
        catch let error as CKError where error.code == missing {}

        try Task.checkCancellation()
        do { try await create() }
        catch {
            guard !(error is CancellationError), (error as? CKError)?.code != .operationCancelled else { throw error }
            // A committed write can lose its response or race another creation.
            try Task.checkCancellation()
            do { return try await fetch() }
            catch let readError as CKError where readError.code == missing { throw error }
        }
        return try await fetch()
    }
}

actor CloudKitSharedStore: SharedObjectStore {
    private let database: CKDatabase
    private let zone: CKRecordZone.ID
    private var cache: [String: CKRecord] = [:]

    init(database: CKDatabase, zone: CKRecordZone.ID) {
        self.database = database
        self.zone = zone
    }

    private func size(_ record: CKRecord) -> Int {
        if let data = record["payload"] as? Data { return data.count }
        guard let url = (record["asset"] as? CKAsset)?.fileURL,
              let bytes = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? Int else { return 0 }
        return bytes
    }

    private func entry(_ record: CKRecord) -> SharedObjectEntry? {
        guard record.recordType == "ZVObject", let path = SyncObjectPath(recordName: record.recordID.recordName) else { return nil }
        cache[record.recordID.recordName] = record
        return SharedObjectEntry(path: path, size: size(record), handle: record.recordID.recordName)
    }

    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data) {
        var token = checkpoint.flatMap { try? NSKeyedUnarchiver.unarchivedObject(ofClass: CKServerChangeToken.self, from: $0) }
        var entries: [SharedObjectEntry] = []
        while true {
            let changes: (modificationResultsByID: [CKRecord.ID: Result<CKDatabase.RecordZoneChange.Modification, Error>],
                          deletions: [CKDatabase.RecordZoneChange.Deletion], changeToken: CKServerChangeToken, moreComing: Bool)
            do { changes = try await database.recordZoneChanges(inZoneWith: zone, since: token) }
            catch let error as CKError where error.code == .changeTokenExpired && token != nil {
                token = nil
                entries = []
                continue
            } catch let error as CKError { throw Self.map(error) }
            guard changes.deletions.isEmpty else { throw VaultSyncError.record }
            for (_, result) in changes.modificationResultsByID {
                if let item = entry(try result.get().record) { entries.append(item) }
            }
            token = changes.changeToken
            if !changes.moreComing {
                return (entries, try NSKeyedArchiver.archivedData(withRootObject: changes.changeToken, requiringSecureCoding: true))
            }
        }
    }

    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data {
        guard entry.size <= limit else { throw VaultSyncError.sizeLimit }
        var record = cache[entry.handle]
        if record == nil { record = try await fetch(entry.handle) }
        if let data = record?["payload"] as? Data { return data }
        guard let url = (record?["asset"] as? CKAsset)?.fileURL else { throw VaultSyncError.record }
        return try CloudRevisionBuffer.readAsset(url, limit: limit)
    }

    private func fetch(_ name: String) async throws -> CKRecord? {
        do { return try await database.record(for: CKRecord.ID(recordName: name, zoneID: zone)) }
        catch let error as CKError where error.code == .unknownItem { return nil }
        catch let error as CKError { throw Self.map(error) }
    }

    func find(_ path: SyncObjectPath) async throws -> SharedObjectEntry? {
        try await fetch(path.recordName).flatMap(entry)
    }

    func create(_ path: SyncObjectPath, data: Data) async throws {
        let record = CKRecord(recordType: "ZVObject", recordID: CKRecord.ID(recordName: path.recordName, zoneID: zone))
        var file: URL?
        defer { file.map { try? FileManager.default.removeItem(at: $0) } }
        if data.count > CloudKitSharing.assetThreshold {
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try data.write(to: url, options: .atomic)
            file = url
            record["asset"] = CKAsset(fileURL: url)
        } else {
            record["payload"] = data
        }
        do {
            let result = try await database.modifyRecords(saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged)
            guard let saved = result.saveResults[record.recordID] else { throw VaultSyncError.interrupted }
            _ = try saved.get()
        } catch let error as CKError { throw Self.map(error) }
    }

    static func map(_ error: CKError) -> Error {
        switch error.code {
        case .permissionFailure: return VaultSyncError.restricted
        case .quotaExceeded: return VaultSyncError.storageFull
        case .notAuthenticated: return VaultSyncError.signedOut
        case .networkUnavailable, .networkFailure, .serviceUnavailable, .requestRateLimited, .zoneBusy: return VaultSyncError.interrupted
        default: return error
        }
    }
}

extension CloudKitBackend {
    func sharedVaults() async throws -> [SharedVaultRef] {
        try Task.checkCancellation()
        try Self.requireAvailableAccount(await container.accountStatus())
        var refs: [SharedVaultRef] = []
        for (isShared, db) in [(false, container.privateCloudDatabase), (true, container.sharedCloudDatabase)] {
            for zone in try await db.allRecordZones() {
                guard let id = CloudKitSharing.vault(zoneName: zone.zoneID.zoneName) else { continue }
                var writable = !isShared
                if isShared, let share = try? await db.record(for: CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone.zoneID)) as? CKShare {
                    writable = share.currentUserParticipant?.permission == .readWrite
                }
                refs.append(SharedVaultRef(id: id, location: CloudKitSharing.location(shared: isShared, zone: zone.zoneID), writable: writable))
            }
        }
        return refs
    }

    func createSharedVault(id: UUID) async throws -> SharedVaultRef {
        try Self.requireAvailableAccount(await container.accountStatus())
        let database = container.privateCloudDatabase
        do {
            let share = try await CloudKitSharing.confirmPrivateShare(vault: id, fetchZone: database.recordZone(for:),
                saveZone: database.save, fetchRecord: database.record(for:), saveRecord: database.save)
            return SharedVaultRef(id: id, location: CloudKitSharing.location(shared: false, zone: share.recordID.zoneID), writable: true)
        } catch let error as CKError { throw CloudKitSharedStore.map(error) }
    }

    func sharedStore(_ ref: SharedVaultRef) async throws -> SharedObjectStore {
        guard let (isShared, zone) = CloudKitSharing.parse(ref.location) else { throw VaultSyncError.record }
        return CloudKitSharedStore(database: isShared ? container.sharedCloudDatabase : container.privateCloudDatabase, zone: zone)
    }
}
