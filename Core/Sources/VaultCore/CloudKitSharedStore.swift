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
        shareType: String? = nil,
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
            if let shareType { share[CKShare.SystemFieldKey.shareType] = shareType }
            _ = try await saveRecord(share)
        }
        try Task.checkCancellation()
        guard let share = record as? CKShare, share.recordID == shareID,
              share.publicPermission == .none else { throw VaultSyncError.record }
        if let shareType { _ = try validateReadOnlyShare(share, type: shareType) }
        return share
    }

    static func validateReadOnlyShare(_ share: CKShare, type: String) throws -> UUID {
        guard share.recordID.recordName == CKRecordNameZoneWideShare,
              let id = vault(zoneName: share.recordID.zoneID.zoneName),
              share[CKShare.SystemFieldKey.shareType] as? String == type else { throw VaultSyncError.record }
        guard share.publicPermission == .none,
              share.participants.allSatisfy({ $0.role == .owner || ($0.role == .privateUser && $0.permission == .readOnly) }) else {
            throw VaultSyncError.restricted
        }
        return id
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

    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool) {
        var token = checkpoint.flatMap { try? NSKeyedUnarchiver.unarchivedObject(ofClass: CKServerChangeToken.self, from: $0) }
        var isFullSnapshot = token == nil
        var entries: [SharedObjectEntry] = []
        while true {
            let changes: (modificationResultsByID: [CKRecord.ID: Result<CKDatabase.RecordZoneChange.Modification, Error>],
                          deletions: [CKDatabase.RecordZoneChange.Deletion], changeToken: CKServerChangeToken, moreComing: Bool)
            do { changes = try await database.recordZoneChanges(inZoneWith: zone, since: token) }
            catch let error as CKError where error.code == .changeTokenExpired && token != nil {
                token = nil
                isFullSnapshot = true
                entries = []
                continue
            } catch let error as CKError { throw Self.map(error) }
            guard changes.deletions.isEmpty else { throw VaultSyncError.record }
            for (_, result) in changes.modificationResultsByID {
                if let item = entry(try result.get().record) { entries.append(item) }
            }
            token = changes.changeToken
            if !changes.moreComing {
                return (entries, try NSKeyedArchiver.archivedData(withRootObject: changes.changeToken, requiringSecureCoding: true), isFullSnapshot)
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

#if DEBUG && os(macOS)
/// Task 03's signed-device check. Only fixed synthetic markers ever cross this API.
public struct CloudKitShareProbeTransport: Sendable {
    private let backend: CloudKitBackend
    private static let shareType = "org.zerovault.cloudkit.share-check"
    private static let initialMarkerID = "check-initial"
    private static let initial = Data([0x5A, 0x56, 0x01])
    private static let later = Data([0x5A, 0x56, 0x02])

    init(backend: CloudKitBackend) { self.backend = backend }

    public struct Invitation: Sendable {
        public let share: CKShare
        public let container: CKContainer
    }

    public enum OwnerStatus: Equatable, Sendable {
        case preparing
        case active(participants: Int)
        case stopped
    }

    public func accountNamespace() async throws -> String { try await backend.probeNamespace().id }

    public func invitation(id: UUID, namespace: String, create: Bool) async throws -> Invitation {
        let validate = try await authorize(namespace)
        let container = backend.container
        let database = container.privateCloudDatabase
        let share: CKShare
        if create {
            share = try await CloudKitSharing.confirmPrivateShare(vault: id, shareType: Self.shareType, fetchZone: {
                try validate()
                return try await database.recordZone(for: $0)
            }, saveZone: {
                try validate()
                return try await database.save($0)
            }, fetchRecord: {
                try validate()
                return try await database.record(for: $0)
            }, saveRecord: {
                try validate()
                let zone = $0.recordID.zoneID
                // A stopped share leaves the initial marker in its original zone.
                guard try await hasInitialMarker(id: id, zone: zone, database: database) == false else {
                    throw VaultSyncError.restricted
                }
                try validate()
                return try await database.save($0)
            })
            let channel = channel(for: share.recordID.zoneID, id: id, database: database, writable: true)
            try validate()
            try await channel.publish(.external(id: Self.initialMarkerID), Self.initial)
            guard try await channel.external(Self.initialMarkerID) == Self.initial else { throw VaultSyncError.record }
        } else {
            guard let current = try await ownerShare(id: id, database: database) else { throw VaultSyncError.missing }
            try validate()
            guard try await hasInitialMarker(id: id, zone: current.recordID.zoneID, database: database) else {
                throw VaultSyncError.missing
            }
            share = current
        }
        try validate()
        return Invitation(share: share, container: container)
    }

    public func ownerStatus(id: UUID, namespace: String) async throws -> OwnerStatus {
        let validate = try await authorize(namespace)
        let database = backend.container.privateCloudDatabase
        let status = try await Self.ownerStatus(fetchShare: {
            try await ownerShare(id: id, database: database)
        }, hasInitialMarker: {
            try validate()
            let zone = CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(id))
            return try await hasInitialMarker(id: id, zone: zone, database: database)
        })
        try validate()
        return status
    }

    static func ownerStatus(fetchShare: () async throws -> CKShare?,
                            hasInitialMarker: () async throws -> Bool) async throws -> OwnerStatus {
        do {
            let share = try await fetchShare()
            // A share can be saved before its initial marker is confirmed.
            guard try await hasInitialMarker() else { return .preparing }
            guard let share else { return .stopped }
            return .active(participants: share.participants.filter { $0.role != .owner }.count)
        } catch let error as CKError where error.code == .zoneNotFound {
            return .preparing
        }
    }

    public func publishLater(id: UUID, namespace: String) async throws {
        let validate = try await authorize(namespace)
        let database = backend.container.privateCloudDatabase
        guard let share = try await ownerShare(id: id, database: database) else { throw VaultSyncError.missing }
        try validate()
        let channel = channel(for: share.recordID.zoneID, id: id, database: database, writable: true)
        try await channel.publish(.external(id: "check-later"), Self.later)
        guard try await channel.external("check-later") == Self.later else { throw VaultSyncError.record }
        try validate()
    }

    public func accept(_ metadata: CKShare.Metadata, accountGeneration: UUID) async throws -> SharedVaultRef {
        guard CloudVaultSync.accountGeneration() == accountGeneration else { throw VaultSyncError.account }
        let validate = try await authorize()
        let container = backend.container
        func validateInvitation(_ invitation: CKShare.Metadata) throws -> UUID {
            guard invitation.containerIdentifier == container.containerIdentifier,
                  invitation.participantRole == .privateUser, invitation.participantPermission == .readOnly else {
                throw VaultSyncError.restricted
            }
            return try CloudKitSharing.validateReadOnlyShare(invitation.share, type: Self.shareType)
        }
        let id = try validateInvitation(metadata)
        let recordID = metadata.share.recordID
        try validate()
        guard CloudVaultSync.accountGeneration() == accountGeneration else { throw VaultSyncError.account }
        let current: CKShare.Metadata
        if metadata.participantStatus == .pending {
            // Acceptance can have reached CloudKit even if the caller saw a readback error.
            guard let url = metadata.share.url else { throw VaultSyncError.record }
            current = try await container.shareMetadata(for: url)
            guard current.share.recordID == recordID else { throw VaultSyncError.record }
            _ = try validateInvitation(current)
        } else {
            current = metadata
        }
        let zone = recordID.zoneID
        try await Self.confirmViewerAccess(current.participantStatus, submit: {
            try validate()
            _ = try await container.accept(current)
        }, readBack: {
            try validate()
            _ = try await viewerShare(id: id, zone: zone, database: container.sharedCloudDatabase)
        })
        try validate()
        return SharedVaultRef(id: id, location: CloudKitSharing.location(shared: true, zone: zone), writable: false)
    }

    static func confirmViewerAccess(_ status: CKShare.ParticipantAcceptanceStatus,
                                    submit: () async throws -> Void, readBack: () async throws -> Void) async throws {
        switch status {
        case .pending: try await submit()
        case .accepted: break
        default: throw VaultSyncError.restricted
        }
        try await readBack()
    }

    public func readMarkers(_ ref: SharedVaultRef) async throws -> (initial: Bool, later: Bool) {
        let validate = try await authorize()
        let (database, zone) = try await viewerLocation(ref)
        try validate()
        let channel = channel(for: zone, id: ref.id, database: database, writable: false)
        let initial = try await channel.external(Self.initialMarkerID)
        let later = try await channel.external("check-later")
        try validate()
        return (initial == Self.initial, later == Self.later)
    }

    public func verifyServerDeniesWrite(_ ref: SharedVaultRef) async throws -> Bool {
        let validate = try await authorize()
        let (database, zone) = try await viewerLocation(ref)
        try validate()
        // Exercise CloudKit's ACL, independently of the app's own read-only channel guard.
        let store = CloudKitSharedStore(database: database, zone: zone)
        do { try await store.create(.external(id: "check-denied-" + UUID().uuidString), data: Self.initial) }
        catch VaultSyncError.restricted {
            try validate()
            return true
        }
        try validate()
        return false
    }

    private func authorize(_ expectedNamespace: String? = nil) async throws -> SyncAccountValidation {
        let validate = backend.accountValidator()
        let namespace = try await backend.probeNamespace()
        try validate()
        guard expectedNamespace == nil || expectedNamespace == namespace.id else { throw VaultSyncError.account }
        return validate
    }

    private func ownerShare(id: UUID, database: CKDatabase) async throws -> CKShare? {
        let zone = CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(id))
        _ = try await database.recordZone(for: zone)
        do {
            let record = try await database.record(for: CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone))
            guard let share = record as? CKShare,
                  try CloudKitSharing.validateReadOnlyShare(share, type: Self.shareType) == id else { throw VaultSyncError.record }
            return share
        } catch let error as CKError where error.code == .unknownItem { return nil }
    }

    private func viewerLocation(_ ref: SharedVaultRef) async throws -> (CKDatabase, CKRecordZone.ID) {
        guard let (shared, zone) = CloudKitSharing.parse(ref.location), shared else { throw VaultSyncError.record }
        let database = backend.container.sharedCloudDatabase
        _ = try await viewerShare(id: ref.id, zone: zone, database: database)
        return (database, zone)
    }

    private func viewerShare(id: UUID, zone: CKRecordZone.ID, database: CKDatabase) async throws -> CKShare {
        let record = try await database.record(for: CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone))
        guard let share = record as? CKShare,
              try CloudKitSharing.validateReadOnlyShare(share, type: Self.shareType) == id,
              let viewer = share.currentUserParticipant, viewer.role == .privateUser,
              viewer.permission == .readOnly, viewer.acceptanceStatus == .accepted else { throw VaultSyncError.restricted }
        return share
    }

    private func hasInitialMarker(id: UUID, zone: CKRecordZone.ID, database: CKDatabase) async throws -> Bool {
        let channel = channel(for: zone, id: id, database: database, writable: false)
        guard let marker = try await channel.external(Self.initialMarkerID) else { return false }
        guard marker == Self.initial else { throw VaultSyncError.record }
        return true
    }

    private func channel(for zone: CKRecordZone.ID, id: UUID, database: CKDatabase, writable: Bool) -> SharedVaultChannel {
        SharedVaultChannel(store: CloudKitSharedStore(database: database, zone: zone), vault: id,
                           limit: .standard, epochFloor: 0, writable: writable)
    }
}
#endif
