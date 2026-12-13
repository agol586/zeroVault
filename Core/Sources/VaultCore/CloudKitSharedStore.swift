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
    static let prefix = "ZeroVaultShare1-"
    static let shareType = "org.zerovault.shared-vault.v1"
    // Keep signed-device acceptance tests in their original, separate zone namespace.
    static let probeType = "org.zerovault.cloudkit.share-check"
    private static let probePrefix = "ZeroVaultS1-"
    static let assetThreshold = 256 * 1024

    static func zoneName(_ vault: UUID, type: String? = nil) -> String {
        (type == probeType ? probePrefix : prefix) + vault.uuidString
    }
    static func vault(zoneName: String, type: String? = nil) -> UUID? {
        let prefix = type == probeType ? probePrefix : Self.prefix
        guard zoneName.hasPrefix(prefix), let id = UUID(uuidString: String(zoneName.dropFirst(prefix.count))),
              id.uuidString == zoneName.dropFirst(prefix.count) else { return nil }
        return id
    }
    /// `<private|shared>/<zone>/<owner>`
    static func location(shared: Bool, zone: CKRecordZone.ID) -> String { (shared ? "shared/" : "private/") + zone.zoneName + "/" + zone.ownerName }
    static func parse(_ location: String, type: String? = nil) -> (shared: Bool, zone: CKRecordZone.ID)? {
        let parts = location.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[0] == "private" || parts[0] == "shared",
              vault(zoneName: parts[1], type: type) != nil, !parts[2].isEmpty, !parts[2].contains("/") else { return nil }
        return (parts[0] == "shared", CKRecordZone.ID(zoneName: parts[1], ownerName: parts[2]))
    }

    static func zone(for ref: SharedVaultRef, requireOwner: Bool = false) throws -> CKRecordZone.ID {
        guard let (shared, zone) = parse(ref.location), vault(zoneName: zone.zoneName) == ref.id,
              shared != ref.writable, !requireOwner || !shared else { throw VaultSyncError.restricted }
        return zone
    }

    static func confirmPrivateShare(
        vault id: UUID,
        shareType: String? = nil,
        fetchZone: (CKRecordZone.ID) async throws -> CKRecordZone,
        saveZone: (CKRecordZone) async throws -> CKRecordZone,
        fetchRecord: (CKRecord.ID) async throws -> CKRecord,
        saveRecord: (CKRecord) async throws -> CKRecord
    ) async throws -> CKShare {
        let zoneID = CKRecordZone.ID(zoneName: zoneName(id, type: shareType))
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
              let id = vault(zoneName: share.recordID.zoneID.zoneName, type: type),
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

    private let validate: SyncAccountValidation
    private let access: @Sendable () async throws -> Void

    init(database: CKDatabase, zone: CKRecordZone.ID, validate: SyncAccountValidation = .unrestricted,
         access: @escaping @Sendable () async throws -> Void = {}) {
        self.database = database
        self.zone = zone
        self.validate = validate
        self.access = access
    }

    private func size(_ record: CKRecord) -> Int {
        if let data = record["payload"] as? Data { return data.count }
        guard let url = (record["asset"] as? CKAsset)?.fileURL,
              let bytes = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? Int else { return 0 }
        return bytes
    }

    private func entry(_ record: CKRecord) throws -> SharedObjectEntry? {
        if record.recordID.recordName == CKRecordNameZoneWideShare, record is CKShare { return nil }
        guard record.recordID.zoneID == zone, record.recordType == "ZVObject",
              let path = SyncObjectPath(recordName: record.recordID.recordName) else { throw VaultSyncError.record }
        cache[record.recordID.recordName] = record
        return SharedObjectEntry(path: path, size: size(record), handle: record.recordID.recordName)
    }

    func list(since checkpoint: Data?) async throws -> (entries: [SharedObjectEntry], checkpoint: Data, isFullSnapshot: Bool) {
        try await access()
        cache.removeAll()
        var budget = SyncBatchLimit.standard.batchBytes
        var token = checkpoint.flatMap { try? NSKeyedUnarchiver.unarchivedObject(ofClass: CKServerChangeToken.self, from: $0) }
        var isFullSnapshot = token == nil
        var entries: [SharedObjectEntry] = []
        while true {
            let changes: (modificationResultsByID: [CKRecord.ID: Result<CKDatabase.RecordZoneChange.Modification, Error>],
                          deletions: [CKDatabase.RecordZoneChange.Deletion], changeToken: CKServerChangeToken, moreComing: Bool)
            try validate()
            do { changes = try await database.recordZoneChanges(inZoneWith: zone, since: token) }
            catch let error as CKError where error.code == .changeTokenExpired && token != nil {
                token = nil
                isFullSnapshot = true
                entries = []
                cache.removeAll()
                budget = SyncBatchLimit.standard.batchBytes
                continue
            } catch let error as CKError { throw Self.map(error) }
            try validate()
            guard changes.deletions.isEmpty else { throw VaultSyncError.record }
            for (_, result) in changes.modificationResultsByID {
                guard let item = try entry(result.get().record) else { continue }
                guard item.size > 0, item.size <= SyncBatchLimit.standard.recordBytes, item.size <= budget,
                      entries.count < SyncBatchLimit.standard.count else { throw VaultSyncError.sizeLimit }
                budget -= item.size
                entries.append(item)
            }
            token = changes.changeToken
            if !changes.moreComing {
                try await access()
                return (entries, try NSKeyedArchiver.archivedData(withRootObject: changes.changeToken, requiringSecureCoding: true), isFullSnapshot)
            }
        }
    }

    func read(_ entry: SharedObjectEntry, limit: Int) async throws -> Data {
        try validate()
        guard entry.size <= limit else { throw VaultSyncError.sizeLimit }
        var record = cache[entry.handle]
        if record == nil { record = try await fetch(entry.handle) }
        try validate()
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
        try await access()
        try validate()
        let record = try await fetch(path.recordName)
        try validate()
        return try record.flatMap(entry)
    }

    func create(_ path: SyncObjectPath, data: Data, validating session: SyncAccountValidation) async throws {
        try await access()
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
            try validate()
            try session()
            let result = try await database.modifyRecords(saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged)
            guard let saved = result.saveResults[record.recordID] else { throw VaultSyncError.interrupted }
            _ = try saved.get()
            try validate()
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

public struct CloudKitVaultInvitation: Sendable {
    public let share: CKShare
    public let container: CKContainer
    private let generation: UUID
    private let type: String
    public let verify: @Sendable () async throws -> Void

    init(share: CKShare, container: CKContainer, type: String = CloudKitSharing.shareType,
         generation: UUID = CloudVaultSync.accountGeneration(),
         verify: @escaping @Sendable () async throws -> Void = {}) {
        self.share = share
        self.container = container
        self.generation = generation
        self.type = type
        self.verify = verify
    }

    public var isCurrentAccount: Bool { generation == CloudVaultSync.accountGeneration() }

    public func validateForPresentation() throws {
        guard isCurrentAccount else { throw VaultSyncError.account }
        _ = try CloudKitSharing.validateReadOnlyShare(share, type: type)
        guard share.currentUserParticipant?.role == .owner else { throw VaultSyncError.restricted }
    }
}

extension CloudKitBackend {
    func acceptShare(_ metadata: CKShare.Metadata, accountGeneration: UUID, type: String) async throws -> SharedVaultRef {
        guard CloudVaultSync.accountGeneration() == accountGeneration else { throw VaultSyncError.account }
        let validate = accountValidator()
        _ = try await probeNamespace()
        try validate()
        func validateInvitation(_ invitation: CKShare.Metadata) throws -> UUID {
            guard invitation.containerIdentifier == container.containerIdentifier,
                  invitation.participantRole == .privateUser, invitation.participantPermission == .readOnly else {
                throw VaultSyncError.restricted
            }
            return try CloudKitSharing.validateReadOnlyShare(invitation.share, type: type)
        }
        let id = try validateInvitation(metadata)
        let recordID = metadata.share.recordID
        try validate()
        guard CloudVaultSync.accountGeneration() == accountGeneration else { throw VaultSyncError.account }
        var current = metadata
        let zone = recordID.zoneID
        try await Self.confirmViewerAccess(metadata.participantStatus, account: validate, refreshPending: {
            // A previous acceptance may have reached CloudKit even when its response or readback failed.
            guard let url = metadata.share.url else { throw VaultSyncError.record }
            current = try await container.shareMetadata(for: url)
            guard current.share.recordID == recordID, try validateInvitation(current) == id else {
                throw VaultSyncError.record
            }
            return current.participantStatus
        }, submit: {
            _ = try await container.accept(current)
        }, readBack: {
            _ = try await validatedShare(id: id, zone: zone, shared: true, type: type)
        })
        return SharedVaultRef(id: id, location: CloudKitSharing.location(shared: true, zone: zone), writable: false)
    }

    static func confirmViewerAccess(_ received: CKShare.ParticipantAcceptanceStatus, account: SyncAccountValidation,
                                    refreshPending: () async throws -> CKShare.ParticipantAcceptanceStatus,
                                    submit: () async throws -> Void, readBack: () async throws -> Void) async throws {
        try account()
        let current = received == .pending ? try await refreshPending() : received
        try account()
        switch current {
        case .pending: try await submit()
        case .accepted: break
        default: throw VaultSyncError.restricted
        }
        try account()
        try await readBack()
        try account()
    }

    func sharedVaults() async throws -> [SharedVaultRef] {
        let validate = accountValidator()
        _ = try await probeNamespace()
        var refs: [SharedVaultRef] = []
        for (shared, database) in [(false, container.privateCloudDatabase), (true, container.sharedCloudDatabase)] {
            try validate()
            let zones = try await database.allRecordZones()
            refs += try await Self.visibleShares(in: zones, shared: shared) { id, zone in
                try validate()
                _ = try await validatedShare(id: id, zone: zone, shared: shared)
            }
        }
        try validate()
        return refs
    }

    static func visibleShares(in zones: [CKRecordZone], shared: Bool,
                              validateShare: (UUID, CKRecordZone.ID) async throws -> Void) async throws -> [SharedVaultRef] {
        var refs: [SharedVaultRef] = []
        for zone in zones {
            guard let id = CloudKitSharing.vault(zoneName: zone.zoneID.zoneName) else { continue }
            do {
                try await validateShare(id, zone.zoneID)
            } catch let error as CKError where [.unknownItem, .zoneNotFound, .userDeletedZone, .permissionFailure].contains(error.code) {
                // A zone can be deleted or its share revoked between listing it and fetching its CKShare.
                continue
            } catch VaultSyncError.restricted {
                continue
            } catch VaultSyncError.record {
                continue
            }
            refs.append(SharedVaultRef(id: id, location: CloudKitSharing.location(shared: shared, zone: zone.zoneID),
                                       writable: !shared))
        }
        return refs
    }

    fileprivate func validatedShare(id: UUID, zone: CKRecordZone.ID, shared: Bool,
                                    type: String = CloudKitSharing.shareType) async throws -> CKShare {
        let database = shared ? container.sharedCloudDatabase : container.privateCloudDatabase
        let recordID = CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone)
        let record = try await database.record(for: recordID)
        guard let share = record as? CKShare, share.recordID == recordID,
              try CloudKitSharing.validateReadOnlyShare(share, type: type) == id,
              let participant = share.currentUserParticipant,
              shared ? (participant.role == .privateUser && participant.permission == .readOnly &&
                        participant.acceptanceStatus == .accepted) : participant.role == .owner else {
            throw VaultSyncError.restricted
        }
        return share
    }

    func createSharedVault(id: UUID) async throws -> SharedVaultRef {
        try await createSharedVault(id: id, expected: nil)
    }

    func createSharedVault(id: UUID, expected: String?) async throws -> SharedVaultRef {
        let validate = accountValidator()
        let namespace = try await probeNamespace().id
        guard expected == nil || expected == namespace else { throw VaultSyncError.account }
        let database = container.privateCloudDatabase
        do {
            let share = try await CloudKitSharing.confirmPrivateShare(vault: id, shareType: CloudKitSharing.shareType,
                fetchZone: { try validate(); return try await database.recordZone(for: $0) },
                saveZone: { try validate(); return try await database.save($0) },
                fetchRecord: { try validate(); return try await database.record(for: $0) },
                saveRecord: { record in
                    // Once the signed initial directory exists, a missing share is a stopped share.
                    try validate()
                    let store = CloudKitSharedStore(database: database, zone: record.recordID.zoneID)
                    guard try await store.find(.external(id: SharedDirectory.objectID(seq: 1))) == nil else {
                        throw VaultSyncError.restricted
                    }
                    try validate()
                    return try await database.save(record)
                })
            try validate()
            return SharedVaultRef(id: id, location: CloudKitSharing.location(shared: false, zone: share.recordID.zoneID),
                                  writable: true)
        } catch let error as CKError { throw CloudKitSharedStore.map(error) }
    }

    func sharedStore(_ ref: SharedVaultRef) async throws -> SharedObjectStore {
        let validate = accountValidator()
        let zone = try CloudKitSharing.zone(for: ref)
        let shared = !ref.writable
        let access: @Sendable () async throws -> Void = {
            try validate()
            _ = try await self.validatedShare(id: ref.id, zone: zone, shared: shared)
            try validate()
        }
        try await access()
        return CloudKitSharedStore(database: shared ? container.sharedCloudDatabase : container.privateCloudDatabase,
                                   zone: zone, validate: validate, access: access)
    }

    #if os(macOS)
    func sharedAccount(_ expected: String?) async throws -> SharedVaultAccount {
        let validate = accountValidator()
        let account = try await probeNamespace().id
        try validate()
        guard expected == nil || account == expected else { throw VaultSyncError.account }
        return SharedVaultAccount(account: account, validation: validate)
    }

    func sharedConnection(_ ref: SharedVaultRef) async throws -> SharedVaultConnection {
        let account = try await sharedAccount(nil)
        let zone = try CloudKitSharing.zone(for: ref)
        let store = try await sharedStore(ref)
        let pairingLocation = try await pairingLocation(zone, owner: ref.writable)
        let channel = SharedVaultChannel(store: store, vault: ref.id, limit: capabilities.limit, epochFloor: 0,
                                         writable: ref.writable, location: ref.location)
        try account.validation()
        return SharedVaultConnection(ref: ref, account: account.account, pairingLocation: pairingLocation,
                                     channel: channel, validation: account.validation)
    }

    private func pairingLocation(_ zone: CKRecordZone.ID, owner: Bool) async throws -> String {
        // The owner's private zone uses __defaultOwner__; a participant sees the actual owner record name.
        let name = owner ? try await container.userRecordID().recordName : zone.ownerName
        guard let containerID = container.containerIdentifier, !name.isEmpty, name != CKCurrentUserDefaultName else {
            throw VaultSyncError.record
        }
        return [containerID, zone.zoneName, name].joined(separator: "/")
    }

    func invitation(_ ref: SharedVaultRef, account: String) async throws -> CloudKitVaultInvitation {
        let generation = CloudVaultSync.accountGeneration()
        let bound = try await sharedAccount(account)
        let zone = try CloudKitSharing.zone(for: ref, requireOwner: true)
        let share = try await validatedShare(id: ref.id, zone: zone, shared: false)
        try bound.validation()
        return CloudKitVaultInvitation(share: share, container: container, generation: generation) {
            try bound.validation()
            _ = try await self.isActive(ref, account: account)
            try bound.validation()
        }
    }

    func isActive(_ ref: SharedVaultRef, account: String) async throws -> Bool {
        let bound = try await sharedAccount(account)
        let zone = try CloudKitSharing.zone(for: ref, requireOwner: true)
        // Distinguish a stopped share from an inaccessible or missing zone.
        _ = try await container.privateCloudDatabase.recordZone(for: zone)
        try bound.validation()
        do {
            _ = try await validatedShare(id: ref.id, zone: zone, shared: false)
            try bound.validation()
            return true
        } catch let error as CKError where error.code == .unknownItem {
            try bound.validation()
            return false
        }
    }

    func recoveredOwnerRef(_ invite: SharedInvite, account: String) async throws -> SharedVaultRef {
        let bound = try await sharedAccount(account)
        let zone = CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(invite.vaultID))
        let ref = SharedVaultRef(id: invite.vaultID, location: CloudKitSharing.location(shared: false, zone: zone),
                                 writable: true)
        let store = CloudKitSharedStore(database: container.privateCloudDatabase, zone: zone, validate: bound.validation)
        let reader = SharedVaultChannel(store: store, vault: ref.id, limit: capabilities.limit, epochFloor: 0,
                                        writable: false, location: ref.location)
        let location = try await pairingLocation(zone, owner: true)
        try await Self.verifyRecoveredOwner(invite, location: location, reader: reader)
        try bound.validation()
        return ref
    }

    static func verifyRecoveredOwner(_ invite: SharedInvite, location: String, reader: SharedVaultChannel) async throws {
        guard reader.vault == invite.vaultID, invite.pairingLocation == location else { throw SharedVaultError.pairing }
        guard let bytes = try await reader.external(SharedDirectory.objectID(seq: 1)) else {
            throw SharedVaultError.directoryChain
        }
        var trust = SharedTrust(invite: invite)
        _ = try trust.accept([SharedDirectory.decode(bytes)])
    }

    func ownerShareExists(_ ref: SharedVaultRef, account: String) async throws -> Bool {
        let bound = try await sharedAccount(account)
        let zone = try CloudKitSharing.zone(for: ref, requireOwner: true)
        return try await ownerShareExists(in: zone, validate: bound.validation)
    }

    // A drifted ACL must still be revocable. Check share identity and ownership even when permissions have changed.
    private func ownerShareExists(in zone: CKRecordZone.ID, validate: SyncAccountValidation) async throws -> Bool {
        let database = container.privateCloudDatabase
        let recordID = CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone)
        try validate()
        _ = try await database.recordZone(for: zone)
        try validate()
        do {
            let record = try await database.record(for: recordID)
            guard let share = record as? CKShare, record.recordID == recordID,
                  share[CKShare.SystemFieldKey.shareType] as? String == CloudKitSharing.shareType,
                  share.currentUserParticipant?.role == .owner else { throw VaultSyncError.restricted }
            try validate()
            return true
        } catch let error as CKError where error.code == .unknownItem {
            try validate()
            return false
        }
    }

    func stopShare(_ ref: SharedVaultRef, account: String) async throws {
        let bound = try await sharedAccount(account)
        let zone = try CloudKitSharing.zone(for: ref, requireOwner: true)
        let database = container.privateCloudDatabase
        let recordID = CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone)
        try await Self.confirmStopped(exists: {
            try await ownerShareExists(in: zone, validate: bound.validation)
        }, delete: {
            try bound.validation()
            _ = try await database.deleteRecord(withID: recordID)
        })
    }

    static func confirmStopped(exists: () async throws -> Bool, delete: () async throws -> Void) async throws {
        guard try await exists() else { return }
        do { try await delete() }
        catch {
            try Task.checkCancellation()
            if try await exists() { throw error }
            return
        }
        guard try await !exists() else { throw VaultSyncError.interrupted }
    }
    #endif
}

#if DEBUG && os(macOS)
/// Task 03's signed-device check. Only fixed synthetic markers ever cross this API.
public struct CloudKitShareProbeTransport: Sendable {
    private let backend: CloudKitBackend
    private static let shareType = CloudKitSharing.probeType
    private static let initialMarkerID = "check-initial"
    private static let initial = Data([0x5A, 0x56, 0x01])
    private static let later = Data([0x5A, 0x56, 0x02])

    init(backend: CloudKitBackend) { self.backend = backend }

    public typealias Invitation = CloudKitVaultInvitation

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
        return Invitation(share: share, container: container, type: Self.shareType)
    }

    public func ownerStatus(id: UUID, namespace: String) async throws -> OwnerStatus {
        let validate = try await authorize(namespace)
        let database = backend.container.privateCloudDatabase
        let status = try await Self.ownerStatus(fetchShare: {
            try await ownerShare(id: id, database: database)
        }, hasInitialMarker: {
            try validate()
            let zone = CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(id, type: Self.shareType))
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
        try await backend.acceptShare(metadata, accountGeneration: accountGeneration, type: Self.shareType)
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
        do { try await store.create(.external(id: "check-denied-" + UUID().uuidString), data: Self.initial, validating: validate) }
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
        let zone = CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(id, type: Self.shareType))
        _ = try await database.recordZone(for: zone)
        do {
            let record = try await database.record(for: CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zone))
            guard let share = record as? CKShare,
                  try CloudKitSharing.validateReadOnlyShare(share, type: Self.shareType) == id else { throw VaultSyncError.record }
            return share
        } catch let error as CKError where error.code == .unknownItem { return nil }
    }

    private func viewerLocation(_ ref: SharedVaultRef) async throws -> (CKDatabase, CKRecordZone.ID) {
        guard let (shared, zone) = CloudKitSharing.parse(ref.location, type: Self.shareType), shared else { throw VaultSyncError.record }
        let database = backend.container.sharedCloudDatabase
        _ = try await backend.validatedShare(id: ref.id, zone: zone, shared: true, type: Self.shareType)
        return (database, zone)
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
