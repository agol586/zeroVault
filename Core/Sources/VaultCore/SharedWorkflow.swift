import CryptoKit
import Foundation

public struct SharedVaultAccount: Sendable {
    public let account: String
    let validation: SyncAccountValidation
}

public struct SharedVaultConnection: Sendable {
    public let ref: SharedVaultRef
    public let account: String
    public let pairingLocation: String
    let channel: SharedVaultChannel
    let validation: SyncAccountValidation

    init(ref: SharedVaultRef, account: String, pairingLocation: String? = nil,
         channel: SharedVaultChannel, validation: SyncAccountValidation) {
        self.ref = ref
        self.account = account
        self.pairingLocation = pairingLocation ?? ref.location
        self.channel = channel
        self.validation = validation
    }
}

public enum SharedRetirement: String, Codable, Sendable { case active, pending, retired }
public enum SharedViewerAccess: Equatable, Sendable { case pendingApproval, removed, available([Revision]) }

public enum SharedPendingAction: Equatable, Sendable {
    case creation, approval(UUID), removal(UUID), note
}

public struct SharedRegistration: Sendable, Identifiable {
    public let id: UUID
    public let location: String
    public let account: String
    public let role: SharedRole
    public let device: SharedDevicePublicKeys
    public let invite: SharedInvite
    public let members: [UUID]
    public let progressUnavailable: Bool
    public let pendingAction: SharedPendingAction?
    public var pending: Bool { progressUnavailable || pendingAction != nil }
    public let retirement: SharedRetirement
}

/// Stored inside the personal box, excluded from its synced revisions. Only the admin revision travels
/// with personal sync and backup. A restored backup alone cannot recreate the designated Owner device.
private struct RegisteredDevice: Codable {
    let invite: SharedInvite
    let device: SharedDevicePublicKeys
    let account: String
    let location: String
    let role: SharedRole
    let genesis: Data?
    var retirement: SharedRetirement = .active
    var id: UUID { invite.vaultID }
}

private struct OwnerLedger: Codable {
    var directories = [Data]()
    var revisions = [String: Data]() // digests of the exact confirmed revision bytes
    var bytes = 0

    func save(to db: Database, key: SymmetricKey, domain: String) throws {
        try db.put("owner", Cipher.seal(JSONEncoder().encode(self), key: key, domain: domain))
    }

    func checkBudget(_ size: Int, removal: Bool, limit: SyncBatchLimit) throws {
        let divisor = removal ? 1 : 2
        guard size > 0, size <= limit.recordBytes, bytes <= limit.batchBytes / divisor - size,
              directories.count + revisions.count < limit.count / divisor else {
            if removal { throw SharedVaultError.removalCapacity }
            throw VaultSyncError.sizeLimit
        }
    }

    /// A single writer knows all confirmed paths. Accept one extra matching pending object after a lost response.
    func verify(_ pull: SharedPull, pending: SharedPublicationJournal.Pending?) throws {
        guard pull.isFullSnapshot, pull.manifests.isEmpty else { throw VaultSyncError.record }
        var extra = pull.external
        for (index, bytes) in directories.enumerated() {
            let name = SharedDirectory.objectID(seq: UInt64(index + 1))
            guard extra.removeValue(forKey: name) == bytes else { throw SharedVaultError.directoryChain }
        }
        var seen = Set<String>()
        for (ref, bytes) in pull.revisions {
            let path = SyncObjectPath.revision(epoch: ref.epoch, id: ref.id).path
            if let hash = revisions[path] {
                guard Data(SHA256.hash(data: bytes)) == hash else { throw VaultSyncError.record }
                seen.insert(path)
            } else {
                guard pending?.path == path, pending?.ciphertext == bytes else { throw VaultSyncError.record }
            }
        }
        guard seen.count == revisions.count else { throw VaultSyncError.record }
        for (name, bytes) in extra {
            guard pending?.path == SyncObjectPath.external(id: name).path,
                  pending?.ciphertext == bytes else { throw SharedVaultError.directoryFork }
        }
    }
}

private struct LocalSharedState {
    let registration: RegisteredDevice
    let key: SymmetricKey
    let url: URL
    let domain: String

    var journal: SharedPublicationJournal {
        SharedPublicationJournal(databaseURL: url, key: key, vault: registration.id,
                                 location: registration.location, account: registration.account)
    }
    var cache: SharedViewerCache {
        SharedViewerCache(databaseURL: url, key: key, account: registration.account, location: registration.location,
                          invite: registration.invite, identity: registration.device, registered: true)
    }
    func ledger(in db: Database) throws -> OwnerLedger {
        let data = try db.read("owner")
        return try JSONDecoder().decode(OwnerLedger.self, from: Cipher.open(data, key: key, domain: domain))
    }
    func initialize(viewerTrust: SharedTrust?) throws {
        let db = try Database(url, create: true)
        try db.transaction {
            if registration.role == .owner {
                try OwnerLedger().save(to: db, key: key, domain: domain)
            } else {
                guard let viewerTrust else { throw SharedVaultError.directoryChain }
                try cache.initialize(in: db, trust: viewerTrust)
            }
        }
    }
    func summary() -> SharedRegistration {
        do {
            let db = try Database(url)
            if registration.role == .viewer {
                return summary(members: [], action: nil, unavailable: false)
            }
            let ledger = try ledger(in: db)
            let pending = try journal.load(db)
            guard let last = ledger.directories.last else {
                return summary(members: [], action: .creation, unavailable: false)
            }
            let trust = SharedTrust(invite: registration.invite)
            let current = try trust.verify(SharedDirectory.decode(last))
            let members = current.payload.members.map(\.deviceID)
            let action = try pending.map { try $0.action(after: current, trust: trust) }
            return summary(members: members, action: action, unavailable: false)
        } catch {
            // Only this registration loses its progress summary. Keep its account binding for cloud revocation.
            return summary(members: [], action: nil, unavailable: true)
        }
    }
    private func summary(members: [UUID], action: SharedPendingAction?, unavailable: Bool) -> SharedRegistration {
        SharedRegistration(id: registration.id, location: registration.location, account: registration.account,
                           role: registration.role, device: registration.device, invite: registration.invite,
                           members: members, progressUnavailable: unavailable, pendingAction: action, retirement: registration.retirement)
    }
}

private extension SharedPublicationJournal.Pending {
    /// Derive the retry prompt from the original encrypted journal, including pre-upgrade pending writes.
    func action(after current: VerifiedDirectory, trust: SharedTrust) throws -> SharedPendingAction {
        switch SyncObjectPath(path: path) {
        case .revision where purpose == .ordinary:
            return .note
        case .external(let name):
            let next = try trust.verify(SharedDirectory.decode(ciphertext))
            guard next.seq > current.seq, next.seq - current.seq == 1, next.payload.prev == current.hash,
                  name == SharedDirectory.objectID(seq: next.seq) else { throw SharedVaultError.directoryChain }
            let before = Set(current.payload.members.map(\.deviceID))
            let after = Set(next.payload.members.map(\.deviceID))
            let changed = before.symmetricDifference(after)
            guard changed.count == 1, let device = changed.first,
                  after.contains(device) == (purpose == .ordinary) else { throw SharedVaultError.directoryInvalid }
            return purpose == .removal ? .removal(device) : .approval(device)
        default:
            throw VaultSyncError.record
        }
    }
}

private extension History {
    /// Older clients could edit or delete administration entries. Only a single live, uncontested
    /// item can authorize a vault, even when other heads are tombstones or have damaged key bytes.
    func uniqueSharedAdmins(heads: [Revision]) -> [UUID: SharedAdminKey] {
        var items = [UUID: Set<UUID>]()
        for revision in byID.values {
            if let id = SharedAdminKey.managedVault(revision.value) {
                items[id, default: []].insert(revision.item)
            }
        }
        let byItem = Dictionary(grouping: heads, by: \.item)
        var result = [UUID: SharedAdminKey]()
        for (id, candidates) in items {
            guard candidates.count == 1, let item = candidates.first, let versions = byItem[item],
                  versions.count == 1, let entry = versions[0].value, let admin = SharedAdminKey(entry: entry),
                  admin.vaultID == id else { continue }
            result[id] = admin
        }
        return result
    }
}

extension VaultStore {
    private func registered(_ session: Session, in db: Database) throws -> [RegisteredDevice] {
        let key = try key(session)
        guard let bytes = try db.localBlob("shared_registrations") else { return [] }
        let clear = try Cipher.open(bytes, key: key, domain: "shared-registrations/1/" + session.box.id.uuidString)
        return try JSONDecoder().decode([RegisteredDevice].self, from: clear)
    }

    private func saveRegistered(_ records: [RegisteredDevice], _ session: Session, in db: Database) throws {
        let bytes = try Cipher.seal(JSONEncoder().encode(records), key: key(session),
                                    domain: "shared-registrations/1/" + session.box.id.uuidString)
        try db.setLocalBlob("shared_registrations", bytes)
    }

    private func local(_ registration: RegisteredDevice, _ session: Session) throws -> LocalSharedState {
        let domain = "shared-owner/1/\(session.box.id)/\(registration.id)/\(registration.device.deviceID)"
        let directory = url(session.box.name).deletingLastPathComponent()
        let filename = HMAC<SHA256>.authenticationCode(for: Data(domain.utf8), using: directoryKey)
        let stateKey = try HKDF<SHA256>.deriveKey(inputKeyMaterial: key(session), info: Data(domain.utf8), outputByteCount: 32)
        return LocalSharedState(registration: registration, key: stateKey,
                                    url: directory.appendingPathComponent(Data(filename).hexString + ".shared"), domain: domain)
    }

    private func bound(_ session: Session, _ connection: SharedVaultConnection, role: SharedRole,
                       requireActive: Bool = true) throws -> LocalSharedState {
        try connection.validation()
        let records = try registered(session, in: Database(url(session.box.name)))
        guard let r = records.first(where: { $0.id == connection.ref.id }),
              r.account == connection.account, r.location == connection.ref.location,
              r.invite.pairingLocation == connection.pairingLocation else { throw VaultSyncError.account }
        guard r.role == role, (role == .owner) == connection.ref.writable else { throw SharedVaultError.roleDenied }
        guard !requireActive || r.retirement == .active else { throw VaultSyncError.disabled }
        return try local(r, session)
    }

    private func sharedGate(_ session: Session) throws -> SharedSessionGate {
        _ = try key(session)
        if let gate = sharedSessionGates[session.box.id] { return gate }
        let gate = SharedSessionGate()
        sharedSessionGates[session.box.id] = gate
        return gate
    }

    public func sharedRegistrations(_ session: Session) throws -> [SharedRegistration] {
        try registered(session, in: Database(url(session.box.name))).map { try local($0, session).summary() }
    }

    private func sharedDrafts(_ session: Session, in db: Database) throws -> [String: UUID] {
        let key = try key(session)
        guard let data = try db.localBlob("shared_creation") else { return [:] }
        let clear = try Cipher.open(data, key: key, domain: "shared-creation/1/" + session.box.id.uuidString)
        return try JSONDecoder().decode([String: UUID].self, from: clear)
    }

    private func saveSharedDrafts(_ drafts: [String: UUID], _ session: Session, in db: Database) throws {
        try db.setLocalBlob("shared_creation", Cipher.seal(JSONEncoder().encode(drafts), key: key(session),
                                                         domain: "shared-creation/1/" + session.box.id.uuidString))
    }

    /// Reserve the zone identity locally before asking CloudKit to create it. Interrupted callers share the same ID.
    public func sharedCreationID(_ session: Session, account: SharedVaultAccount) throws -> UUID {
        let validate = try sharedGate(session).validation(account: account.validation)
        try validate()
        let db = try Database(url(session.box.name))
        return try db.transaction(account: validate) {
            var drafts = try sharedDrafts(session, in: db)
            if let id = drafts[account.account] { return id }
            let id = UUID()
            drafts[account.account] = id
            try saveSharedDrafts(drafts, session, in: db)
            return id
        }
    }

    public func localSharedViewerCacheIDs(_ session: Session) throws -> [UUID] {
        try registered(session, in: Database(url(session.box.name))).filter { $0.role == .viewer }.map(\.id)
    }

    /// Only public trust roots from unique, unconflicted admin records may identify a lost Owner's cloud share.
    private func recoveredOwnerInvites(_ session: Session) throws -> [UUID: SharedInvite] {
        let db = try Database(url(session.box.name))
        let registeredIDs = Set(try registered(session, in: db).map(\.id))
        let graph = try history(db, session.box, key(session))
        return graph.uniqueSharedAdmins(heads: graph.heads()).mapValues(\.invite)
            .filter { !registeredIDs.contains($0.key) && $0.value.pairingLocation != nil }
    }

    public func recoverableSharedOwnerIDs(_ session: Session) throws -> [UUID] {
        try recoveredOwnerInvites(session).keys.sorted { $0.uuidString < $1.uuidString }
    }

    public func recoverableSharedOwnerInvite(_ session: Session, id: UUID) throws -> SharedInvite {
        guard let invite = try recoveredOwnerInvites(session)[id] else { throw SharedVaultError.notOwner }
        return invite
    }

    @discardableResult
    public func prepareSharedOwner(_ session: Session, connection: SharedVaultConnection) throws -> SharedRegistration {
        guard connection.ref.writable else { throw SharedVaultError.notOwner }
        return try register(session, connection: connection, viewerTrust: nil)
    }

    @discardableResult
    public func joinSharedViewer(_ session: Session, connection: SharedVaultConnection, inviteText: String,
                                 code: String) async throws -> SharedRegistration {
        guard !connection.ref.writable else { throw SharedVaultError.roleDenied }
        let invite = try SharedPairing.acceptInvite(inviteText, code: code)
        guard invite.vaultID == connection.ref.id, invite.pairingLocation == connection.pairingLocation
        else { throw SharedVaultError.pairing }
        let validate = try sharedGate(session).validation(account: connection.validation)
        try validate()
        guard let bytes = try await connection.channel.external(SharedDirectory.objectID(seq: 1)) else {
            throw SharedVaultError.directoryChain
        }
        try validate()
        var trust = SharedTrust(invite: invite)
        _ = try trust.accept([SharedDirectory.decode(bytes)])
        return try register(session, connection: connection, viewerTrust: trust)
    }

    private func register(_ session: Session, connection: SharedVaultConnection, viewerTrust: SharedTrust?) throws -> SharedRegistration {
        let invite = viewerTrust?.invite
        let validation = try sharedGate(session).validation(account: connection.validation)
        try validation()
        let db = try Database(url(session.box.name))
        var uncommittedIdentity: UUID?
        var uncommittedState: URL?
        defer {
            if let id = uncommittedIdentity { sharedIdentityStore.discard(id) }
            if let file = uncommittedState { try? FileManager.default.removeItem(at: file) }
        }
        let record = try db.transaction(account: validation) {
            var records = try registered(session, in: db)
            if let existing = records.first(where: { $0.id == connection.ref.id }) {
                guard existing.location == connection.ref.location, existing.account == connection.account,
                      existing.invite.pairingLocation == connection.pairingLocation,
                      existing.role == (invite == nil ? .owner : .viewer),
                      invite == nil || invite == existing.invite else { throw SharedVaultError.pairing }
                return existing
            }
            let identity = SharedDeviceIdentity()
            let record: RegisteredDevice
            if let invite {
                record = RegisteredDevice(invite: invite, device: identity.publicKeys, account: connection.account,
                                          location: connection.ref.location, role: .viewer, genesis: nil)
            } else {
                var drafts = try sharedDrafts(session, in: db)
                if let reserved = drafts.removeValue(forKey: connection.account) {
                    guard reserved == connection.ref.id else { throw VaultError.changed }
                    try saveSharedDrafts(drafts, session, in: db)
                }
                let key = try key(session)
                var history = try history(db, session.box, key)
                guard !history.byID.values.contains(where: { SharedAdminKey.managedVault($0.value) == connection.ref.id }) else {
                    throw SharedVaultError.notOwner
                }
                let admin = SharedAdminKey(vaultID: connection.ref.id, pairingLocation: connection.pairingLocation)
                let entry = admin.entry(vaultName: String(connection.ref.id.uuidString.prefix(8)))
                let revision = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
                try encodeRevision(revision, in: db, box: session.box, key: key)
                try history.insert(revision)
                try updateSyncSummary(history, in: db)
                let first = try SharedVaultOwner.create(admin: admin, device: identity).directory.encoded()
                record = RegisteredDevice(invite: admin.invite, device: identity.publicKeys, account: connection.account,
                                          location: connection.ref.location, role: .owner, genesis: first)
            }
            let state = try local(record, session)
            guard !FileManager.default.fileExists(atPath: state.url.path) else { throw VaultError.changed }
            uncommittedState = state.url
            try state.initialize(viewerTrust: viewerTrust)
            records.append(record)
            try saveRegistered(records, session, in: db)
            try sharedIdentityStore.insert(identity)
            uncommittedIdentity = identity.deviceID
            return record
        }
        uncommittedIdentity = nil
        uncommittedState = nil
        return try local(record, session).summary()
    }

    private func identity(_ record: RegisteredDevice, gate: SharedSessionGate,
                          validate: SyncAccountValidation) async throws -> SharedDeviceIdentity {
        let keys = sharedIdentityStore
        let context = try gate.beginAuthentication(reason: localizePrompt("使用本机共享箱设备密钥"))
        defer { gate.finish(context) }
        let read = Task.detached { try keys.read(record.device.deviceID, context) }
        let device = try await withTaskCancellationHandler { try await read.value } onCancel: { context.invalidate() }
        try validate()
        guard device.publicKeys == record.device else { throw SharedVaultError.keyUnavailable }
        return device
    }

    public func refreshSharedViewer(_ session: Session, connection: SharedVaultConnection) async throws -> SharedViewerAccess {
        let state = try bound(session, connection, role: .viewer)
        let gate = try sharedGate(session)
        let validate = gate.validation(account: connection.validation)
        let cursor = try state.cache.cursor()
        // Membership can change while a Keychain prompt is on screen. Fetch after authentication.
        let reader = try gate.holdReader(await identity(state.registration, gate: gate, validate: validate))
        defer { gate.takeReader(reader) }
        let pull = try await withTaskCancellationHandler {
            try validate()
            return try await connection.channel.pull(since: cursor.checkpoint)
        } onCancel: {
            gate.takeReader(reader)
        }
        try validate()
        guard let device = gate.takeReader(reader) else { throw VaultError.locked }
        let result = try state.cache.apply(pull, since: cursor, device: device, validateAccount: validate)
        try validate()
        switch result {
        case .pendingApproval: return .pendingApproval
        case .removed: return .removed
        case .available(let heads): return .available(heads)
        }
    }

    public func clearSharedViewerCache(_ session: Session, id: UUID) throws {
        let records = try registered(session, in: Database(url(session.box.name)))
        guard let record = records.first(where: { $0.id == id && $0.role == .viewer }) else { throw SharedVaultError.roleDenied }
        try local(record, session).cache.clearCache()
    }

    public func setSharedRetirement(_ session: Session, connection: SharedVaultConnection, to value: SharedRetirement) throws {
        _ = try bound(session, connection, role: .owner, requireActive: false)
        try setSharedRetirement(session, id: connection.ref.id,
                                account: .init(account: connection.account, validation: connection.validation), to: value)
    }

    public func setSharedRetirement(_ session: Session, id: UUID, account: SharedVaultAccount, to value: SharedRetirement) throws {
        let validation = try sharedGate(session).validation(account: account.validation)
        try validation()
        guard !sharedWork.contains(id) else { throw VaultSyncError.interrupted }
        let db = try Database(url(session.box.name))
        try db.transaction(account: validation) {
            var records = try registered(session, in: db)
            guard let i = records.firstIndex(where: { $0.id == id && $0.account == account.account && $0.role == .owner })
            else { throw SharedVaultError.notOwner }
            let old = records[i].retirement
            guard old == value || old == .active && value == .pending || old == .pending else { throw VaultSyncError.disabled }
            records[i].retirement = value
            try saveRegistered(records, session, in: db)
        }
    }
}

extension VaultStore {
    private enum SharedOwnerAction {
        case retry, approve(SharedDevicePublicKeys), remove(UUID), copy(UUID)
    }

    public func retrySharedPublication(_ session: Session, connection: SharedVaultConnection) async throws {
        try await runOwner(.retry, session, connection)
    }

    public func approveSharedViewer(_ session: Session, connection: SharedVaultConnection, deviceText: String,
                                    code: String) async throws {
        try await runOwner(.approve(SharedPairing.acceptDevice(deviceText, code: code)), session, connection)
    }

    public func removeSharedViewer(_ session: Session, connection: SharedVaultConnection, deviceID: UUID) async throws {
        try await runOwner(.remove(deviceID), session, connection)
    }

    public func copySharedNote(_ session: Session, connection: SharedVaultConnection, revisionID: UUID) async throws {
        try await runOwner(.copy(revisionID), session, connection)
    }

    private func runOwner(_ action: SharedOwnerAction, _ session: Session, _ connection: SharedVaultConnection) async throws {
        let state = try bound(session, connection, role: .owner)
        let id = state.registration.id
        guard sharedWork.insert(id).inserted else { throw VaultSyncError.interrupted }
        defer { sharedWork.remove(id) }
        let gate = try sharedGate(session)
        let validate = gate.validation(account: connection.validation)
        try await stageOwner(action, session, connection, state: state, gate: gate, validate: validate)
        let db = try Database(state.url)
        let ledger = try state.ledger(in: db)
        guard let pending = try state.journal.load(db) else { return }
        // Compare the complete single-writer inventory before creating anything, including after an interrupted write.
        let pull = try await connection.channel.pull(since: nil)
        try validate()
        try ledger.verify(pull, pending: pending)
        _ = try await state.journal.flush(using: connection.channel, fullInventory: pull.fullInventory, validateAccount: validate) { db, confirmed in
            guard confirmed == pending else { throw VaultSyncError.interrupted }
            var progress = try state.ledger(in: db)
            guard progress.bytes == ledger.bytes, let path = SyncObjectPath(path: confirmed.path) else { throw VaultError.changed }
            switch path {
            case .external(let name):
                guard name == SharedDirectory.objectID(seq: UInt64(progress.directories.count + 1)) else {
                    throw SharedVaultError.directoryChain
                }
                progress.directories.append(confirmed.ciphertext)
            case .revision:
                progress.revisions[confirmed.path] = Data(SHA256.hash(data: confirmed.ciphertext))
            default: throw VaultSyncError.record
            }
            progress.bytes += confirmed.ciphertext.count
            try progress.save(to: db, key: state.key, domain: state.domain)
        }
        try validate()
    }

    /// Keep the personal VEK, device key and decrypted personal history out of the network phase.
    private func stageOwner(_ action: SharedOwnerAction, _ session: Session, _ connection: SharedVaultConnection,
                            state: LocalSharedState, gate: SharedSessionGate, validate: SyncAccountValidation) async throws {
        let id = state.registration.id
        let device = try await identity(state.registration, gate: gate, validate: validate)
        let db = try Database(state.url)
        let personalHistory = try history(Database(url(session.box.name)), session.box, key(session))
        let personalHeads = personalHistory.heads()
        guard let admin = personalHistory.uniqueSharedAdmins(heads: personalHeads)[id],
              admin.invite == state.registration.invite else { throw SharedVaultError.notOwner }
        try db.transaction(account: validate) {
            let ledger = try state.ledger(in: db)
            if ledger.directories.isEmpty {
                guard case .retry = action, let genesis = state.registration.genesis else { throw VaultSyncError.interrupted }
                _ = try SharedVaultOwner.recover(admin: admin, device: device, directories: [SharedDirectory.decode(genesis)])
                let pending = SharedPublicationJournal.Pending(path: SyncObjectPath.external(id: SharedDirectory.objectID(seq: 1)).path,
                                                               ciphertext: genesis, purpose: .ordinary)
                try ledger.checkBudget(genesis.count, removal: false, limit: connection.channel.limit)
                try state.journal.stageLocal(pending, in: db)
                return
            }
            var owner = try SharedVaultOwner.recover(admin: admin, device: device,
                                                      directories: ledger.directories.map(SharedDirectory.decode))
            if case .retry = action { return }
            guard try state.journal.load(db) == nil else { throw VaultSyncError.interrupted }
            let path: SyncObjectPath
            let data: Data
            var purpose = SharedPublicationJournal.Purpose.ordinary
            switch action {
            case .approve(let keys):
                data = try owner.add(keys).encoded()
                path = .external(id: SharedDirectory.objectID(seq: owner.seq))
            case .remove(let viewer):
                data = try owner.remove([viewer]).directory.encoded()
                path = .external(id: SharedDirectory.objectID(seq: owner.seq))
                purpose = .removal
            case .copy(let revisionID):
                guard let revision = personalHeads.first(where: { $0.id == revisionID }), let source = revision.value,
                      personalHeads.filter({ $0.item == revision.item }).count == 1 else { throw VaultError.changed }
                guard !personalHistory.sharedAdministrationItems.contains(revision.item) else { throw SharedVaultError.entryNotShareable }
                let copy = try owner.copyNote(source)
                let sealed = try owner.seal(copy)
                path = .revision(epoch: sealed.epoch, id: copy.id)
                data = sealed.data
            case .retry: return
            }
            try ledger.checkBudget(data.count, removal: purpose == .removal, limit: connection.channel.limit)
            try state.journal.stageLocal(.init(path: path.path, ciphertext: data, purpose: purpose), in: db)
        }
    }
}
