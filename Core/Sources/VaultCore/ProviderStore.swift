import Foundation
import CryptoKit
import LocalAuthentication
import AuthenticationServices

public struct ProviderIdentity: Codable, Equatable, Sendable, Identifiable {
    public let box: Box
    public let item: UUID
    public let revision: UUID
    public let kind: Entry.Kind
    public let domain: String
    public let user: String
    public let credentialID: Data?
    public let userHandle: Data?
    let passkeyAlgorithmIdentifier: Int?
    public var id: String { box.id.uuidString + "/" + revision.uuidString }

    fileprivate var hasSupportedAlgorithm: Bool {
        kind != .passkey || PasskeyAlgorithm(rawValue: passkeyAlgorithmIdentifier ?? PasskeyAlgorithm.es256.rawValue)?
            .signing.isAvailableForRegistration(hardwareBound: false) == true
    }
}

private struct ProviderEntry: Codable {
    let identity: ProviderIdentity
    let sealed: Data
    var pending: Bool

    init(identity: ProviderIdentity, entry: Entry, key: SymmetricKey, pending: Bool) throws {
        self.identity = identity
        self.pending = pending
        sealed = try Cipher.seal(JSONEncoder().encode(entry), key: key, domain: "provider-entry/1/" + identity.id)
    }
}
private struct ProviderBox: Codable {
    let box: Box
    // A revoked box can retain pending registrations under the host wrap only.
    var device: DeviceEnvelope?
    let hostWrap: Data
    var generation = UUID()
    var entries: [ProviderEntry]
}

struct ProviderEnrollment {
    let key: SymmetricKey
    let device: DeviceEnvelope
    let replacing: DeviceEnvelope?

    init(key: SymmetricKey, device: DeviceEnvelope, replacing: DeviceEnvelope? = nil) {
        self.key = key
        self.device = device
        self.replacing = replacing
    }
}

private struct SharedProviderBox: Codable {
    let box: Box
    let rows: [SharedProviderRow]
}
private struct SharedProviderRow: Codable {
    let identity: ProviderIdentity
    let sealed: Data
}

public final class ProviderStore: Sendable {
    let file: URL
    /// Shared-vault credentials live in a sibling file so personal-vault enrollment never sees them.
    private var sharedFile: URL { file.appendingPathExtension("shared") }
    let catalogKey: SymmetricKey
    private let supportsEnvelope: @Sendable (DeviceEnvelope) -> Bool
    public static func configuredGroups(in bundle: Bundle = .main) -> (appGroup: String, keychainGroup: String)? {
        let info = bundle.infoDictionary ?? [:]
        guard let group = info["ZeroVaultAppGroup"] as? String, !group.isEmpty, !group.contains("$"),
              let keys = info["ZeroVaultKeychainGroup"] as? String, !keys.isEmpty, !keys.contains("$") else { return nil }
        return (group, keys)
    }

    public static var isEnvironmentConfigured: Bool { configuredGroups() != nil }

    public static func configured() throws -> ProviderStore? {
        guard let (group, keys) = configuredGroups() else { return nil }
        guard let directory = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else { throw VaultError.keychain }
        return try ProviderStore(file: directory.appendingPathComponent("Provider-v1.sqlite"),
                                 catalogKey: DirectoryKey.load(service: "ZeroVault.Provider.Index.v1", group: keys))
    }
    init(file: URL, catalogKey: SymmetricKey,
         supportsEnvelope: @escaping @Sendable (DeviceEnvelope) -> Bool = { $0.isAvailable }) throws {
        self.file = file
        self.catalogKey = catalogKey
        self.supportsEnvelope = supportsEnvelope
        _ = try Database(file, create: true)
        _ = try Database(file.appendingPathExtension("shared"), create: true)
    }
    private func sharedDomain(_ id: String) -> String { "provider-shared/1/" + id }
    private func sharedBoxes() throws -> [SharedProviderBox] {
        var rows: [SharedProviderBox] = []
        try Database(sharedFile).revisions { id, bytes in
            let value = try JSONDecoder().decode(SharedProviderBox.self, from: Cipher.open(bytes, key: catalogKey, domain: sharedDomain(id)))
            guard value.box.id.uuidString == id else { throw VaultError.authentication }
            rows.append(value)
        }
        return rows
    }
    /// Replaces one shared vault's AutoFill credentials. Entries are sealed under the catalog key, so nothing is plaintext on disk.
    func publishShared(_ box: Box, credentials: [(identity: ProviderIdentity, entry: Entry)]) throws {
        let id = box.id.uuidString
        let rows = try credentials.filter { [.login, .totp].contains($0.entry.kind) && !$0.entry.isDeviceBound && $0.identity.box == box }.map {
            SharedProviderRow(identity: $0.identity, sealed: try Cipher.seal(JSONEncoder().encode($0.entry), key: catalogKey,
                                                                          domain: "provider-shared-entry/1/" + $0.identity.id))
        }
        try Database(sharedFile).put(id, Cipher.seal(JSONEncoder().encode(SharedProviderBox(box: box, rows: rows)),
                                                     key: catalogKey, domain: sharedDomain(id)))
    }
    /// Call on lock, member removal or revoked access; follow with `updateSystemIdentities()`.
    func clearShared(_ box: Box? = nil) throws {
        let db = try Database(sharedFile)
        try db.transaction {
            var ids: [String] = []
            try db.revisions { id, _ in ids.append(id) }
            for id in ids where box == nil || box?.id.uuidString == id { try db.remove(id) }
        }
    }
    private func decode(_ bytes: Data, id: String) throws -> ProviderBox {
        let value = try JSONDecoder().decode(ProviderBox.self, from: Cipher.open(bytes, key: catalogKey, domain: "provider-box/1/" + id))
        guard value.box.id.uuidString == id else { throw VaultError.authentication }
        return value
    }
    private func load(_ box: Box, db: Database) throws -> ProviderBox? {
        try db.optional(box.id.uuidString).map { try decode($0, id: box.id.uuidString) }
    }
    private func write(_ box: ProviderBox, db: Database) throws {
        let id = box.box.id.uuidString
        try db.put(id, Cipher.seal(JSONEncoder().encode(box), key: catalogKey, domain: "provider-box/1/" + id))
    }
    private func all() throws -> [ProviderBox] {
        var rows: [ProviderBox] = []
        try Database(file).revisions { id, bytes in rows.append(try decode(bytes, id: id)) }
        return rows.sorted { $0.box.name < $1.box.name }
    }
    public func boxes() throws -> [Box] { try all().filter { $0.device.map(supportsEnvelope) == true }.map(\.box) }
    public func identities() throws -> [ProviderIdentity] {
        let personal = try all().filter { $0.device.map(supportsEnvelope) == true }.flatMap { $0.entries.map(\.identity).filter(\.hasSupportedAlgorithm) }
        return try personal + sharedBoxes().flatMap { $0.rows.map(\.identity) }
    }

    func isConfigured(_ box: Box) throws -> Bool { try all().contains { $0.box == box } }

    func enrollment(for box: Box) throws -> DeviceEnvelope? { try load(box, db: Database(file))?.device }

    func enrollmentMaterial(for box: Box, vek: SymmetricKey, algorithm: DeviceEnvelopeAlgorithm?) throws -> (key: SymmetricKey, replacing: DeviceEnvelope?)? {
        guard let old = try load(box, db: Database(file)) else { return (.init(size: .bits256), nil) }
        guard let device = old.device else { return (.init(size: .bits256), nil) }
        guard algorithm != nil || !supportsEnvelope(device) else { return nil }
        return (try hostKey(old, vek: vek), old.device)
    }
    private func candidate(_ r: Revision, box: Box) throws -> (identity: ProviderIdentity, entry: Entry)? {
        guard let entry = r.value, [.login,.totp,.passkey].contains(entry.kind), let service = entry.service else { return nil }
        let passkey = try entry.kind == .passkey ? VaultPasskey(entry: entry) : nil
        guard passkey?.isAvailableOnThisDevice != false else { return nil }
        let identity = try ProviderIdentity(box: box, item: r.item, revision: r.id, kind: entry.kind,
                                            domain: CredentialDomain.normalize(service), user: entry.username,
                                            credentialID: passkey?.credentialID, userHandle: passkey?.userHandle,
                                            passkeyAlgorithmIdentifier: passkey?.algorithmIdentifier)
        return (identity, entry)
    }
    private func decrypt(_ row: ProviderEntry, key: SymmetricKey) throws -> Entry {
        try JSONDecoder().decode(Entry.self, from: Cipher.open(row.sealed, key: key, domain: "provider-entry/1/" + row.identity.id))
    }
    public func value(_ identity: ProviderIdentity, context: LAContext) throws -> Entry {
        if let shared = try sharedBoxes().first(where: { $0.box == identity.box }) {
            guard let row = shared.rows.first(where: { $0.identity == identity }) else { throw VaultError.changed }
            return try JSONDecoder().decode(Entry.self, from: Cipher.open(row.sealed, key: catalogKey, domain: "provider-shared-entry/1/" + identity.id))
        }
        return try credential(identity) { try $0.unwrap(for: identity.box, context: context, purpose: .autoFill) }.value
    }
    private func currentEntry(_ identity: ProviderIdentity, authorizedBy device: DeviceEnvelope, in db: Database) throws -> ProviderEntry {
        guard let box = try load(identity.box, db: db), box.device == device,
              let entry = box.entries.first(where: { $0.identity == identity }) else { throw VaultError.changed }
        return entry
    }

    private func credential(_ identity: ProviderIdentity, unlock: (DeviceEnvelope) throws -> SymmetricKey) throws -> (value: Entry, device: DeviceEnvelope) {
        let db = try Database(file)
        guard let device = try load(identity.box, db: db)?.device else { throw VaultError.changed }
        let key = try unlock(device)
        let entry = try currentEntry(identity, authorizedBy: device, in: db)
        return try (decrypt(entry, key: key), device)
    }
    public func assertion(_ identity: ProviderIdentity, clientDataHash: Data, context: LAContext) throws -> (authData: Data, signature: Data) {
        try assertion(identity, unlock: { try $0.unwrap(for: identity.box, context: context, purpose: .autoFill) }) {
            try $0.assertion(rp: identity.domain, clientDataHash: clientDataHash, context: context)
        }
    }

    func assertion(_ identity: ProviderIdentity, unlock: (DeviceEnvelope) throws -> SymmetricKey,
                   sign: (VaultPasskey) throws -> (authData: Data, signature: Data)) throws -> (authData: Data, signature: Data) {
        guard identity.kind == .passkey else { throw VaultError.invalid }
        let credential = try credential(identity, unlock: unlock)
        let result = try sign(VaultPasskey(entry: credential.value))
        _ = try currentEntry(identity, authorizedBy: credential.device, in: Database(file))
        return result
    }

    public func register(box: Box, rp: String, user: String, handle: Data, excluding: Set<Data>,
                         context: LAContext, hardwareBound: Bool = false, algorithm: PasskeyAlgorithm = .es256) throws -> VaultPasskey {
        try register(box: box, rp: rp, user: user, handle: handle, excluding: excluding,
                     hardwareContext: hardwareBound ? context : nil, algorithm: algorithm) { device in
            try device.unwrap(for: box, context: context, purpose: .autoFill)
        }
    }

    public func registrationResponse(box: Box, rp: String, user: String, handle: Data, excluding: Set<Data>,
                                     context: LAContext, hardwareBound: Bool, algorithm: PasskeyAlgorithm) throws
        -> (credentialID: Data, attestation: Data) {
        try register(box: box, rp: rp, user: user, handle: handle, excluding: excluding,
                     hardwareContext: hardwareBound ? context : nil, algorithm: algorithm,
                     response: { ($0.credentialID, try $0.attestation()) },
                     unlock: { try $0.unwrap(for: box, context: context, purpose: .autoFill) })
    }

    func register(box: Box, rp: String, user: String, handle: Data, excluding: Set<Data>,
                  hardwareContext: LAContext? = nil, algorithm: PasskeyAlgorithm = .es256,
                  unlock: (DeviceEnvelope) throws -> SymmetricKey) throws -> VaultPasskey {
        try register(box: box, rp: rp, user: user, handle: handle, excluding: excluding,
                     hardwareContext: hardwareContext, algorithm: algorithm, response: { $0 }, unlock: unlock)
    }

    func register<Response>(box: Box, rp: String, user: String, handle: Data, excluding: Set<Data>,
                            hardwareContext: LAContext? = nil, algorithm: PasskeyAlgorithm = .es256,
                            response: (VaultPasskey) throws -> Response,
                            unlock: (DeviceEnvelope) throws -> SymmetricKey) throws -> Response {
        let db = try Database(file)
        guard let snapshot = try load(box, db: db), let device = snapshot.device else { throw VaultError.changed }
        let key = try unlock(device)
        let hardware = hardwareContext.map { (context: $0, deviceName: SigningDeviceStatus.localName(catalogKey: catalogKey)) }
        let passkey = try VaultPasskey(rp: rp, userHandle: handle, algorithm: algorithm, hardware: hardware)
        let result = try response(passkey)
        try db.transaction {
            guard var current = try load(box, db: db), current.generation == snapshot.generation else { throw VaultError.changed }
            // Check exclusions across all enabled boxes in the same index transaction.
            var excluded = false
            try db.revisions { id, bytes in
                let row = try decode(bytes, id: id)
                guard row.device != nil else { return }
                excluded = excluded || row.entries.contains { e in
                    e.identity.domain == passkey.rp && e.identity.credentialID.map(excluding.contains) == true
                }
            }
            guard !excluded else { throw VaultError.duplicate }
            let revision = try Revision(id: UUID(), item: UUID(), parents: [], value: passkey.entry(user: user))
            guard let candidate = try candidate(revision, box: box) else { throw VaultError.invalid }
            current.entries.append(try ProviderEntry(identity: candidate.identity, entry: candidate.entry, key: key, pending: true))
            current.generation = UUID()
            try write(current, db: db)
        }
        return result
    }
    func enable(_ box: Box, vek: SymmetricKey, heads: [Revision], imported: Set<UUID>, fresh: ProviderEnrollment?) throws {
        let db = try Database(file)
        let old = try load(box, db: db)
        let key: SymmetricKey
        let device: DeviceEnvelope
        if let fresh {
            guard fresh.device.boxID == box.id, old?.device == fresh.replacing else { throw VaultError.changed }
            if let old, old.device != nil, try hostKey(old, vek: vek) != fresh.key { throw VaultError.changed }
            (key, device) = (fresh.key, fresh.device)
        } else if let old, let existing = old.device {
            key = try hostKey(old, vek: vek)
            device = existing
        } else if let old {
            // Retire the recovery journal only after the host committed every registration.
            try db.transaction {
                guard try load(box, db: db)?.generation == old.generation,
                      old.entries.allSatisfy({ imported.contains($0.identity.revision) }) else { throw VaultError.changed }
                try db.remove(box.id.uuidString)
            }
            return
        } else {
            throw VaultError.changed
        }
        let groups = Dictionary(grouping: heads, by: \.item)
        let candidates = try groups.values.compactMap { group in
            group.count == 1 ? try candidate(group[0], box: box) : nil
        }
        if fresh == nil, let old, !old.entries.contains(where: \.pending),
           Set(candidates.map { $0.identity.revision }) == Set(old.entries.map { $0.identity.revision }) { return }
        let rows = try candidates.map {
            try ProviderEntry(identity: $0.identity, entry: $0.entry, key: key, pending: false)
        }
        let wrap = try Cipher.seal(key.withUnsafeBytes { Data($0) }, key: vek, domain: "provider-host/1/" + box.id.uuidString)
        try db.transaction {
            let current = try load(box, db: db)
            guard current?.generation == old?.generation else { throw VaultError.changed }
            let waiting = (current?.entries ?? []).filter { $0.pending && !imported.contains($0.identity.revision) }
            // Retained registrations use the revoked projection key, never the new key.
            guard current?.device != nil || waiting.isEmpty else { throw VaultError.changed }
            try write(ProviderBox(box: box, device: device, hostWrap: wrap, entries: rows + waiting), db: db)
        }
    }
    private func hostKey(_ box: ProviderBox, vek: SymmetricKey) throws -> SymmetricKey {
        let raw = try Cipher.open(box.hostWrap, key: vek, domain: "provider-host/1/" + box.box.id.uuidString)
        guard raw.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: raw)
    }
    func pending(_ box: Box, vek: SymmetricKey) throws -> [Revision] {
        guard let snapshot = try load(box, db: Database(file)) else { return [] }
        let key = try hostKey(snapshot, vek: vek)
        return try snapshot.entries.filter(\.pending).map { row in
            try Revision(id: row.identity.revision, item: row.identity.item, parents: [], value: decrypt(row, key: key))
        }
    }
    func invalidate(_ box: Box, items: Set<UUID>, committed: Set<UUID>) throws {
        guard !items.isEmpty else { return }
        let db = try Database(file)
        try db.transaction {
            guard var snapshot = try load(box, db: db) else { return }
            let before = snapshot.entries.count
            snapshot.entries.removeAll { items.contains($0.identity.item) && (!$0.pending || committed.contains($0.identity.revision)) }
            if before != snapshot.entries.count {
                snapshot.generation = UUID()
                try write(snapshot, db: db)
            }
        }
    }
    func disable(_ box: Box) throws {
        let db = try Database(file)
        try db.transaction {
            guard var row = try load(box, db: db), row.device != nil else { return }
            row.entries.removeAll { !$0.pending }
            if row.entries.isEmpty {
                try db.remove(box.id.uuidString)
            } else {
                row.device = nil
                row.generation = UUID()
                try write(row, db: db)
            }
        }
    }
    public func updateSystemIdentities() async throws {
        let system = ASCredentialIdentityStore.shared
        guard await system.state().isEnabled else { return }
        let identities: [any ASCredentialIdentity] = try self.identities().compactMap { item in
            let service = ASCredentialServiceIdentifier(identifier: item.domain, type: .domain)
            switch item.kind {
            case .login: return ASPasswordCredentialIdentity(serviceIdentifier: service, user: item.user, recordIdentifier: item.id)
            case .totp:
                if #available(macOS 15, iOS 18, *) { return ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: item.user, recordIdentifier: item.id) }
                return nil
            case .passkey:
                guard let id = item.credentialID, let handle = item.userHandle else { return nil }
                return ASPasskeyCredentialIdentity(relyingPartyIdentifier: item.domain, userName: item.user, credentialID: id, userHandle: handle, recordIdentifier: item.id)
            default: return nil
            }
        }
        try await system.replaceCredentialIdentities(identities)
    }
}

extension VaultStore {
    public func credentialEnvelopeIdentifier(_ session: Session) throws -> String? {
        _ = try key(session)
        return try provider?.enrollment(for: session.box)?.algorithmIdentifier
    }
    public func credentialsEnabled(_ session: Session) throws -> Bool {
        _ = try key(session)
        return try provider?.boxes().contains(session.box) == true
    }
    public func setCredentials(_ session: Session, enabled: Bool, algorithm: DeviceEnvelopeAlgorithm? = nil, password: String? = nil) async throws -> Bool {
        guard let provider else { throw VaultError.keychain }
        let vek = try key(session)
        if !enabled {
            invalidateAuthorization(for: session.box)
            try provider.disable(session.box)
        }
        var fresh: ProviderEnrollment?
        var confirmedMaster: Envelope?
        if enabled, let material = try provider.enrollmentMaterial(for: session.box, vek: vek, algorithm: algorithm) {
            guard let password else { throw VaultError.authentication }
            let master = try readHeader(Database(url(session.box.name)), box: session.box).master
            guard try masterKey(master, for: session.box, password: password) == vek else { throw VaultError.authentication }
            confirmedMaster = master
            let projectionKey = material.key
            let reason = promptText("允许系统凭据扩展使用「%@」中匹配服务的凭据？", session.box.name)
            let device = try await withSensitiveContext(session, reason: reason) { context in
                try await self.verifiedEnvelope(session.box, material: projectionKey, context: context, purpose: .autoFill, algorithm: algorithm ?? .p256)
            }
            fresh = ProviderEnrollment(key: projectionKey, device: device, replacing: material.replacing)
        }
        if enabled { try refreshPublishedCredentials(session, fresh: fresh, confirmedMaster: confirmedMaster) }
        do { try await provider.updateSystemIdentities(); return true } catch { return false }
    }
    func refreshPublishedCredentials(_ s: Session, fresh: ProviderEnrollment? = nil, confirmedMaster: Envelope? = nil) throws {
        guard let provider, try fresh != nil || provider.isConfigured(s.box) else { return }
        let vek = try key(s)
        let db = try Database(url(s.box.name))
        // Commit new registrations before clearing the provider's pending markers (including across crashes).
        let pending = try provider.pending(s.box, vek: vek)
        if !pending.isEmpty {
            try db.transaction {
                var h = try history(db, s.box, vek)
                try h.validatePrivateKeyEdits(pending)
                for r in pending {
                    if try h.insert(r) { try encodeRevision(r, in: db, box: s.box, key: vek) }
                }
            }
        }
        try db.transaction {
            if let confirmedMaster, try readHeader(db, box: s.box).master != confirmedMaster { throw VaultError.changed }
            let graph = try history(db, s.box, vek)
            try provider.enable(s.box, vek: vek, heads: graph.visibleHeads(), imported: Set(graph.byID.keys), fresh: fresh)
        }
    }
}
