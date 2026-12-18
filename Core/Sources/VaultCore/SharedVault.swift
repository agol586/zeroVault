import CryptoKit
import Foundation

/// Shared-vault cryptography: Owner-signed member directory, recipient key wrapping, author-signed revisions and epoch rotation.
/// Transport is `SharedVaultChannel`; this layer only produces and verifies the bytes that travel through it.

public enum SharedRole: String, Codable, Sendable { case owner, editor, viewer }

public enum SharedVaultError: LocalizedError, Equatable {
    case untrustedOwner, badSignature, directoryRollback, directoryFork, directoryChain, directoryInvalid
    case pairing, codeMismatch, notMember, notOwner, roleDenied, roleUnavailable, keyUnavailable, hardwareKey, staleEpoch, lastOwner
    case entryNotShareable, removalCapacity

    public var errorDescription: String? {
        switch self {
        case .untrustedOwner: return "共享箱目录不是由已核对的 Owner 签发，已拒绝。"
        case .badSignature: return "签名校验失败，内容已被拒绝。"
        case .directoryRollback: return "成员目录版本倒退，疑似回滚攻击，已拒绝。"
        case .directoryFork: return "同一目录版本出现不同内容，已拒绝。"
        case .directoryChain: return "成员目录哈希链不连续，已拒绝。"
        case .directoryInvalid: return "成员目录内容无效。"
        case .pairing: return "配对信息无效或与当前共享箱不匹配。请核对箱号和配对内容。"
        case .codeMismatch: return "核对码不一致，已拒绝。请当面重新核对。"
        case .notMember: return "此设备不在共享箱成员目录中。"
        case .notOwner: return "只有 Owner 可以执行此操作。"
        case .roleDenied: return "该成员角色无权写入此修订，已拒绝。"
        case .roleUnavailable: return "该角色暂不可用。"
        case .keyUnavailable: return "此设备没有对应代际的共享箱密钥。"
        case .hardwareKey: return "共享箱不能保存硬件 Key（Secure Enclave SSH 密钥或设备绑定通行密钥）。请把它放在个人箱。"
        case .staleEpoch: return "该密钥代际已被轮换，不能再写入。"
        case .lastOwner: return "不能移出 Owner 本人。"
        case .entryNotShareable: return "目前仅支持将安全笔记复制到共享箱。"
        case .removalCapacity: return "共享箱容量不足，尚未移出设备。可停止整个箱的 iCloud 分享。"
        }
    }
}

/// Shared vaults never hold device-sealed material: it cannot be opened by other members.
public enum SharedVaultPolicy {
    public static func requireShareable(_ entry: Entry?) throws {
        if entry?.isDeviceBound == true { throw SharedVaultError.hardwareKey }
    }
}

private enum Domain {
    static let owner = "zerovault.shared.owner/1"
    static let directory = "zerovault.shared.directory/1"
    static let key = "zerovault.shared.key/1"
    static let keyring = "zerovault.shared.keyring/1"
    static let recovery = "zerovault.shared.recovery/1"
    static let revision = "zerovault.shared.revision/1"
    static let device = "zerovault.shared.device/1"
}

private func be32(_ value: UInt32) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }
private func be64(_ value: UInt64) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }
private func digest(_ parts: Data...) -> Data { Data(SHA256.hash(data: parts.reduce(Data(), +))) }
private func sortedJSON<T: Encodable>(_ value: T) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    return try encoder.encode(value)
}

// MARK: Identities

public struct SharedDevicePublicKeys: Codable, Equatable, Sendable {
    public let deviceID: UUID
    public let encryption: Data
    public let signing: Data
    /// Compare this out of band (QR code or spoken) before an Owner adds the device.
    public var fingerprint: String {
        digest(Data(Domain.device.utf8), Data(deviceID.uuidString.utf8), encryption, signing).hexString
    }
}

/// A member device's own key pair. The app stores `archive()` in the Keychain; it is never synced.
public struct SharedDeviceIdentity: Sendable {
    public let deviceID: UUID
    let encryption: Curve25519.KeyAgreement.PrivateKey
    let signing: Curve25519.Signing.PrivateKey

    public init(deviceID: UUID = UUID()) {
        self.deviceID = deviceID
        encryption = Curve25519.KeyAgreement.PrivateKey()
        signing = Curve25519.Signing.PrivateKey()
    }

    private struct Archive: Codable { let deviceID: UUID; let encryption: Data; let signing: Data }
    public init(archive: Data) throws {
        let stored = try JSONDecoder().decode(Archive.self, from: archive)
        deviceID = stored.deviceID
        encryption = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: stored.encryption)
        signing = try Curve25519.Signing.PrivateKey(rawRepresentation: stored.signing)
    }
    public func archive() throws -> Data {
        try JSONEncoder().encode(Archive(deviceID: deviceID, encryption: encryption.rawRepresentation, signing: signing.rawRepresentation))
    }
    public var publicKeys: SharedDevicePublicKeys {
        SharedDevicePublicKeys(deviceID: deviceID, encryption: encryption.publicKey.rawRepresentation,
                               signing: signing.publicKey.rawRepresentation)
    }
}

/// What a Viewer pins after checking it with the Owner out of band.
public struct SharedInvite: Codable, Equatable, Sendable {
    public let vaultID: UUID
    public let ownerFingerprint: Data
    public let pairingLocation: String?
    public init(vaultID: UUID, ownerFingerprint: Data, pairingLocation: String? = nil) {
        self.pairingLocation = pairingLocation
        self.vaultID = vaultID
        self.ownerFingerprint = ownerFingerprint
    }
    public var credential: VaultDiscoveryCredential { .sharedInvite(ownerFingerprint: ownerFingerprint) }
}

/// Per-vault Owner signing key, stored and backed up with the Owner's personal vault.
public struct SharedAdminKey: Sendable {
    public let vaultID: UUID
    let signing: Curve25519.Signing.PrivateKey
    private static let prefix = "zvadmin1:"
    // This existing encrypted entry field also survives older personal backup encoders.
    private static let locationPrefix = "zv-owner-location/1:"
    private static let servicePrefix = "zerovault-shared-admin:"
    private let pairingLocation: String?

    public init(vaultID: UUID, pairingLocation: String? = nil) {
        self.vaultID = vaultID
        self.pairingLocation = pairingLocation
        signing = Curve25519.Signing.PrivateKey()
    }
    /// Reads the key from a personal-vault entry; nil when the entry is something else.
    public init?(entry: Entry) {
        guard entry.kind == .secret, let vault = Self.managedVault(entry),
              entry.secret.hasPrefix(Self.prefix), let raw = Data(base64Encoded: String(entry.secret.dropFirst(Self.prefix.count))),
              let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
        vaultID = vault
        let location = entry.username.dropFirst(Self.locationPrefix.count)
        pairingLocation = entry.username.hasPrefix(Self.locationPrefix) && !location.isEmpty ? String(location) : nil
        signing = key
    }
    /// The reserved service namespace identifies internal revisions even if the key bytes are damaged.
    static func isReserved(_ entry: Entry?) -> Bool {
        entry?.service?.hasPrefix(servicePrefix) == true
    }

    static func managedVault(_ entry: Entry?) -> UUID? {
        guard let service = entry?.service, service.hasPrefix(servicePrefix) else { return nil }
        return UUID(uuidString: String(service.dropFirst(servicePrefix.count)))
    }

    public static func find(_ vault: UUID, in entries: [Entry]) -> SharedAdminKey? {
        entries.lazy.compactMap { SharedAdminKey(entry: $0) }.first { $0.vaultID == vault }
    }
    public func entry(vaultName: String) -> Entry {
        var entry = Entry(kind: .secret, title: "共享箱管理密钥 · " + vaultName, secret: Self.prefix + signing.rawRepresentation.base64EncodedString())
        if let pairingLocation { entry.username = Self.locationPrefix + pairingLocation }
        entry.service = Self.servicePrefix + vaultID.uuidString
        return entry
    }
    public var ownerFingerprint: Data { SharedDirectoryRules.ownerFingerprint(vault: vaultID, signing: signing.publicKey.rawRepresentation) }
    public var invite: SharedInvite { SharedInvite(vaultID: vaultID, ownerFingerprint: ownerFingerprint, pairingLocation: pairingLocation) }

    /// Deterministic recipient so the Owner can recover the keyring on a new device without any old device key.
    var recovery: Curve25519.KeyAgreement.PrivateKey {
        get throws {
            let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: signing.rawRepresentation), salt: vaultID.uuidString.data(using: .utf8)!,
                                                 info: Data(Domain.recovery.utf8), outputByteCount: 32)
            return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: derived.withUnsafeBytes { Data($0) })
        }
    }
}

// MARK: Directory

struct SharedMember: Codable, Equatable, Sendable {
    let deviceID: UUID
    let encryption: Data
    let signing: Data
    let role: SharedRole
}

struct SharedDirectoryPayload: Codable, Equatable, Sendable {
    struct Commit: Codable, Equatable, Sendable { let epoch: UInt32; let commit: Data }
    let version: Int
    let vaultID: UUID
    let seq: UInt64
    let prev: Data
    let epoch: UInt32
    let owner: Data
    let recovery: Data
    let members: [SharedMember]
    let keyCommits: [Commit]
}

/// Signed directory object stored as `ext/dir-<seq>`. `wraps` are outside the signature; `keyCommits` authenticate them.
public struct SharedDirectory: Codable, Equatable, Sendable {
    struct Wrap: Codable, Equatable, Sendable { let device: UUID; let sealed: Data }
    let payload: Data
    let signature: Data
    let wraps: [Wrap]

    public var hash: Data { digest(payload, signature) }
    public static func objectID(seq: UInt64) -> String { "dir-" + String(format: "%010llu", seq) }
    public func encoded() throws -> Data { try JSONEncoder().encode(self) }
    public static func decode(_ data: Data) throws -> SharedDirectory { try JSONDecoder().decode(Self.self, from: data) }
}

struct VerifiedDirectory: Equatable, Sendable {
    let payload: SharedDirectoryPayload
    let directory: SharedDirectory
    var seq: UInt64 { payload.seq }
    var epoch: UInt32 { payload.epoch }
    var hash: Data { directory.hash }
    func member(_ device: UUID) -> SharedMember? { payload.members.first { $0.deviceID == device } }
    func role(of device: UUID) -> SharedRole? { member(device)?.role }
}

enum SharedDirectoryRules {
    static let zeroHash = Data(count: 32)
    static let nilDevice = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    static func ownerFingerprint(vault: UUID, signing: Data) -> Data { digest(Data(Domain.owner.utf8), Data(vault.uuidString.utf8), signing) }
    static func commit(vault: UUID, epoch: UInt32, key: SymmetricKey) -> Data {
        digest(Data(Domain.key.utf8), Data(vault.uuidString.utf8), be32(epoch), key.withUnsafeBytes { Data($0) })
    }
    static func message(_ payload: Data) -> Data { Data(Domain.directory.utf8) + payload }
    static func info(vault: UUID, epoch: UInt32, device: UUID) -> Data {
        Data(Domain.keyring.utf8) + Data(vault.uuidString.utf8) + be32(epoch) + Data(device.uuidString.utf8)
    }
}

/// Owner pin plus the highest directory this device has accepted. Persist the encoded value next to the member's identity.
public struct SharedTrust: Codable, Equatable, Sendable {
    public let invite: SharedInvite
    public private(set) var seq: UInt64 = 0
    public private(set) var head = SharedDirectoryRules.zeroHash
    public private(set) var epoch: UInt32 = 0
    public init(invite: SharedInvite) { self.invite = invite }

    func verify(_ directory: SharedDirectory) throws -> VerifiedDirectory {
        struct Probe: Decodable { let version: Int }
        guard let probe = try? JSONDecoder().decode(Probe.self, from: directory.payload) else { throw SharedVaultError.directoryInvalid }
        guard probe.version == 1 else { throw VaultError.version }
        let payload = try JSONDecoder().decode(SharedDirectoryPayload.self, from: directory.payload)
        guard payload.vaultID == invite.vaultID, payload.owner.count == 32,
              SharedDirectoryRules.ownerFingerprint(vault: payload.vaultID, signing: payload.owner) == invite.ownerFingerprint
        else { throw SharedVaultError.untrustedOwner }
        guard let owner = try? Curve25519.Signing.PublicKey(rawRepresentation: payload.owner),
              owner.isValidSignature(directory.signature, for: SharedDirectoryRules.message(directory.payload))
        else { throw SharedVaultError.badSignature }
        let ids = payload.members.map(\.deviceID)
        guard payload.seq >= 1, payload.prev.count == 32, Set(ids).count == ids.count,
              payload.members.contains(where: { $0.role == .owner }),
              payload.members.filter({ $0.role == .owner }).count >= 1 else { throw SharedVaultError.directoryInvalid }
        return VerifiedDirectory(payload: payload, directory: directory)
    }

    /// Verifies the signatures and the hash chain, then advances the pin. Older versions are ignored when newer ones
    /// are present; a list whose newest version is older than the pin is a rollback.
    @discardableResult
    public mutating func accept(_ directories: [SharedDirectory]) throws -> SharedDirectorySnapshot? {
        let verified = try directories.map(verify).sorted { $0.seq < $1.seq }
        guard let newest = verified.last else { return nil }
        guard newest.seq >= seq else { throw SharedVaultError.directoryRollback }
        var next = self
        var latest: VerifiedDirectory?
        for item in verified where item.seq >= next.seq {
            if item.seq == next.seq {
                guard item.hash == next.head else { throw SharedVaultError.directoryFork }
                latest = item
                continue
            }
            guard item.seq == next.seq + 1, item.payload.prev == next.head else { throw SharedVaultError.directoryChain }
            guard item.epoch == next.epoch || item.epoch == next.epoch + 1 else { throw SharedVaultError.directoryInvalid }
            next.seq = item.seq
            next.head = item.hash
            next.epoch = item.epoch
            latest = item
        }
        self = next
        return latest.map { SharedDirectorySnapshot(verified: $0, all: verified) }
    }
}

/// The newest verified directory of each epoch. A revision's author is checked against the directory of the epoch it was
/// written in, so an Editor removed later keeps valid history while being rejected in every newer epoch.
struct SharedEpochDirectories: Sendable {
    private var byEpoch: [UInt32: VerifiedDirectory] = [:]
    mutating func add(_ directories: [VerifiedDirectory]) {
        for item in directories where item.seq >= (byEpoch[item.epoch]?.seq ?? 0) { byEpoch[item.epoch] = item }
    }
    func directory(for epoch: UInt32) -> VerifiedDirectory? { byEpoch[epoch] }
}

public struct SharedDirectorySnapshot: Sendable {
    let verified: VerifiedDirectory
    let all: [VerifiedDirectory]
    public var seq: UInt64 { verified.seq }
    public var epoch: UInt32 { verified.epoch }
    public var memberIDs: [UUID] { verified.payload.members.map(\.deviceID) }
    public func role(of device: UUID) -> SharedRole? { verified.role(of: device) }
}

// MARK: Keyring

/// Shared vault keys by epoch. A member holds every epoch it was entitled to read; a removed member never gets later ones.
public struct SharedKeyring: Sendable {
    var keys: [UInt32: SymmetricKey]
    func key(_ epoch: UInt32) throws -> SymmetricKey {
        guard let key = keys[epoch] else { throw SharedVaultError.keyUnavailable }
        return key
    }

    private struct Entry: Codable { let epoch: UInt32; let key: Data }

    static func wrap(_ keyring: SharedKeyring, vault: UUID, epoch: UInt32, device: UUID, to recipient: Data) throws -> SharedDirectory.Wrap {
        let plain = try sortedJSON(keyring.keys.sorted { $0.key < $1.key }.map { Entry(epoch: $0.key, key: $0.value.withUnsafeBytes { Data($0) }) })
        let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipient)
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: .Curve25519_SHA256_ChachaPoly,
                                     info: SharedDirectoryRules.info(vault: vault, epoch: epoch, device: device))
        let sealed = try sender.seal(plain)
        return .init(device: device, sealed: sender.encapsulatedKey + sealed)
    }

    static func open(_ verified: VerifiedDirectory, device: UUID, privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> SharedKeyring {
        guard let wrap = verified.directory.wraps.first(where: { $0.device == device }), wrap.sealed.count > 32 else { throw SharedVaultError.notMember }
        var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: .Curve25519_SHA256_ChachaPoly,
                                           info: SharedDirectoryRules.info(vault: verified.payload.vaultID, epoch: verified.epoch, device: device),
                                           encapsulatedKey: wrap.sealed.prefix(32))
        let plain: Data
        do { plain = try recipient.open(wrap.sealed.dropFirst(32)) } catch { throw SharedVaultError.notMember }
        let entries = try JSONDecoder().decode([Entry].self, from: plain)
        var keys: [UInt32: SymmetricKey] = [:]
        for entry in entries {
            let key = SymmetricKey(data: entry.key)
            // The Owner signed a commitment for every epoch key, so a substituted wrap cannot slip in a different key.
            guard entry.key.count == 32, verified.payload.keyCommits.contains(where: {
                $0.epoch == entry.epoch && $0.commit == SharedDirectoryRules.commit(vault: verified.payload.vaultID, epoch: entry.epoch, key: key)
            }) else { throw SharedVaultError.directoryInvalid }
            keys[entry.epoch] = key
        }
        guard keys[verified.epoch] != nil else { throw SharedVaultError.keyUnavailable }
        return SharedKeyring(keys: keys)
    }
}

// MARK: Revisions

/// Author-signed revision objects stored at `e/<epoch>/r/<id>`.
public enum SharedRevisionCodec {
    private struct Envelope: Codable { let author: UUID; let ciphertext: Data; let signature: Data }

    private static func domain(_ vault: UUID, _ epoch: UInt32, _ id: UUID) -> String {
        "\(Domain.revision)/\(vault.uuidString)/\(epoch)/\(id.uuidString)"
    }
    private static func message(vault: UUID, epoch: UInt32, revision: Revision, ciphertext: Data) -> Data {
        Data(Domain.revision.utf8) + Data(vault.uuidString.utf8) + be32(epoch) + Data(revision.id.uuidString.utf8)
            + Data(revision.parents.map(\.uuidString).sorted().joined(separator: ",").utf8)
            + Data([revision.value == nil ? 1 : 0]) + digest(ciphertext)
    }

    static func seal(_ revision: Revision, vault: UUID, epoch: UInt32, key: SymmetricKey, author: SharedDeviceIdentity) throws -> Data {
        try SharedVaultPolicy.requireShareable(revision.value)
        let ciphertext = try Cipher.seal(JSONEncoder().encode(revision), key: key, domain: domain(vault, epoch, revision.id))
        let signature = try author.signing.signature(for: message(vault: vault, epoch: epoch, revision: revision, ciphertext: ciphertext))
        return try JSONEncoder().encode(Envelope(author: author.deviceID, ciphertext: ciphertext, signature: signature))
    }

    /// Rejects viewer or unknown authors, non-Owner tombstones, hardware keys and anything that fails authentication.
    static func open(_ data: Data, id: UUID, epoch: UInt32, vault: UUID, keyring: SharedKeyring, directories: SharedEpochDirectories) throws -> Revision {
        let envelope = try JSONDecoder().decode(Envelope.self, from: data)
        guard let member = directories.directory(for: epoch)?.member(envelope.author) else { throw SharedVaultError.notMember }
        guard member.role != .viewer else { throw SharedVaultError.roleDenied }
        let plain = try Cipher.open(envelope.ciphertext, key: keyring.key(epoch), domain: domain(vault, epoch, id))
        let revision = try JSONDecoder().decode(Revision.self, from: plain)
        guard revision.id == id, let signing = try? Curve25519.Signing.PublicKey(rawRepresentation: member.signing),
              signing.isValidSignature(envelope.signature, for: message(vault: vault, epoch: epoch, revision: revision, ciphertext: envelope.ciphertext))
        else { throw SharedVaultError.badSignature }
        guard member.role == .owner || revision.value != nil else { throw SharedVaultError.roleDenied }
        try SharedVaultPolicy.requireShareable(revision.value)
        return revision
    }
}

// MARK: Owner

public struct SharedRotationReport: Equatable, Sendable {
    public let epoch: UInt32
    public let removed: [UUID]
    public var notice: String {
        "对方此前已解密的内容无法撤回。请按需轮换此前分享过的上游密码或 Token。"
    }
}

/// The signed directory to publish for a removal and the resulting rotation details.
public struct SharedPublication: Sendable {
    public let directory: SharedDirectory
    public let report: SharedRotationReport
}

public struct SharedVaultOwner: Sendable {
    public let vaultID: UUID
    private let admin: SharedAdminKey
    private let device: SharedDeviceIdentity
    private var current: VerifiedDirectory
    private var epochs = SharedEpochDirectories()
    private var keyring: SharedKeyring
    private let trust: SharedTrust

    public var epoch: UInt32 { current.epoch }
    public var seq: UInt64 { current.seq }
    public var invite: SharedInvite { admin.invite }
    public var memberIDs: [UUID] { current.payload.members.map(\.deviceID) }

    private init(admin: SharedAdminKey, device: SharedDeviceIdentity, current: VerifiedDirectory, keyring: SharedKeyring, trust: SharedTrust) {
        vaultID = admin.vaultID
        self.admin = admin
        self.device = device
        self.current = current
        self.keyring = keyring
        self.trust = trust
        epochs.add([current])
    }

    private static func publish(admin: SharedAdminKey, seq: UInt64, prev: Data, epoch: UInt32, members: [SharedMember],
                                keyring: SharedKeyring, trust: SharedTrust) throws -> VerifiedDirectory {
        let vault = admin.vaultID
        let recovery = try admin.recovery.publicKey.rawRepresentation
        let commits = keyring.keys.sorted { $0.key < $1.key }.map {
            SharedDirectoryPayload.Commit(epoch: $0.key, commit: SharedDirectoryRules.commit(vault: vault, epoch: $0.key, key: $0.value))
        }
        let payload = SharedDirectoryPayload(version: 1, vaultID: vault, seq: seq, prev: prev, epoch: epoch,
                                             owner: admin.signing.publicKey.rawRepresentation, recovery: recovery,
                                             members: members.sorted { $0.deviceID.uuidString < $1.deviceID.uuidString }, keyCommits: commits)
        let bytes = try sortedJSON(payload)
        var wraps = try payload.members.map { try SharedKeyring.wrap(keyring, vault: vault, epoch: epoch, device: $0.deviceID, to: $0.encryption) }
        wraps.append(try SharedKeyring.wrap(keyring, vault: vault, epoch: epoch, device: SharedDirectoryRules.nilDevice, to: recovery))
        let directory = SharedDirectory(payload: bytes, signature: try admin.signing.signature(for: SharedDirectoryRules.message(bytes)), wraps: wraps)
        return try trust.verify(directory)
    }

    private func member(_ keys: SharedDevicePublicKeys, role: SharedRole) -> SharedMember {
        SharedMember(deviceID: keys.deviceID, encryption: keys.encryption, signing: keys.signing, role: role)
    }

    /// Creates epoch 0 with this device as the first Owner member.
    public static func create(admin: SharedAdminKey, device: SharedDeviceIdentity) throws -> (owner: SharedVaultOwner, directory: SharedDirectory) {
        guard device.deviceID != SharedDirectoryRules.nilDevice else { throw SharedVaultError.directoryInvalid }
        let keyring = SharedKeyring(keys: [0: SymmetricKey(size: .bits256)])
        let trust = SharedTrust(invite: admin.invite)
        let owner = SharedMember(deviceID: device.deviceID, encryption: device.publicKeys.encryption, signing: device.publicKeys.signing, role: .owner)
        let first = try publish(admin: admin, seq: 1, prev: SharedDirectoryRules.zeroHash, epoch: 0, members: [owner], keyring: keyring, trust: trust)
        return (SharedVaultOwner(admin: admin, device: device, current: first, keyring: keyring, trust: trust), first.directory)
    }

    /// Restores a verified directory and keyring on the original Owner device.
    public static func recover(admin: SharedAdminKey, device: SharedDeviceIdentity, directories: [SharedDirectory]) throws
        -> SharedVaultOwner {
        var trust = SharedTrust(invite: admin.invite)
        guard let snapshot = try trust.accept(directories) else { throw SharedVaultError.directoryInvalid }
        let latest = snapshot.verified
        let keys = device.publicKeys
        let member = SharedMember(deviceID: keys.deviceID, encryption: keys.encryption, signing: keys.signing, role: .owner)
        guard snapshot.all.first?.member(device.deviceID) == member,
              latest.member(device.deviceID) == member else { throw SharedVaultError.notOwner }
        // Older directories could assign the recovery recipient's ID to a member. In that case
        // the original Owner still has a separate device envelope and can remove the member.
        let keyring: SharedKeyring
        if latest.member(SharedDirectoryRules.nilDevice) != nil {
            keyring = try SharedKeyring.open(latest, device: device.deviceID, privateKey: device.encryption)
        } else {
            keyring = try SharedKeyring.open(latest, device: SharedDirectoryRules.nilDevice, privateKey: admin.recovery)
        }
        var owner = SharedVaultOwner(admin: admin, device: device, current: latest, keyring: keyring, trust: trust)
        owner.epochs.add(snapshot.all)
        return owner
    }

    private mutating func change(members: [SharedMember], rotate: Bool) throws -> SharedDirectory {
        var nextKeyring = keyring
        let (nextEpoch, epochOverflow) = rotate ? current.epoch.addingReportingOverflow(1) : (current.epoch, false)
        let (nextSeq, seqOverflow) = current.seq.addingReportingOverflow(1)
        guard !epochOverflow, !seqOverflow else { throw SharedVaultError.directoryInvalid }
        if rotate { nextKeyring.keys[nextEpoch] = SymmetricKey(size: .bits256) }
        let next = try Self.publish(admin: admin, seq: nextSeq, prev: current.hash, epoch: nextEpoch, members: members,
                                    keyring: nextKeyring, trust: trust)
        current = next
        epochs.add([next])
        keyring = nextKeyring
        return next.directory
    }

    /// Adds a device whose fingerprint the Owner has verified out of band.
    public mutating func add(_ keys: SharedDevicePublicKeys, role: SharedRole = .viewer) throws -> SharedDirectory {
        guard role != .owner else { throw SharedVaultError.roleUnavailable }
        guard keys.deviceID != SharedDirectoryRules.nilDevice, current.member(keys.deviceID) == nil,
              keys.encryption.count == 32, keys.signing.count == 32 else { throw SharedVaultError.directoryInvalid }
        return try change(members: current.payload.members + [member(keys, role: role)], rotate: false)
    }

    /// Removes members and publishes a fresh epoch for subsequent writes. Existing revisions stay in their original epochs.
    public mutating func remove(_ devices: Set<UUID>) throws -> SharedPublication {
        guard !devices.isEmpty, devices.isSubset(of: Set(memberIDs)) else { throw SharedVaultError.notMember }
        guard !current.payload.members.contains(where: { $0.role == .owner && devices.contains($0.deviceID) })
        else { throw SharedVaultError.lastOwner }
        let directory = try change(members: current.payload.members.filter { !devices.contains($0.deviceID) }, rotate: true)
        let report = SharedRotationReport(epoch: current.epoch, removed: devices.sorted { $0.uuidString < $1.uuidString })
        return SharedPublication(directory: directory, report: report)
    }

    /// Starts an independent shared history using only the personal note's title and body.
    public func copyNote(_ entry: Entry) throws -> Revision {
        try SharedVaultPolicy.requireShareable(entry)
        guard entry.kind == .sharedNote, !SharedAdminKey.isReserved(entry) else { throw SharedVaultError.entryNotShareable }
        let note = Entry(kind: .sharedNote, title: entry.title, secret: entry.secret)
        return Revision(id: UUID(), item: UUID(), parents: [], value: note)
    }

    /// Seals a new revision at the current epoch. Hardware keys are refused.
    public func seal(_ revision: Revision) throws -> (epoch: UInt32, data: Data) {
        (current.epoch, try SharedRevisionCodec.seal(revision, vault: vaultID, epoch: current.epoch, key: keyring.key(current.epoch), author: device))
    }

    public func open(_ data: Data, epoch: UInt32, id: UUID) throws -> Revision {
        try SharedRevisionCodec.open(data, id: id, epoch: epoch, vault: vaultID, keyring: keyring, directories: epochs)
    }
}

// MARK: Member (viewer)

/// A member device's read side: pinned trust, its identity and the keys its wrap in the newest directory unlocks.
public struct SharedVaultMember: Sendable {
    public private(set) var trust: SharedTrust
    private let device: SharedDeviceIdentity
    private var directory: VerifiedDirectory?
    private var epochs = SharedEpochDirectories()
    private(set) var keyring: SharedKeyring?

    public init(invite: SharedInvite, device: SharedDeviceIdentity, trust: SharedTrust? = nil) {
        self.trust = trust ?? SharedTrust(invite: invite)
        self.device = device
    }

    public var epoch: UInt32? { directory?.epoch }
    public var role: SharedRole? { directory?.role(of: device.deviceID) }

    /// Applies directory objects from a pull. A device that is no longer listed loses access immediately.
    public mutating func accept(_ directories: [SharedDirectory]) throws {
        var next = trust
        guard let snapshot = try next.accept(directories) else { return }
        let latest = snapshot.verified
        epochs.add(snapshot.all)
        guard latest.member(device.deviceID) != nil else {
            trust = next
            directory = nil
            keyring = nil
            throw SharedVaultError.notMember
        }
        let opened = try SharedKeyring.open(latest, device: device.deviceID, privateKey: device.encryption)
        trust = next
        directory = latest
        keyring = SharedKeyring(keys: (keyring?.keys ?? [:]).merging(opened.keys) { _, new in new })
    }

    /// Opens one revision; Viewer-signed and unknown authors are refused.
    public func open(_ data: Data, epoch: UInt32, id: UUID) throws -> Revision {
        guard directory != nil, let keyring else { throw SharedVaultError.notMember }
        return try SharedRevisionCodec.open(data, id: id, epoch: epoch, vault: trust.invite.vaultID, keyring: keyring, directories: epochs)
    }

    /// Seals a revision as Owner or Editor. Editors cannot author tombstones; viewers cannot write at all.
    public func seal(_ revision: Revision) throws -> (epoch: UInt32, data: Data) {
        try requireWritable()
        guard let directory, let keyring else { throw SharedVaultError.notMember }
        if role == .editor && revision.value == nil { throw SharedVaultError.roleDenied }
        return (directory.epoch, try SharedRevisionCodec.seal(revision, vault: trust.invite.vaultID, epoch: directory.epoch,
                                                              key: keyring.key(directory.epoch), author: device))
    }

    /// Owners and Editors may write. Exposed so the UI and tests share one answer.
    public func requireWritable() throws {
        guard let role else { throw SharedVaultError.notMember }
        guard role == .owner || role == .editor else { throw SharedVaultError.roleDenied }
    }
}

/// One-click rollback: a new revision that restores an older version's content on top of every current head.
/// History stays immutable, and concurrent branches are merged rather than overwritten.
public enum SharedHistory {
    public static func rollback(to version: Revision, heads: [Revision]) throws -> Revision {
        let current = heads.filter { $0.item == version.item }
        guard let value = version.value, !current.isEmpty else { throw VaultError.invalid }
        try SharedVaultPolicy.requireShareable(value)
        return Revision(id: UUID(), item: version.item, parents: Set(current.map(\.id)), value: value, createdAt: Date())
    }
}
