import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum DeviceBiometricsStatus: Equatable, Sendable {
    case available
    case notEnrolled
    case lockedOut
    case unavailable
}

public struct BiometricEnrollment: Sendable {
    public let algorithmIdentifier: String
    public let isAvailableOnThisDevice: Bool
}

struct DeviceEnvelope: Codable, Equatable {
    private static let defaultAlgorithm: DeviceEnvelopeAlgorithm = .p256

    let version: Int
    let boxID: UUID
    let protectedKey: Data
    let peer: Data
    let wrapped: Data
    let algorithmIdentifier: String
    var algorithm: DeviceEnvelopeAlgorithm? { DeviceEnvelopeAlgorithm(rawValue: algorithmIdentifier) }
    var isAvailable: Bool {
        guard version == 1, let algorithm else { return false }
        return algorithm.canAttemptEnrollment
    }

    private enum CodingKeys: String, CodingKey {
        case version, boxID, protectedKey, peer, wrapped
        case algorithmIdentifier = "algorithm"
    }

    init(version: Int, boxID: UUID, protectedKey: Data, peer: Data, wrapped: Data,
         algorithm: DeviceEnvelopeAlgorithm = .p256) {
        self.version = version
        self.boxID = boxID
        self.protectedKey = protectedKey
        self.peer = peer
        self.wrapped = wrapped
        algorithmIdentifier = algorithm.rawValue
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        version = try fields.decode(Int.self, forKey: .version)
        boxID = try fields.decode(UUID.self, forKey: .boxID)
        protectedKey = try fields.decode(Data.self, forKey: .protectedKey)
        peer = try fields.decode(Data.self, forKey: .peer)
        wrapped = try fields.decode(Data.self, forKey: .wrapped)
        // Existing untagged V1 records use P-256. Keep explicit identifiers even without a local implementation.
        algorithmIdentifier = try fields.contains(.algorithmIdentifier)
            ? fields.decode(String.self, forKey: .algorithmIdentifier) : DeviceEnvelopeAlgorithm.p256.rawValue
    }

    static var biometricStatus: DeviceBiometricsStatus {
        guard defaultAlgorithm.keyEstablishment.isAvailable else { return .unavailable }
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) { return .available }
        switch LAError.Code(rawValue: error?.code ?? 0) {
        case .biometryNotEnrolled: return .notEnrolled
        case .biometryLockout: return .lockedOut
        default: return .unavailable
        }
    }
    static var available: Bool { biometricStatus == .available }
    static func make(box: Box, keyMaterial: SymmetricKey, context: LAContext,
                     purpose: DeviceEnvelopePurpose,
                     algorithm: DeviceEnvelopeAlgorithm, using backend: (any DeviceEnvelopeKeyEstablishment)? = nil) throws -> Self {
        let binding = DeviceEnvelopeBinding(boxID: box.id, algorithm: algorithm, purpose: purpose)
        let establishment = backend ?? algorithm.keyEstablishment
        guard establishment.isAvailable else { throw VaultError.deviceRequired }
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, purpose.access], nil)
        else { throw VaultError.authentication }
        let encapsulation = try establishment.encapsulate(for: binding, accessControl: acl, context: context)
        let sealed = try Cipher.seal(keyMaterial.withUnsafeBytes { Data($0) }, key: encapsulation.wrappingKey,
                                     domain: binding.authenticationDomain)
        return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: encapsulation.protectedKey,
                              peer: encapsulation.encapsulation, wrapped: sealed, algorithm: algorithm)
    }
    func unwrap(for box: Box, context: LAContext, purpose: DeviceEnvelopePurpose,
                using backend: (any DeviceEnvelopeKeyEstablishment)? = nil) throws -> SymmetricKey {
        guard version == 1, boxID == box.id else { throw VaultError.invalid }
        guard let algorithm else { throw VaultError.unsupportedAlgorithm }
        let binding = DeviceEnvelopeBinding(boxID: box.id, algorithm: algorithm, purpose: purpose)
        let establishment = backend ?? algorithm.keyEstablishment
        guard establishment.isAvailable else { throw VaultError.deviceRequired }
        if algorithm == .mlkem768, peer.count != 1088 { throw VaultError.invalid }
        let key = try establishment.decapsulate(peer, protectedKey: protectedKey, for: binding, context: context)
        var clear = try Cipher.open(wrapped, key: key, domain: binding.authenticationDomain)
        defer { clear.resetBytes(in: 0..<clear.count) }
        guard clear.count == 32 else { throw VaultError.invalid }
        return SymmetricKey(data: clear)
    }

    private static func query(_ box: Box) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: box.id.uuidString,
         kSecAttrService as String: "ZeroVault.DeviceEnvelope.v1", kSecUseDataProtectionKeychain as String: true]
    }
    static func readLegacy(_ box: Box) throws -> Self? {
        var query = query(box)
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound || status == errSecMissingEntitlement { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw VaultError.deviceEnvelopeKeychain }
        return try JSONDecoder().decode(Self.self, from: data)
    }
    static func removeLegacy(_ box: Box) {
        // The committed local state already prevents the old envelope from being reused.
        SecItemDelete(query(box) as CFDictionary)
    }
}

public enum MasterConfirmationInterval: Int, Codable, CaseIterable, Sendable {
    case never = 0, twoWeeks = 14, thirtyDays = 30
}

public struct LocalUnlockStatus: Sendable {
    public let loginAlgorithm: DeviceEnvelopeAlgorithm?
    public let sshAlgorithm: DeviceEnvelopeAlgorithm?
    public let allowsMacPassword: Bool
    public let allowsSSHPrivateKeyPassword: Bool
    public let interval: MasterConfirmationInterval
    public let requiresMasterPassword: Bool
}

// The store chooses the policy and envelope. Only the system authentication and
// hardware operations cross this boundary.
struct DeviceUnlockOperations: Sendable {
    var evaluate: @Sendable (LAContext, LAPolicy, String) async throws -> Bool = { context, policy, reason in
        try await context.evaluatePolicy(policy, localizedReason: reason)
    }
    func authenticate(_ context: LAContext, policy: LAPolicy, reason: String) async throws {
        if policy == .deviceOwnerAuthenticationWithBiometrics { context.localizedFallbackTitle = "" }
        guard try await evaluate(context, policy, reason) else { throw VaultError.authentication }
    }

    var wrap: @Sendable (Box, SymmetricKey, LAContext, DeviceEnvelopePurpose, DeviceEnvelopeAlgorithm) async throws -> DeviceEnvelope = { box, key, context, purpose, algorithm in
        try await Task.detached { try DeviceEnvelope.make(box: box, keyMaterial: key, context: context, purpose: purpose, algorithm: algorithm) }.value
    }
    var unwrap: @Sendable (DeviceEnvelope, Box, LAContext, DeviceEnvelopePurpose) async throws -> SymmetricKey = { envelope, box, context, purpose in
        try await Task.detached { try envelope.unwrap(for: box, context: context, purpose: purpose) }.value
    }
    var supportsEnvelope: @Sendable (DeviceEnvelope, DeviceEnvelopePurpose) -> Bool = { envelope, _ in envelope.isAvailable }
    var signSSH: @Sendable (String, Data, UInt32, LAContext) throws -> Data = { secret, message, flags, context in
        try SSHIdentity.enclaveSignature(secret: secret, message: message, flags: flags, context: context)
    }
    #if os(macOS)
    var enrollmentState: @Sendable () -> Data? = {
        let context = LAContext()
        if #available(macOS 15, *) { return context.domainState.biometry.stateHash }
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.evaluatedPolicyDomainState
    }
    #endif
}

struct MacUnlockPolicy: Codable {
    var loginEnvelope: DeviceEnvelope?
    // The older sshPrivateKeyEnvelope contained a VEK. Ignore it on read and omit it on write.
    var sshProofEnvelope: DeviceEnvelope?
    var interval: MasterConfirmationInterval
    var confirmedAt: Date
    var masterSalt: Data
    var biometryState: Data?

    func requiresPassword(masterSalt currentSalt: Data, now: Date, enrollment: Data?) -> Bool {
        if loginEnvelope != nil || sshProofEnvelope != nil, let enrollment, enrollment != biometryState { return true }
        let age = now.timeIntervalSince(confirmedAt)
        return masterSalt != currentSalt || age < 0 ||
            (interval != .never && age >= Double(interval.rawValue) * 86_400)
    }
}

private struct DeviceAuthorization: Codable {
    var envelope: DeviceEnvelope?
    var macUnlock: MacUnlockPolicy?
}

public struct LocalAuthorizationReset: Equatable, Sendable {
    fileprivate let boxID: UUID
    fileprivate let fingerprint: Data
}

extension VaultStore {
    private func localAuthorization(_ box: Box, in db: Database) throws -> DeviceAuthorization? {
        try decodeAuthorization(db.deviceAuthorization(), for: box)
    }

    private func decodeAuthorization(_ data: Data?, for box: Box) throws -> DeviceAuthorization? {
        guard let sealed = data else { return nil }
        let clear = try Cipher.open(sealed, key: directoryKey, domain: "local-device-envelope/1/" + box.id.uuidString)
        return try JSONDecoder().decode(DeviceAuthorization.self, from: clear)
    }

    private func writeAuthorization(_ record: DeviceAuthorization, for box: Box, in db: Database) throws {
        let clear = try JSONEncoder().encode(record)
        let sealed = try Cipher.seal(clear, key: directoryKey, domain: "local-device-envelope/1/" + box.id.uuidString)
        try db.setDeviceAuthorization(sealed)
    }

    private func resetPreview(_ box: Box, in db: Database) throws -> LocalAuthorizationReset? {
        guard let sealed = try db.deviceAuthorization() else { return nil }
        do {
            _ = try decodeAuthorization(sealed, for: box)
            return nil
        } catch VaultError.authentication {
            return LocalAuthorizationReset(boxID: box.id, fingerprint: Data(SHA256.hash(data: sealed)))
        }
    }

    public func localAuthorizationReset(_ session: Session) throws -> LocalAuthorizationReset? {
        _ = try key(session)
        let db = try Database(url(session.box.name))
        return try db.transaction {
            _ = try readHeader(db, box: session.box)
            return try resetPreview(session.box, in: db)
        }
    }

    public func resetLocalAuthorization(_ preview: LocalAuthorizationReset, session: Session, password: String) throws {
        let box = session.box
        let vek = try key(session)
        let db = try Database(url(box.name))
        try db.transaction {
            let master = try readHeader(db, box: box).master
            guard try masterKey(master, for: box, password: password) == vek else { throw VaultError.authentication }
            guard try resetPreview(box, in: db) == preview else { throw VaultError.changed }
            // A missing row would allow fallback to a legacy Keychain enrollment.
            try writeAuthorization(DeviceAuthorization(), for: box, in: db)
        }
        invalidateAuthorization(for: box)
        DeviceEnvelope.removeLegacy(box)
    }

    func readDeviceEnvelope(_ box: Box) throws -> DeviceEnvelope? {
        if let record = try localAuthorization(box, in: Database(url(box.name))) { return record.envelope }
        return try DeviceEnvelope.readLegacy(box)
    }

    func saveDeviceEnvelope(_ envelope: DeviceEnvelope?, for box: Box) throws {
        let db = try Database(url(box.name))
        try db.transaction {
            _ = try readHeader(db, box: box)
            var record = try localAuthorization(box, in: db) ?? DeviceAuthorization()
            record.envelope = envelope
            try writeAuthorization(record, for: box, in: db)
        }
    }

    #if os(macOS)
    private func macUnlockInfo(_ box: Box) throws -> (record: DeviceAuthorization?, status: LocalUnlockStatus) {
        let db = try Database(url(box.name))
        return try db.transaction {
            let record = try localAuthorization(box, in: db)
            let policy = record?.macUnlock
            let master = try readHeader(db, box: box).master
            let due = policy?.requiresPassword(masterSalt: master.salt, now: now(),
                                               enrollment: deviceUnlock.enrollmentState()) ?? false
            return (record, LocalUnlockStatus(loginAlgorithm: policy?.loginEnvelope?.algorithm, sshAlgorithm: policy?.sshProofEnvelope?.algorithm,
                                              allowsMacPassword: policy?.loginEnvelope != nil,
                                              allowsSSHPrivateKeyPassword: policy?.sshProofEnvelope != nil,
                                              interval: policy?.interval ?? .never, requiresMasterPassword: due))
        }
    }

    public func localUnlockStatus(_ box: Box) throws -> LocalUnlockStatus {
        try macUnlockInfo(box).status
    }

    static func sshAccessProof(for box: Box, key: SymmetricKey) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: key, salt: Data(box.id.uuidString.utf8),
                               info: Data("ZeroVault/ssh-private-key-access/1".utf8), outputByteCount: 32)
    }

    func sshPrivateKeyEnvelope(_ box: Box) throws -> DeviceEnvelope? {
        let (record, status) = try macUnlockInfo(box)
        guard let device = record?.macUnlock?.sshProofEnvelope else { return nil }
        guard !status.requiresMasterPassword else { throw VaultError.masterConfirmationRequired }
        return device
    }

    func recordMasterConfirmation(_ box: Box, master: Envelope, in db: Database) throws {
        try db.transaction {
            guard var record = try localAuthorization(box, in: db), record.macUnlock != nil else { return }
            record.macUnlock?.confirmedAt = now()
            record.macUnlock?.masterSalt = master.salt
            if let enrolled = deviceUnlock.enrollmentState() { record.macUnlock?.biometryState = enrolled }
            try writeAuthorization(record, for: box, in: db)
        }
    }
    #endif

    func currentUnlockEnvelope(_ box: Box, allowMacPassword: Bool) throws -> DeviceEnvelope? {
        #if os(macOS)
        let (record, status) = try macUnlockInfo(box)
        guard !status.requiresMasterPassword else { throw VaultError.masterConfirmationRequired }
        if allowMacPassword { return record?.macUnlock?.loginEnvelope }
        if let record { return record.envelope }
        return try DeviceEnvelope.readLegacy(box)
        #else
        return try readDeviceEnvelope(box)
        #endif
    }

    // Do not hold a database transaction while the system is asking for consent.
    private func updateUnlockSettings(_ session: Session, password: String,
                                      edit: (DeviceAuthorization?, SymmetricKey, Envelope, LAContext) async throws -> DeviceAuthorization) async throws {
        let box = session.box
        let vek = try key(session)
        let db = try Database(url(box.name))
        let master = try readHeader(db, box: box).master
        guard try masterKey(master, for: box, password: password) == vek else { throw VaultError.authentication }
        let previous = try db.deviceAuthorization()
        let record = try decodeAuthorization(previous, for: box)
        let context = context(for: box, reason: promptText("验证「%@」的本机授权设置", box.name))
        defer { finishContext(context, for: box) }
        let updated = try await withTaskCancellationHandler {
            try await edit(record, vek, master, context)
        } onCancel: { context.invalidate() }
        try Task.checkCancellation()
        guard isCurrentContext(context, for: box) else { throw VaultError.locked }
        _ = try key(session)
        try db.transaction {
            guard try readHeader(db, box: box).master == master, try db.deviceAuthorization() == previous else {
                throw VaultError.changed
            }
            try writeAuthorization(updated, for: box, in: db)
        }
    }

    func verifiedEnvelope(_ box: Box, material: SymmetricKey, context: LAContext,
                          purpose: DeviceEnvelopePurpose, algorithm: DeviceEnvelopeAlgorithm) async throws -> DeviceEnvelope {
        let envelope = try await deviceUnlock.wrap(box, material, context, purpose, algorithm)
        guard try await deviceUnlock.unwrap(envelope, box, context, purpose) == material else { throw VaultError.authentication }
        return envelope
    }

    public func enableBiometrics(_ session: Session, password: String, algorithm: DeviceEnvelopeAlgorithm = .p256) async throws {
        try await updateUnlockSettings(session, password: password) { previous, vek, _, context in
            var record = previous ?? DeviceAuthorization()
            try await deviceUnlock.authenticate(context, policy: .deviceOwnerAuthenticationWithBiometrics,
                                                reason: context.localizedReason)
            record.envelope = try await verifiedEnvelope(session.box, material: vek, context: context, purpose: .biometricUnlock, algorithm: algorithm)
            return record
        }
    }

    #if os(macOS)
    public func configureLocalUnlock(_ session: Session, password: String, allowMacPassword: Bool,
                                     interval: MasterConfirmationInterval, allowSSHPrivateKeyPassword: Bool = false,
                                     loginAlgorithm: DeviceEnvelopeAlgorithm? = nil, sshAlgorithm: DeviceEnvelopeAlgorithm? = nil) async throws {
        let box = session.box
        try await updateUnlockSettings(session, password: password) { previous, vek, master, context in
            var record = try previous ?? DeviceAuthorization(envelope: DeviceEnvelope.readLegacy(box))
            var loginEnvelope = allowMacPassword ? record.macUnlock?.loginEnvelope : nil
            var sshEnvelope = allowSSHPrivateKeyPassword ? record.macUnlock?.sshProofEnvelope : nil
            func needsEnrollment(_ envelope: DeviceEnvelope?, selected: DeviceEnvelopeAlgorithm?) -> Bool {
                guard let envelope else { return true }
                return selected != nil && selected != envelope.algorithm
            }
            let addLogin = allowMacPassword && needsEnrollment(loginEnvelope, selected: loginAlgorithm)
            let addSSH = allowSSHPrivateKeyPassword && needsEnrollment(sshEnvelope, selected: sshAlgorithm)
            if addLogin || addSSH {
                let action: String
                if addLogin && addSSH { action = "使用 Mac 登录密码解锁「%@」并查看或复制其中的软件 SSH 私钥" }
                else if addLogin { action = "使用 Mac 登录密码解锁「%@」" }
                else { action = "使用 Mac 登录密码查看或复制「%@」中的软件 SSH 私钥" }
                let reason = promptText(action, box.name)
                context.localizedReason = reason
                try await deviceUnlock.authenticate(context, policy: .deviceOwnerAuthentication, reason: reason)
                if addLogin {
                    loginEnvelope = try await verifiedEnvelope(box, material: vek, context: context, purpose: .macUnlock, algorithm: loginAlgorithm ?? .p256)
                }
                if addSSH {
                    sshEnvelope = try await verifiedEnvelope(box, material: Self.sshAccessProof(for: box, key: vek), context: context, purpose: .sshPrivateKey, algorithm: sshAlgorithm ?? .p256)
                }
            }
            record.macUnlock = MacUnlockPolicy(loginEnvelope: loginEnvelope, sshProofEnvelope: sshEnvelope, interval: interval,
                                               confirmedAt: now(), masterSalt: master.salt,
                                               biometryState: deviceUnlock.enrollmentState())
            return record
        }
    }
    #endif
}
