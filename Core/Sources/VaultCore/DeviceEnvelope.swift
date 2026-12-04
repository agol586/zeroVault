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

struct DeviceEnvelope: Codable {
    let version: Int
    let boxID: UUID
    let protectedKey: Data
    let peer: Data
    let wrapped: Data

    static var biometricStatus: DeviceBiometricsStatus {
        guard SecureEnclave.isAvailable else { return .unavailable }
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) { return .available }
        switch LAError.Code(rawValue: error?.code ?? 0) {
        case .biometryNotEnrolled: return .notEnrolled
        case .biometryLockout: return .lockedOut
        default: return .unavailable
        }
    }
    static var available: Bool { biometricStatus == .available }
    private static func wrappingKey(_ shared: SharedSecret, id: UUID) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(id.uuidString.utf8),
                                       sharedInfo: Data("ZeroVault/device/1".utf8), outputByteCount: 32)
    }
    static func make(box: Box, vek: SymmetricKey, context: LAContext) throws -> Self {
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, .biometryCurrentSet], nil)
        else { throw VaultError.authentication }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: acl, authenticationContext: context)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let peer = ephemeral.publicKey
        let shared = try key.sharedSecretFromKeyAgreement(with: peer)
        let sealed = try Cipher.seal(vek.withUnsafeBytes { Data($0) }, key: wrappingKey(shared, id: box.id),
                                     domain: "device/1/" + box.id.uuidString)
        return DeviceEnvelope(version: 1, boxID: box.id, protectedKey: key.dataRepresentation,
                              peer: peer.x963Representation, wrapped: sealed)
    }
    func unwrap(for box: Box, context: LAContext) throws -> SymmetricKey {
        guard version == 1, boxID == box.id else { throw VaultError.invalid }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: protectedKey, authenticationContext: context)
        let shared = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer))
        var clear = try Cipher.open(wrapped, key: Self.wrappingKey(shared, id: box.id), domain: "device/1/" + box.id.uuidString)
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

extension OfflineStore {
    private struct DeviceAuthorization: Codable {
        let envelope: DeviceEnvelope?
    }

    private func deviceAuthorizationDomain(_ box: Box) -> String {
        "local-device-envelope/1/" + box.id.uuidString
    }

    func readDeviceEnvelope(_ box: Box) throws -> DeviceEnvelope? {
        let db = try Database(url(box.name))
        guard let sealed = try db.deviceAuthorization() else { return try DeviceEnvelope.readLegacy(box) }
        let clear = try Cipher.open(sealed, key: directoryKey, domain: deviceAuthorizationDomain(box))
        return try JSONDecoder().decode(DeviceAuthorization.self, from: clear).envelope
    }

    func saveDeviceEnvelope(_ envelope: DeviceEnvelope?, for box: Box) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        let clear = try JSONEncoder().encode(DeviceAuthorization(envelope: envelope))
        let sealed = try Cipher.seal(clear, key: directoryKey, domain: deviceAuthorizationDomain(box))
        try db.setDeviceAuthorization(sealed)
    }
}
