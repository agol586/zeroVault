import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// The vault stores a device-bound sealed reference and public key. The private key remains in the local Secure Enclave.
struct SSHEnclaveP384Key: HardwareSSHKeyFormat, Codable, Sendable {
    static let storagePrefix = "sep-p384:"
    static let wireName = "ecdsa-sha2-nistp384"
    static let inventoryPrefix = "zerovault-sep-v2:"
    private static let curveName = "nistp384"
    private static let signatureAlgorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA384
    // Security uses this attribute for an opaque Secure Enclave token object ID.
    private static let tokenObjectID = "toid"

    static func decode(_ payload: Data) throws -> any SSHSigningKey {
        try JSONDecoder().decode(Self.self, from: payload)
    }

    let sealed: Data
    let publicPoint: Data
    let deviceName: String
    let policy: SSHSigningPolicy

    var wireName: String { Self.wireName }
    var signingPolicy: SSHSigningPolicy? { policy }
    var boundDeviceName: String? { deviceName }

    init(sealed: Data, publicPoint: Data, deviceName: String, policy: SSHSigningPolicy) {
        self.sealed = sealed
        self.publicPoint = publicPoint
        self.deviceName = deviceName
        self.policy = policy
    }

    init(sealing key: SecKey, deviceName: String, policy: SSHSigningPolicy) throws {
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        guard let sealed = attributes?[Self.tokenObjectID] as? Data, !sealed.isEmpty else {
            throw VaultError.authentication
        }
        self.init(sealed: sealed, publicPoint: try Self.publicPoint(of: key), deviceName: deviceName, policy: policy)
    }

    static let isSupported: Bool = {
        guard SecureEnclave.isAvailable,
              let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil),
              let key = try? createKey(access: access),
              let reference = try? Self(sealing: key, deviceName: "", policy: .biometrics) else { return false }
        return SecKeyIsAlgorithmSupported(key, .sign, signatureAlgorithm) && reference.isAvailableOnThisDevice
    }()

    static func generate(deviceName: String, policy: SSHSigningPolicy, context: LAContext) throws -> String {
        guard isSupported else { throw VaultError.unsupportedAlgorithm }
        guard policy.isAvailable else { throw VaultError.deviceRequired }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, policy.access], nil)
        else { throw VaultError.authentication }
        let key = try createKey(access: access)
        let reference = try Self(sealing: key, deviceName: deviceName, policy: policy)
        _ = try reference.key(context: context)
        return storagePrefix + (try JSONEncoder().encode(reference)).base64EncodedString()
    }

    static func createKey(access: SecAccessControl) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
                kSecAttrAccessControl as String: access
            ]
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            if let error { throw error.takeRetainedValue() as Error }
            throw VaultError.authentication
        }
        return key
    }

    static func publicPoint(of key: SecKey) throws -> Data {
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any],
              attributes[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
              let publicKey = SecKeyCopyPublicKey(key),
              let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { throw VaultError.authentication }
        return try P384.Signing.PublicKey(x963Representation: point).x963Representation
    }

    private func key(context: LAContext) throws -> SecKey {
        guard SecureEnclave.isAvailable, !sealed.isEmpty else { throw VaultError.deviceRequired }
        let attributes: [String: Any] = [
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseAuthenticationContext as String: context,
            Self.tokenObjectID: sealed
        ]
        // Supply the reference as a token attribute. An empty external representation carries no private key bytes.
        guard let restored = SecKeyCreateWithData(Data() as CFData, attributes as CFDictionary, nil) else {
            throw VaultError.deviceRequired
        }
        guard try Self.publicPoint(of: restored) == publicPoint else { throw VaultError.authentication }
        return restored
    }

    var isAvailableOnThisDevice: Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        return (try? key(context: context)) != nil
    }

    func publicFields() throws -> Data {
        let point = try P384.Signing.PublicKey(x963Representation: publicPoint).x963Representation
        return SSHWire.text(Self.curveName) + SSHWire.field(point)
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        guard try reader.string() == curveName else { throw AssetError.key }
        _ = try P384.Signing.PublicKey(x963Representation: reader.field())
    }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard let context else { throw VaultError.authentication }
        guard flags == 0 else { throw AssetError.key }
        return try Self.sign(message, with: key(context: context))
    }

    static func sign(_ message: Data, with key: SecKey) throws -> SSHSignature {
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(key, signatureAlgorithm, message as CFData, &error) as Data? else {
            if let error { throw error.takeRetainedValue() as Error }
            throw VaultError.authentication
        }
        let raw = try P384.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        return .ecdsa(raw, wireName: wireName)
    }
}
