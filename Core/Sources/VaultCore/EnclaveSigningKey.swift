import CryptoKit
import Foundation
import LocalAuthentication
import Security
#if os(macOS)
import SystemConfiguration
#endif

public enum SSHSigningPolicy: String, Codable, Sendable {
    case biometrics, deviceOwner

    var access: SecAccessControlCreateFlags {
        self == .deviceOwner ? .userPresence : .biometryCurrentSet
    }

    var authentication: LAPolicy {
        self == .deviceOwner ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics
    }

    public var isAvailable: Bool {
        guard SecureEnclave.isAvailable else { return false }
        #if !os(macOS)
        if self == .deviceOwner { return false }
        #endif
        return LAContext().canEvaluatePolicy(authentication, error: nil)
    }
}

public struct SigningDeviceStatus: Equatable, Sendable {
    public let boundDeviceName: String?
    public let isAvailableOnThisDevice: Bool

    static func localName(catalogKey: SymmetricKey) -> String {
        #if os(macOS)
        let name = SCDynamicStoreCopyComputerName(nil, nil) as String? ?? ProcessInfo.processInfo.hostName
        #else
        let name = ProcessInfo.processInfo.hostName
        #endif
        // Disambiguate identically named devices without publishing a system identifier.
        let code = HMAC<SHA256>.authenticationCode(for: Data("ZeroVault/signing-device-label/1".utf8), using: catalogKey)
        let suffix = code.prefix(4).map { String(format: "%02X", $0) }.joined()
        return (name.isEmpty ? "Apple 设备" : name) + " · " + suffix
    }
}

protocol EnclaveSigningPrimitive {
    associatedtype Signature
    static var isSupported: Bool { get }
    static func create(accessControl: SecAccessControl, context: LAContext) throws -> (sealed: Data, publicKey: Data)
    static func open(sealed: Data, context: LAContext) throws -> (publicKey: Data, sign: (Data) throws -> Signature)
}

enum EnclaveP256Primitive: EnclaveSigningPrimitive {
    static var isSupported: Bool { SecureEnclave.isAvailable }

    static func create(accessControl: SecAccessControl, context: LAContext) throws -> (sealed: Data, publicKey: Data) {
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: accessControl,
                                                            authenticationContext: context)
        return (key.dataRepresentation, key.publicKey.x963Representation)
    }

    static func open(sealed: Data, context: LAContext) throws -> (publicKey: Data, sign: (Data) throws -> P256.Signing.ECDSASignature) {
        guard SecureEnclave.isAvailable else { throw VaultError.deviceRequired }
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sealed, authenticationContext: context)
        return (key.publicKey.x963Representation, { try key.signature(for: $0) })
    }
}

enum EnclaveP384Primitive: EnclaveSigningPrimitive {
    static var isSupported: Bool { SecureEnclave.Backport.P384.isAvailable }

    static func create(accessControl: SecAccessControl, context: LAContext) throws -> (sealed: Data, publicKey: Data) {
        let key = try SecureEnclave.Backport.P384.Signing.PrivateKey(accessControl: accessControl,
                                                                     authenticationContext: context)
        return (key.dataRepresentation, key.publicKey.x963Representation)
    }

    static func open(sealed: Data, context: LAContext) throws -> (publicKey: Data, sign: (Data) throws -> P384.Signing.ECDSASignature) {
        let key = try SecureEnclave.Backport.P384.Signing.PrivateKey(dataRepresentation: sealed,
                                                                     authenticationContext: context)
        return (key.publicKey.x963Representation, { try key.signature(for: $0) })
    }
}

@available(macOS 26, iOS 26, *)
enum EnclaveMLDSA65Primitive: EnclaveSigningPrimitive {
    static var isSupported: Bool {
        guard SecureEnclave.isAvailable,
              let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                            .privateKeyUsage, nil) else { return false }
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        guard let key = try? create(accessControl: access, context: context),
              let reopened = try? open(sealed: key.sealed, context: context) else { return false }
        return reopened.publicKey == key.publicKey
    }

    static func create(accessControl: SecAccessControl, context: LAContext) throws -> (sealed: Data, publicKey: Data) {
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl, authenticationContext: context)
        return (key.dataRepresentation, key.publicKey.rawRepresentation)
    }

    static func open(sealed: Data, context: LAContext) throws -> (publicKey: Data, sign: (Data) throws -> Data) {
        guard SecureEnclave.isAvailable else { throw VaultError.deviceRequired }
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: sealed, authenticationContext: context)
        return (key.publicKey.rawRepresentation, { try key.signature(for: $0) })
    }
}

/// The representation is sealed by this device's Secure Enclave. It contains no exportable scalar.
struct EnclaveSigningKey: Codable, Equatable, Sendable {
    let sealed: Data
    let publicPoint: Data
    let boundDeviceName: String?

    private let allowsDevicePassword: Bool?
    var signingPolicy: SSHSigningPolicy { allowsDevicePassword == true ? .deviceOwner : .biometrics }

    private enum CodingKeys: String, CodingKey {
        case sealed, publicPoint, boundDeviceName, allowsDevicePassword
        // Legacy keys from the initial P-384 hardware SSH schema.
        case deviceName, policy
    }

    init(sealed: Data, publicPoint: Data, deviceName: String, policy: SSHSigningPolicy = .biometrics) {
        self.sealed = sealed
        self.publicPoint = publicPoint
        boundDeviceName = deviceName
        allowsDevicePassword = policy == .deviceOwner ? true : nil
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        sealed = try fields.decode(Data.self, forKey: .sealed)
        publicPoint = try fields.decode(Data.self, forKey: .publicPoint)
        boundDeviceName = try fields.decodeIfPresent(String.self, forKey: .boundDeviceName)
            ?? fields.decodeIfPresent(String.self, forKey: .deviceName)
        if let allows = try fields.decodeIfPresent(Bool.self, forKey: .allowsDevicePassword) {
            allowsDevicePassword = allows
        } else if let policy = try fields.decodeIfPresent(SSHSigningPolicy.self, forKey: .policy) {
            allowsDevicePassword = policy == .deviceOwner ? true : nil
        } else {
            allowsDevicePassword = nil
        }
    }

    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(sealed, forKey: .sealed)
        try fields.encode(publicPoint, forKey: .publicPoint)
        try fields.encodeIfPresent(boundDeviceName, forKey: .boundDeviceName)
        try fields.encodeIfPresent(allowsDevicePassword, forKey: .allowsDevicePassword)
    }

    static func generate<P: EnclaveSigningPrimitive>(using primitive: P.Type, context: LAContext,
                                                     deviceName: String,
                                                     policy: SSHSigningPolicy = .biometrics) throws -> Self {
        guard policy.isAvailable else { throw VaultError.deviceRequired }
        guard P.isSupported else { throw VaultError.unsupportedAlgorithm }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, policy.access], nil)
        else { throw VaultError.authentication }
        let created = try P.create(accessControl: access, context: context)
        return Self(sealed: created.sealed, publicPoint: created.publicKey, deviceName: deviceName, policy: policy)
    }

    func open<P: EnclaveSigningPrimitive>(using primitive: P.Type, context: LAContext) throws -> (Data) throws -> P.Signature {
        let opened = try P.open(sealed: sealed, context: context)
        guard opened.publicKey == publicPoint else { throw VaultError.authentication }
        return opened.sign
    }

    func isAvailableOnThisDevice<P: EnclaveSigningPrimitive>(using primitive: P.Type) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        return (try? open(using: primitive, context: context)) != nil
    }

    func sign<P: EnclaveSigningPrimitive>(_ message: Data, using primitive: P.Type, context: LAContext) throws -> P.Signature {
        try open(using: primitive, context: context)(message)
    }
}
