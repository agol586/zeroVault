import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum SSHAlgorithm: String, CaseIterable {
    case mldsa44Ed25519 = "ML-DSA-44 + Ed25519"
    case ed25519 = "Ed25519"
    case ecdsa = "ECDSA P-256"
    case rsa = "RSA 3072"

    var wireName: String { format.wireName }

    init?(wireName: String) {
        guard let algorithm = Self.allCases.first(where: { $0.wireName == wireName }) else { return nil }
        self = algorithm
    }

    var format: any SSHKeyFormat.Type {
        switch self {
        case .mldsa44Ed25519: return SSHCompositeKey.self
        case .ed25519: return SSHEd25519Key.self
        case .ecdsa: return SSHECDSAKey.self
        case .rsa: return SSHRSAKey.self
        }
    }
}

public enum HardwareSSHAlgorithm: String, CaseIterable, Sendable {
    case p256 = "P-256"
    case p384 = "P-384"

    public var isAvailable: Bool { format.isSupported }
    public var wireName: String { format.wireName }

    var format: any HardwareSSHKeyFormat.Type {
        switch self {
        case .p256: SSHEnclaveKey<SSHEnclaveP256Spec>.self
        case .p384: SSHEnclaveKey<SSHEnclaveP384Spec>.self
        }
    }

    static func format(forSecret secret: String) -> (any HardwareSSHKeyFormat.Type)? {
        allCases.map(\.format).first { secret.hasPrefix($0.storagePrefix) }
    }

    static func format(wireName: String) -> (any HardwareSSHKeyFormat.Type)? {
        allCases.map(\.format).first { $0.wireName == wireName }
    }
}

protocol HardwareSSHKeyFormat: SSHSigningKey {
    static var storagePrefix: String { get }
    static var wireName: String { get }
    static var inventoryPrefix: String { get }
    static var isSupported: Bool { get }
    static func generate(deviceName: String, policy: SSHSigningPolicy, context: LAContext) throws -> String
    static func decode(_ payload: Data) throws -> any SSHSigningKey
    static func validatePublicFields(_ reader: inout SSHReader) throws
}

protocol SSHKeyFormat {
    static var wireName: String { get }
    static func generate() throws -> String
    static func readOpenSSHPrivateKey(_ reader: inout SSHReader) throws -> any SSHSigningKey
    static func validatePublicFields(_ reader: inout SSHReader) throws
}

extension SSHKeyFormat {
    static func readOpenSSHPrivateKey(_ reader: inout SSHReader) throws -> any SSHSigningKey {
        throw AssetError.key
    }
}

struct SSHSignature {
    let algorithm: String
    let payload: Data

    var encoded: Data { SSHWire.text(algorithm) + SSHWire.field(payload) }

    static func ecdsa(_ raw: Data, wireName: String) -> Self {
        let width = raw.count / 2
        let payload = SSHWire.field(SSHWire.positive(raw.prefix(width))) + SSHWire.field(SSHWire.positive(raw.suffix(width)))
        return Self(algorithm: wireName, payload: payload)
    }
}

protocol SSHSigningKey {
    var wireName: String { get }
    var signingPolicy: SSHSigningPolicy? { get }
    var boundDeviceName: String? { get }
    var isAvailableOnThisDevice: Bool { get }
    var openSSHPrivateFields: Data? { get }
    func publicFields() throws -> Data
    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature
}

extension SSHSigningKey {
    var signingPolicy: SSHSigningPolicy? { nil }
    var boundDeviceName: String? { nil }
    var isAvailableOnThisDevice: Bool { true }
    var openSSHPrivateFields: Data? { nil }

    func publicBlob() throws -> Data {
        SSHWire.text(wireName) + (try publicFields())
    }
}

struct SSHEd25519Key: SSHSigningKey, SSHKeyFormat {
    static let wireName = "ssh-ed25519"
    static let storagePrefix = "ed25519:"

    static func generate() -> String {
        storagePrefix + Curve25519.Signing.PrivateKey().rawRepresentation.base64EncodedString()
    }

    static func readOpenSSHPrivateKey(_ reader: inout SSHReader) throws -> any SSHSigningKey {
        let publicKey = try reader.field(), secret = try reader.field()
        guard secret.count == 64, secret.suffix(32) == publicKey else { throw AssetError.key }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: secret.prefix(32))
        guard key.publicKey.rawRepresentation == publicKey else { throw AssetError.key }
        return Self(key: key)
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: reader.field())
    }

    let key: Curve25519.Signing.PrivateKey
    var wireName: String { Self.wireName }
    var openSSHPrivateFields: Data? {
        let publicKey = key.publicKey.rawRepresentation
        return SSHWire.field(publicKey) + SSHWire.field(key.rawRepresentation + publicKey)
    }

    func publicFields() -> Data { SSHWire.field(key.publicKey.rawRepresentation) }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard flags == 0 else { throw AssetError.key }
        return try SSHSignature(algorithm: wireName, payload: key.signature(for: message))
    }
}

struct SSHECDSAKey: SSHSigningKey, SSHKeyFormat {
    static let wireName = "ecdsa-sha2-nistp256"
    private static let curveName = "nistp256"

    static func generate() -> String { P256.Signing.PrivateKey().pemRepresentation }

    static func readOpenSSHPrivateKey(_ reader: inout SSHReader) throws -> any SSHSigningKey {
        guard try reader.string() == curveName else { throw AssetError.key }
        let publicKey = try reader.field(), scalar = try reader.field().drop { $0 == 0 }
        guard scalar.count <= 32 else { throw AssetError.key }
        let key = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 0, count: 32 - scalar.count) + scalar)
        guard key.publicKey.x963Representation == publicKey else { throw AssetError.key }
        return Self(key: key)
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        guard try reader.string() == curveName else { throw AssetError.key }
        _ = try P256.Signing.PublicKey(x963Representation: reader.field())
    }

    static func publicFields(_ point: Data) -> Data {
        SSHWire.text(curveName) + SSHWire.field(point)
    }

    let key: P256.Signing.PrivateKey
    var wireName: String { Self.wireName }

    func publicFields() -> Data { SSHECDSAKey.publicFields(key.publicKey.x963Representation) }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard flags == 0 else { throw AssetError.key }
        return try .ecdsa(key.signature(for: message).rawRepresentation, wireName: wireName)
    }
}

protocol SSHEnclaveSpec {
    associatedtype Primitive: EnclaveSigningPrimitive
    static var storagePrefix: String { get }
    static var wireName: String { get }
    static var inventoryPrefix: String { get }
    static func publicFields(from publicPoint: Data) throws -> Data
    static func validatePublicFields(_ reader: inout SSHReader) throws
    static func sshSignature(from signature: Primitive.Signature) -> SSHSignature
}

enum SSHEnclaveP256Spec: SSHEnclaveSpec {
    typealias Primitive = EnclaveP256Primitive
    static let storagePrefix = "sep-p256:"
    static let wireName = SSHECDSAKey.wireName
    static let inventoryPrefix = "zerovault-sep-v1:"

    static func publicFields(from publicPoint: Data) throws -> Data {
        let key = try P256.Signing.PublicKey(x963Representation: publicPoint)
        return SSHECDSAKey.publicFields(key.x963Representation)
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        try SSHECDSAKey.validatePublicFields(&reader)
    }

    static func sshSignature(from signature: P256.Signing.ECDSASignature) -> SSHSignature {
        .ecdsa(signature.rawRepresentation, wireName: wireName)
    }
}

enum SSHEnclaveP384Spec: SSHEnclaveSpec {
    typealias Primitive = EnclaveP384Primitive
    static let storagePrefix = "sep-p384:"
    static let wireName = "ecdsa-sha2-nistp384"
    static let inventoryPrefix = "zerovault-sep-v2:"
    private static let curveName = "nistp384"

    static func publicFields(from publicPoint: Data) throws -> Data {
        let key = try P384.Signing.PublicKey(x963Representation: publicPoint)
        return SSHWire.text(curveName) + SSHWire.field(key.x963Representation)
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        guard try reader.string() == curveName else { throw AssetError.key }
        _ = try P384.Signing.PublicKey(x963Representation: reader.field())
    }

    static func sshSignature(from signature: P384.Signing.ECDSASignature) -> SSHSignature {
        .ecdsa(signature.rawRepresentation, wireName: wireName)
    }
}

struct SSHEnclaveKey<Spec: SSHEnclaveSpec>: HardwareSSHKeyFormat {
    static var storagePrefix: String { Spec.storagePrefix }
    static var wireName: String { Spec.wireName }
    static var inventoryPrefix: String { Spec.inventoryPrefix }
    static var isSupported: Bool { Spec.Primitive.isSupported }

    static func generate(deviceName: String, policy: SSHSigningPolicy, context: LAContext) throws -> String {
        let reference = try EnclaveSigningKey.generate(using: Spec.Primitive.self, context: context,
                                                       deviceName: deviceName, policy: policy)
        return storagePrefix + (try JSONEncoder().encode(reference)).base64EncodedString()
    }

    static func decode(_ payload: Data) throws -> any SSHSigningKey {
        try Self(reference: JSONDecoder().decode(EnclaveSigningKey.self, from: payload))
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        try Spec.validatePublicFields(&reader)
    }

    let reference: EnclaveSigningKey
    var wireName: String { Spec.wireName }
    var signingPolicy: SSHSigningPolicy? { reference.signingPolicy }
    var boundDeviceName: String? { reference.boundDeviceName }
    var isAvailableOnThisDevice: Bool { reference.isAvailableOnThisDevice(using: Spec.Primitive.self) }

    func publicFields() throws -> Data {
        try Spec.publicFields(from: reference.publicPoint)
    }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard let context else { throw VaultError.authentication }
        guard flags == 0 else { throw AssetError.key }
        return try Spec.sshSignature(from: reference.sign(message, using: Spec.Primitive.self, context: context))
    }
}

struct SSHRSAKey: SSHSigningKey, SSHKeyFormat {
    static let wireName = "ssh-rsa"

    static func generate() throws -> String {
        let options: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 3072]
        guard let key = SecKeyCreateRandomKey(options as CFDictionary, nil),
              let bytes = SecKeyCopyExternalRepresentation(key, nil) as Data? else { throw AssetError.key }
        return "-----BEGIN RSA PRIVATE KEY-----\n" + bytes.base64EncodedString(options: .lineLength64Characters)
            + "\n-----END RSA PRIVATE KEY-----"
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        for _ in 0..<2 {
            let number = try reader.field()
            guard !number.isEmpty, number == SSHWire.positive(number),
                  number.contains(where: { $0 != 0 }) else { throw AssetError.key }
        }
    }

    private let key: SecKey
    var wireName: String { Self.wireName }

    init(der: Data) throws {
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil) else { throw AssetError.key }
        self.key = key
    }

    func publicFields() throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(key),
              let der = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { throw AssetError.key }
        var reader = SSHReader(data: der)
        var integers = try SSHReader(data: reader.derValue(tag: 0x30))
        let modulus = try integers.derValue(tag: 2), exponent = try integers.derValue(tag: 2)
        return SSHWire.field(exponent) + SSHWire.field(modulus)
    }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        let algorithm: SecKeyAlgorithm, wireName: String
        switch flags {
        case 2: (algorithm, wireName) = (.rsaSignatureMessagePKCS1v15SHA256, "rsa-sha2-256")
        case 4: (algorithm, wireName) = (.rsaSignatureMessagePKCS1v15SHA512, "rsa-sha2-512")
        default: throw AssetError.key
        }
        guard let result = SecKeyCreateSignature(key, algorithm, message as CFData, nil) as Data? else { throw AssetError.key }
        return SSHSignature(algorithm: wireName, payload: result)
    }
}
