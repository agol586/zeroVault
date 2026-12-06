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

    static func ecdsa(_ raw: Data) -> Self {
        let payload = SSHWire.field(SSHWire.positive(raw.prefix(32))) + SSHWire.field(SSHWire.positive(raw.suffix(32)))
        return Self(algorithm: SSHAlgorithm.ecdsa.wireName, payload: payload)
    }
}

protocol SSHSigningKey {
    var algorithm: SSHAlgorithm { get }
    var enclaveReference: EnclaveSigningKey? { get }
    var isAvailableOnThisDevice: Bool { get }
    var openSSHPrivateFields: Data? { get }
    func publicFields() throws -> Data
    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature
}

extension SSHSigningKey {
    var enclaveReference: EnclaveSigningKey? { nil }
    var isAvailableOnThisDevice: Bool { true }
    var openSSHPrivateFields: Data? { nil }

    func publicBlob() throws -> Data {
        SSHWire.text(algorithm.wireName) + (try publicFields())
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
    var algorithm: SSHAlgorithm { .ed25519 }
    var openSSHPrivateFields: Data? {
        let publicKey = key.publicKey.rawRepresentation
        return SSHWire.field(publicKey) + SSHWire.field(key.rawRepresentation + publicKey)
    }

    func publicFields() -> Data { SSHWire.field(key.publicKey.rawRepresentation) }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard flags == 0 else { throw AssetError.key }
        return try SSHSignature(algorithm: algorithm.wireName, payload: key.signature(for: message))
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
    var algorithm: SSHAlgorithm { .ecdsa }

    func publicFields() -> Data { SSHECDSAKey.publicFields(key.publicKey.x963Representation) }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard flags == 0 else { throw AssetError.key }
        return try .ecdsa(key.signature(for: message).rawRepresentation)
    }
}

struct SSHEnclaveKey: SSHSigningKey {
    let reference: EnclaveSigningKey
    var algorithm: SSHAlgorithm { .ecdsa }
    var enclaveReference: EnclaveSigningKey? { reference }
    var isAvailableOnThisDevice: Bool { reference.isAvailableOnThisDevice }

    func publicFields() throws -> Data {
        let key = try P256.Signing.PublicKey(x963Representation: reference.publicPoint)
        return SSHECDSAKey.publicFields(key.x963Representation)
    }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard let context else { throw VaultError.authentication }
        guard flags == 0 else { throw AssetError.key }
        return try .ecdsa(reference.sign(message, context: context).rawRepresentation)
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
    var algorithm: SSHAlgorithm { .rsa }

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
