import CryptoKit
import Foundation
import LocalAuthentication

public enum PasskeyAlgorithm: Int, Codable, Sendable {
    case es256 = -7
    case mldsa65 = -49

    public var displayName: String {
        switch self {
        case .es256: return "ES256"
        case .mldsa65: return "ML-DSA-65"
        }
    }

    /// Registration offers are ordered by the relying party's preference.
    public static func preferred(from offered: [Int], hardwareBound: Bool) -> Self? {
        preferred(from: offered) { $0.signing.isAvailableForRegistration(hardwareBound: hardwareBound) }
    }

    static func preferred(from offered: [Int], available: (Self) -> Bool) -> Self? {
        offered.lazy.compactMap(Self.init(rawValue:)).first(where: available)
    }

    var signing: any PasskeySigning {
        switch self {
        case .es256: return ES256PasskeySigning()
        case .mldsa65: return MLDSA65PasskeySigning()
        }
    }
}

enum PasskeyKey {
    case software(Data)
    case enclave(EnclaveSigningKey)
}

protocol PasskeySigning {
    func isAvailableForRegistration(hardwareBound: Bool) -> Bool
    func isAvailableOnThisDevice(_ key: PasskeyKey) -> Bool
    func generate(hardware: (context: LAContext, deviceName: String)?) throws -> PasskeyKey
    func validate(_ key: PasskeyKey) throws
    func credentialPublicKey(for key: PasskeyKey) throws -> Data
    func sign(_ message: Data, with key: PasskeyKey, context: LAContext?) throws -> Data
}

struct ES256PasskeySigning: PasskeySigning {
    var signInEnclave: (EnclaveSigningKey, Data, LAContext) throws -> P256.Signing.ECDSASignature = {
        try $0.sign($1, using: EnclaveP256Primitive.self, context: $2)
    }

    func isAvailableForRegistration(hardwareBound: Bool) -> Bool {
        !hardwareBound || SSHSigningPolicy.biometrics.isAvailable
    }

    func isAvailableOnThisDevice(_ key: PasskeyKey) -> Bool {
        if case .enclave(let reference) = key { return reference.isAvailableOnThisDevice(using: EnclaveP256Primitive.self) }
        return true
    }

    func generate(hardware: (context: LAContext, deviceName: String)?) throws -> PasskeyKey {
        if let hardware {
            return try .enclave(EnclaveSigningKey.generate(using: EnclaveP256Primitive.self,
                                                           context: hardware.context, deviceName: hardware.deviceName))
        }
        return .software(P256.Signing.PrivateKey().rawRepresentation)
    }

    func validate(_ key: PasskeyKey) throws {
        if case .software(let scalar) = key, scalar.count != 32 { throw VaultError.invalid }
    }

    func credentialPublicKey(for key: PasskeyKey) throws -> Data {
        let publicKey: P256.Signing.PublicKey
        switch key {
        case .software(let scalar): publicKey = try P256.Signing.PrivateKey(rawRepresentation: scalar).publicKey
        case .enclave(let reference): publicKey = try P256.Signing.PublicKey(x963Representation: reference.publicPoint)
        }
        let point = publicKey.x963Representation
        return Data([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21]) + PasskeyCBOR.byteString(Data(point[1..<33]))
            + Data([0x22]) + PasskeyCBOR.byteString(Data(point[33..<65]))
    }

    func sign(_ message: Data, with key: PasskeyKey, context: LAContext?) throws -> Data {
        switch key {
        case .software(let scalar):
            return try P256.Signing.PrivateKey(rawRepresentation: scalar).signature(for: message).derRepresentation
        case .enclave(let reference):
            guard let context else { throw VaultError.authentication }
            return try signInEnclave(reference, message, context).derRepresentation
        }
    }
}

enum PasskeyCBOR {
    static func byteString(_ bytes: Data) -> Data {
        let count = bytes.count
        switch count {
        case 0..<24: return Data([0x40 | UInt8(count)]) + bytes
        case 24...255: return Data([0x58, UInt8(count)]) + bytes
        case 256...65_535: return Data([0x59]) + withUnsafeBytes(of: UInt16(count).bigEndian) { Data($0) } + bytes
        case 65_536...Int(UInt32.max):
            return Data([0x5a]) + withUnsafeBytes(of: UInt32(count).bigEndian) { Data($0) } + bytes
        default: return Data([0x5b]) + withUnsafeBytes(of: UInt64(count).bigEndian) { Data($0) } + bytes
        }
    }
}
