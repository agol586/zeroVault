import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum DeviceEnvelopeAlgorithm: String, Codable, CaseIterable, Sendable {
    case p256
    case mlkem768 = "sep-mlkem768"

    public var canAttemptEnrollment: Bool { keyEstablishment.isAvailable }

    var keyEstablishment: any DeviceEnvelopeKeyEstablishment {
        switch self {
        case .p256: return P256DeviceKeyEstablishment()
        case .mlkem768: return MLKEM768DeviceKeyEstablishment()
        }
    }
}

enum DeviceEnvelopePurpose: String {
    case biometricUnlock = "biometric-unlock"
    case macUnlock = "mac-unlock"
    case sshPrivateKey = "ssh-private-key"
    case autoFill = "autofill"

    var access: SecAccessControlCreateFlags {
        switch self {
        case .biometricUnlock, .autoFill:
            #if os(macOS)
            return .userPresence
            #else
            return .biometryCurrentSet
            #endif
        case .macUnlock, .sshPrivateKey: return .userPresence
        }
    }
}

struct DeviceEnvelopeBinding {
    let boxID: UUID
    let algorithm: DeviceEnvelopeAlgorithm
    let purpose: DeviceEnvelopePurpose

    var authenticationDomain: String {
        switch algorithm {
        case .p256: return "device/1/" + boxID.uuidString
        case .mlkem768:
            return ["ZeroVault/device", "1", algorithm.rawValue, boxID.uuidString, purpose.rawValue].joined(separator: "/")
        }
    }
}

protocol DeviceEnvelopeKeyEstablishment {
    var isAvailable: Bool { get }

    func encapsulate(for binding: DeviceEnvelopeBinding, accessControl: SecAccessControl, context: LAContext) throws
        -> (protectedKey: Data, encapsulation: Data, wrappingKey: SymmetricKey)

    func decapsulate(_ encapsulation: Data, protectedKey: Data, for binding: DeviceEnvelopeBinding, context: LAContext) throws
        -> SymmetricKey
}

private struct P256DeviceKeyEstablishment: DeviceEnvelopeKeyEstablishment {
    var isAvailable: Bool { SecureEnclave.isAvailable }

    func encapsulate(for binding: DeviceEnvelopeBinding, accessControl: SecAccessControl, context: LAContext) throws
        -> (protectedKey: Data, encapsulation: Data, wrappingKey: SymmetricKey) {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl, authenticationContext: context)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try key.sharedSecretFromKeyAgreement(with: ephemeral.publicKey)
        return (key.dataRepresentation, ephemeral.publicKey.x963Representation, wrappingKey(shared, for: binding.boxID))
    }

    func decapsulate(_ encapsulation: Data, protectedKey: Data, for binding: DeviceEnvelopeBinding, context: LAContext) throws
        -> SymmetricKey {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: protectedKey, authenticationContext: context)
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: encapsulation)
        return wrappingKey(try key.sharedSecretFromKeyAgreement(with: peer), for: binding.boxID)
    }

    private func wrappingKey(_ shared: SharedSecret, for boxID: UUID) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(boxID.uuidString.utf8),
                                       sharedInfo: Data("ZeroVault/device/1".utf8), outputByteCount: 32)
    }
}

struct MLKEM768DeviceKeyEstablishment: DeviceEnvelopeKeyEstablishment {
    var isAvailable: Bool {
        if #available(macOS 26, iOS 26, *) { return SecureEnclave.isAvailable }
        return false
    }

    static func wrappingKey(_ shared: SymmetricKey, binding: DeviceEnvelopeBinding) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: shared, info: Data(binding.authenticationDomain.utf8), outputByteCount: 32)
    }

    func encapsulate(for binding: DeviceEnvelopeBinding, accessControl: SecAccessControl, context: LAContext) throws
        -> (protectedKey: Data, encapsulation: Data, wrappingKey: SymmetricKey) {
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.deviceRequired }
        let key = try SecureEnclave.MLKEM768.PrivateKey(accessControl: accessControl, authenticationContext: context)
        let result = try key.publicKey.encapsulate()
        return (key.dataRepresentation, result.encapsulated, Self.wrappingKey(result.sharedSecret, binding: binding))
    }

    func decapsulate(_ encapsulation: Data, protectedKey: Data, for binding: DeviceEnvelopeBinding, context: LAContext) throws
        -> SymmetricKey {
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.deviceRequired }
        let key = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: protectedKey, authenticationContext: context)
        return Self.wrappingKey(try key.decapsulate(encapsulation), binding: binding)
    }
}
