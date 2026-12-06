import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum DeviceEnvelopeAlgorithm: String, Codable {
    case p256

    var keyEstablishment: any DeviceEnvelopeKeyEstablishment {
        switch self {
        case .p256: return P256DeviceKeyEstablishment()
        }
    }

    func authenticationDomain(for boxID: UUID) -> String {
        switch self {
        case .p256: return "device/1/" + boxID.uuidString
        }
    }
}

protocol DeviceEnvelopeKeyEstablishment {
    var isAvailable: Bool { get }

    func encapsulate(for boxID: UUID, accessControl: SecAccessControl, context: LAContext) throws
        -> (protectedKey: Data, encapsulation: Data, wrappingKey: SymmetricKey)

    func decapsulate(_ encapsulation: Data, protectedKey: Data, for boxID: UUID, context: LAContext) throws
        -> SymmetricKey
}

private struct P256DeviceKeyEstablishment: DeviceEnvelopeKeyEstablishment {
    var isAvailable: Bool { SecureEnclave.isAvailable }

    func encapsulate(for boxID: UUID, accessControl: SecAccessControl, context: LAContext) throws
        -> (protectedKey: Data, encapsulation: Data, wrappingKey: SymmetricKey) {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl, authenticationContext: context)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try key.sharedSecretFromKeyAgreement(with: ephemeral.publicKey)
        return (key.dataRepresentation, ephemeral.publicKey.x963Representation, wrappingKey(shared, for: boxID))
    }

    func decapsulate(_ encapsulation: Data, protectedKey: Data, for boxID: UUID, context: LAContext) throws
        -> SymmetricKey {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: protectedKey, authenticationContext: context)
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: encapsulation)
        return wrappingKey(try key.sharedSecretFromKeyAgreement(with: peer), for: boxID)
    }

    private func wrappingKey(_ shared: SharedSecret, for boxID: UUID) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(boxID.uuidString.utf8),
                                       sharedInfo: Data("ZeroVault/device/1".utf8), outputByteCount: 32)
    }
}
