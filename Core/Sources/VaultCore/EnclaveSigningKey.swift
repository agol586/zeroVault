import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// The representation is sealed by this device's Secure Enclave. It contains no exportable scalar.
struct EnclaveSigningKey: Codable, Equatable, Sendable {
    let sealed: Data
    let publicPoint: Data

    static var available: Bool { DeviceEnvelope.available }

    init(context: LAContext) throws {
        guard Self.available else { throw VaultError.deviceRequired }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], nil)
        else { throw VaultError.authentication }
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access,
                                                           authenticationContext: context)
        sealed = key.dataRepresentation
        publicPoint = key.publicKey.x963Representation
    }

    private func key(context: LAContext) throws -> SecureEnclave.P256.Signing.PrivateKey {
        guard SecureEnclave.isAvailable else { throw VaultError.deviceRequired }
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sealed, authenticationContext: context)
        guard key.publicKey.x963Representation == publicPoint else { throw VaultError.authentication }
        return key
    }

    var isAvailableOnThisDevice: Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        return (try? key(context: context)) != nil
    }

    func sign(_ message: Data, context: LAContext) throws -> P256.Signing.ECDSASignature {
        try key(context: context).signature(for: message)
    }
}
