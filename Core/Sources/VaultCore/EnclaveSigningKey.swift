import CryptoKit
import Foundation
import LocalAuthentication
import Security

public enum SSHSigningPolicy: String, Sendable {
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

/// The representation is sealed by this device's Secure Enclave. It contains no exportable scalar.
struct EnclaveSigningKey: Codable, Equatable, Sendable {
    let sealed: Data
    let publicPoint: Data

    private let allowsDevicePassword: Bool?
    var signingPolicy: SSHSigningPolicy { allowsDevicePassword == true ? .deviceOwner : .biometrics }

    init(context: LAContext, policy: SSHSigningPolicy = .biometrics) throws {
        guard policy.isAvailable else { throw VaultError.deviceRequired }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, policy.access], nil)
        else { throw VaultError.authentication }
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access,
                                                           authenticationContext: context)
        allowsDevicePassword = policy == .deviceOwner ? true : nil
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
