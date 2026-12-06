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

/// The representation is sealed by this device's Secure Enclave. It contains no exportable scalar.
struct EnclaveSigningKey: Codable, Equatable, Sendable {
    let sealed: Data
    let publicPoint: Data
    let boundDeviceName: String?

    private let allowsDevicePassword: Bool?
    var signingPolicy: SSHSigningPolicy { allowsDevicePassword == true ? .deviceOwner : .biometrics }

    init(sealed: Data, publicPoint: Data, deviceName: String) {
        self.sealed = sealed
        self.publicPoint = publicPoint
        boundDeviceName = deviceName
        allowsDevicePassword = nil
    }

    init(context: LAContext, deviceName: String, policy: SSHSigningPolicy = .biometrics) throws {
        guard policy.isAvailable else { throw VaultError.deviceRequired }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, policy.access], nil)
        else { throw VaultError.authentication }
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access,
                                                           authenticationContext: context)
        allowsDevicePassword = policy == .deviceOwner ? true : nil
        boundDeviceName = deviceName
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
