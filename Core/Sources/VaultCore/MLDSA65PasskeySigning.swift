import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct MLDSA65PasskeySigning: PasskeySigning {
    func isAvailableForRegistration(hardwareBound: Bool) -> Bool {
        guard #available(macOS 26, iOS 26, *) else { return false }
        return !hardwareBound || SSHSigningPolicy.biometrics.isAvailable
    }

    // Opening the sealed reference also checks device binding for non-interactive availability queries.
    var openEnclave: (EnclaveSigningKey, LAContext) throws -> (Data) throws -> Data = { reference, context in
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.unsupportedAlgorithm }
        let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: reference.sealed, authenticationContext: context)
        guard key.publicKey.rawRepresentation == reference.publicPoint else { throw VaultError.authentication }
        return { try key.signature(for: $0) }
    }

    func isAvailableOnThisDevice(_ key: PasskeyKey) -> Bool {
        guard #available(macOS 26, iOS 26, *) else { return false }
        guard case .enclave(let reference) = key else { return true }
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        return (try? openEnclave(reference, context)) != nil
    }

    func generate(hardware: (context: LAContext, deviceName: String)?) throws -> PasskeyKey {
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.unsupportedAlgorithm }
        guard let hardware else { return try .software(MLDSA65.PrivateKey().seedRepresentation) }
        guard isAvailableForRegistration(hardwareBound: true) else { throw VaultError.deviceRequired }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], nil)
        else { throw VaultError.authentication }
        let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access, authenticationContext: hardware.context)
        return .enclave(EnclaveSigningKey(sealed: key.dataRepresentation, publicPoint: key.publicKey.rawRepresentation,
                                          deviceName: hardware.deviceName))
    }

    func validate(_ key: PasskeyKey) throws {
        switch key {
        case .software(let seed): guard seed.count == 32 else { throw VaultError.invalid }
        case .enclave(let reference):
            guard !reference.sealed.isEmpty, reference.publicPoint.count == 1952 else { throw VaultError.invalid }
        }
    }

    func credentialPublicKey(for key: PasskeyKey) throws -> Data {
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.unsupportedAlgorithm }
        let publicKey: MLDSA65.PublicKey
        switch key {
        case .software(let seed): publicKey = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey
        case .enclave(let reference): publicKey = try MLDSA65.PublicKey(rawRepresentation: reference.publicPoint)
        }
        // RFC 9964 AKP: kty=7, alg=-49, pub=-1.
        return Data([0xa3, 1, 7, 3, 0x38, 0x30, 0x20]) + PasskeyCBOR.byteString(publicKey.rawRepresentation)
    }

    func sign(_ message: Data, with key: PasskeyKey, context: LAContext?) throws -> Data {
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.unsupportedAlgorithm }
        switch key {
        case .software(let seed): return try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).signature(for: message)
        case .enclave(let reference):
            guard let context else { throw VaultError.authentication }
            return try openEnclave(reference, context)(message)
        }
    }
}
