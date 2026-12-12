import CryptoKit
import Foundation
import LocalAuthentication

struct MLDSA65PasskeySigning: PasskeySigning {
    var supportsHardwareRegistration: () -> Bool = {
        guard #available(macOS 26, iOS 26, *) else { return false }
        return SSHSigningPolicy.biometrics.isAvailable && EnclaveMLDSA65Primitive.isSupported
    }

    func isAvailableForRegistration(hardwareBound: Bool) -> Bool {
        guard #available(macOS 26, iOS 26, *) else { return false }
        return !hardwareBound || supportsHardwareRegistration()
    }

    // Opening the sealed reference also checks device binding for non-interactive availability queries.
    var openEnclave: (EnclaveSigningKey, LAContext) throws -> (Data) throws -> Data = { reference, context in
        guard #available(macOS 26, iOS 26, *) else { throw VaultError.unsupportedAlgorithm }
        return try reference.open(using: EnclaveMLDSA65Primitive.self, context: context)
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
        return try .enclave(EnclaveSigningKey.generate(using: EnclaveMLDSA65Primitive.self,
                                                       context: hardware.context, deviceName: hardware.deviceName))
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
