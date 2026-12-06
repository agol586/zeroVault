import CryptoKit
import LocalAuthentication
import XCTest
@testable import VaultCore

// Substitute the device private key only. Exercise the V1 serialization, HKDF and AEAD used by VaultCore.
@available(macOS 26, iOS 26, *)
struct SoftwareMLKEMDevice: DeviceEnvelopeKeyEstablishment {
    let key: MLKEM768.PrivateKey
    let isAvailable = true

    func encapsulate(for binding: DeviceEnvelopeBinding, accessControl: SecAccessControl, context: LAContext) throws
        -> (protectedKey: Data, encapsulation: Data, wrappingKey: SymmetricKey) {
        let result = try key.publicKey.encapsulate()
        return (key.publicKey.rawRepresentation, result.encapsulated,
                MLKEM768DeviceKeyEstablishment.wrappingKey(result.sharedSecret, binding: binding))
    }

    func decapsulate(_ encapsulation: Data, protectedKey: Data, for binding: DeviceEnvelopeBinding, context: LAContext) throws
        -> SymmetricKey {
        guard protectedKey == key.publicKey.rawRepresentation else { throw VaultError.deviceRequired }
        return try MLKEM768DeviceKeyEstablishment.wrappingKey(key.decapsulate(encapsulation), binding: binding)
    }
}

final class MLKEMEnvelopeTests: XCTestCase {
    func testV1DerivationFixture() throws {
        let id = try XCTUnwrap(UUID(uuidString: "12345678-ABCD-4000-8000-0123456789AB"))
        let binding = DeviceEnvelopeBinding(boxID: id, algorithm: .mlkem768, purpose: .biometricUnlock)
        let shared = SymmetricKey(data: Data(0..<32))
        let derived = MLKEM768DeviceKeyEstablishment.wrappingKey(shared, binding: binding)
        XCTAssertEqual(binding.authenticationDomain, "ZeroVault/device/1/sep-mlkem768/12345678-ABCD-4000-8000-0123456789AB/biometric-unlock")
        XCTAssertEqual(derived.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() },
                       "6765056b20a9904a8025b2a493e17559cc07653138070e510bfbf2b4bccd0bc2")
    }

    func testEncapsulationRoundTripAndAuthenticatedBinding() throws {
        guard #available(macOS 26, iOS 26, *) else { throw XCTSkip("CryptoKit ML-KEM requires OS 26") }
        let device = try SoftwareMLKEMDevice(key: .generate())
        let box = Box(id: UUID(), name: "Synthetic ML-KEM vault")
        let vek = SymmetricKey(size: .bits256)
        let context = LAContext()
        let created = try DeviceEnvelope.make(box: box, keyMaterial: vek, context: context,
                                              purpose: .biometricUnlock, algorithm: .mlkem768, using: device)
        let bytes = try JSONEncoder().encode(created)
        let envelope = try JSONDecoder().decode(DeviceEnvelope.self, from: bytes)
        XCTAssertEqual(envelope.version, 1)
        XCTAssertEqual(envelope.algorithmIdentifier, "sep-mlkem768")
        XCTAssertEqual(envelope.peer.count, 1088)
        XCTAssertEqual(try envelope.unwrap(for: box, context: context, purpose: .biometricUnlock, using: device), vek)

        func open(_ target: Box, algorithm: DeviceEnvelopeAlgorithm = .mlkem768, peer: Data? = nil,
                  wrapped: Data? = nil, purpose: DeviceEnvelopePurpose = .biometricUnlock) throws -> SymmetricKey {
            let modified = DeviceEnvelope(version: 1, boxID: target.id, protectedKey: envelope.protectedKey,
                                          peer: peer ?? envelope.peer, wrapped: wrapped ?? envelope.wrapped, algorithm: algorithm)
            return try modified.unwrap(for: target, context: context, purpose: purpose, using: device)
        }
        var invalidKEM = envelope.peer
        invalidKEM[0] ^= 1
        var invalidTag = envelope.wrapped
        invalidTag[invalidTag.count - 1] ^= 1
        XCTAssertThrowsError(try open(box, peer: invalidKEM)) { XCTAssertEqual($0 as? VaultError, .authentication) }
        XCTAssertThrowsError(try open(box, peer: envelope.peer.dropLast())) { XCTAssertEqual($0 as? VaultError, .invalid) }
        XCTAssertThrowsError(try open(box, wrapped: invalidTag))
        XCTAssertThrowsError(try open(Box(id: UUID(), name: box.name)))
        XCTAssertThrowsError(try open(box, algorithm: .p256))
        for purpose in [DeviceEnvelopePurpose.autoFill, .macUnlock, .sshPrivateKey] {
            XCTAssertThrowsError(try open(box, purpose: purpose)) { XCTAssertEqual($0 as? VaultError, .authentication) }
            let scoped = try DeviceEnvelope.make(box: box, keyMaterial: vek, context: context,
                                                 purpose: purpose, algorithm: .mlkem768, using: device)
            XCTAssertEqual(try scoped.unwrap(for: box, context: context, purpose: purpose, using: device), vek)
            XCTAssertThrowsError(try scoped.unwrap(for: box, context: context, purpose: .biometricUnlock, using: device))
        }
        let otherDevice = try SoftwareMLKEMDevice(key: .generate())
        XCTAssertThrowsError(try envelope.unwrap(for: box, context: context, purpose: .biometricUnlock, using: otherDevice))
    }
}
