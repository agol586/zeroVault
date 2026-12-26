#if os(macOS)
import CryptoKit
import LocalAuthentication
import XCTest
@testable import VaultCore

/// Opt-in hardware probe. All mock material is ephemeral and independent of user vaults.
final class LAContextProbeTests: XCTestCase {
    func testDeviceOwnerPresence() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["ZV_RUN_LACONTEXT_PROBE"] == "1",
                          "Set ZV_RUN_LACONTEXT_PROBE=1 for interactive Mac authentication")
        let box = Box(id: UUID(), name: "Mock SSH probe")
        let material = SymmetricKey(size: .bits256)
        let context = LAContext()
        defer { context.invalidate() }
        let accepted = try await context.evaluatePolicy(.deviceOwnerAuthentication,
            localizedReason: "ZeroVault SSH 真机测试：仅验证临时测试密钥和设备信封")
        guard accepted else { return XCTFail("Local authentication failed") }
        context.interactionNotAllowed = true
        let envelope = try DeviceEnvelope.make(box: box, keyMaterial: material, context: context,
                                               purpose: .biometricUnlock, algorithm: .p256)
        let key = try EnclaveSigningKey.generate(using: EnclaveP256Primitive.self, context: context,
                                                deviceName: "Mock Mac", policy: .deviceOwner)
        let verifier = try P256.Signing.PublicKey(x963Representation: key.publicPoint)
        func unwrap() throws {
            let recovered = try envelope.unwrap(for: box, context: context, purpose: .biometricUnlock)
            XCTAssertTrue(recovered == material)
        }
        func sign(_ index: Int) throws {
            let message = Data("Mock SSH probe \(index)".utf8)
            let signature = try key.sign(message, using: EnclaveP256Primitive.self, context: context)
            XCTAssertTrue(verifier.isValidSignature(signature, for: message))
        }
        for index in 1...2 { XCTAssertNoThrow(try unwrap(), "unwrap \(index)") }
        for index in 1...2 { XCTAssertNoThrow(try sign(index), "signature \(index)") }
        context.invalidate()
        let start = ContinuousClock.now
        XCTAssertThrowsError(try unwrap())
        let middle = ContinuousClock.now
        XCTAssertThrowsError(try sign(3))
        print("After invalidate: unwrap \(middle - start), sign \(ContinuousClock.now - middle)")
    }
}
#endif
