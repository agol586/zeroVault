import CMLDSA44
import CryptoKit
import Foundation
import LocalAuthentication

struct SSHCompositeKey: SSHKeyFormat, SSHSigningKey {
    static let wireName = "ssh-mldsa44-ed25519"
    static let storagePrefix = wireName + ":"
    private static let label = Array("COMPSIG-MLDSA44-Ed25519-SHA512".utf8)
    private let seeds: Data
    private let publicBytes: Data
    private let ed: Curve25519.Signing.PrivateKey
    var algorithm: SSHAlgorithm { .mldsa44Ed25519 }

    init(seeds: Data) throws {
        guard seeds.count == 64 else { throw AssetError.key }
        self.seeds = seeds
        ed = try Curve25519.Signing.PrivateKey(rawRepresentation: seeds.suffix(32))
        var bytes = [UInt8](repeating: 0, count: 1312)
        seeds.withUnsafeBytes { zv_mldsa44_public($0.bindMemory(to: UInt8.self).baseAddress, &bytes) }
        publicBytes = Data(bytes) + ed.publicKey.rawRepresentation
    }

    static func generate() throws -> String {
        try storagePrefix + Cipher.random(64).base64EncodedString()
    }

    static func readOpenSSHPrivateKey(_ reader: inout SSHReader) throws -> any SSHSigningKey {
        let advertised = try reader.field()
        let key = try Self(seeds: reader.field())
        guard key.publicBytes == advertised else { throw AssetError.key }
        return key
    }

    static func validatePublicFields(_ reader: inout SSHReader) throws {
        guard try reader.field().count == 1344 else { throw AssetError.key }
    }

    func publicFields() -> Data { SSHWire.field(publicBytes) }
    var openSSHPrivateFields: Data? { publicFields() + SSHWire.field(seeds) }

    func sign(_ message: Data, flags: UInt32, context: LAContext?) throws -> SSHSignature {
        guard flags == 0 else { throw AssetError.key }
        // OpenSSH uses an empty composite context and passes the algorithm label to ML-DSA.
        let input = Array("CompositeAlgorithmSignatures2025".utf8) + Self.label + [0] + SHA512.hash(data: message)
        var signature = [UInt8](repeating: 0, count: 2420)
        let ok = seeds.withUnsafeBytes {
            zv_mldsa44_sign($0.bindMemory(to: UInt8.self).baseAddress, input, input.count, Self.label, Self.label.count, &signature)
        }
        guard ok == 1 else { throw AssetError.key }
        return try SSHSignature(algorithm: Self.wireName, payload: Data(signature) + ed.signature(for: input))
    }
}
