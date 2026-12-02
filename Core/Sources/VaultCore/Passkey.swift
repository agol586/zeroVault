import Foundation
import CryptoKit

/// ES256 with none attestation, no identifying authenticator and a counter of zero for multi-device keys.
public struct VaultPasskey: Codable, Equatable, Sendable {
    public let rp: String
    public let credentialID: Data
    public let userHandle: Data
    let privateScalar: Data

    public init(rp: String, userHandle: Data) throws {
        self.rp = try CredentialDomain.normalize(rp)
        guard !userHandle.isEmpty, userHandle.count <= 64 else { throw VaultError.invalid }
        self.userHandle = userHandle
        credentialID = try Cipher.random(32)
        privateScalar = P256.Signing.PrivateKey().rawRepresentation
    }
    public init(entry: Entry) throws {
        guard entry.kind == .passkey, let data = Data(base64Encoded: entry.secret) else { throw VaultError.invalid }
        self = try JSONDecoder().decode(Self.self, from: data)
        guard rp == entry.service, credentialID.count == 32, !userHandle.isEmpty, userHandle.count <= 64 else { throw VaultError.invalid }
    }
    func entry(user: String) throws -> Entry {
        var entry = try Entry(kind: .passkey, title: rp, username: user, secret: JSONEncoder().encode(self).base64EncodedString())
        entry.service = rp
        return entry
    }
    private func authData(attested: Bool) -> Data {
        // User present and verified; backup eligible. Backup state remains unset until verified on a second device.
        Data(SHA256.hash(data: Data(rp.utf8))) + Data([attested ? 0x4d : 0x0d, 0, 0, 0, 0])
    }
    public func attestation() throws -> Data {
        let point = try P256.Signing.PrivateKey(rawRepresentation: privateScalar).publicKey.x963Representation
        let cose = Data([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]) + point[1..<33] + Data([0x22, 0x58, 32]) + point[33..<65]
        let auth = authData(attested: true) + Data(repeating: 0, count: 16) + Data([0,32]) + credentialID + cose
        // CBOR map {fmt: "none", attStmt: {}, authData: bytes}.
        var object = Data([0xa3, 0x63])
        object.append(contentsOf: "fmt".utf8)
        object.append(0x64)
        object.append(contentsOf: "none".utf8)
        object.append(0x67)
        object.append(contentsOf: "attStmt".utf8)
        object.append(contentsOf: [0xa0, 0x68])
        object.append(contentsOf: "authData".utf8)
        object.append(contentsOf: [0x58, UInt8(auth.count)])
        object.append(auth)
        return object
    }
    public func assertion(rp: String, clientDataHash: Data) throws -> (authData: Data, signature: Data) {
        guard try CredentialDomain.normalize(rp) == self.rp, clientDataHash.count == 32 else { throw VaultError.authentication }
        let auth = authData(attested: false)
        let signature = try P256.Signing.PrivateKey(rawRepresentation: privateScalar).signature(for: auth + clientDataHash)
        return (auth, signature.derRepresentation)
    }
}
