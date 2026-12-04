import Foundation
import CryptoKit
import LocalAuthentication

/// ES256 passkeys with none attestation and no signature counter.
public struct VaultPasskey: Codable, Equatable, Sendable {
    public let rp: String
    public let credentialID: Data
    public let userHandle: Data
    let privateScalar: Data?
    private let enclave: EnclaveSigningKey?
    public var isDeviceBound: Bool { enclave != nil }
    var isAvailableOnThisDevice: Bool { enclave?.isAvailableOnThisDevice ?? true }

    public init(rp: String, userHandle: Data) throws {
        try self.init(rp: rp, userHandle: userHandle, enclave: nil)
    }

    init(rp: String, userHandle: Data, hardwareContext: LAContext) throws {
        try self.init(rp: rp, userHandle: userHandle, enclave: EnclaveSigningKey(context: hardwareContext))
    }

    private init(rp: String, userHandle: Data, enclave: EnclaveSigningKey?) throws {
        self.rp = try CredentialDomain.normalize(rp)
        guard !userHandle.isEmpty, userHandle.count <= 64 else { throw VaultError.invalid }
        self.userHandle = userHandle
        credentialID = try Cipher.random(32)
        self.enclave = enclave
        privateScalar = enclave == nil ? P256.Signing.PrivateKey().rawRepresentation : nil
    }
    public init(entry: Entry) throws {
        guard entry.kind == .passkey, let data = Data(base64Encoded: entry.secret) else { throw VaultError.invalid }
        self = try JSONDecoder().decode(Self.self, from: data)
        guard rp == entry.service, credentialID.count == 32, !userHandle.isEmpty, userHandle.count <= 64,
              enclave == nil ? privateScalar?.count == 32 : privateScalar == nil else { throw VaultError.invalid }
    }
    func entry(user: String) throws -> Entry {
        var entry = try Entry(kind: .passkey, title: rp, username: user, secret: JSONEncoder().encode(self).base64EncodedString())
        entry.service = rp
        return entry
    }
    private func authData(attested: Bool) -> Data {
        // User presence and verification. Only software credentials are backup-eligible.
        let flags: UInt8 = 0x05 | (isDeviceBound ? 0 : 0x08) | (attested ? 0x40 : 0)
        return Data(SHA256.hash(data: Data(rp.utf8))) + Data([flags, 0, 0, 0, 0])
    }
    public func attestation() throws -> Data {
        let point: Data
        if let enclave { point = try P256.Signing.PublicKey(x963Representation: enclave.publicPoint).x963Representation }
        else { point = try softwareKey().publicKey.x963Representation }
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
    private func softwareKey() throws -> P256.Signing.PrivateKey {
        guard let privateScalar else { throw VaultError.authentication }
        return try P256.Signing.PrivateKey(rawRepresentation: privateScalar)
    }

    public func assertion(rp: String, clientDataHash: Data) throws -> (authData: Data, signature: Data) {
        try assertion(rp: rp, clientDataHash: clientDataHash, context: nil)
    }

    func assertion(rp: String, clientDataHash: Data, context: LAContext?) throws -> (authData: Data, signature: Data) {
        guard try CredentialDomain.normalize(rp) == self.rp, clientDataHash.count == 32 else { throw VaultError.authentication }
        let auth = authData(attested: false)
        let message = auth + clientDataHash
        let signature: P256.Signing.ECDSASignature
        if let enclave {
            guard let context else { throw VaultError.authentication }
            signature = try enclave.sign(message, context: context)
        } else {
            signature = try softwareKey().signature(for: message)
        }
        return (auth, signature.derRepresentation)
    }
}
