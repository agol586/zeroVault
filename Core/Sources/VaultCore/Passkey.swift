import Foundation
import CryptoKit
import LocalAuthentication

/// Vault-managed passkeys with none attestation and no signature counter.
public struct VaultPasskey: Codable, Equatable, Sendable {
    public let rp: String
    public let credentialID: Data
    public let userHandle: Data
    let privateScalar: Data?
    private let enclave: EnclaveSigningKey?
    public let algorithmIdentifier: Int
    public var algorithm: PasskeyAlgorithm? { PasskeyAlgorithm(rawValue: algorithmIdentifier) }
    public var isDeviceBound: Bool { enclave != nil }
    var boundDeviceName: String? { enclave?.boundDeviceName }
    public var isAvailableOnThisDevice: Bool {
        guard let algorithm, let key = try? key() else { return false }
        return algorithm.signing.isAvailableOnThisDevice(key)
    }

    private enum CodingKeys: String, CodingKey {
        case rp, credentialID, userHandle, privateScalar, enclave
        case algorithmIdentifier = "algorithm"
    }

    public init(rp: String, userHandle: Data, algorithm: PasskeyAlgorithm = .es256) throws {
        try self.init(rp: rp, userHandle: userHandle, algorithm: algorithm, hardware: nil)
    }

    init(rp: String, userHandle: Data, algorithm: PasskeyAlgorithm = .es256, hardware: (context: LAContext, deviceName: String)?) throws {
        self.rp = try CredentialDomain.normalize(rp)
        guard !userHandle.isEmpty, userHandle.count <= 64 else { throw VaultError.invalid }
        self.userHandle = userHandle
        credentialID = try Cipher.random(32)
        algorithmIdentifier = algorithm.rawValue
        switch try algorithm.signing.generate(hardware: hardware) {
        case .software(let scalar):
            privateScalar = scalar
            enclave = nil
        case .enclave(let reference):
            privateScalar = nil
            enclave = reference
        }
    }
    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        rp = try fields.decode(String.self, forKey: .rp)
        credentialID = try fields.decode(Data.self, forKey: .credentialID)
        userHandle = try fields.decode(Data.self, forKey: .userHandle)
        privateScalar = try fields.decodeIfPresent(Data.self, forKey: .privateScalar)
        enclave = try fields.decodeIfPresent(EnclaveSigningKey.self, forKey: .enclave)
        // Read the original ES256 shape as V1 while preserving newer COSE identifiers.
        algorithmIdentifier = try fields.contains(.algorithmIdentifier)
            ? fields.decode(Int.self, forKey: .algorithmIdentifier) : PasskeyAlgorithm.es256.rawValue
    }

    public init(entry: Entry) throws {
        guard entry.kind == .passkey, let data = Data(base64Encoded: entry.secret) else { throw VaultError.invalid }
        self = try JSONDecoder().decode(Self.self, from: data)
        guard rp == entry.service, credentialID.count == 32, !userHandle.isEmpty, userHandle.count <= 64
        else { throw VaultError.invalid }
        let material = try key()
        try algorithm?.signing.validate(material)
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
        guard let algorithm else { throw VaultError.unsupportedAlgorithm }
        let cose = try algorithm.signing.credentialPublicKey(for: key())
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
        object.append(PasskeyCBOR.byteString(auth))
        return object
    }
    private func key() throws -> PasskeyKey {
        switch (privateScalar, enclave) {
        case (let scalar?, nil): return .software(scalar)
        case (nil, let reference?): return .enclave(reference)
        default: throw VaultError.invalid
        }
    }

    public func assertion(rp: String, clientDataHash: Data) throws -> (authData: Data, signature: Data) {
        try assertion(rp: rp, clientDataHash: clientDataHash, context: nil)
    }

    func assertion(rp: String, clientDataHash: Data, context: LAContext?,
                   using backend: (any PasskeySigning)? = nil) throws -> (authData: Data, signature: Data) {
        guard try CredentialDomain.normalize(rp) == self.rp, clientDataHash.count == 32 else { throw VaultError.authentication }
        guard let algorithm else { throw VaultError.unsupportedAlgorithm }
        let auth = authData(attested: false)
        let signer = backend ?? algorithm.signing
        let signature = try signer.sign(auth + clientDataHash, with: key(), context: context)
        return (auth, signature)
    }
}
