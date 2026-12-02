import Foundation
import CryptoKit
import Security

struct SSHReader {
    let data: Data
    var offset = 0
    mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, count <= data.count - offset else { throw AssetError.key }
        defer { offset += count }
        return data.subdata(in: offset..<offset+count)
    }
    mutating func word() throws -> UInt32 { try take(4).reduce(0) { $0 << 8 | UInt32($1) } }
    mutating func field() throws -> Data { try take(Int(word())) }
    mutating func string() throws -> String {
        guard let s = try String(data: field(), encoding: .utf8) else { throw AssetError.key }
        return s
    }
}
enum SSHWire {
    static func word(_ n: Int) -> Data { var i = UInt32(n).bigEndian; return withUnsafeBytes(of: &i) { Data($0) } }
    static func field(_ bytes: Data) -> Data { word(bytes.count) + bytes }
    static func text(_ s: String) -> Data { field(Data(s.utf8)) }
    static func positive(_ data: Data) -> Data {
        let raw = data.drop { $0 == 0 }
        return (raw.first ?? 0) >= 128 ? Data([0]) + raw : Data(raw)
    }
}

public enum SSHAlgorithm: String, CaseIterable { case ed25519 = "Ed25519", ecdsa = "ECDSA P-256", rsa = "RSA 3072" }

public struct SSHIdentity {
    private enum Key {
        case ed(Curve25519.Signing.PrivateKey), ec(P256.Signing.PrivateKey), rsa(SecKey)
    }
    private let key: Key
    public let publicBlob: Data
    public let algorithm: String
    public var authorizedKey: String { algorithm + " " + publicBlob.base64EncodedString() }
    public var fingerprint: String { "SHA256:" + Data(SHA256.hash(data: publicBlob)).base64EncodedString().replacingOccurrences(of: "=", with: "") }

    public static func generate(_ algorithm: SSHAlgorithm) throws -> String {
        switch algorithm {
        case .ed25519: return "ed25519:" + Curve25519.Signing.PrivateKey().rawRepresentation.base64EncodedString()
        case .ecdsa: return P256.Signing.PrivateKey().pemRepresentation
        case .rsa:
            let options: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 3072]
            guard let key = SecKeyCreateRandomKey(options as CFDictionary, nil), let bytes = SecKeyCopyExternalRepresentation(key, nil) as Data?
            else { throw AssetError.key }
            return "-----BEGIN RSA PRIVATE KEY-----\n" + bytes.base64EncodedString(options: .lineLength64Characters) + "\n-----END RSA PRIVATE KEY-----"
        }
    }
    public init(_ source: String) throws {
        let value = source.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.hasPrefix("ed25519:"), let seed = Data(base64Encoded: String(value.dropFirst(8))) {
            key = try .ed(Curve25519.Signing.PrivateKey(rawRepresentation: seed))
        } else if value.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") {
            let binary = try Self.pem(value, name: "OPENSSH PRIVATE KEY")
            var reader = SSHReader(data: binary)
            guard try reader.take(15) == Data("openssh-key-v1\0".utf8), try reader.string() == "none",
                  try reader.string() == "none", try reader.field().isEmpty, try reader.word() == 1 else { throw AssetError.key }
            let advertised = try reader.field()
            var inner = try SSHReader(data: reader.field())
            guard reader.offset == reader.data.count, try inner.word() == inner.word() else { throw AssetError.key }
            switch try inner.string() {
            case "ssh-ed25519":
                let pub = try inner.field(), secret = try inner.field()
                guard secret.count == 64, secret.suffix(32) == pub else { throw AssetError.key }
                let k = try Curve25519.Signing.PrivateKey(rawRepresentation: secret.prefix(32))
                guard k.publicKey.rawRepresentation == pub else { throw AssetError.key }
                key = .ed(k)
            case "ecdsa-sha2-nistp256":
                guard try inner.string() == "nistp256" else { throw AssetError.key }
                let pub = try inner.field(), scalar = try inner.field().drop { $0 == 0 }
                guard scalar.count <= 32 else { throw AssetError.key }
                let k = try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 0, count: 32-scalar.count) + scalar)
                guard k.publicKey.x963Representation == pub else { throw AssetError.key }
                key = .ec(k)
            default: throw AssetError.key
            }
            _ = try inner.field()
            let padding = try inner.take(inner.data.count-inner.offset)
            guard padding.count <= 8, padding.enumerated().allSatisfy({ $0.element == UInt8($0.offset+1) }) else { throw AssetError.key }
            let actual = try Self.publicPart(key)
            guard advertised == actual.1 else { throw AssetError.key }
        } else if value.hasPrefix("-----BEGIN RSA PRIVATE KEY-----") {
            let der = try Self.pem(value, name: "RSA PRIVATE KEY")
            let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
            guard let k = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil) else { throw AssetError.key }
            key = .rsa(k)
        } else { key = try .ec(P256.Signing.PrivateKey(pemRepresentation: value)) }
        (algorithm, publicBlob) = try Self.publicPart(key)
    }
    private static func pem(_ source: String, name: String) throws -> Data {
        let lines = source.split(whereSeparator: \.isNewline)
        guard lines.first == "-----BEGIN " + name + "-----", lines.last == "-----END " + name + "-----",
              let data = Data(base64Encoded: lines.dropFirst().dropLast().joined()) else { throw AssetError.key }
        return data
    }
    private static func derValue(_ r: inout SSHReader, tag: UInt8) throws -> Data {
        guard try r.take(1).first == tag else { throw AssetError.key }
        let first = Int(try r.take(1)[0])
        if first < 128 { return try r.take(first) }
        let count = first - 128
        guard (1...4).contains(count) else { throw AssetError.key }
        return try r.take(r.take(count).reduce(0) { $0 << 8 | Int($1) })
    }
    private static func publicPart(_ key: Key) throws -> (String, Data) {
        switch key {
        case .ed(let k):
            return ("ssh-ed25519", SSHWire.text("ssh-ed25519") + SSHWire.field(k.publicKey.rawRepresentation))
        case .ec(let k):
            let name = "ecdsa-sha2-nistp256"
            return (name, SSHWire.text(name) + SSHWire.text("nistp256") + SSHWire.field(k.publicKey.x963Representation))
        case .rsa(let k):
            guard let pub = SecKeyCopyPublicKey(k), let der = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { throw AssetError.key }
            var r = SSHReader(data: der)
            var integers = try SSHReader(data: derValue(&r, tag: 0x30))
            let modulus = try derValue(&integers, tag: 2), exponent = try derValue(&integers, tag: 2)
            return ("ssh-rsa", SSHWire.text("ssh-rsa") + SSHWire.field(exponent) + SSHWire.field(modulus))
        }
    }
    public func signature(for message: Data, flags: UInt32) throws -> Data {
        let type: String, signature: Data
        switch key {
        case .ed(let k):
            guard flags == 0 else { throw AssetError.key }
            type = algorithm; signature = try k.signature(for: message)
        case .ec(let k):
            guard flags == 0 else { throw AssetError.key }
            let raw = try k.signature(for: message).rawRepresentation
            type = algorithm
            signature = SSHWire.field(SSHWire.positive(raw.prefix(32))) + SSHWire.field(SSHWire.positive(raw.suffix(32)))
        case .rsa(let k):
            guard flags == 2 || flags == 4 else { throw AssetError.key }
            let alg: SecKeyAlgorithm = flags == 4 ? .rsaSignatureMessagePKCS1v15SHA512 : .rsaSignatureMessagePKCS1v15SHA256
            guard let result = SecKeyCreateSignature(k, alg, message as CFData, nil) as Data? else { throw AssetError.key }
            type = flags == 4 ? "rsa-sha2-512" : "rsa-sha2-256"
            signature = result
        }
        return SSHWire.text(type) + SSHWire.field(signature)
    }
}

extension SSHIdentity {
    /// Verifies the certificate is structurally a user certificate for this private key. The SSH server validates the CA.
    public func certificateBlob(_ line: String?) throws -> Data? {
        guard let line, !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        let fields = line.split(whereSeparator: \.isWhitespace)
        let type = algorithm + "-cert-v01@openssh.com"
        guard fields.count >= 2, fields[0] == type, let blob = Data(base64Encoded: String(fields[1])) else { throw AssetError.key }
        var r = SSHReader(data: blob)
        guard try r.string() == type else { throw AssetError.key }
        _ = try r.field()
        var underlying = SSHWire.text(algorithm)
        let count = algorithm == "ssh-ed25519" ? 1 : 2
        for _ in 0..<count { underlying += try SSHWire.field(r.field()) }
        guard underlying == publicBlob else { throw AssetError.key }
        _ = try r.take(8)
        guard try r.word() == 1 else { throw AssetError.key }
        _ = try r.field(); _ = try r.field(); _ = try r.take(16)
        for _ in 0..<5 { _ = try r.field() }
        guard r.offset == blob.count else { throw AssetError.key }
        return blob
    }
}
