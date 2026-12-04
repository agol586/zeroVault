import Foundation
import CryptoKit
import LocalAuthentication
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

private func sshPublicLine(algorithm: String, blob: Data, comment: String?) -> String {
    let line = algorithm + " " + blob.base64EncodedString()
    guard let comment = SSHIdentity.normalizedComment(comment), !comment.isEmpty else { return line }
    return line + " " + comment
}

public enum SSHAlgorithm: String, CaseIterable { case ed25519 = "Ed25519", ecdsa = "ECDSA P-256", rsa = "RSA 3072" }

public struct SSHIdentity {
    private enum Key {
        case ed(Curve25519.Signing.PrivateKey), ec(P256.Signing.PrivateKey), rsa(SecKey), enclave(EnclaveSigningKey)
    }
    private let key: Key
    public let publicBlob: Data
    public let algorithm: String
    public let importedComment: String?
    public var authorizedKey: String { authorizedKey(comment: importedComment) }
    public func authorizedKey(comment: String?) -> String {
        sshPublicLine(algorithm: algorithm, blob: publicBlob, comment: comment)
    }
    public static func normalizedComment(_ value: String?) -> String? {
        guard let value else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.contains(where: \.isNewline),
              trimmed.unicodeScalars.allSatisfy({ $0 == "\t" || !CharacterSet.controlCharacters.contains($0) }) else { return nil }
        return trimmed
    }
    public var fingerprint: String { "SHA256:" + Data(SHA256.hash(data: publicBlob)).base64EncodedString().replacingOccurrences(of: "=", with: "") }

    static let enclavePrefix = "sep-p256:"
    public var isDeviceBound: Bool {
        if case .enclave = key { return true }
        return false
    }
    public var enclaveSigningPolicy: SSHSigningPolicy? {
        if case .enclave(let reference) = key { return reference.signingPolicy }
        return nil
    }
    public var isAvailableOnThisDevice: Bool {
        if case .enclave(let reference) = key { return reference.isAvailableOnThisDevice }
        return true
    }

    static func generateEnclave(context: LAContext, policy: SSHSigningPolicy) throws -> String {
        let reference = try EnclaveSigningKey(context: context, policy: policy)
        return enclavePrefix + (try JSONEncoder().encode(reference)).base64EncodedString()
    }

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

    func exportPrivateKey(source: String, comment: String?) throws -> String {
        guard !isDeviceBound else { throw AssetError.key }
        let source = source.trimmingCharacters(in: .whitespacesAndNewlines)
        if source.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") {
            return source.split(whereSeparator: \.isNewline).joined(separator: "\n") + "\n"
        }
        guard case .ed(let key) = key else { return source + "\n" }

        let check = try Cipher.random(4)
        let publicKey = key.publicKey.rawRepresentation
        var fields = check + check + SSHWire.text(algorithm) + SSHWire.field(publicKey)
        fields += SSHWire.field(key.rawRepresentation + publicKey)
        fields += SSHWire.text(Self.normalizedComment(comment) ?? "")
        let padding = (8 - fields.count % 8) % 8
        fields += Data((0..<padding).map { UInt8($0 + 1) })
        defer { fields.resetBytes(in: fields.startIndex..<fields.endIndex) }

        var payload = Data("openssh-key-v1\0".utf8) + SSHWire.text("none") + SSHWire.text("none")
        payload += SSHWire.field(Data()) + SSHWire.word(1) + SSHWire.field(publicBlob) + SSHWire.field(fields)
        defer { payload.resetBytes(in: payload.startIndex..<payload.endIndex) }
        let encoded = payload.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + encoded + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    public init(_ source: String) throws {
        let value = source.trimmingCharacters(in: .whitespacesAndNewlines)
        var comment: String?
        if value.hasPrefix(Self.enclavePrefix) {
            guard let data = Data(base64Encoded: String(value.dropFirst(Self.enclavePrefix.count))) else { throw AssetError.key }
            key = try .enclave(JSONDecoder().decode(EnclaveSigningKey.self, from: data))
        } else if value.hasPrefix("ed25519:"), let seed = Data(base64Encoded: String(value.dropFirst(8))) {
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
            comment = Self.normalizedComment(try String(data: inner.field(), encoding: .utf8))
            let padding = try inner.take(inner.data.count-inner.offset)
            guard padding.count <= 8, padding.enumerated().allSatisfy({ $0.element == UInt8($0.offset+1) }) else { throw AssetError.key }
            let actual = try Self.publicPart(key)
            guard advertised == actual.1 else { throw AssetError.key }
        } else if value.hasPrefix("-----BEGIN RSA PRIVATE KEY-----") {
            let der = try Self.pem(value, name: "RSA PRIVATE KEY")
            key = try Self.rsa(der)
        } else if value.hasPrefix("-----BEGIN PRIVATE KEY-----") {
            key = try Self.pkcs8(value)
        } else { key = try .ec(P256.Signing.PrivateKey(pemRepresentation: value)) }
        (algorithm, publicBlob) = try Self.publicPart(key)
        importedComment = comment
    }
    private static func rsa(_ der: Data) throws -> Key {
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, nil) else { throw AssetError.key }
        return .rsa(key)
    }
    private static func pkcs8(_ pem: String) throws -> Key {
        // CryptoKit handles the named curve, scalar and public point checks for P-256.
        if let curve = try? P256.Signing.PrivateKey(pemRepresentation: pem) { return .ec(curve) }
        var outer = try SSHReader(data: Self.pem(pem, name: "PRIVATE KEY"))
        var info = try SSHReader(data: derValue(&outer, tag: 0x30))
        guard outer.offset == outer.data.count, try derValue(&info, tag: 2) == Data([0]) else { throw AssetError.key }
        var algorithm = try SSHReader(data: derValue(&info, tag: 0x30))
        let oid = try derValue(&algorithm, tag: 6)
        let bytes = try derValue(&info, tag: 4)
        guard info.offset == info.data.count else { throw AssetError.key }
        switch Array(oid) {
        case [0x2a,0x86,0x48,0x86,0xf7,0x0d,1,1,1]:
            if algorithm.offset < algorithm.data.count {
                guard try derValue(&algorithm, tag: 5).isEmpty else { throw AssetError.key }
            }
            guard algorithm.offset == algorithm.data.count else { throw AssetError.key }
            return try rsa(bytes)
        case [0x2b,0x65,0x70]:
            var scalar = SSHReader(data: bytes)
            let seed = try derValue(&scalar, tag: 4)
            guard algorithm.offset == algorithm.data.count, scalar.offset == bytes.count else { throw AssetError.key }
            return try .ed(Curve25519.Signing.PrivateKey(rawRepresentation: seed))
        default: throw AssetError.key
        }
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
            return ecdsaPublicPart(k.publicKey.x963Representation)
        case .enclave(let reference):
            let publicKey = try P256.Signing.PublicKey(x963Representation: reference.publicPoint)
            return ecdsaPublicPart(publicKey.x963Representation)
        case .rsa(let k):
            guard let pub = SecKeyCopyPublicKey(k), let der = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { throw AssetError.key }
            var r = SSHReader(data: der)
            var integers = try SSHReader(data: derValue(&r, tag: 0x30))
            let modulus = try derValue(&integers, tag: 2), exponent = try derValue(&integers, tag: 2)
            return ("ssh-rsa", SSHWire.text("ssh-rsa") + SSHWire.field(exponent) + SSHWire.field(modulus))
        }
    }
    private static func ecdsaPublicPart(_ point: Data) -> (String, Data) {
        let name = "ecdsa-sha2-nistp256"
        return (name, SSHWire.text(name) + SSHWire.text("nistp256") + SSHWire.field(point))
    }
    private static func ecdsaSignature(_ raw: Data) -> Data {
        SSHWire.field(SSHWire.positive(raw.prefix(32))) + SSHWire.field(SSHWire.positive(raw.suffix(32)))
    }

    static func enclaveSignature(secret: String, message: Data, flags: UInt32, context: LAContext) throws -> Data {
        let identity = try Self(secret)
        guard flags == 0, case .enclave(let reference) = identity.key else { throw AssetError.key }
        let signature = try reference.sign(message, context: context)
        return SSHWire.text(identity.algorithm) + SSHWire.field(ecdsaSignature(signature.rawRepresentation))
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
            signature = Self.ecdsaSignature(raw)
        case .enclave: throw VaultError.authentication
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

public struct SSHPublicIdentity {
    public let algorithm: String
    public let blob: Data
    public let keyBlob: Data
    public let isCertificate: Bool
    public let comment: String?
    public var authorizedKey: String { sshPublicLine(algorithm: algorithm, blob: blob, comment: comment) }
    // ssh-keygen fingerprints the underlying key for both public keys and certificates.
    public var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: keyBlob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    public init(_ line: String) throws {
        guard line.utf8.count <= 256 * 1024 else { throw AssetError.key }
        let clean = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.contains(where: \.isNewline) else { throw AssetError.key }
        let fields = clean.split(maxSplits: 2, whereSeparator: \.isWhitespace)
        guard fields.count >= 2, let data = Data(base64Encoded: String(fields[1])) else { throw AssetError.key }
        algorithm = String(fields[0])
        blob = data
        comment = fields.count == 3 ? SSHIdentity.normalizedComment(String(fields[2])) : nil
        var r = SSHReader(data: data)
        guard try r.string() == algorithm else { throw AssetError.key }
        let suffix = "-cert-v01@openssh.com"
        isCertificate = algorithm.hasSuffix(suffix)
        let base = isCertificate ? String(algorithm.dropLast(suffix.count)) : algorithm
        if isCertificate { _ = try r.field() }
        let start = r.offset
        switch base {
        case "ssh-ed25519":
            _ = try Curve25519.Signing.PublicKey(rawRepresentation: r.field())
        case "ecdsa-sha2-nistp256":
            guard try r.string() == "nistp256" else { throw AssetError.key }
            _ = try P256.Signing.PublicKey(x963Representation: r.field())
        case "ssh-rsa":
            for _ in 0..<2 {
                let number = try r.field()
                guard !number.isEmpty, number == SSHWire.positive(number), number.contains(where: { $0 != 0 }) else { throw AssetError.key }
            }
        default: throw AssetError.key
        }
        keyBlob = SSHWire.text(base) + data[start..<r.offset]
        if isCertificate {
            _ = try r.take(8)
            guard try r.word() == 1 else { throw AssetError.key }
            _ = try r.field(); _ = try r.field(); _ = try r.take(16)
            // Critical options, extensions and the reserved field precede the signing key.
            for _ in 0..<3 { _ = try r.field() }
            var ca = try SSHReader(data: r.field())
            guard try !ca.string().isEmpty, ca.offset < ca.data.count else { throw AssetError.key }
            var signature = try SSHReader(data: r.field())
            guard try !signature.string().isEmpty, try !signature.field().isEmpty,
                  signature.offset == signature.data.count else { throw AssetError.key }
        }
        guard r.offset == data.count else { throw AssetError.key }
    }
}

extension SSHIdentity {
    /// Checks the certificate's subject key. Trust in the signing CA is evaluated by the SSH server.
    public func certificateBlob(_ line: String?) throws -> Data? {
        guard let line, !line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        let cert = try SSHPublicIdentity(line)
        guard cert.isCertificate, cert.keyBlob == publicBlob else { throw AssetError.key }
        return cert.blob
    }
}
