import Foundation
import CryptoKit
import LocalAuthentication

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

    mutating func derValue(tag: UInt8) throws -> Data {
        guard try take(1).first == tag else { throw AssetError.key }
        let first = Int(try take(1)[0])
        if first < 128 { return try take(first) }
        let count = first - 128
        guard (1...4).contains(count) else { throw AssetError.key }
        let length = try take(count).reduce(0) { $0 << 8 | Int($1) }
        return try take(length)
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

public struct SSHIdentity {
    private let key: any SSHSigningKey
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

    static let enclavePrefix = SSHEnclaveP256Spec.storagePrefix
    public var isDeviceBound: Bool { key.signingPolicy != nil }
    public var enclaveSigningPolicy: SSHSigningPolicy? { key.signingPolicy }
    var boundDeviceName: String? { key.boundDeviceName }
    public var isAvailableOnThisDevice: Bool { key.isAvailableOnThisDevice }

    static func isDeviceBound(_ secret: String) -> Bool {
        HardwareSSHAlgorithm.format(forSecret: secret) != nil
    }

    static func validatePublicFields(wireName: String, reader: inout SSHReader) throws {
        if let keyAlgorithm = SSHAlgorithm(wireName: wireName) {
            try keyAlgorithm.format.validatePublicFields(&reader)
        } else if let hardware = HardwareSSHAlgorithm.format(wireName: wireName) {
            try hardware.validatePublicFields(&reader)
        } else {
            throw AssetError.key
        }
    }

    public static func generate(_ algorithm: SSHAlgorithm) throws -> String {
        try algorithm.format.generate()
    }

    func exportPrivateKey(source: String, comment: String?) throws -> String {
        guard !isDeviceBound else { throw AssetError.key }
        let source = source.trimmingCharacters(in: .whitespacesAndNewlines)
        if source.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") {
            return source.split(whereSeparator: \.isNewline).joined(separator: "\n") + "\n"
        }
        guard var privateFields = key.openSSHPrivateFields else { return source + "\n" }
        defer { privateFields.resetBytes(in: privateFields.startIndex..<privateFields.endIndex) }

        let check = try Cipher.random(4)
        var fields = check + check + SSHWire.text(algorithm) + privateFields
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
        var advertised: Data?
        if let hardware = HardwareSSHAlgorithm.format(forSecret: value) {
            guard let data = Data(base64Encoded: String(value.dropFirst(hardware.storagePrefix.count))) else { throw AssetError.key }
            key = try hardware.decode(data)
        } else if value.hasPrefix(SSHCompositeKey.storagePrefix),
                  let seeds = Data(base64Encoded: String(value.dropFirst(SSHCompositeKey.storagePrefix.count))) {
            key = try SSHCompositeKey(seeds: seeds)
        } else if value.hasPrefix(SSHEd25519Key.storagePrefix),
                  let seed = Data(base64Encoded: String(value.dropFirst(SSHEd25519Key.storagePrefix.count))) {
            key = try SSHEd25519Key(key: Curve25519.Signing.PrivateKey(rawRepresentation: seed))
        } else if value.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") {
            let binary = try Self.pem(value, name: "OPENSSH PRIVATE KEY")
            var reader = SSHReader(data: binary)
            guard try reader.take(15) == Data("openssh-key-v1\0".utf8), try reader.string() == "none",
                  try reader.string() == "none", try reader.field().isEmpty, try reader.word() == 1 else { throw AssetError.key }
            advertised = try reader.field()
            var inner = try SSHReader(data: reader.field())
            guard reader.offset == reader.data.count, try inner.word() == inner.word(),
                  let algorithm = try SSHAlgorithm(wireName: inner.string()) else { throw AssetError.key }
            key = try algorithm.format.readOpenSSHPrivateKey(&inner)
            comment = Self.normalizedComment(try String(data: inner.field(), encoding: .utf8))
            let padding = try inner.take(inner.data.count-inner.offset)
            guard padding.count <= 8, padding.enumerated().allSatisfy({ $0.element == UInt8($0.offset+1) }) else { throw AssetError.key }
        } else if value.hasPrefix("-----BEGIN RSA PRIVATE KEY-----") {
            key = try SSHRSAKey(der: Self.pem(value, name: "RSA PRIVATE KEY"))
        } else if value.hasPrefix("-----BEGIN PRIVATE KEY-----") {
            key = try Self.pkcs8(value)
        } else {
            key = try SSHECDSAKey(key: P256.Signing.PrivateKey(pemRepresentation: value))
        }
        algorithm = key.wireName
        publicBlob = try key.publicBlob()
        if let advertised, advertised != publicBlob { throw AssetError.key }
        importedComment = comment
    }

    private static func pkcs8(_ pem: String) throws -> any SSHSigningKey {
        // CryptoKit handles the named curve, scalar and public point checks for P-256.
        if let curve = try? P256.Signing.PrivateKey(pemRepresentation: pem) { return SSHECDSAKey(key: curve) }
        var outer = try SSHReader(data: Self.pem(pem, name: "PRIVATE KEY"))
        var info = try SSHReader(data: outer.derValue(tag: 0x30))
        guard outer.offset == outer.data.count, try info.derValue(tag: 2) == Data([0]) else { throw AssetError.key }
        var algorithm = try SSHReader(data: info.derValue(tag: 0x30))
        let oid = try algorithm.derValue(tag: 6)
        let bytes = try info.derValue(tag: 4)
        guard info.offset == info.data.count else { throw AssetError.key }
        switch Array(oid) {
        case [0x2a,0x86,0x48,0x86,0xf7,0x0d,1,1,1]:
            if algorithm.offset < algorithm.data.count {
                guard try algorithm.derValue(tag: 5).isEmpty else { throw AssetError.key }
            }
            guard algorithm.offset == algorithm.data.count else { throw AssetError.key }
            return try SSHRSAKey(der: bytes)
        case [0x2b,0x65,0x70]:
            var scalar = SSHReader(data: bytes)
            let seed = try scalar.derValue(tag: 4)
            guard algorithm.offset == algorithm.data.count, scalar.offset == bytes.count else { throw AssetError.key }
            return try SSHEd25519Key(key: Curve25519.Signing.PrivateKey(rawRepresentation: seed))
        default: throw AssetError.key
        }
    }

    private static func pem(_ source: String, name: String) throws -> Data {
        let lines = source.split(whereSeparator: \.isNewline)
        guard lines.first == "-----BEGIN " + name + "-----", lines.last == "-----END " + name + "-----",
              let data = Data(base64Encoded: lines.dropFirst().dropLast().joined()) else { throw AssetError.key }
        return data
    }
    static func enclaveSignature(secret: String, message: Data, flags: UInt32, context: LAContext) throws -> Data {
        let identity = try Self(secret)
        guard identity.isDeviceBound else { throw AssetError.key }
        return try identity.key.sign(message, flags: flags, context: context).encoded
    }

    public func signature(for message: Data, flags: UInt32) throws -> Data {
        try key.sign(message, flags: flags, context: nil).encoded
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
        try SSHIdentity.validatePublicFields(wireName: base, reader: &r)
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
