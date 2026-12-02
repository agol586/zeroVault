import Foundation
import CryptoKit

public struct HardwareInventory: Codable, Equatable, Sendable {
    public var serial = ""
    public var pin = ""
    public var puk = ""
    public var recovery = ""
    public var services = ""
    public init() {}
}

public enum AssetError: LocalizedError {
    case seed, environment, key, service, breach
    public var errorDescription: String? {
        switch self {
        case .seed: "请输入有效的 Base32 密钥或 otpauth://totp 地址。"
        case .environment: "请每行输入唯一的 NAME=value；变量名仅使用 ASCII 字母、数字和下划线，首字符不能是数字。"
        case .key: "无法识别私钥格式或签名算法。"
        case .service: "请输入服务的有效域名。"
        case .breach: "泄露查询未成功。"
        }
    }
}

public struct TimeCode {
    let key: SymmetricKey
    let algorithm: String
    public let digits: Int
    public let period: Int

    public init(_ input: String) throws {
        var seed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if seed.lowercased().hasPrefix("otpauth:") {
            guard let uri = URLComponents(string: seed), uri.host?.lowercased() == "totp" else { throw AssetError.seed }
            var options: [String:String] = [:]
            for item in uri.queryItems ?? [] {
                let k = item.name.lowercased()
                guard let v = item.value, options.updateValue(v, forKey: k) == nil else { throw AssetError.seed }
            }
            guard let value = options["secret"], let d = Int(options["digits"] ?? "6"),
                  [6, 7, 8].contains(d), let p = Int(options["period"] ?? "30"), (1...300).contains(p) else { throw AssetError.seed }
            algorithm = (options["algorithm"] ?? "SHA1").uppercased()
            digits = d; period = p; seed = value
        } else { algorithm = "SHA1"; digits = 6; period = 30 }
        guard ["SHA1","SHA256","SHA512"].contains(algorithm) else { throw AssetError.seed }
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
        let raw = Array(seed.uppercased().filter { !$0.isWhitespace }.utf8)
        let payload = raw.prefix { $0 != 61 }
        let pad = raw.count - payload.count
        guard !payload.isEmpty, [0,2,4,5,7].contains(payload.count % 8),
              pad == 0 || (pad < 8 && raw.count % 8 == 0 && raw.suffix(pad).allSatisfy { $0 == 61 }) else { throw AssetError.seed }
        var buffer = 0, bits = 0
        var bytes = Data()
        for byte in payload {
            guard let value = alphabet.firstIndex(of: byte) else { throw AssetError.seed }
            buffer = buffer << 5 | value
            bits += 5
            if bits >= 8 { bits -= 8; bytes.append(UInt8(buffer >> bits)); buffer &= (1 << bits) - 1 }
        }
        guard buffer == 0 else { throw AssetError.seed }
        key = SymmetricKey(data: bytes)
    }
    public func code(at date: Date) -> String {
        var counter = UInt64(max(0, date.timeIntervalSince1970) / Double(period)).bigEndian
        let data = withUnsafeBytes(of: &counter) { Data($0) }
        let mac: [UInt8]
        switch algorithm {
        case "SHA256": mac = Array(HMAC<SHA256>.authenticationCode(for: data, using: key))
        case "SHA512": mac = Array(HMAC<SHA512>.authenticationCode(for: data, using: key))
        default: mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key))
        }
        let offset = Int(mac[mac.count-1] & 15)
        let number = mac[offset..<offset+4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } & 0x7fffffff
        return String(format: "%0*u", digits, number % UInt32(pow(10.0, Double(digits))))
    }
}

public enum EnvironmentSet {
    public static func parse(_ source: String) throws -> [String:String] {
        var values: [String:String] = [:]
        for line in source.components(separatedBy: .newlines) where !line.isEmpty && !line.hasPrefix("#") {
            guard let separator = line.firstIndex(of: "="), !line.contains("\0") else { throw AssetError.environment }
            let name = String(line[..<separator])
            guard name.range(of: #"^[A-Za-z_][A-Za-z_0-9]*$"#, options: .regularExpression) != nil,
                  values[name] == nil else { throw AssetError.environment }
            values[name] = String(line[line.index(after: separator)...])
        }
        guard !values.isEmpty else { throw AssetError.environment }
        return values
    }
}

public struct PasswordFinding: Identifiable {
    public let id: UUID
    public let title: String
    public let short: Bool
    public let reused: Bool
}

public enum PasswordAudit {
    public static func findings(_ heads: [Revision]) -> [PasswordFinding] {
        let entries = heads.compactMap { r -> (Revision, Entry, Data)? in
            guard let e = r.value, e.kind == .login else { return nil }
            return (r, e, Data(SHA256.hash(data: Data(e.secret.utf8))))
        }
        let groups = Dictionary(grouping: entries, by: { $0.2 })
        return entries.compactMap { r, e, digest in
            let reused = Set((groups[digest] ?? []).map { $0.0.item }).count > 1
            guard e.secret.count < 12 || reused else { return nil }
            return PasswordFinding(id: r.id, title: e.title, short: e.secret.count < 12, reused: reused)
        }.sorted { $0.title < $1.title }
    }

    public static func breachCount(password: String) async throws -> Int {
        let hash = Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
        var request = URLRequest(url: URL(string: "https://api.pwnedpasswords.com/range/" + hash.prefix(5))!)
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.timeoutInterval = 15
        let client = URLSession(configuration: .ephemeral)
        defer { client.finishTasksAndInvalidate() }
        let (data, response) = try await client.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200, let body = String(data: data, encoding: .utf8) else { throw AssetError.breach }
        let suffix = hash.dropFirst(5)
        for line in body.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":")
            if parts.count == 2, parts[0] == suffix, let count = Int(parts[1]) { return count }
        }
        return 0
    }
}

public enum CredentialDomain {
    public static func normalize(_ value: String) throws -> String {
        let host = value.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard host.utf8.count <= 253, !host.isEmpty,
              host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }) else { throw AssetError.service }
        return host
    }
}

public enum Mnemonic {
    public enum Error: LocalizedError {
        case invalid
        public var errorDescription: String? { "请核对 BIP-39 词表、词数和校验和。支持英文、简体中文和繁体中文。" }
    }
    private static let dictionaries: [[String:Int]] = ["english","chinese_simplified","chinese_traditional"].compactMap { name in
        guard let url = Bundle.module.url(forResource: name, withExtension: "txt", subdirectory: "Wordlists"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        let words = text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard words.count == 2048, Set(words).count == 2048 else { return nil }
        return Dictionary(uniqueKeysWithValues: words.enumerated().map { ($1, $0) })
    }
    public static func validate(_ phrase: String) throws -> [String] {
        let words = phrase.decomposedStringWithCompatibilityMapping.split(whereSeparator: \.isWhitespace).map(String.init)
        guard [12,15,18,21,24].contains(words.count) else { throw Error.invalid }
        for dictionary in dictionaries {
            let indices = words.compactMap { dictionary[$0] }
            guard indices.count == words.count else { continue }
            let bits = indices.flatMap { index in (0..<11).reversed().map { (index >> $0) & 1 } }
            let checksumSize = words.count / 3
            var entropy = Data()
            for i in stride(from: 0, to: bits.count-checksumSize, by: 8) {
                entropy.append(bits[i..<i+8].reduce(UInt8(0)) { $0 << 1 | UInt8($1) })
            }
            let checksum = Int(Data(SHA256.hash(data: entropy))[0]) >> (8-checksumSize)
            if bits.suffix(checksumSize).reduce(0, { $0 << 1 | $1 }) == checksum { return words }
        }
        throw Error.invalid
    }
}
