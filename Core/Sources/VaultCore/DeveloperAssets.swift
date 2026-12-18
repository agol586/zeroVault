import Foundation
import CryptoKit

public struct HardwareInventory: Codable, Equatable, Sendable {
    public var serial = ""
    public var pin = ""
    public var puk = ""
    public var recovery = ""
    public var services = ""
    public init() {}

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.serial == rhs.serial && lhs.services == rhs.services &&
        lhs.pin.utf8.elementsEqual(rhs.pin.utf8) && lhs.puk.utf8.elementsEqual(rhs.puk.utf8) &&
        lhs.recovery.utf8.elementsEqual(rhs.recovery.utf8)
    }
}

public enum AssetError: LocalizedError {
    case seed, environment, httpService, key, service, uri, breach, sshComment, signatureTest
    public var errorDescription: String? {
        switch self {
        case .signatureTest: "签名验证未完成。请检查本机代理、密钥的签名授权方式和本次系统认证。"
        case .sshComment: "公钥注释请填写一行文字，避免使用控制字符。"
        case .seed: "请输入有效的 Base32 密钥或 otpauth://totp 地址。"
        case .httpService: "请检查 HTTP 服务地址、授权头、变量引用、允许的路径和频率限制。"
        case .environment: "请每行输入唯一的 NAME=value；变量名仅使用 ASCII 字母、数字和下划线，首字符不能是数字。"
        case .key: "无法识别私钥格式或签名算法。"
        case .uri: "请输入有效域名或完整的 URI，不要包含用户名或密码。"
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
            guard let uri = URLComponents(string: seed), uri.host?.lowercased() == "totp",
                  uri.user == nil, uri.password == nil, uri.port == nil, uri.fragment == nil else { throw AssetError.seed }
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
        // Unicode case folding can turn unrelated characters into valid Base32 symbols.
        let compact = seed.filter { !$0.isWhitespace }
        guard compact.utf8.allSatisfy({ $0 < 128 }) else { throw AssetError.seed }
        let raw = Array(compact.uppercased().utf8)
        let payload = raw.prefix { $0 != 61 }
        let pad = raw.count - payload.count
        guard !payload.isEmpty, [0,2,4,5,7].contains(payload.count % 8),
              pad == 0 || (pad < 8 && raw.count % 8 == 0 && raw.suffix(pad).allSatisfy { $0 == 61 }) else { throw AssetError.seed }
        var buffer = 0, bits = 0
        var bytes = Data()
        defer { bytes.resetBytes(in: bytes.indices) }
        for byte in payload {
            guard let value = alphabet.firstIndex(of: byte) else { throw AssetError.seed }
            buffer = buffer << 5 | value
            bits += 5
            if bits >= 8 { bits -= 8; bytes.append(UInt8(buffer >> bits)); buffer &= (1 << bits) - 1 }
        }
        guard buffer == 0 else { throw AssetError.seed }
        key = SymmetricKey(data: bytes)
    }
    public func current(at date: Date = Date()) -> (code: String, remaining: Int) {
        let elapsed = Int(max(0, date.timeIntervalSince1970)) % period
        return (code(at: date), period - elapsed)
    }

    public func expiration(at date: Date) -> Date {
        let seconds = max(0, date.timeIntervalSince1970)
        let interval = Double(period)
        return Date(timeIntervalSince1970: ((seconds / interval).rounded(.down) + 1) * interval)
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

public enum LoginPasswordGenerator {
    private static let alphanumeric = ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"]
    private static let symbols = "!#$%&()*+,-.:=?@_"

    private static func groups(includingSymbols: Bool) -> [String] {
        includingSymbols ? alphanumeric + [symbols] : alphanumeric
    }

    public static func generate(includingSymbols: Bool, length: Int = 24) -> String {
        let groups = groups(includingSymbols: includingSymbols)
        let alphabet = Array(groups.joined())
        let length = max(length, groups.count)
        var random = SystemRandomNumberGenerator()
        // Reject entire candidates so every password satisfying the group constraints is equally likely.
        while true {
            let candidate = String((0..<length).map { _ in alphabet[Int.random(in: alphabet.indices, using: &random)] })
            if groups.allSatisfy({ group in candidate.contains(where: group.contains) }) { return candidate }
        }
    }

    public static func entropy(includingSymbols: Bool, length: Int) -> Double {
        let sizes = groups(includingSymbols: includingSymbols).map(\.count)
        let total = sizes.reduce(0, +)
        let length = Double(max(length, sizes.count))
        // Inclusion–exclusion counts passwords that contain every selected class.
        var validProbability = 0.0
        for mask in 0..<(1 << sizes.count) {
            let omitted = sizes.enumerated().reduce(0) { count, group in
                count + (mask & (1 << group.offset) == 0 ? 0 : group.element)
            }
            let probability = pow(Double(total - omitted) / Double(total), length)
            validProbability += mask.nonzeroBitCount.isMultiple(of: 2) ? probability : -probability
        }
        return length * log2(Double(total)) + log2(validProbability)
    }
}

public enum SecretGenerator {
    public static func passphrase(wordCount: Int) throws -> String {
        let words = Mnemonic.englishWords
        guard (3...12).contains(wordCount), !words.isEmpty else { throw VaultError.invalid }
        var random = SystemRandomNumberGenerator()
        return (0..<wordCount).map { _ in words[Int.random(in: words.indices, using: &random)] }.joined(separator: "-")
    }

    public static func apiKey(byteCount: Int) throws -> String {
        guard (16...64).contains(byteCount) else { throw VaultError.invalid }
        return try Cipher.random(byteCount).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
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

extension Entry.Kind {
    func credentialDomain(for address: String) throws -> String? {
        guard !address.isEmpty else { return nil }
        if let domain = try? CredentialDomain.normalize(address) {
            return self == .login ? domain : nil
        }
        guard let parts = URLComponents(string: address, encodingInvalidCharacters: false),
              let scheme = parts.scheme?.lowercased(), parts.user == nil, parts.password == nil,
              parts.url != nil else { throw AssetError.uri }
        if scheme == "https" || scheme == "http" {
            guard let host = parts.url?.host(), !host.isEmpty else { throw AssetError.uri }
            return self == .login ? try CredentialDomain.normalize(host) : nil
        }
        guard self == .secret, parts.host != nil || !parts.path.isEmpty else { throw AssetError.uri }
        return nil
    }
}

public enum Mnemonic {
    public enum Error: LocalizedError {
        case invalid
        public var errorDescription: String? { "请核对 BIP-39 词表、词数和校验和。支持英文、简体中文和繁体中文。" }
    }
    private static let wordlists = ["english", "chinese_simplified", "chinese_traditional"].map { name -> [String] in
        guard let url = Bundle.module.url(forResource: name, withExtension: "txt", subdirectory: "Wordlists"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        let words = text.split(whereSeparator: \.isWhitespace).map(String.init)
        return words.count == 2048 && Set(words).count == 2048 ? words : []
    }
    private static let dictionaries = wordlists.map { words in
        Dictionary(uniqueKeysWithValues: words.enumerated().map { ($1, $0) })
    }

    static var englishWords: [String] { wordlists[0] }

    public static func generate(wordCount: Int) throws -> String {
        guard [12, 24].contains(wordCount), !englishWords.isEmpty else { throw Error.invalid }
        var entropy = try Cipher.random(wordCount * 4 / 3)
        defer { entropy.resetBytes(in: 0..<entropy.count) }
        return encode(entropy: entropy)
    }

    static func encode(entropy: Data) -> String {
        let checksum = Data(SHA256.hash(data: entropy))[0]
        let bitCount = entropy.count * 8
        func bit(_ position: Int) -> Int {
            let byte = position < bitCount ? entropy[entropy.startIndex + position / 8] : checksum
            return Int(byte >> (7 - position % 8) & 1)
        }
        return stride(from: 0, to: bitCount + entropy.count / 4, by: 11).map { offset in
            let index = (offset..<(offset + 11)).reduce(0) { ($0 << 1) | bit($1) }
            return englishWords[index]
        }.joined(separator: " ")
    }
    public static func validate(_ phrase: String) throws -> [String] {
        let parts = phrase.decomposedStringWithCompatibilityMapping.split(maxSplits: 24, whereSeparator: \.isWhitespace)
        guard [12, 15, 18, 21, 24].contains(parts.count) else { throw Error.invalid }
        let words = parts.map(String.init)
        let byteCount = words.count * 4 / 3
        let checksumSize = words.count / 3
        for dictionary in dictionaries {
            var entropy = Data(capacity: byteCount)
            defer { entropy.resetBytes(in: entropy.indices) }
            var buffer: UInt32 = 0
            var bits = 0
            for word in words {
                guard let index = dictionary[word] else { break }
                buffer = (buffer << 11) | UInt32(index)
                bits += 11
                while bits >= 8 && entropy.count < byteCount {
                    bits -= 8
                    entropy.append(UInt8(truncatingIfNeeded: buffer >> bits))
                }
            }
            guard entropy.count == byteCount, bits == checksumSize else { continue }
            let checksum = Data(SHA256.hash(data: entropy))[0] >> (8 - checksumSize)
            if buffer & ((1 << checksumSize) - 1) == UInt32(checksum) { return words }
        }
        throw Error.invalid
    }
}
