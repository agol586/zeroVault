import Foundation
import CryptoKit
import Darwin

public struct HardwareInventory: Codable, Equatable, Sendable {
    public var serial = ""
    public var pin = ""
    public var puk = ""
    public var recovery = ""
    public var services = ""
    public init() {}
}

public enum AssetError: LocalizedError {
    case seed, environment, key, service, breach, sshComment, signatureTest
    public var errorDescription: String? {
        switch self {
        case .signatureTest: "签名验证未完成。请检查本机代理、密钥的签名授权方式和本次系统认证。"
        case .sshComment: "公钥注释请填写一行文字，避免使用控制字符。"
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

public struct PasswordFinding: Identifiable {
    public enum Pattern { case repetition, sequence }
    public let id: UUID
    public let title: String
    public let missing: Bool
    public let short: Bool
    public let reused: Bool
    public let pattern: Pattern?
}

public enum PasswordAudit {
    private struct Account: Hashable {
        let domain: String
        let username: String
        init?(_ entry: Entry) {
            guard let domain = entry.service.flatMap({ try? CredentialDomain.normalize($0) }) else { return nil }
            let username = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !username.isEmpty else { return nil }
            self.domain = domain
            self.username = username
        }
    }

    /// Use the same account normalization for MFA setup and matching.
    public static func mfaAccount(for login: Entry) -> (domain: String, username: String)? {
        guard login.kind == .login, let account = Account(login) else { return nil }
        return (account.domain, account.username)
    }

    public static func linkedTimeCode(for login: Revision, in heads: [Revision]) -> TimeCode? {
        guard let entry = login.value, entry.kind == .login, let account = Account(entry) else { return nil }
        let groups = Dictionary(grouping: heads, by: \.item)
        guard groups[login.item]?.map(\.id) == [login.id] else { return nil }
        let matches = groups.values.compactMap { revisions -> Entry? in
            guard revisions.count == 1, let token = revisions.first?.value,
                  token.kind == .totp, Account(token) == account else { return nil }
            return token
        }
        guard matches.count == 1, let token = matches.first else { return nil }
        return try? TimeCode(token.secret)
    }

    /// An exact account match keeps another user's authenticator on the same host from satisfying the check.
    public static func loginsWithoutSavedMFA(_ heads: [Revision]) -> [Revision] {
        let usable = Dictionary(grouping: heads, by: \.item).values.compactMap { $0.count == 1 ? $0.first : nil }
        let factors = Set(usable.compactMap { revision -> Account? in
            guard let value = revision.value, value.kind == .totp || value.kind == .passkey else { return nil }
            if value.kind == .totp, (try? TimeCode(value.secret)) == nil { return nil }
            if value.kind == .passkey, (try? VaultPasskey(entry: value)) == nil { return nil }
            return Account(value)
        })
        return usable.filter { revision in
            guard let entry = revision.value, entry.kind == .login else { return false }
            return Account(entry).map { !factors.contains($0) } ?? true
        }.sorted { ($0.value?.title ?? "").localizedStandardCompare($1.value?.title ?? "") == .orderedAscending }
    }

    public static func pattern(in password: String) -> PasswordFinding.Pattern? {
        let length = password.count
        guard length >= 6 else { return nil }
        let prefix = Array(password.prefix(4))
        for width in 1...4 where length >= 3 * width && length.isMultiple(of: width) {
            if password.enumerated().allSatisfy({ $0.element == prefix[$0.offset % width] }) { return .repetition }
        }
        guard let first = password.utf8.first else { return nil }
        let alphabet: ClosedRange<UInt8>
        switch first {
        case 48...57: alphabet = 48...57
        case 65...90: alphabet = 65...90
        case 97...122: alphabet = 97...122
        default: return nil
        }
        for step in [1, -1] {
            var expected = first
            let matches = password.utf8.allSatisfy { byte in
                guard byte == expected else { return false }
                if step == 1 { expected = byte == alphabet.upperBound ? alphabet.lowerBound : byte + 1 }
                else { expected = byte == alphabet.lowerBound ? alphabet.upperBound : byte - 1 }
                return true
            }
            if matches { return .sequence }
        }
        return nil
    }

    public static func findings(_ heads: [Revision]) -> [PasswordFinding] {
        let entries = heads.compactMap { r -> (Revision, Entry, Data)? in
            guard let e = r.value, e.kind == .login else { return nil }
            return (r, e, Data(SHA256.hash(data: Data(e.secret.utf8))))
        }
        let groups = Dictionary(grouping: entries, by: { $0.2 }).mapValues { Set($0.map { $0.0.item }).count }
        return entries.compactMap { r, e, digest in
            let reused = !e.secret.isEmpty && groups[digest, default: 0] > 1
            let length = e.secret.count
            let pattern = pattern(in: e.secret)
            guard length < 12 || reused || pattern != nil else { return nil }
            return PasswordFinding(id: r.id, title: e.title, missing: length == 0,
                                   short: (1..<12).contains(length), reused: reused, pattern: pattern)
        }.sorted { $0.title < $1.title }
    }

    public enum RangeError: LocalizedError {
        case missing, invalid
        public var errorDescription: String? {
            switch self {
            case .missing: "所选目录缺少此密码的前缀文件，无法完成检查。"
            case .invalid: "哈希范围文件为空、过大或格式有误，无法完成检查。"
            }
        }
    }
    private static func hash(_ password: String) -> String {
        Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
    }
    private static let rangeLimit = 4 * 1024 * 1024

    // Accept range responses and full SHA-1 rows in a per-prefix offline export.
    private static func match(_ data: Data, hash: String) throws -> Int {
        guard !data.isEmpty, data.count <= rangeLimit, let body = String(data: data, encoding: .ascii) else { throw RangeError.invalid }
        let rows = body.split(whereSeparator: \.isNewline)
        guard !rows.isEmpty else { throw RangeError.invalid }
        let prefix = hash.prefix(5), suffix = hash.dropFirst(5)
        var found: Int?
        for row in rows {
            try Task.checkCancellation()
            let parts = row.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2, parts[1].utf8.allSatisfy({ (48...57).contains($0) }), let count = Int(parts[1]) else { throw RangeError.invalid }
            let key = parts[0].uppercased()
            guard (key.utf8.count == 35 || (key.utf8.count == 40 && key.hasPrefix(prefix))),
                  key.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) }) else { throw RangeError.invalid }
            if key.suffix(35) == suffix {
                guard found == nil else { throw RangeError.invalid }
                found = count
            }
        }
        return found ?? 0
    }

    public static func offlineBreachCount(password: String, directory: URL) async throws -> Int {
        let digest = hash(password)
        let file = directory.appendingPathComponent(String(digest.prefix(5)) + ".txt")
        let fd = try file.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { throw RangeError.invalid }
            let descriptor = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            if descriptor >= 0 { return descriptor }
            let reason = errno
            switch reason {
            case ENOENT: throw RangeError.missing
            case ELOOP: throw RangeError.invalid
            default: throw POSIXError(POSIXErrorCode(rawValue: reason) ?? .EIO)
            }
        }
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? input.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size <= rangeLimit else { throw RangeError.invalid }
        try Task.checkCancellation()
        return try match(input.read(upToCount: rangeLimit + 1) ?? Data(), hash: digest)
    }

    public static func breachCount(password: String) async throws -> Int {
        let digest = hash(password)
        var request = URLRequest(url: URL(string: "https://api.pwnedpasswords.com/range/" + digest.prefix(5))!)
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.timeoutInterval = 15
        let client = URLSession(configuration: .ephemeral)
        defer { client.finishTasksAndInvalidate() }
        let (data, response) = try await client.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw AssetError.breach }
        return try match(data, hash: digest)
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
