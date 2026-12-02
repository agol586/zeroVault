import Foundation

public enum VaultError: LocalizedError, Equatable {
    case name, duplicate, locked, invalid, version, changed, io, password, authentication, keychain, memory, deviceRequired
    public var errorDescription: String? {
        switch self {
        case .name: return "请输入有效箱名，避免斜杠和控制字符。"
        case .duplicate: return "这个保险箱名称已被使用。"
        case .locked: return "请先解锁目标保险箱。"
        case .invalid: return "保险箱内容或修订历史无效。"
        case .version: return "此版本的格式暂不受支持。"
        case .changed: return "目标内容已变化，请重新核对。"
        case .io: return "无法读取或提交文件，请检查位置与可用空间。"
        case .password: return "请输入口令。"
        case .authentication: return "口令有误或数据未通过认证。"
        case .deviceRequired: return "请先为此箱启用设备生物识别。"
        case .memory: return "无法分配受保护的密钥内存，请锁定其他保险箱后重试。"
        case .keychain: return "无法访问本机保险箱目录密钥，请检查系统钥匙串。"
        }
    }
}

public enum VaultName {
    public static func key(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
            .folding(options: .caseInsensitive, locale: Locale(identifier: "en_US_POSIX"))
            .precomposedStringWithCanonicalMapping
    }
    public static func display(_ value: String) throws -> String {
        let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, clean.utf8.count <= 256,
              value.rangeOfCharacter(from: .controlCharacters.union(CharacterSet(charactersIn: "/\\"))) == nil
        else { throw VaultError.name }
        return clean.precomposedStringWithCanonicalMapping
    }
}

public struct Box: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let name: String
}

public struct Entry: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        case note, login, totp, hardware, environment, ssh, seed, passkey, token, sshPublic
        public var label: String {
            switch self {
            case .note: "安全笔记"
            case .login: "登录凭据"
            case .totp: "动态验证码"
            case .hardware: "实体密钥"
            case .environment: "环境变量集"
            case .ssh: "SSH 私钥"
            case .sshPublic: "SSH 公钥或用户证书"
            case .seed: "助记词"
            case .token: "API Token"
            case .passkey: "通行密钥"
            }
        }
    }
    public var kind: Kind
    public var title: String
    public var username: String
    public var service: String?
    // v1 entries written before favorites omit this key. Keep the default representation sparse.
    private var favorite: Bool?
    public var isFavorite: Bool {
        get { favorite == true }
        set { favorite = newValue ? true : nil }
    }
    public var sshCertificate: String?
    public var hardware: HardwareInventory?
    public var secret: String
    public init(kind: Kind, title: String, username: String = "", secret: String) {
        self.kind = kind
        self.title = title
        self.username = username
        self.secret = secret
    }
}

public struct Revision: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let item: UUID
    public let parents: Set<UUID>
    public let value: Entry?
    public var createdAt: Date? = nil
}

public struct RevisionSummary: Identifiable, Sendable {
    public let id: UUID
    public let title: String
    public let createdAt: Date?
    public let parents: Set<UUID>
    public let isDeleted: Bool
    public let isHead: Bool
}

struct History {
    var byID: [UUID: Revision] = [:]
    mutating func insert(_ r: Revision) throws {
        if let old = byID[r.id], old != r { throw VaultError.invalid }
        byID[r.id] = r
    }
    func heads() -> [Revision] {
        let parents = Set(byID.values.flatMap(\.parents))
        return byID.values.filter { !parents.contains($0.id) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
    }
    func validate() throws {
        var children: [UUID: [UUID]] = [:]
        var remaining: [UUID: Int] = [:]
        var ready: [UUID] = []
        for r in byID.values {
            remaining[r.id] = r.parents.count
            if r.parents.isEmpty { ready.append(r.id) }
            for p in r.parents {
                guard byID[p]?.item == r.item else { throw VaultError.invalid }
                children[p, default: []].append(r.id)
            }
        }
        var visited = 0
        while let next = ready.popLast() {
            visited += 1
            for c in children[next, default: []] {
                remaining[c, default: 0] -= 1
                if remaining[c] == 0 { ready.append(c) }
            }
        }
        guard visited == byID.count else { throw VaultError.invalid }
    }
}
