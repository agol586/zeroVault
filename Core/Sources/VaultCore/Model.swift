import Foundation

public enum VaultError: LocalizedError, Equatable {
    case masterConfirmationRequired
    case deviceReenrollmentRequired
    case unsupportedAlgorithm
    case name, duplicate, copyName, backupSizeLimit, locked, invalid, version, changed, io, password, weakPassword, authentication, keychain, memory, deviceRequired, immutablePrivateKey
    public var errorDescription: String? {
        switch self {
        case .masterConfirmationRequired: return "请重新输入保险箱主密码以继续使用本机解锁。"
        case .deviceReenrollmentRequired: return "请在保险箱设置中重新设置本机验证，以启用 Mac 登录密码回退。"
        case .unsupportedAlgorithm: return "此设备不支持该记录使用的算法。"
        case .name: return "请输入有效箱名，避免斜杠和控制字符。"
        case .duplicate: return "这个保险箱名称已被使用。"
        case .copyName: return "请为独立副本选择与来源箱不同的名称。"
        case .locked: return "请先解锁目标保险箱。"
        case .invalid: return "保险箱内容或修订历史无效。"
        case .backupSizeLimit: return "加密备份超过 64 MiB 上限。原保险箱和已有备份已保留。"
        case .version: return "此版本的格式暂不受支持。"
        case .changed: return "目标内容已变化，请重新核对。"
        case .io: return "无法读取或提交文件，请检查位置与可用空间。"
        case .password: return "请输入口令。"
        case .weakPassword: return VaultPasswordPolicy.requirements
        case .authentication: return "口令有误或数据未通过认证。"
        case .immutablePrivateKey: return "已有条目的私钥不能替换。请为新密钥创建独立条目。"
        #if os(macOS)
        case .deviceRequired: return "请先为此箱启用本机验证。"
        #else
        case .deviceRequired: return "请先为此箱启用设备生物识别。"
        #endif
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

public struct Box: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public let name: String

    // Authenticated with the name. Equal counters converge independently of clock skew.
    var nameRevision: UInt64?
    func precedesName(of other: Box) -> Bool {
        if (nameRevision ?? 0) != (other.nameRevision ?? 0) {
            return (nameRevision ?? 0) < (other.nameRevision ?? 0)
        }
        return name.utf8.lexicographicallyPrecedes(other.name.utf8)
    }

    /// The local catalog admits only one vault per identity and per normalized filename.
    public func conflictsInCatalog(with other: Box) -> Bool {
        id == other.id || VaultName.key(name) == VaultName.key(other.name)
    }
}

public struct Entry: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        case secret, login, totp, passkey, ssh, sshPublic, environment, seed, hardware, sharedNote
        public var isCredential: Bool { self == .secret || self == .login }

        public var label: String {
            switch self {
            case .sharedNote: "共享笔记草稿"
            case .login: "登录凭据"
            case .totp: "动态验证码"
            case .hardware: "实体密钥"
            case .environment: "环境变量集"
            case .ssh: "SSH 私钥"
            case .sshPublic: "SSH 公钥或用户证书"
            case .seed: "助记词"
            case .secret: "私密文本"
            case .passkey: "通行密钥"
            }
        }
    }
    public var kind: Kind
    public var title: String
    public var username: String
    public var service: String?
    public private(set) var uri: String?
    public private(set) var note: String?

    /// A reference URI never grants a capability. Only Login associates a host with AutoFill.
    public mutating func setCredentialDetails(uri input: String, note: String) throws {
        guard kind.isCredential else { throw VaultError.invalid }
        let address = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let domain = try kind.credentialDomain(for: address)
        service = domain
        uri = address.isEmpty ? nil : address
        self.note = note.isEmpty ? nil : note
    }

    public var credentialAddress: String? { uri ?? (kind == .login ? service : nil) }

    private var labels: [String]?
    public var tags: [String] {
        get { labels ?? [] }
        set {
            let names = Self.uniqueTags(newValue)
            labels = names.isEmpty ? nil : names
        }
    }

    public static func uniqueTags(_ names: [String]) -> [String] {
        var seen = Set<String>()
        return names.compactMap { name in
            let display = name.trimmingCharacters(in: .whitespacesAndNewlines).precomposedStringWithCanonicalMapping
            guard !display.isEmpty, seen.insert(VaultName.key(display)).inserted else { return nil }
            return display
        }
    }

    public func hasTag(_ name: String) -> Bool {
        let key = VaultName.key(name)
        return tags.contains { VaultName.key($0) == key }
    }
    private var favorite: Bool?
    public var isFavorite: Bool {
        get { favorite == true }
        set { favorite = newValue ? true : nil }
    }
    public var hasPrivateKey: Bool { kind == .ssh || kind == .passkey }
    public var isDeviceBound: Bool {
        switch kind {
        case .ssh: SSHIdentity.isDeviceBound(secret)
        case .passkey: (try? VaultPasskey(entry: self).isDeviceBound) == true
        default: false
        }
    }

    /// Checks the sealed key locally without prompting. The recorded name is only for display.
    public func signingDeviceStatus() async -> SigningDeviceStatus? {
        switch kind {
        case .ssh where SSHIdentity.isDeviceBound(secret):
            let identity = try? SSHIdentity(secret)
            return SigningDeviceStatus(boundDeviceName: identity?.boundDeviceName,
                                       isAvailableOnThisDevice: identity?.isAvailableOnThisDevice == true)
        case .passkey:
            guard let passkey = try? VaultPasskey(entry: self), passkey.isDeviceBound else { return nil }
            return SigningDeviceStatus(boundDeviceName: passkey.boundDeviceName, isAvailableOnThisDevice: passkey.isAvailableOnThisDevice)
        default:
            return nil
        }
    }

    public var sshCertificate: String?
    public var sshComment: String?
    public internal(set) var walletAddresses: WalletAddresses?
    var walletRecoveryVerified: Bool?
    public var hasWalletRecoveryVerification: Bool { walletAddresses != nil && walletRecoveryVerified == true }
    public var hardware: HardwareInventory?
    public var secret: String
    public init(kind: Kind, title: String, username: String = "", secret: String) {
        self.kind = kind
        self.title = title
        self.username = username
        self.secret = secret
    }
}

extension Entry {
    private enum CodingKeys: String, CodingKey {
        case kind, title, username, service, uri, note, labels, favorite, sshCertificate, sshComment, walletAddresses, walletRecoveryVerified, hardware, secret
    }

    private func validateStorage() throws {
        if let uri {
            guard kind.isCredential, try kind.credentialDomain(for: uri) == service else { throw VaultError.invalid }
        }
        if note != nil && !kind.isCredential { throw VaultError.invalid }
        if kind == .passkey { _ = try VaultPasskey(entry: self) }
        // Never expose an opaque device archive as editable recovery text.
        if kind == .hardware, let hardware, hardware.serial == "SEP",
           hardware.services == "在新版 ZeroVault 中管理此 Secure Enclave 档案",
           hardware.recovery.hasPrefix("zerovault-sep-") { throw VaultError.version }
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        kind = try values.decode(Kind.self, forKey: .kind)
        title = try values.decode(String.self, forKey: .title)
        username = try values.decode(String.self, forKey: .username)
        service = try values.decodeIfPresent(String.self, forKey: .service)
        uri = try values.decodeIfPresent(String.self, forKey: .uri)
        note = try values.decodeIfPresent(String.self, forKey: .note)
        labels = try values.decodeIfPresent([String].self, forKey: .labels)
        favorite = try values.decodeIfPresent(Bool.self, forKey: .favorite)
        sshCertificate = try values.decodeIfPresent(String.self, forKey: .sshCertificate)
        sshComment = try values.decodeIfPresent(String.self, forKey: .sshComment)
        walletAddresses = try values.decodeIfPresent(WalletAddresses.self, forKey: .walletAddresses)
        walletRecoveryVerified = try values.decodeIfPresent(Bool.self, forKey: .walletRecoveryVerified)
        hardware = try values.decodeIfPresent(HardwareInventory.self, forKey: .hardware)
        secret = try values.decode(String.self, forKey: .secret)

        try validateStorage()
    }

    public func encode(to encoder: Encoder) throws {
        try validateStorage()
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(title, forKey: .title)
        try values.encodeIfPresent(labels, forKey: .labels)
        try values.encodeIfPresent(favorite, forKey: .favorite)
        try values.encode(kind, forKey: .kind)
        try values.encode(username, forKey: .username)
        try values.encode(secret, forKey: .secret)
        try values.encodeIfPresent(service, forKey: .service)
        try values.encodeIfPresent(uri, forKey: .uri)
        try values.encodeIfPresent(note, forKey: .note)
        try values.encodeIfPresent(hardware, forKey: .hardware)
        try values.encodeIfPresent(sshCertificate, forKey: .sshCertificate)
        try values.encodeIfPresent(sshComment, forKey: .sshComment)
        try values.encodeIfPresent(walletAddresses, forKey: .walletAddresses)
        try values.encodeIfPresent(walletRecoveryVerified, forKey: .walletRecoveryVerified)
    }
}

public struct Revision: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let item: UUID
    public let parents: Set<UUID>
    public let value: Entry?
    public var createdAt: Date? = nil

    // Only authenticated storage may carry an unavailable entry. Never encode it as a deletion.
    private(set) var unavailablePayload: Data? = nil
    var isUnavailable: Bool { unavailablePayload != nil }
    private enum CodingKeys: CodingKey { case id, item, parents, value, createdAt }

    static func authenticated(_ bytes: Data) throws -> Revision {
        let decoder = JSONDecoder()
        do { return try decoder.decode(Self.self, from: bytes) }
        catch VaultError.version {
            struct Index: Decodable {
                let id, item: UUID
                let parents: Set<UUID>
                let createdAt: Date?
            }
            let index = try decoder.decode(Index.self, from: bytes)
            var record = Revision(id: index.id, item: index.item, parents: index.parents,
                                  value: nil, createdAt: index.createdAt)
            record.unavailablePayload = bytes
            return record
        }
    }

    public func encode(to encoder: Encoder) throws {
        guard !isUnavailable else { throw VaultError.version }
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(id, forKey: .id)
        try fields.encode(item, forKey: .item)
        try fields.encode(parents, forKey: .parents)
        try fields.encodeIfPresent(value, forKey: .value)
        try fields.encodeIfPresent(createdAt, forKey: .createdAt)
    }
}

public struct RevisionSummary: Identifiable, Sendable {
    public let id: UUID
    public let title: String
    public let createdAt: Date?
    public let parents: Set<UUID>
    public let isDeleted: Bool
    public let isHead: Bool
    public let environmentRestrictions: EnvironmentRestrictions?
}

public extension Array where Element == Revision {
    /// Presentation only: all tombstones still count as parents when restoring.
    var isDeletedItem: Bool { !isEmpty && allSatisfy { $0.value == nil && !$0.isUnavailable } }
}

struct History {
    private(set) var byID: [UUID: Revision] = [:]
    private(set) var unavailableItems = Set<UUID>()
    // Keep a reference to one non-deletion revision per item, independent of arrival order.
    private var valueRevisionByItem: [UUID: UUID] = [:]

    /// Returns true if the incoming representation should be persisted.
    @discardableResult
    mutating func insert(_ r: Revision) throws -> Bool {
        if let old = byID[r.id] {
            // Swift String equality normalizes Unicode. Credential bytes must
            // also agree before treating an authenticated replay as a no-op.
            guard old == r else { throw VaultError.invalid }
            if let a = old.value, let b = r.value, !a.secret.utf8.elementsEqual(b.secret.utf8) {
                throw VaultError.invalid
            }
            return false
        }
        if let value = r.value {
            let id = valueRevisionByItem[r.item, default: r.id]
            if let prior = byID[id]?.value, prior.hasPrivateKey || value.hasPrivateKey {
                guard prior.kind == value.kind,
                      prior.secret.utf8.elementsEqual(value.secret.utf8),
                      value.kind != .passkey || prior.service == value.service else {
                    throw VaultError.immutablePrivateKey
                }
            }
            valueRevisionByItem[r.item] = id
        }
        if r.isUnavailable { unavailableItems.insert(r.item) }
        byID[r.id] = r
        return true
    }

    func deletedTitles() -> [UUID: String] {
        var children: [UUID: [UUID]] = [:]
        for revision in byID.values where revision.value == nil && !revision.isUnavailable {
            for parent in revision.parents { children[parent, default: []].append(revision.id) }
        }
        // Multi-source BFS gives each tombstone its nearest live ancestor. Sorted
        // source IDs break equal-distance ties independently of dictionary order.
        var queue = children.keys.filter { byID[$0]?.value != nil }.sorted { $0.uuidString < $1.uuidString }
        var titles: [UUID: String] = [:]
        var index = 0
        while index < queue.count {
            let id = queue[index]
            index += 1
            guard let title = byID[id]?.value?.title ?? titles[id] else { continue }
            for child in children[id] ?? [] where titles[child] == nil {
                titles[child] = title
                queue.append(child)
            }
        }
        return titles
    }
    /// Hide a managed item throughout its history, including tombstones from older clients.
    var sharedAdministrationItems: Set<UUID> {
        Set(byID.values.lazy.filter { SharedAdminKey.isReserved($0.value) }.map(\.item))
    }

    func visibleHeads() -> [Revision] {
        let reserved = sharedAdministrationItems
        return heads().filter { !reserved.contains($0.item) }
    }

    func heads() -> [Revision] {
        let parents = Set(byID.values.flatMap(\.parents))
        // Hide the entire item so an unavailable descendant cannot revive an older credential.
        return byID.values.filter { !parents.contains($0.id) && !unavailableItems.contains($0.item) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
    }

    /// A partial import may extend hidden history. It must never hide an existing
    /// readable item or install a usable credential in place of an unknown one.
    func validateMergeVisibility(_ additions: [Revision]) throws {
        guard deferredItems(in: additions).isEmpty else { throw VaultError.version }
    }

    func deferredItems(in additions: [Revision]) -> Set<UUID> {
        var deferred = Set<UUID>()
        let existing = Set(byID.values.map(\.item))
        for revision in additions where byID[revision.id] == nil {
            if unavailableItems.contains(revision.item) {
                if revision.value != nil { deferred.insert(revision.item) }
            } else if revision.isUnavailable, existing.contains(revision.item) {
                deferred.insert(revision.item)
            }
        }
        return deferred
    }

    func validate() throws {
        _ = try validatedOrder()
    }

    /// Validate the entire graph, including hidden entries and already uploaded ancestors.
    /// The queue doubles as the parent-first result, processing each edge once.
    func validatedOrder() throws -> [UUID] {
        var children: [UUID: [UUID]] = [:]
        var remaining: [UUID: Int] = [:]
        var order: [UUID] = []
        for revision in byID.values {
            if revision.parents.isEmpty { order.append(revision.id) }
            else { remaining[revision.id] = revision.parents.count }
            for parent in revision.parents {
                guard byID[parent]?.item == revision.item else { throw VaultError.invalid }
                children[parent, default: []].append(revision.id)
            }
        }
        var index = 0
        while index < order.count {
            for child in children[order[index]] ?? [] {
                remaining[child, default: 0] -= 1
                if remaining[child] == 0 { order.append(child) }
            }
            index += 1
        }
        guard order.count == byID.count else { throw VaultError.invalid }
        return order
    }
}
