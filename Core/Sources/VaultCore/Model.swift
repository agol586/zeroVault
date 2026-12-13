import Foundation

public enum VaultError: LocalizedError, Equatable {
    case masterConfirmationRequired
    case unsupportedAlgorithm
    case name, duplicate, copyName, backupSizeLimit, locked, invalid, version, changed, io, password, weakPassword, authentication, keychain, deviceEnvelopeKeychain, memory, deviceRequired, immutablePrivateKey
    public var errorDescription: String? {
        switch self {
        case .masterConfirmationRequired: return "请重新输入保险箱主密码以继续使用本机解锁。"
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
        case .deviceRequired: return "请先为此箱启用设备生物识别。"
        case .memory: return "无法分配受保护的密钥内存，请锁定其他保险箱后重试。"
        case .keychain: return "无法访问本机保险箱目录密钥，请检查系统钥匙串。"
        case .deviceEnvelopeKeychain: return "无法读取钥匙串中的旧生物识别设置。请用主密码解锁并重新启用本箱生物识别。"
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
    // v1 entries written before favorites omit this key. Keep the default representation sparse.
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
        case kind, title, username, service, labels, favorite, sshCertificate, sshComment, walletAddresses, walletRecoveryVerified, hardware, secret
    }

    /// The v1 readers already skip hardware inventory in SSH and credential-provider queries.
    /// Keep the opaque SEP representation in a field that those readers preserve in archives and metadata edits.
    private struct DeviceBoundPayload: Codable {
        private static let defaultPrefix = "zerovault-sep-v1:"
        private static let supportedPrefixes: [String] = {
            var prefixes = [defaultPrefix]
            for prefix in HardwareSSHAlgorithm.allCases.map({ $0.format.inventoryPrefix }) where !prefixes.contains(prefix) {
                prefixes.append(prefix)
            }
            return prefixes
        }()
        let kind: Kind
        let secret: String
        let username: String
        let service: String?
        let sshCertificate: String?
        let sshComment: String?

        init(_ value: Entry) {
            kind = value.kind
            secret = value.secret
            username = value.username
            service = value.service
            sshCertificate = value.sshCertificate
            sshComment = value.sshComment
        }

        private var storagePrefix: String {
            guard kind == .ssh else { return Self.defaultPrefix }
            return HardwareSSHAlgorithm.format(forSecret: secret)?.inventoryPrefix ?? Self.defaultPrefix
        }

        func inventory() throws -> HardwareInventory {
            var inventory = HardwareInventory()
            inventory.serial = "SEP"
            inventory.services = "在新版 ZeroVault 中管理此 Secure Enclave 档案"
            // Legacy readers compare this string when reconciling equal revision IDs.
            let encoder = JSONEncoder()
            encoder.outputFormatting = .sortedKeys
            // Older readers leave a v2 inventory opaque and can still open the rest of the vault.
            inventory.recovery = storagePrefix + (try encoder.encode(self)).base64EncodedString()
            return inventory
        }

        static func decodeInventory(_ inventory: HardwareInventory) throws -> Self? {
            guard inventory.serial == "SEP",
                  let marker = supportedPrefixes.first(where: { inventory.recovery.hasPrefix($0) }) else { return nil }
            guard let data = Data(base64Encoded: String(inventory.recovery.dropFirst(marker.count))) else { throw VaultError.invalid }
            let payload = try JSONDecoder().decode(Self.self, from: data)
            guard payload.kind == .ssh || payload.kind == .passkey, marker == payload.storagePrefix else { throw VaultError.invalid }
            return payload
        }
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        kind = try values.decode(Kind.self, forKey: .kind)
        title = try values.decode(String.self, forKey: .title)
        username = try values.decode(String.self, forKey: .username)
        service = try values.decodeIfPresent(String.self, forKey: .service)
        labels = try values.decodeIfPresent([String].self, forKey: .labels)
        favorite = try values.decodeIfPresent(Bool.self, forKey: .favorite)
        sshCertificate = try values.decodeIfPresent(String.self, forKey: .sshCertificate)
        sshComment = try values.decodeIfPresent(String.self, forKey: .sshComment)
        walletAddresses = try values.decodeIfPresent(WalletAddresses.self, forKey: .walletAddresses)
        walletRecoveryVerified = try values.decodeIfPresent(Bool.self, forKey: .walletRecoveryVerified)
        hardware = try values.decodeIfPresent(HardwareInventory.self, forKey: .hardware)
        secret = try values.decode(String.self, forKey: .secret)

        if kind == .hardware, let hardware, let payload = try DeviceBoundPayload.decodeInventory(hardware) {
            kind = payload.kind
            secret = payload.secret
            username = payload.username
            service = payload.service
            sshCertificate = payload.sshCertificate
            sshComment = payload.sshComment
            self.hardware = nil
            guard isDeviceBound else { throw VaultError.invalid }
        }
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(title, forKey: .title)
        try values.encodeIfPresent(labels, forKey: .labels)
        try values.encodeIfPresent(favorite, forKey: .favorite)
        if isDeviceBound {
            try values.encode(Kind.hardware, forKey: .kind)
            try values.encode("", forKey: .username)
            try values.encode("", forKey: .secret)
            try values.encode(DeviceBoundPayload(self).inventory(), forKey: .hardware)
        } else {
            try values.encode(kind, forKey: .kind)
            try values.encode(username, forKey: .username)
            try values.encode(secret, forKey: .secret)
            try values.encodeIfPresent(service, forKey: .service)
            try values.encodeIfPresent(hardware, forKey: .hardware)
            try values.encodeIfPresent(sshCertificate, forKey: .sshCertificate)
            try values.encodeIfPresent(sshComment, forKey: .sshComment)
            try values.encodeIfPresent(walletAddresses, forKey: .walletAddresses)
            try values.encodeIfPresent(walletRecoveryVerified, forKey: .walletRecoveryVerified)
        }
    }
}

public struct Revision: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let item: UUID
    public let parents: Set<UUID>
    public let value: Entry?
    public var createdAt: Date? = nil

    // Each previous writer drops only the fields its schema did not know.
    fileprivate func matchesOlderWriter(_ other: Revision) -> Bool {
        guard id == other.id, item == other.item, parents == other.parents else { return false }
        var entry = value
        entry?.sshComment = nil
        if entry == other.value && createdAt == other.createdAt { return true }
        entry?.walletRecoveryVerified = nil
        if entry == other.value && createdAt == other.createdAt { return true }
        entry?.walletAddresses = nil
        if entry == other.value && createdAt == other.createdAt { return true }
        entry?.tags = []
        if entry == other.value && createdAt == other.createdAt { return true }
        entry?.isFavorite = false
        return entry == other.value && other.createdAt == nil
    }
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
    /// Returns true if the incoming representation should be persisted.
    @discardableResult
    mutating func insert(_ r: Revision) throws -> Bool {
        if let old = byID[r.id] {
            if old == r || old.matchesOlderWriter(r) { return false }
            guard r.matchesOlderWriter(old) else { throw VaultError.invalid }
        }
        byID[r.id] = r
        return true
    }

    func deletedTitles() -> [UUID: String] {
        var children: [UUID: [UUID]] = [:]
        for revision in byID.values where revision.value == nil {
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
        return byID.values.filter { !parents.contains($0.id) }
            .sorted { $0.id.uuidString < $1.id.uuidString }
    }
    /// Established keys survive deletion. For legacy conflicts, an edit can select an
    /// existing branch. An initial import preserves the source's historical revisions.
    func validatePrivateKeyEdits(_ additions: [Revision]) throws {
        let changes = additions.filter { $0.value != nil && byID[$0.id] == nil }
        guard !changes.isEmpty, !byID.isEmpty else { return }
        let items = Set(changes.map(\.item))
        var pending = heads().filter { items.contains($0.item) }
        var previous: [UUID: [Entry]] = [:]
        var visited = Set<UUID>()
        while let tip = pending.popLast() {
            guard visited.insert(tip.id).inserted else { continue }
            if let entry = tip.value {
                previous[tip.item, default: []].append(entry)
            } else {
                pending.append(contentsOf: tip.parents.compactMap { byID[$0] })
            }
        }
        for revision in changes {
            guard let value = revision.value, let prior = previous[revision.item],
                  value.hasPrivateKey || prior.contains(where: \.hasPrivateKey) else { continue }
            guard value.hasPrivateKey, prior.contains(where: {
                $0.kind == value.kind && $0.secret.utf8.elementsEqual(value.secret.utf8) &&
                (value.kind != .passkey || $0.service == value.service)
            }) else { throw VaultError.immutablePrivateKey }
        }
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
