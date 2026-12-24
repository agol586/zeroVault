#if DEBUG
import CryptoKit
import Foundation

extension VaultStore {
    public static let debugSamplePassword = "default-vault-demo-passphrase"
    // This first revision stays in history even if its sample is edited or deleted.
    private static let debugSampleOrigin = UUID(uuidString: "F546524B-05AA-46F8-B63E-6AB3542C49F2")!

    public func generateDebugSamples(activeSession: Session? = nil) throws -> (box: Box, count: Int) {
        let name = "DefaultVault"
        let existing = try catalog().boxes.first { VaultName.key($0.name) == VaultName.key(name) }
        let box = existing ?? Box(id: UUID(), name: name)
        let revisions = try debugSampleEntries().enumerated().map { index, entry in
            let id = existing == nil && index == 0 ? Self.debugSampleOrigin : UUID()
            return Revision(id: id, item: UUID(), parents: [], value: entry, createdAt: now())
        }
        if existing == nil {
            try publish(box, password: Self.debugSamplePassword, key: SymmetricKey(size: .bits256), revisions: revisions)
            return (box, revisions.count)
        }
        let db = try Database(url(box.name))
        guard try db.optional(Self.debugSampleOrigin.uuidString) != nil else { throw VaultError.duplicate }
        try db.transaction {
            let vek: SymmetricKey
            if let activeSession, activeSession.box == box {
                vek = try key(activeSession)
            } else {
                vek = try masterKey(readHeader(db, box: box).master, for: box, password: Self.debugSamplePassword)
            }
            var graph = try history(db, box, vek)
            guard graph.byID[Self.debugSampleOrigin] != nil else { throw VaultError.duplicate }
            try withRevisionBatch(in: db, box: box, key: vek) { write in
                for revision in revisions {
                    try graph.insert(revision)
                    try write(revision, nil)
                }
            }
            try updateSyncSummary(graph, in: db)
        }
        return (box, revisions.count)
    }
}

private func debugSampleEntries() throws -> [Entry] {
    let batch = UUID().uuidString.prefix(8).lowercased()
    let domain = "demo-\(batch).example.test"
    func account(_ kind: Entry.Kind, _ title: String, user: String, secret: String) -> Entry {
        var entry = Entry(kind: kind, title: title, username: user, secret: secret)
        entry.service = domain
        return entry
    }

    let base32 = "JBSWY3DPEHPK3PXP"
    let longNote = (1...24).map { "\($0). 在测试环境中核对第 \($0) 项配置。" }.joined(separator: "\n")
    var entries = [
        Entry(kind: .sharedNote, title: "交接便签", secret: "下次演练前更新联系人。"),
        Entry(kind: .secret, title: "发布检查清单 · Release checklist", secret: "# 准备\n\n- 核对配置\n- 运行测试\n\n## 验收\n\n" + longNote),
        Entry(kind: .sharedNote, title: "交接便签", secret: "同名条目，用于核对选择、搜索与编辑。"),
        Entry(kind: .sharedNote, title: "跨地区上线交接与恢复演练记录 · Zürich / 東京 / São Paulo", secret: "联系人：测试团队 🧪"),
        {
            var login = account(.login, "工程账号", user: "dev", secret: LoginPasswordGenerator.generate(includingSymbols: true))
            login.otp = base32
            return login
        }(),
        {
            var login = account(.login, "运维账号", user: "ops", secret: "demo-reused")
            login.otp = "otpauth://totp/Ops-A?secret=\(base32)&algorithm=SHA256&digits=8&period=60"
            return login
        }(),
        account(.login, "备用账号", user: "backup", secret: "demo-reused"),
        Entry(kind: .login, title: "本地设备登录", secret: "demo-local"),
        {
            var login = Entry(kind: .login, title: "独立验证器", secret: "")
            login.otp = "MFRGGZDFMZTWQ2LK"
            return login
        }(),
        Entry(kind: .environment, title: "单变量环境", secret: "APP_MODE=demo"),
        Entry(kind: .environment, title: "集成测试环境", secret: "# Synthetic fixture\nAPI_URL=https://\(domain)/v1\nREGION=本地测试\nOPTIONAL=\nFILTER=name=value"),
        Entry(kind: .secret, title: "只读 API Token", secret: "demo_read_\(batch)"),
        Entry(kind: .secret, title: "长 API Token", secret: "demo_" + String(repeating: batch, count: 16))
    ]

    var credential = Entry(kind: .secret, title: "开发服务", secret: "mock_first\nmock_second")
    try credential.setCredentialDetails(uri: "https://\(domain)/v1")
    entries.append(credential)

    var inventory = HardwareInventory()
    inventory.serial = "DEMO-\(batch)"
    var spare = Entry(kind: .hardware, title: "备用实体密钥", secret: "")
    spare.hardware = inventory
    entries.append(spare)
    inventory.serial += "-02"
    inventory.pin = "123456"
    inventory.puk = "12345678"
    inventory.recovery = "demo-recovery-\(batch)"
    inventory.services = domain
    var primary = Entry(kind: .hardware, title: "已登记的实体密钥", secret: "")
    primary.hardware = inventory
    entries.append(primary)

    for algorithm in SSHAlgorithm.allCases {
        let secret = try SSHIdentity.generate(algorithm)
        let identity = try SSHIdentity(secret)
        var key = Entry(kind: .ssh, title: "\(algorithm.rawValue) 私钥", secret: secret)
        key.sshComment = algorithm == .ed25519 ? "dev@\(domain)" : nil
        entries.append(key)
        entries.append(Entry(kind: .sshPublic, title: "\(algorithm.rawValue) 公钥",
                             secret: identity.authorizedKey(comment: key.sshComment)))
    }

    for user in ["dev", "ops"] {
        let algorithm = user == "ops" ? PasskeyAlgorithm.preferred(from: [-49, -7], hardwareBound: false) : .es256
        let credential = try VaultPasskey(rp: domain, userHandle: Data(user.utf8), algorithm: algorithm ?? .es256)
        var entry = try credential.entry(user: user)
        entry.title = "\(user) 通行密钥"
        entries.append(entry)
    }

    let phrase = try Mnemonic.generate(wordCount: 12)
    entries.append(Entry(kind: .seed, title: "导入的助记词", secret: phrase))
    let wallet = try WalletDraft(wordCount: 24)
    var pending = Entry(kind: .seed, title: "待验证收款地址的钱包", secret: wallet.phrase)
    pending.walletAddresses = wallet.addresses
    entries.append(pending)

    for index in entries.indices {
        entries[index].title = "[Demo \(batch)] " + entries[index].title
        entries[index].isFavorite = index.isMultiple(of: 4)
        switch index % 3 {
        case 1: entries[index].tags = ["Demo"]
        case 2: entries[index].tags = ["Demo", "集成测试"]
        default: break
        }
    }
    return entries
}
#endif
