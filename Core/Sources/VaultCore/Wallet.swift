import CommonCrypto
import CWallet
import Foundation

public struct WalletAddresses: Codable, Equatable, Sendable {
    public let eth: String
    public let sol: String
    public let btc: String

    // Swift String equality normalizes Unicode. Receiving addresses are byte strings.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        Chain.allCases.allSatisfy { lhs[$0].utf8.elementsEqual(rhs[$0].utf8) }
    }

    public enum Chain: String, CaseIterable {
        case eth = "ETH", sol = "SOL", btc = "BTC"

        public var path: String {
            switch self {
            case .eth: "m/44'/60'/0'/0/0"
            case .sol: "m/44'/501'/0'/0'"
            case .btc: "m/84'/0'/0'/0/0"
            }
        }
    }

    public subscript(_ chain: Chain) -> String {
        switch chain {
        case .eth: eth
        case .sol: sol
        case .btc: btc
        }
    }

    /// The generated wallet uses the empty BIP-39 passphrase and the first mainnet address.
    public static func derive(from phrase: String) throws -> Self {
        let words = try Mnemonic.validate(phrase)
        var password = Array(words.joined(separator: " ").utf8)
        var seed = [UInt8](repeating: 0, count: 64)
        defer {
            _ = password.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) }
            _ = seed.withUnsafeMutableBytes { memset_s($0.baseAddress, $0.count, 0, $0.count) }
        }
        let salt = Array("mnemonic".utf8)
        let status = password.withUnsafeBytes { bytes in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), bytes.bindMemory(to: Int8.self).baseAddress, bytes.count,
                                salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512), 2048, &seed, seed.count)
        }
        guard status == kCCSuccess else { throw VaultError.invalid }
        var result = ZVWalletAddresses()
        let derived = seed.withUnsafeBufferPointer { zv_wallet_addresses($0.baseAddress, $0.count, &result) }
        guard derived else { throw VaultError.invalid }
        func address<T>(_ bytes: T) -> String {
            withUnsafeBytes(of: bytes) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        }
        return Self(eth: address(result.eth), sol: address(result.sol), btc: address(result.btc))
    }
}

public struct WalletDraft: Sendable {
    public let phrase: String
    public let addresses: WalletAddresses

    public init(wordCount: Int) throws {
        phrase = try Mnemonic.generate(wordCount: wordCount)
        addresses = try WalletAddresses.derive(from: phrase)
    }

    func verifiedEntry(title: String, tags: [String]) -> Entry {
        var entry = Entry(kind: .seed, title: title, secret: phrase)
        entry.tags = tags
        entry.walletAddresses = addresses
        entry.walletRecoveryVerified = true
        return entry
    }
}

extension Entry {
    func checkedWalletAddresses() throws -> WalletAddresses {
        guard kind == .seed, let stored = walletAddresses else { throw VaultError.invalid }
        let derived = try WalletAddresses.derive(from: secret)
        guard derived == stored else { throw VaultError.invalid }
        return derived
    }
}

extension VaultStore {
    public func authorizeWalletDraft(_ session: Session, title: String = "") async throws {
        let title = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = title.isEmpty ? localizePrompt("钱包草稿") : title
        let reason = promptText("查看「%@ / %@」的助记词", session.box.name, name)
        try await approveSensitiveUse(session, reason: reason, promptForBiometrics: true)
    }

    public func saveWallet(_ draft: WalletDraft, item: UUID, title: String, tags: [String], session: Session) async throws {
        try await approveSensitiveUse(session, reason: promptText("验证此设备可以查看「%@」的助记词并保存钱包", title))
        try save(draft.verifiedEntry(title: title, tags: tags), item: item, parents: [], session: session)
    }

    /// Verify one snapshot for the entire address index. Never derive a receiving
    /// address from a stale, conflicting or foreign revision supplied by a view.
    public func receiveAddresses(for revisions: [Revision], session: Session) throws -> [UUID: WalletAddresses] {
        let current = Dictionary(uniqueKeysWithValues: try usable(.seed, session).map { ($0.id, $0) })
        var verified: [UUID: WalletAddresses] = [:]
        for revision in revisions {
            try Task.checkCancellation()
            guard let saved = current[revision.id], saved == revision,
                  let entry = saved.value, entry.hasWalletRecoveryVerification else { continue }
            verified[revision.id] = try? entry.checkedWalletAddresses()
        }
        return verified
    }

    public func verifyWalletRecovery(_ revision: Revision, session: Session) async throws {
        guard revision.value?.kind == .seed, revision.value?.walletAddresses != nil else { throw VaultError.invalid }
        var entry = try await revealProtected(revision, session: session)
        _ = try entry.checkedWalletAddresses()
        entry.walletRecoveryVerified = true
        try save(entry, item: revision.item, parents: [revision.id], session: session)
    }
}
