import CryptoKit
import Foundation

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
        let username: Data
        init?(_ entry: Entry) {
            guard let domain = entry.service.flatMap({ try? CredentialDomain.normalize($0) }) else { return nil }
            let username = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !username.isEmpty else { return nil }
            self.domain = domain
            self.username = Data(username.utf8)
        }
    }

    /// Use the same account normalization for MFA setup and matching.
    public static func mfaAccount(for login: Entry) -> (domain: String, username: String)? {
        guard login.kind == .login, let account = Account(login) else { return nil }
        return (account.domain, String(decoding: account.username, as: UTF8.self))
    }

    /// Both direct and account-linked codes require one unchanged source revision.
    public static func timeCode(for source: Revision, in heads: [Revision]) -> (revisionID: UUID, token: TimeCode)? {
        guard let entry = source.value, entry.kind == .login || entry.kind == .totp else { return nil }
        let groups = Dictionary(grouping: heads, by: \.item)
        guard groups[source.item] == [source] else { return nil }
        if entry.kind == .totp {
            guard let token = try? TimeCode(entry.secret) else { return nil }
            return (source.id, token)
        }
        guard let account = Account(entry) else { return nil }
        var match: Revision?
        for revisions in groups.values {
            guard revisions.count == 1, let candidate = revisions.first, let token = candidate.value,
                  token.kind == .totp, Account(token) == account else { continue }
            guard match == nil else { return nil }
            match = candidate
        }
        guard let match, let value = match.value, let token = try? TimeCode(value.secret) else { return nil }
        return (match.id, token)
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
}
