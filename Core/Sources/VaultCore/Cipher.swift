import CryptoKit
import Foundation
import Security
import CArgon2

enum Cipher {
    static func random(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw VaultError.io }
        return data
    }

    static func derive(_ password: String, salt: Data, memory: UInt32 = 65536, rounds: UInt32 = 3,
                       lanes: UInt32 = 4) throws -> SymmetricKey {
        guard !password.isEmpty else { throw VaultError.password }
        var bytes = Data(password.utf8)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        var result = Data(count: 32)
        defer { result.resetBytes(in: 0..<result.count) }
        let status = bytes.withUnsafeBytes { pass in
            salt.withUnsafeBytes { s in
                result.withUnsafeMutableBytes { out in
                    argon2id_hash_raw(rounds, memory, lanes, pass.baseAddress, pass.count,
                                      s.baseAddress, s.count, out.baseAddress, out.count)
                }
            }
        }
        guard status == ARGON2_OK.rawValue else { throw VaultError.invalid }
        return SymmetricKey(data: result)
    }

    static func seal(_ data: Data, key: SymmetricKey, domain: String) throws -> Data {
        guard let combined = try AES.GCM.seal(data, using: key, authenticating: Data(domain.utf8)).combined
        else { throw VaultError.invalid }
        return combined
    }
    static func open(_ data: Data, key: SymmetricKey, domain: String) throws -> Data {
        do {
            return try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key, authenticating: Data(domain.utf8))
        } catch { throw VaultError.authentication }
    }
}

public enum VaultPasswordPolicy {
    public static let minimumLength = 15
    public static var requirements: String { "请使用至少 \(minimumLength) 个字符，避开常见口令、简单重复和连续序列。" }

    private static let common: Set<String> = [
        "passwordpassword", "passwordpasswordpassword", "password123456789",
        "password1234567890", "123456789password", "qwertyuiopasdfgh", "qwertyuiopasdfghjkl",
        "letmeinletmeinletmein", "changemechangeme", "zerovaultzerovault"
    ]

    /// The key derivation input is the original UTF-8 sequence.
    public static func matches(_ password: String, confirmation: String) -> Bool {
        password.utf8.elementsEqual(confirmation.utf8)
    }

    public static func accepts(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.lowercased()
        return trimmed.unicodeScalars.count >= minimumLength && !common.contains(candidate) &&
            PasswordAudit.pattern(in: candidate) == nil
    }

    static func validate(_ value: String) throws {
        guard accepts(value) else { throw VaultError.weakPassword }
    }
}

struct Envelope: Codable, Equatable {
    let version: Int
    struct Parameters: Codable, Equatable {
        let algorithm: String
        let version: Int
        let memoryKiB: UInt32
        let rounds: UInt32
        let lanes: UInt32
        static let v1 = Parameters(algorithm: "argon2id", version: 19, memoryKiB: 65536, rounds: 3, lanes: 4)
    }
    let parameters: Parameters
    let salt: Data
    let sealed: Data

    init(_ clear: Data, password: String, domain: String) throws {
        version = 1
        parameters = .v1
        salt = try Cipher.random(16)
        sealed = try Cipher.seal(clear, key: Cipher.derive(password, salt: salt), domain: domain)
    }

    func validateFormat() throws {
        guard version == 1 else { throw VaultError.version }
        guard parameters == .v1, salt.count == 16 else { throw VaultError.invalid }
    }

    func open(password: String, domain: String) throws -> Data {
        try validateFormat()
        return try Cipher.open(sealed, key: Cipher.derive(password, salt: salt), domain: domain)
    }
}

enum DirectoryKey {
    static func load(service: String, group: String? = nil) throws -> SymmetricKey {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: "directory"]
        if let group {
            query[kSecAttrAccessGroup as String] = group
            query[kSecUseDataProtectionKeychain as String] = true
        }
        var lookup = query
        lookup[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &value)
        if status == errSecSuccess, let data = value as? Data, data.count == 32 { return SymmetricKey(data: data) }
        guard status == errSecItemNotFound else { throw VaultError.keychain }
        var create = query
        let data = try Cipher.random(32)
        create[kSecValueData as String] = data
        create[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        switch SecItemAdd(create as CFDictionary, nil) {
        case errSecSuccess: return SymmetricKey(data: data)
        case errSecDuplicateItem: // Another process published the key after the lookup.
            guard SecItemCopyMatching(lookup as CFDictionary, &value) == errSecSuccess,
                  let existing = value as? Data, existing.count == 32 else { throw VaultError.keychain }
            return SymmetricKey(data: existing)
        default: throw VaultError.keychain
        }
    }
}
