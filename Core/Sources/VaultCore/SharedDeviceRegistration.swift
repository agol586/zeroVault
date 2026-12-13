import Foundation
@preconcurrency import LocalAuthentication
import Security
import os

/// Invalidation and a SQLite commit take the same lock. A keychain prompt also ends with its session.
final class SharedSessionGate: Sendable {
    private struct State {
        var valid = true
        var contexts: [ObjectIdentifier: LAContext] = [:]
        var readers: [UUID: SharedDeviceIdentity] = [:]
    }
    private let state = OSAllocatedUnfairLock(initialState: State())

    func beginAuthentication(reason: String) throws -> LAContext {
        let context = LAContext()
        context.localizedReason = reason
        try state.withLockUnchecked {
            guard $0.valid else { throw VaultError.locked }
            $0.contexts[ObjectIdentifier(context)] = context
        }
        return context
    }

    func finish(_ context: LAContext) {
        state.withLockUnchecked { $0.contexts[ObjectIdentifier(context)] = nil }
        context.invalidate()
    }

    // Keep the authorized key revocable while the Viewer waits for the latest online directory.
    func holdReader(_ device: SharedDeviceIdentity) throws -> UUID {
        let id = UUID()
        try state.withLock {
            guard $0.valid else { throw VaultError.locked }
            $0.readers[id] = device
        }
        return id
    }

    @discardableResult
    func takeReader(_ id: UUID) -> SharedDeviceIdentity? {
        state.withLock { $0.readers.removeValue(forKey: id) }
    }

    func invalidate() {
        let contexts = state.withLockUnchecked {
            $0.valid = false
            $0.readers.removeAll()
            let contexts = Array($0.contexts.values)
            $0.contexts.removeAll()
            return contexts
        }
        contexts.forEach { $0.invalidate() }
    }

    func validation(account: SyncAccountValidation) -> SyncAccountValidation {
        SyncAccountValidation { publish in
            try account {
                try self.state.withLockUnchecked { current in
                    guard current.valid else { throw VaultError.locked }
                    try Task.checkCancellation()
                    try publish()
                }
            }
        }
    }
}

struct SharedIdentityStore: Sendable {
    var insert: @Sendable (SharedDeviceIdentity) throws -> Void
    var read: @Sendable (UUID, LAContext) throws -> SharedDeviceIdentity

    var discard: @Sendable (UUID) -> Void

    private static func query(_ id: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "ZeroVault") + ".shared-device.v1",
         kSecAttrAccount as String: id.uuidString, kSecUseDataProtectionKeychain as String: true]
    }

    static let keychain = Self(insert: { identity in
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                        .userPresence, nil) else { throw VaultError.keychain }
        var item = query(identity.deviceID)
        var archive = try identity.archive()
        defer { archive.resetBytes(in: 0..<archive.count) }
        item[kSecAttrAccessControl as String] = acl
        item[kSecValueData as String] = archive
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw VaultError.keychain }
    }, read: { id, context in
        var item = query(id)
        item[kSecUseAuthenticationContext as String] = context
        item[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &result)
        guard status == errSecSuccess, var data = result as? Data else { throw VaultError.authentication }
        defer { data.resetBytes(in: 0..<data.count) }
        return try SharedDeviceIdentity(archive: data)
    }, discard: { id in
        SecItemDelete(query(id) as CFDictionary)
    })
}
