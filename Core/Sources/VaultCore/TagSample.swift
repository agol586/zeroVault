#if DEBUG
import CryptoKit
import Foundation

extension OfflineStore {
    /// Ephemeral synthetic data for exploring tags in the Debug app.
    public static func tagSample() async throws -> (OfflineStore, Session, UUID) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = try OfflineStore(directory: directory, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "工程团队 · 示例", password: "tag-demo-passphrase")
        let rows: [(Entry.Kind, String, String, [String])] = [
            (.login, "代码托管", "synthetic-login", ["工程", "生产"]),
            (.note, "服务上线清单", "核对测试环境、变更记录和回滚步骤。", ["运维", "生产"]),
            (.environment, "本地开发环境", "APP_MODE=demo", ["工程", "开发"]),
            (.token, "流水线令牌", "synthetic-token", ["工程", "自动化", "开发"]),
            (.note, "交接备忘", "待整理的示例笔记。", [])
        ]
        let selected = UUID()
        for (index, row) in rows.enumerated() {
            var entry = Entry(kind: row.0, title: row.1, secret: row.2)
            entry.tags = row.3
            if entry.kind == .login {
                entry.username = "developer@example.test"
                entry.service = "example.test"
            }
            try await store.save(entry, item: index == 0 ? selected : UUID(), parents: [], session: session)
        }
        return (store, session, selected)
    }

    /// Isolated data for walking through the native Pro workspace.
    public static func proSample() async throws -> (OfflineStore, Session, UUID) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = try OfflineStore(directory: directory, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "ZeroVault Pro · 示例", password: "pro-demo-passphrase")
        let wallet = UUID()
        for (count, name) in [(24, "Main Cold Treasury"), (12, "DeFi Hot Wallet")] {
            let placeholder = Array(repeating: "DEMO", count: count).joined(separator: " ")
            var entry = Entry(kind: .seed, title: name + " (" + String(count) + "-Word BIP-39)", secret: placeholder)
            entry.isFavorite = count == 24
            try await store.save(entry, item: count == 24 ? wallet : UUID(), parents: [], session: session)
        }

        for (name, domain, user) in [("GitHub (Personal)", "github.example.test", "alex"),
                                      ("AWS Root Console", "aws.example.test", "infra"),
                                      ("Cloudflare Dashboard", "cloudflare.example.test", "ops")] {
            var login = Entry(kind: .login, title: name, username: user + "@example.test", secret: "synthetic-" + user)
            login.service = domain
            login.isFavorite = user == "alex"
            try await store.save(login, item: UUID(), parents: [], session: session)
            if user == "alex" {
                var factor = Entry(kind: .totp, title: "GitHub · MFA", username: login.username, secret: "JBSWY3DPEHPK3PXP")
                factor.service = domain
                try await store.save(factor, item: UUID(), parents: [], session: session)
            }
        }
        var ssh = Entry(kind: .ssh, title: "Deploy Homelab Cluster (Ed25519)", secret: try SSHIdentity.generate(.ed25519))
        ssh.sshComment = "homelab.example.test"
        let passkey = try VaultPasskey(rp: "linear.example.test", userHandle: Data("sample".utf8))
        var credential = try passkey.entry(user: "alex@example.test")
        credential.title = "Linear Workspace"
        var hardware = Entry(kind: .hardware, title: "YubiKey 5C NFC (Primary)", secret: "")
        var inventory = HardwareInventory()
        inventory.serial = "DEMO-2481"
        inventory.services = "FIDO2 / PIV / OATH"
        hardware.hardware = inventory
        let environment = Entry(kind: .environment, title: "Production Stripe & OpenAI Keys", secret: "APP_MODE=demo\nREGION=example")
        for entry in [ssh, credential, hardware, environment] {
            try await store.save(entry, item: UUID(), parents: [], session: session)
        }

        if OfflineStore.biometricsAvailable {
            let item = UUID(), title = "MacBook Pro M4 — Production Bastion"
            if let key = try? await store.generateHardwareSSHKey(session, title: title) {
                try await store.save(Entry(kind: .ssh, title: title, secret: key), item: item, parents: [], session: session)
                return (store, session, item)
            }
        }
        return (store, session, wallet)
    }
}
#endif
