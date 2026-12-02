#if os(macOS)
import Foundation
import VaultCore

enum AssetKind: String, CaseIterable {
    case ssh = "SSH 密钥", login = "登录凭据", hardware = "硬件密钥", note = "安全笔记"

    var symbol: String {
        switch self {
        case .ssh: "terminal"
        case .login: "key"
        case .hardware: "sensor.tag.radiowaves.forward"
        case .note: "note.text"
        }
    }
}

struct Asset: Identifiable {
    var id = UUID()
    let kind: AssetKind
    let title: String
    let subtitle: String
    let note: String
    var favorite = false
}

struct Vault: Identifiable {
    var id = UUID()
    let name: String
    var locked = false
    var items: [Asset] = []
}

struct Snapshot: Identifiable {
    let id = UUID()
    let vault: Vault
    let label: String
    var createdAt = Date()
}

struct DemoLibrary {
    var vaults: [Vault]
    var snapshots: [Snapshot]
    static func nameKey(_ name: String) -> String {
        VaultName.key(name)
    }

    func nameError(_ raw: String) -> String? {
        guard (try? VaultName.display(raw)) != nil else { return VaultError.name.errorDescription }
        let key = Self.nameKey(raw)
        return vaults.contains { Self.nameKey($0.name) == key } ? "这个名称已被使用。" : nil
    }

    init() {
        let work = Vault(name: "工作", locked: true, items: [
            Asset(kind: .ssh, title: "部署签名密钥", subtitle: "Ed25519 · Git", note: "用于发布仓库的 SSH 身份验证，每次签名需要单独授权。", favorite: true),
            Asset(kind: .login, title: "GitHub", subtitle: "github.com", note: "开发团队使用的示例账号。"),
            Asset(kind: .hardware, title: "YubiKey 5C NFC", subtitle: "USB-C · NFC", note: "备用硬件密钥档案。"),
            Asset(kind: .note, title: "部署交接", subtitle: "发布流程", note: "核对测试环境、发布版本及回滚负责人。")
        ])
        vaults = [work, Vault(name: "个人", locked: true)]
        var earlier = work
        earlier.items.append(Asset(kind: .note, title: "上线检查表", subtitle: "备份条目", note: "运行冒烟测试并确认版本。"))
        snapshots = [Snapshot(vault: earlier, label: "本机示例", createdAt: Date().addingTimeInterval(-3600)),
                     Snapshot(vault: Vault(name: "工作", items: [Asset(kind: .note, title: "旧项目", subtitle: "归档", note: "独立来源的记录。")]), label: "其他来源", createdAt: Date().addingTimeInterval(-86400)),
                     Snapshot(vault: Vault(name: "学习"), label: "归档示例")]
    }

    enum Destination {
        case new, locked(index: Int), merge(index: Int, missing: [Asset]), other
    }

    func destination(for snapshot: Snapshot) -> Destination {
        let key = Self.nameKey(snapshot.vault.name)
        if let i = vaults.firstIndex(where: { Self.nameKey($0.name) == key }) {
            guard vaults[i].id == snapshot.vault.id else { return .other }
            guard !vaults[i].locked else { return .locked(index: i) }
            let known = Set(vaults[i].items.map(\.id))
            return .merge(index: i, missing: snapshot.vault.items.filter { !known.contains($0.id) })
        }
        return nameError(snapshot.vault.name) == nil && !vaults.contains(where: { $0.id == snapshot.vault.id }) ? .new : .other
    }

    mutating func restore(_ snapshot: Snapshot, alias: String) -> UUID? {
        switch destination(for: snapshot) {
        case .new:
            var restored = snapshot.vault
            restored.locked = true
            vaults.append(restored)
            return snapshot.vault.id
        case .locked: return nil
        case let .merge(index, missing):
            vaults[index].items.append(contentsOf: missing)
            return vaults[index].id
        case .other:
            guard nameError(alias) == nil else { return nil }
            let fresh = Vault(name: alias.trimmingCharacters(in: .whitespacesAndNewlines), locked: true, items: snapshot.vault.items)
            vaults.append(fresh)
            return fresh.id
        }
    }
}

#endif
