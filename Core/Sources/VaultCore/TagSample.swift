#if DEBUG
import CryptoKit
import Foundation

extension OfflineStore {
    /// Ephemeral synthetic data for the native UI test build.
    public static func tagSample() async throws -> (OfflineStore, Session, UUID) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = try OfflineStore(directory: directory, directoryKey: SymmetricKey(size: .bits256))
        let session = try await store.createAndUnlock(name: "工程团队 · 示例", password: "tag-demo")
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
}
#endif
