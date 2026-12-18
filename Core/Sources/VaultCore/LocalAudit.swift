import CryptoKit
import Foundation

public enum AuditSource: String, Sendable {
    case ssh = "ssh_audit"
    case access = "cli_audit"
}

public struct DamagedAudit: Identifiable, Equatable, Sendable {
    public let source: AuditSource
    fileprivate let box: UUID
    fileprivate let fingerprint: Data
    public var id: AuditSource { source }
}

public enum AuditHistory<Event: Equatable & Sendable>: Equatable, Sendable {
    case available(events: [Event], hasArchivedHistory: Bool)
    case damaged(DamagedAudit)

    public var events: [Event]? {
        guard case let .available(events, _) = self else { return nil }
        return events
    }
}

protocol LocalLog: Codable {
    init()
    static var table: String { get }
    static var domain: String { get }
    var version: Int { get }
}

protocol AuditLog: LocalLog {
    associatedtype Event: Equatable & Sendable
    static var source: AuditSource { get }
    var events: [Event] { get }
}

extension AuditLog {
    static var table: String { source.rawValue }
}

struct SSHAuditLog: AuditLog {
    static let source = AuditSource.ssh
    static let domain = "ssh-audit/1/"
    var version = 1
    var events: [SSHSigningEvent] = []
}

struct AccessAuditLog: AuditLog {
    static let source = AuditSource.access
    static let domain = "cli-audit/1/"
    var version = 1
    var events: [CLIAuditEvent] = []
    enum CodingKeys: String, CodingKey { case version, events = "items" }
}

extension VaultStore {
    private func logKey<T: LocalLog>(_ type: T.Type, box: Box) -> (SymmetricKey, String) {
        let domain = T.domain + box.id.uuidString
        return (HKDF<SHA256>.deriveKey(inputKeyMaterial: directoryKey, info: Data(domain.utf8), outputByteCount: 32), domain)
    }

    private func decodeLog<T: LocalLog>(_ type: T.Type, data: Data?, box: Box) throws -> T {
        guard let data else { return T() }
        let (key, domain) = logKey(type, box: box)
        let log = try JSONDecoder().decode(type, from: Cipher.open(data, key: key, domain: domain))
        guard log.version == 1 else { throw VaultError.version }
        return log
    }

    func readLog<T: LocalLog>(_ type: T.Type, db: Database, box: Box) throws -> T {
        try decodeLog(type, data: db.localBlob(T.table), box: box)
    }

    func writeLog<T: LocalLog>(_ log: T, db: Database, box: Box) throws {
        let (key, domain) = logKey(T.self, box: box)
        try db.setLocalBlob(T.table, Cipher.seal(JSONEncoder().encode(log), key: key, domain: domain))
    }

    func auditHistory<T: AuditLog>(_ type: T.Type, box: Box,
                                   including: (T.Event) -> Bool = { _ in true }) throws -> AuditHistory<T.Event> {
        let db = try Database(url(box.name))
        let data = try db.auditData(T.source)
        let log: T
        do {
            log = try decodeLog(type, data: data, box: box)
        } catch VaultError.authentication {
            guard let data else { throw VaultError.authentication }
            return .damaged(DamagedAudit(source: T.source, box: box.id, fingerprint: Data(SHA256.hash(data: data))))
        }
        return .available(events: log.events.filter(including), hasArchivedHistory: try db.hasArchivedAudit(T.source))
    }

    public func recoverAuditHistory(_ preview: DamagedAudit, session: Session, password: String) throws {
        let box = session.box
        let vek = try key(session)
        let db = try Database(url(box.name))
        try db.transaction {
            let master = try readHeader(db, box: box).master
            guard try masterKey(master, for: box, password: password) == vek else { throw VaultError.authentication }
            guard preview.box == box.id, let current = try db.auditData(preview.source),
                  Data(SHA256.hash(data: current)) == preview.fingerprint else { throw VaultError.changed }
            switch preview.source {
            case .ssh: try restartAudit(SSHAuditLog.self, current: current, db: db, box: box)
            case .access: try restartAudit(AccessAuditLog.self, current: current, db: db, box: box)
            }
        }
    }

    private func restartAudit<T: AuditLog>(_ type: T.Type, current: Data, db: Database, box: Box) throws {
        do {
            _ = try decodeLog(type, data: current, box: box)
            throw VaultError.changed
        } catch VaultError.authentication {
            try db.preserveDamagedAudit(T.source)
            try writeLog(T(), db: db, box: box)
        }
    }
}
