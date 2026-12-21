import Foundation
import CSQLite

final class Database {
    private let handle: OpaquePointer
    init(_ url: URL, create: Bool = false) throws {
        var ptr: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0)
        let status = sqlite3_open_v2(url.path, &ptr, flags, nil)
        guard status == SQLITE_OK, let ptr else {
            sqlite3_close(ptr)
            throw Self.failure(status)
        }
        handle = ptr
        sqlite3_busy_timeout(ptr, 3000)
        if create { try execute("CREATE TABLE IF NOT EXISTS objects (id TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL)") }
    }
    deinit { sqlite3_close(handle) }
    // Preserve actionable storage errors without exposing SQL, paths or stored values.
    private static func failure(_ status: Int32) -> Error {
        if status == SQLITE_FULL { return CocoaError(.fileWriteOutOfSpace) }
        return VaultError.io
    }

    private func check(_ status: Int32, expecting expected: Int32 = SQLITE_OK) throws {
        guard status == expected else { throw Self.failure(status) }
    }

    func execute(_ sql: String) throws {
        try check(sqlite3_exec(handle, sql, nil, nil, nil))
    }
    func transaction<T>(account: SyncAccountValidation = .unrestricted, _ action: () throws -> T) throws -> T {
        try transaction(begin: "BEGIN IMMEDIATE", account: account, action)
    }

    private func transaction<T>(begin: String, account: SyncAccountValidation, _ action: () throws -> T) throws -> T {
        try execute(begin)
        do {
            let result = try action()
            try account { try execute("COMMIT") }
            return result
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }
    private func statement(_ sql: String) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        try check(sqlite3_prepare_v2(handle, sql, -1, &stmt, nil))
        guard let stmt else { throw VaultError.io }
        return stmt
    }
    // Only compare readings on the same connection. This tracks commits by other connections.
    func dataVersion() throws -> Int64 {
        let stmt = try statement("PRAGMA data_version")
        defer { sqlite3_finalize(stmt) }
        try check(sqlite3_step(stmt), expecting: SQLITE_ROW)
        return sqlite3_column_int64(stmt, 0)
    }
    private func bind(_ id: String, _ stmt: OpaquePointer) throws {
        try check(sqlite3_bind_text(stmt, 1, id, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)))
    }
    private func write(_ data: Data, to stmt: OpaquePointer, at index: Int32) throws {
        guard let count = Int32(exactly: data.count) else { throw VaultError.io }
        try check(data.withUnsafeBytes {
            sqlite3_bind_blob(stmt, index, $0.baseAddress, count, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        })
        try check(sqlite3_step(stmt), expecting: SQLITE_DONE)
    }
    func put(_ id: String, _ data: Data) throws {
        let stmt = try statement("INSERT OR REPLACE INTO objects (id,data) VALUES (?,?)")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        try write(data, to: stmt, at: 2)
    }
    func remove(_ id: String) throws {
        let stmt = try statement("DELETE FROM objects WHERE id=?")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        try check(sqlite3_step(stmt), expecting: SQLITE_DONE)
    }
    func hasCloudInbox() throws -> Bool {
        let stmt = try statement("SELECT EXISTS(SELECT 1 FROM objects WHERE id='cloud-inbox')")
        defer { sqlite3_finalize(stmt) }
        try check(sqlite3_step(stmt), expecting: SQLITE_ROW)
        return sqlite3_column_int(stmt, 0) != 0
    }
    func optional(_ id: String) throws -> Data? {
        let stmt = try statement("SELECT data FROM objects WHERE id=?")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW: return Data(bytes: sqlite3_column_blob(stmt, 0), count: Int(sqlite3_column_bytes(stmt, 0)))
        case let status: throw Self.failure(status)
        }
    }
    func read(_ id: String) throws -> Data {
        guard let data = try optional(id) else { throw VaultError.io }
        return data
    }
    func cloudState() throws -> Data? { try rawLocalBlob("cloud_state") }
    func setCloudState(_ data: Data) throws { try setLocalBlob("cloud_state", data) }

    func clearCloudState() throws {
        try remove("cloud-inbox")
        try execute("DELETE FROM cloud_state WHERE singleton=1")
        guard sqlite3_changes(handle) == 1 else { throw VaultError.changed }
    }

    func deviceAuthorization() throws -> Data? { try rawLocalBlob("device_authorization") }
    func setDeviceAuthorization(_ data: Data) throws { try setLocalBlob("device_authorization", data) }

    func auditData(_ source: AuditSource) throws -> Data? { try rawLocalBlob(source.rawValue) }

    func preserveDamagedAudit(_ source: AuditSource) throws {
        let table = source.rawValue
        try execute("CREATE TABLE IF NOT EXISTS \(table)_archive (id INTEGER PRIMARY KEY, data BLOB NOT NULL)")
        try execute("INSERT INTO \(table)_archive(data) SELECT data FROM \(table) WHERE singleton=1")
        guard sqlite3_changes(handle) == 1 else { throw VaultError.changed }
    }

    func hasArchivedAudit(_ source: AuditSource) throws -> Bool {
        // Created atomically with the first archived record, and retained across client upgrades.
        try hasTable(source.rawValue + "_archive")
    }

    private func hasTable(_ name: String) throws -> Bool {
        let stmt = try statement("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?")
        defer { sqlite3_finalize(stmt) }
        try bind(name, stmt)
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        case let status: throw Self.failure(status)
        }
    }
    func localBlob(_ table: String) throws -> Data? {
        let data = try rawLocalBlob(table)
        guard data?.isEmpty != true else { throw VaultError.authentication }
        return data
    }

    /// Repair previews must distinguish a missing row from a damaged, empty blob.
    /// Only writes create the table. Table names are internal constants.
    private func rawLocalBlob(_ table: String) throws -> Data? {
        guard try hasTable(table) else { return nil }
        let stmt = try statement("SELECT data FROM " + table + " WHERE singleton=1")
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW:
            let count = Int(sqlite3_column_bytes(stmt, 0))
            if count == 0 { return Data() }
            guard let bytes = sqlite3_column_blob(stmt, 0) else { throw VaultError.io }
            return Data(bytes: bytes, count: count)
        case let status: throw Self.failure(status)
        }
    }
    func setLocalBlob(_ table: String, _ data: Data) throws {
        try execute("CREATE TABLE IF NOT EXISTS " + table + " (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL)")
        let stmt = try statement("INSERT OR REPLACE INTO " + table + " VALUES (1,?)")
        defer { sqlite3_finalize(stmt) }
        try write(data, to: stmt, at: 1)
    }
    /// Reuse an enclosing transaction so metadata and revision rows share a snapshot.
    func readSnapshot<T>(_ action: () throws -> T) throws -> T {
        if sqlite3_get_autocommit(handle) == 0 { return try action() }
        return try transaction(begin: "BEGIN", account: .unrestricted, action)
    }

    func requireTransaction() throws {
        guard sqlite3_get_autocommit(handle) == 0 else { throw VaultError.invalid }
    }

    func revisions(_ consume: (String, Data) throws -> Void) throws {
        let stmt = try statement("SELECT id,data FROM objects WHERE id NOT IN ('header','name','cloud-inbox')")
        defer { sqlite3_finalize(stmt) }
        var step = sqlite3_step(stmt)
        while step == SQLITE_ROW {
            let data = sqlite3_column_blob(stmt, 1).map { Data(bytes: $0, count: Int(sqlite3_column_bytes(stmt, 1))) }
            try consume(String(cString: sqlite3_column_text(stmt, 0)), data ?? Data())
            step = sqlite3_step(stmt)
        }
        try check(step, expecting: SQLITE_DONE)
    }
}
