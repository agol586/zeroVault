import Foundation
import CSQLite

final class Database {
    private let handle: OpaquePointer
    init(_ url: URL, create: Bool = false) throws {
        var ptr: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0)
        guard sqlite3_open_v2(url.path, &ptr, flags, nil) == SQLITE_OK, let ptr else {
            sqlite3_close(ptr)
            throw VaultError.io
        }
        handle = ptr
        sqlite3_busy_timeout(ptr, 3000)
        if create { try execute("CREATE TABLE IF NOT EXISTS objects (id TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL)") }
    }
    deinit { sqlite3_close(handle) }
    private func execute(_ sql: String) throws {
        guard sqlite3_exec(handle, sql, nil, nil, nil) == SQLITE_OK else { throw VaultError.io }
    }
    func transaction<T>(account: SyncAccountValidation = .unrestricted, _ action: () throws -> T) throws -> T {
        try execute("BEGIN IMMEDIATE")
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
        guard sqlite3_prepare_v2(handle, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { throw VaultError.io }
        return stmt
    }
    private func bind(_ id: String, _ stmt: OpaquePointer) throws {
        guard sqlite3_bind_text(stmt, 1, id, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)) == SQLITE_OK
        else { throw VaultError.io }
    }
    func put(_ id: String, _ data: Data) throws {
        let stmt = try statement("INSERT OR REPLACE INTO objects (id,data) VALUES (?,?)")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        let status = data.withUnsafeBytes {
            sqlite3_bind_blob(stmt, 2, $0.baseAddress, Int32($0.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        }
        guard status == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE else { throw VaultError.io }
    }
    func remove(_ id: String) throws {
        let stmt = try statement("DELETE FROM objects WHERE id=?")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        guard sqlite3_step(stmt) == SQLITE_DONE else { throw VaultError.io }
    }
    func optional(_ id: String) throws -> Data? {
        let stmt = try statement("SELECT data FROM objects WHERE id=?")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW: return Data(bytes: sqlite3_column_blob(stmt, 0), count: Int(sqlite3_column_bytes(stmt, 0)))
        default: throw VaultError.io
        }
    }
    func read(_ id: String) throws -> Data {
        let stmt = try statement("SELECT data FROM objects WHERE id=?")
        defer { sqlite3_finalize(stmt) }
        try bind(id, stmt)
        guard sqlite3_step(stmt) == SQLITE_ROW else { throw VaultError.io }
        return Data(bytes: sqlite3_column_blob(stmt, 0), count: Int(sqlite3_column_bytes(stmt, 0)))
    }
    func cloudState() throws -> Data? {
        try execute("CREATE TABLE IF NOT EXISTS cloud_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL)")
        let stmt = try statement("SELECT data FROM cloud_state WHERE singleton=1")
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW: return Data(bytes: sqlite3_column_blob(stmt, 0), count: Int(sqlite3_column_bytes(stmt, 0)))
        default: throw VaultError.io
        }
    }
    func setCloudState(_ data: Data) throws {
        let stmt = try statement("INSERT OR REPLACE INTO cloud_state VALUES (1,?)")
        defer { sqlite3_finalize(stmt) }
        let result = data.withUnsafeBytes {
            sqlite3_bind_blob(stmt, 1, $0.baseAddress, Int32($0.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        }
        guard result == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE else { throw VaultError.io }
    }
    private func prepareDeviceAuthorizationTable() throws {
        try execute("CREATE TABLE IF NOT EXISTS device_authorization (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL)")
    }
    func deviceAuthorization() throws -> Data? {
        try prepareDeviceAuthorizationTable()
        let stmt = try statement("SELECT data FROM device_authorization WHERE singleton=1")
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW: return Data(bytes: sqlite3_column_blob(stmt, 0), count: Int(sqlite3_column_bytes(stmt, 0)))
        default: throw VaultError.io
        }
    }
    func setDeviceAuthorization(_ data: Data) throws {
        try prepareDeviceAuthorizationTable()
        let stmt = try statement("INSERT OR REPLACE INTO device_authorization VALUES (1,?)")
        defer { sqlite3_finalize(stmt) }
        let result = data.withUnsafeBytes {
            sqlite3_bind_blob(stmt, 1, $0.baseAddress, Int32($0.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        }
        guard result == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE else { throw VaultError.io }
    }
    func sshAudit() throws -> Data? {
        let table = try statement("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ssh_audit'")
        defer { sqlite3_finalize(table) }
        switch sqlite3_step(table) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW: break
        default: throw VaultError.io
        }
        let stmt = try statement("SELECT data FROM ssh_audit WHERE singleton=1")
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW:
            let count = Int(sqlite3_column_bytes(stmt, 0))
            if count == 0 { return Data() }
            guard let bytes = sqlite3_column_blob(stmt, 0) else { throw VaultError.io }
            return Data(bytes: bytes, count: count)
        default: throw VaultError.io
        }
    }
    func setSSHAudit(_ data: Data) throws {
        try execute("CREATE TABLE IF NOT EXISTS ssh_audit (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL)")
        let stmt = try statement("INSERT OR REPLACE INTO ssh_audit VALUES (1,?)")
        defer { sqlite3_finalize(stmt) }
        let status = data.withUnsafeBytes {
            sqlite3_bind_blob(stmt, 1, $0.baseAddress, Int32($0.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        }
        guard status == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE else { throw VaultError.io }
    }

    func preserveDamagedSSHAudit() throws {
        try execute("CREATE TABLE IF NOT EXISTS ssh_audit_archive (id INTEGER PRIMARY KEY, data BLOB NOT NULL)")
        try execute("INSERT INTO ssh_audit_archive(data) SELECT data FROM ssh_audit WHERE singleton=1")
        guard sqlite3_changes(handle) == 1 else { throw VaultError.changed }
    }

    func hasArchivedSSHAudit() throws -> Bool {
        // Created atomically with the first archived record, and retained across client upgrades.
        let stmt = try statement("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ssh_audit_archive'")
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_ROW: return true
        case SQLITE_DONE: return false
        default: throw VaultError.io
        }
    }
    /// Single-row sealed blobs for local CLI state. `table` is always a compile-time constant.
    func localBlob(_ table: String) throws -> Data? {
        let exists = try statement("SELECT 1 FROM sqlite_master WHERE type='table' AND name='" + table + "'")
        defer { sqlite3_finalize(exists) }
        switch sqlite3_step(exists) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW: break
        default: throw VaultError.io
        }
        let stmt = try statement("SELECT data FROM " + table + " WHERE singleton=1")
        defer { sqlite3_finalize(stmt) }
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return nil
        case SQLITE_ROW:
            let count = Int(sqlite3_column_bytes(stmt, 0))
            guard count > 0, let bytes = sqlite3_column_blob(stmt, 0) else { throw VaultError.authentication }
            return Data(bytes: bytes, count: count)
        default: throw VaultError.io
        }
    }
    func setLocalBlob(_ table: String, _ data: Data) throws {
        try execute("CREATE TABLE IF NOT EXISTS " + table + " (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL)")
        let stmt = try statement("INSERT OR REPLACE INTO " + table + " VALUES (1,?)")
        defer { sqlite3_finalize(stmt) }
        let status = data.withUnsafeBytes {
            sqlite3_bind_blob(stmt, 1, $0.baseAddress, Int32($0.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        }
        guard status == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE else { throw VaultError.io }
    }
    func revisions(_ consume: (String, Data) throws -> Void) throws {
        let stmt = try statement("SELECT id,data FROM objects WHERE id NOT IN ('header','name','cloud-inbox')")
        defer { sqlite3_finalize(stmt) }
        var step = sqlite3_step(stmt)
        while step == SQLITE_ROW {
            try consume(String(cString: sqlite3_column_text(stmt, 0)),
                        Data(bytes: sqlite3_column_blob(stmt, 1), count: Int(sqlite3_column_bytes(stmt, 1))))
            step = sqlite3_step(stmt)
        }
        guard step == SQLITE_DONE else { throw VaultError.io }
    }
}
