import Darwin
import Foundation

/// Bounds retained data and passes the remaining capacity to asset readers before they allocate.
struct CloudRevisionBuffer {
    static let recordLimit = 16 * 1024 * 1024
    static let batchLimit = 64 * 1024 * 1024
    static let countLimit = 16_384

    private let recordLimit: Int
    private let countLimit: Int
    private var remaining: Int
    private(set) var records: [UUID: Data] = [:]

    init(records: [UUID: Data] = [:], recordLimit: Int = Self.recordLimit, batchLimit: Int = Self.batchLimit,
         countLimit: Int = Self.countLimit) throws {
        self.recordLimit = recordLimit
        self.countLimit = countLimit
        remaining = batchLimit
        guard records.count <= countLimit else { throw VaultSyncError.sizeLimit }
        for (id, bytes) in records {
            try insert(id) { _ in bytes }
        }
    }

    init(records: [UUID: Data] = [:], limit: SyncBatchLimit) throws {
        try self.init(records: records, recordLimit: limit.recordBytes, batchLimit: limit.batchBytes, countLimit: limit.count)
    }

    mutating func insert(_ id: UUID, read: (Int) throws -> Data) throws {
        let existing = records[id]
        guard existing != nil || records.count < countLimit else { throw VaultSyncError.sizeLimit }
        let capacity = existing?.count ?? min(remaining, recordLimit)
        guard capacity > 0 else { throw VaultSyncError.sizeLimit }
        let bytes = try read(capacity)
        guard !bytes.isEmpty else { throw VaultSyncError.record }
        guard bytes.count <= capacity else { throw VaultSyncError.sizeLimit }
        if let existing {
            guard existing == bytes else { throw VaultSyncError.record }
            return
        }
        remaining -= bytes.count
        records[id] = bytes
    }

    mutating func insert(_ id: UUID, read: (Int) async throws -> Data) async throws {
        let existing = records[id]
        guard existing != nil || records.count < countLimit else { throw VaultSyncError.sizeLimit }
        let capacity = existing?.count ?? min(remaining, recordLimit)
        guard capacity > 0 else { throw VaultSyncError.sizeLimit }
        let bytes = try await read(capacity)
        try insert(id) { _ in bytes }
    }

    static func readAsset(_ url: URL, limit: Int) throws -> Data {
        guard url.isFileURL, limit > 0, limit <= recordLimit else { throw VaultSyncError.sizeLimit }
        let fd = url.withUnsafeFileSystemRepresentation { path in
            guard let path else { return Int32(-1) }
            return Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        }
        guard fd >= 0 else { throw VaultSyncError.record }
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? input.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { throw VaultSyncError.record }
        guard info.st_size <= limit else { throw VaultSyncError.sizeLimit }
        let bytes = try input.read(upToCount: limit + 1) ?? Data()
        guard bytes.count <= limit else { throw VaultSyncError.sizeLimit }
        return bytes
    }
}
