import CryptoKit
import Darwin
import Foundation

extension PasswordAudit {
    public enum RangeError: LocalizedError {
        case missing, invalid, unavailable
        public var errorDescription: String? {
            switch self {
            case .missing: "所选目录缺少此密码的前缀文件，无法完成检查。"
            case .invalid: "哈希范围文件为空、过大或格式有误，无法完成检查。"
            case .unavailable: "无法完整读取哈希文件，请检查文件权限并在更新完成后重试。"
            }
        }
    }
    private static func hash(_ password: String) -> String {
        Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
    }
    private static let rangeLimit = 4 * 1024 * 1024

    // Accept range responses and full SHA-1 rows in a per-prefix offline export.
    private static func match(_ data: Data, hash: String) throws -> Int {
        guard !data.isEmpty, data.count <= rangeLimit, let body = String(data: data, encoding: .ascii) else { throw RangeError.invalid }
        // Do not allocate an array of substrings for an untrusted response.
        var remaining = body.drop(while: \.isNewline)
        guard !remaining.isEmpty else { throw RangeError.invalid }
        let prefix = hash.prefix(5), suffix = hash.dropFirst(5)
        // The integrity decision must not depend on the password being checked.
        var seen = Set<Substring>()
        var found = 0
        while !remaining.isEmpty {
            try Task.checkCancellation()
            // At most 40 hex characters, a colon and a 19-digit Int.
            let row = remaining.prefix(61).prefix { !$0.isNewline }
            guard row.utf8.count <= 60 else { throw RangeError.invalid }
            remaining = remaining[row.endIndex...].drop(while: \.isNewline)
            let parts = row.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, parts[1].utf8.allSatisfy({ (48...57).contains($0) }), let count = Int(parts[1]) else { throw RangeError.invalid }
            let key = parts[0].uppercased()
            guard (key.utf8.count == 35 || (key.utf8.count == 40 && key.hasPrefix(prefix))),
                  key.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) }) else { throw RangeError.invalid }
            let normalized = key.suffix(35)
            guard seen.insert(normalized).inserted else { throw RangeError.invalid }
            if normalized == suffix { found = count }
        }
        return found
    }

    public static func offlineBreachCount(password: String, directory: URL) async throws -> Int {
        guard !password.isEmpty, directory.isFileURL else { throw RangeError.invalid }
        try Task.checkCancellation()
        let digest = hash(password)
        let file = directory.appendingPathComponent(String(digest.prefix(5)) + ".txt")
        let data = try readRange(file)
        return try match(data, hash: digest)
    }

    static func readRange(_ file: URL, read: (FileHandle, Int) throws -> Data? = {
        try $0.read(upToCount: $1)
    }) throws -> Data {
        let fd = try file.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { throw RangeError.invalid }
            let descriptor = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            if descriptor >= 0 { return descriptor }
            let reason = errno
            switch reason {
            case ENOENT: throw RangeError.missing
            case ELOOP: throw RangeError.invalid
            default: throw RangeError.unavailable
            }
        }
        let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? input.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0, info.st_size <= rangeLimit else { throw RangeError.invalid }
        var data = Data()
        while data.count < info.st_size {
            try Task.checkCancellation()
            let chunkSize = min(64 * 1024, Int(info.st_size) - data.count)
            guard let chunk = try? read(input, chunkSize), !chunk.isEmpty else {
                try Task.checkCancellation()
                throw RangeError.unavailable
            }
            data.append(chunk)
        }
        try Task.checkCancellation()
        // A directory update may replace the file while the old descriptor still reads successfully.
        var current = stat()
        guard file.withUnsafeFileSystemRepresentation({ path in
            guard let path else { return false }
            return lstat(path, &current) == 0
        }), info.st_dev == current.st_dev, info.st_ino == current.st_ino,
            info.st_size == current.st_size, data.count == info.st_size,
            info.st_mtimespec.tv_sec == current.st_mtimespec.tv_sec,
            info.st_mtimespec.tv_nsec == current.st_mtimespec.tv_nsec
        else { throw RangeError.unavailable }
        return data
    }

    public static func breachCount(password: String) async throws -> Int {
        try await breachCount(password: password, using: BoundedHTTPClient())
    }

    static func breachCount(password: String, using client: BoundedHTTPClient) async throws -> Int {
        guard !password.isEmpty else { throw AssetError.breach }
        try Task.checkCancellation()
        let digest = hash(password)
        var request = URLRequest(url: URL(string: "https://api.pwnedpasswords.com/range/" + digest.prefix(5))!)
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.timeoutInterval = 15
        do {
            let (response, data, truncated) = try await client.send(request, limit: rangeLimit)
            try Task.checkCancellation()
            guard response.statusCode == 200, response.url == request.url, !truncated else { throw AssetError.breach }
            return try match(data, hash: digest)
        } catch {
            try Task.checkCancellation()
            // Transport errors can contain the request URL and password hash prefix.
            throw AssetError.breach
        }
    }
}
