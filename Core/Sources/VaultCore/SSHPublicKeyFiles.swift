#if os(macOS)
import Darwin
import Foundation

public struct SSHIdentityFilePaths: Sendable {
    public let publicKey: URL
    public let certificate: URL?
}

// Only the active Agent publishes to this directory. The socket directory is already private.
struct SSHPublicKeyFiles {
    let root: URL

    private let marker = ".zerovault-public-keys-v1"
    private var directory: URL { root.appendingPathComponent("ssh-identities", isDirectory: true) }
    private func stagingDirectory() -> URL {
        root.appendingPathComponent(".ssh-identities-" + UUID().uuidString, isDirectory: true)
    }

    private func hasManagedDirectory() throws -> Bool {
        var info = stat()
        if lstat(directory.path, &info) != 0 {
            if errno == ENOENT { return false }
            throw VaultError.io
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(), info.st_mode & 0o077 == 0,
              lstat(directory.appendingPathComponent(marker).path, &info) == 0,
              info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(), info.st_size == 0 else {
            throw VaultError.io
        }
        return true
    }

    func clear(for box: Box? = nil) throws {
        guard try hasManagedDirectory() else { return }
        let discarded = stagingDirectory()
        let target = box.map { directory.appendingPathComponent($0.id.uuidString.lowercased()) } ?? directory
        guard FileManager.default.fileExists(atPath: target.path) else { return }
        try FileManager.default.moveItem(at: target, to: discarded)
        try? FileManager.default.removeItem(at: discarded)
    }

    func publish(_ identities: [SSHAgentIdentity], for box: Box) throws -> [UUID: SSHIdentityFilePaths] {
        let files = FileManager.default
        let staging = stagingDirectory()
        let permissions: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try files.createDirectory(at: staging, withIntermediateDirectories: false, attributes: permissions)
        defer { try? files.removeItem(at: staging) }
        try Data().write(to: staging.appendingPathComponent(marker), options: .withoutOverwriting)

        let boxName = box.id.uuidString.lowercased()
        let stagedBox = staging.appendingPathComponent(boxName, isDirectory: true)
        let publishedBox = directory.appendingPathComponent(boxName, isDirectory: true)
        try files.createDirectory(at: stagedBox, withIntermediateDirectories: false, attributes: permissions)

        let unique = Dictionary(grouping: identities, by: \.blob).values.compactMap { matches in
            matches.count == 1 && matches[0].available ? matches[0] : nil
        }
        var paths: [UUID: SSHIdentityFilePaths] = [:]
        for (item, keys) in Dictionary(grouping: unique, by: \.item) {
            guard let key = keys.first(where: { !$0.certificate }) else { continue }
            let basename = item.uuidString.lowercased()
            let keyName = basename + ".pub"
            try write(key, to: stagedBox.appendingPathComponent(keyName))
            var certificate: URL?
            if let cert = keys.first(where: \.certificate) {
                let certName = basename + "-cert.pub"
                try write(cert, to: stagedBox.appendingPathComponent(certName))
                certificate = publishedBox.appendingPathComponent(certName)
            }
            paths[item] = SSHIdentityFilePaths(publicKey: publishedBox.appendingPathComponent(keyName), certificate: certificate)
        }

        if try hasManagedDirectory() {
            if !files.fileExists(atPath: publishedBox.path) {
                try files.moveItem(at: stagedBox, to: publishedBox)
            } else if renameatx_np(AT_FDCWD, stagedBox.path, AT_FDCWD, publishedBox.path, UInt32(RENAME_SWAP)) != 0 {
                throw VaultError.io
            }
        } else {
            try files.moveItem(at: staging, to: directory)
        }
        return paths
    }

    private func write(_ key: SSHAgentIdentity, to url: URL) throws {
        var reader = SSHReader(data: key.blob)
        let line = try reader.string() + " " + key.blob.base64EncodedString() + "\n"
        try Data(line.utf8).write(to: url, options: .withoutOverwriting)
        guard chmod(url.path, 0o600) == 0 else { throw VaultError.io }
    }
}
#endif
