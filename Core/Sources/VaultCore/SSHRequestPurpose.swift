import Foundation
#if os(macOS)
import Darwin
#endif

public enum SSHRequestPurpose: Equatable, Sendable {
    case login(user: String, knownHost: String?)
    case signature(namespace: String)

    // Keep client-provided names and host hints out of persisted signing history.
    public enum Category: String, Codable, Sendable {
        case login, git, sshsig
    }

    var category: Category {
        switch self {
        case .login: .login
        case .signature(namespace: "git"): .git
        case .signature: .sshsig
        }
    }

    // The client supplies these bytes. A recognized format is only an approval hint.
    static func parse(_ message: Data, signingKey: Data, hostName: (Data) -> String? = knownHostName) -> Self? {
        var reader = SSHReader(data: message)
        do {
            let magic = Data("SSHSIG".utf8)
            if message.starts(with: magic) {
                _ = try reader.take(magic.count)
                let namespace = try reader.string()
                _ = try reader.field() // Reserved by PROTOCOL.sshsig.
                let hashName = try reader.string()
                let digest = try reader.field()
                guard reader.offset == message.count,
                      (hashName == "sha256" && digest.count == 32) || (hashName == "sha512" && digest.count == 64),
                      let label = sshApprovalLabel(namespace), label == namespace else { return nil }
                return .signature(namespace: label)
            }

            guard try !reader.field().isEmpty, try reader.take(1).first == 50,
                  let user = try sshApprovalLabel(reader.string()), try reader.string() == "ssh-connection"
            else { return nil }
            let method = try reader.string()
            let hostBound = method == "publickey-hostbound-v00@openssh.com"
            guard method == "publickey" || hostBound, try reader.take(1).first == 1,
                  try !reader.string().isEmpty, try reader.field() == signingKey else { return nil }
            let hostKey = hostBound ? try reader.field() : nil
            guard reader.offset == message.count else { return nil }
            return .login(user: user, knownHost: hostKey.flatMap(hostName).flatMap(sshApprovalLabel))
        } catch { return nil }
    }

    static func knownHostName(_ key: Data) -> String? {
        #if os(macOS)
        let url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/known_hosts")
        guard let contents = try? readKnownHosts(from: url) else { return nil }
        return hostName(for: key, in: contents)
        #else
        return nil
        #endif
    }

    #if os(macOS)
    public static func readKnownHosts(from url: URL) throws -> String {
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw VaultError.io }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        let limit = 1_048_576
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= limit else { throw VaultError.io }
        let data = try file.read(upToCount: limit + 1) ?? Data()
        guard data.count <= limit, let contents = String(data: data, encoding: .utf8) else { throw VaultError.invalid }
        return contents
    }
    #endif

    static func hostName(for key: Data, in knownHosts: String) -> String? {
        var reader = SSHReader(data: key)
        guard let algorithm = try? reader.string() else { return nil }
        let encoded = key.base64EncodedString()
        var names = Set<String>()
        for line in knownHosts.split(whereSeparator: \.isNewline) {
            let fields = line.split(maxSplits: 3, whereSeparator: \.isWhitespace)
            guard fields.count >= 3, fields[1] == algorithm, fields[2] == encoded,
                  let hosts = fields.first, !hosts.hasPrefix("#"), !hosts.hasPrefix("@"), !hosts.hasPrefix("|")
            else { continue }
            for host in hosts.split(separator: ",") where !host.contains(where: { "*?!".contains($0) }) {
                if let label = sshApprovalLabel(String(host)) { names.insert(label) }
            }
        }
        return names.count == 1 ? names.first : nil
    }
}

func sshApprovalLabel(_ value: String) -> String? {
    let label = value.trimmingCharacters(in: .whitespaces)
    guard !label.isEmpty, label.utf8.count <= 160, !label.contains(where: \.isNewline),
          label.unicodeScalars.allSatisfy({ ![.control, .format].contains($0.properties.generalCategory) }) else { return nil }
    return label
}
