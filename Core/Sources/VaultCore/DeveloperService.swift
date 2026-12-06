import CryptoKit
import Foundation
import LocalAuthentication

public struct RunRequest: Codable, Sendable {
    public let version: Int
    public let vault: String
    public let set: String
    public let argv: [String]
    public let cwd: String
}
public struct SSHSigningEvent: Identifiable, Sendable {
    public let id = UUID()
    public let item: UUID
    public let process: String
    public enum Result: Sendable {
        case signed, cancelled, authenticationFailed, enrollmentRequired, changed, failed

        init(error: Error) {
            switch error {
            case is CancellationError: self = .cancelled
            case let error as LAError:
                switch error.code {
                case .userCancel, .systemCancel, .appCancel: self = .cancelled
                default: self = .authenticationFailed
                }
            case VaultError.deviceRequired: self = .enrollmentRequired
            case VaultError.changed: self = .changed
            case VaultError.authentication: self = .authenticationFailed
            default: self = .failed
            }
        }
    }

    public let time: Date
    public let result: Result
    public let requestID: String
    public let fingerprint: String
    public let keyAlgorithm: String
    public let enclavePolicy: SSHSigningPolicy?
    public let usedCertificate: Bool
}

extension OfflineStore {
    public func generateHardwareSSHKey(_ session: Session, title: String, policy: SSHSigningPolicy = .biometrics) async throws -> String {
        try await withSensitiveContext(session, reason: "生成 SEP 密钥「\(title)」") { context in
            try SSHIdentity.generateEnclave(context: context, deviceName: self.signingDeviceName, policy: policy)
        }
    }

    public func sshAudit(_ session: Session, item: UUID) throws -> [SSHSigningEvent] {
        _ = try key(session)
        return sshSigningEvents[session, default: []].filter { $0.item == item }
    }

    static func sshSigningReason(peer: String, box: String, title: String, fingerprint: String, requestID: String) -> String {
        let process = peer.hasPrefix("com.apple.") ? String(peer.dropFirst("com.apple.".count)) : peer
        let keyID = fingerprint.dropFirst("SHA256:".count).prefix(12)
        return "允许 \(process) 用「\(box) / \(title)」签名一次？\n指纹 \(keyID) · 请求 \(requestID)"
    }

    private func usable(_ kind: Entry.Kind, _ session: Session) throws -> [Revision] {
        let groups = Dictionary(grouping: try heads(session), by: \.item)
        return groups.values.compactMap { group in
            guard group.count == 1, group[0].value?.kind == kind else { return nil }
            return group[0]
        }
    }
    public func agentReply(_ packet: Data, session: Session, peer: String) async throws -> Data {
        var r = SSHReader(data: packet)
        switch try r.take(1).first {
        case 11:
            guard r.offset == packet.count else { throw AssetError.key }
            let keys = try usable(.ssh, session).flatMap { revision -> [Data] in
                guard let entry = revision.value else { return [] }
                let key = try SSHIdentity(entry.secret)
                guard key.isAvailableOnThisDevice else { return [] }
                let blobs = try [key.publicBlob, key.certificateBlob(entry.sshCertificate)].compactMap { $0 }
                let comment = SSHIdentity.normalizedComment(entry.sshComment ?? key.importedComment)
                let label = comment.flatMap { $0.isEmpty ? nil : $0 } ?? (session.box.name + " / " + entry.title)
                return blobs.map { SSHWire.field($0) + SSHWire.text(label) }
            }
            return Data([12]) + SSHWire.word(keys.count) + keys.reduce(Data(), +)
        case 13:
            let blob = try r.field(), message = try r.field(), flags = try r.word()
            guard r.offset == packet.count else { throw AssetError.key }
            let matches = try usable(.ssh, session).filter {
                guard let value = $0.value else { return false }
                let key = try SSHIdentity(value.secret)
                return try key.publicBlob == blob || key.certificateBlob(value.sshCertificate) == blob
            }
            guard matches.count == 1, let selected = matches.first, let entry = selected.value else { throw AssetError.key }
            let identity = try SSHIdentity(entry.secret)
            let requestID = String(Data(SHA256.hash(data: packet)).base64EncodedString().prefix(12))
            let reason = Self.sshSigningReason(peer: peer, box: session.box.name, title: entry.title,
                                               fingerprint: identity.fingerprint, requestID: requestID)
            func record(_ result: SSHSigningEvent.Result) {
                let event = SSHSigningEvent(item: selected.item, process: peer, time: now(), result: result,
                                            requestID: requestID, fingerprint: identity.fingerprint,
                                            keyAlgorithm: identity.algorithm, enclavePolicy: identity.enclaveSigningPolicy,
                                            usedCertificate: blob != identity.publicBlob)
                recordSSHSigning(event, session: session)
            }
            do {
                let signature: Data
                if let policy = identity.enclaveSigningPolicy {
                    signature = try await withSensitiveContext(session, reason: reason) { [deviceUnlock] context in
                        try await deviceUnlock.authenticate(context, policy: policy.authentication, reason: reason)
                        return try deviceUnlock.signSSH(entry.secret, message, flags, context)
                    }
                } else {
                    try await approveSensitiveUse(session, reason: reason, promptForBiometrics: true)
                    signature = try identity.signature(for: message, flags: flags)
                }
                guard try usable(.ssh, session).contains(selected) else { throw VaultError.changed }
                record(.signed)
                return Data([14]) + SSHWire.field(signature)
            } catch {
                record(.init(error: error))
                throw error
            }
        default: return Data([5])
        }
    }

    public func revealProtected(_ revision: Revision, session: Session) async throws -> Entry {
        guard let entry = revision.value, [.hardware, .seed].contains(entry.kind) else { throw VaultError.invalid }
        let fields = entry.kind == .seed ? "助记词" : "恢复信息"
        try await approveSensitiveUse(session, reason: "查看「\(session.box.name) / \(entry.title)」的\(fields)",
                                      promptForBiometrics: entry.kind == .seed)
        guard try heads(session).contains(revision) else { throw VaultError.changed }
        return entry
    }

    public func revealSSHPrivateKey(_ revision: Revision, session: Session) async throws -> String {
        guard let entry = revision.value, entry.kind == .ssh, !entry.isDeviceBound else {
            throw VaultError.invalid
        }
        guard try usable(.ssh, session).contains(revision) else { throw VaultError.changed }
        let identity = try SSHIdentity(entry.secret)
        guard !identity.isDeviceBound else { throw VaultError.invalid }
        let reason = "访问「\(session.box.name) / \(entry.title)」的 SSH 私钥？"
        try await approveSSHPrivateKeyAccess(session, reason: reason)
        guard try usable(.ssh, session).contains(revision) else { throw VaultError.changed }
        return try identity.exportPrivateKey(source: entry.secret, comment: entry.sshComment)
    }

    public func releaseEnvironment(_ request: RunRequest, session: Session) async throws -> [String:String] {
        guard request.version == 1, VaultName.key(request.vault) == VaultName.key(session.box.name),
              let executable = request.argv.first, executable.hasPrefix("/"), request.cwd.hasPrefix("/"),
              !request.argv.contains(where: { $0.contains("\0") }) else { throw AssetError.environment }
        let entries = try usable(.environment, session).filter { $0.value?.title == request.set }
        guard entries.count == 1, let selected = entries.first, let entry = selected.value else { throw VaultError.invalid }
        let fields = try EnvironmentSet.parse(entry.secret)
        guard try JSONEncoder().encode(["values": fields]).count <= 1_048_576 else { throw AssetError.environment }
        let args = String(decoding: try JSONEncoder().encode(request.argv), as: UTF8.self)
        let prompt = "允许 zv 运行 " + args + "？\n目录：" + request.cwd + "\n保险箱：" + session.box.name + "\n变量集：" + entry.title + "\n变量：" + fields.keys.sorted().joined(separator: ", ")
        guard prompt.utf8.count <= 2048 else { throw AssetError.environment }
        try await approveSensitiveUse(session, reason: prompt)
        guard try usable(.environment, session).contains(selected) else { throw VaultError.changed }
        return fields
    }
}
