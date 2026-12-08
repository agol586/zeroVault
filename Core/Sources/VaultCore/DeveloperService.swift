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
public struct SSHSigningEvent: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let item: UUID
    public let process: String
    public enum Result: String, Codable, Sendable {
        case signed, refused, cancelled, timedOut, authenticationFailed, enrollmentRequired, changed, failed

        init(error: Error) {
            switch error {
            case SSHAgentRequest.End.refused: self = .refused
            case SSHAgentRequest.End.timedOut: self = .timedOut
            case is CancellationError, VaultError.locked: self = .cancelled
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

public struct SSHAgentRequest: Identifiable, Sendable {
    public enum End: LocalizedError {
        case refused, timedOut

        public var errorDescription: String? {
            switch self {
            case .refused: "已拒绝 SSH 签名。"
            case .timedOut: "SSH 签名请求已超时。"
            }
        }
    }

    public let id: UUID
    public let box: Box
    public let process: String
    public let applicationName: String?
    public let purpose: SSHRequestPurpose?
    public let fingerprint: String
    public let requestID: String
}

public struct SSHAgentIdentity: Sendable {
    let item: UUID
    let revision: UUID
    let blob: Data
    let fingerprint: String
    let algorithm: String
    let policy: SSHSigningPolicy?
    let certificate: Bool
    let available: Bool
    let comment: String
    public var publicOnly: Self {
        Self(item: item, revision: revision, blob: blob, fingerprint: fingerprint, algorithm: algorithm,
             policy: policy, certificate: certificate, available: available, comment: "")
    }

}

private struct SSHAuditLog: Codable {
    var version = 1
    var events: [SSHSigningEvent] = []
}

extension VaultStore {
    public func generateHardwareSSHKey(_ session: Session, title: String,
                                       algorithm: HardwareSSHAlgorithm = .p256,
                                       policy: SSHSigningPolicy = .biometrics) async throws -> String {
        try await withSensitiveContext(session, reason: "生成 SEP 密钥「\(title)」") { context in
            try algorithm.format.generate(deviceName: self.signingDeviceName, policy: policy, context: context)
        }
    }

    public func sshAudit(_ session: Session, item: UUID? = nil) throws -> [SSHSigningEvent] {
        _ = try key(session)
        let db = try Database(url(session.box.name))
        let events = try readSSHAudit(db, box: session.box).events
        guard let item else { return events }
        return events.filter { $0.item == item }
    }

    private func sshAuditKey(_ box: Box) -> (SymmetricKey, String) {
        let domain = "ssh-audit/1/" + box.id.uuidString
        return (HKDF<SHA256>.deriveKey(inputKeyMaterial: directoryKey, info: Data(domain.utf8), outputByteCount: 32), domain)
    }

    private func readSSHAudit(_ db: Database, box: Box) throws -> SSHAuditLog {
        guard let sealed = try db.sshAudit() else { return SSHAuditLog() }
        let (key, domain) = sshAuditKey(box)
        let log = try JSONDecoder().decode(SSHAuditLog.self, from: Cipher.open(sealed, key: key, domain: domain))
        guard log.version == 1 else { throw VaultError.version }
        return log
    }

    private func recordSSHSigning(_ event: SSHSigningEvent, box: Box) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            var log = try readSSHAudit(db, box: box)
            log.events = [event] + log.events.prefix(99)
            let (key, domain) = sshAuditKey(box)
            try db.setSSHAudit(Cipher.seal(JSONEncoder().encode(log), key: key, domain: domain))
        }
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
    public nonisolated static func sshAgentIdentities(_ heads: [Revision], includeComments: Bool = true, boxName: String? = nil) throws -> [SSHAgentIdentity] {
        try Dictionary(grouping: heads, by: \.item).values.flatMap { revisions -> [SSHAgentIdentity] in
            guard revisions.count == 1, let revision = revisions.first, let entry = revision.value,
                  entry.kind == .ssh else { return [] }
            let identity = try SSHIdentity(entry.secret)
            let certificate = try identity.certificateBlob(entry.sshCertificate)
            let comment = includeComments ? SSHIdentity.normalizedComment(entry.sshComment ?? identity.importedComment) : nil
            return [identity.publicBlob, certificate].compactMap { $0 }.map { blob in
                SSHAgentIdentity(item: revision.item, revision: revision.id, blob: blob,
                                 fingerprint: identity.fingerprint, algorithm: identity.algorithm,
                                 policy: identity.enclaveSigningPolicy, certificate: blob == certificate,
                                 available: identity.isAvailableOnThisDevice, comment: includeComments ? (comment.flatMap { $0.isEmpty ? nil : $0 } ?? (boxName.map { $0 + " / " + entry.title } ?? entry.title)) : "")
            }
        }
    }

    public func agentReply(_ packet: Data, session: Session, peer: String) async throws -> Data {
        let identities = try Self.sshAgentIdentities(heads(session), boxName: session.box.name)
        return try await agentReply(packet, box: session.box, identities: identities, peer: peer,
                                    revealComments: true) { _ in session }
    }

    public func agentReply(_ packet: Data, box: Box, identities: [SSHAgentIdentity], peer: String,
                           revealComments: Bool, id: UUID = UUID(), applicationName: String? = nil, knownHosts: String? = nil,
                           authorize: @Sendable (SSHAgentRequest) async throws -> Session) async throws -> Data {
        var reader = SSHReader(data: packet)
        switch try reader.take(1).first {
        case 11:
            guard reader.offset == packet.count else { throw AssetError.key }
            let keys = identities.filter(\.available).map {
                SSHWire.field($0.blob) + SSHWire.text(revealComments ? $0.comment : "")
            }
            return Data([12]) + SSHWire.word(keys.count) + keys.reduce(Data(), +)
        case 13:
            let blob = try reader.field(), message = try reader.field(), flags = try reader.word()
            guard reader.offset == packet.count else { throw AssetError.key }
            let matches = identities.filter { $0.blob == blob }
            guard matches.count == 1, let target = matches.first else { throw AssetError.key }
            let purpose = SSHRequestPurpose.parse(message, signingKey: blob) { key in
                if let knownHosts { return SSHRequestPurpose.hostName(for: key, in: knownHosts) }
                return SSHRequestPurpose.knownHostName(key)
            }
            let request = SSHAgentRequest(id: id, box: box, process: peer,
                                          applicationName: applicationName.flatMap(sshApprovalLabel),
                                          purpose: purpose, fingerprint: target.fingerprint,
                                          requestID: String(Data(SHA256.hash(data: packet)).base64EncodedString().prefix(12)))
            func record(_ result: SSHSigningEvent.Result) throws {
                try recordSSHSigning(SSHSigningEvent(id: request.id, item: target.item, process: peer, time: now(),
                    result: result, requestID: request.requestID, fingerprint: target.fingerprint,
                    keyAlgorithm: target.algorithm, enclavePolicy: target.policy, usedCertificate: target.certificate), box: box)
            }
            let signature: Data
            do {
                try Task.checkCancellation()
                let session = try await authorize(request)
                try Task.checkCancellation()
                guard session.box == box else { throw VaultError.changed }
                signature = try await signSSH(target, message: message, flags: flags, request: request, session: session)
                try Task.checkCancellation()
                _ = try key(session)
            } catch {
                try record(.init(error: error))
                throw error
            }
            try record(.signed)
            return Data([14]) + SSHWire.field(signature)
        default: return Data([5])
        }
    }

    private func signSSH(_ target: SSHAgentIdentity, message: Data, flags: UInt32,
                         request: SSHAgentRequest, session: Session) async throws -> Data {
        let current = try usable(.ssh, session)
        let matches = try Self.sshAgentIdentities(current, includeComments: false).filter { $0.blob == target.blob }
        guard matches.count == 1, matches.first?.revision == target.revision,
              let selected = current.first(where: { $0.id == target.revision && $0.item == target.item }),
              let entry = selected.value else { throw VaultError.changed }
        let identity = try SSHIdentity(entry.secret)
        let reason = Self.sshSigningReason(peer: request.process, box: session.box.name, title: entry.title,
                                           fingerprint: identity.fingerprint, requestID: request.requestID)
        let signature: Data
        if let policy = identity.enclaveSigningPolicy {
            signature = try await withSensitiveContext(session, reason: reason) { [deviceUnlock] context in
                try await deviceUnlock.authenticate(context, policy: policy.authentication, reason: reason)
                return try deviceUnlock.signSSH(entry.secret, message, flags, context)
            }
        } else {
            try await approveSensitiveUse(session, reason: reason, promptForBiometrics: true)
            try Task.checkCancellation()
            signature = try identity.signature(for: message, flags: flags)
        }
        guard try usable(.ssh, session).contains(selected) else { throw VaultError.changed }
        return signature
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
