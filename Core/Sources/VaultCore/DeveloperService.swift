import CryptoKit
import Foundation
import LocalAuthentication

public struct RunRequest: Codable, Sendable {
    static let protocolVersion = 2
    public let version: Int
    public let vault: String
    public let set: String
    public let argv: [String]
    public let cwd: String
    /// Optional subset of variables to release. Omitted releases the whole set.
    public let vars: [String]?
    /// Only a CLI run can release values.
    public let op: String
    public let source: String
    /// Identifies the long-lived `zv mcp` connection that Session grants are bound to.
    public let lease: String?
    public let sshKey: String?
    /// Present for `op == "http"`.
    public let http: HTTPCall?
    public let project: MCPProject?

    var isCLI: Bool {
        version == Self.protocolVersion && source == "zv" && project == nil && lease == nil && http == nil
    }

    enum CodingKeys: String, CodingKey { case version, vault, set, argv, cwd, vars, op, source, lease, sshKey = "ssh_key", http, project }

    public init(vault: String, set: String = "", argv: [String] = [], cwd: String = "/", vars: [String]? = nil,
                op: String = "run", source: String = "zv", lease: String? = nil, sshKey: String? = nil, http: HTTPCall? = nil, project: MCPProject? = nil) {
        self.project = project
        self.version = Self.protocolVersion; self.vault = vault; self.set = set; self.argv = argv; self.cwd = cwd; self.vars = vars
        self.op = op; self.source = source; self.lease = lease; self.sshKey = sshKey; self.http = http
    }
}
public struct SSHSigningEvent: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let item: UUID
    public let process: String
    public enum Result: String, Codable, Sendable {
        case signed, refused, cancelled, timedOut, authenticationFailed, enrollmentRequired, changed, failed

        case systemCancelled, appCancelled, biometryUnavailable, biometryLocked, biometryNotEnrolled

        public init(error: Error) {
            switch error {
            case SSHAgentRequest.End.refused: self = .refused
            case SSHAgentRequest.End.timedOut: self = .timedOut
            case is CancellationError, VaultError.locked: self = .cancelled
            case let error as LAError:
                switch error.code {
                case .userCancel: self = .cancelled
                case .systemCancel: self = .systemCancelled
                case .appCancel: self = .appCancelled
                case .biometryNotAvailable: self = .biometryUnavailable
                case .biometryLockout: self = .biometryLocked
                case .biometryNotEnrolled: self = .biometryNotEnrolled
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
    /// Software signing needs a device enrollment. Enclave keys carry their own policy.
    public internal(set) var requiresBiometricSetup = false
    public internal(set) var requiresBiometrics = true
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

public struct DamagedSSHAudit: Identifiable, Equatable, Sendable {
    fileprivate let box: UUID
    fileprivate let fingerprint: Data
    public var id: UUID { box }
}

public enum SSHSigningHistory: Equatable, Sendable {
    case available(events: [SSHSigningEvent], hasArchivedHistory: Bool)
    case damaged(DamagedSSHAudit)
}

extension VaultStore {
    public func generateHardwareSSHKey(_ session: Session, title: String,
                                       algorithm: HardwareSSHAlgorithm = .p256,
                                       policy: SSHSigningPolicy = .biometrics) async throws -> String {
        try await withSensitiveContext(session, reason: promptText("生成 SEP 密钥「%@」", title)) { context in
            try algorithm.format.generate(deviceName: self.signingDeviceName, policy: policy, context: context)
        }
    }

    public func sshAudit(_ session: Session, item: UUID? = nil) throws -> [SSHSigningEvent] {
        guard case let .available(events, _) = try sshSigningHistory(session, item: item) else {
            throw VaultError.authentication
        }
        return events
    }

    public func sshSigningHistory(_ session: Session, item: UUID? = nil) throws -> SSHSigningHistory {
        _ = try key(session)
        let db = try Database(url(session.box.name))
        let data = try db.sshAudit()
        do {
            let events = try decodeSSHAudit(data, box: session.box).events
            return .available(events: item.map { id in events.filter { $0.item == id } } ?? events,
                              hasArchivedHistory: try db.hasArchivedSSHAudit())
        } catch VaultError.authentication {
            guard let data else { throw VaultError.authentication }
            return .damaged(DamagedSSHAudit(box: session.box.id, fingerprint: Data(SHA256.hash(data: data))))
        }
    }

    private func sshAuditKey(_ box: Box) -> (SymmetricKey, String) {
        let domain = "ssh-audit/1/" + box.id.uuidString
        return (HKDF<SHA256>.deriveKey(inputKeyMaterial: directoryKey, info: Data(domain.utf8), outputByteCount: 32), domain)
    }

    private func decodeSSHAudit(_ sealed: Data?, box: Box) throws -> SSHAuditLog {
        guard let sealed else { return SSHAuditLog() }
        let (key, domain) = sshAuditKey(box)
        let log = try JSONDecoder().decode(SSHAuditLog.self, from: Cipher.open(sealed, key: key, domain: domain))
        guard log.version == 1 else { throw VaultError.version }
        return log
    }

    public func recoverSSHSigningHistory(_ preview: DamagedSSHAudit, session: Session, password: String) throws {
        let box = session.box
        let vek = try key(session)
        let db = try Database(url(box.name))
        try db.transaction {
            let master = try readHeader(db, box: box).master
            guard try masterKey(master, for: box, password: password) == vek else { throw VaultError.authentication }
            guard preview.box == box.id, let current = try db.sshAudit(),
                  Data(SHA256.hash(data: current)) == preview.fingerprint else { throw VaultError.changed }
            do {
                _ = try decodeSSHAudit(current, box: box)
                throw VaultError.changed
            } catch VaultError.authentication {
                try db.preserveDamagedSSHAudit()
                try writeSSHAudit(SSHAuditLog(), box: box, in: db)
            }
        }
    }

    private func writeSSHAudit(_ log: SSHAuditLog, box: Box, in db: Database) throws {
        let (key, domain) = sshAuditKey(box)
        try db.setSSHAudit(Cipher.seal(JSONEncoder().encode(log), key: key, domain: domain))
    }

    private func recordSSHSigning(_ event: SSHSigningEvent, box: Box) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            var log = try decodeSSHAudit(db.sshAudit(), box: box)
            log.events = [event] + log.events.prefix(99)
            try writeSSHAudit(log, box: box, in: db)
        }
    }

    static func sshSigningReason(peer: String, box: String, title: String, fingerprint: String, requestID: String,
                                 localize: (String) -> String = { $0 }) -> String {
        let process = peer.hasPrefix("com.apple.") ? String(peer.dropFirst("com.apple.".count)) : peer
        let keyID = fingerprint.dropFirst("SHA256:".count).prefix(12)
        return String(format: localize("允许 %@ 用「%@ / %@」签名一次？\n指纹 %@ · 请求 %@"), process, box, title, String(keyID), requestID)
    }

    func usable(_ kind: Entry.Kind, _ session: Session) throws -> [Revision] {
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
            var request = SSHAgentRequest(id: id, box: box, process: peer,
                                          applicationName: applicationName.flatMap(sshApprovalLabel),
                                          purpose: purpose, fingerprint: target.fingerprint,
                                          requestID: String(Data(SHA256.hash(data: packet)).base64EncodedString().prefix(12)))
            request.requiresBiometrics = target.policy != .deviceOwner
            func record(_ result: SSHSigningEvent.Result) throws {
                try recordSSHSigning(SSHSigningEvent(id: request.id, item: target.item, process: peer, time: now(),
                    result: result, requestID: request.requestID, fingerprint: target.fingerprint,
                    keyAlgorithm: target.algorithm, enclavePolicy: target.policy, usedCertificate: target.certificate), box: box)
            }
            let signature: Data
            do {
                try Task.checkCancellation()
                if target.policy == nil {
                    request.requiresBiometricSetup = try biometricEnrollment(box)?.isAvailableOnThisDevice != true
                }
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
                                           fingerprint: identity.fingerprint, requestID: request.requestID, localize: localizePrompt)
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
        let template = entry.kind == .seed ? "查看「%@ / %@」的助记词" : "查看「%@ / %@」的恢复信息"
        try await approveSensitiveUse(session, reason: promptText(template, session.box.name, entry.title),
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
        let reason = promptText("访问「%@ / %@」的 SSH 私钥？", session.box.name, entry.title)
        try await approveSSHPrivateKeyAccess(session, reason: reason)
        guard try usable(.ssh, session).contains(revision) else { throw VaultError.changed }
        return try identity.exportPrivateKey(source: entry.secret, comment: entry.sshComment)
    }
}
