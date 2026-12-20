import CryptoKit
import Foundation
import LocalAuthentication

public struct RunRequest: Codable, Sendable {
    static let protocolVersion = 7
    public let version: Int
    public let vault: String
    public let set: String
    public let argv: [String]
    public let cwd: String
    public let directoryID: String?
    var delivery: CLIEnvironmentDelivery?
    /// Ordinary environment sources. With file pipes, omission selects only the pipes.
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
    var execution: MCPExecution?
    public var redact: Bool?

    var isCLI: Bool {
        version == Self.protocolVersion && source == "zv" && execution == nil && project == nil && lease == nil && http == nil
    }

    enum CodingKeys: String, CodingKey { case version, vault, set, argv, cwd, directoryID, delivery, execution, vars, op, source, lease, sshKey = "ssh_key", http, project, redact }

    public init(vault: String, set: String = "", argv: [String] = [], cwd: String = "/", directoryID: String? = nil, vars: [String]? = nil,
                op: String = "run", source: String = "zv", lease: String? = nil, sshKey: String? = nil, http: HTTPCall? = nil, project: MCPProject? = nil, redact: Bool? = nil) {
        self.delivery = op == "run" && source == "zv" ? CLIEnvironmentDelivery() : nil
        self.directoryID = directoryID
        self.redact = redact
        self.project = project
        self.version = Self.protocolVersion; self.vault = vault; self.set = set; self.argv = argv; self.cwd = cwd; self.vars = vars
        self.op = op; self.source = source; self.lease = lease; self.sshKey = sshKey; self.http = http
    }
}
/// The packet digest can repeat across retries. Only the full event UUID
/// identifies the approval. Its prefix is a visual reference, never a lookup key.
public protocol SSHSigningRecord: Identifiable where ID == UUID {
    var requestID: String { get }
}

public extension SSHSigningRecord {
    var requestReference: String { "\(id.uuidString.prefix(8)) · \(requestID)" }
}

public struct SSHSigningEvent: Codable, Equatable, SSHSigningRecord, Sendable {
    public let id: UUID
    public let item: UUID
    public let process: String
    public enum Result: String, Codable, Sendable {
        case unfinished, queueFull, signed, refused, cancelled, timedOut, authenticationFailed, enrollmentRequired, changed, failed

        case systemCancelled, appCancelled, biometryUnavailable, biometryLocked, biometryNotEnrolled

        public init(error: Error) {
            switch error {
            case SSHAgentRequest.End.refused: self = .refused
            case SSHAgentRequest.End.timedOut: self = .timedOut
            case ApprovalError.queueFull: self = .queueFull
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
    public let purpose: SSHRequestPurpose.Category?
    public internal(set) var trace: AccessTrace? = nil
}

public struct SSHAgentRequest: SSHSigningRecord, Sendable {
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
    public internal(set) var selection: SSHSelectionReference? = nil
    public internal(set) var keyTitle: String? = nil
    public internal(set) var usedCertificate = false
    /// Software signing needs a device enrollment. Enclave keys carry their own policy.
    public internal(set) var requiresBiometricSetup = false
    public internal(set) var requiresBiometrics = true
}

public struct SSHAgentIdentity: Sendable {
    public let item: UUID
    let revision: UUID
    let blob: Data
    let fingerprint: String
    let algorithm: String
    let policy: SSHSigningPolicy?
    let certificate: Bool
    let available: Bool
    let title: String
    let comment: String
    public var publicOnly: Self {
        Self(item: item, revision: revision, blob: blob, fingerprint: fingerprint, algorithm: algorithm,
             policy: policy, certificate: certificate, available: available, title: "", comment: "")
    }

}

extension VaultStore {
    public static let sshAuditLimit = 100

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

    public func sshSigningHistory(_ session: Session, item: UUID? = nil) throws -> AuditHistory<SSHSigningEvent> {
        _ = try key(session)
        return try auditHistory(SSHAuditLog.self, box: session.box) { item == nil || $0.item == item }
    }

    private func recordSSHSigning(_ event: SSHSigningEvent, box: Box) throws {
        let db = try Database(url(box.name))
        _ = try readHeader(db, box: box)
        try db.transaction {
            var log = try readLog(SSHAuditLog.self, db: db, box: box)
            log.events.removeAll { $0.id == event.id }
            log.events = [event] + log.events.prefix(Self.sshAuditLimit - 1)
            try writeLog(log, db: db, box: box)
        }
    }

    private static func sshProcessName(_ peer: String) -> String {
        peer.hasPrefix("com.apple.") ? String(peer.dropFirst("com.apple.".count)) : peer
    }

    static func sshSigningReason(peer: String, box: String, title: String, fingerprint: String, requestID: String,
                                 localize: (String) -> String = { $0 }) -> String {
        let process = sshProcessName(peer)
        let keyID = fingerprint.dropFirst("SHA256:".count).prefix(12)
        return String(format: localize("允许 %@ 用「%@ / %@」签名一次？\n指纹 %@ · 请求 %@"), process, box, title, String(keyID), requestID)
    }

    static func unconflicted(_ heads: [Revision]) -> [Revision] {
        Dictionary(grouping: heads, by: \.item).values.compactMap { group in
            group.count == 1 && group[0].value != nil ? group[0] : nil
        }
    }

    func usable(_ kind: Entry.Kind, _ session: Session) throws -> [Revision] {
        try Self.unconflicted(heads(session)).filter { $0.value?.kind == kind }
    }

    /// An agent selects the exact public blob. Skip a damaged entry as a unit,
    /// and never choose between identical blobs from different entries.
    public nonisolated static func sshAgentIdentities(_ heads: [Revision], includeComments: Bool = true, boxName: String? = nil) -> [SSHAgentIdentity] {
        let candidates = unconflicted(heads).flatMap { revision -> [SSHAgentIdentity] in
            guard let entry = revision.value, entry.kind == .ssh,
                  let identity = try? SSHIdentity(entry.secret) else { return [] }
            let certificate: Data?
            do { certificate = try identity.certificateBlob(entry.sshCertificate) }
            catch { return [] }
            let comment = includeComments ? SSHIdentity.normalizedComment(entry.sshComment ?? identity.importedComment) : nil
            let fallback = boxName.map { $0 + " / " + entry.title } ?? entry.title
            return [identity.publicBlob, certificate].compactMap { $0 }.map { blob in
                SSHAgentIdentity(item: revision.item, revision: revision.id, blob: blob,
                                 fingerprint: identity.fingerprint, algorithm: identity.algorithm,
                                 policy: identity.enclaveSigningPolicy, certificate: blob == certificate,
                                 available: identity.isAvailableOnThisDevice,
                                 title: includeComments ? entry.title : "",
                                 comment: includeComments ? (comment.flatMap { $0.isEmpty ? nil : $0 } ?? fallback) : "")
            }
        }
        let counts = Dictionary(grouping: candidates, by: \.blob)
        return candidates.filter { counts[$0.blob]?.count == 1 }
    }

    public func agentReply(_ packet: Data, session: Session, peer: String, selection: SSHSelectionReference? = nil) async throws -> Data {
        let identities = try Self.sshAgentIdentities(heads(session), boxName: session.box.name)
        return try await agentReply(packet, box: session.box, identities: identities, peer: peer,
                                    revealComments: true, selection: selection) { _ in session }
    }

    public func agentReply(_ packet: Data, box: Box, identities: [SSHAgentIdentity], peer: String,
                           revealComments: Bool, id: UUID = UUID(), applicationName: String? = nil, knownHosts: String? = nil,
                           selection: SSHSelectionReference? = nil,
                           authorize: @Sendable (SSHAgentRequest) async throws -> Session) async throws -> Data {
        var reader = SSHReader(data: packet)
        switch try reader.take(1).first {
        case 11:
            guard reader.offset == packet.count else { throw AssetError.key }
            let keys = identities.filter(\.available)
            var reply = Data([12]) + SSHWire.word(keys.count)
            for key in keys {
                reply.append(SSHWire.field(key.blob))
                reply.append(SSHWire.text(revealComments ? key.comment : ""))
            }
            return reply
        case 13:
            let blob = try reader.field(), message = try reader.field(), flags = try reader.word()
            guard reader.offset == packet.count else { throw AssetError.key }
            let matches = identities.filter { $0.blob == blob }
            guard matches.count == 1, let target = matches.first else { throw AssetError.key }
            let purpose = SSHRequestPurpose.parse(message, signingKey: blob) { key in
                if let knownHosts { return SSHRequestPurpose.hostName(for: key, in: knownHosts) }
                return SSHRequestPurpose.knownHostName(key)
            }
            var request = SSHAgentRequest(id: id, box: box, process: Self.sshProcessName(peer),
                                          applicationName: applicationName.flatMap(sshApprovalLabel),
                                          purpose: purpose, fingerprint: target.fingerprint,
                                          requestID: String(Data(SHA256.hash(data: packet)).base64EncodedString().prefix(12)))
            request.keyTitle = revealComments ? sshApprovalLabel(target.title) : nil
            request.usedCertificate = target.certificate
            request.requiresBiometrics = target.policy != .deviceOwner
            var trace = AccessTrace(started: now())
            if let selection {
                guard selection.box == box.id, selection.item == target.item,
                      selection.revision == target.revision else { throw VaultError.changed }
                request.selection = selection
                trace.sshSelectionID = selection.id
                trace.connectionID = selection.connectionID
                trace.bridgePID = selection.bridgePID
            }
            func record(_ result: SSHSigningEvent.Result) throws {
                try recordSSHSigning(SSHSigningEvent(id: request.id, item: target.item, process: peer, time: now(),
                    result: result, requestID: request.requestID, fingerprint: target.fingerprint,
                    keyAlgorithm: target.algorithm, enclavePolicy: target.policy, usedCertificate: target.certificate,
                    purpose: purpose?.category, trace: trace), box: box)
            }
            let signature: Data
            do {
                try Task.checkCancellation()
                if target.policy == nil {
                    request.requiresBiometricSetup = try biometricEnrollment(box)?.isAvailableOnThisDevice != true
                }
                try record(.unfinished)
                let session = try await authorize(request)
                trace.decide(.approved, at: now())
                try record(.unfinished)
                try Task.checkCancellation()
                guard session.box == box else { throw VaultError.changed }
                signature = try await signSSH(target, message: message, flags: flags, request: request, session: session)
                try Task.checkCancellation()
                _ = try key(session)
            } catch {
                if case SSHAgentRequest.End.refused = error, trace.decision == nil { trace.decide(.denied, at: now()) }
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
        func matches(_ revisions: [Revision]) -> Bool {
            Self.sshAgentIdentities(revisions, includeComments: false).contains {
                $0.blob == target.blob && $0.revision == target.revision && $0.item == target.item
            }
        }
        guard matches(current),
              let selected = current.first(where: { $0.id == target.revision && $0.item == target.item }),
              let entry = selected.value else { throw VaultError.changed }
        let identity = try SSHIdentity(entry.secret)
        let reason = Self.sshSigningReason(peer: request.process, box: session.box.name, title: entry.title,
                                           fingerprint: identity.fingerprint, requestID: request.requestReference, localize: localizePrompt)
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
        let latest = try usable(.ssh, session)
        // Another item may have acquired the same public key during device authentication.
        guard Set(latest.map(\.id)) == Set(current.map(\.id)) || matches(latest) else { throw VaultError.changed }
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
