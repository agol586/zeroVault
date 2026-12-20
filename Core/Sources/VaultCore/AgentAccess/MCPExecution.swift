import Foundation
import CryptoKit

/// The live grant stores a digest and a separate display preview. Neither enters the audit log.
struct MCPCommandBinding: Equatable {
    let digest: Data
    let revisions: [String: UUID]
    let keyRevision: UUID?

    init(_ request: RunRequest, revisions: [String: UUID], keyRevision: UUID?) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        digest = Data(SHA256.hash(data: try encoder.encode(request)))
        self.revisions = revisions
        self.keyRevision = keyRevision
    }

    static func isSystemBinary(_ path: String) -> Bool {
        let url = URL(fileURLWithPath: path)
        guard ["/bin", "/usr/bin"].contains(url.deletingLastPathComponent().path),
              url.resolvingSymlinksInPath().path == path,
              let file = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? file.close() }
        guard let magic = try? file.read(upToCount: 4) else { return false }
        // Mach-O 64 and universal binaries. Exclude scripts even in system directories.
        return [Data([0xcf,0xfa,0xed,0xfe]), Data([0xca,0xfe,0xba,0xbe]), Data([0xca,0xfe,0xba,0xbf])].contains(magic)
    }
}

/// Supplied by the signed bridge, never decoded from MCP tool arguments.
struct MCPExecution: Codable, Sendable {
    let sets: [String]
    let environment: [String]
    let identity: String

    func valid(for project: MCPProject) -> Bool {
        guard !sets.isEmpty, Set(sets).count == sets.count, sets.allSatisfy({ project.credentials?[$0] != nil }),
              identity.utf8.count == 64, identity.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return false }
        return inheritedNames != nil
    }

    // Environment entries are byte-delimited. A combining mark at the start of a
    // value can make "=" part of a larger Swift Character.
    var inheritedNames: Set<String>? {
        var names = Set<String>()
        for field in environment {
            let bytes = field.utf8
            guard let equal = bytes.firstIndex(of: 61), equal != bytes.startIndex, !bytes.contains(0),
                  names.insert(String(decoding: bytes[..<equal], as: UTF8.self)).inserted else { return nil }
        }
        return names
    }

    static func protected(_ name: String) -> Bool {
        ["PATH", "SSH_AUTH_SOCK", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT"].contains(name)
            || name.hasPrefix("DYLD_") || name.hasPrefix("LD_")
    }
}

/// Private runner input. The broker socket must never serialize this type as a response.
struct MCPCommandInput: Encodable, Sendable {
    let argv: [String]
    let cwd: String
    let execution: MCPExecution
    let values: [String: String]
    let clean: Bool
    var socket: String?
    var output = false
}

struct MCPCommandResult: Codable, Sendable {
    let exitCode: Int?
    let outputWithheld: Bool?
    let error: String?
    enum Stage: String, Codable { case input, directory, project, variables, environment, executable, identity, socket, launch }
    var stage: Stage?
    var stdout: String?
    var stderr: String?
    var truncated: Bool?

    enum CodingKeys: String, CodingKey {
        case exitCode = "exit_code", outputWithheld = "output_withheld", error, stage, stdout, stderr, truncated
    }

    var valid: Bool {
        guard stage == nil || error == "not_started" else { return false }
        if outputWithheld == false {
            guard let exitCode, (0...255).contains(exitCode), error == nil,
                  let stdout, let stderr, truncated != nil else { return false }
            return stdout.utf8.count <= 65536 && stderr.utf8.count <= 65536
        }
        guard stdout == nil, stderr == nil, truncated == nil else { return false }
        if let exitCode { return (0...255).contains(exitCode) && outputWithheld == true && error == nil }
        return outputWithheld == nil && (error == "not_started" || error == "unknown")
    }
}

extension VaultStore {
    struct MCPCommandPermit: Sendable {
        let pair: MCPPairing
        let attempt: Attempt
        let revisions: [String: UUID]
        var input: MCPCommandInput?
        let ssh: SSHAgentScope?

        /// Discard the decoded credential dictionary before waiting for command completion.
        mutating func takePayload(socket: String?) throws -> Data {
            guard var delivery = input, (ssh != nil) == (socket != nil) else { throw CLIError.refused }
            input = nil
            delivery.socket = socket
            return try JSONEncoder().encode(delivery)
        }
    }

    func prepareMCPCommand(_ request: RunRequest, pair: MCPPairing, host: CLIHost) async throws -> MCPCommandPermit {
        guard request.op == "execute", AgentPolicy.accepts(request), pair.matchesScope(of: request),
              let execution = request.execution, let executable = request.argv.first,
              let name = execution.sets.first else { throw CLIError.refused }
        var attempt = Attempt(trace: AccessTrace(started: now()), box: nil, variables: [],
                              argv0: executable, cwd: request.cwd, source: "mcp_run")
        do {
            let session = try await pairedSession(pair, host: host, attempt: &attempt)
            let current = try usable(.environment, session).named
            guard let selected = current[name] else { throw VaultError.changed }
            attempt.item = selected.item
            let clean = pair.info.project.clean == true
            var values: [String: String] = [:], sets: [String: [String]] = [:], revisions: [String: UUID] = [:]
            var highRisk = false
            for set in execution.sets {
                guard let revision = current[set], let entry = revision.value,
                      let names = pair.info.project.credentials?[set], !names.contains(where: MCPExecution.protected)
                else { throw CLIError.refused }
                guard !entry.isHTTPOnly else { throw CLIError.httpOnly }
                if request.sshKey != nil, names.contains(where: {
                    $0 == "GIT_CONFIG_COUNT" || $0.hasPrefix("GIT_CONFIG_KEY_") || $0.hasPrefix("GIT_CONFIG_VALUE_")
                }) { throw CLIError.refused }
                let fields = try EnvironmentSet.variables(EnvironmentSet.parse(entry.secret))
                let part = try CLIEnvironmentDelivery().resolve(names, fields: fields, reserved: Set(values.keys))
                values.merge(part.values) { original, _ in original }
                sets[set] = names
                revisions[set] = revision.id
                highRisk = highRisk || entry.isHighRisk
            }
            let scopeNames = (Array(values.keys) + (clean ? ["--clean-env"] : [])).sorted()
            guard scopeNames.count <= 256 else { throw CLIError.refused }
            var ssh: SSHAgentScope?
            if let key = request.sshKey {
                let keys = try usable(.ssh, session)
                guard let identities = Self.sshScopes(keys)[key], let first = identities.first else { throw CLIError.refused }
                highRisk = highRisk || keys.first(where: { $0.id == first.revision })?.value?.isHighRisk == true
                attempt.trace.sshFingerprint = first.fingerprint
                attempt.trace.sshItem = first.item
                ssh = SSHAgentScope(selectionID: attempt.id, session: session, pair: pair, item: first.item,
                    revision: first.revision, blobs: identities.map(\.blob), keyRevisions: Set(keys.map(\.id)))
            }
            attempt.variables = scopeNames
            attempt.trace.returnsOutput = false
            attempt.trace.directoryID = pair.info.project.directoryID
            let preview = try AccessJSON.approval(request.argv)
            var scope = CLIScope(item: selected.item, names: scopeNames,
                location: GrantLocation(path: request.cwd, directoryID: pair.info.project.directoryID),
                source: attempt.source, sshKey: request.sshKey, pair: pair, redact: nil)
            var approval = CLIApprovalRequest(id: attempt.id, box: session.box, set: execution.sets.joined(separator: " · "), item: selected.item,
                variables: scopeNames, argv: request.argv, cwd: request.cwd, highRisk: highRisk,
                interpreter: Self.isInterpreter(executable), source: attempt.source, sshKey: request.sshKey, http: nil, afterUnlock: false)
            if !highRisk && !approval.interpreter && MCPCommandBinding.isSystemBinary(executable) {
                scope.command = try MCPCommandBinding(request, revisions: revisions, keyRevision: ssh?.revision)
                scope.commandPreview = preview
                approval.repeatableCommand = true
            }
            approval.requestPreview = preview
            approval.keyFingerprint = attempt.trace.sshFingerprint
            approval.selectedSets = sets
            guard let inherited = execution.inheritedNames else { throw CLIError.refused }
            approval.overriddenVariables = inherited.intersection(values.keys).sorted()
            try await authorize(session, selected: selected, scope: scope, approval: approval,
                                prompt: "MCP · " + approval.set + " · " + preview, attempt: &attempt, host: host)
            let input = MCPCommandInput(argv: request.argv, cwd: request.cwd, execution: execution,
                                        values: values, clean: clean, output: attempt.trace.returnsOutput == true)
            var preflight = try JSONEncoder().encode(input)
            let size = preflight.count
            preflight.resetBytes(in: preflight.indices)
            guard size <= 1_048_576 else { throw CLIError.refused }
            let latest = try usable(.environment, session).named
            guard revisions.allSatisfy({ latest[$0.key]?.id == $0.value }) else { throw VaultError.changed }
            if let ssh, try !matchesSSHScope(ssh) { throw VaultError.changed }
            try commitAuthorization(session, selected: selected, scope: scope, attempt: &attempt, result: .unfinished)
            ssh?.commandGrantID = attempt.trace.grantID
            ssh?.environmentRevisions = revisions
            return MCPCommandPermit(pair: pair, attempt: attempt, revisions: revisions, input: input, ssh: ssh)
        } catch {
            recordRefusal(error, vault: request.vault, attempt: &attempt)
            throw error
        }
    }

    func commandAuthorized(_ permit: MCPCommandPermit) -> Bool {
        guard isActiveMCP(permit.pair) else { return false }
        if let id = permit.attempt.trace.grantID {
            return commandGrantActive(id, session: permit.pair.session)
        }
        return true
    }

    func commandIsActive(_ permit: MCPCommandPermit) -> Bool {
        guard commandAuthorized(permit) else { return false }
        if let ssh = permit.ssh { return (try? matchesSSHScope(ssh)) == true }
        guard let current = try? usable(.environment, permit.pair.session).named else { return false }
        return permit.revisions.allSatisfy { current[$0.key]?.id == $0.value }
    }

    func finishMCPCommand(_ permit: MCPCommandPermit, result: MCPCommandResult) throws {
        guard result.valid, permit.attempt.trace.returnsOutput == true || result.outputWithheld != false, commandIsActive(permit) else { throw CLIError.refused }
        var attempt = permit.attempt
        attempt.trace.exitCode = result.exitCode
        attempt.trace.outputWithheld = result.outputWithheld
        let status: CLIAuditEvent.Result = result.error == "unknown" ? .unfinished : result.exitCode == 0 ? .released : .failed
        try recordCLI(event(attempt, box: permit.pair.session.box, status), box: permit.pair.session.box)
    }
}
