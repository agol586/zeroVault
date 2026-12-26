import Foundation
import os

/// Local audit reference. Contains neither a grant nor the socket lease.
public struct SSHSelectionReference: Sendable {
    public let id: UUID
    public let connectionID: UUID?
    public let bridgePID: Int32?
    public internal(set) var pairingApproved = false
    let box: UUID
    let item: UUID
    let revision: UUID
}

/// A command may keep its agent socket open, but never transfer it to a new session or revision.
struct SSHAgentScope: Sendable {
    let selectionID: UUID
    let session: Session
    let pair: MCPPairing?
    let item: UUID
    let revision: UUID
    let blobs: [Data]
    let keyRevisions: Set<UUID>
    // A combined selection is valid only while the entire command remains authorized.
    var pairingApproved = false
    var commandGrantID: UUID?
    var environmentRevisions: [String: UUID] = [:]
    let revoked = OSAllocatedUnfairLock(initialState: false)

    var selection: SSHSelectionReference {
        SSHSelectionReference(id: selectionID, connectionID: pair?.id, bridgePID: pair?.info.pid, pairingApproved: pairingApproved,
                              box: session.box.id, item: item, revision: revision)
    }
}

extension VaultStore {
    /// The CLI selects a name, but OpenSSH selects a blob. Both must identify the same entry.
    static func sshScopes(_ keys: [Revision]) -> [String: [SSHAgentIdentity]] {
        let identities = sshAgentIdentities(keys, includeComments: false).filter(\.available)
        let byItem = Dictionary(grouping: identities, by: \.item)
        return keys.named.compactMapValues { byItem[$0.item] }
    }

    func isActiveSSHScope(_ scope: SSHAgentScope) -> Bool {
        guard !scope.revoked.withLock({ $0 }), isCurrentSession(scope.session),
              scope.pair.map(isActiveMCP) ?? true else { return false }
        return scope.commandGrantID.map { commandGrantActive($0, session: scope.session) } ?? true
    }

    func beginSSHSelection(_ scope: SSHAgentScope) throws {
        guard try matchesSSHScope(scope) else { throw VaultError.changed }
        sshSelections[scope.session, default: [:]][scope.selectionID] = scope
    }

    func endSSHSelection(_ scope: SSHAgentScope) {
        sshSelections[scope.session]?[scope.selectionID] = nil
        if sshSelections[scope.session]?.isEmpty == true { sshSelections[scope.session] = nil }
    }

    // Keep the owner socket alive only while the selection is usable. Avoid
    // decrypting the entire history every 200 ms when no revision has changed.
    func checkedSSHScope(_ scope: SSHAgentScope, since epoch: UUID? = nil) -> UUID? {
        if epoch == revisionEpoch { return isActiveSSHScope(scope) ? revisionEpoch : nil }
        return (try? matchesSSHScope(scope)) == true ? revisionEpoch : nil
    }

    func matchesSSHScope(_ scope: SSHAgentScope) throws -> Bool {
        guard isActiveSSHScope(scope) else { throw CLIError.refused }
        if !scope.environmentRevisions.isEmpty {
            let current = try usable(.environment, scope.session).named
            guard scope.environmentRevisions.allSatisfy({ current[$0.key]?.id == $0.value }) else { return false }
        }
        let keys = try usable(.ssh, scope.session)
        // Unchanged immutable revisions need no further private key parsing.
        if Set(keys.map(\.id)) == scope.keyRevisions { return true }
        guard let selected = keys.first(where: { $0.item == scope.item && $0.id == scope.revision }),
              let name = selected.value?.title, let current = Self.sshScopes(keys)[name] else { return false }
        return current.map(\.blob) == scope.blobs
    }

    func scopedAgentReply(_ packet: Data, scope: SSHAgentScope,
                          sign: @Sendable () async throws -> Data) async throws -> Data {
        try Task.checkCancellation()
        guard try matchesSSHScope(scope) else { throw VaultError.changed }
        switch packet.first {
        case 11:
            guard packet.count == 1 else { throw AssetError.key }
            // Never forward the full agent listing or its private comments to a scoped client.
            var reply = Data([12]) + SSHWire.word(scope.blobs.count)
            for blob in scope.blobs {
                reply.append(SSHWire.field(blob))
                reply.append(SSHWire.text(""))
            }
            return reply
        case 13:
            var reader = SSHReader(data: packet, offset: 1)
            guard scope.blobs.contains(try reader.field()) else { throw AssetError.key }
            let signature = try await sign()
            try Task.checkCancellation()
            guard try matchesSSHScope(scope) else { throw VaultError.changed }
            return signature
        default:
            throw AssetError.key
        }
    }
}
