import CryptoKit
import Foundation

struct MigrationBinding: Codable, Equatable, Sendable {
    let backend: SyncBackendKind
    let account: String
}

struct MigrationMove: Codable, Equatable, Sendable {
    let vault: UUID
    let id: UUID
    let generation: Int
    let source: MigrationBinding
    let target: MigrationBinding
    let sourceMaster: Data
    // A cancelled transfer can leave one authenticated, unpublished password baseline.
    var stagedMaster: Data?
}

struct MigrationRecord: Codable, Equatable, Sendable {
    enum Phase: String, Codable, Hashable, Sendable { case frozen, activated, cancelled }
    let version: Int
    let move: MigrationMove
    let binding: MigrationBinding
    let phase: Phase
    let signature: Data
    static let maxBytes = 32 * 1024
    static let maxRecords = 64

    private struct Payload: Codable {
        let version: Int
        let move: MigrationMove
        let binding: MigrationBinding
        let phase: Phase
    }

    private static func signer(_ key: SymmetricKey) throws -> Curve25519.Signing.PrivateKey {
        let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: key,
                                            info: Data("ZeroVault/sync-migration/signing/v1".utf8),
                                            outputByteCount: 32)
        var bytes = derived.withUnsafeBytes { Data($0) }
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: bytes)
    }

    private static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(value)
    }

    init(move: MigrationMove, binding: MigrationBinding, phase: Phase, key: SymmetricKey) throws {
        version = 1
        self.move = move
        self.binding = binding
        self.phase = phase
        signature = try Self.signer(key).signature(for: Self.encode(Payload(version: 1, move: move, binding: binding, phase: phase)))
    }

    func encoded() throws -> Data { try Self.encode(self) }

    func describes(_ move: MigrationMove, at phase: Phase) -> Bool {
        self.move == move && self.phase == phase
    }

    func cancelsOrSupersedes(_ previous: MigrationMove) -> Bool {
        phase == .cancelled && binding == previous.source && move.source == binding &&
            move.generation >= previous.generation
    }

    func verify(vault: UUID, binding: MigrationBinding, key: SymmetricKey) throws {
        guard version == 1, move.vault == vault, move.source.backend != move.target.backend,
              move.generation > 0, move.sourceMaster.count == 32, self.binding == binding,
              move.stagedMaster.map({ $0.count == 32 }) ?? true,
              binding == move.source || binding == move.target,
              try Self.signer(key).publicKey.isValidSignature(signature, for:
                Self.encode(Payload(version: version, move: move, binding: binding, phase: phase)))
        else { throw VaultSyncError.record }
    }

    static func head(in records: [MigrationRecord], vault: UUID, binding: MigrationBinding, key: SymmetricKey,
                     accepted: MigrationRecord? = nil, targetFence: MigrationRecord? = nil) throws -> MigrationRecord? {
        guard records.count <= maxRecords else { throw VaultSyncError.sizeLimit }
        for record in records { try record.verify(vault: vault, binding: binding, key: key) }
        let generations = Dictionary(grouping: records, by: \.move.generation)
        var heads: [Int: MigrationRecord] = [:]
        for (generation, group) in generations {
            // Drive permits simultaneous creates at the same path. Only signed source
            // freezes can compete. A completed decision must have its own freeze.
            let frozen = group.filter { $0.phase == .frozen }
            guard let first = frozen.min(by: { $0.move.id.uuidString < $1.move.id.uuidString }) else {
                throw VaultSyncError.record
            }
            if frozen.contains(where: { $0.move != first.move }) {
                guard binding.backend == .googleDrive, frozen.allSatisfy({ $0.move.source == binding }),
                      Dictionary(grouping: frozen, by: \.move.id).values.allSatisfy({ copies in
                          copies.allSatisfy { $0 == copies.first }
                      }) else { throw VaultSyncError.record }
            }
            let decisions = group.filter { $0.phase != .frozen }
            if let decision = decisions.first {
                guard decisions.allSatisfy({ $0 == decision }), frozen.contains(where: { $0.move == decision.move })
                else { throw VaultSyncError.record }
                heads[generation] = decision
            } else {
                // CloudKit serializes target freezes. A late Drive create cannot
                // preempt a move that has already acquired the target.
                let fence = targetFence ?? accepted
                heads[generation] = frozen.first {
                    fence?.binding == $0.move.target && fence?.move == $0.move
                } ?? first
            }
        }
        if let accepted, accepted.binding == binding {
            guard records.contains(where: { $0.describes(accepted.move, at: accepted.phase) }) else { throw VaultSyncError.record }
        }
        guard let latest = generations.keys.max() else { return nil }
        return heads[latest]
    }
}

struct MigrationProgress: Codable, Equatable, Sendable {
    enum Phase: String, Codable, Sendable { case preparing, transferring, activating, cancelling, following }
    let move: MigrationMove
    var phase: Phase
    var sourceConfirmed: Set<UUID>
}

enum MigrationSnapshotRole {
    case source, staging, destination
}

struct MigrationSnapshot {
    let heads: [CloudManifest]
    let delta: SyncDelta
}

public struct VaultMigrationSummary: Equatable, Sendable {
    public let source: SyncBackendKind
    public let target: SyncBackendKind
    public let isFollowing: Bool
    public let canCancel: Bool
    public let isCancelling: Bool
}
