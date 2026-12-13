import CloudKit
import XCTest
@testable import VaultCore

final class CloudKitShareCreationTests: XCTestCase {
    func testLostCreateResponsesReuseConfirmedZoneAndShare() async throws {
        let database = Database()
        database.zoneResponse = .networkFailure
        database.shareResponse = .networkFailure
        let vault = UUID()

        let first = try await database.confirmShare(vault)
        let retry = try await database.confirmShare(vault)

        XCTAssertEqual(first.recordID, retry.recordID)
        XCTAssertEqual(first.recordID.recordName, CKRecordNameZoneWideShare)
        XCTAssertEqual(first.recordID.zoneID.zoneName, CloudKitSharing.zoneName(vault))
        XCTAssertEqual(retry.publicPermission, .none)
        XCTAssertEqual(database.zoneSaves, 1)
        XCTAssertEqual(database.shareSaves, 1)
    }

    func testShareSaveWithoutReadbackCanBeRetriedInSameZone() async throws {
        let database = Database()
        database.persistShare = false
        let vault = UUID()

        do {
            _ = try await database.confirmShare(vault)
            XCTFail("Expected a share readback failure")
        } catch let error as CKError {
            XCTAssertEqual(error.code, .unknownItem)
        }

        database.persistShare = true
        let retry = try await database.confirmShare(vault)
        XCTAssertEqual(retry.recordID.zoneID, database.zone?.zoneID)
        XCTAssertEqual(database.zoneSaves, 1)
        XCTAssertEqual(database.shareSaves, 2)
    }

    func testExistingPublicShareIsRejectedWithoutReplacement() async throws {
        let database = Database()
        let vault = UUID()
        let share = try await database.confirmShare(vault)
        share.publicPermission = .readOnly

        do {
            _ = try await database.confirmShare(vault)
            XCTFail("Expected the existing share to be rejected")
        } catch VaultSyncError.record {
            XCTAssertEqual(database.zoneSaves, 1)
            XCTAssertEqual(database.shareSaves, 1)
        }
    }

    func testCancelledZoneSaveStopsBeforeShareCreation() async throws {
        let database = Database()
        database.zoneResponse = .operationCancelled
        let vault = UUID()

        do {
            _ = try await database.confirmShare(vault)
            XCTFail("Expected the zone save cancellation to propagate")
        } catch let error as CKError {
            XCTAssertEqual(error.code, .operationCancelled)
        }
        XCTAssertEqual(database.shareSaves, 0)

        _ = try await database.confirmShare(vault)
        XCTAssertEqual(database.zoneSaves, 1)
        XCTAssertEqual(database.shareSaves, 1)
    }

    func testProbeShareCanBeReopenedButRejectsAChangedMarkerOrPublicAccess() async throws {
        let database = Database()
        let vault = UUID()
        let type = "org.example.synthetic-share-check"
        let created = try await database.confirmShare(vault, shareType: type)
        let reopened = try await database.confirmShare(vault, shareType: type)
        XCTAssertEqual(created.recordID, reopened.recordID)
        XCTAssertEqual(try CloudKitSharing.validateReadOnlyShare(reopened, type: type), vault)
        XCTAssertThrowsError(try CloudKitSharing.validateReadOnlyShare(reopened, type: "org.example.other"))

        reopened.publicPermission = .readOnly
        XCTAssertThrowsError(try CloudKitSharing.validateReadOnlyShare(reopened, type: type)) { error in
            guard case VaultSyncError.restricted = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }

    #if DEBUG && os(macOS)
    func testProbeStatusDistinguishesInterruptedCreationFromStoppedShare() async throws {
        let missingZone = try await CloudKitShareProbeTransport.ownerStatus(fetchShare: { throw CKError(.zoneNotFound) }) {
            XCTFail("Cannot have a marker before the zone exists")
            return false
        }
        XCTAssertEqual(missingZone, .preparing)

        let incomplete = try await CloudKitShareProbeTransport.ownerStatus(fetchShare: { nil }) { false }
        XCTAssertEqual(incomplete, .preparing)

        let share = CKShare(recordZoneID: CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(UUID())))
        let missingMarker = try await CloudKitShareProbeTransport.ownerStatus(fetchShare: { share }) { false }
        XCTAssertEqual(missingMarker, .preparing)

        let active = try await CloudKitShareProbeTransport.ownerStatus(fetchShare: { share }) { true }
        XCTAssertEqual(active, .active(participants: 0))

        let stopped = try await CloudKitShareProbeTransport.ownerStatus(fetchShare: { nil }) { true }
        XCTAssertEqual(stopped, .stopped)
    }
    #endif

    func testViewerRetriesReadbackWithoutResubmittingAnAcceptedInvitation() async throws {
        var status: CKShare.ParticipantAcceptanceStatus = .pending
        var submissions = 0
        var readbacks = 0
        func submit() async throws {
            submissions += 1
            status = .accepted
        }
        func readBack() async throws {
            readbacks += 1
            if readbacks == 1 { throw CKError(.zoneNotFound) }
        }

        do {
            try await CloudKitBackend.confirmViewerAccess(.pending, account: .unrestricted, refreshPending: { status },
                                                          submit: submit, readBack: readBack)
            XCTFail("Expected the shared zone to be temporarily unavailable")
        } catch let error as CKError {
            XCTAssertEqual(error.code, .zoneNotFound)
        }

        try await CloudKitBackend.confirmViewerAccess(.pending, account: .unrestricted, refreshPending: { status },
                                                          submit: submit, readBack: readBack)
        XCTAssertEqual(submissions, 1)
        XCTAssertEqual(readbacks, 2)
    }

    func testChangedAccountDuringAcceptanceReadbackDiscardsResult() async throws {
        let generation = CloudVaultSync.accountGeneration()
        let validation = CloudVaultSync.accountValidator()
        do {
            try await CloudKitBackend.confirmViewerAccess(.accepted, account: validation, refreshPending: {
                XCTFail("An accepted invitation does not need another metadata request")
                return .accepted
            }, submit: { XCTFail("An accepted share must not be submitted again") }, readBack: {
                NotificationCenter.default.post(name: .CKAccountChanged, object: nil)
            })
            XCTFail("A late readback must not return a registration for the new account")
        } catch VaultSyncError.account { }
        XCTAssertNotEqual(generation, CloudVaultSync.accountGeneration())
        XCTAssertThrowsError(try validation())
        XCTAssertNoThrow(try CloudVaultSync.accountValidator()())
    }

    func testRevokedPendingInvitationIsNotSubmittedOrRegistered() async throws {
        do {
            try await CloudKitBackend.confirmViewerAccess(.pending, account: .unrestricted, refreshPending: { .removed },
                submit: { XCTFail("No acceptance after revocation") }, readBack: { XCTFail("No registration after revocation") })
            XCTFail("Expected a revoked invitation to be rejected")
        } catch VaultSyncError.restricted { }
    }

    func testFormalAndProbeZonesCannotOpenEachOthersShares() async throws {
        let id = UUID()
        let formal = try await Database().confirmShare(id, shareType: CloudKitSharing.shareType)
        let probe = try await Database().confirmShare(id, shareType: CloudKitSharing.probeType)
        XCTAssertNotEqual(formal.recordID.zoneID, probe.recordID.zoneID)
        XCTAssertThrowsError(try CloudKitSharing.validateReadOnlyShare(probe, type: CloudKitSharing.shareType))
        XCTAssertThrowsError(try CloudKitSharing.validateReadOnlyShare(formal, type: CloudKitSharing.probeType))
        let location = CloudKitSharing.location(shared: false, zone: probe.recordID.zoneID)
        XCTAssertNil(CloudKitSharing.parse(location))
        XCTAssertNotNil(CloudKitSharing.parse(location, type: CloudKitSharing.probeType))
    }

    func testStoredReferenceMustMatchScopeIdentityAndOwnerOperation() throws {
        let id = UUID()
        let zone = CKRecordZone.ID(zoneName: CloudKitSharing.zoneName(id), ownerName: "synthetic-owner")
        let location = CloudKitSharing.location(shared: true, zone: zone)
        let viewer = SharedVaultRef(id: id, location: location, writable: false)
        XCTAssertEqual(try CloudKitSharing.zone(for: viewer), zone)
        XCTAssertThrowsError(try CloudKitSharing.zone(for: viewer, requireOwner: true))
        XCTAssertThrowsError(try CloudKitSharing.zone(for: .init(id: id, location: location, writable: true)))
        XCTAssertThrowsError(try CloudKitSharing.zone(for: .init(id: UUID(), location: location, writable: false)))
    }

    func testDiscoveryKeepsAccessibleZonesWhenAnotherShareIsRevokedAndPropagatesOutages() async throws {
        let ids = (0..<3).map { _ in UUID() }
        let zones = ids.map { CKRecordZone(zoneName: CloudKitSharing.zoneName($0)) }
        let refs = try await CloudKitBackend.visibleShares(in: zones, shared: true) { id, _ in
            if id == ids[0] { throw CKError(.permissionFailure) }
            if id == ids[1] { throw CKError(.userDeletedZone) }
        }
        XCTAssertEqual(refs, [SharedVaultRef(id: ids[2], location: CloudKitSharing.location(shared: true, zone: zones[2].zoneID),
                                             writable: false)])

        do {
            _ = try await CloudKitBackend.visibleShares(in: zones, shared: true) { _, _ in throw CKError(.networkFailure) }
            XCTFail("An outage must not look like an empty share list")
        } catch let error as CKError {
            XCTAssertEqual(error.code, .networkFailure)
        }
    }

    #if os(macOS)
    func testRecoveredOwnerMustMatchSignedGenesisBeforeCloudOnlyRevocation() async throws {
        let id = UUID()
        let admin = SharedAdminKey(vaultID: id)
        let genesis = try SharedVaultOwner.create(admin: admin, device: SharedDeviceIdentity()).directory
        let path = SyncObjectPath.external(id: SharedDirectory.objectID(seq: 1))
        let objects = PublicationObjects(objects: [path.path: try genesis.encoded()])
        let reader = SharedVaultChannel(store: objects, vault: id, limit: .standard, epochFloor: 0, writable: false)
        let location = "synthetic-container/zone/original-owner"
        let restored = SharedInvite(vaultID: id, ownerFingerprint: admin.ownerFingerprint, pairingLocation: location)
        try await CloudKitBackend.verifyRecoveredOwner(restored, location: location, reader: reader)
        do {
            try await CloudKitBackend.verifyRecoveredOwner(restored, location: "synthetic-container/zone/other-owner", reader: reader)
            XCTFail("A copied signed genesis in a different account is not the original share")
        } catch SharedVaultError.pairing { }
        do {
            try await CloudKitBackend.verifyRecoveredOwner(admin.invite, location: location, reader: reader)
            XCTFail("An unbound legacy key cannot identify the original CloudKit location")
        } catch SharedVaultError.pairing { }
        do {
            let otherSigner = SharedAdminKey(vaultID: id)
            let wrong = SharedInvite(vaultID: id, ownerFingerprint: otherSigner.ownerFingerprint, pairingLocation: location)
            try await CloudKitBackend.verifyRecoveredOwner(wrong, location: location, reader: reader)
            XCTFail("A matching vault UUID alone cannot establish the recovered owner's identity")
        } catch SharedVaultError.untrustedOwner { }
        let writes = await objects.writes
        XCTAssertEqual(writes, 0)
    }

    func testStopWithLostResponseConfirmsAbsenceAndRetryDoesNotDeleteAgain() async throws {
        var active = true
        var deletes = 0
        func stop() async throws {
            try await CloudKitBackend.confirmStopped(exists: { active }, delete: {
                active = false
                deletes += 1
                throw CKError(.networkFailure)
            })
        }
        try await stop()
        try await stop()
        XCTAssertEqual(deletes, 1)
    }

    func testStopRequiresReadableConfirmedAbsence() async throws {
        do {
            try await CloudKitBackend.confirmStopped(exists: { true }, delete: {})
            XCTFail("An acknowledged delete still needs server readback")
        } catch VaultSyncError.interrupted { }
        var reads = 0
        do {
            try await CloudKitBackend.confirmStopped(exists: {
                reads += 1
                guard reads == 1 else { throw CKError(.networkFailure) }
                return true
            }, delete: {})
            XCTFail("An inaccessible zone is not confirmation")
        } catch let error as CKError {
            XCTAssertEqual(error.code, .networkFailure)
        }
    }
    #endif

    private final class Database {
        private(set) var zone: CKRecordZone?
        private var share: CKRecord?
        private(set) var zoneSaves = 0
        private(set) var shareSaves = 0
        var zoneResponse: CKError.Code?
        var shareResponse: CKError.Code?
        var persistShare = true

        func confirmShare(_ vault: UUID, shareType: String? = nil) async throws -> CKShare {
            try await CloudKitSharing.confirmPrivateShare(vault: vault, shareType: shareType, fetchZone: fetchZone, saveZone: saveZone,
                fetchRecord: fetchRecord, saveRecord: saveRecord)
        }

        private func fetchZone(_ id: CKRecordZone.ID) async throws -> CKRecordZone {
            guard let zone, zone.zoneID == id else { throw CKError(.zoneNotFound) }
            return zone
        }

        private func saveZone(_ zone: CKRecordZone) async throws -> CKRecordZone {
            zoneSaves += 1
            self.zone = zone
            if let zoneResponse { throw CKError(zoneResponse) }
            return zone
        }

        private func fetchRecord(_ id: CKRecord.ID) async throws -> CKRecord {
            guard let share, share.recordID == id else { throw CKError(.unknownItem) }
            return share
        }

        private func saveRecord(_ record: CKRecord) async throws -> CKRecord {
            shareSaves += 1
            if persistShare { self.share = record }
            if let shareResponse { throw CKError(shareResponse) }
            return record
        }
    }
}
