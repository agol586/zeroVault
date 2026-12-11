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

    func testProbeRetriesReadbackWithoutResubmittingAnAcceptedInvitation() async throws {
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
            try await CloudKitShareProbeTransport.confirmViewerAccess(status, submit: submit, readBack: readBack)
            XCTFail("Expected the shared zone to be temporarily unavailable")
        } catch let error as CKError {
            XCTAssertEqual(error.code, .zoneNotFound)
        }

        try await CloudKitShareProbeTransport.confirmViewerAccess(status, submit: submit, readBack: readBack)
        XCTAssertEqual(submissions, 1)
        XCTAssertEqual(readbacks, 2)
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
