import XCTest
@testable import ZeroVaultWorkspace

@MainActor
final class BackupExportTests: XCTestCase {
    func testCancellingSaveDiscardsTheDocumentWithoutReportingAnError() async throws {
        let model = VaultWorkspace()
        model.document = BackupDocument((Data([1]), "fixture.zvbackup"))
        let id = try XCTUnwrap(model.document?.id)
        // SwiftUI resets its presentation binding before calling onCancellation.
        model.exporting = false
        model.finishBackupExport(id)
        XCTAssertNil(model.document)
        XCTAssertNil(model.error)
        XCTAssertNil(model.toast)
    }

    func testFailedSaveCanBeRetriedAndLateCallbacksDoNotAffectTheRetry() async {
        let model = VaultWorkspace()
        let file = BackupDocument((Data([1]), "first.zvbackup"))
        model.document = file
        model.exporting = true
        model.finishBackupExport(file.id, result: .failure(CocoaError(.fileWriteNoPermission)))
        XCTAssertNil(model.document)
        XCTAssertFalse(model.exporting)
        XCTAssertNotNil(model.error)

        model.error = nil
        let retry = BackupDocument((Data([2]), "retry.zvbackup"))
        model.document = retry
        model.exporting = true
        model.finishBackupExport(file.id)
        XCTAssertEqual(model.document?.id, retry.id)
        XCTAssertTrue(model.exporting)
        model.finishBackupExport(retry.id, result: .success(URL(fileURLWithPath: "/synthetic/retry.zvbackup")))
        XCTAssertNil(model.document)
        XCTAssertFalse(model.exporting)
        XCTAssertNotNil(model.toast)
        XCTAssertNil(model.error)
    }

    func testLockDiscardsExportAndIgnoresLateFailure() async {
        let model = VaultWorkspace()
        let file = BackupDocument((Data([1]), "fixture.zvbackup"))
        model.document = file
        model.exporting = true
        model.lock()
        model.finishBackupExport(file.id, result: .failure(CocoaError(.fileWriteNoPermission)))
        XCTAssertNil(model.document)
        XCTAssertFalse(model.exporting)
        XCTAssertNil(model.error)
    }
}
