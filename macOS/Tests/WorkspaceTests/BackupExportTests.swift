import XCTest
@testable import ZeroVaultWorkspace

@MainActor
final class BackupExportTests: XCTestCase {
    func testCancellingSaveDiscardsTheDocumentWithoutReportingAnError() async throws {
        let model = makeWorkspace()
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
        let model = makeWorkspace()
        let file = BackupDocument((Data([1]), "first.zvbackup"))
        model.document = file
        model.exporting = true
        let previous = model.backupExportPresented
        XCTAssertTrue(previous.wrappedValue)
        model.finishBackupExport(file.id, result: .failure(CocoaError(.fileWriteNoPermission)))
        XCTAssertNil(model.document)
        XCTAssertFalse(model.exporting)
        XCTAssertNotNil(model.error)

        model.error = nil
        let retry = BackupDocument((Data([2]), "retry.zvbackup"))
        model.document = retry
        model.exporting = true
        XCTAssertFalse(previous.wrappedValue)
        previous.wrappedValue = false
        model.finishBackupExport(file.id)
        XCTAssertTrue(model.backupExportPresented.wrappedValue)
        XCTAssertEqual(model.document?.id, retry.id)
        XCTAssertTrue(model.exporting)
        model.finishBackupExport(retry.id, result: .success(URL(fileURLWithPath: "/synthetic/retry.zvbackup")))
        XCTAssertNil(model.document)
        XCTAssertFalse(model.exporting)
        XCTAssertNotNil(model.toast)
        XCTAssertNil(model.error)
    }

    func testLockDiscardsExportAndIgnoresLateFailure() async {
        let model = makeWorkspace()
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

extension BackupExportTests {
    func testStorageFullUsesAppLanguageAndDiscardsFailedExport() {
        defer { L10n.setOverride(.system) }
        let model = makeWorkspace()
        for (language, expected) in [(AppLanguage.en, "Not enough storage space. Free up space and try again."),
                                     (.zhHans, "存储空间不足。请释放空间后重试。")] {
            L10n.setOverride(language)
            let document = BackupDocument((Data([1]), "mock.zvbackup"))
            model.document = document
            model.exporting = true
            let failure = CocoaError(.fileWriteOutOfSpace, userInfo: [NSFilePathErrorKey: "/mock/private"])
            model.finishBackupExport(document.id, result: .failure(failure))
            XCTAssertEqual(model.error, expected)
            XCTAssertEqual(L(POSIXError(.ENOSPC)), expected)
            XCTAssertNil(model.document)
            XCTAssertFalse(model.exporting)
        }
    }
}
