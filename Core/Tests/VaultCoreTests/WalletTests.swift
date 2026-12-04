import Foundation
import XCTest
@testable import VaultCore

final class WalletTests: XCTestCase {
    func testMainnetAddressVectors() throws {
        let phrase = Array(repeating: "abandon", count: 11).joined(separator: " ") + " about"
        XCTAssertEqual(Mnemonic.encode(entropy: Data(repeating: 0, count: 16)), phrase)
        let addresses = try WalletAddresses.derive(from: phrase)
        XCTAssertEqual(addresses.btc, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
        XCTAssertEqual(addresses.eth, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94")
        XCTAssertEqual(addresses.sol, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk")
        XCTAssertThrowsError(try WalletAddresses.derive(from: "invalid"))
    }

    func testGeneratedWalletPersistsAndRejectsLegacyReplay() async throws {
        let short = try WalletDraft(wordCount: 12)
        let draft = try WalletDraft(wordCount: 24)
        XCTAssertEqual(try Mnemonic.validate(short.phrase).count, 12)
        XCTAssertEqual(try Mnemonic.validate(draft.phrase).count, 24)
        XCTAssertNotEqual(draft.addresses, short.addresses)
        XCTAssertThrowsError(try WalletDraft(wordCount: 18))

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try OfflineStore(directory: directory, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Fixture", password: "wallet-test")
        let item = UUID()
        let entryToSave = draft.verifiedEntry(title: "Test cold wallet", tags: ["wallet"])
        try await store.save(entryToSave, item: item, parents: [], session: session)
        await store.lock(session.box)
        let reopened = try await store.unlock(session.box, password: "wallet-test")
        let heads = try await store.heads(reopened)
        let revision = try XCTUnwrap(heads.first)
        let entry = try XCTUnwrap(revision.value)
        XCTAssertEqual(entry.walletAddresses, draft.addresses)
        XCTAssertTrue(entry.canCopyWalletAddresses)
        XCTAssertEqual(entry.secret, draft.phrase)
        XCTAssertEqual(entry.tags, ["wallet"])

        var legacy = entry
        legacy.walletRecoveryVerified = nil
        XCTAssertFalse(legacy.canCopyWalletAddresses)
        let unverified = Revision(id: revision.id, item: item, parents: [], value: legacy, createdAt: revision.createdAt)
        legacy.walletAddresses = nil
        let replay = Revision(id: revision.id, item: item, parents: [], value: legacy, createdAt: revision.createdAt)
        var history = History()
        XCTAssertTrue(try history.insert(replay))
        XCTAssertTrue(try history.insert(unverified))
        XCTAssertTrue(try history.insert(revision))
        XCTAssertFalse(try history.insert(replay))
        XCTAssertFalse(try history.insert(unverified))
        XCTAssertTrue(history.byID[revision.id]?.value?.canCopyWalletAddresses == true)
        XCTAssertEqual(history.byID[revision.id]?.value?.walletAddresses, draft.addresses)
    }

    func testWalletCannotBeSavedOrVerifiedWithoutABiometricEnvelope() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try OfflineStore(directory: directory, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Unverified", password: "wallet-test")
        let draft = try WalletDraft(wordCount: 12)
        let item = UUID()
        do {
            try await store.saveWallet(draft, item: item, title: "Wallet fixture", tags: [], session: session)
            XCTFail("Wallet save unexpectedly succeeded without device authorization")
        } catch VaultError.deviceRequired {}
        let afterRejectedSave = try await store.heads(session)
        XCTAssertTrue(afterRejectedSave.isEmpty)

        var oldEntry = draft.verifiedEntry(title: "Existing wallet", tags: [])
        oldEntry.walletRecoveryVerified = nil
        try await store.save(oldEntry, item: item, parents: [], session: session)
        let heads = try await store.heads(session)
        let old = try XCTUnwrap(heads.first)
        do {
            try await store.verifyWalletRecovery(old, session: session)
            XCTFail("The addresses became available without device authorization")
        } catch VaultError.deviceRequired {}
        let afterRejectedVerification = try await store.heads(session)
        XCTAssertEqual(afterRejectedVerification, [old])
        XCTAssertFalse(try XCTUnwrap(old.value).canCopyWalletAddresses)
    }

    func testMFAMatchesAnExactSavedAccount() throws {
        func row(kind: Entry.Kind, user: String, host: String, secret: String) -> Revision {
            var entry = Entry(kind: kind, title: user, username: user, secret: secret)
            entry.service = host
            return Revision(id: UUID(), item: UUID(), parents: [], value: entry)
        }
        let login = row(kind: .login, user: "alex", host: "example.test", secret: "synthetic")
        let other = row(kind: .login, user: "blair", host: "example.test", secret: "synthetic")
        let factor = row(kind: .totp, user: "alex", host: "example.test", secret: "JBSWY3DPEHPK3PXP")
        let bad = row(kind: .totp, user: "blair", host: "example.test", secret: "!")
        XCTAssertEqual(PasswordAudit.loginsWithoutSavedMFA([login, other, factor, bad]), [other])
    }
}
