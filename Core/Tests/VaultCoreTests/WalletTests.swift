import CWallet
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

    func testMnemonicChecksumAcrossWordCountsAndWhitespace() throws {
        for byteCount in [16, 20, 24, 28, 32] {
            let phrase = Mnemonic.encode(entropy: Data(0..<UInt8(byteCount)))
            let words = try Mnemonic.validate(phrase.replacingOccurrences(of: " ", with: "\n\u{3000}"))
            XCTAssertEqual(words.count, byteCount * 3 / 4)
            XCTAssertEqual(words.joined(separator: " "), phrase)
            var invalid = words
            let last = try XCTUnwrap(words.last)
            let index = try XCTUnwrap(Mnemonic.englishWords.firstIndex(of: last))
            invalid[words.count - 1] = Mnemonic.englishWords[index ^ 1]
            XCTAssertThrowsError(try Mnemonic.validate(invalid.joined(separator: " ")))
        }
        XCTAssertThrowsError(try Mnemonic.validate(String(repeating: "abandon ", count: 10_000)))
    }

    func testWalletAdapterRejectsInvalidSeedLengthsAndClearsOutput() {
        var output = ZVWalletAddresses()
        var bytes = [UInt8](repeating: 1, count: 65)
        XCTAssertTrue(zv_wallet_addresses(&bytes, 64, &output))
        for length in [0, 63, 65] {
            XCTAssertFalse(zv_wallet_addresses(&bytes, length, &output))
            XCTAssertTrue(withUnsafeBytes(of: output) { $0.allSatisfy { $0 == 0 } })
        }
        XCTAssertFalse(zv_wallet_addresses(nil, 64, &output))
        XCTAssertFalse(zv_wallet_addresses(&bytes, 64, nil))
    }

    func testAddressComparisonRejectsUnicodeEquivalentBytes() throws {
        let phrase = Mnemonic.encode(entropy: Data(repeating: 0, count: 16))
        let valid = try WalletAddresses.derive(from: phrase)
        let substituted = valid.sol.replacingOccurrences(of: "K", with: "\u{212A}")
        XCTAssertEqual(valid.sol, substituted)
        XCTAssertFalse(valid.sol.utf8.elementsEqual(substituted.utf8))
        let altered = WalletAddresses(eth: valid.eth, sol: substituted, btc: valid.btc)
        XCTAssertNotEqual(valid, altered)
        var entry = Entry(kind: .seed, title: "Mock", secret: phrase)
        entry.walletAddresses = altered
        XCTAssertThrowsError(try entry.checkedWalletAddresses())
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
        let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Fixture", password: "Synthetic fixture wallet-test passphrase")
        let item = UUID()
        let entryToSave = draft.verifiedEntry(title: "Test cold wallet", tags: ["wallet"])
        try await store.save(entryToSave, item: item, parents: [], session: session)
        await store.lock(session.box)
        let reopened = try await store.unlock(session.box, password: "Synthetic fixture wallet-test passphrase")
        let heads = try await store.heads(reopened)
        let revision = try XCTUnwrap(heads.first)
        let entry = try XCTUnwrap(revision.value)
        XCTAssertEqual(entry.walletAddresses, draft.addresses)
        XCTAssertTrue(entry.hasWalletRecoveryVerification)
        XCTAssertEqual(entry.secret, draft.phrase)
        XCTAssertEqual(entry.tags, ["wallet"])

        var legacy = entry
        legacy.walletRecoveryVerified = nil
        XCTAssertFalse(legacy.hasWalletRecoveryVerification)
        let unverified = Revision(id: revision.id, item: item, parents: [], value: legacy, createdAt: revision.createdAt)
        legacy.walletAddresses = nil
        let replay = Revision(id: revision.id, item: item, parents: [], value: legacy, createdAt: revision.createdAt)
        var history = History()
        XCTAssertTrue(try history.insert(replay))
        XCTAssertTrue(try history.insert(unverified))
        XCTAssertTrue(try history.insert(revision))
        XCTAssertFalse(try history.insert(replay))
        XCTAssertFalse(try history.insert(unverified))
        XCTAssertTrue(history.byID[revision.id]?.value?.hasWalletRecoveryVerification == true)
        XCTAssertEqual(history.byID[revision.id]?.value?.walletAddresses, draft.addresses)
    }

    func testWalletCannotBeSavedOrVerifiedWithoutABiometricEnvelope() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directory: directory, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Unverified", password: "Synthetic fixture wallet-test passphrase")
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
        XCTAssertFalse(try XCTUnwrap(old.value).hasWalletRecoveryVerification)
    }

    func testRestoredWalletAddressesMustMatchItsMnemonic() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = try VaultStore(directory: directory.appendingPathComponent("source"), directoryKey: .init(size: .bits256))
        let target = try VaultStore(directory: directory.appendingPathComponent("target"), directoryKey: .init(size: .bits256))
        let password = "Synthetic fixture wallet passphrase"
        let backupPassword = "Synthetic fixture wallet backup"
        let session = try await source.createAndUnlock(name: "Wallet backup", password: password)
        let draft = try WalletDraft(wordCount: 12)
        let correct = draft.verifiedEntry(title: "Wallet fixture", tags: [])
        var mismatched = correct
        mismatched.title = "Mismatched wallet"
        mismatched.walletAddresses = try WalletDraft(wordCount: 12).addresses
        for entry in [correct, mismatched] {
            try await source.save(entry, item: UUID(), parents: [], session: session)
        }
        let archive = try await source.export(session, password: backupPassword, authorization: .masterPassword(password))
        let preview = try await target.inspect(archive, password: backupPassword)
        let box = try await target.restore(preview, newPassword: password)
        let restored = try await target.unlock(box, password: password)
        let rows = try await target.heads(restored)
        let trusted = try XCTUnwrap(rows.first { $0.value?.title == correct.title })
        let addresses = try await target.receiveAddresses(for: trusted, session: restored)
        XCTAssertEqual(addresses, draft.addresses)
        let divergent = try XCTUnwrap(rows.first { $0.value?.title == mismatched.title })
        XCTAssertTrue(divergent.value?.hasWalletRecoveryVerification == true)
        do {
            _ = try await target.receiveAddresses(for: divergent, session: restored)
            XCTFail("Presented addresses that are unrelated to the restored mnemonic")
        } catch VaultError.invalid {}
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
        let heads = [login, other, factor, bad]
        XCTAssertNotNil(PasswordAudit.linkedTimeCode(for: login, in: heads))
        XCTAssertNil(PasswordAudit.linkedTimeCode(for: other, in: heads))
        let duplicate = Revision(id: UUID(), item: UUID(), parents: [], value: factor.value)
        XCTAssertNil(PasswordAudit.linkedTimeCode(for: login, in: heads + [duplicate]))
        let conflict = Revision(id: UUID(), item: factor.item, parents: [], value: factor.value)
        XCTAssertNil(PasswordAudit.linkedTimeCode(for: login, in: heads + [conflict]))
    }
}
