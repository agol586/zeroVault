import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class LibraryTests: XCTestCase {
    private func revision(_ value: Entry?, item: UUID = UUID()) -> Revision {
        Revision(id: UUID(), item: item, parents: [], value: value)
    }

    func testSigningDeviceCaptionDistinguishesAvailabilityFromTheRecordedName() {
        let name = "Synthetic Mac · 12345678"
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: name, isAvailableOnThisDevice: false).caption, "本机不可用 · 绑定设备：" + name)
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: name, isAvailableOnThisDevice: true).caption, "本机可用 · 绑定设备：" + name)
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: nil, isAvailableOnThisDevice: false).caption, "本机不可用 · 未记录绑定设备名称")
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: nil, isAvailableOnThisDevice: true).caption, "本机可用")
    }

    func testLibraryGroupsHardwareAndSoftwareKeysAndOmitsDeletedItems() {
        let enclave = Entry(kind: .ssh, title: "Z hardware key", secret: SSHIdentity.enclavePrefix + "fixture")
        let software = Entry(kind: .ssh, title: "A software key", secret: "synthetic software key")
        let token = Entry(kind: .token, title: "API", secret: "fixture")
        let env = Entry(kind: .environment, title: "Environment", secret: "MODE=demo")
        let entries = [env, token, software, enclave]
        XCTAssertEqual(entries.filter(LibraryCollection.enclaveSSH.contains), [enclave])
        XCTAssertEqual(entries.filter(LibraryCollection.softwareSSH.contains), [software])
        XCTAssertEqual(entries.filter(LibraryCollection.developerSecrets.contains), [env, token])
        let model = OfflineWorkspace()
        model.heads = entries.map { revision($0) } + [revision(nil)]
        XCTAssertEqual(model.groups.compactMap { $0.versions.first?.value }, [enclave, software, token, env])
    }

    func testSearchUsesPublicMetadataAndVerifiedWalletAddresses() {
        var login = Entry(kind: .login, title: "Fixture", username: "test@example.test", secret: "unique-hidden-password")
        login.service = "login.example.test"
        login.tags = ["Engineering"]
        for query in ["FIXTURE", "test@", "LOGIN.example", "engineering"] {
            XCTAssertTrue(login.matchesLibrarySearch(query, verifiedAddresses: nil), query)
        }
        XCTAssertFalse(login.matchesLibrarySearch(login.secret, verifiedAddresses: nil))
        var hw = Entry(kind: .hardware, title: "Token", secret: "")
        var info = HardwareInventory()
        info.serial = "Example-1234"
        info.pin = "987654"
        hw.hardware = info
        XCTAssertTrue(hw.matchesLibrarySearch("example-12", verifiedAddresses: nil))
        XCTAssertFalse(hw.matchesLibrarySearch(info.pin, verifiedAddresses: nil))
        var wallet = Entry(kind: .seed, title: "Wallet", secret: "synthetic phrase")
        let addresses = WalletAddresses(eth: "eth-fixture", sol: "sol-fixture", btc: "btc-fixture")
        wallet.walletAddresses = addresses
        for address in [addresses.eth, addresses.sol, addresses.btc] {
            XCTAssertFalse(wallet.matchesLibrarySearch(address, verifiedAddresses: nil))
            XCTAssertTrue(wallet.matchesLibrarySearch(address, verifiedAddresses: addresses))
        }
    }

    func testCopyTOTPUsesTheCodeAndExactExpirationAtClickTime() throws {
        let token = try TimeCode("otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")
        var codes: [String] = []
        var expirations: [TimeInterval] = []
        let card = LoginTimeCodeCard(token: token) { code, expiration in
            codes.append(code)
            expirations.append(expiration.timeIntervalSince1970)
        }
        card.copyCurrent(at: Date(timeIntervalSince1970: 59.875))
        card.copyCurrent(at: Date(timeIntervalSince1970: 60))
        XCTAssertEqual(codes, ["94287082", "37359152"])
        XCTAssertEqual(expirations, [60, 90])

        let shortPeriod = try TimeCode("otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=7")
        XCTAssertEqual(shortPeriod.expiration(at: Date(timeIntervalSince1970: 13.875)).timeIntervalSince1970, 14)
        XCTAssertEqual(shortPeriod.expiration(at: Date(timeIntervalSince1970: 14)).timeIntervalSince1970, 21)
    }

    func testClipboardClearsAnExpiringCodeAndPreservesNewerContents() async throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let model = OfflineWorkspace(clipboard: pasteboard)

        model.copySecret("123456", expiresAt: Date().addingTimeInterval(0.25))
        XCTAssertEqual(pasteboard.string(forType: .string), "123456")
        try await Task.sleep(for: .milliseconds(650))
        XCTAssertNil(pasteboard.string(forType: .string))
        XCTAssertEqual(model.clipboardSeconds, 0)

        model.copySecret("234567", expiresAt: Date().addingTimeInterval(0.25))
        pasteboard.clearContents()
        XCTAssertTrue(pasteboard.setString("newer fixture", forType: .string))
        try await Task.sleep(for: .milliseconds(650))
        XCTAssertEqual(pasteboard.string(forType: .string), "newer fixture")
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testMnemonicGridsOnlyReceiveWordsWhileHeldInAnActiveScene() {
        for count in [12, 24] {
            let words = (1...count).map { "fixture" + String($0) }
            let phrase = words.joined(separator: " ")
            let locked = MnemonicGrid(count: count)
            XCTAssertEqual(locked.count, count)
            XCTAssertTrue(locked.words.isEmpty)
            let holding = MnemonicGrid(count: count, secret: phrase, pressing: true, phase: .active)
            XCTAssertEqual(holding.words.map(String.init), words)
            for phase in [ScenePhase.active, .inactive, .background] {
                XCTAssertTrue(MnemonicGrid(count: count, secret: phrase, pressing: false, phase: phase).words.isEmpty)
            }
            XCTAssertTrue(MnemonicGrid(count: count, secret: phrase, pressing: true, phase: .inactive).words.isEmpty)
            XCTAssertTrue(MnemonicGrid(count: count, secret: phrase, pressing: true, phase: .background).words.isEmpty)
        }
    }

    func testWalletDraftSurvivesBiometricInterruptionAndRequiresFreshConsent() throws {
        var state = WalletDraftState()
        try state.updateBiometrics(ready: false, wordCount: 12)
        XCTAssertNil(state.draft)

        try state.updateBiometrics(ready: true, wordCount: 12)
        let original = try XCTUnwrap(state.draft)
        let firstReveal = state.revealID
        state.authorize(firstReveal)
        XCTAssertTrue(state.isAuthorized)

        try state.updateBiometrics(ready: false, wordCount: 12)
        XCTAssertFalse(state.isAuthorized)
        try state.updateBiometrics(ready: true, wordCount: 12)
        XCTAssertEqual(state.draft?.phrase, original.phrase)
        XCTAssertEqual(state.draft?.addresses, original.addresses)
        state.authorize(firstReveal)
        XCTAssertFalse(state.isAuthorized)
        state.authorize(state.revealID)
        XCTAssertTrue(state.isAuthorized)

        state.reset()
        XCTAssertNil(state.draft)
        try state.updateBiometrics(ready: true, wordCount: 24)
        XCTAssertEqual(try Mnemonic.validate(XCTUnwrap(state.draft).phrase).count, 24)
        XCTAssertFalse(state.isAuthorized)
    }

    func testSSHPublicKeyUsesAnAvailableSystemSymbol() {
        let symbol = Entry.Kind.sshPublic.typeAppearance.symbol
        XCTAssertNotNil(NSImage(systemSymbolName: symbol, accessibilityDescription: nil))
    }

    func testPaletteDeduplicatesConflictsAndOpensMatchingItem() {
        let item = UUID()
        let entry = Entry(kind: .login, title: "Example login", secret: "hidden-fixture")
        let rows = [revision(nil), revision(entry, item: item), revision(entry, item: item)]
        var opened: UUID?
        var ran = false
        let action = VaultCommandPalette.Command(title: "Create", symbol: "plus", keywords: "example") { ran = true }
        let palette = VaultCommandPalette(commands: [action], entries: rows, verifiedWalletAddresses: [:]) { opened = $0 }
        let results = palette.results(for: "  EXAMPLE  ")
        XCTAssertEqual(results.map(\.title), ["Create", "Example login"])
        results.first?.call()
        results.last?.call()
        XCTAssertTrue(ran)
        XCTAssertEqual(opened, item)
        XCTAssertTrue(palette.results(for: entry.secret).isEmpty)
    }
}
