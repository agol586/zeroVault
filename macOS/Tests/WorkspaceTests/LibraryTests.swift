import CloudKit
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class LibraryTests: XCTestCase {
    func testOpenSSHAgentSnippetScopesOneHostAndQuotesPaths() throws {
        let agent = URL(fileURLWithPath: "/tmp/Fixture Dev/agent.sock")
        let basic = try XCTUnwrap(SSHAgentSetup.snippet(agent: agent))
        XCTAssertEqual(basic, "Host example.invalid\n    IdentityAgent \"/tmp/Fixture Dev/agent.sock\"")
        let full = try XCTUnwrap(SSHAgentSetup.snippet(agent: agent,
            publicKey: URL(fileURLWithPath: "/tmp/fixture key.pub"),
            certificate: URL(fileURLWithPath: "/tmp/fixture-cert.pub")))
        XCTAssertEqual(full, basic + "\n    IdentityFile \"/tmp/fixture key.pub\"\n    CertificateFile \"/tmp/fixture-cert.pub\"\n    IdentitiesOnly yes")
        XCTAssertNil(SSHAgentSetup.snippet(agent: URL(fileURLWithPath: "/tmp/bad\nHost *")))
    }

    func testCloudKitErrorsOfferLocalizedRecovery() {
        let network = NSError(domain: CKErrorDomain, code: 4)
        L10n.setOverride(.zhHans)
        defer { L10n.setOverride(nil) }
        XCTAssertEqual(L(network), "无法连接 iCloud。请检查网络连接后重试。")
        XCTAssertEqual(L(CKError(.networkUnavailable)), L(network))
        XCTAssertEqual(L(CKError(.requestRateLimited)), "iCloud 暂时无法处理请求，请稍后重试。")
        XCTAssertEqual(L(CKError(.notAuthenticated)), "请在系统设置中登录 iCloud，再重试同步。")
        L10n.setOverride(.en)
        XCTAssertEqual(L(network), "Couldn’t connect to iCloud. Check your network connection and try again.")
        XCTAssertEqual(L("重试同步"), "Retry Sync")
    }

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
        let model = VaultWorkspace()
        model.heads = entries.map { revision($0) } + [revision(nil)]
        XCTAssertEqual(model.groups.compactMap { $0.versions.first?.value }, [enclave, software, token, env])
    }

    func testConflictSearchLeadsWithMatchingBranchAndKeepsAllParents() throws {
        let item = UUID()
        let original = revision(Entry(kind: .note, title: "Original", secret: "private-fixture"), item: item)
        let deletion = revision(nil, item: item)
        let renamed = revision(Entry(kind: .note, title: "Renamed", secret: "fixture"), item: item)
        let heads = [original, deletion, renamed]
        let results = try XCTUnwrap(VaultWindow.matchingVersions(heads) { _, entry in
            entry.matchesLibrarySearch("renamed", verifiedAddresses: nil)
        })
        XCTAssertEqual(results.map(\.id), [renamed.id, original.id, deletion.id])
        XCTAssertEqual(VaultWindow.matchingVersions(heads) { _, _ in true }?.map(\.id), heads.map(\.id))
        XCTAssertNil(VaultWindow.matchingVersions(heads) { _, entry in
            entry.matchesLibrarySearch("private-fixture", verifiedAddresses: nil)
        })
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

    func testPasswordReviewUsesPublicLabelsAndDisambiguatesDuplicateLogins() {
        var entry = Entry(kind: .login, title: "Fixture", username: "alex", secret: "synthetic-hidden-password")
        entry.service = "example.test"
        let first = PasswordReview.loginLabel(entry, id: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!)
        let second = PasswordReview.loginLabel(entry, id: UUID(uuidString: "22222222-2222-2222-2222-222222222222")!)
        XCTAssertNotEqual(first, second)
        XCTAssertTrue(first.contains("alex"))
        XCTAssertTrue(first.contains("example.test"))
        XCTAssertFalse(first.contains(entry.secret))
    }

    func testSecurityReviewAndCodeCardFitNarrowSheets() throws {
        _ = NSApplication.shared
        let model = VaultWorkspace()
        model.heads = [revision(Entry(kind: .login, title: "Fixture", username: "alex", secret: ""))]
        XCTAssertEqual(model.orderedPasswordFindings.first?.reasons, L("未保存密码"))
        let sheet = PasswordReview(model: model, repairPassword: { _ in }, addMFA: { _ in })
        let host = NSHostingView(rootView: sheet)
        XCTAssertGreaterThan(host.fittingSize.height, 0)
        XCTAssertLessThanOrEqual(host.fittingSize.width, 600)
        let token = try TimeCode("JBSWY3DPEHPK3PXP")
        let card = LoginTimeCodeCard(token: token) { _, _ in }
        let narrow = NSHostingView(rootView: card.frame(width: 260))
        let wide = NSHostingView(rootView: card.frame(width: 640))
        XCTAssertGreaterThan(narrow.fittingSize.height, wide.fittingSize.height)
    }

    func testReviewRefreshesCachedFindingsAfterEditingAndLocking() {
        let model = VaultWorkspace()
        let weak = revision(Entry(kind: .login, title: "Fixture", secret: "short"))
        model.heads = [weak]
        XCTAssertEqual(model.orderedPasswordFindings.map(\.id), [weak.id])
        model.heads = [revision(Entry(kind: .login, title: "Fixture", secret: "fixture-long-password"), item: weak.item)]
        XCTAssertTrue(model.orderedPasswordFindings.isEmpty)
        XCTAssertNil(model.passwordFindings[weak.id])
        model.heads = [weak]
        model.lock()
        XCTAssertTrue(model.orderedPasswordFindings.isEmpty)
    }

    func testCopyTOTPUsesTheCodeAndExactExpirationAtClickTime() throws {
        let token = try TimeCode("otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")
        var codes: [String] = []
        var expirations: [TimeInterval] = []
        let card = LoginTimeCodeCard(token: token) { code, expiration in
            codes.append(code)
            expirations.append(expiration.timeIntervalSince1970)
        }
        let receipt = card.copyCurrent(at: Date(timeIntervalSince1970: 59.875))
        XCTAssertTrue(receipt.isCurrent(for: token, at: Date(timeIntervalSince1970: 59.99)))
        XCTAssertFalse(receipt.isCurrent(for: token, at: Date(timeIntervalSince1970: 60)))
        card.copyCurrent(at: Date(timeIntervalSince1970: 60))
        XCTAssertEqual(codes, ["94287082", "37359152"])
        XCTAssertEqual(expirations, [60, 90])

        let shortPeriod = try TimeCode("otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=7")
        XCTAssertEqual(shortPeriod.expiration(at: Date(timeIntervalSince1970: 13.875)).timeIntervalSince1970, 14)
        XCTAssertEqual(shortPeriod.expiration(at: Date(timeIntervalSince1970: 14)).timeIntervalSince1970, 21)
    }

    private func waitForClipboardCleanup(_ model: VaultWorkspace) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while model.clipboardChange != nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertNil(model.clipboardChange)
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testClipboardClearsAnExpiringCodeAndPreservesNewerContents() async throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let model = VaultWorkspace(clipboard: pasteboard)

        model.copySecret("123456", expiresAt: Date().addingTimeInterval(0.25))
        XCTAssertEqual(pasteboard.string(forType: .string), "123456")
        try await waitForClipboardCleanup(model)
        XCTAssertNil(pasteboard.string(forType: .string))

        model.copySecret("234567", expiresAt: Date().addingTimeInterval(0.25))
        pasteboard.clearContents()
        XCTAssertTrue(pasteboard.setString("newer fixture", forType: .string))
        try await waitForClipboardCleanup(model)
        XCTAssertEqual(pasteboard.string(forType: .string), "newer fixture")
    }

    func testReplacingClipboardEndsCountdownBeforeOriginalDeadline() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = VaultWorkspace(clipboard: board)
        model.copySecret("fixture")
        board.clearContents()
        XCTAssertTrue(board.setString("replacement", forType: .string))
        try await waitForClipboardCleanup(model)
        model.lock()
        XCTAssertEqual(board.string(forType: .string), "replacement")
    }

    func testMnemonicPanelLooksIdenticalBeforeAuthorizationForBothLengths() throws {
        let model = VaultWorkspace()
        func render(wordCount: Int) throws -> Data {
            let phrase = Array(repeating: "fixture", count: wordCount).joined(separator: " ")
            let entry = Entry(kind: .seed, title: "Wallet", secret: phrase)
            let panel = AssetSummary(entry: entry, revision: revision(entry), model: model,
                                     deviceEnabled: true, allowsSSHPrivateKeyPassword: false, singleVersion: true)
                .environment(\.scenePhase, .active)
                .frame(width: 560)
                .fixedSize(horizontal: false, vertical: true)
            let image = try XCTUnwrap(ImageRenderer(content: panel).cgImage)
            return try XCTUnwrap(NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]))
        }
        XCTAssertEqual(try render(wordCount: 12), try render(wordCount: 24))
    }

    func testMnemonicGridsOnlyReceiveWordsWhileHeldInAnActiveScene() {
        for count in [12, 24] {
            let words = (1...count).map { "fixture" + String($0) }
            let phrase = words.joined(separator: " ")
            let holding = MnemonicGrid(count: count, secret: phrase, pressing: true, phase: .active)
            XCTAssertEqual(holding.words.map(String.init), words)
            for phase in [ScenePhase.active, .inactive, .background] {
                XCTAssertTrue(MnemonicGrid(count: count, secret: phrase, pressing: false, phase: phase).words.isEmpty)
            }
            XCTAssertTrue(MnemonicGrid(count: count, secret: phrase, pressing: true, phase: .inactive).words.isEmpty)
            XCTAssertTrue(MnemonicGrid(count: count, secret: phrase, pressing: true, phase: .background).words.isEmpty)
        }
    }

    func testWalletAddressWrapsWithItsCopyButtonOnNarrowScreens() {
        _ = NSApplication.shared
        for chain in WalletAddresses.Chain.allCases {
            let row = WalletAddressRow(chain: chain, address: String(repeating: "x", count: 44), copy: {})
            let narrow = NSHostingView(rootView: row.frame(width: 280))
            let wide = NSHostingView(rootView: row.frame(width: 800))
            XCTAssertGreaterThan(narrow.fittingSize.height, wide.fittingSize.height, chain.rawValue)
            XCTAssertLessThanOrEqual(narrow.fittingSize.width, 280)
        }
    }

    func testWalletReplacementPreservesDraftOnFailureAndRequiresNewAuthorization() throws {
        var state = WalletDraftState()
        try state.updateBiometrics(ready: true, wordCount: 12)
        let original = try XCTUnwrap(state.draft)
        let token = state.revealID
        state.authorize(token)
        XCTAssertThrowsError(try state.replace(wordCount: 18))
        XCTAssertEqual(state.draft?.addresses, original.addresses)
        try state.replace(wordCount: 24)
        state.authorize(token)
        XCTAssertFalse(state.isAuthorized)
        XCTAssertNotEqual(state.draft?.addresses, original.addresses)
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

    func testPaletteMarksEntriesWithSubtitlesAndPreservesShortcuts() {
        let item = UUID()
        var entry = Entry(kind: .login, title: "Example Mail", username: "user@example.test", secret: "hidden-fixture")
        entry.service = "mail.example.test"
        let action = VaultCommandPalette.Command(title: "新建条目", symbol: "plus", keywords: "new", shortcut: "⌘N") {}
        let palette = VaultCommandPalette(commands: [action], entries: [revision(entry, item: item)], verifiedWalletAddresses: [:]) { _ in }
        let results = palette.results(for: "")
        XCTAssertEqual(results.count, 2)
        XCTAssertFalse(results[0].isEntry)
        XCTAssertEqual(results[0].shortcut, "⌘N")
        XCTAssertTrue(results[1].isEntry)
        XCTAssertEqual(results[1].subtitle, entry.typeAppearance.title + " · user@example.test")
        XCTAssertFalse(results[1].subtitle.contains(entry.secret))
    }

    func testPasswordStrengthAssessmentEvaluatesLengthAndCharacterDiversity() {
        XCTAssertNil(PasswordStrengthAssessment.evaluate(""))
        XCTAssertEqual(PasswordStrengthAssessment.evaluate("short1!")?.level, .weak)
        XCTAssertEqual(PasswordStrengthAssessment.evaluate("aaaaaaaaaaaaaaaa")?.level, .weak)
        XCTAssertEqual(PasswordStrengthAssessment.evaluate(String(repeating: "Aa1!", count: 4)),
                       PasswordStrengthAssessment(level: .weak, summary: L("字符片段重复")))
        XCTAssertEqual(PasswordStrengthAssessment.evaluate("abcdefghijklmnop")?.summary, L("连续字母或数字"))
        XCTAssertEqual(PasswordStrengthAssessment.evaluate("synthetic1234")?.level, .fair)
        XCTAssertEqual(PasswordStrengthAssessment.evaluate("Synthetic-Pass-9876!")?.level, .strong)
    }

    func testMotionRespectsReduceMotionPreference() {
        XCTAssertNil(VaultMotion.snappy(reduceMotion: true))
        XCTAssertNil(VaultMotion.gentle(reduceMotion: true))
        XCTAssertNotNil(VaultMotion.snappy(reduceMotion: false))
        XCTAssertNotNil(VaultMotion.gentle(reduceMotion: false))
    }

    func testVaultFormNameGuardProtectsNameDuringPasswordAutoFill() {
        var guardState = VaultFormNameGuard()

        // Typing into the vault name field commits the user's input.
        guardState.focusChanged(isName: true, isPassword: false)
        XCTAssertEqual(guardState.reconcile(oldValue: "", newValue: "Personal Vault", nameFocused: true), "Personal Vault")

        // Moving to the password field locks the name against AutoFill clearing or username injection.
        guardState.focusChanged(isName: false, isPassword: true)
        XCTAssertEqual(guardState.reconcile(oldValue: "Personal Vault", newValue: "", nameFocused: false), "Personal Vault")
        XCTAssertEqual(guardState.reconcile(oldValue: "Personal Vault", newValue: "autofill@example.test", nameFocused: false), "Personal Vault")

        // Even when an AutoFill popover temporarily clears focus (focusedField == nil), protection stays active.
        guardState.focusChanged(isName: false, isPassword: false)
        XCTAssertEqual(guardState.reconcile(oldValue: "Personal Vault", newValue: "", nameFocused: false), "Personal Vault")
        XCTAssertEqual(guardState.reconcile(oldValue: "Personal Vault", newValue: "autofill@example.test", nameFocused: false), "Personal Vault")

        // Returning focus to the name field lets the user edit or clear it normally.
        guardState.focusChanged(isName: true, isPassword: false)
        XCTAssertEqual(guardState.reconcile(oldValue: "Personal Vault", newValue: "", nameFocused: true), "")

        // Programmatic updates (e.g. loading an existing entry or resetting copy name) sync cleanly.
        guardState.syncProgrammatic("Loaded Title")
        XCTAssertEqual(guardState.lastCommittedName, "Loaded Title")
        XCTAssertEqual(guardState.reconcile(oldValue: "Loaded Title", newValue: "", nameFocused: false), "Loaded Title")
    }

    @MainActor
    func testCreateVaultFormIsolatesNameFieldFromPasswordAutoFill() {
        let model = VaultWorkspace()
        let form = VaultForm(
            panel: .create,
            model: model,
            biometricEnrollment: .constant(nil),
            suggestedTag: nil,
            mfaContext: nil,
            onSave: { _ in }
        )
        let host = NSHostingController(rootView: form)
        let window = NSWindow(contentViewController: host)
        window.setContentSize(NSSize(width: 490, height: 460))
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()

        var editableTextFields: [NSTextField] = []
        var secureFields: [NSSecureTextField] = []
        func collect(_ view: NSView) {
            if let secure = view as? NSSecureTextField {
                secureFields.append(secure)
            } else if let field = view as? NSTextField, field.isEditable {
                editableTextFields.append(field)
            }
            for child in view.subviews { collect(child) }
        }
        collect(host.view)

        XCTAssertEqual(editableTextFields.count, 1)
        XCTAssertEqual(editableTextFields.first?.contentType, VaultTextContentType.plainText)
        XCTAssertNotEqual(editableTextFields.first?.contentType, .username)
        XCTAssertNotEqual(editableTextFields.first?.alignment, .right)

        XCTAssertEqual(secureFields.count, 2)
        XCTAssertTrue(secureFields.allSatisfy { $0.contentType == VaultTextContentType.plainText })
        XCTAssertTrue(secureFields.allSatisfy { $0.alignment != .right })
    }

    @MainActor
    func testEditEntryFormUsesLeadingAlignmentSoTrailingSpacesRemainVisible() {
        let model = VaultWorkspace()
        let form = VaultForm(
            panel: .edit(UUID(), []),
            model: model,
            biometricEnrollment: .constant(nil),
            suggestedTag: nil,
            mfaContext: nil,
            onSave: { _ in }
        )
        let host = NSHostingController(rootView: form)
        let window = NSWindow(contentViewController: host)
        window.setContentSize(NSSize(width: 680, height: 700))
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()

        var editableTextFields: [NSTextField] = []
        func collect(_ view: NSView) {
            if let field = view as? NSTextField, field.isEditable {
                editableTextFields.append(field)
            }
            for child in view.subviews { collect(child) }
        }
        collect(host.view)

        XCTAssertGreaterThanOrEqual(editableTextFields.count, 2)
        XCTAssertTrue(editableTextFields.allSatisfy { $0.alignment != .right })
    }

    @MainActor
    func testVaultFormFieldAppliesAlignmentAndContentTypeByKind() {
        let form = Form {
            VaultFormField("普通文本", text: .constant("Title "), prompt: "输入标题", kind: .plainText)
            VaultFormField("用户名", text: .constant("user"), prompt: "输入用户名", kind: .username)
            VaultFormField("当前密码", text: .constant("pass"), prompt: "输入密码", kind: .password)
            VaultFormField("新密码", text: .constant("newpass"), prompt: "输入新密码", kind: .newPassword)
            VaultFormField("密钥", text: .constant("token"), prompt: "输入密钥", kind: .secret, revealable: true, revealLabel: "密钥")
        }
        .formStyle(.grouped)

        let host = NSHostingController(rootView: form)
        let window = NSWindow(contentViewController: host)
        window.setContentSize(NSSize(width: 520, height: 340))
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()

        var plainFields: [NSTextField] = []
        var secureFields: [NSSecureTextField] = []
        func collect(_ view: NSView) {
            if let secure = view as? NSSecureTextField {
                secureFields.append(secure)
            } else if let field = view as? NSTextField, field.isEditable {
                plainFields.append(field)
            }
            for child in view.subviews { collect(child) }
        }
        collect(host.view)

        XCTAssertEqual(plainFields.count, 2)
        XCTAssertEqual(plainFields[0].contentType, VaultTextContentType.plainText)
        XCTAssertNil(plainFields[1].contentType)
        XCTAssertTrue(plainFields.allSatisfy { $0.alignment != .right })
        XCTAssertTrue(plainFields.allSatisfy(\.isBezeled))

        XCTAssertEqual(secureFields.count, 3)
        XCTAssertEqual(
            secureFields.map(\.contentType),
            [VaultTextContentType.plainText, VaultTextContentType.plainText, VaultTextContentType.plainText]
        )
        XCTAssertTrue(secureFields.allSatisfy { $0.alignment != .right })
        XCTAssertTrue(secureFields.allSatisfy(\.isBezeled))

        let leadingEdges = (plainFields + secureFields).map { field in
            field.convert(field.bounds, to: host.view).minX
        }
        if let firstEdge = leadingEdges.first {
            XCTAssertTrue(leadingEdges.allSatisfy { abs($0 - firstEdge) < 1 })
        }
    }

    func testEntryCategoryGroupsTextAssetsAndHidesLegacyHardwareFromCreation() {
        let creatable = EntryCategory.availableCases(forEditing: nil)
        XCTAssertEqual(creatable, [.textAsset, .login, .totp, .environment, .ssh, .seed])
        XCTAssertFalse(creatable.contains(.hardware))
        XCTAssertFalse(creatable.contains(.passkey))

        XCTAssertEqual(EntryCategory.textAssetSubtypes, [.note, .token, .sshPublic])
        for subtype in EntryCategory.textAssetSubtypes {
            XCTAssertEqual(EntryCategory(subtype), .textAsset)
        }
        XCTAssertEqual(EntryCategory.textAsset.defaultKind, .note)

        XCTAssertTrue(EntryCategory.availableCases(forEditing: .hardware).contains(.hardware))
        XCTAssertTrue(EntryCategory.availableCases(forEditing: .passkey).contains(.passkey))
    }
}
