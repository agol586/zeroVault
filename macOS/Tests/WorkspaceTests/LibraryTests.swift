import CloudKit
import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class LibraryTests: XCTestCase {
    func testHistoryConfirmationIdentifiesTheBranchAndExplainsConflictResolution() {
        defer { L10n.setOverride(.system) }
        let current = RevisionSummary(id: UUID(), title: "Mock", createdAt: .now, parents: [], isDeleted: false, isHead: true, environmentRestrictions: nil)
        let deleted = RevisionSummary(id: UUID(), title: "Mock", createdAt: .now, parents: [], isDeleted: true, isHead: true, environmentRestrictions: nil)
        let choice = VersionChoice(deleted, in: [current, deleted])
        XCTAssertEqual(choice.heads, [current.id, deleted.id])
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let text = choice.confirmationMessage
            XCTAssertTrue(text.contains(deleted.historyLabel))
            XCTAssertTrue(text.contains(language == .en ? "All versions" : "其他版本仍可在版本历史中查看"))
            XCTAssertTrue(VersionChoice(current, in: [deleted]).confirmationMessage.contains(L("历史版本会保留。")))
        }
    }

    func testHistoryAndEditorCompareAllLiveBranchesWithoutReportingOlderRestrictions() throws {
        defer { L10n.setOverride(.system) }
        var unrestricted = Entry(kind: .environment, title: "Mock", secret: "TOKEN=mock")
        unrestricted.tags = ["mock-private-tag"]
        var production = unrestricted
        production.tags = ["production"]
        func row(_ entry: Entry?, head: Bool = true) -> RevisionSummary {
            RevisionSummary(id: UUID(), title: "Mock", createdAt: nil, parents: [],
                            isDeleted: entry == nil, isHead: head, environmentRestrictions: entry?.environmentRestrictions)
        }
        let selected = row(unrestricted)
        let highRisk = row(production)
        let deleted = row(nil)
        let rows = [selected, highRisk, deleted]
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            let edit = try XCTUnwrap(EnvironmentAccessChange(from: [unrestricted, production], to: unrestricted))
            let message = VersionChoice(selected, in: rows).confirmationMessage
            XCTAssertTrue(message.contains(edit.message))
            XCTAssertTrue(message.contains("MCP"))
            XCTAssertFalse(message.contains(unrestricted.secret))
            XCTAssertFalse(message.contains("mock-private-tag"))
            XCTAssertFalse(VersionChoice(deleted, in: rows).confirmationMessage.contains(edit.message))
            XCTAssertFalse(VersionChoice(highRisk, in: rows).confirmationMessage.contains(edit.message))
            let older = VersionChoice(row(unrestricted, head: false), in: [selected, row(production, head: false)])
            XCTAssertFalse(older.confirmationMessage.contains(edit.message))
        }
    }

    func testEditorInitialEntryAppliesSuggestedTagOnlyForNewEntries() throws {
        let item = UUID()
        let panel = VaultPanel.edit(item, [])
        let entry = try XCTUnwrap(panel.initialEntry(suggestedTag: "Work"))
        XCTAssertEqual(entry.kind, .secret)
        XCTAssertEqual(entry.tags, ["Work"])
        let other = VaultPanel.edit(UUID(), []).initialEntry(suggestedTag: nil)
        XCTAssertEqual(other, Entry(kind: .secret, title: "", secret: ""))
        let saved = Entry(kind: .login, title: "Saved", secret: "mock password")
        let existing = VaultPanel.edit(item, [revision(saved, item: item)])
        XCTAssertEqual(existing.initialEntry(suggestedTag: "Work"), saved)
        XCTAssertNil(VaultPanel.backup.initialEntry(suggestedTag: nil))
    }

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
        XCTAssertEqual(L(CKError(.notAuthenticated)), "请先在系统设置中登录 iCloud，再重试同步。")
        L10n.setOverride(.en)
        XCTAssertEqual(L(network), "Couldn’t connect to iCloud. Check your network connection and try again.")
        XCTAssertEqual(L("重试同步"), "Retry Sync")
    }

    private func revision(_ value: Entry?, item: UUID = UUID()) -> Revision {
        Revision(id: UUID(), item: item, parents: [], value: value)
    }

    func testSigningDeviceCaptionDistinguishesAvailabilityFromTheRecordedName() {
        let name = "Synthetic Mac · 12345678"
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: name, isAvailableOnThisDevice: false).caption, "本机不可用 · 关联设备 " + name)
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: name, isAvailableOnThisDevice: true).caption, "本机可用 · 关联设备 " + name)
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: nil, isAvailableOnThisDevice: false).caption, "本机不可用 · 未记录关联设备名称")
        XCTAssertEqual(SigningDeviceStatus(boundDeviceName: nil, isAvailableOnThisDevice: true).caption, "本机可用")
    }

    func testLibraryGroupsHardwareAndSoftwareKeysAndOmitsDeletedItems() {
        let enclave = Entry(kind: .ssh, title: "Z hardware key", secret: SSHIdentity.enclavePrefix + "fixture")
        let software = Entry(kind: .ssh, title: "A software key", secret: "synthetic software key")
        let token = Entry(kind: .secret, title: "API", secret: "fixture")
        let env = Entry(kind: .environment, title: "Environment", secret: "MODE=demo")
        let entries = [env, token, software, enclave]
        let choices = LibraryCollection.choices(includeHardware: false)
        XCTAssertEqual(Set(choices).count, choices.count)
        XCTAssertFalse(choices.contains(.kind(.hardware)))
        XCTAssertTrue(LibraryCollection.choices(includeHardware: true).contains(.kind(.hardware)))
        for filter in [LibraryCollection.enclaveSSH, .softwareSSH, .kind(.secret), .kind(.environment), .kind(.ssh)] {
            XCTAssertTrue(choices.contains(filter))
        }
        XCTAssertEqual(entries.filter(LibraryCollection.kind(.ssh).contains), [software, enclave])
        XCTAssertEqual(entries.filter(LibraryCollection.enclaveSSH.contains), [enclave])
        XCTAssertEqual(entries.filter(LibraryCollection.softwareSSH.contains), [software])
        XCTAssertEqual(entries.filter(LibraryCollection.kind(.secret).contains), [token])
        XCTAssertEqual(entries.filter(LibraryCollection.kind(.environment).contains), [env])
        let model = makeWorkspace()
        model.heads = entries.map { revision($0) } + [revision(nil)]
        XCTAssertEqual(model.groups.compactMap { $0.versions.first?.value }, [enclave, software, token, env])
    }

    private func first<V: NSView>(_ type: V.Type, in view: NSView, where matches: (V) -> Bool = { _ in true }) -> V? {
        if let value = view as? V, matches(value) { return value }
        for child in view.subviews {
            if let found = first(type, in: child, where: matches) { return found }
        }
        return nil
    }

    private func sendDownArrow(to window: NSWindow) throws {
        let key = String(KeyEquivalent.downArrow.character)
        let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [.function, .numericPad],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
            characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: 125))
        window.sendEvent(event)
    }

    func testRecentWindowKeyboardNavigation() async throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let password = "Mock recent navigation passphrase"
        let session = try await store.createAndUnlock(name: "Mock", password: password)
        let ids = (1...5).map { _ in UUID() }
        for (index, id) in ids.enumerated() {
            try await store.save(Entry(kind: .secret, title: "Mock \(index)", secret: "Note \(index)"), item: id, parents: [], session: session)
        }
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = makeWorkspace(clipboard: board)
        model.store = store
        model.selected = session.box
        model.boxes = [session.box]
        model.ready = true
        model.show(try await store.contents(session), session: session)
        defer { model.lock() }
        let host = NSHostingView(rootView: VaultWindow(model: model).environment(\.scenePhase, .active))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1100, height: 740),
                              styleMask: .borderless, backing: .buffered, defer: false)
        window.contentView = host
        defer { window.orderOut(nil); window.contentView = nil }
        window.alphaValue = 0
        window.orderFront(nil)
        window.displayIfNeeded()
        host.layoutSubtreeIfNeeded()
        func check(_ count: Int, _ row: Int, _ index: Int?, focused: Bool = false, line: UInt = #line) async throws {
            let deadline = SuspendingClock.now + .seconds(3)
            repeat {
                try await Task.sleep(for: .milliseconds(20))
                host.layoutSubtreeIfNeeded()
                if let table = first(NSTableView.self, in: host), table.numberOfRows == count,
                   table.selectedRow == row, model.itemID == index.map({ ids[$0] }),
                   !focused || window.firstResponder === table { return }
            } while SuspendingClock.now < deadline
            let actual = first(NSTableView.self, in: host)
            XCTFail("Expected \(count) rows, selection \(row), mock item \(index ?? -1), list focus \(focused). " +
                    "Got \(actual?.numberOfRows ?? -1) rows, selection \(actual?.selectedRow ?? -1), " +
                    "mock item \(model.itemID.flatMap { ids.firstIndex(of: $0) } ?? -1).", line: line)
        }
        // SwiftUI does not expose accessibility children in an offscreen hosting view.
        // Hit the rendered rows of the first group, never the enclosing window or vault menu.
        enum SidebarRow: Int { case all = 0, recent = 2 }
        func sidebar(_ row: SidebarRow) throws {
            let scroll = try XCTUnwrap(first(NSScrollView.self, in: host) {
                $0.convert($0.bounds, to: nil).minX == 0 && !($0.documentView is NSTableView)
            })
            let document = try XCTUnwrap(scroll.documentView)
            let visible = scroll.convert(scroll.bounds, to: nil)
            var centers = Set<CGFloat>()
            func collectRows(_ view: NSView) {
                let frame = view.convert(view.bounds, to: nil)
                if frame.width > visible.width * 0.75, frame.height < 50, frame.height > 0,
                   visible.contains(NSPoint(x: visible.midX, y: frame.midY)) {
                    centers.insert(frame.midY)
                }
                view.subviews.forEach(collectRows)
            }
            collectRows(document)
            let y = try XCTUnwrap(centers.sorted(by: >).dropFirst(row.rawValue).first)
            let point = NSPoint(x: visible.midX, y: y)
            for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                let event = try XCTUnwrap(NSEvent.mouseEvent(with: type, location: point,
                    modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                    context: nil, eventNumber: 1, clickCount: 1, pressure: 1))
                window.sendEvent(event)
            }
        }

        try await check(5, 0, 0)
        XCTAssertTrue(window.makeFirstResponder(first(NSTableView.self, in: host)))
        let row = try XCTUnwrap(model.heads.first { $0.item == ids[0] })
        XCTAssertTrue(model.copySecret("Note 0", from: row, session: session))
        XCTAssertEqual(board.string(forType: .string), "Note 0")
        for i in 1...3 {
            try sendDownArrow(to: window)
            try await check(5, i, i, focused: true)
            XCTAssertNil(board.string(forType: .string))
        }
        try sidebar(.recent)
        try await check(4, 0, 3, focused: true)
        for i in 1...3 {
            try sendDownArrow(to: window)
            try await check(4, i, 3 - i, focused: true)
        }
        try sidebar(.all)
        try await check(5, 0, 0, focused: true)
        try sidebar(.recent)
        try await check(4, 0, 0, focused: true)

        let field = try XCTUnwrap(first(NSTextField.self, in: host, where: { $0.isEditable }))
        XCTAssertTrue(window.makeFirstResponder(field))
        let editor = try XCTUnwrap(window.firstResponder as? NSTextView)
        editor.insertText("absent", replacementRange: NSRange(location: 0, length: 0))
        try await check(0, -1, nil)
        editor.doCommand(by: #selector(NSResponder.insertNewline(_:)))
        try await check(0, -1, nil)
        XCTAssertTrue(window.firstResponder === editor)
        editor.insertText("2", replacementRange: NSRange(location: 0, length: editor.string.utf16.count))
        try await check(1, 0, 2)
        editor.doCommand(by: #selector(NSResponder.insertNewline(_:)))
        try await check(1, 0, 2, focused: true)

        model.lock()
        XCTAssertNil(model.itemID)
        model.unlock(model.unlockSelection, password: password)
        try await check(5, 0, 0)
        try sidebar(.recent)
        try await check(1, 0, 0)
    }

    func testRecentNavigationKeepsRowsStableUntilReopening() {
        let entries = (0..<23).map { _ in UUID() }
        var recents = LibraryRecents()
        for id in entries { recents.record(id) }
        let expected = Array(entries.suffix(20).reversed())
        XCTAssertEqual(recents.ids, expected)
        recents.isBrowsing = true

        // Follow the selection down by one visible row on each key press.
        var visited = [expected[0]]
        for _ in 1..<4 {
            guard let current = visited.last, let row = recents.ids.firstIndex(of: current), row + 1 < recents.ids.count else {
                return XCTFail("Selection disappeared")
            }
            let id = recents.ids[row + 1]
            visited.append(id)
            recents.record(id)
        }
        XCTAssertEqual(visited, Array(expected.prefix(4)))
        XCTAssertEqual(recents.ids, expected)
        recents.isBrowsing = false
        recents.isBrowsing = true
        XCTAssertEqual(Array(recents.ids.prefix(4)), [expected[3], expected[2], expected[1], expected[0]])
        XCTAssertEqual(Set(recents.ids), Set(expected))
    }

    func testConflictSearchLeadsWithMatchingBranchAndKeepsAllParents() throws {
        let item = UUID()
        let original = revision(Entry(kind: .secret, title: "Original", secret: "private-fixture"), item: item)
        let deletion = revision(nil, item: item)
        let renamed = revision(Entry(kind: .secret, title: "Renamed", secret: "fixture"), item: item)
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

    func testStoredTagsNeverBecomeInputOrSplitIntoPolicyTags() {
        let stored = ["team,high-risk", "mock，production", "Café"]
        var draft = EntryTagDraft(selected: stored)
        XCTAssertEqual(draft.tags, stored)
        draft.input = " QA, café，Dev "
        draft.toggle("Review")
        XCTAssertEqual(draft.tags, stored + ["QA", "Dev", "Review"])
        XCTAssertTrue(draft.input.isEmpty)
        draft.toggle("qa")
        draft.toggle("TEAM,high-risk")
        XCTAssertEqual(draft.tags, ["mock，production", "Café", "Dev", "Review"])
        var entry = Entry(kind: .environment, title: "Mock", secret: "TOKEN=mock")
        entry.tags = draft.tags
        XCTAssertFalse(entry.isHighRisk)
    }

    func testEnvironmentAccessConfirmationTracksEffectiveRestrictions() throws {
        var previous = Entry(kind: .environment, title: "Mock", secret: "TOKEN=mock")
        previous.tags = ["Production", "high-risk"]
        var edited = previous
        edited.tags = ["HIGH-RISK", "QA"]
        XCTAssertNil(EnvironmentAccessChange(from: [previous], to: edited))
        XCTAssertNil(EnvironmentAccessChange(from: [], to: edited))
        for tags in [["QA"], []] {
            edited.tags = tags
            let change = try XCTUnwrap(EnvironmentAccessChange(from: [previous], to: edited))
            XCTAssertEqual(change.entry, edited)
            XCTAssertEqual(change.message.contains("MCP"), !edited.isHighRisk)
            XCTAssertFalse(change.message.contains(edited.secret))
            XCTAssertNil(EnvironmentAccessChange(from: [edited], to: previous))
        }
        previous.kind = .secret
        edited.kind = .secret
        XCTAssertNil(EnvironmentAccessChange(from: [previous], to: edited))
    }

    func testEnvironmentInputRejectsMalformedDraftAndClearsWarningOnCorrection() {
        XCTAssertEqual(EnvironmentInput("  \n"), .empty)
        XCTAssertEqual(EnvironmentInput("NOT VALID"), .invalid)
        XCTAssertEqual(EnvironmentInput("MODE=mock\nMODE=other"), .invalid)
        XCTAssertEqual(EnvironmentInput("# mock\nMODE=demo\nEMPTY=\nTOKEN=a=b"), .valid(count: 3))
    }

    func testEnvironmentEditorHidesExistingValuesUntilExplicitlyOpened() {
        _ = NSApplication.shared
        func height(isNew: Bool, value: String, phase: ScenePhase = .active) -> CGFloat {
            let editor = SensitiveTextEditor(.environment, text: .constant(value), isNew: isNew)
                .environment(\.scenePhase, phase)
                .frame(width: 380)
            return NSHostingView(rootView: editor).fittingSize.height
        }
        let short = "TOKEN=mock"
        let long = "TOKEN=" + String(repeating: "mock", count: 100)
        let blank = height(isNew: false, value: "")
        XCTAssertEqual(height(isNew: false, value: "  \n"), blank, accuracy: 1)
        let duplicate = "MODE=mock\nMODE=other"
        let hiddenWarning = height(isNew: false, value: duplicate) - blank
        let visibleWarning = height(isNew: true, value: duplicate) - height(isNew: true, value: "")
        XCTAssertGreaterThan(hiddenWarning, 0)
        XCTAssertEqual(visibleWarning, hiddenWarning, accuracy: 1)
        XCTAssertEqual(height(isNew: false, value: short), height(isNew: false, value: long), accuracy: 1)
        let hidden = height(isNew: false, value: long)
        XCTAssertGreaterThan(height(isNew: true, value: long), hidden)
        for phase in [ScenePhase.inactive, .background] {
            XCTAssertEqual(height(isNew: true, value: long, phase: phase), hidden, accuracy: 1)
        }
    }

    func testSecretEditorMasksSavedValuesAndHidesOnExit() {
        let text = "mock\nsecond line"
        func editor(_ phase: ScenePhase, new: Bool) -> some View {
            SensitiveTextEditor(.secret, text: .constant(text), isNew: new)
                .environment(\.scenePhase, phase).frame(width: 380)
        }
        let hidden = NSHostingView(rootView: editor(.active, new: false)).fittingSize.height
        let host = NSHostingView(rootView: editor(.active, new: true))
        let window = NSWindow(contentViewController: NSViewController())
        window.contentView = host
        XCTAssertGreaterThan(host.fittingSize.height, hidden)
        for phase in [ScenePhase.inactive, .active] {
            host.rootView = editor(phase, new: true)
            window.layoutIfNeeded()
            XCTAssertEqual(host.fittingSize.height, hidden, accuracy: 1)
        }
    }

    func testEnvironmentDraftStaysHiddenWhenReturningToActiveScene() {
        func editor(_ phase: ScenePhase) -> some View {
            SensitiveTextEditor(.environment, text: .constant("TOKEN=" + String(repeating: "mock", count: 100)), isNew: true)
                .environment(\.scenePhase, phase)
                .frame(width: 380)
        }
        let host = NSHostingView(rootView: editor(.active))
        let window = NSWindow(contentViewController: NSViewController())
        window.contentView = host
        let expanded = host.fittingSize.height
        host.rootView = editor(.inactive)
        window.layoutIfNeeded()
        let hidden = host.fittingSize.height
        XCTAssertLessThan(hidden, expanded)
        host.rootView = editor(.active)
        window.layoutIfNeeded()
        XCTAssertEqual(host.fittingSize.height, hidden, accuracy: 1)
    }

    func testPasswordReviewDistinguishesAccountsAndConflictBranches() throws {
        let model = makeWorkspace()
        var entry = Entry(kind: .login, title: "Mock", username: "alex", secret: "mock-weak")
        entry.service = "example.test"
        let first = revision(entry)
        let second = revision(entry)
        let conflict = revision(entry, item: first.item)
        model.heads = [first, second, conflict]
        let review = model.passwordReview
        XCTAssertTrue(review === model.passwordReview)
        XCTAssertTrue(review.hasConflicts)
        XCTAssertEqual(review.softwareCount, 1)
        XCTAssertEqual(review.hardwareCount, 0)
        let labels = try model.orderedPasswordFindings.map { try XCTUnwrap(review.logins[$0.id]).label }
        XCTAssertEqual(Set(labels).count, 3)
        XCTAssertTrue(labels.allSatisfy { $0.contains("alex") && $0.contains("example.test") && !$0.contains(entry.secret) })
        XCTAssertEqual(review.logins[first.id]?.conflict, true)
        XCTAssertEqual(review.missingMFA.map(\.id), [second.id])
        XCTAssertEqual(review.breachCandidates.map(\.id), [second.id])
        XCTAssertEqual(review.missingMFA.first?.label, review.breachCandidates.first?.label)

        var withOTP = entry
        withOTP.otp = "JBSWY3DPEHPK3PXP"
        model.heads = [revision(withOTP), revision(withOTP, item: second.item)]
        XCTAssertFalse(review === model.passwordReview)
        XCTAssertFalse(model.passwordReview.hasConflicts)
        XCTAssertTrue(model.passwordReview.missingMFA.isEmpty)
        XCTAssertEqual(model.passwordReview.breachCandidates.count, 2)
        entry.username = "sam"
        model.heads = [first, revision(entry)]
        XCTAssertEqual(Set(model.passwordReview.breachCandidates.map(\.label)),
                       ["Mock · example.test · alex", "Mock · example.test · sam"])
        model.lock()
        XCTAssertTrue(model.passwordReview.logins.isEmpty)
        XCTAssertTrue(model.passwordReview.breachCandidates.isEmpty)
    }

    func testSecurityReviewAndCodeCardFitNarrowSheets() throws {
        _ = NSApplication.shared
        let model = makeWorkspace()
        model.heads = [revision(Entry(kind: .login, title: "Fixture", username: "alex", secret: ""))]
        XCTAssertEqual(model.orderedPasswordFindings.first?.reasons, L("未保存密码"))
        let sheet = PasswordReview(model: model, repairPassword: { _ in }, addMFA: { _ in })
        let host = NSHostingView(rootView: sheet)
        XCTAssertGreaterThan(host.fittingSize.height, 0)
        XCTAssertLessThanOrEqual(host.fittingSize.width, 600)
        let account = String(repeating: "mock-account-", count: 8)
        model.heads = [revision(Entry(kind: .login, title: "Mock", username: account, secret: "mock"))]
        let review = PasswordReview(model: model, embedded: true, repairPassword: { _ in }, addMFA: { _ in })
        let login = try XCTUnwrap(model.passwordReview.breachCandidates.first)
        let row = review.reviewRow(login, reason: L("少于 12 个字符"), action: L("前往修复")) {}
        let compactRow = NSHostingView(rootView: row.frame(width: 260))
        let wideRow = NSHostingView(rootView: row.frame(width: 1200))
        XCTAssertGreaterThan(compactRow.fittingSize.height, wideRow.fittingSize.height)
        let token = try TimeCode("JBSWY3DPEHPK3PXP")
        let card = LoginTimeCodeCard(token: token) { _, _ in true }
        let narrow = NSHostingView(rootView: card.frame(width: 260))
        let wide = NSHostingView(rootView: card.frame(width: 640))
        XCTAssertGreaterThan(narrow.fittingSize.height, wide.fittingSize.height)
    }

    func testBreachDirectorySelectionRejectsTargetOrEpochChangesAndDuplicates() async throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "mock-breach-selection")
        let first = BreachCheckTarget(session: session, revisionID: UUID())
        let second = BreachCheckTarget(session: session, revisionID: UUID())
        let epoch = UUID()

        var pending: BreachDirectorySelection? = BreachDirectorySelection(target: first, epoch: epoch)
        let id = try XCTUnwrap(pending?.id)
        XCTAssertEqual(BreachDirectorySelection.consume(id, pending: &pending, target: first, epoch: epoch), first)
        XCTAssertNil(pending)
        XCTAssertNil(BreachDirectorySelection.consume(id, pending: &pending, target: first, epoch: epoch))

        pending = BreachDirectorySelection(target: first, epoch: epoch)
        let changedTargetID = try XCTUnwrap(pending?.id)
        XCTAssertNil(BreachDirectorySelection.consume(changedTargetID, pending: &pending, target: second, epoch: epoch))
        XCTAssertNil(pending)

        pending = BreachDirectorySelection(target: first, epoch: epoch)
        let lockedID = try XCTUnwrap(pending?.id)
        XCTAssertNil(BreachDirectorySelection.consume(lockedID, pending: &pending, target: first, epoch: UUID()))
        XCTAssertNil(pending)
    }

    func testReviewRefreshesCachedFindingsAfterEditingAndLocking() {
        let model = makeWorkspace()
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
            return true
        }
        let rejected = LoginTimeCodeCard(token: token) { _, _ in false }
        XCTAssertNil(rejected.copyCurrent())
        let receipt = try XCTUnwrap(card.copyCurrent(at: Date(timeIntervalSince1970: 59.875)))
        XCTAssertTrue(receipt.isCurrent(for: token, at: Date(timeIntervalSince1970: 59.99)))
        XCTAssertFalse(receipt.isCurrent(for: token, at: Date(timeIntervalSince1970: 60)))
        card.copyCurrent(at: Date(timeIntervalSince1970: 60))
        XCTAssertEqual(codes, ["94287082", "37359152"])
        XCTAssertEqual(expirations, [60, 90])

        let shortPeriod = try TimeCode("otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=7")
        XCTAssertEqual(shortPeriod.expiration(at: Date(timeIntervalSince1970: 13.875)).timeIntervalSince1970, 14)
        XCTAssertEqual(shortPeriod.expiration(at: Date(timeIntervalSince1970: 14)).timeIntervalSince1970, 21)
    }

    func testMnemonicPanelLooksIdenticalBeforeAuthorizationForBothLengths() throws {
        let model = makeWorkspace()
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
            let start = ContinuousClock.now
            let window = RevealWindow(at: start)
            func grid(pressing: Bool, phase: ScenePhase, after seconds: Int = 0) -> MnemonicGrid {
                let revealed = window.whileHeld(phrase, pressing: pressing, phase: phase, at: start + .seconds(seconds))
                return MnemonicGrid(count: count, revealed: revealed)
            }
            XCTAssertEqual(grid(pressing: true, phase: .active, after: 19).words.map(String.init), words)
            XCTAssertTrue(grid(pressing: true, phase: .active, after: 20).words.isEmpty)
            for phase in [ScenePhase.active, .inactive, .background] {
                XCTAssertTrue(grid(pressing: false, phase: phase).words.isEmpty)
            }
            XCTAssertTrue(grid(pressing: true, phase: .inactive).words.isEmpty)
            XCTAssertTrue(grid(pressing: true, phase: .background).words.isEmpty)
        }
    }

    func testWalletAddressWrapsWithItsCopyButtonOnNarrowScreens() {
        _ = NSApplication.shared
        for chain in WalletAddresses.Chain.allCases {
            let row = WalletAddressRow(chain: chain, address: String(repeating: "x", count: 44), copy: { true })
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
        XCTAssertNil(state.window)
        XCTAssertNotEqual(state.draft?.addresses, original.addresses)
    }

    func testDraftDropsLateAuthorizationAndOldTimerCannotEndFreshReveal() throws {
        var state = WalletDraftState()
        try state.updateBiometrics(ready: true, wordCount: 12)
        let original = try XCTUnwrap(state.draft)
        let stale = state.revealID
        state.transition(to: .background)
        state.transition(to: .active)
        state.authorize(stale)
        XCTAssertNil(state.window)

        let now = ContinuousClock.now
        let first = state.revealID
        state.transition(to: .inactive)
        state.transition(to: .active)
        state.authorize(first, at: now)
        let window = try XCTUnwrap(state.window)
        state.authorize(first, at: now + .seconds(10))
        XCTAssertEqual(state.window, window)
        XCTAssertFalse(window.valid(at: now + .seconds(20)))
        state.transition(to: .inactive)
        XCTAssertNil(state.window)
        state.transition(to: .active)
        state.authorize(state.revealID, at: now + .seconds(21))
        state.expire(window)
        let renewed = try XCTUnwrap(state.window)
        XCTAssertTrue(renewed.valid(at: now + .seconds(22)))
        state.expire(renewed)
        XCTAssertNil(state.window)
        XCTAssertEqual(state.draft?.addresses, original.addresses)
    }

    func testWalletDraftSurvivesBiometricInterruptionAndRequiresFreshConsent() throws {
        var state = WalletDraftState()
        try state.updateBiometrics(ready: false, wordCount: 12)
        XCTAssertNil(state.draft)

        try state.updateBiometrics(ready: true, wordCount: 12)
        let original = try XCTUnwrap(state.draft)
        let firstReveal = state.revealID
        state.authorize(firstReveal)
        XCTAssertTrue(state.window?.valid() == true)

        try state.updateBiometrics(ready: false, wordCount: 12)
        XCTAssertNil(state.window)
        try state.updateBiometrics(ready: true, wordCount: 12)
        XCTAssertEqual(state.draft?.phrase, original.phrase)
        XCTAssertEqual(state.draft?.addresses, original.addresses)
        state.authorize(firstReveal)
        XCTAssertNil(state.window)
        state.authorize(state.revealID)
        XCTAssertTrue(state.window?.valid() == true)

        state.reset()
        XCTAssertNil(state.draft)
        try state.updateBiometrics(ready: true, wordCount: 24)
        XCTAssertEqual(try Mnemonic.validate(XCTUnwrap(state.draft).phrase).count, 24)
        XCTAssertNil(state.window)
    }

    func testSSHPublicKeyUsesAnAvailableSystemSymbol() {
        let symbol = Entry.Kind.sshPublic.typeAppearance.symbol
        XCTAssertNotNil(NSImage(systemSymbolName: symbol, accessibilityDescription: nil))
    }

    func testPaletteDeduplicatesConflictsAndBoundsVisibleMatches() {
        let item = UUID()
        let entry = Entry(kind: .login, title: "Mock login", secret: "mock-hidden-fixture")
        let other = Entry(kind: .login, title: "Other", secret: "mock")
        let rows = [revision(nil), revision(other, item: item), revision(entry, item: item), revision(entry, item: item)]
        let results = VaultCommandPalette.results(for: "  MOCK LOGIN  ", entries: rows)
        XCTAssertEqual(results.map(\.id), [.entry(item)])
        XCTAssertEqual(results.first?.title, entry.title)
        XCTAssertTrue(VaultCommandPalette.results(for: entry.secret, entries: rows).isEmpty)
        let more = (0..<20).map { _ in revision(entry) }
        let bounded = VaultCommandPalette.results(for: "Mock login", entries: rows + more)
        XCTAssertEqual(bounded.map(\.id), [.entry(item)] + more.prefix(11).map { .entry($0.item) })
    }

    func testPaletteMarksEntriesWithSubtitlesAndPreservesShortcuts() throws {
        var entry = Entry(kind: .login, title: "Mock Mail", username: "user@example.test", secret: "mock-hidden")
        entry.service = "mail.example.test"
        let results = VaultCommandPalette.results(for: "", entries: [revision(entry)])
        XCTAssertEqual(results.first?.id, .create)
        XCTAssertEqual(results.first?.shortcut, "⌘N")
        let login = try XCTUnwrap(results.first(where: \.isEntry))
        XCTAssertEqual(login.subtitle, entry.typeAppearance.title + " · user@example.test")
        XCTAssertEqual(login.spokenLabel, entry.title + " · " + login.subtitle)
        XCTAssertFalse(login.spokenLabel.contains(entry.secret))
    }

    func testPalettePrioritizesWorkspaceNamesInBothLanguages() {
        defer { L10n.setOverride(nil) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            for (name, localized, key) in [("Vault", "保险箱", "⌘1"), ("Access", "访问管理", "⌘2"), ("Activity", "活动记录", "⌘3")] {
                for query in [name.lowercased(), L(localized), String(L(localized).prefix(3))] {
                    let results = VaultCommandPalette.results(for: " \(query) ", entries: [])
                    XCTAssertEqual(results.first?.shortcut, key, query)
                }
            }
            XCTAssertEqual(VaultCommandPalette.results(for: "lock", entries: []).first?.id, .lock)
            XCTAssertEqual(VaultCommandPalette.results(for: L("立即锁定保险箱"), entries: []).first?.id, .lock)
        }
    }

    func testPaletteWindowRoutesKeysAfterResultChanges() async throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Mock", password: "Mock command palette passphrase")
        let model = makeWorkspace()
        model.store = store
        model.selected = session.box
        model.session = session
        defer { model.lock() }
        let rows = (0..<6).map { revision(Entry(kind: .secret, title: "Mock \($0)", secret: "mock")) }
        func exercise(_ query: String, expect action: VaultCommandPalette.Action,
                      removing: [Revision]? = nil) async throws {
            model.heads = Array(rows.dropFirst())
            var selected = [VaultCommandPalette.Action]()
            let view = VaultCommandPalette(model: model, session: session) { selected.append($0.action) }
            let host = NSHostingView(rootView: view.environment(\.scenePhase, .active))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 480, height: 420),
                                  styleMask: .borderless, backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = host
            defer { window.orderOut(nil); window.contentView = nil }
            window.alphaValue = 0
            window.orderFront(nil)
            window.displayIfNeeded()
            func render() async throws {
                host.layoutSubtreeIfNeeded()
                try await Task.sleep(for: .milliseconds(80))
            }
            try await render()
            let field = try XCTUnwrap(first(NSTextField.self, in: host) { $0.isEditable })
            XCTAssertTrue(window.makeFirstResponder(field))
            let editor = try XCTUnwrap(window.firstResponder as? NSTextView)
            func submit() async throws {
                editor.doCommand(by: #selector(NSResponder.insertNewline(_:)))
                try await render()
            }
            editor.insertText(query, replacementRange: NSRange(location: 0, length: 0))
            try await render()
            if case .entry = action {
                try sendDownArrow(to: window)
                try await render()
                model.heads = rows
                try await render()
            }
            if let removing {
                model.heads = removing
                try await render()
                try await submit()
                XCTAssertTrue(selected.isEmpty)
                model.heads = rows
                try await render()
                try await submit()
                XCTAssertTrue(selected.isEmpty)
                try sendDownArrow(to: window)
                try await render()
            }
            try await submit()
            XCTAssertEqual(selected, [action], query)
        }
        try await exercise("Mock", expect: .entry(rows[2].item))
        try await exercise("Mock", expect: .entry(rows[0].item), removing: rows.filter { $0.item != rows[2].item })
        try await exercise("Mock", expect: .entry(rows[0].item), removing: [])
        defer { L10n.setOverride(nil) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            try await exercise(L("保险箱"), expect: .vault)
            try await exercise(L("访问管理"), expect: .access)
            try await exercise(L("活动记录"), expect: .activity)
        }
    }

    func testPaletteNavigationSurvivesInsertionAndDeletion() {
        let rows = ["First", "Second", "Third"].map { revision(Entry(kind: .secret, title: "Mock " + $0, secret: "mock")) }
        let original = VaultCommandPalette.results(for: "mock", entries: Array(rows.dropFirst()))
        let selected = VaultCommandPalette.move(nil, by: 1, in: original)
        XCTAssertEqual(selected, .entry(rows[1].item))
        let inserted = VaultCommandPalette.results(for: "mock", entries: rows)
        XCTAssertEqual(VaultCommandPalette.move(selected, by: 1, in: inserted), .entry(rows[2].item))
        XCTAssertEqual(VaultCommandPalette.move(selected, by: -1, in: inserted), .entry(rows[0].item))
        let deleted = VaultCommandPalette.results(for: "mock", entries: [rows[0], rows[2]])
        XCTAssertNil(deleted.first(where: { $0.id == selected }))
        XCTAssertEqual(VaultCommandPalette.move(selected, by: 1, in: deleted), .entry(rows[0].item))
        XCTAssertNil(VaultCommandPalette.move(selected, by: 1, in: []))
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
    func testCreateVaultFormIsolatesNameFieldFromPasswordAutoFill() throws {
        let model = makeWorkspace()
        model.panel = .create
        let form = VaultForm(
            presentation: try XCTUnwrap(model.presentation),
            model: model,
            biometricEnrollment: .constant(nil),
            suggestedTag: nil,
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
    func testEditEntryFormUsesLeadingAlignmentSoTrailingSpacesRemainVisible() throws {
        let model = makeWorkspace()
        model.panel = .edit(UUID(), [])
        let form = VaultForm(
            presentation: try XCTUnwrap(model.presentation),
            model: model,
            biometricEnrollment: .constant(nil),
            suggestedTag: nil,
            onSave: { _ in }
        )
        let host = NSHostingController(rootView: form.environment(\.scenePhase, .active))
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

    func testCreationOffersSecretAndLoginDirectlyAndGroupsSSHKeys() {
        XCTAssertEqual(Entry.Kind.creatable, [.secret, .login, .ssh, .environment, .seed])
        XCTAssertEqual(Entry.Kind.sshPublic.creationKind, .ssh)
        XCTAssertEqual(Entry.Kind.allCases.filter(\.isCredential), [.secret, .login])
    }

    func testSecretContentStaysOutOfSearch() throws {
        var secret = Entry(kind: .secret, title: "Mock", secret: "private-value")
        try secret.setCredentialDetails(uri: "https://mock.example/path")
        XCTAssertFalse(secret.matchesLibrarySearch("private-value", verifiedAddresses: nil))
    }

}

extension LibraryTests {
    func testSSHFileImportOnlyConfirmsWhenReplacingUnsavedTargetContent() {
        var initial = Entry(kind: .ssh, title: "mock", secret: "saved key")
        initial.sshCertificate = "saved cert"
        for target in [SSHFileTarget.privateKey, .publicKey, .certificate] {
            func replaces(_ value: String, with replacement: String = "new") -> Bool {
                target.wouldDiscardDraft(text: target == .certificate ? "other draft" : value,
                                         certificate: target == .certificate ? value : "other draft",
                                         initial: initial, replacement: replacement)
            }
            XCTAssertFalse(replaces(""))
            XCTAssertFalse(replaces(target == .certificate ? "saved cert" : "saved key"))
            XCTAssertFalse(replaces("new"))
            XCTAssertTrue(replaces("draft"))
            XCTAssertTrue(replaces("é", with: "e\u{301}"))
        }
    }

    func testSSHFileImportReadsMatchingOpenSSHFiles() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        func keygen(_ args: [String]) throws {
            let tool = Process()
            tool.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            tool.arguments = ["-q"] + args
            tool.currentDirectoryURL = folder
            tool.standardInput = FileHandle.nullDevice
            try tool.run()
            tool.waitUntilExit()
            XCTAssertEqual(tool.terminationStatus, 0)
        }
        for name in ["mock-ca", "mock-key"] {
            try keygen(["-t", "ed25519", "-N", "", "-C", "mock", "-f", name])
        }
        try keygen(["-s", "mock-ca", "-I", "mock", "-n", "mock", "mock-key.pub"])
        let privateURL = folder.appendingPathComponent("mock-key")
        let publicURL = folder.appendingPathComponent("mock-key.pub")
        let certificateURL = folder.appendingPathComponent("mock-key-cert.pub")
        let secret = try await SSHFileTarget.privateKey.read(privateURL, pairedWith: "")
        let line = try await SSHFileTarget.publicKey.read(publicURL, pairedWith: "")
        let standaloneCert = try await SSHFileTarget.certificate.read(certificateURL, pairedWith: "")
        let cert = try await SSHFileTarget.certificate.read(certificateURL, pairedWith: secret)
        XCTAssertEqual(standaloneCert, cert)
        let identity = try SSHIdentity(secret)
        XCTAssertEqual(try SSHPublicIdentity(line).fingerprint, identity.fingerprint)
        XCTAssertEqual(try SSHPublicIdentity(cert).fingerprint, identity.fingerprint)
        let paired = try await SSHFileTarget.privateKey.read(privateURL, pairedWith: cert)
        XCTAssertTrue(paired == secret)
        do {
            _ = try await SSHFileTarget.certificate.read(publicURL, pairedWith: "")
            XCTFail("Accepted a public key as a standalone certificate")
        } catch AssetError.key {}
        do {
            _ = try await SSHFileTarget.certificate.read(certificateURL, pairedWith: SSHIdentity.generate(.ed25519))
            XCTFail("Accepted a certificate for another key")
        } catch AssetError.key {}
    }

    func testSSHFileImportValidatesEachTargetAndEnforcesItsOwnLimit() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let secret = try SSHIdentity.generate(.ed25519)
        let publicLine = try SSHIdentity(secret).authorizedKey
        try Data(secret.utf8).write(to: url)
        let imported = try await SSHFileTarget.privateKey.read(url, pairedWith: "")
        XCTAssertEqual(imported, secret)
        let bytes = Data(secret.utf8)
        XCTAssertThrowsError(try SSHFileTarget.publicKey.validated(bytes, pairedWith: ""))
        let line = Data((publicLine + "\n").utf8)
        XCTAssertEqual(try SSHFileTarget.publicKey.validated(line, pairedWith: ""), publicLine)
        XCTAssertThrowsError(try SSHFileTarget.certificate.validated(line, pairedWith: secret))
        XCTAssertThrowsError(try SSHFileTarget.privateKey.validated(bytes, pairedWith: publicLine))
        XCTAssertThrowsError(try SSHFileTarget.publicKey.validated(Data([0xff]), pairedWith: ""))
        try Data(repeating: 65, count: 256 * 1024 + 1).write(to: url)
        do {
            _ = try await CoordinatedFileRead().read(at: url, as: .ssh)
            XCTFail("Oversized key file accepted")
        } catch AssetError.key {}
    }

    func testEnvironmentReturnInsertsNewlineWithoutSaving() throws {
        var draft = "A=mockB=mock"
        var saved = false
        let binding = Binding(get: { draft }, set: { draft = $0 })
        let host = NSHostingView(rootView: VStack {
            SensitiveTextEditor(.environment, text: binding, isNew: true)
            Button("Save") { saved = true }.keyboardShortcut(.defaultAction)
        }.environment(\.scenePhase, .active).frame(width: 380, height: 240))
        let window = NSWindow(contentViewController: NSViewController())
        window.contentView = host
        window.layoutIfNeeded()
        let editor = try XCTUnwrap(first(NSTextView.self, in: host) { $0.isEditable })
        XCTAssertTrue(window.makeFirstResponder(editor))
        XCTAssertEqual(editor.writingToolsBehavior, .none)
        editor.setSelectedRange(NSRange(location: 6, length: 0))
        let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
            characters: "\r", charactersIgnoringModifiers: "\r", isARepeat: false, keyCode: 36))
        window.sendEvent(event)
        XCTAssertEqual(draft, "A=mock\nB=mock")
        XCTAssertFalse(saved)
        XCTAssertTrue(window.firstResponder === editor)
    }

    func testEntryAutoFillStatusFlagsLegacyEnvelopeReenrollment() {
        var entry = Entry(kind: .login, title: "Mock Login", secret: "mock-secret")
        entry.service = "mock.example"
        let status = EntryAutoFillStatus.evaluate(
            entry: entry,
            hasConflict: false,
            environmentConfigured: true,
            enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
            autoFillNeedsReenrollment: true,
            availableAlgorithms: [.p256]
        )
        XCTAssertEqual(status, .enrolledNeedsReenrollment(DeviceEnvelopeAlgorithm.p256.displayName))
    }

    func testVaultNameFeedbackUsesCanonicalNamesAndChecksCopySourceFirst() {
        XCTAssertEqual(VaultNameCheck("  Mock  ", localNames: []), .valid("Mock"))
        XCTAssertEqual(VaultNameCheck(" MOCK ", localNames: ["mock"]), .invalid(.duplicate))
        XCTAssertEqual(VaultNameCheck(" mock ", localNames: ["mock"], source: "Mock"), .invalid(.copyName))
        for input in ["   ", "Mock/Box", "Mock\\Box", "Mock\nBox", String(repeating: "箱", count: 86)] {
            XCTAssertEqual(VaultNameCheck(input, localNames: []), .invalid(.name))
        }
        let limit = String(repeating: "a", count: 256)
        XCTAssertEqual(VaultNameCheck(limit, localNames: []), .valid(limit))
    }

    func testHardwareRecoveryActionRequiresAtLeastOneSavedValue() {
        var item = HardwareInventory()
        item.serial = "mock-serial"
        item.services = "mock.example"
        XCTAssertFalse(item.hasRecoveryDetails)
        for field in [\HardwareInventory.pin, \.puk, \.recovery] {
            var copy = item
            copy[keyPath: field] = "mock"
            XCTAssertTrue(copy.hasRecoveryDetails)
        }
    }

    #if DEBUG
    func testMockLibraryWindowVisitsEveryEntryKind() async throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let (store, session) = try await VaultStore.librarySample(in: root)
        let box = session.box
        let model = makeWorkspace()
        model.store = store
        model.selected = box
        model.boxes = [box]
        model.ready = true
        model.show(try await store.contents(session), session: session)
        defer { model.lock() }
        let host = NSHostingView(rootView: VaultWindow(model: model).environment(\.scenePhase, .active))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 680),
                              styleMask: .borderless, backing: .buffered, defer: false)
        window.contentView = host
        defer { window.orderOut(nil); window.contentView = nil }
        window.alphaValue = 0
        window.orderFront(nil)
        func render(_ label: String, view: NSView = host) async throws {
            try await Task.sleep(for: .milliseconds(160))
            view.layoutSubtreeIfNeeded()
            guard let folder = ProcessInfo.processInfo.environment["ZV_LIBRARY_SNAPSHOTS"] else { return }
            let image = try XCTUnwrap(view.bitmapImageRepForCachingDisplay(in: view.bounds))
            view.cacheDisplay(in: view.bounds, to: image)
            let data = try XCTUnwrap(image.representation(using: .png, properties: [:]))
            try data.write(to: URL(fileURLWithPath: folder).appendingPathComponent(label + ".png"))
        }
        try await render("library")
        let table = try XCTUnwrap(first(NSTableView.self, in: host))
        XCTAssertEqual(table.numberOfRows, model.groups.count)
        XCTAssertTrue(window.makeFirstResponder(table))
        var visited = Set<Entry.Kind>()
        for (index, group) in model.groups.enumerated() {
            if index > 0 { try sendDownArrow(to: window) }
            let deadline = SuspendingClock.now + .seconds(2)
            while model.itemID != group.item && SuspendingClock.now < deadline {
                try await Task.sleep(for: .milliseconds(20))
            }
            try Task.checkCancellation()
            XCTAssertEqual(model.itemID, group.item)
            guard model.itemID == group.item else { return }
            let kind = try XCTUnwrap(group.versions.first?.value?.kind)
            if visited.insert(kind).inserted { try await render(kind.rawValue) }
        }
        XCTAssertEqual(visited, Set(Entry.Kind.allCases))
        if ProcessInfo.processInfo.environment["ZV_LIBRARY_SNAPSHOTS"] != nil {
            let audit = PasswordReview(model: model, embedded: true, repairPassword: { _ in }, addMFA: { _ in })
            let generator = VaultSecretGenerator(model: model, embedded: true)
            for (view, name) in [(AnyView(audit), "audit"), (AnyView(generator), "generator")] {
                let tool = NSHostingView(rootView: view.environment(\.scenePhase, .active))
                let toolWindow = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 780),
                                          styleMask: .borderless, backing: .buffered, defer: false)
                toolWindow.contentView = tool
                toolWindow.alphaValue = 0
                toolWindow.orderFront(nil)
                defer { toolWindow.orderOut(nil); toolWindow.contentView = nil }
                try await render(name, view: tool)
            }
        }
        model.lock()
        try await render("locked")
        XCTAssertNil(model.itemID)
    }
    #endif
}
