import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class MenuTests: XCTestCase {
    // Build the application's actual menus in memory. Keep the menu alive while invoking its actions.
    @available(macOS 14.4, *)
    private func menu<V: View>(_ view: V) -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: view)
    }

    private func unlockedMenuModel(clipboard: NSPasteboard? = nil) async throws -> VaultWorkspace {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        let store = try VaultStore(directory: root, directoryKey: .init(size: .bits256))
        let model = makeWorkspace(clipboard: clipboard)
        model.store = store
        model.session = try await store.createAndUnlock(name: "Mock", password: "mock menu vault passphrase")
        model.selected = model.session?.box
        return model
    }

    private func waitForClipboardCleanup(_ model: VaultWorkspace) async throws {
        // The assertion timeout measures awake time. The clipboard itself expires during sleep.
        let deadline = SuspendingClock.now + .seconds(3)
        while model.clipboardChange != nil && SuspendingClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTAssertNil(model.clipboardChange)
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testDraftClipboardInvalidatesOnlyItsOwnWrite() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        defer { model.lock() }
        var password = DraftClipboard()
        var generator = DraftClipboard()

        var value = "mock-caf\u{e9}"
        XCTAssertTrue(password.copy(value, in: model, session: model.session))
        password.replace(&value, with: "mock-caf\u{e9}", in: model)
        XCTAssertGreaterThan(password.remaining(in: model), 0)
        XCTAssertEqual(generator.remaining(in: model), 0)
        let feedback = password.feedbackID
        password.replace(&value, with: "mock-cafe\u{301}", in: model)
        XCTAssertEqual(Array(value.utf8), Array("mock-cafe\u{301}".utf8))
        XCTAssertNotEqual(password.feedbackID, feedback)
        XCTAssertNil(board.string(forType: .string))
        XCTAssertEqual(model.clipboardSeconds, 0)

        XCTAssertTrue(password.copy("mock-password", in: model, session: model.session))
        XCTAssertTrue(generator.copy("mock-key", in: model, session: model.session))
        XCTAssertEqual(password.remaining(in: model), 0)
        password.invalidate(in: model)
        XCTAssertGreaterThan(generator.remaining(in: model), 0)
        XCTAssertEqual(board.string(forType: .string), "mock-key")

        board.clearContents()
        XCTAssertTrue(board.setString("mock-external", forType: .string))
        generator.invalidate(in: model)
        XCTAssertEqual(board.string(forType: .string), "mock-external")
        XCTAssertEqual(generator.remaining(in: model), 0)
    }

    func testLocalClipboardNeverClaimsAnInterleavedWrite() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let original = try XCTUnwrap(board.writeLocalText("mock original"))
        XCTAssertEqual(original, board.changeCount)
        XCTAssertNil(board.writeLocalText(""))
        XCTAssertEqual(board.string(forType: .string), "mock original")
        let stale = board.replaceLocalContents {
            let written = board.setString("mock secret", forType: .string)
            XCTAssertTrue(written)
            board.clearContents()
            XCTAssertTrue(board.setString("mock external", forType: .string))
            return written
        }
        XCTAssertNil(stale)
        XCTAssertEqual(board.string(forType: .string), "mock external")
        XCTAssertNil(board.replaceLocalContents { false })
    }

    func testClipboardClearsAnExpiringCodeAndPreservesNewerContents() async throws {
        let pasteboard = NSPasteboard.withUniqueName()
        defer { pasteboard.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: pasteboard)
        defer { model.lock() }

        model.copySecret("123456", session: model.session, expiresAt: Date().addingTimeInterval(0.25))
        XCTAssertEqual(pasteboard.string(forType: .string), "123456")
        XCTAssertTrue(pasteboard.types?.contains(.init("org.nspasteboard.ConcealedType")) == true)
        try await waitForClipboardCleanup(model)
        XCTAssertNil(pasteboard.string(forType: .string))

        model.copySecret("234567", session: model.session, expiresAt: Date().addingTimeInterval(0.25))
        pasteboard.clearContents()
        XCTAssertTrue(pasteboard.setString("newer fixture", forType: .string))
        try await waitForClipboardCleanup(model)
        XCTAssertEqual(pasteboard.string(forType: .string), "newer fixture")
    }

    func testReplacingClipboardEndsCountdownBeforeOriginalDeadline() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        model.copySecret("fixture", session: model.session)
        board.clearContents()
        XCTAssertTrue(board.setString("replacement", forType: .string))
        try await waitForClipboardCleanup(model)
        model.lock()
        XCTAssertEqual(board.string(forType: .string), "replacement")
    }

    func testClipboardRejectsStaleSessionEvenWithMatchingRevision() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        defer { model.lock() }
        let original = try XCTUnwrap(model.session)
        let store = try XCTUnwrap(model.store)
        let entry = Entry(kind: .login, title: "Mock", secret: "mock password")
        let row = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
        XCTAssertTrue(model.copySecret("mock draft", session: original))
        model.session = try await store.createAndUnlock(name: "Second", password: "mock second passphrase")
        XCTAssertNil(board.string(forType: .string))
        model.heads = [row]
        board.clearContents()
        XCTAssertTrue(board.setString("existing", forType: .string))
        XCTAssertFalse(model.copySecret(entry.secret, from: row, session: original))
        XCTAssertFalse(model.copySecret("mock draft", session: original))
        XCTAssertFalse(model.copySecret("", session: model.session))
        XCTAssertFalse(model.copySecret("expired", session: model.session, expiresAt: .distantPast))
        XCTAssertEqual(board.string(forType: .string), "existing")
        XCTAssertTrue(model.copySecret(entry.secret, from: row, session: model.session))
        model.lock()
        XCTAssertFalse(model.copySecret("mock draft", session: model.session))
        XCTAssertNil(board.string(forType: .string))
    }

    func testEntryMenuRejectsChangedConflictedAndLockedSelections() async throws {
        let model = try await unlockedMenuModel()
        let item = UUID()
        let first = Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .secret, title: "Mock", secret: "mock-token"))
        let other = Revision(id: UUID(), item: item, parents: [], value: nil)
        model.heads = [first]
        let actions = menu(VaultWindow(model: model).entryContextMenu(group: (item, [first])))
        let index = actions.indexOfItem(withTitle: L("复制私密文本"))
        XCTAssertGreaterThanOrEqual(index, 0)
        guard index >= 0 else { return }
        actions.performActionForItem(at: index)
        XCTAssertGreaterThan(model.clipboardSeconds, 0)
        model.clearClipboard()
        for rows in [[first, other], [other]] {
            model.heads = rows
            actions.performActionForItem(at: index)
            XCTAssertEqual(model.clipboardSeconds, 0)
        }
        model.heads = [first]
        model.lock()
        actions.performActionForItem(at: index)
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testLeavingCopiedItemEndsCountdownWithoutClearingUnrelatedWrites() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        defer { model.lock() }
        let first = Revision(id: UUID(), item: UUID(), parents: [],
                             value: Entry(kind: .secret, title: "Mock A", secret: "mock-a"))
        let other = Revision(id: UUID(), item: UUID(), parents: [],
                             value: Entry(kind: .secret, title: "Mock B", secret: "mock-b"))
        model.heads = [first, other]
        model.itemID = first.item
        XCTAssertTrue(model.copySecret("mock-a", from: first, session: model.session))
        model.itemID = first.item
        XCTAssertEqual(board.string(forType: .string), "mock-a")
        model.itemID = other.item
        XCTAssertNil(board.string(forType: .string))
        XCTAssertEqual(model.clipboardSeconds, 0)

        // A context-menu copy can come from a different row than the selection.
        XCTAssertTrue(model.copySecret("mock-a", from: first, session: model.session))
        model.itemID = first.item
        XCTAssertEqual(board.string(forType: .string), "mock-a")
        board.clearContents()
        XCTAssertTrue(board.setString("mock-external", forType: .string))
        model.itemID = nil
        XCTAssertEqual(board.string(forType: .string), "mock-external")
        XCTAssertNil(model.clipboardChange)
    }

    func testClipboardTracksOnlyTheCopiedEntryAndPreservesExternalWrites() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        defer { model.lock() }
        let token = Entry(kind: .secret, title: "Mock", secret: "mock token")
        let row = Revision(id: UUID(), item: UUID(), parents: [], value: token)
        let other = Revision(id: UUID(), item: UUID(), parents: [], value: token)
        let changed = Revision(id: UUID(), item: row.item, parents: [row.id], value: token)
        let replaced = Revision(id: row.id, item: row.item, parents: [], value: nil)
        for rows in [[changed], [row, changed], [replaced], []] {
            model.heads = [row]
            XCTAssertTrue(model.copySecret(token.secret, from: row, session: model.session))
            model.heads = [other, row]
            XCTAssertEqual(board.string(forType: .string), token.secret)
            model.heads = rows
            XCTAssertNil(board.string(forType: .string))
            XCTAssertEqual(model.clipboardSeconds, 0)
        }
        model.heads = [row]
        XCTAssertTrue(model.copySecret(token.secret, from: row, session: model.session))
        board.clearContents()
        XCTAssertTrue(board.setString("external", forType: .string))
        model.heads = []
        XCTAssertEqual(board.string(forType: .string), "external")
        XCTAssertNil(model.clipboardChange)
    }

    func testTokenDetailCannotCopyAfterRevisionOrSessionChanges() async throws {
        let model = try await unlockedMenuModel()
        defer { model.lock() }
        let session = try XCTUnwrap(model.session)
        let token = Entry(kind: .secret, title: "Mock", secret: "mock token")
        let original = Revision(id: UUID(), item: UUID(), parents: [], value: token)
        let changed = Revision(id: UUID(), item: original.item, parents: [original.id], value: token)
        model.heads = [original]
        XCTAssertTrue(model.copySecret(token.secret, from: original, session: session))
        model.clearClipboard()
        let replaced = Revision(id: original.id, item: original.item, parents: [],
                                value: Entry(kind: .secret, title: "Mock", secret: "different mock token"))
        for rows in [[original, changed], [changed], [replaced], []] {
            model.heads = rows
            XCTAssertFalse(model.copySecret(token.secret, from: original, session: session))
        }
        model.heads = [original]
        model.lock()
        XCTAssertFalse(model.copySecret(token.secret, from: original, session: session))
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testTimeCodeCopyRequiresCurrentPeriodAndValueForBothEntryPoints() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        defer { model.lock() }
        let session = try XCTUnwrap(model.session)
        let seed = "JBSWY3DPEHPK3PXP"
        var entry = Entry(kind: .login, title: "Mock", username: "alex", secret: "mock")
        entry.service = "mock.example"
        entry.otp = seed
        let login = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
        model.heads = [login]
        let token = try TimeCode(seed)
        let next = token.expiration(at: .now.addingTimeInterval(Double(token.period)))
        XCTAssertTrue(board.setString("existing", forType: .string))
        XCTAssertFalse(model.copyTimeCode(token.code(at: next), expiresAt: token.expiration(at: next),
                                           session: session, source: login, factorID: login.id))
        XCTAssertFalse(model.copyTimeCode("invalid", expiresAt: token.expiration(at: .now),
                                           session: session, source: login, factorID: login.id))
        XCTAssertEqual(board.string(forType: .string), "existing")
        XCTAssertNil(model.clipboardChange)
    }

    func testOpenMenuCannotCopyAReplacedAuthenticator() async throws {
        let model = try await unlockedMenuModel()
        defer { model.lock() }
        let item = UUID()
        func loginRow(item: UUID, otp: String) -> Revision {
            var entry = Entry(kind: .login, title: "Mock", username: "alex", secret: "mock")
            entry.service = "mock.example"
            entry.otp = otp
            return Revision(id: UUID(), item: item, parents: [], value: entry)
        }
        let original = loginRow(item: item, otp: "JBSWY3DPEHPK3PXP")
        let replacement = loginRow(item: item, otp: "otpauth://totp/mock?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")
        model.heads = [original]
        let actions = menu(VaultWindow(model: model).entryContextMenu(group: (item, [original])))
        let index = try XCTUnwrap(actions.items.firstIndex { $0.title == L("复制动态验证码") })
        let session = try XCTUnwrap(model.session)
        let overwritten = Revision(id: original.id, item: item, parents: [], value: replacement.value)
        model.heads = [overwritten]
        actions.performActionForItem(at: index)
        XCTAssertEqual(model.clipboardSeconds, 0)
        model.heads = [replacement]
        XCTAssertFalse(model.copyTimeCode("000000", expiresAt: Date().addingTimeInterval(30), session: session,
                                          source: replacement, factorID: original.id))
        XCTAssertFalse(model.copyTimeCode("000000", expiresAt: Date().addingTimeInterval(30), session: session,
                                          source: original, factorID: original.id))
        actions.performActionForItem(at: index)
        XCTAssertEqual(model.clipboardSeconds, 0)
        model.heads = [original]
        actions.performActionForItem(at: index)
        XCTAssertGreaterThan(model.clipboardSeconds, 0)
        model.heads = [original, replacement]
        XCTAssertEqual(model.clipboardSeconds, 0)
    }

    func testConflictedRowOffersHistoryWithoutPickingASecretFromOneBranch() async throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = try await unlockedMenuModel()
        let item = UUID()
        let versions = ["fixture-a", "fixture-b"].map {
            Revision(id: UUID(), item: item, parents: [], value: Entry(kind: .secret, title: "Fixture", secret: $0))
        }
        model.heads = versions
        let window = VaultWindow(model: model)
        let single = menu(window.entryContextMenu(group: (item, [versions[0]])))
        XCTAssertNotNil(single.item(withTitle: L("复制私密文本")))
        let conflict = menu(window.entryContextMenu(group: (item, versions)))
        XCTAssertEqual(conflict.items.map(\.title), [L("版本历史…")])
        conflict.performActionForItem(at: 0)
        XCTAssertEqual(model.itemID, item)
    }

    func testSSHStoragePickerOffersBothChoicesBeforeCheckingAuthorization() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        var hardware = false
        let root = menu(SSHStoragePicker(hardware: Binding(get: { hardware }, set: { hardware = $0 })))
        let choices = try XCTUnwrap(root.items.first?.submenu)
        XCTAssertEqual(choices.items.map(\.title), ["软件密钥", "安全隔区密钥"])
        let index = choices.indexOfItem(withTitle: "安全隔区密钥")
        let item = try XCTUnwrap(choices.item(withTitle: "安全隔区密钥"))
        XCTAssertTrue(item.isEnabled)
        choices.performActionForItem(at: index)
        XCTAssertTrue(hardware)
    }

    func testOperationsAreGroupedAndReflectTheSession() async throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = makeWorkspace()
        model.ready = true
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let store = try VaultStore(directory: url, directoryKey: .init(size: .bits256))
        let session = try await store.createAndUnlock(name: "Menu fixture", password: "Synthetic workspace menu passphrase")
        model.store = store
        model.boxes = [session.box]
        XCTAssertTrue(VaultWindow(model: model).hostedOperationsMenu().items.isEmpty)
        model.selected = session.box
        let locked = VaultWindow(model: model).hostedOperationsMenu()
        let unlock = try XCTUnwrap(locked.items.first?.submenu)
        XCTAssertNotNil(unlock.item(withTitle: L("解锁「%@」…", session.box.name)))
        model.session = session
        for repair in [false, true] {
            let root = VaultWindow(model: model).hostedOperationsMenu(needsRepair: repair)
            let entries = try XCTUnwrap(root.items.first?.submenu)
            let rows = entries.items.filter { !$0.isSeparatorItem }
            XCTAssertEqual(rows.map(\.title), [
                session.box.name, L("保险箱设置…"), L("安全检查…"),
                L("当前箱同步…"), L("导出加密备份…"), L("锁定「%@」", session.box.name)
            ])
            XCTAssertTrue(rows.allSatisfy { $0.submenu == nil })
            let index = entries.indexOfItem(withTitle: L("导出加密备份…"))
            guard index >= 0 else { return XCTFail("No export action") }
            if !repair {
                entries.performActionForItem(at: index)
                guard case .backup = model.panel else { return XCTFail("Export must open the backup form") }
                model.panel = nil
            } else {
                model.session = try await store.unlock(session.box, password: "Synthetic workspace menu passphrase")
                entries.performActionForItem(at: index)
                XCTAssertNil(model.panel)
                entries.performActionForItem(at: entries.index(of: try XCTUnwrap(rows.last)))
                XCTAssertNotNil(model.session)
            }
        }
    }

    func testGlobalLockIsAvailableDuringWorkAndCancelsUnlock() async throws {
        let model = try await unlockedMenuModel()
        let token = try XCTUnwrap(model.session)
        model.activity = .working
        XCTAssertTrue(model.canLockAll)
        XCTAssertFalse(model.acceptsVaultAction(model.unlockSelection))
        model.lock()
        XCTAssertTrue(token.isExpired)
        XCTAssertFalse(model.canLockAll)
        model.activity = .unlocking
        XCTAssertTrue(model.canLockAll)
        model.lock()
        XCTAssertFalse(model.canLockAll)
        for term in ["自动锁定", "修改主密码", "生物识别", "autofill"] {
            XCTAssertTrue(VaultCommandPalette.results(for: term, entries: []).contains { $0.id == .vaultSettings })
        }
    }

    func testVaultSwitcherGroupsVaultsAndSelectsTheTarget() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = makeWorkspace()
        let a = Box(id: UUID(), name: "First"), b = Box(id: UUID(), name: "Second")
        model.boxes = [a, b]
        model.selected = a
        let root = menu(VaultWindow(model: model).sidebarBoxMenu)
        let choices = try XCTUnwrap(root.items.first?.submenu)
        let items = choices.items.filter { !$0.isSeparatorItem }
        XCTAssertEqual(items.prefix(2).map(\.title), [a.name, b.name])
        XCTAssertEqual(items.filter { $0.state == .on }.map(\.title), [a.name])
        XCTAssertNotNil(choices.item(withTitle: L("添加保险箱…"))?.submenu)
        XCTAssertNotNil(choices.item(withTitle: L("重新载入保险箱目录")))
        let target = try XCTUnwrap(choices.item(withTitle: b.name))
        choices.performActionForItem(at: choices.index(of: target))
        XCTAssertEqual(model.selected, b)
    }

    func testAppearanceWorksAtWelcomeAndWhenAllVaultsAreLocked() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let suite = UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let model = makeWorkspace()
        let box = Box(id: UUID(), name: "Locked")
        model.ready = true
        for selected in [nil, box] {
            model.selected = selected
            model.boxes = selected == nil ? [] : [box]
            var currentChoice = "跟随系统"
            for (name, value, scheme) in [("深色", "dark", ColorScheme.dark as ColorScheme?), ("浅色", "light", .light), ("跟随系统", "system", nil)] {
                let window = VaultWindow(model: model, appearanceStore: defaults)
                let root = window.hostedAppearanceMenu()
                let choices = try XCTUnwrap(root.items.first?.submenu)
                let items = choices.items.filter { !$0.isSeparatorItem }
                XCTAssertEqual(items.map(\.title), ["跟随系统", "浅色", "深色"])
                XCTAssertEqual(items.filter { $0.state == .on }.map(\.title), [currentChoice])
                let item = try XCTUnwrap(choices.item(withTitle: name))
                XCTAssertNil(item.submenu)
                XCTAssertTrue(item.isEnabled)
                choices.performActionForItem(at: choices.index(of: item))
                XCTAssertEqual(defaults.string(forKey: "workspaceAppearance"), value)
                XCTAssertEqual(VaultWindow(model: model, appearanceStore: defaults).preferredAppearance, scheme)
                currentChoice = name
            }
        }
    }

    func testQuitIsAvailableWithNoOpenVaultEvenWhenBusy() throws {
        guard #available(macOS 14.4, *) else { throw XCTSkip("NSHostingMenu requires macOS 14.4") }
        let model = makeWorkspace()
        model.activity = .working
        var calls = 0
        let root = menu(VaultMenu(model: model, quit: { calls += 1 }))
        let item = try XCTUnwrap(root.item(withTitle: "退出 ZeroVault"))
        XCTAssertTrue(item.isEnabled)
        root.performActionForItem(at: root.index(of: item))
        XCTAssertEqual(calls, 1)
    }

    func testGeneralSettingsOfferSystemSupportWithoutUnlock() throws {
        let model = makeWorkspace()
        model.ready = true
        let menu = VaultWindow(model: model).hostedGeneralSettings()
        let item = try XCTUnwrap(menu.item(withTitle: L("系统环境检测…")))
        menu.performActionForItem(at: menu.index(of: item))
        XCTAssertEqual(model.servicePage, .support)
    }

    func testSystemEnvironmentReportCoversCapabilitiesHardwareAndAlgorithms() {
        let localDev = SystemEnvironmentReport.evaluate(
            appGroup: nil,
            keychainGroup: nil,
            systemAutoFillEnabled: false,
            hasUnlockedBox: true,
            enrolledAutoFillAlgorithmID: nil,
            cloudContainerID: "$(ZV_CLOUD_CONTAINER)",
            cloudConnected: false,
            cloudConfigurationInvalid: false,
            secureEnclaveAvailable: true,
            biometricsAvailable: true,
            availableEnvelopeAlgorithms: [.p256, .mlkem768],
            es256PasskeyAvailable: true,
            mldsa65PasskeyAvailable: true
        )
        let localItems = Dictionary(uniqueKeysWithValues: localDev.sections.flatMap(\.items).map { ($0.id, $0) })
        XCTAssertEqual(localItems["group"]?.supported, false)
        XCTAssertEqual(localItems["autofill"]?.supported, false)
        XCTAssertEqual(localItems["passkey-registration"]?.supported, false)
        XCTAssertTrue(localItems["passkey-registration"]?.summary.contains("不可手动新建") == true)
        XCTAssertEqual(localItems["icloud"]?.supported, false)
        XCTAssertEqual(localItems["sep"]?.supported, true)
        XCTAssertEqual(localItems["biometrics"]?.supported, true)
        XCTAssertEqual(localItems["envelope-p256"]?.supported, true)
        XCTAssertEqual(localItems["envelope-mlkem768"]?.supported, true)
        XCTAssertEqual(localItems["ssh-algorithms"]?.supported, true)
        XCTAssertEqual(localItems["passkey-algorithms"]?.supported, true)

        func configured(_ enabled: Bool?, issue: String? = nil, enrolled: String? = DeviceEnvelopeAlgorithm.mlkem768.rawValue,
                        biometrics: Bool = true) -> [String: SystemEnvironmentCheckItem] {
            let signed = SystemEnvironmentReport.evaluate(
                appGroup: "group.com.agol586.zerovault",
                keychainGroup: "TEAMID.com.agol586.zerovault",
                systemAutoFillEnabled: enabled,
                hasUnlockedBox: true,
                enrolledAutoFillAlgorithmID: enrolled,
                autoFillIssue: issue,
                cloudContainerID: "iCloud.com.agol586.zerovault",
                cloudConnected: true,
                cloudConfigurationInvalid: false,
                secureEnclaveAvailable: true,
                biometricsAvailable: biometrics,
                availableEnvelopeAlgorithms: [.p256, .mlkem768],
                es256PasskeyAvailable: true,
                mldsa65PasskeyAvailable: false
            )
            return Dictionary(uniqueKeysWithValues: signed.sections.flatMap(\.items).map { ($0.id, $0) })
        }
        let pending = configured(nil)
        let disabled = configured(false)
        XCTAssertEqual(disabled["autofill"]?.showsAutoFillSettings, true)
        XCTAssertEqual(configured(false, enrolled: nil)["autofill"]?.showsAutoFillSettings, true)
        XCTAssertEqual(disabled["passkey-registration"]?.showsAutoFillSettings, false)
        XCTAssertNotEqual(disabled["passkey-registration"]?.summary, disabled["autofill"]?.summary)
        for items in [localItems, pending, configured(true), configured(false, issue: "mock paused")] {
            XCTAssertEqual(items["autofill"]?.showsAutoFillSettings, false)
        }
        let paused = configured(true, issue: "mock paused")
        for id in ["autofill", "passkey-registration"] {
            XCTAssertEqual(paused[id]?.supported, false)
            XCTAssertEqual(paused[id]?.summary, "mock paused")
            XCTAssertNil(pending[id]?.supported)
            XCTAssertEqual(pending[id]?.summary, L("正在检查系统自动填充…"))
            XCTAssertEqual(disabled[id]?.supported, false)
        }
        XCTAssertEqual(pending["group"]?.supported, true)
        let notEnrolled = configured(true, enrolled: nil)
        let unsupported = configured(true, enrolled: "mock-unavailable")
        for id in ["autofill", "passkey-registration"] {
            XCTAssertEqual(notEnrolled[id]?.supported, false)
            XCTAssertEqual(notEnrolled[id]?.summary, L("系统设置已开启，可为当前保险箱登记系统填充。"))
            XCTAssertEqual(unsupported[id]?.supported, false)
            XCTAssertEqual(unsupported[id]?.summary, L("请在本机使用可用算法重新登记本箱系统填充。"))
        }
        let signedItems = configured(true)
        XCTAssertEqual(signedItems["group"]?.supported, true)
        XCTAssertEqual(signedItems["autofill"]?.supported, true)
        XCTAssertEqual(signedItems["passkey-registration"]?.supported, true)
        XCTAssertTrue(signedItems["autofill"]?.summary.contains("ML-KEM-768") == true)
        XCTAssertEqual(signedItems["icloud"]?.supported, true)
        XCTAssertEqual(signedItems["biometrics"]?.supported, true)
        let interrupted = configured(true, biometrics: false)
        for id in ["autofill", "passkey-registration", "biometrics"] {
            XCTAssertEqual(interrupted[id]?.supported, false)
        }
        XCTAssertEqual(signedItems["passkey-algorithms"]?.supported, true)
    }

    func testEnvironmentSheetRechecksAutoFillAfterReturningFromSettings() async {
        let model = makeWorkspace()
        let initial = expectation(description: "Initial state")
        let refreshed = expectation(description: "State after returning from settings")
        var reads = 0
        func sheet(_ phase: ScenePhase) -> some View {
            SystemEnvironmentSheet(model: model, environmentConfigured: true, enrolledAlgorithmID: nil,
                                   availableAlgorithms: [.p256], onEnrollAutoFill: { _ in }, onDisableAutoFill: {},
                                   readAutoFillEnabled: {
                                       reads += 1
                                       if reads == 1 { initial.fulfill() } else { refreshed.fulfill() }
                                       return reads > 1
                                   })
                .environment(\.scenePhase, phase)
        }
        let host = NSHostingView(rootView: sheet(.active))
        let window = NSWindow(contentViewController: NSViewController())
        window.contentView = host
        window.layoutIfNeeded()
        await fulfillment(of: [initial], timeout: 3)
        host.rootView = sheet(.inactive)
        window.layoutIfNeeded()
        await Task.yield()
        XCTAssertEqual(reads, 1)
        host.rootView = sheet(.active)
        window.layoutIfNeeded()
        await fulfillment(of: [refreshed], timeout: 3)
        XCTAssertEqual(reads, 2)
    }

    func testEntryAutoFillStatusCoversGuidanceAndEligibilityStates() {
        let sshEntry = Entry(kind: .ssh, title: "SSH", secret: "synthetic-key")
        XCTAssertNil(EntryAutoFillStatus.evaluate(entry: sshEntry, hasConflict: false, environmentConfigured: true,
                                                  enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                                  availableAlgorithms: [.p256, .mlkem768]))

        var login = Entry(kind: .login, title: "Example", username: "user@example.com", secret: "synthetic-password")
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: false,
                                         enrolledAlgorithmID: nil, availableAlgorithms: [.p256, .mlkem768]),
            .unavailableBuild
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: true, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256]),
            .conflict
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256]),
            .missingDomain
        )

        login.service = "https://Example.COM/login"
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256]),
            .missingDomain
        )

        login.service = "Example.COM"
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: nil, availableAlgorithms: [.p256, .mlkem768]),
            .boxNotEnrolled(hasSupportedAlgorithm: true)
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: nil, availableAlgorithms: []),
            .boxNotEnrolled(hasSupportedAlgorithm: false)
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.mlkem768.rawValue,
                                         availableAlgorithms: [.p256]),
            .enrolledAlgorithmUnavailable("ML-KEM-768")
        )
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: login, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.mlkem768.rawValue,
                                         availableAlgorithms: [.p256, .mlkem768]),
            .enrolled(algorithmName: "ML-KEM-768", domain: "example.com")
        )

        var passkey = Entry(kind: .passkey, title: "Passkey", username: "user@example.com", secret: "synthetic")
        passkey.service = "example.com"
        XCTAssertEqual(
            EntryAutoFillStatus.evaluate(entry: passkey, hasConflict: false, environmentConfigured: true,
                                         enrolledAlgorithmID: DeviceEnvelopeAlgorithm.p256.rawValue,
                                         availableAlgorithms: [.p256],
                                         isPasskeyAvailableOnThisDevice: false),
            .unavailablePasskey
        )
    }
}

extension MenuTests {
    func testSecretAndLoginUseMaskedEditorsForSavedValues() async throws {
        let model = try await unlockedMenuModel()
        defer { model.lock(); L10n.setOverride(nil) }

        func descendants(_ view: NSView) -> [NSView] {
            [view] + view.subviews.flatMap(descendants)
        }

        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            for kind in [Entry.Kind.secret, .login] {
                var entry = Entry(kind: kind, title: "Mock project", username: kind == .login ? "mock-user" : "",
                                  secret: kind == .login ? "mock-password" : "mock-secret\nmock-second")
                try entry.setCredentialDetails(uri: "https://mock.example/teams/development/project/portal")
                let row = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
                model.heads = [row]
                model.itemID = row.item
                model.panel = .edit(row.item, [row])
                let form = VaultForm(presentation: try XCTUnwrap(model.presentation), model: model,
                                     biometricEnrollment: .constant(nil), suggestedTag: nil, onSave: { _ in })
                let controller = NSHostingController(rootView: form.environment(\.scenePhase, .active))
                let window = NSWindow(contentViewController: controller)
                window.setContentSize(NSSize(width: 490, height: 570))
                await Task.yield()
                window.layoutIfNeeded()
                let views = descendants(controller.view)
                let inputs = views.compactMap { $0 as? NSTextField }
                XCTAssertTrue(inputs.contains { $0.stringValue == entry.title })
                XCTAssertTrue(inputs.contains { $0.stringValue == entry.uri })
                XCTAssertEqual(inputs.filter { $0 is NSSecureTextField }.count, kind == .login ? 2 : 0)
                XCTAssertFalse(inputs.contains { !($0 is NSSecureTextField) && $0.stringValue.contains(entry.secret) })
                XCTAssertFalse(views.compactMap { $0 as? NSTextView }.contains { $0.string.contains(entry.secret) })
                model.panel = nil
            }
        }
    }
}

extension MenuTests {
    func testCLIProjectCopiesOnlyNamesAndRechecksHeads() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let model = try await unlockedMenuModel(clipboard: board)
        let session = try XCTUnwrap(model.session)
        let entry = Entry(kind: .environment, title: "mock/\"dev\"", secret: "Z=mock-private\nA=mock-other")
        let revision = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
        model.heads = [revision]
        XCTAssertTrue(model.copyCLIProject(revision, session: session))
        XCTAssertEqual(board.string(forType: .string), #"vault = "Mock""# + "\n" +
                       #"set = "mock/\"dev\"""# + "\n" + #"vars = ["A","Z"]"# + "\n")
        XCTAssertTrue(model.copyCLIProject(revision, session: session, mcp: true))
        XCTAssertEqual(board.string(forType: .string), #"vault = "Mock""# + "\n[mcp.credentials]\n" +
                       #""mock/\"dev\"" = ["A","Z"]"# + "\n")
        for item in [UUID(), revision.item] {
            model.heads = [revision, Revision(id: UUID(), item: item, parents: [], value: entry)]
            board.clearContents()
            XCTAssertFalse(model.copyCLIProject(revision, session: session))
            XCTAssertNil(board.string(forType: .string))
        }
        model.heads = [revision]
        model.lock()
        XCTAssertFalse(model.copyCLIProject(revision, session: session))
        XCTAssertNil(board.string(forType: .string))
    }

    func testCLIProjectRejectsMissingVariablesAndOmitsPrivateKey() throws {
        func declaration(_ entry: Entry) throws -> String {
            let revision = Revision(id: UUID(), item: UUID(), parents: [], value: entry)
            return try VaultStore.cliProjectDeclaration(for: revision, vault: "Mock", heads: [revision])
        }
        let env = Entry(kind: .environment, title: "mock", secret: "")
        XCTAssertThrowsError(try declaration(env))
        let key = Entry(kind: .ssh, title: "mock-key", secret: try SSHIdentity.generate(.ed25519))
        XCTAssertEqual(try declaration(key), "vault = \"Mock\"\nssh_key = [\"mock-key\"]\n")
    }
}
