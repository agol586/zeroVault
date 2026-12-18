import SwiftUI
import XCTest
@testable import VaultCore
@testable import ZeroVaultWorkspace

@MainActor
final class SharedVaultViewTests: XCTestCase {
    private func revision(_ kind: Entry.Kind, title: String) -> Revision {
        Revision(id: UUID(), item: UUID(), parents: [],
                 value: Entry(kind: kind, title: title, secret: "Synthetic content"))
    }

    func testOwnerCanDistinguishAndSelectSameTitleNotesInEitherLanguage() throws {
        _ = NSApplication.shared
        defer { L10n.setOverride(.system) }
        let first = revision(.sharedNote, title: "Fixture")
        let second = revision(.sharedNote, title: "Fixture")
        let other = revision(.sharedNote, title: "Distinct")
        for language in [AppLanguage.zhHans, .en] {
            L10n.setOverride(language)
            var selected: UUID?
            let picker = SharedNotePicker(notes: [first, second, other],
                                          selection: Binding(get: { selected }, set: { selected = $0 }))
            let menu = NSHostingMenu(rootView: picker)
            let choices = try XCTUnwrap(menu.items.first?.submenu)
            XCTAssertEqual(choices.items.map(\.title), [
                language == .en ? "Select a Note" : "选择笔记",
                "Fixture · \(first.item.uuidString)", "Fixture · \(second.item.uuidString)", "Distinct"
            ])
            choices.performActionForItem(at: 2)
            XCTAssertEqual(selected, second.id)
            choices.performActionForItem(at: 0)
            XCTAssertNil(selected)
        }
    }

    func testViewerShowsOnlyNoteBodiesAmongVerifiedHeads() {
        let note = revision(.sharedNote, title: "Shared note")
        let credential = revision(.login, title: "Fixture login")
        let deleted = Revision(id: UUID(), item: UUID(), parents: [], value: nil)
        XCTAssertEqual(SharedViewerAccess.available([credential, deleted, note]).availableNotes, [note])
        XCTAssertTrue(SharedViewerAccess.available([deleted, credential]).availableNotes.isEmpty)
        XCTAssertTrue(SharedViewerAccess.available([]).availableNotes.isEmpty)
    }

    func testParticipantManagementRequiresConfirmedOwnerProgressEvenWhilePaused() {
        let owner = SharedDeviceIdentity().publicKeys
        let invite = SharedInvite(vaultID: UUID(), ownerFingerprint: Data(repeating: 7, count: 32))
        func record(role: SharedRole = .owner, hasMember: Bool = true, unavailable: Bool = false,
                    pending: Bool = false, retirement: SharedRetirement = .pending) -> SharedRegistration {
            SharedRegistration(id: invite.vaultID, location: "fixture", account: "fixture", role: role, device: owner,
                               invite: invite, members: hasMember ? [owner.deviceID] : [], progressUnavailable: unavailable,
                               pendingAction: pending ? .note : nil, retirement: retirement)
        }
        XCTAssertTrue(record().canManageParticipants)
        XCTAssertTrue(record(retirement: .active).canManageParticipants)
        XCTAssertFalse(record(unavailable: true).canManageParticipants)
        XCTAssertFalse(record(pending: true).canManageParticipants)
        XCTAssertFalse(record(hasMember: false).canManageParticipants)
        XCTAssertFalse(record(role: .viewer).canManageParticipants)
        XCTAssertFalse(record(retirement: .retired).canManageParticipants)
    }

    func testReturnInPairingTextMovesToCodeBeforeSubmitting() async throws {
        _ = NSApplication.shared
        var submissions: [(String, String)] = []
        let view = SharedPairingEntryView(title: "Fixture", submitTitle: L("核验并批准这台设备")) {
            submissions.append(($0, $1))
        }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 450, height: 240),
                              styleMask: [.titled], backing: .buffered, defer: false)
        let host = NSHostingView(rootView: view)
        window.contentView = host
        window.displayIfNeeded()
        host.layoutSubtreeIfNeeded()

        func fields(in view: NSView) -> [NSTextField] {
            if let field = view as? NSTextField, field.isEditable { return [field] }
            return view.subviews.flatMap { fields(in: $0) }
        }
        let inputs = fields(in: host)
        let payload = try XCTUnwrap(inputs.first { $0.placeholderString == L("粘贴配对文本") })
        let code = try XCTUnwrap(inputs.first { $0.placeholderString == L("对方朗读的核对码") })
        XCTAssertTrue(window.makeFirstResponder(code))
        let firstEditor = try XCTUnwrap(code.currentEditor() as? NSTextView)
        firstEditor.insertText("fixture-code", replacementRange: firstEditor.selectedRange())
        XCTAssertTrue(window.makeFirstResponder(payload))
        let editor = try XCTUnwrap(payload.currentEditor() as? NSTextView)
        editor.insertText("synthetic-payload", replacementRange: editor.selectedRange())
        editor.insertNewline(nil)
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertTrue(submissions.isEmpty)
        let codeEditor = try XCTUnwrap(code.currentEditor() as? NSTextView)
        codeEditor.insertNewline(nil)
        try await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(submissions.count, 1)
        XCTAssertEqual(submissions.first?.0, "synthetic-payload")
        XCTAssertEqual(submissions.first?.1, "fixture-code")
    }
}
