#if os(macOS)
import AppKit
import SwiftUI
import VaultCore

/// Shows a pairing QR with its check code. Both people read the code aloud before anything is accepted.
struct SharedPairingCodeView: View {
    let payload: String
    let checkCode: String

    var body: some View {
        VStack(spacing: 12) {
            if let data = SharedPairing.qrPNG(payload), let image = NSImage(data: data) {
                Image(nsImage: image).interpolation(.none).resizable().scaledToFit().frame(width: 220, height: 220)
                    .accessibilityHidden(true)
            }
            Button(L("复制配对文本")) {
                let board = NSPasteboard.general
                board.clearContents()
                board.setString(payload, forType: .string)
            }
            DisclosureGroup(L("二维码内容")) {
                ScrollView {
                    Text(verbatim: payload).font(.caption.monospaced()).textSelection(.enabled)
                }.frame(maxHeight: 80)
            }
            Text(L("核对码")).font(.caption).foregroundStyle(.secondary)
            Text(checkCode).font(.system(.title3, design: .monospaced)).textSelection(.enabled)
                .speechSpellsOutCharacters()
            Text(L("请与对方当面或通过可信通话核对此码，一致后再继续。")).font(.footnote).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding()
    }
}

/// Accepts scanned or pasted pairing text plus the code read out by the other person.
struct SharedPairingEntryView: View {
    let title: String
    let submitTitle: String
    let onSubmit: (_ payload: String, _ code: String) throws -> Void
    @State private var payload = ""
    @State private var code = ""
    @State private var failure: String?
    @FocusState private var codeFocused: Bool

    private var canSubmit: Bool {
        !payload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline)
            TextField(L("粘贴配对文本"), text: $payload)
                .onSubmit { codeFocused = true }
            TextField(L("对方朗读的核对码"), text: $code)
                .focused($codeFocused)
                .onSubmit(submit)
            if let failure { Text(failure).foregroundStyle(.red) }
            Button(submitTitle, action: submit)
                .disabled(!canSubmit)
        }
        .textFieldStyle(.roundedBorder)
    }

    private func submit() {
        guard canSubmit else { return }
        do { try onSubmit(payload, code); failure = nil }
        catch {
            let message = L(error)
            failure = message
            AccessibilityNotification.Announcement(message).post()
        }
    }
}
#endif
