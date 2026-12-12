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
            DisclosureGroup(L("二维码内容")) {
                ScrollView {
                    Text(verbatim: payload).font(.caption.monospaced()).textSelection(.enabled)
                }.frame(maxHeight: 80)
            }
            Text(L("核对码")).font(.caption).foregroundStyle(.secondary)
            Text(checkCode).font(.system(.title3, design: .monospaced)).textSelection(.enabled)
            Text(L("请与对方当面或通过可信通话核对此码，一致后再继续。")).font(.footnote).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding()
    }
}

/// Accepts scanned or pasted pairing text plus the code read out by the other person.
struct SharedPairingEntryView: View {
    let title: String
    let onSubmit: (_ payload: String, _ code: String) throws -> Void
    @State private var payload = ""
    @State private var code = ""
    @State private var failure: String?

    var body: some View {
        Form {
            Section(title) {
                TextField(L("二维码内容"), text: $payload)
                TextField(L("对方朗读的核对码"), text: $code)
                if let failure { Text(failure).foregroundStyle(.red) }
                Button(L("核验并继续")) {
                    do { try onSubmit(payload, code); failure = nil }
                    catch { failure = L(error) }
                }
                .disabled(payload.isEmpty || code.isEmpty)
            }
        }
        .padding()
    }
}
#endif
