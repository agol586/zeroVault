import SwiftUI
import VaultCore

struct VaultTagBadge: View {
    let name: String
    var body: some View {
        Text(name).font(.caption.weight(.medium)).lineLimit(1)
            .padding(.horizontal, 7).padding(.vertical, 2)
            .background(.quaternary, in: Capsule())
            .accessibilityLabel("标签，" + name)
    }
}

extension Entry.Kind {
    var symbol: String {
        switch self {
        case .note: "note.text"
        case .login: "person.crop.rectangle"
        case .ssh: "terminal"
        case .sshPublic: "doc.badge.key"
        case .environment: "curlybraces"
        case .token: "key.horizontal"
        case .seed: "list.number"
        case .hardware: "externaldrive"
        case .totp: "timer"
        case .passkey: "person.badge.key"
        }
    }

    var iconColor: Color {
        switch self {
        case .note, .seed: .orange
        case .login, .passkey: .blue
        case .ssh, .sshPublic, .environment: .indigo
        case .token, .hardware, .totp: .teal
        }
    }
}

struct VaultGlyph: View {
    let symbol: String
    var color: Color = .accentColor
    var size: CGFloat = 36
    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.46, weight: .medium))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: size * 0.26))
            .accessibilityHidden(true)
    }
}

struct VaultHeading: View {
    let title: String
    let subtitle: String
    let symbol: String
    var color: Color = .accentColor
    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VaultGlyph(symbol: symbol, color: color, size: 44)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                if !subtitle.isEmpty { Text(subtitle).font(.subheadline).foregroundStyle(.secondary) }
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

// A combination dial identifies the vault even when its contents are hidden.
struct VaultDial: View {
    var symbol = "lock.fill"
    var body: some View {
        ZStack {
            Circle().fill(Color.indigo.opacity(0.09))
            Circle().strokeBorder(Color.indigo.opacity(0.18))
            Canvas { context, size in
                let radius = size.width / 2
                for index in 0..<36 {
                    let angle = Double(index) * .pi / 18
                    let inner = radius - (index.isMultiple(of: 3) ? 7 : 3)
                    var line = Path()
                    line.move(to: CGPoint(x: radius + inner * sin(angle), y: radius - inner * cos(angle)))
                    line.addLine(to: CGPoint(x: radius + radius * sin(angle), y: radius - radius * cos(angle)))
                    context.stroke(line, with: .color(.indigo.opacity(0.55)), lineWidth: 1)
                }
            }.padding(6)
            Image(systemName: symbol).font(.system(size: 23, weight: .medium)).foregroundStyle(.indigo)
        }.frame(width: 76, height: 76).accessibilityHidden(true)
    }
}

struct VaultEntryGate<Actions: View>: View {
    let title: String
    let subtitle: String
    var symbol = "lock.fill"
    @ViewBuilder var actions: Actions

    var body: some View {
        GeometryReader { proxy in
            ScrollView {
                VStack(spacing: 22) {
                    VaultDial(symbol: symbol)
                    VStack(spacing: 6) {
                        Text(title).font(.largeTitle.weight(.semibold)).accessibilityAddTraits(.isHeader)
                        Text(subtitle).font(.body).foregroundStyle(.secondary)
                    }.multilineTextAlignment(.center)
                    VStack(spacing: 12) { actions }
                        .controlSize(.large)
                        .frame(maxWidth: 288)
                }
                .padding(24)
                .frame(maxWidth: .infinity)
                .frame(minHeight: proxy.size.height)
            }.scrollBounceBehavior(.basedOnSize)
        }
        .background {
            RadialGradient(colors: [.indigo.opacity(0.065), .clear], center: .center,
                           startRadius: 8, endRadius: 360).accessibilityHidden(true)
        }
    }
}

extension View {
    @ViewBuilder func vaultSidebarAction() -> some View {
        #if os(macOS)
        self.frame(maxWidth: .infinity, minHeight: 27, alignment: .leading)
        #else
        self.frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
        #endif
    }
}
