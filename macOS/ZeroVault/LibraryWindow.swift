#if os(macOS)
import SwiftUI

struct LibraryWindow: View {
    @ObservedObject var workspace: Workspace
    @State private var columns = NavigationSplitViewVisibility.all

    var body: some View {
        Group {
            if workspace.canUseVault {
                NavigationSplitView(columnVisibility: $columns) {
                    sidebar
                } content: {
                    itemList
                } detail: {
                    if let asset = workspace.selected {
                        AssetDetail(asset: asset, workspace: workspace).id(asset.id)
                            .id(workspace.vaultID)
                    } else {
                        ContentUnavailableView("选择一个条目", systemImage: "sidebar.right")
                    }
                }
                .searchable(text: $workspace.query, isPresented: $workspace.searchPresented,
                            placement: .toolbar, prompt: "搜索「" + workspace.vault.name + "」")
            } else {
                NavigationSplitView {
                    sidebar
                } detail: {
                    VStack(spacing: 18) {
                        Image(systemName: "lock.fill")
                            .font(.system(size: 36)).foregroundStyle(.secondary).accessibilityHidden(true)
                        Text("解锁「" + workspace.vault.name + "」").font(.title.bold())
                        DemoUnlockControls(vault: workspace.vault, workspace: workspace)
                    }
                    .id(workspace.vaultID)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .navigationTitle(workspace.vault.name)
        .navigationSubtitle("ZeroVault · 本机演示")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button { workspace.present(.note(workspace.vaultID)) } label: { Label("新建笔记", systemImage: "square.and.pencil") }
                    .disabled(!workspace.canUseVault).help("新建笔记（⌘N）")
                Menu {
                    Button("备份「" + workspace.vault.name + "」…") { workspace.present(.backup(workspace.vaultID)) }.disabled(!workspace.canUseVault)
                    Button("按名称恢复备份…") { workspace.present(.restore) }
                } label: { Label("备份与恢复", systemImage: "archivebox") }.help("备份与恢复")
                Button { workspace.lock() } label: { Label("锁定保险箱", systemImage: "lock") }
                    .disabled(!workspace.canUseVault).help("锁定当前保险箱（⌘L）")
            }
        }
        .onChange(of: workspace.items.map(\.id)) { _, ids in
            if !ids.contains(where: { $0 == workspace.itemID }) { workspace.itemID = ids.first }
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
            workspace.lockForSleep()
        }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in
            workspace.lockForSleep()
        }
        .sheet(item: $workspace.sheet) { panel in
            WorkspaceSheet(panel: panel, workspace: workspace).modifier(WindowPrivacy())
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                Label(workspace.canUseVault ? "已解锁" : "已锁定", systemImage: workspace.canUseVault ? "lock.open" : "lock")
                Spacer()
                Text(workspace.feedback ?? "示例数据仅在本次运行中保留")
            }.font(.caption).foregroundStyle(.secondary).padding(.horizontal, 12).padding(.vertical, 5)
        }
        .modifier(WindowPrivacy())
    }

    private var sidebar: some View {
        List(selection: Binding<UUID?>(get: { workspace.vaultID }, set: { if let id = $0 { workspace.selectVault(id) } })) {
            Section("我的保险箱") {
                ForEach(workspace.library.vaults) { vault in
                    Label {
                        HStack {
                            Text(vault.name)
                            Spacer()
                            if vault.locked { Image(systemName: "lock.fill").accessibilityLabel("已锁定") }
                        }
                    } icon: { Image(systemName: "lock.square.stack") }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(vault.name)
                    .accessibilityValue(vault.locked ? "已锁定" : "已解锁")
                    .tag(vault.id)
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            Button { workspace.present(.create) } label: { Label("新建保险箱", systemImage: "plus.circle") }
                .buttonStyle(.borderless).frame(maxWidth: .infinity, alignment: .leading).padding()
        }
        .navigationSplitViewColumnWidth(min: 150, ideal: 190, max: 260)
    }

    private var itemList: some View {
        VStack(spacing: 0) {
            HStack {
                Text(workspace.vault.name).font(.title2.bold()).lineLimit(2)
                Spacer()
                Menu {
                    Picker("资产类型", selection: $workspace.kind) {
                        Text("全部类型").tag(nil as AssetKind?)
                        ForEach(AssetKind.allCases, id: \.self) { Text($0.rawValue).tag(Optional($0)) }
                    }
                    Divider()
                    Toggle("仅显示收藏", isOn: $workspace.favoritesOnly)
                } label: {
                    Label("筛选条目", systemImage: workspace.kind != nil || workspace.favoritesOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                }
                .menuStyle(.borderlessButton).fixedSize().labelStyle(.iconOnly).help("筛选条目")

            }.padding(.horizontal).padding(.vertical, 10)
            if workspace.items.isEmpty {
                ContentUnavailableView(workspace.vault.items.isEmpty ? "还没有条目" : "没有匹配的条目", systemImage: "tray")
            } else {
                List(workspace.items, selection: $workspace.itemID) { asset in
                    HStack(spacing: 10) {
                        AssetIcon(kind: asset.kind, size: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(asset.title).font(.headline)
                            Text(asset.subtitle).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if asset.favorite { Image(systemName: "star.fill").font(.caption).foregroundStyle(.secondary).accessibilityLabel("已收藏") }
                    }.padding(.vertical, 4).tag(asset.id)
                    .contextMenu { Button(asset.favorite ? "取消收藏" : "加入收藏") { workspace.favorite(asset.id) } }
                }.listStyle(.inset)
            }
        }
        .navigationSplitViewColumnWidth(min: 205, ideal: 265, max: 400)
    }
}

private struct WindowPrivacy: ViewModifier {
    @State private var active = NSApplication.shared.isActive

    func body(content: Content) -> some View {
        content
            .accessibilityHidden(!active)
            .overlay {
                if !active {
                    ZStack {
                        Color(nsColor: .windowBackgroundColor)
                        Label("ZeroVault", systemImage: "lock.fill").foregroundStyle(.secondary)
                    }
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in active = false }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in active = true }
    }
}

struct AssetIcon: View {
    let kind: AssetKind
    let size: CGFloat
    var color: Color {
        switch kind { case .ssh: .blue; case .login: .purple; case .hardware: .green; case .note: .orange }
    }
    var body: some View {
        Image(systemName: kind.symbol).font(.system(size: size * 0.49, weight: .medium))
            .foregroundStyle(color).frame(width: size, height: size)
            .background(color.opacity(0.13), in: RoundedRectangle(cornerRadius: size * 0.23))
            .accessibilityHidden(true)
    }
}

struct AssetDetail: View {
    let asset: Asset
    @ObservedObject var workspace: Workspace
    @State private var revealed = false

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    AssetIcon(kind: asset.kind, size: 48)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(asset.title).font(.title2.bold())
                        Text(workspace.vault.name + " / " + asset.kind.rawValue).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button { workspace.favorite(asset.id) } label: {
                        Label(asset.favorite ? "取消收藏" : "加入收藏", systemImage: asset.favorite ? "star.fill" : "star")
                    }.labelStyle(.iconOnly).help(asset.favorite ? "取消收藏" : "加入收藏")
                }.padding(.vertical, 4)
            }
            switch asset.kind {
            case .ssh:
                Section("密钥信息") {
                    LabeledContent("算法", value: "Ed25519")
                    VStack(alignment: .leading, spacing: 6) {
                        Text("密钥指纹").foregroundStyle(.secondary)
                        Text("SHA256:t4jWI7mPtUkqBIBZ6JThjoZavL8c0uDHliwsSyHSDko")
                            .font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("公钥").foregroundStyle(.secondary)
                        Text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdefdQhd48Q1VD/miRqtZjqt15ElQatUsd7qIAIZ22F studio@example.test")
                            .font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    }
                }
                Section("授权") {
                    LabeledContent("SSH Agent") {
                        Button("模拟签名请求…") { workspace.present(.sign(workspace.vaultID, asset.id)) }
                    }
                }
            case .login:
                Section("登录信息") {
                    LabeledContent("网站", value: asset.subtitle)
                    LabeledContent("用户名", value: "studio@example.test")
                    LabeledContent("密码") {
                        Text(revealed ? "Demo-Only-42!" : "•••• •••• ••••")
                            .monospaced().accessibilityLabel(revealed ? "示例密码 Demo-Only-42!" : "密码已隐藏")
                        Button { revealed.toggle() } label: { Label(revealed ? "隐藏密码" : "显示示例密码", systemImage: revealed ? "eye.slash" : "eye") }
                            .labelStyle(.iconOnly)
                    }
                }
            case .hardware:
                Section("设备档案") {
                    LabeledContent("接口", value: asset.subtitle)
                    LabeledContent("序列号", value: "DEMO-0051")
                }
            case .note: EmptyView()
            }
            Section(asset.kind == .note ? "笔记正文" : "备注") {
                Text(asset.note).textSelection(.enabled)
            }
        }.formStyle(.grouped)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in revealed = false }
    }
}

/// Shared by the lock screen and restore preview. Uses synthetic credentials only.
struct DemoUnlockControls: View {
    let vault: Vault
    @ObservedObject var workspace: Workspace
    @State private var usesPassword = false
    @State private var password = ""
    @State private var failed = false
    @FocusState private var passwordFocused: Bool

    var body: some View {
        VStack(spacing: 10) {
            if usesPassword {
                Text("此原型的演示主密码是 demo。").foregroundStyle(.secondary)
                SecureField("演示主密码", text: $password)
                    .textFieldStyle(.roundedBorder).focused($passwordFocused)
                    .onChange(of: password) { _, _ in failed = false }
                if failed {
                    Label("演示主密码有误，请重试。", systemImage: "exclamationmark.circle")
                        .foregroundStyle(.red)
                }
                Button("解锁「" + vault.name + "」") {
                    guard password == "demo" else { failed = true; passwordFocused = true; return }
                    workspace.unlockDemoVault(vault.id)
                }.keyboardShortcut(.defaultAction).disabled(password.isEmpty)
                Button("返回 Touch ID 演示") {
                    usesPassword = false
                    password = ""
                    failed = false
                }.buttonStyle(.link)
            } else {
                Button { workspace.unlockDemoVault(vault.id) } label: {
                    Label("模拟 Touch ID 解锁", systemImage: "touchid")
                }.keyboardShortcut(.defaultAction)
                Button("使用演示主密码") { usesPassword = true }.buttonStyle(.link)
            }
        }
        .frame(maxWidth: 275)
        .onChange(of: usesPassword) { _, entering in passwordFocused = entering }
    }
}

#endif
