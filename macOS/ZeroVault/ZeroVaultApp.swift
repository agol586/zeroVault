import SwiftUI
import CloudKit
import VaultCore

@MainActor private enum CloudPush {
    static func receive(_ payload: [AnyHashable: Any]) async throws -> Bool {
        guard let notification = CKNotification(fromRemoteNotificationDictionary: payload) as? CKRecordZoneNotification,
              notification.databaseScope == .private, let zone = notification.recordZoneID,
              notification.subscriptionID == "zv-push-" + zone.zoneName,
              let container = Bundle.main.object(forInfoDictionaryKey: "ZeroVaultCloudContainer") as? String,
              notification.containerIdentifier == container else { return false }
        let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
        let core = try OfflineStore(directory: root.appendingPathComponent("ZeroVault/Offline"))
        let cloud = try CloudVaultSync(containerID: container, store: core)
        let received = try await cloud.receivePush(zoneName: zone.zoneName)
        NotificationCenter.default.post(name: .zeroVaultCloudChanged, object: zone.zoneName)
        return received
    }
}

extension Notification.Name {
    static let zeroVaultCloudChanged = Notification.Name("ZeroVault.CloudZoneChanged")
}
@MainActor func registerCloudNotifications() {
    #if os(macOS)
    NSApplication.shared.registerForRemoteNotifications()
    #else
    UIApplication.shared.registerForRemoteNotifications()
    #endif
}

#if os(macOS)
@MainActor final class VaultAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notice: Notification) {
        if UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") { registerCloudNotifications() }
    }
    func application(_ application: NSApplication, didReceiveRemoteNotification userInfo: [String: Any]) {
        Task { _ = try? await CloudPush.receive(userInfo) }
    }
}
#else
@MainActor final class VaultAppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        if UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") { registerCloudNotifications() }
        return true
    }
    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any]) async -> UIBackgroundFetchResult {
        do { return try await CloudPush.receive(userInfo) ? .newData : .noData }
        catch { return .failed }
    }
}
#endif

@main
struct ZeroVaultApp: App {
    #if os(macOS)
    @NSApplicationDelegateAdaptor(VaultAppDelegate.self) private var appDelegate
    #else
    @UIApplicationDelegateAdaptor(VaultAppDelegate.self) private var appDelegate
    #endif
    #if os(macOS)
    @StateObject private var workspace = Workspace()
    @StateObject private var offline = OfflineWorkspace()
    @FocusedValue(\.isDemo) private var isDemo

    #endif

    var body: some Scene {
        #if os(macOS)
        Window("ZeroVault", id: "offline") { OfflineWindow(model: offline).frame(minWidth: 720, minHeight: 450) }
            .defaultSize(width: 1000, height: 670)
        MenuBarExtra("ZeroVault", systemImage: "lock.shield") { VaultMenu(model: offline) }
        Window("ZeroVault 交互演示", id: "library") {
            LibraryWindow(workspace: workspace)
                .focusedSceneValue(\.isDemo, true)
                .frame(minWidth: 760, minHeight: 460)
        }
        .defaultSize(width: 1130, height: 710)
        .commands {
            SidebarCommands()
            CommandGroup(after: .newItem) {
                if isDemo == true {
                Button("新建笔记…") { workspace.present(.note(workspace.vaultID)) }
                    .keyboardShortcut("n").disabled(!workspace.canUseVault || workspace.sheet != nil)
                Button("新建保险箱…") { workspace.present(.create) }
                    .keyboardShortcut("n", modifiers: [.command, .shift]).disabled(workspace.sheet != nil)
                }
            }
            CommandMenu("交互演示") {
                if isDemo == true {
                Picker("切换保险箱", selection: Binding(get: { workspace.vaultID }, set: workspace.selectVault)) {
                    ForEach(workspace.library.vaults) { vault in
                        Text(vault.name).tag(vault.id)
                    }
                }.pickerStyle(.menu).disabled(workspace.sheet != nil)
                Button("搜索当前保险箱") { workspace.searchPresented = true }
                    .keyboardShortcut("f").disabled(!workspace.canUseVault || workspace.sheet != nil)
                Button("锁定当前保险箱") { workspace.lock() }
                    .keyboardShortcut("l").disabled(!workspace.canUseVault)
                Divider()
                Button("备份「" + workspace.vault.name + "」…") { workspace.present(.backup(workspace.vaultID)) }
                    .disabled(!workspace.canUseVault || workspace.sheet != nil)
                Button("按名称恢复备份…") { workspace.present(.restore) }.disabled(workspace.sheet != nil)
                }
            }
        }
        #else
        WindowGroup { OfflineWindow() }
        #endif
    }
}

#if os(macOS)
private struct DemoFocusKey: FocusedValueKey { typealias Value = Bool }
private extension FocusedValues {
    var isDemo: Bool? {
        get { self[DemoFocusKey.self] }
        set { self[DemoFocusKey.self] = newValue }
    }
}

enum Panel: Identifiable {
    case create, note(UUID), backup(UUID), restore, sign(UUID, UUID)
    var id: String { String(describing: self) }
}

@MainActor
final class Workspace: ObservableObject {
    @Published var library: DemoLibrary
    @Published var vaultID: UUID
    @Published var itemID: UUID?
    @Published var query = ""
    @Published var favoritesOnly = false
    @Published var kind: AssetKind?
    @Published var sheet: Panel?
    @Published var searchPresented = false
    @Published var feedback: String?

    init() {
        let library = DemoLibrary()
        self.library = library
        vaultID = library.vaults[0].id
        itemID = nil
    }

    var vaultIndex: Int { library.vaults.firstIndex { $0.id == vaultID }! }
    var vault: Vault { library.vaults[vaultIndex] }
    var canUseVault: Bool { !vault.locked }
    var items: [Asset] {
        guard canUseVault else { return [] }
        return vault.items.filter { asset in
            (!favoritesOnly || asset.favorite) && (kind == nil || kind == asset.kind) &&
            (query.isEmpty || (asset.title + " " + asset.subtitle).localizedCaseInsensitiveContains(query))
        }
    }
    var selected: Asset? { items.first { $0.id == itemID } }
    func selectVault(_ id: UUID) {
        guard id != vaultID, library.vaults.contains(where: { $0.id == id }) else { return }
        vaultID = id
        resetNavigation()
    }
    private func resetNavigation() {
        query = ""; kind = nil; favoritesOnly = false; searchPresented = false
        feedback = nil
        itemID = items.first?.id
    }
    func showItem(_ id: UUID) {
        resetNavigation()
        itemID = items.first { $0.id == id }?.id
    }
    func lockForSleep() {
        for i in library.vaults.indices { library.vaults[i].locked = true }
        sheet = nil
        resetNavigation()
    }
    func lock() {
        library.vaults[vaultIndex].locked = true
        sheet = nil
        resetNavigation()
    }
    func unlockDemoVault(_ id: UUID) {
        guard let index = library.vaults.firstIndex(where: { $0.id == id && $0.locked }) else { return }
        library.vaults[index].locked = false
        if vaultID == id { itemID = items.first?.id }
    }
    func present(_ panel: Panel) { if sheet == nil { sheet = panel } }
    func favorite(_ id: UUID) {
        guard canUseVault, let i = vault.items.firstIndex(where: { $0.id == id }) else { return }
        library.vaults[vaultIndex].items[i].favorite.toggle()
    }
}

#endif
