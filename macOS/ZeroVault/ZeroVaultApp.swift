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
        let core = try VaultStore(directory: root.appendingPathComponent("ZeroVault/Vaults"))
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
    @StateObject private var workspace = VaultWorkspace()
    @AppStorage(AppLanguage.storageKey) private var languageRaw = AppLanguage.system.rawValue
    #endif

    var body: some Scene {
        #if os(macOS)
        let activeLanguage = AppLanguage(rawValue: languageRaw) ?? .system
        let _ = L10n.setOverride(activeLanguage)
        Window("ZeroVault", id: "vault") {
            VaultWindow(model: workspace)
                .frame(minWidth: 720, minHeight: 450)
        }
            .defaultSize(width: 1400, height: 806)
            .commands {
                SidebarCommands()
                VaultCommands()
            }
        MenuBarExtra {
            VaultMenu(model: workspace)
                .environment(\.locale, activeLanguage.locale)
                .environment(\.appLanguage, activeLanguage)
        } label: {
            Label("ZeroVault", systemImage: workspace.sshRequests.isEmpty ? "lock.shield" : "lock.shield.fill")
                .accessibilityLabel(workspace.sshRequests.isEmpty
                    ? "ZeroVault"
                    : L("ZeroVault，%d 个待确认的 SSH 请求", workspace.sshRequests.count))
        }
        #else
        WindowGroup { VaultWindow() }
        #endif
    }
}

#if os(macOS)
struct VaultWindowActions {
    let model: VaultWorkspace
    let search: () -> Void
    let restore: () -> Void
    let create: () -> Void
    let command: () -> Void
}

private struct VaultActionsKey: FocusedValueKey { typealias Value = VaultWindowActions }
extension FocusedValues {
    var vaultActions: VaultWindowActions? {
        get { self[VaultActionsKey.self] }
        set { self[VaultActionsKey.self] = newValue }
    }
}

private struct VaultCommands: Commands {
    @FocusedValue(\.vaultActions) private var actions
    @AppStorage(AppLanguage.storageKey) private var languageRaw = AppLanguage.system.rawValue
    var body: some Commands {
        let _ = L10n.setOverride(AppLanguage(rawValue: languageRaw) ?? .system)
        CommandGroup(replacing: .newItem) {
            Button(L("新建条目…")) { actions?.create() }
                .keyboardShortcut("n").disabled(actions?.model.session == nil)
            Button(L("新建保险箱…")) { actions?.model.panel = .create }
                .keyboardShortcut("n", modifiers: [.command, .shift]).disabled(actions == nil)
        }
        CommandMenu(L("保险箱")) {
            if let actions {
                Picker(L("切换保险箱"), selection: Binding(get: { actions.model.selected?.id }, set: { id in
                    if let box = actions.model.boxes.first(where: { $0.id == id }) { actions.model.select(box) }
                })) {
                    ForEach(actions.model.boxes) { box in Text(box.name).tag(Optional(box.id)) }
                }.disabled(actions.model.boxes.isEmpty)
                Button(L("命令面板"), action: actions.command).keyboardShortcut("k").disabled(actions.model.session == nil)
                Button(L("搜索当前保险箱"), action: actions.search).keyboardShortcut("f").disabled(actions.model.heads.isEmpty)
                Button(L("锁定当前保险箱")) { actions.model.lock() }.keyboardShortcut("l").disabled(actions.model.session == nil)
                Divider()
                Button(L("导出当前箱备份…")) { actions.model.panel = .backup }.disabled(actions.model.session == nil)
                Button(L("从备份恢复…"), action: actions.restore)
            }
        }
    }
}
#endif
