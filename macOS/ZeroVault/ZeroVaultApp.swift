#if os(macOS)
import AppKit
#else
import UIKit
#endif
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
        let core = try VaultStore(directory: VaultWorkspace.vaultDirectory(in: root))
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
/// Ensures only one ZeroVault instance runs per user and brings the existing instance forward on relaunch.
final class SingleInstanceGuard {
    enum Acquisition: Equatable {
        case acquired
        case existing(pid_t?)
    }

    static let activateNotification = Notification.Name((Bundle.main.bundleIdentifier ?? "ZeroVault") + ".ActivateExistingInstance")

    private var fileDescriptor: Int32 = -1
    let lockURL: URL

    static var defaultLockURL: URL {
        let base = (try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                 appropriateFor: nil, create: true))
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent("ZeroVault", isDirectory: true)
            .appendingPathComponent("instance.lock")
    }

    init(lockURL: URL = SingleInstanceGuard.defaultLockURL) {
        self.lockURL = lockURL
    }

    deinit { release() }

    func acquire(ownerPID: pid_t = getpid(), fallbackExistingPID: () -> pid_t? = { SingleInstanceGuard.runningPeerPID() }) -> Acquisition {
        guard fileDescriptor < 0 else { return .acquired }
        do {
            try FileManager.default.createDirectory(at: lockURL.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
        } catch {
            return fallbackExistingPID().map(Acquisition.existing) ?? .acquired
        }
        let fd = open(lockURL.path, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
        guard fd >= 0 else {
            return fallbackExistingPID().map(Acquisition.existing) ?? .acquired
        }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 {
            fileDescriptor = fd
            writePID(ownerPID, to: fd)
            return .acquired
        }
        let lockError = errno
        if lockError == EWOULDBLOCK || lockError == EAGAIN {
            let existingPID = readPID(from: fd)
            close(fd)
            return .existing(existingPID)
        }
        close(fd)
        return fallbackExistingPID().map(Acquisition.existing) ?? .acquired
    }

    static func runningPeerPID(bundleIdentifier: String? = Bundle.main.bundleIdentifier,
                               currentPID: pid_t = getpid()) -> pid_t? {
        guard let bundleIdentifier else { return nil }
        return NSRunningApplication.runningApplications(withBundleIdentifier: bundleIdentifier)
            .first { $0.processIdentifier != currentPID && !$0.isTerminated }?
            .processIdentifier
    }

    func release() {
        guard fileDescriptor >= 0 else { return }
        flock(fileDescriptor, LOCK_UN)
        close(fileDescriptor)
        fileDescriptor = -1
    }

    private func writePID(_ pid: pid_t, to fd: Int32) {
        ftruncate(fd, 0)
        lseek(fd, 0, SEEK_SET)
        let bytes = Array("\(pid)\n".utf8)
        _ = bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    }

    private func readPID(from fd: Int32) -> pid_t? {
        for attempt in 0..<5 {
            lseek(fd, 0, SEEK_SET)
            var buffer = [UInt8](repeating: 0, count: 32)
            let count = read(fd, &buffer, buffer.count)
            if count > 0,
               let text = String(bytes: buffer[..<count], encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               let pid = pid_t(text), pid > 0 {
                return pid
            }
            if attempt < 4 { usleep(10_000) }
        }
        return nil
    }

    @MainActor
    static func activateExisting(pid: pid_t?, bundleIdentifier: String? = Bundle.main.bundleIdentifier,
                                 currentPID: pid_t = getpid()) -> Bool {
        DistributedNotificationCenter.default().postNotificationName(
            activateNotification, object: nil, userInfo: nil, deliverImmediately: true
        )
        let target: NSRunningApplication? = {
            if let pid, pid != currentPID, let app = NSRunningApplication(processIdentifier: pid), !app.isTerminated {
                return app
            }
            guard let bundleIdentifier else { return nil }
            return NSRunningApplication.runningApplications(withBundleIdentifier: bundleIdentifier)
                .first { $0.processIdentifier != currentPID && !$0.isTerminated }
        }()
        guard let target else { return false }
        target.unhide()
        return target.activate(options: .activateAllWindows)
    }
}

@MainActor final class VaultAppDelegate: NSObject, NSApplicationDelegate {
    private let singleInstance = SingleInstanceGuard()
    private var activateObserver: NSObjectProtocol?
    private var isDuplicateInstance = false
    private var waitingForWindow = false
    var openMainWindow: (() -> Void)? {
        didSet {
            guard waitingForWindow, let openMainWindow else { return }
            waitingForWindow = false
            // Finish installing the SwiftUI scene before opening it for a cold-launch invitation.
            Task { @MainActor in openMainWindow() }
        }
    }

    func requestMainWindow() {
        if let openMainWindow { openMainWindow() }
        else { waitingForWindow = true }
    }

    func applicationWillFinishLaunching(_ notice: Notification) {
        if case .existing(let pid) = singleInstance.acquire() {
            isDuplicateInstance = true
            NSApp.setActivationPolicy(.prohibited)
            _ = SingleInstanceGuard.activateExisting(pid: pid)
            NSApp.terminate(nil)
            return
        }
        activateObserver = DistributedNotificationCenter.default().addObserver(
            forName: SingleInstanceGuard.activateNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.bringMainWindowForward() }
        }
    }

    func applicationDidFinishLaunching(_ notice: Notification) {
        guard !isDuplicateInstance else { return }
        if UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") { registerCloudNotifications() }
    }

    func applicationWillTerminate(_ notice: Notification) {
        if let activateObserver {
            DistributedNotificationCenter.default().removeObserver(activateObserver)
            self.activateObserver = nil
        }
        singleInstance.release()
    }

    func application(_ application: NSApplication, didReceiveRemoteNotification userInfo: [String: Any]) {
        Task { _ = try? await CloudPush.receive(userInfo) }
    }

    func application(_ application: NSApplication, userDidAcceptCloudKitShareWith metadata: CKShare.Metadata) {
        guard !isDuplicateInstance,
              metadata.containerIdentifier == Bundle.main.object(forInfoDictionaryKey: "ZeroVaultCloudContainer") as? String else { return }
        #if DEBUG
        if CloudVaultSync.isProbeInvitation(metadata) {
            CloudKitShareProbe.shared.receive(metadata)
            bringMainWindowForward()
            return
        }
        #endif
        guard CloudVaultSync.isVaultInvitation(metadata) else { return }
        CloudKitSharingPanel.shared.receive(metadata)
        bringMainWindowForward()
    }

    private func bringMainWindowForward() {
        NSApp.unhide(nil)
        NSApp.activate(ignoringOtherApps: true)
        requestMainWindow()
    }
}
#else
/// SwiftUI overlays sit below presented alerts and context menus. Cover the
/// entire scene synchronously before UIKit takes its app switcher snapshot.
@MainActor private final class PrivacyWindow: UIWindow {
    override var canBecomeKey: Bool { false }

    static func show(in scene: UIWindowScene) -> PrivacyWindow {
        let cover = PrivacyWindow(windowScene: scene)
        let controller = UIViewController()
        controller.view.backgroundColor = .systemBackground
        let icon = UIImageView(image: UIImage(systemName: "lock.fill"))
        icon.contentMode = .center
        icon.frame = controller.view.bounds
        icon.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        controller.view.addSubview(icon)
        cover.rootViewController = controller
        cover.windowLevel = .alert + 1
        cover.isUserInteractionEnabled = false
        cover.isHidden = false
        return cover
    }
}

@MainActor final class VaultAppDelegate: NSObject, UIApplicationDelegate {
    private var covers: [ObjectIdentifier: PrivacyWindow] = [:]

    @objc private func conceal(_ notification: Notification) {
        guard let scene = notification.object as? UIWindowScene else { return }
        let id = ObjectIdentifier(scene)
        if covers[id] == nil { covers[id] = PrivacyWindow.show(in: scene) }
    }

    @objc private func uncover(_ notification: Notification) {
        guard let scene = notification.object as? UIWindowScene else { return }
        covers.removeValue(forKey: ObjectIdentifier(scene))?.isHidden = true
    }

    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let center = NotificationCenter.default
        for name in [UIScene.willDeactivateNotification, UIScene.didEnterBackgroundNotification] {
            center.addObserver(self, selector: #selector(conceal(_:)), name: name, object: nil)
        }
        for name in [UIScene.didActivateNotification, UIScene.didDisconnectNotification] {
            center.addObserver(self, selector: #selector(uncover(_:)), name: name, object: nil)
        }
        if UserDefaults.standard.bool(forKey: "CloudNotificationsEnabled") { registerCloudNotifications() }
        return true
    }
    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any]) async -> UIBackgroundFetchResult {
        do { return try await CloudPush.receive(userInfo) ? .newData : .noData }
        catch { return .failed }
    }
}
#endif

#if !(os(macOS) && DEBUG && ZV_ACCESS_ACCEPTANCE)
@main
#endif
struct ZeroVaultApp: App {
    #if os(macOS)
    @NSApplicationDelegateAdaptor(VaultAppDelegate.self) private var appDelegate
    #else
    @UIApplicationDelegateAdaptor(VaultAppDelegate.self) private var appDelegate
    #endif
    #if os(macOS)
    @StateObject private var workspace = VaultWorkspace()
    @AppStorage(AppLanguage.storageKey) private var languageRaw = AppLanguage.system.rawValue
    @Environment(\.openWindow) private var openWindow
    #endif

    var body: some Scene {
        #if os(macOS)
        let activeLanguage = AppLanguage(rawValue: languageRaw) ?? .system
        let _ = L10n.setOverride(activeLanguage)
        let _ = { appDelegate.openMainWindow = { openWindow(id: "vault") } }()
        let appName = Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String ?? "ZeroVault"
        Window(appName, id: "vault") {
            VaultWindow(model: workspace)
                .disclosureGroupStyle(ClickableDisclosureGroupStyle())
                .frame(minWidth: 720, minHeight: 450)
        }
            .defaultSize(width: 1400, height: 806)
            .commands {
                SidebarCommands()
                VaultCommands(model: workspace)
            }
        MenuBarExtra {
            VaultMenu(model: workspace)
                .environment(\.locale, activeLanguage.locale)
                .environment(\.appLanguage, activeLanguage)
        } label: {
            Label(appName, systemImage: workspace.visibleApprovalCount == 0 ? "lock.shield" : "\(workspace.visibleApprovalCount).circle.fill")
                .accessibilityLabel(workspace.visibleApprovalCount == 0
                    ? appName
                    : appName + " · " + L("待审批（%d）", workspace.visibleApprovalCount))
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
    @ObservedObject var model: VaultWorkspace
    @Environment(\.openWindow) private var openWindow
    @FocusedValue(\.vaultActions) private var actions
    @AppStorage(AppLanguage.storageKey) private var languageRaw = AppLanguage.system.rawValue
    var body: some Commands {
        let _ = L10n.setOverride(AppLanguage(rawValue: languageRaw) ?? .system)
        CommandGroup(replacing: .appSettings) {
            Button(L("设置…")) {
                model.openService(.settings) { openWindow(id: "vault") }
            }.keyboardShortcut(",").disabled(!model.canOpenServices)
        }
        CommandGroup(replacing: .newItem) {
            Button(L("新建条目…")) { actions?.create() }
                .keyboardShortcut("n").disabled(actions?.model.canModifyEntries != true)
            Button(L("新建保险箱…")) { actions?.model.panel = .create }
                .keyboardShortcut("n", modifiers: [.command, .shift]).disabled(actions == nil)
        }
        #if DEBUG
        CommandMenu(L("开发")) {
            Button(L("在 DefaultVault 生成各类型示例条目"), action: model.generateDebugSamples)
                .disabled(actions == nil)
            Button(L("CloudKit 共享验收…")) { CloudKitShareProbe.shared.presented = true }
                .disabled(actions == nil || model.cloud == nil)
        }
        #endif
        CommandMenu(L("保险箱")) {
            Button(L("锁定全部保险箱"), action: model.lock)
                .keyboardShortcut("l", modifiers: [.command, .option]).disabled(!model.canLockAll)
            if let actions {
                let origin = actions.model.unlockSelection
                Picker(L("切换保险箱"), selection: Binding(get: { actions.model.selected?.id }, set: { id in
                    if let box = actions.model.boxes.first(where: { $0.id == id }) { actions.model.select(box) }
                })) {
                    ForEach(actions.model.boxes) { box in Text(box.name).tag(Optional(box.id)) }
                }.disabled(actions.model.boxes.isEmpty)
                Button(L("命令面板"), action: actions.command).keyboardShortcut("k").disabled(actions.model.session == nil)
                Button(L("搜索当前保险箱"), action: actions.search).keyboardShortcut("f").disabled(actions.model.heads.isEmpty)
                Button(L("锁定当前保险箱")) { if model.unlockSelection == origin { model.lockCurrent() } }.keyboardShortcut("l").disabled(actions.model.session == nil)
                Divider()
                Button(L("导出当前箱备份…")) { if model.acceptsVaultAction(origin) { model.panel = .backup } }.disabled(actions.model.session == nil)
                Button(L("从备份恢复…"), action: actions.restore)
            }
        }
    }
}
#endif
