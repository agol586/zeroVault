import SwiftUI

// Keep SwiftUI's opaque picker types in the module that defines the menus.
// Specializing NSHostingMenu across modules can leave View.tag unlinked in Release tests.
extension VaultWindow {
    @MainActor @inline(never)
    func hostedOperationsMenu(needsRepair: Bool = false) -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: operationsMenu(needsRepair: needsRepair, enrolled: false))
    }

    @MainActor @inline(never)
    func hostedSwitcher() -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: sidebarBoxMenu)
    }

    @MainActor @inline(never)
    func hostedGeneralSettings() -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: Group {
            let _ = L10n.setOverride(activeLanguage)
            languagePicker.pickerStyle(.menu)
            appearancePicker.pickerStyle(.menu)
            settingsActions
        })
    }

    @MainActor @inline(never)
    func hostedAppearanceMenu() -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: appearancePicker.pickerStyle(.menu))
    }

    @MainActor @inline(never)
    func hostedServiceActions() -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: serviceActions)
    }

    @MainActor @inline(never)
    func hostedSidebar() -> NSView {
        NSHostingView(rootView: desktopSidebar.frame(width: 194, height: 450))
    }
}
