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
    func hostedAppearanceMenu() -> NSMenu {
        _ = NSApplication.shared
        return NSHostingMenu(rootView: appearanceMenu)
    }
}
