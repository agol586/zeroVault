import SwiftUI
import XCTest
@testable import ZeroVaultWorkspace

@MainActor
final class ProviderPickerTests: XCTestCase {
    func testExtensionReportsUsableSizeBeforeAndAfterLoadingCredentials() throws {
        _ = NSApplication.shared
        let controller = CredentialProviderController()
        defer { L10n.setOverride(nil) }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 392, height: 268),
                              styleMask: .borderless, backing: .buffered, defer: false)
        let view = controller.view
        window.contentView?.addSubview(view)
        defer { view.removeFromSuperview() }
        func checkLayout(_ state: String) throws {
            view.layoutSubtreeIfNeeded()
            let preferred = controller.preferredContentSize
            let minimum = view.fittingSize
            XCTAssertGreaterThanOrEqual(minimum.width, 320, state)
            XCTAssertGreaterThanOrEqual(minimum.height, 180, state)
            XCTAssertGreaterThanOrEqual(preferred.width, minimum.width, state)
            XCTAssertGreaterThanOrEqual(preferred.height, minimum.height, state)
            XCTAssertLessThanOrEqual(preferred.width, 440, state)
            XCTAssertLessThanOrEqual(preferred.height, 400, state)
            if state == "initial" { return }
            let content = try XCTUnwrap(view.subviews.first as? NSHostingView<ProviderPicker>)
            for size in [preferred, NSSize(width: 352, height: 224)] {
                view.setFrameSize(size)
                view.layoutSubtreeIfNeeded()
                XCTAssertEqual(view.bounds.size, size, state)
                XCTAssertEqual(content.frame, view.bounds, state)
                if let directory = ProcessInfo.processInfo.environment["ZV_PICKER_SNAPSHOT_DIR"] {
                    let bitmap = try XCTUnwrap(view.bitmapImageRepForCachingDisplay(in: view.bounds))
                    view.cacheDisplay(in: view.bounds, to: bitmap)
                    let data = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
                    let file = URL(fileURLWithPath: directory).appendingPathComponent("\(state)-\(Int(size.width)).png")
                    try data.write(to: file)
                }
            }
        }
        try checkLayout("initial")
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            window.appearance = NSAppearance(named: language == .en ? .aqua : .darkAqua)
            controller.showAutoFillSetup()
            try checkLayout("setup-\(language.rawValue)")
            controller.showCredentials([])
            try checkLayout("empty-\(language.rawValue)")
            controller.showCredentials((0..<12).map { ProviderChoice(title: "mock-\($0).example · mock · Mock Vault") {} })
            try checkLayout("list-\(language.rawValue)")
            controller.perform(reason: L("为 %@ 使用「%@」中的 %@", "mock.example", "Mock Vault", "mock-user"),
                               operation: { _ in () }, completion: { _ in XCTFail("Replaced request completed") })
            try checkLayout("verify-\(language.rawValue)")
            controller.viewWillDisappear()
        }
    }

    func testEmptyCredentialsShowGuidanceOnlyUntilMatchesAppear() async throws {
        _ = NSApplication.shared
        let controller = CredentialProviderController()
        defer { L10n.setOverride(nil) }
        for language in [AppLanguage.en, .zhHans] {
            L10n.setOverride(language)
            controller.showCredentials([])
            let empty = try XCTUnwrap(controller.view.subviews.first as? NSHostingView<ProviderPicker>)
            XCTAssertTrue(try XCTUnwrap(empty.rootView.detail).contains(language == .en ? "AutoFill" : "自动填充"))
            controller.showCredentials([ProviderChoice(title: "mock login") {}])
            let list = try XCTUnwrap(controller.view.subviews.first as? NSHostingView<ProviderPicker>)
            XCTAssertNil(list.rootView.detail)
            XCTAssertEqual(list.rootView.choices.count, 1)
        }
    }

    func testClosingPickerCancelsInFlightOperation() async {
        _ = NSApplication.shared
        let controller = CredentialProviderController()
        let started = expectation(description: "mock authentication started")
        let stopped = expectation(description: "worker observed cancellation")
        let resume = DispatchSemaphore(value: 0)
        controller.perform(reason: "mock registration", operation: { _ in
            started.fulfill()
            XCTAssertEqual(resume.wait(timeout: .now() + 5), .success)
            XCTAssertTrue(Task.isCancelled)
            stopped.fulfill()
        }, completion: { _ in XCTFail("Closed picker delivered a credential") })
        await fulfillment(of: [started], timeout: 3)
        controller.viewWillDisappear()
        resume.signal()
        await fulfillment(of: [stopped], timeout: 3)
    }

    func testPasskeyRegistrationExplainsUnavailableDeviceAuthentication() throws {
        _ = NSApplication.shared
        let controller = CredentialProviderController()
        L10n.setOverride(.en)
        defer {
            controller.viewWillDisappear()
            L10n.setOverride(nil)
        }
        controller.showChoices("Choose a Mock Vault", [
            ProviderChoice(title: "Mock Vault") {
                controller.performPasskeyRegistration(reason: "Register a mock passkey", authenticationStatus: { .unavailable },
                                                      operation: { _ in XCTFail("Registration started without device authentication") },
                                                      completion: { _ in XCTFail("Registration completed without device authentication") })
            }
        ])
        let selection = try XCTUnwrap(controller.view.subviews.first as? NSHostingView<ProviderPicker>)
        selection.rootView.choices[0].action()
        let failure = try XCTUnwrap(controller.view.subviews.first as? NSHostingView<ProviderPicker>).rootView
        XCTAssertFalse(failure.authenticating)
        XCTAssertEqual(failure.title, "Couldn’t Save Passkey")
        XCTAssertTrue(try XCTUnwrap(failure.detail).contains("Mac login password"))
    }

    func testReplacingOrClosingPickerDiscardsOldActions() async throws {
        _ = NSApplication.shared
        let controller = CredentialProviderController()
        var selections: [String] = []
        func present(_ title: String) throws -> ProviderPicker {
            controller.showChoices(title, [ProviderChoice(title: title) { selections.append(title) }])
            let host = try XCTUnwrap(controller.view.subviews.first as? NSHostingView<ProviderPicker>)
            return host.rootView
        }
        let login = try present("mock login")
        let registration = try present("mock registration")
        login.choices[0].action()
        login.cancel()
        XCTAssertTrue(selections.isEmpty)
        registration.choices[0].action()
        XCTAssertEqual(selections, ["mock registration"])
        controller.viewWillDisappear()
        registration.choices[0].action()
        registration.cancel()
        XCTAssertEqual(selections, ["mock registration"])
    }
}
