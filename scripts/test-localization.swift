import Foundation

// Exercise the packaged resources directly. The SwiftPM tests load a different bundle.
func check(_ component: URL, language: String, countdown: [String], reason: String) {
    let resources = component.appendingPathComponent(language + ".lproj")
    guard let bundle = Bundle(url: resources) else {
        print("Missing localization at \(resources.path)")
        exit(1)
    }
    func localized(_ key: String) -> String {
        bundle.localizedString(forKey: key, value: "Missing translation", table: nil)
    }
    let format = localized("审批剩余 %d 秒")
    let actual = [1, 2].map { String(format: format, locale: Locale(identifier: language), $0) }
    guard actual == countdown else {
        print("Incorrect approval countdown in \(resources.path): \(actual)")
        exit(1)
    }
    let prompt = String(format: localized("为 %@ 使用「%@」中的 %@"), locale: Locale(identifier: language),
                        "mock.example", "Mock Vault", "mock-user")
    guard prompt == reason else {
        print("Incorrect AutoFill prompt in \(resources.path): \(prompt)")
        exit(1)
    }
}

guard CommandLine.arguments.count > 1 else {
    print("Usage: swift scripts/test-localization.swift app [app ...]")
    exit(2)
}
for path in CommandLine.arguments.dropFirst() {
    let app = URL(fileURLWithPath: path, isDirectory: true)
    let mac = FileManager.default.fileExists(atPath: app.appendingPathComponent("Contents").path)
    let provider = app.appendingPathComponent(mac ? "Contents/PlugIns/ZeroVaultCredentials.appex" : "PlugIns/ZeroVaultCredentials.appex")
    for target in [app, provider] {
        let resources = mac ? target.appendingPathComponent("Contents/Resources") : target
        check(resources, language: "en", countdown: ["1 second left for approval", "2 seconds left for approval"],
              reason: #"Use mock-user from "Mock Vault" for mock.example"#)
        check(resources, language: "zh-Hans", countdown: ["审批剩余 1 秒", "审批剩余 2 秒"],
              reason: "为 mock.example 使用「Mock Vault」中的 mock-user")
    }
    print("PASS localized application and AutoFill resources (\(path))")
}
