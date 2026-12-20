// Disposable signed fixture only. No vault, production service or real credential.
import Foundation
import Security

enum Failure: Error { case identity, delivery, cleanup, replay, output }

struct Launch {
    let process = Process()
    let input = Pipe()
    let output = Pipe()

    init(_ path: String, action: String = "run") throws {
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["-test.run=^TestSignedRunnerProbe$"]
        process.environment = ["ZV_RUNNER_PROBE": "1", "ZV_MOCK_ACTION": action]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = output
        try process.run()
    }

    func verify(_ requirement: SecRequirement) throws {
        var guest: SecCode?
        let attrs = [kSecGuestAttributePid as String: NSNumber(value: process.processIdentifier)] as CFDictionary
        guard process.isRunning,
              SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess, let guest,
              SecCodeCheckValidity(guest, [], requirement) == errSecSuccess,
              process.isRunning else { throw Failure.identity }
    }

    func finish(_ expected: Int32) throws {
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == expected else { throw Failure.delivery }
        guard output.fileHandleForReading.readDataToEndOfFile().isEmpty else { throw Failure.output }
    }
}

// A grant belongs to the child launched here. No caller-supplied PID, pipe or
// identity is ever used as a destination for approved bytes.
final class Grant {
    let launch: Launch
    let request = UUID()
    private var used = false

    init(_ path: String, action: String = "run") throws {
        launch = try Launch(path, action: action)
    }

    func deliver(_ id: UUID, requirement: SecRequirement) throws {
        guard request == id, !used else { throw Failure.replay }
        used = true
        try launch.verify(requirement)
        try launch.input.fileHandleForWriting.write(contentsOf: Data(UUID().uuidString.utf8))
    }
}

let args = CommandLine.arguments
let runner = args[1]
var compiled: SecRequirement?
guard SecRequirementCreateWithString(args[2] as CFString, [], &compiled) == errSecSuccess,
      let requirement = compiled else { throw Failure.identity }

let direct = try Launch(runner)
try direct.input.fileHandleForWriting.close()
try direct.finish(70)

let wrong = try Grant(args[3])
do {
    try wrong.deliver(wrong.request, requirement: requirement)
    throw Failure.delivery
} catch Failure.identity {}
try wrong.launch.input.fileHandleForWriting.close()
try wrong.launch.finish(70)

let valid = try Grant(runner)
try valid.deliver(valid.request, requirement: requirement)
do {
    try valid.deliver(valid.request, requirement: requirement)
    throw Failure.delivery
} catch Failure.replay {}
try valid.launch.finish(23)

let missing = try Grant(runner, action: "missing")
try missing.deliver(missing.request, requirement: requirement)
try missing.launch.finish(72)

for disconnect in [false, true] {
    let wait = try Grant(runner, action: "wait")
    try wait.deliver(wait.request, requirement: requirement)
    var pid: pid_t?
    for _ in 0..<300 {
        if let text = try? String(contentsOfFile: "child.pid", encoding: .utf8), let child = pid_t(text) {
            pid = child
            break
        }
        usleep(10_000)
    }
    guard let pid, pid > 1, kill(pid, 0) == 0 else { throw Failure.cleanup }
    try FileManager.default.removeItem(atPath: "child.pid")
    let pipe = wait.launch.input.fileHandleForWriting
    if disconnect { try pipe.close() } else { try pipe.write(contentsOf: Data([0])) }
    try wait.launch.finish(71)
    guard kill(pid, 0) == -1, errno == ESRCH else { throw Failure.cleanup }
}
print("23")
