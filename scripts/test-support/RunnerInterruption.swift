// Independent signed mock host exercising a bridge-launched zv _execute.
import Darwin
import Foundation
import Security

enum ProbeError: Error { case identity, setup, shutdown }

let args = CommandLine.arguments
let listener = socket(AF_UNIX, SOCK_STREAM, 0)
var address = sockaddr_un()
address.sun_family = sa_family_t(AF_UNIX)
withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: "host.sock".utf8) }
let length = socklen_t(MemoryLayout.size(ofValue: address))
guard listener >= 0, withUnsafePointer(to: &address, { p in
    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, length) }
}) == 0, listen(listener, 1) == 0 else { throw ProbeError.setup }

let bridge = Process()
bridge.executableURL = URL(fileURLWithPath: args[2])
bridge.arguments = ["-test.run=^TestRunnerInterruptionInput$"]
bridge.environment = ["ZV_INTERRUPT_PROBE": "1", "ZV_MOCK_HELPER": args[3]]
bridge.standardOutput = FileHandle.nullDevice
bridge.standardError = FileHandle.nullDevice
try bridge.run()
let fd = accept(listener, nil, nil)
guard fd >= 0 else { throw ProbeError.setup }
let channel = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
var code: SecCode?
var requirement: SecRequirement?
var pid: pid_t = 0
var size = socklen_t(MemoryLayout.size(ofValue: pid))
guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0, pid > 1 else { throw ProbeError.identity }
let attrs = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
var info = proc_bsdinfo()
let infoSize = Int32(MemoryLayout.size(ofValue: info))
guard SecRequirementCreateWithString(args[4] as CFString, [], &requirement) == errSecSuccess, let requirement,
      SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code,
      SecCodeCheckValidity(code, [], requirement) == errSecSuccess,
      proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, infoSize) == infoSize,
      info.pbi_ppid == bridge.processIdentifier else { throw ProbeError.identity }

let count = channel.readData(ofLength: 4).reduce(0) { $0 << 8 | Int($1) }
guard count > 0, count <= 262_144,
      let request = try JSONSerialization.jsonObject(with: channel.readData(ofLength: count)) as? [String: Any],
      request["op"] as? String == "execute" else { throw ProbeError.setup }
var input = request.filter { ["argv", "cwd", "execution"].contains($0.key) }
input["values"] = ["API_TOKEN": UUID().uuidString]
input["clean"] = false
input["output"] = false
let payload = try JSONSerialization.data(withJSONObject: input)
var header = UInt32(payload.count).bigEndian
try channel.write(contentsOf: withUnsafeBytes(of: &header) { Data($0) } + payload)
for _ in 0..<300 {
    if let text = try? String(contentsOfFile: "child.pid", encoding: .utf8), text.split(separator: " ").count == 2 {
        try String(pid).write(toFile: "runner.pid", atomically: true, encoding: .utf8)
        if args[1] == "host-exit" { _exit(0) }
        if args[1] == "disconnect" { try channel.close() }
        else { shutdown(fd, SHUT_RDWR) }
        bridge.waitUntilExit()
        exit(0)
    }
    usleep(10_000)
}
throw ProbeError.shutdown
