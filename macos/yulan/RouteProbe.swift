import Darwin
import Foundation

enum RouteProbe {
  static let fixtures = ["Codex", "Gemini", "Quark", "DefaultRoute"]
  static func matchesRoute(_ index: Int, chain: [String], targets: [String]) -> Bool {
    guard targets.count == 4, targets.indices.contains(index), chain.first == targets[index] else {
      return false
    }
    // The default control may match a subscription-specific service rule.
    return index == 3 ? chain.count == 2 : chain == [targets[index], Observation.names[index]]
  }
  static func measure(_ i: Int, _ baseline: Observation, _ family: Int32) throws -> Address {
    let task = Process()
    let input = Pipe()
    let output = Pipe()
    guard let base = Bundle.main.resourceURL else { throw Problem("缺少检测组件") }
    let file = base.appendingPathComponent("probes/" + fixtures[i])
    task.executableURL = file
    task.arguments = [String(baseline.port), family == AF_INET ? "4" : "6"]
    task.standardInput = input
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    task.environment = ["PATH": "/usr/bin:/bin"]
    try task.run()
    defer { if task.isRunning { task.terminate() } }
    let first = output.fileHandleForReading.availableData
    guard
      let port = Int(
        String(decoding: first, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)),
      let active = try Observation.read("connections")["connections"] as? [Node],
      let row = active.first(where: { row in
        guard let m = row["metadata"] as? Node else { return false }
        return m["sourcePort"] as? String == String(port) && m["sourceIP"] as? String == "127.0.0.1"
          && m["processPath"] as? String == file.path
      }), let chain = row["chains"] as? [String],
      matchesRoute(i, chain: chain, targets: baseline.targets)
    else { throw Problem("未确认请求实际走线") }
    try input.fileHandleForWriting.write(contentsOf: Data("1".utf8))
    try input.fileHandleForWriting.close()
    let bytes = output.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { throw Problem("探测无响应") }
    return try Address(bytes, family: family)
  }
  static func check() throws -> [String: ExitPair] {
    let first = try Observation.sample()
    guard first.guarded, (1024...65535).contains(first.port) else { throw Problem("固定组未就绪") }
    var result = [String: ExitPair]()
    for i in fixtures.indices {
      result[groups[i]] = try ExitPair(
        v4: measure(i, first, AF_INET), v6: measure(i, first, AF_INET6))
    }
    let final = try Observation.sample()
    guard final.guarded, first.targets == final.targets, first.port == final.port else {
      throw Problem("探测期间分流改变")
    }
    return result
  }
}
