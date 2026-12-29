import CryptoKit
import Darwin
import Foundation

struct Address: Codable, Equatable {
  let ip, country, region, asn: String
  init(_ data: Data, family: Int32) throws {
    guard let d = try JSONSerialization.jsonObject(with: data) as? Node else {
      throw Problem("出口信息格式无效")
    }
    if let ok = d["success"] as? Bool, !ok {
      throw Problem("出口查询接口返回失败")
    }
    guard let ip = d["ip"] as? String, !ip.contains("\0") else {
      throw Problem("出口信息缺少地址")
    }
    // Support ipinfo.io (`country`), api.ip.sb / get.geojs.io / ipwho.is (`country_code`).
    let countryCandidates = [d["country_code"] as? String, d["country"] as? String].compactMap { $0 }
    guard let country = countryCandidates.first(where: {
      $0.range(of: "^[A-Z]{2}$", options: .regularExpression) != nil
    }) else { throw Problem("出口信息缺少国家代码") }
    let rawRegion = [d["region"] as? String, d["region_name"] as? String, d["city"] as? String]
      .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
      .first(where: { !$0.isEmpty }) ?? ""
    guard !rawRegion.isEmpty, rawRegion.count <= 96,
      !rawRegion.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    else { throw Problem("出口信息不完整") }
    func normalizeASN(_ value: Any?) -> String? {
      if let n = value as? Int, n > 0 { return "AS\(n)" }
      if let n = value as? NSNumber, n.intValue > 0, !(value is Bool) { return "AS\(n.intValue)" }
      if let s = value as? String {
        let first = s.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ").first.map(String.init) ?? ""
        if first.hasPrefix("AS"), Int(first.dropFirst(2)) != nil { return first }
        if Int(first) != nil && !first.isEmpty { return "AS\(first)" }
      }
      return nil
    }
    let conn = d["connection"] as? Node
    guard let asn = normalizeASN(d["org"]) ?? normalizeASN(d["asn"]) ?? normalizeASN(conn?["asn"]) else {
      throw Problem("出口信息缺少 ASN")
    }
    var bytes = in6_addr()
    guard inet_pton(family, ip, &bytes) == 1 else { throw Problem("地址族不匹配") }
    self.ip = ip
    self.country = country
    self.region = rawRegion
    self.asn = asn
  }
  var display: String { "\(ip) · \(country) \(region) · \(asn)" }
}
struct ExitPair: Codable, Equatable {
  let v4: Address
  let v6: Address?  // read legacy profiles without using IPv6 for routing or comparisons
  init(v4: Address, v6: Address? = nil) { self.v4 = v4; self.v6 = v6 }
  static func == (a: ExitPair, b: ExitPair) -> Bool {
    a.v4.ip == b.v4.ip && a.v4.country == b.v4.country && a.v4.asn == b.v4.asn
  }
  var display: String { v4.display }
}

struct Binding: Codable, Equatable {
  private(set) var name: String
  let identity: String
  func renumbered(_ newName: String) -> Binding {
    var copy = self
    copy.name = newName
    return copy
  }
  init(_ name: String, _ node: Node) throws {
    guard let kind = node["type"] as? String,
      [
        "http", "socks5", "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic",
        "anytls", "snell",
      ].contains(kind),
      let host = node["server"] as? String, !host.isEmpty,
      let port = Int(String(describing: node["port"] ?? "")), (1...65535).contains(port),
      node["dialer-proxy"] == nil, node["skip-cert-verify"] as? Bool != true
    else { throw Problem("仅允许独立且未关闭证书检查的节点") }
    self.name = name
    let bytes = try JSONSerialization.data(withJSONObject: node, options: [.sortedKeys])
    identity = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
  }
}
struct Profile: Codable {
  var manualRebind: [String:String]?
  var pins = [Binding?](repeating: nil, count: 4)
  var expected = [String: ExitPair]()
  var rules = [String: String]()
  var notes = [String: String]()
  var theme = "light"
  var dual: Bool?
  var localApps: [String: Bool]?
  var operatingMode: String? // "subscription" | "port"
  var primaryUpstreamPort: Int?
  var upstreamPorts: [String: Int]? // group id -> loopback port override
  var manualPorts: [ManualPort]?
  var upstreamBaseline: [String: ExitPair]?
  // 1.10.6 formal release settings (all optional for full backward compatibility).
  var autoUpdateEnabled: Bool?
  var autoUpdateMode: String?          // "notify_only" | "auto_download" | "auto_install"
  var skippedUpdateVersion: String?
  var lastUpdateCheckAt: Int?
  var lastUpdateCheckResult: String?
  var lastUpdateCheckVersion: String?
  var customCorePath: String?
  var lastMigratedVersion: String?
  var autoTakeoverOnLaunch: Bool?
  var antiHijackEnabled: Bool?
  // Keep the fourth legacy binding on disk for rollback and Clash monitoring only.
  var independent: Profile {
    var copy = self
    if copy.pins.count == 4 { copy.pins[3] = nil }
    copy.rules = rules.mapValues { $0 == groups[3] ? groups[2] : $0 }
    copy.expected.removeValue(forKey: groups[3])
    return copy
  }
  var countries: [String: String]?
  var sources: [String: String]?
  var periodicEnabled: Bool?
  var ruleSeal: String?
  var quarantine: [Int]?
  var externalBaseline: [String: ExitPair]?
  func validate(_ nodes: [String: Node]) throws -> [String] {
    guard countries?.allSatisfy({ groups.contains($0.key) && Market.valid($0.value) }) != false,
      pins.count == 4, rules.values.allSatisfy(groups.contains),
      rules.keys.allSatisfy(validProcess),
      Set(rules.keys.map { $0.lowercased() }).count == rules.count,
      expected.keys.allSatisfy(groups.contains)
    else { throw Problem("配置异常，禁止启动") }
    return try pins.enumerated().map { i, pin in
      guard let pin else { return blocked }
      guard let node = nodes[pin.name], try Binding(pin.name, node) == pin else {
        throw Problem("节点缺失或身份已变化，请重新选择并确认")
      }
      guard dual == true || !pin.name.hasPrefix("2 · ") else { throw Problem("有线路绑定通道 2，请先启用双通道") }
      if let region = countries?[groups[i]], Market.code(pin.name) != region {
        throw Problem("节点不在锁定地区")
      }
      return pin.name
    }
  }
  var extra: String {
    rules.compactMap { name, id in groups.firstIndex(of: id).map { name + "=" + String($0 + 1) } }
      .joined(separator: "\n")
  }
}
func validProcess(_ name: String) -> Bool {
  !name.isEmpty && name.count <= 200 && name == name.trimmingCharacters(in: .whitespacesAndNewlines)
    && !name.contains("/") && !name.contains("=")
    && !name.contains(where: { $0.isNewline || $0.isASCII && $0.asciiValue! < 32 })
}

// Reject missing, extra or changed observations. Never learn a new baseline here.
func matches(
  _ expected: [String: ExitPair], _ measured: [String: ExitPair], _ selected: Set<String>
) -> Bool {
  !selected.isEmpty && Set(expected.keys) == selected && expected == measured
}
// Probe groups concurrently without sharing a listener, a credential argument or a result slot.
private final class LineResult: @unchecked Sendable {
  var result: Result<ExitPair, Error>?
}
// Only retry a failed transport on the same listener. Never retry a measured
// mismatch, malformed exit or a change of route. This does not extend the relay lease.
func probe(_ plan: Plan, _ enabled: Set<String>, overrides: [Int:Plan] = [:], retryTransport:Bool=false) throws -> [String: ExitPair] {
  let indices = groups.indices.filter { enabled.contains(groups[$0]) }
  guard indices.allSatisfy(plan.ports.indices.contains) else { throw Problem("缺少线路端口") }
  let slots = indices.map { _ in LineResult() }
  DispatchQueue.concurrentPerform(iterations: indices.count) { idx in
    slots[idx].result = Result { try probeLine(overrides[indices[idx]] ?? plan, indices[idx],retryTransport) }
  }
  var results = [String: ExitPair]()
  for (j, i) in indices.enumerated() {
    guard let result = slots[j].result else { throw Problem("检测未完成") }
    results[groups[i]] = try result.get()
  }
  return results
}
func probeSingleLine(_ plan: Plan, _ i: Int, override: Plan? = nil, retryTransport: Bool = false) throws -> ExitPair {
  let effective = override ?? plan
  guard effective.ports.indices.contains(i) else { throw Problem("缺少线路端口") }
  return try probeLine(effective, i, retryTransport)
}
// Reusing an existing owned proxy after an application restart is distinct
// from creating a new takeover. Only an exact double match can reopen a line.
struct ResumeSamples {
  var verified = [String: ExitPair]()
  var unavailable = Set<Int>()
  var changed = Set<Int>()
  static func collect(_ expected: [String: ExitPair], read: @escaping (Int) throws -> ExitPair) throws -> ResumeSamples {
    let indices = (0..<3).filter { expected[groups[$0]] != nil }
    let slots = indices.map { _ in LineResult() }
    DispatchQueue.concurrentPerform(iterations: indices.count) { j in
      let i = indices[j]
      slots[j].result = Result {
        let first = try read(i)
        guard first == expected[groups[i]] else { return first }
        return try read(i)
      }
    }
    var result = ResumeSamples()
    for (j,i) in indices.enumerated() {
      guard let sample = slots[j].result else { throw Problem("复核未完成") }
      do {
        let value = try sample.get()
        if value == expected[groups[i]] { result.verified[groups[i]] = value }
        else { result.changed.insert(i) }
      } catch is UnreachableLine { result.unavailable.insert(i) }
    }
    return result
  }
}

private final class ProbeEndpointRegistry {
  static let shared = ProbeEndpointRegistry()
  // All HTTPS IPv4+Country+Region+ASN providers queried strictly through the pinned node line (zero direct fallback).
  private let defaultEndpoints = [
    "https://api.ip.sb/geoip",
    "https://get.geojs.io/v1/ip/geo.json",
    "https://ipwho.is/",
    "https://ipinfo.io/json",
  ]
  private let lock = NSLock()
  private var cooldownUntil = [String: Date]()
  private var lastFastest: String?

  func orderedEndpoints(now: Date = Date()) -> [String] {
    lock.lock()
    defer { lock.unlock() }
    var ordered = defaultEndpoints
    if let best = lastFastest, let idx = ordered.firstIndex(of: best) {
      ordered.remove(at: idx)
      ordered.insert(best, at: 0)
    }
    let healthy = ordered.filter { (cooldownUntil[$0] ?? .distantPast) <= now }
    let cooling = ordered.filter { (cooldownUntil[$0] ?? .distantPast) > now }
    return healthy + cooling
  }

  func markSucceeded(_ url: String) {
    lock.lock()
    cooldownUntil.removeValue(forKey: url)
    lastFastest = url
    lock.unlock()
  }

  func markRateLimited(_ url: String, seconds: TimeInterval = 600) {
    lock.lock()
    cooldownUntil[url] = Date().addingTimeInterval(seconds)
    if lastFastest == url { lastFastest = nil }
    lock.unlock()
  }

  func markFailed(_ url: String, seconds: TimeInterval = 180) {
    lock.lock()
    cooldownUntil[url] = Date().addingTimeInterval(seconds)
    if lastFastest == url { lastFastest = nil }
    lock.unlock()
  }
}

private final class ProbeRaceGate: @unchecked Sendable {
  private let lock = NSLock()
  private var cancelled = false
  private var processes = [Process]()

  func attachAndRun(_ p: Process) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if cancelled { return false }
    do {
      try p.run()
      processes.append(p)
      return true
    } catch {
      return false
    }
  }

  func cancelAll() {
    lock.lock()
    cancelled = true
    let snapshot = processes
    lock.unlock()
    for p in snapshot where p.isRunning {
      p.terminate()
    }
  }
}

// Completion of the first request only controls the stagger. A fast failure
// must never release the waiter for a second request that has not even started.
final class ProbePair: @unchecked Sendable {
  private let lock = NSLock()
  private var winner: Address?
  private var lastCode: Int32 = 0
  static func run(_ urls: [String], stagger: DispatchTimeInterval = .milliseconds(350),
    fetch: @escaping (String) -> (Address?, Int32),
    succeeded: @escaping (String) -> Void, failed: @escaping (String, Int32) -> Void
  ) -> (address: Address?, lastCode: Int32) {
    precondition(urls.count == 2)
    let state = ProbePair(), firstDone = DispatchSemaphore(value: 0), group = DispatchGroup()
    func launch(_ index: Int) {
      DispatchQueue.global(qos: .userInitiated).async(group: group) {
        let url = urls[index]
        let (address, code) = fetch(url)
        state.lock.lock()
        let eligible = state.winner == nil
        if eligible {
          if let address { state.winner = address }
          else if code != 0 { state.lastCode = code }
        }
        state.lock.unlock()
        if eligible {
          if address != nil { succeeded(url) }
          else if code != 0 { failed(url, code) }
        }
        if index == 0 { firstDone.signal() }
      }
    }
    launch(0)
    _ = firstDone.wait(timeout: .now() + stagger)
    state.lock.lock()
    let needBackup = state.winner == nil
    state.lock.unlock()
    if needBackup { launch(1) }
    group.wait()
    return (state.winner, state.lastCode)
  }
}

struct UnreachableLine: LocalizedError {
  let index: Int
  let code: Int32
  var errorDescription: String? { labels[index] + " 暂未取得出口信息（网络代码 \(code)）" }
}
private func probeLine(_ plan: Plan, _ i: Int, _ retryTransport: Bool) throws -> ExitPair {
  func fetchOnce(_ urlString: String, _ family: Int32, gate: ProbeRaceGate? = nil) throws -> (address: Address?, exitCode: Int32) {
    let p = Process()
    let output = Pipe()
    let input = Pipe()
    defer {
      try? output.fileHandleForReading.close()
      try? output.fileHandleForWriting.close()
      try? input.fileHandleForReading.close()
      try? input.fileHandleForWriting.close()
    }
    p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    p.environment = ["PATH": "/usr/bin:/bin"]
    // No inherited proxy settings, redirect, retry, credential argv or direct fallback.
    p.arguments = [
      "-q", "-4", "-fsS", "--connect-timeout", "3", "--max-time", "4", "--max-filesize", "16384",
      "--noproxy", "", "--proxy", "http://127.0.0.1:\(plan.ports[i])", "--config", "-", urlString,
    ]
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    if let gate {
      guard gate.attachAndRun(p) else { return (nil, 0) }
    } else {
      try p.run()
    }
    try? output.fileHandleForWriting.close()
    try? input.fileHandleForReading.close()
    try input.fileHandleForWriting.write(
      contentsOf: Data("proxy-user = \"router:\(plan.password)\"\n".utf8))
    try input.fileHandleForWriting.close()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    guard p.terminationStatus == 0 else {
      return (nil, p.terminationStatus)
    }
    guard let addr = try? Address(data, family: family) else {
      return (nil, 22)
    }
    return (addr, 0)
  }

  func recordFailure(url: String, code: Int32) {
    if code == 22 {
      // HTTP 429/403 or invalid payload from a shared exit IP -> cool down 10m.
      ProbeEndpointRegistry.shared.markRateLimited(url, seconds: 600)
    } else if code != 0 {
      ProbeEndpointRegistry.shared.markFailed(url, seconds: 180)
    }
  }

  func racePair(_ pair: [String], _ family: Int32) -> (address: Address?, lastCode: Int32) {
    guard !pair.isEmpty else { return (nil, 0) }
    if pair.count == 1 {
      let url = pair[0]
      guard let res = try? fetchOnce(url, family) else { return (nil, 7) }
      if let addr = res.address {
        ProbeEndpointRegistry.shared.markSucceeded(url)
        return (addr, 0)
      }
      recordFailure(url: url, code: res.exitCode)
      return (nil, res.exitCode)
    }
    let gate = ProbeRaceGate()
    return ProbePair.run(pair, fetch: { url in
      (try? fetchOnce(url, family, gate: gate)) ?? (nil, 7)
    }, succeeded: { url in
      ProbeEndpointRegistry.shared.markSucceeded(url)
      gate.cancelAll()
    }, failed: { url, code in recordFailure(url: url, code: code) })
  }

  func fetchAcrossProviders(_ family: Int32, attempts: Int) throws -> Address {
    let ordered = ProbeEndpointRegistry.shared.orderedEndpoints()
    var lastCode: Int32 = 0
    var idx = 0
    while idx < ordered.count {
      let end = min(idx + 2, ordered.count)
      let res = racePair(Array(ordered[idx..<end]), family)
      if let addr = res.address { return addr }
      if res.lastCode != 0 { lastCode = res.lastCode }
      idx = end
    }
    if attempts > 0 && [7, 22, 28, 35, 52, 55, 56].contains(lastCode) {
      Thread.sleep(forTimeInterval: attempts == 2 ? 1 : 3)
      return try fetchAcrossProviders(family, attempts: attempts - 1)
    }
    throw UnreachableLine(index: i, code: lastCode)
  }
  return try ExitPair(
    v4: fetchAcrossProviders(AF_INET, attempts: retryTransport ? 2 : 0))
}

func parsePeer(_ data: Data, _ ids: Set<String>) throws -> [String: ExitPair] {
  guard data.count <= 16384, !ids.isEmpty else { throw Problem("预期出口格式错误") }
  let source = try JSONDecoder().decode([String: ExitPair].self, from: data)
  guard Set(source.keys) == ids else { throw Problem("两端的已启用组必须相同") }
  for pair in source.values {
    for (value, family) in [(pair.v4, AF_INET)] {
      let raw = try JSONSerialization.data(withJSONObject: [
        "ip": value.ip, "country": value.country, "region": value.region, "org": value.asn,
      ])
      guard try Address(raw, family: family) == value else { throw Problem("出口格式错误") }
    }
  }
  return source
}
