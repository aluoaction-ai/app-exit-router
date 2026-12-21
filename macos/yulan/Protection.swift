import CryptoKit
import Darwin
import Foundation

struct Address: Codable, Equatable {
  let ip, country, region, asn: String
  init(_ data: Data, family: Int32) throws {
    guard let d = try JSONSerialization.jsonObject(with: data) as? Node,
      let ip = d["ip"] as? String, let country = d["country"] as? String,
      let region = d["region"] as? String, !region.isEmpty,
      let org = d["org"] as? String, let asn = org.split(separator: " ").first,
      asn.hasPrefix("AS"), Int(asn.dropFirst(2)) != nil,
      country.range(of: "^[A-Z]{2}$", options: .regularExpression) != nil, region.count <= 96,
      !region.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
      !ip.contains("\0")
    else { throw Problem("出口信息不完整") }
    var bytes = in6_addr()
    guard inet_pton(family, ip, &bytes) == 1 else { throw Problem("地址族不匹配") }
    self.ip = ip
    self.country = country
    self.region = region
    self.asn = String(asn)
  }
  var display: String { "\(ip) · \(country) \(region) · \(asn)" }
}
struct ExitPair: Codable, Equatable {
  let v4: Address
  let v6: Address?  // read legacy profiles without using IPv6 for routing or comparisons
  init(v4: Address, v6: Address? = nil) { self.v4 = v4; self.v6 = v6 }
  static func == (a: ExitPair, b: ExitPair) -> Bool { a.v4 == b.v4 }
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
private func probeLine(_ plan: Plan, _ i: Int, _ retryTransport: Bool) throws -> ExitPair {
  func fetch(_ host: String, _ family: Int32, attempts:Int) throws -> Address {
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
      "-q", "-4", "-fsS", "--max-time", "6", "--max-filesize", "16384", "--noproxy", "", "--proxy",
      "http://127.0.0.1:\(plan.ports[i])", "--config", "-", "https://" + host + "/json",
    ]
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    try p.run()
    try? output.fileHandleForWriting.close()
    try? input.fileHandleForReading.close()
    try input.fileHandleForWriting.write(
      contentsOf: Data("proxy-user = \"router:\(plan.password)\"\n".utf8))
    try input.fileHandleForWriting.close()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    guard p.terminationStatus == 0 else {
      if attempts>0 && [7,22,28,35,52,55,56].contains(p.terminationStatus) {
        Thread.sleep(forTimeInterval:attempts==2 ? 1 : 3)
        return try fetch(host,family,attempts:attempts-1)
      }
      throw Problem(
        labels[i] + " IPv4"
          + " 无法连接，已保留固定节点（网络代码 \(p.terminationStatus)）")
    }
    let addr = try Address(data, family: family)
    return addr
  }
  return try ExitPair(
    v4: fetch("ipinfo.io", AF_INET,attempts:retryTransport ? 2 : 0))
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
