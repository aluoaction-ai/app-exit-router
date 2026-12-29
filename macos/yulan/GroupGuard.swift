import Foundation

func systemRoutesMatch(_ device: String) -> Bool {
  for ip in ["1.1.1.1", "200.1.1.1"] {
    let matched = autoreleasepool { () -> Bool in
      let task = Process()
      let pipe = Pipe()
      defer {
        try? pipe.fileHandleForReading.close()
        try? pipe.fileHandleForWriting.close()
      }
      task.executableURL = URL(fileURLWithPath: "/sbin/route")
      task.arguments = ["-n", "get", ip.contains(":") ? "-inet6" : "-inet", ip]
      task.standardOutput = pipe
      task.standardError = FileHandle.nullDevice
      do { try task.run() } catch { return false }
      try? pipe.fileHandleForWriting.close()
      let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
      task.waitUntilExit()
      return task.terminationStatus == 0 && out.split(separator: "\n").contains(where: {
        $0.trimmingCharacters(in: .whitespaces) == "interface: " + device
      })
    }
    guard matched else { return false }
  }
  return true
}

struct Round {
  var samples = [String: ExitPair]()
  var confirmed = Set<Int>()
  var incomplete = Set<Int>()
  static func changed(_ old: Address, _ first: Address, _ second: Address?) -> Bool {
    first.ip != old.ip && second?.ip == first.ip
  }
  static func run(_ initial: Observation, _ baseline: [String: ExitPair]?) throws -> Round {
    var result = Round()
    for i in groups.indices where !initial.rejected.contains(i) {
      let id = groups[i]
      func test(_ family: Int32, _ prior: Address?) -> Address? {
        guard let sample = try? RouteProbe.measure(i, initial, family) else { return nil }
        if let prior, sample.ip != prior.ip {
          let repeatSample = try? RouteProbe.measure(i, initial, family)
          if changed(prior, sample, repeatSample) { result.confirmed.insert(i) }
        }
        return sample
      }
      let v4 = test(AF_INET, baseline?[id]?.v4)
      if let v4 {
        result.samples[id] = ExitPair(v4: v4)
      } else {
        result.incomplete.insert(i)
      }
    }
    let end = try Observation.sample()
    guard initial.guarded, end.guarded, initial.port == end.port, initial.seal == end.seal,
      initial.rejected == end.rejected
    else { throw Problem("采样期间策略已变化") }
    return result
  }
}

enum GroupGuard {
  static func eligible(_ view: Observation, _ seal: String?, _ index: Int) -> Bool {
    view.capable && view.seal == seal && groups.indices.contains(index)
  }
  static func ids(_ rows: [Node], _ index: Int) -> Set<UUID> {
    guard groups.indices.contains(index) else { return [] }
    return Set(
      rows.compactMap { r in
        guard let chain = r["chains"] as? [String], (chain.last == Observation.names[index] || (chain.last == Observation.tunName(index) && chain.contains(Observation.names[index]))),
          let id = r["id"] as? String
        else { return nil }
        return UUID(uuidString: id)
      })
  }
  static func connections(_ index: Int) throws -> Set<UUID> {
    let data = try Observation.read("connections")
    if data["connections"] is NSNull { return [] }
    guard let rows = data["connections"] as? [Node] else { throw Problem("无法核实连接") }
    return ids(rows, index)
  }
  // Re-read the pinned selector and ordered rules immediately before every change.
  // Third-party selector mutation is disabled in normal mode; only alert-only observation runs.
  static func change(_ index: Int, seal: String, block: Bool) throws {
    guard Observation.allowThirdPartyMutation else {
      throw Problem("第三方 VPN 仅允许只读监控，未修改外部策略组")
    }
    let view = try Observation.sample()
    guard eligible(view, seal, index) else { throw Problem("规则或节点改变，无法安全修改") }
    if view.rejected.contains(index) != block {
      try Observation.setGroup(index, block ? "REJECT" : view.targets[index])
    }
    let now = try Observation.sample()
    guard eligible(now, seal, index), now.rejected.contains(index) == block else {
      throw Problem("无法确认操作结果")
    }
    if block {
      let remaining = try connections(index)
      for id in remaining { try? Observation.closeConnection(id) }
      guard try connections(index).isEmpty else { throw Problem("仍有未关闭的旧连接") }
    }
  }
}

import SystemConfiguration

// macOS can change the effective proxy without changing the default IP route.
// The dynamic-store event wakes the guard even if the WebView is hidden.
final class ProxyWatch {
  private var store: SCDynamicStore?
  private var observer: NSObjectProtocol?
  private static let event = Notification.Name("RouterEffectiveProxyChanged")
  init(_ changed: @escaping () -> Void) {
    let key = SCDynamicStoreKeyCreateProxies(nil)
    guard let s = SCDynamicStoreCreate(nil, "Router proxy watch" as CFString, { _, _, _ in
      NotificationCenter.default.post(name: ProxyWatch.event, object: nil)
    }, nil),
      SCDynamicStoreSetNotificationKeys(s, [key] as CFArray, nil),
      SCDynamicStoreSetDispatchQueue(s, .main) else { return }
    store = s
    observer = NotificationCenter.default.addObserver(forName: Self.event, object: nil, queue: .main) { _ in changed() }
  }
  deinit {
    if let observer { NotificationCenter.default.removeObserver(observer) }
    if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
  }
}

enum ExitGuard {
  // Use the relay's continuous clock, never wall time. Limit retries to the
  // affected group and leave a full probe budget before its 90 s hard stop.
  static func due(remaining: Int, retryAt: ContinuousClock.Instant?, now: ContinuousClock.Instant = .now) -> Bool {
    guard remaining > 0 else { return false }
    if let retryAt { return now >= retryAt || remaining <= 12 }
    return remaining <= 65
  }

  static func changedGroups(samples: [String: ExitPair], expected: [String: ExitPair],
    countries: [String: String]) -> [String] {
    (0..<3).compactMap { i in
      let id = groups[i]
      guard let sample = samples[id] else { return nil }
      let cc = countries[id] ?? expected[id]?.v4.country
      if let cc, cc != sample.v4.country {
        return labels[i] + "（" + Market.label(cc) + " → " + Market.label(sample.v4.country) + "）"
      }
      if let reference = expected[id], reference != sample { return labels[i] + "（IPv4 或运营商变化）" }
      return nil
    }
  }

  static func foreignProxy(_ dict: Node?) -> String? {
    guard let dict else { return "无法读取系统代理" }
    if ProxyReceipt.owns(dict) { return nil }
    if dict["ProxyAutoConfigEnable"] as? Int == 1 || dict["ProxyAutoDiscoveryEnable"] as? Int == 1 {
      return "系统已启用自动代理"
    }
    for scheme in ProxyReceipt.schemes where dict[scheme + "Enable"] as? Int == 1 {
      if let port = dict[scheme + "Port"] as? Int, port != previewPort, (1...65535).contains(port) {
        return "系统代理已指向其他端口（\(port)）"
      }
      if dict[scheme + "Proxy"] as? String != "127.0.0.1" { return "系统代理地址已改变" }
    }
    return "系统代理已关闭或部分协议未受保护"
  }
}
