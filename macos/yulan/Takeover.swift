import AppKit
import Security
import SystemConfiguration

// Only a user-confirmed handoff may write these preferences. No app/process killing.
struct VPNInventory: Equatable {
  var services = [UUID: String]()
  var active = Set<UUID>()
  var uncertain = false
  static func parse(_ text: String) -> VPNInventory {
    var result = VPNInventory()
    let pattern = #"\(([A-Za-z ]+)\)\s+([0-9a-fA-F-]{36})\s+"#
    for line in text.components(separatedBy: .newlines) {
      if line.trimmingCharacters(in: .whitespaces).isEmpty
        || line.contains("Available network connection services")
      {
        continue
      }
      guard let range = line.range(of: pattern, options: .regularExpression),
        let id = UUID(uuidString: String(line[range].split(separator: " ").last ?? ""))
      else {
        result.uncertain = true
        continue
      }
      let parts = line[range.upperBound...].components(separatedBy: "\"")
      result.services[id] = parts.count >= 3 ? String(parts[1].prefix(60)) : "系统 VPN"
      if line[range].hasPrefix("(Connected)") {
        result.active.insert(id)
      } else if !line[range].hasPrefix("(Disconnected)") {
        result.uncertain = true
      }
    }
    return result
  }
  static func read() throws -> VPNInventory {
    parse(try Resident.output("/usr/sbin/scutil", ["--nc", "list"]))
  }
  static func routes() -> Set<String> {
    Set(
      ["1.1.1.1", "200.1.1.1", "2606:4700:4700::1111"].map { ip in
        guard
          let out = try? Resident.output(
            "/sbin/route", ["-n", "get", ip.contains(":") ? "-inet6" : "-inet", ip]),
          let line = out.components(separatedBy: "\n").first(where: { $0.contains("interface:") }),
          let name = line.split(separator: " ").last
        else { return ip.contains(":") ? "no-v6" : "?" }
        return String(name)
      })
  }
  static func physical(_ routes: Set<String>) -> Bool {
    // A v4-only access network can still carry both address families inside the tunnel.
    routes.contains(where: { $0.hasPrefix("en") })
      && routes.allSatisfy { $0.hasPrefix("en") || $0 == "no-v6" }
  }
  func target(seal: String?, routes: Set<String>) throws -> PreviousVPN {
    if !uncertain, active.isEmpty, seal == nil, Self.physical(routes) { return .none }
    let routes = routes.subtracting(["no-v6"])
    guard !uncertain, active.count + (seal == nil ? 0 : 1) <= 1,
      !routes.isEmpty, routes.allSatisfy({ $0.hasPrefix("en") || $0.hasPrefix("utun") })
    else { throw Problem("VPN 状态不明确或有多个接管者，请先核查。原网络未变") }
    let tunnels = routes.filter { $0.hasPrefix("utun") }
    if let seal, !seal.isEmpty, tunnels.count == 1 && routes.count == 1 { return .verge(seal) }
    if seal == nil, let id = active.first, tunnels.count == 1, routes.count == 1 {
      return .system(id)
    }
    if seal == nil, active.isEmpty, tunnels.isEmpty { return .none }
    throw Problem("发现无法安全归属的隧道，未自动断开。请检查 VPN 客户端")
  }
}

enum PreviousVPN: Codable, Equatable {
  case none
  case verge(String)
  case system(UUID)
  func verifiedPort() throws -> Int? {
    guard case .verge(let seal) = self else { return nil }
    let view = try Observation.sample()
    guard view.tun, view.seal == seal, view.mode == "规则", view.manual.allSatisfy({$0}),
      view.rejected.isEmpty, (1024...65535).contains(view.port) else {
      throw Problem("Clash 端口或固定规则已变，停止接管")
    }
    return view.port
  }
  func connected() throws -> Bool {
    switch self {
    case .none: return true
    case .verge(let seal):
      let view = try Observation.sample()
      guard view.seal == seal, view.rejected.isEmpty else { throw Problem("Clash 规则已变化，请手动核查") }
      return view.tun
    case .system(let id):
      let view = try VPNInventory.read()
      guard view.services[id] != nil, view.active.isSubset(of: [id]), !view.uncertain else {
        throw Problem("系统 VPN 状态已变化")
      }
      return view.active.contains(id)
    }
  }
  func setConnected(_ on: Bool, addresses: [String]? = nil) throws {
    if self == .none { return }
    if try connected() != on {
      switch self {
      case .none: return
      case .verge: try Observation.enableTunnel(on, addresses: on ? addresses : nil)
      case .system(let id):
        _ = try Resident.output("/usr/sbin/scutil", ["--nc", on ? "start" : "stop", id.uuidString])
      }
    }
    for _ in 0..<12 {
      if (try? connected()) == on {
        let routes = VPNInventory.routes()
        if on, case .verge = self, let addresses, !addresses.isEmpty,
          let tun = try Observation.read("configs")["tun"] as? Node,
          (tun["inet6-address"] as? [String] ?? []).isEmpty
        {
          try Observation.enableTunnel(true, addresses: addresses)
          usleep(250_000)
          continue
        }
        if on
          ? (routes.subtracting(["no-v6"]).count == 1 && routes.contains(where: { $0.hasPrefix("utun") }))
          : VPNInventory.physical(routes)
        {
          return
        }
      }
      usleep(200_000)
    }
    throw Problem("VPN 未完成切换")
  }
}

// The login process owns this reference. Only proxy writes can use it, and macOS
// decides whether the rights are still valid on each new preferences session.
private final class ProxyAuthorization: @unchecked Sendable {
  static let shared = ProxyAuthorization()
  private let lock = NSLock()
  private var reference: AuthorizationRef?
  private var deadline = ContinuousClock.now
  private var expiry: Task<Void, Never>?

  private func clearLocked() {
    expiry?.cancel()
    expiry = nil
    if let reference { AuthorizationFree(reference, []) }
    reference = nil
  }

  private func expire() {
    lock.lock()
    defer { lock.unlock() }
    if ContinuousClock.now >= deadline { clearLocked() }
  }

  func withPreferences(_ write: (SCPreferences) throws -> Void) throws {
    guard lock.try() else { throw Problem("正在应用网络设置") }
    defer { lock.unlock() }
    if ContinuousClock.now >= deadline { clearLocked() }
    if reference == nil {
      var auth: AuthorizationRef?
      let code = AuthorizationCreate(nil, nil, [], &auth)
      guard code == errAuthorizationSuccess, let auth else {
        throw Problem("无法创建系统网络授权（" + String(code) + "）")
      }
      reference = auth
      deadline = ContinuousClock.now.advanced(by: .seconds(48 * 60 * 60))
      expiry = Task.detached { [weak self, deadline] in
        do { try await Task.sleep(until: deadline, clock: .continuous) }
        catch { return }
        self?.expire()
      }
    }
    guard let reference,
      let prefs = SCPreferencesCreateWithAuthorization(nil, "IP 出口稳定器" as CFString, nil, reference),
      SCPreferencesLock(prefs, false)
    else {
      let code = SCError()
      clearLocked()
      throw Problem("macOS 未授权网络设置或配置正被占用（" + String(code) + "）")
    }
    defer { SCPreferencesUnlock(prefs) }
    try write(prefs)
  }
}

struct ProxyReceipt: Codable {
  let prior: PreviousVPN
  let originals: [String: Data]
  var tunnelV6: [String]?
  var receiptVersion: Int?
  var ownerUID: Int?
  var bundleID: String?
  var createdAt: Int?
  var claimedPort: Int?
  var priorOwnerStatus: String?
  var priorOwnerName: String?
  var priorOwnerPID: Int32?
  var isLegacy: Bool {
    receiptVersion != 2 || prior != PreviousVPN.none
  }
  static let schemes = ["HTTP", "HTTPS", "SOCKS"]
  static let keys = schemes.flatMap { [$0 + "Enable", $0 + "Proxy", $0 + "Port"] }
  static func loadValidated(from file: URL) throws -> ProxyReceipt {
    let attrs = try fm.attributesOfItem(atPath: file.path)
    guard attrs[.type] as? FileAttributeType == .typeRegular else {
      throw Problem("恢复收据不是普通文件，已拒绝自动处理")
    }
    if let uid = attrs[.ownerAccountID] as? Int, uid != Int(getuid()) {
      throw Problem("恢复收据归属用户不符，已拒绝自动处理")
    }
    if let perms = attrs[.posixPermissions] as? Int, (perms & 0o077) != 0 {
      throw Problem("恢复收据权限过宽，已拒绝自动处理")
    }
    let data = try JSONDecoder().decode(ProxyReceipt.self, from: Data(contentsOf: file))
    guard !data.originals.isEmpty else { throw Problem("恢复收据内容为空") }
    if let bid = data.bundleID, let current = Bundle.main.bundleIdentifier, bid != current {
      throw Problem("恢复收据应用标识不符")
    }
    return data
  }
  static func owns(_ dict: Node) -> Bool {
    Observation.compatible(dict, port: previewPort)
      && schemes.allSatisfy {
        dict[$0 + "Enable"] as? Int == 1 && dict[$0 + "Proxy"] as? String == "127.0.0.1"
      }
  }
  static func available(_ dict: Node) -> Bool {
    Observation.compatible(dict, port: previewPort)
      && schemes.allSatisfy {
        dict[$0 + "Enable"] as? Int != 1 && dict[$0 + "User"] == nil && dict[$0 + "Password"] == nil
      }
  }
  static func claimable(_ old: Node, vergePort: Int?) -> Bool {
    if available(old) { return true }
    guard let port = vergePort, port != previewPort, Observation.compatible(old,port:port)
    else { return false }
    return schemes.allSatisfy { key in
      old[key+"User"] == nil && old[key+"Password"] == nil &&
      (old[key+"Enable"] as? Int != 1 || old[key+"Proxy"] as? String == "127.0.0.1")
    }
  }
  static func pointingHere(_ old: Node, vergePort: Int? = nil) throws -> Node {
    guard claimable(old,vergePort:vergePort) else { throw Problem("已有系统代理或自动配置，请先核对。不会覆盖") }
    var next = old
    for key in schemes {
      next[key + "Enable"] = 1
      next[key + "Proxy"] = "127.0.0.1"
      next[key + "Port"] = previewPort
    }
    return next
  }
  static func restoring(_ now: Node, _ old: Node, vergePort: Int? = nil) throws -> Node {
    let selected = now.filter { keys.contains($0.key) }
    if NSDictionary(dictionary: selected).isEqual(to: old) { return now }
    // Clash has already restored its tunnel. A user-disabled proxy supersedes the
    // old system proxy. Do not turn it back on or prevent recovery on other NICs.
    if vergePort != nil && available(now) { return now }
    guard owns(now), claimable(old,vergePort:vergePort) else { throw Problem("系统代理已被其他程序修改，未覆盖") }
    var next = now
    for key in keys { next[key] = old[key] }
    return next
  }
  func alreadyRestored() -> Bool {
    guard let prefs = SCPreferencesCreate(nil, "IP Exit Stabilizer" as CFString, nil),
      let set = SCNetworkSetCopyCurrent(prefs),
      let services = SCNetworkSetCopyServices(set) as? [SCNetworkService]
    else { return false }
    var count = 0
    for service in services {
      guard let id = SCNetworkServiceGetServiceID(service) as String?, let raw = originals[id]
      else { continue }
      guard let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies),
        let old = try? PropertyListSerialization.propertyList(from: raw, format: nil) as? Node
      else { return false }
      let now = SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]
    if case .verge = prior, Self.available(now) {
      count += 1
      continue
    }
    if prior == PreviousVPN.none, Self.available(now) {
      // User manually turned off system proxy while we ran: keep it off.
      count += 1
      continue
    }
      if !NSDictionary(dictionary: now.filter { Self.keys.contains($0.key) }).isEqual(to: old) {
        return false
      }
      count += 1
    }
    return count == originals.count && count > 0
  }
  static func apply(file: URL, previous: PreviousVPN?, restore: ProxyReceipt? = nil, claimedPort: Int? = nil) throws {
    try ProxyAuthorization.shared.withPreferences { prefs in
      try applyLocked(prefs, file: file, previous: previous, restore: restore, claimedPort: claimedPort)
    }
  }
  private static func applyLocked(
    _ prefs: SCPreferences, file: URL, previous: PreviousVPN?, restore: ProxyReceipt?, claimedPort: Int? = nil
  ) throws {
    guard let set = SCNetworkSetCopyCurrent(prefs),
      let services = SCNetworkSetCopyServices(set) as? [SCNetworkService]
    else { throw Problem("无法确认当前网络服务") }
    let invalid = Problem("网络服务或代理配置不匹配，未强制覆盖")
    let previousPort: Int?
    if let claimedPort {
      previousPort = claimedPort
    } else {
      previousPort = try (previous ?? restore?.prior)?.verifiedPort()
    }
    var saved = [String: Data]()
    for service in services {
      guard let id = SCNetworkServiceGetServiceID(service) as String? else { continue }
      if let restore {
        guard restore.originals[id] != nil else { continue }
      } else {
        guard SCNetworkServiceGetEnabled(service), let port = SCNetworkServiceGetInterface(service),
          let bsd = SCNetworkInterfaceGetBSDName(port) as String?, bsd.hasPrefix("en")
        else { continue }
      }
      guard let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies),
        SCNetworkProtocolGetEnabled(proto)
      else { throw invalid }
      let current = SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]
      let next: Node
      if let old = restore?.originals[id] {
        guard
          let original = try PropertyListSerialization.propertyList(from: old, format: nil) as? Node
        else { throw invalid }
        let allowPort = previousPort ?? ((original["HTTPEnable"] as? Int == 1) ? (original["HTTPPort"] as? Int) : nil)
        next = try restoring(current, original, vergePort: allowPort)
      } else {
        next = try pointingHere(current,vergePort:previousPort)
      }
      saved[id] = try PropertyListSerialization.data(
        fromPropertyList: current.filter { keys.contains($0.key) }, format: .binary, options: 0)
      if !NSDictionary(dictionary: current).isEqual(to: next) {
        guard SCNetworkProtocolSetConfiguration(proto, next as CFDictionary) else { throw invalid }
      }
    }
    guard !saved.isEmpty else { throw invalid }
    if let previous {
      let own = claimedPort.map { UpstreamDiscovery.owner(of: $0) }
      var receipt = ProxyReceipt(
        prior: previous,
        originals: saved,
        receiptVersion: 2,
        ownerUID: Int(getuid()),
        bundleID: Bundle.main.bundleIdentifier,
        createdAt: Int(Date().timeIntervalSince1970),
        claimedPort: claimedPort,
        priorOwnerStatus: own?.status,
        priorOwnerName: own?.name,
        priorOwnerPID: own?.pid)
      if case .verge = previous {
        let config = try Observation.read("configs")
        guard let tun = config["tun"] as? Node, tun["enable"] as? Bool == true else {
          throw invalid
        }
        receipt.tunnelV6 = tun["inet6-address"] as? [String]
      }
      let data = try JSONEncoder().encode(receipt)
      try data.write(to: file, options: .withoutOverwriting)
      try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    } else if saved.count != restore?.originals.count {
      throw invalid
    }
    guard SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else {
      throw Problem("系统代理应用失败")
    }
  }
}

// Journal precedes proxy commit. Restore the old tunnel before releasing the proxy.
struct Takeover {
  let receipt: URL
  var pending: Bool { fm.fileExists(atPath: receipt.path) }
  static func waitForProxy() throws {
    for _ in 0..<20 {
      if let s = SCDynamicStoreCopyProxies(nil) as? Node, ProxyReceipt.owns(s) { return }
      usleep(100_000)
    }
    throw Problem("系统代理未生效")
  }
  func install(_ previous: PreviousVPN, claimedPort: Int? = nil) throws {
    guard !pending else { throw Problem("网络已变化，请重新检查") }
    // Normal mode only writes system proxy with prior == .none (never disconnects third-party VPNs).
    guard previous == PreviousVPN.none else {
      throw Problem("已禁用自动断开第三方 VPN，请使用「上游端口模式」或「仅本地入口」")
    }
    try Self.switchOver(
      claim: {
        try ProxyReceipt.apply(file: receipt, previous: PreviousVPN.none, claimedPort: claimedPort)
        try Self.waitForProxy()
      },
      disconnect: { },
      verify: { try checkEnvironment(previewCore, verifySignature: false, owned: true) },
      rollback: { try restore() })
  }
  static func switchOver(
    claim: () throws -> Void, disconnect: () throws -> Void, verify: () throws -> Void,
    rollback: () throws -> Void
  ) throws {
    do {
      try claim()
      try disconnect()
      try verify()
    } catch {
      try rollback()
      throw error
    }
  }
  var isLegacyPending: Bool {
    guard pending, let data = try? ProxyReceipt.loadValidated(from: receipt) else { return false }
    return data.isLegacy
  }
  // Normal restore NEVER mutates third-party VPNs or enables allowThirdPartyMutation.
  // Pre-existing legacy receipts require explicit user-authorized restoreLegacyReceipt().
  func restore() throws {
    guard pending else { return }
    let data = try ProxyReceipt.loadValidated(from: receipt)
    guard !data.isLegacy else {
      throw Problem("检测到旧版接管收据，已阻止自动修改第三方 VPN；请使用明确的「历史收据迁移/恢复」入口")
    }
    if !data.alreadyRestored() {
      try ProxyReceipt.apply(file: receipt, previous: nil, restore: data, claimedPort: data.claimedPort)
    }
    for _ in 0..<20 {
      if data.alreadyRestored() {
        try fm.removeItem(at: receipt)
        return
      }
      usleep(100_000)
    }
    throw Problem("原系统代理状态未确认")
  }
  func restoreLegacyReceipt(userAuthorized: Bool) throws {
    guard userAuthorized else { throw Problem("需要用户明确授权才能处理历史收据") }
    guard pending else { return }
    let data = try ProxyReceipt.loadValidated(from: receipt)
    if case .verge = data.prior {
      let alreadyUp = (try? Observation.sample())?.tun == true
      if !alreadyUp {
        Observation.allowThirdPartyMutation = true
        defer { Observation.allowThirdPartyMutation = false }
        try data.prior.setConnected(true, addresses: data.tunnelV6)
      }
    } else if case .system = data.prior {
      try data.prior.setConnected(true, addresses: data.tunnelV6)
    }
    if !data.alreadyRestored() {
      try ProxyReceipt.apply(file: receipt, previous: nil, restore: data, claimedPort: data.claimedPort)
    }
    for _ in 0..<20 {
      if data.alreadyRestored() {
        try fm.removeItem(at: receipt)
        return
      }
      usleep(100_000)
    }
    throw Problem("历史收据恢复后系统代理状态未确认")
  }
}

extension Session {
  var takeover: Takeover { Takeover(receipt: directory.appendingPathComponent("handoff.json")) }
  func setEnabled(_ enable: Bool, localOnly: Bool = false) throws {
    if installing { throw Problem("正在应用网络设置") }
    if !enable {
      startRequested = false
      startError = nil
      audit.record(source: .uiButton, action: .release, fromState: auditState, toState: .idle)
      if plan != nil || takeover.pending { releaseNetwork(source: .uiButton) }
      return
    }
    if plan != nil || startRequested { return }
    guard !snapshot, !damaged, !takeover.pending else { throw Problem("请先恢复原网络或配置") }
    startError = nil
    startRequested = true
    startLocal = localOnly
    startDeadline = ContinuousClock.now.advanced(by: .seconds(100))
    audit.record(source: .uiButton, action: .startRequest, fromState: auditState, toState: localOnly ? .startingLocal : .startingOwned)
    log("正在启动 · 读取已保存的线路")
    resumeStart()
  }
  func resumeStart() {
    guard startRequested, !installing else { return }
    if ContinuousClock.now >= startDeadline {
      failStart("网络尚未就绪，已保留当前设置")
      return
    }
    guard !scanning, !scanningDomestic, !switching, !externalChecking, path != nil else { return }
    startRequested = false
    do {
      if isPortMode {
        let bindings = try validatedUpstreamBindings()
        guard !bindings.isEmpty else { throw Problem("请先选择一个可用的本机上游代理端口") }
        let startBaseline = (profile.upstreamBaseline ?? [:]).filter { k, _ in
          bindings.keys.contains { groups[$0] == k }
        }
        if !startLocal {
          let routes = VPNInventory.routes()
          let vpn = try VPNInventory.read()
          guard VPNInventory.physical(routes), vpn.active.isEmpty, !vpn.uncertain,
            (try? Observation.sample())?.tun != true
          else {
            throw Problem("检测到活跃 VPN 隧道；为不干扰第三方软件，请改用「仅本地入口」")
          }
          if let settings = SCDynamicStoreCopyProxies(nil) as? Node {
            let okOff = ProxyReceipt.available(settings)
            let matchPort = bindings.values.map(\.port).first { ProxyReceipt.claimable(settings, vergePort: $0) }
            guard okOff || matchPort != nil else {
              throw Problem("系统代理指向其他未绑定入口，未覆盖")
            }
            claimedSystemProxyPort = matchPort
            takeoverContext = TakeoverContext(
              claimedPort: matchPort,
              claimedOwner: matchPort.map { UpstreamDiscovery.owner(of: $0) },
              priorBaseline: startBaseline,
              capturedAt: Date())
          }
          handoff = PreviousVPN.none
        } else {
          takeoverContext = nil
        }
        try start()
        return
      }
      guard denied.isEmpty else { throw Problem("存在被阻断的线路，未改变当前网络") }
      let missing = groups.indices.prefix(3).filter { profile.pins[$0] == nil }.map { labels[$0] }
      if !startLocal && !missing.isEmpty {
        throw Problem("尚未为" + missing.joined(separator: "、") + "选择固定节点")
      }
      _ = try profile.independent.validate(nodes)
      if !startLocal {
        let routes = VPNInventory.routes()
        let vpn = try VPNInventory.read()
        guard VPNInventory.physical(routes), vpn.active.isEmpty, !vpn.uncertain,
          (try? Observation.sample())?.tun != true
        else {
          throw Problem("检测到第三方 VPN 隧道接管中；稳定器不会关闭其他 VPN，请切换至「上游端口模式」或「仅开启本地入口」")
        }
        if let settings = SCDynamicStoreCopyProxies(nil) as? Node {
          let compatiblePorts = upstreams.filter(\.usable).map(\.port)
          let matchPort = compatiblePorts.first { ProxyReceipt.claimable(settings, vergePort: $0) }
          guard ProxyReceipt.available(settings) || matchPort != nil else {
            throw Problem("已有其他系统代理或 PAC，未覆盖；可改用「仅开启本地入口」")
          }
          claimedSystemProxyPort = matchPort
          takeoverContext = TakeoverContext(
            claimedPort: matchPort,
            claimedOwner: matchPort.map { UpstreamDiscovery.owner(of: $0) },
            priorBaseline: profile.independent.expected,
            capturedAt: Date())
        }
        for pin in profile.pins.prefix(3).compactMap({ $0 }) {
          guard let host = nodes[pin.name]?["server"] as? String, !host.hasPrefix("127."),
            !["localhost", "::1", "[::1]", "0.0.0.0"].contains(host.lowercased())
          else { throw Problem("私有订阅模式需要可独立使用的远程节点；本机端口请切换至「上游端口模式」") }
        }
        handoff = PreviousVPN.none
      } else {
        takeoverContext = nil
      }
      try start()
    } catch {
      handoff = nil
      claimedSystemProxyPort = nil
      failStart((error as? Problem)?.errorDescription ?? "代理未能启动，原网络保持不变")
    }
  }
  func failStart(_ text: String) {
    startRequested = false
    startError = text
    audit.record(source: .internal, action: .startFail, fromState: auditState, toState: .idle, errorCode: .startFailed)
    log(text)
  }
  func validatedVPN(_ vpn: VPNInventory, _ routes: Set<String>) throws -> PreviousVPN {
    guard let settings = SCDynamicStoreCopyProxies(nil) as? Node,
      try VPNInventory.read() == vpn, VPNInventory.routes() == routes
    else { throw Problem("已有系统代理或网络已变化，取消接管") }
    let now = try? Observation.sample()
    let seal = now?.tun == true ? now?.seal : nil
    if seal != nil {
      guard now?.capable == true, now?.warning == nil, seal == profile.ruleSeal, armed,
        denied.isEmpty, !switching,
        !external.contains(where: { profile.externalBaseline?[$0.key] != $0.value })
      else { throw Problem("当前 Clash 路由、节点或出口与原策略不符，保留现网") }
    }
    let target = try vpn.target(seal: seal, routes: routes)
    guard ProxyReceipt.claimable(settings,vergePort:try target.verifiedPort())
    else { throw Problem("已有其他系统代理，未接管") }
    if case .system(let id) = target {
      guard let store = SCDynamicStoreCreate(nil, "IP 出口稳定器" as CFString, nil, nil),
        let route = routes.first,
        ["IPv4", "IPv6"].contains(where: { family in
          let key = "State:/Network/Service/" + id.uuidString + "/" + family
          return (SCDynamicStoreCopyValue(store, key as CFString) as? Node)?["InterfaceName"]
            as? String == route
        })
      else { throw Problem("无法确认系统 VPN 与隧道的对应关系，未断开") }
    }
    return target
  }
  func releaseNetwork(source: AuditSource = .menu) {
    guard !installing else { return }
    handoff = nil
    claimedSystemProxyPort = nil
    takeoverContext = nil
    if takeover.pending {
      if takeover.isLegacyPending {
        audit.record(source: source, action: .legacyRestorePrompt, fromState: .recovery, toState: .recovery, errorCode: .legacyReceiptHeld)
        stop("检测到旧版接管收据，已阻止自动修改第三方 VPN；请使用「历史收据恢复」", source: source, errorCode: .legacyReceiptHeld)
        return
      }
      engine.relay.suspend()
      installing = true
      defer { installing = false }
      do { try takeover.restore() } catch {
        stop("警告 · 恢复未确认，请检查原网络并点击恢复原网络", source: source, errorCode: .restoreFailed)
        return
      }
      invalidateExternal()
      observation = nil
    }
    stop("已手动停止 · 请核实当前网络", source: source, errorCode: .userStop)
  }
}
