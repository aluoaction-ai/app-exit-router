import AppKit
import Darwin
import Security
import SystemConfiguration

// Only a user-confirmed handoff may write these preferences. No app/process killing.
struct VPNInventory: Equatable {
  var services = [UUID: String]()
  var active = Set<UUID>()
  var uncertain = false
  var tailscale = Set<UUID>()
  func blocking(_ routes: Set<String>) -> Set<UUID> {
    Self.physical(routes) ? active.subtracting(tailscale) : active
  }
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
        let provider = line[range.upperBound...].split(separator: "\"").first ?? ""
        if provider.trimmingCharacters(in: .whitespaces) == "VPN (io.tailscale.ipn.macsys)" {
          result.tailscale.insert(id)
        }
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
    routes.contains(where: { $0.hasPrefix("en") })
      && routes.allSatisfy { $0.hasPrefix("en") || $0 == "no-v6" }
  }
  func target(seal: String?, routes: Set<String>) throws -> PreviousVPN {
    if !uncertain, active.isEmpty, seal == nil, Self.physical(routes) { return PreviousVPN.none }
    let routes = routes.subtracting(["no-v6"])
    guard !uncertain, active.count + (seal == nil ? 0 : 1) <= 1,
      !routes.isEmpty, routes.allSatisfy({ $0.hasPrefix("en") || $0.hasPrefix("utun") })
    else { throw Problem("VPN 状态不明确或有多个接管者，请先核查。原网络未变") }
    let tunnels = routes.filter { $0.hasPrefix("utun") }
    if let seal, !seal.isEmpty, tunnels.count == 1 && routes.count == 1 { return .verge(seal) }
    if seal == nil, let id = active.first, tunnels.count == 1, routes.count == 1 {
      return .system(id)
    }
    if seal == nil, active.isEmpty, tunnels.isEmpty { return PreviousVPN.none }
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
    guard view.tun, view.seal == seal, view.mode == "规则", view.manual.allSatisfy({ $0 }),
      view.rejected.isEmpty, (1024...65535).contains(view.port)
    else {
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
  func setConnected(_ on: Bool, addresses: [String]? = nil, capability: Observation.LegacyRestoreCapability? = nil) throws {
    if self == PreviousVPN.none { return }
    if try connected() != on {
      switch self {
      case .none: return
      case .verge: try Observation.enableTunnel(on, addresses: on ? addresses : nil, capability: capability)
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
          try Observation.enableTunnel(true, addresses: addresses, capability: capability)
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

// Complete snapshot of one network service's proxy settings before takeover.
struct NetworkServiceSnapshot: Codable, Equatable {
  let serviceID: String
  let bsdName: String
  let httpEnabled: Bool
  let httpHost: String
  let httpPort: Int
  let httpsEnabled: Bool
  let httpsHost: String
  let httpsPort: Int
  let socksEnabled: Bool
  let socksHost: String
  let socksPort: Int
  let hasPAC: Bool
  let hasWPAD: Bool
  let rawProtocolPlist: Data

  static func capture(serviceID: String, bsdName: String, dict: Node) throws -> NetworkServiceSnapshot {
    let filtered = dict.filter { ProxyReceipt.keys.contains($0.key) || ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"].contains($0.key) }
    let plist = try PropertyListSerialization.data(fromPropertyList: filtered, format: .binary, options: 0)
    return NetworkServiceSnapshot(
      serviceID: serviceID,
      bsdName: bsdName,
      httpEnabled: dict["HTTPEnable"] as? Int == 1,
      httpHost: dict["HTTPProxy"] as? String ?? "",
      httpPort: dict["HTTPPort"] as? Int ?? 0,
      httpsEnabled: dict["HTTPSEnable"] as? Int == 1,
      httpsHost: dict["HTTPSProxy"] as? String ?? "",
      httpsPort: dict["HTTPSPort"] as? Int ?? 0,
      socksEnabled: dict["SOCKSEnable"] as? Int == 1,
      socksHost: dict["SOCKSProxy"] as? String ?? "",
      socksPort: dict["SOCKSPort"] as? Int ?? 0,
      hasPAC: dict["ProxyAutoConfigEnable"] as? Int == 1,
      hasWPAD: dict["ProxyAutoDiscoveryEnable"] as? Int == 1,
      rawProtocolPlist: plist)
  }

  var enabledEndpoints: [(scheme: String, host: String, port: Int)] {
    var out = [(String, String, Int)]()
    if httpEnabled { out.append(("http", httpHost, httpPort)) }
    if httpsEnabled { out.append(("https", httpsHost, httpsPort)) }
    if socksEnabled { out.append(("socks5", socksHost, socksPort)) }
    return out
  }

  static func == (lhs: NetworkServiceSnapshot, rhs: NetworkServiceSnapshot) -> Bool {
    guard lhs.serviceID == rhs.serviceID,
      lhs.bsdName == rhs.bsdName,
      lhs.httpEnabled == rhs.httpEnabled, lhs.httpHost == rhs.httpHost, lhs.httpPort == rhs.httpPort,
      lhs.httpsEnabled == rhs.httpsEnabled, lhs.httpsHost == rhs.httpsHost, lhs.httpsPort == rhs.httpsPort,
      lhs.socksEnabled == rhs.socksEnabled, lhs.socksHost == rhs.socksHost, lhs.socksPort == rhs.socksPort,
      lhs.hasPAC == rhs.hasPAC, lhs.hasWPAD == rhs.hasWPAD
    else { return false }
    if lhs.rawProtocolPlist == rhs.rawProtocolPlist { return true }
    guard let ld = try? PropertyListSerialization.propertyList(from: lhs.rawProtocolPlist, format: nil) as? NSDictionary,
      let rd = try? PropertyListSerialization.propertyList(from: rhs.rawProtocolPlist, format: nil) as? NSDictionary
    else { return false }
    return ld.isEqual(to: rd)
  }
}

// Never stores stabilizer target/expected IPs as "prior exit".
// measuredPriorExit is ONLY populated from a real probe through the verified prior proxy.
struct PriorNetworkSnapshot: Codable, Equatable {
  let txID: String
  let capturedAtEpoch: Int
  let kind: String  // "off" | "single_proxy" | "multi_protocol_same" | "multi_protocol_split" | "pac" | "active_vpn" | "unknown"
  let services: [NetworkServiceSnapshot]
  let claimedPort: Int?
  let claimedScheme: String?
  let claimedOwner: PortOwner?
  var measuredPriorExit: [String: ExitPair]?
  let activeTunnelDetected: Bool

  static func classify(
    services: [NetworkServiceSnapshot],
    routes: Set<String>,
    vpnActive: Bool,
    vpnUncertain: Bool,
    ownerLookup: (Int) -> PortOwner,
    txID: String = UUID().uuidString
  ) -> PriorNetworkSnapshot {
    let now = Int(Date().timeIntervalSince1970)
    if vpnUncertain || services.isEmpty {
      return PriorNetworkSnapshot(
        txID: txID, capturedAtEpoch: now, kind: "unknown", services: services,
        claimedPort: nil, claimedScheme: nil, claimedOwner: nil,
        measuredPriorExit: nil, activeTunnelDetected: vpnActive)
    }
    if vpnActive || !VPNInventory.physical(routes) {
      return PriorNetworkSnapshot(
        txID: txID, capturedAtEpoch: now, kind: "active_vpn", services: services,
        claimedPort: nil, claimedScheme: nil, claimedOwner: nil,
        measuredPriorExit: nil, activeTunnelDetected: true)
    }
    if services.contains(where: { $0.hasPAC || $0.hasWPAD }) {
      return PriorNetworkSnapshot(
        txID: txID, capturedAtEpoch: now, kind: "pac", services: services,
        claimedPort: nil, claimedScheme: nil, claimedOwner: nil,
        measuredPriorExit: nil, activeTunnelDetected: false)
    }
    let allEndpoints = services.flatMap(\.enabledEndpoints)
    if allEndpoints.isEmpty {
      return PriorNetworkSnapshot(
        txID: txID, capturedAtEpoch: now, kind: "off", services: services,
        claimedPort: nil, claimedScheme: nil, claimedOwner: nil,
        measuredPriorExit: nil, activeTunnelDetected: false)
    }
    let hosts = Set(allEndpoints.map { $0.host.lowercased() })
    let ports = Set(allEndpoints.map(\.port))
    let isLoopback = hosts.allSatisfy { ["127.0.0.1", "localhost", "::1"].contains($0) }
    if !isLoopback || ports.count > 1 {
      return PriorNetworkSnapshot(
        txID: txID, capturedAtEpoch: now, kind: "multi_protocol_split", services: services,
        claimedPort: nil, claimedScheme: nil, claimedOwner: nil,
        measuredPriorExit: nil, activeTunnelDetected: false)
    }
    let port = ports.first!
    let owner = ownerLookup(port)
    let schemes = Set(allEndpoints.map(\.scheme))
    let scheme = (schemes == ["socks5"]) ? "socks5" : "http"
    let kind = allEndpoints.count == 1 ? "single_proxy" : "multi_protocol_same"
    return PriorNetworkSnapshot(
      txID: txID, capturedAtEpoch: now, kind: kind, services: services,
      claimedPort: port, claimedScheme: scheme, claimedOwner: owner,
      measuredPriorExit: nil, activeTunnelDetected: false)
  }
}

enum RollbackPolicy {
  // Class 1: initial handoff failure (system settings may have changed before relay opened).
  // Refuse blind overwrite if user manually disabled proxy, third party hijacked proxy, or port owner changed.
  static func canRollbackInitialHandoff(
    snapshot: PriorNetworkSnapshot?,
    currentServicesMatchOwned: Bool,
    nowOwner: PortOwner?,
    isListening: Bool
  ) -> Bool {
    guard let snap = snapshot, currentServicesMatchOwned else { return false }
    if let port = snap.claimedPort {
      _ = port
      guard isListening, let oldOwner = snap.claimedOwner, let nowOwner else { return false }
      return (oldOwner.isTrustworthyForAutoRollback || oldOwner.verifiedVerge) && PortOwner.matches(old: oldOwner, now: nowOwner)
    }
    return snap.kind == "off"
  }

  // Class 2: steady-state failure AFTER handoff completed.
  // NEVER auto-rollback to OFF/direct, unknown VPN, unverified owner, or unproven exit (no 90s blind window).
  static func canRollbackSteadyState(
    snapshot: PriorNetworkSnapshot?,
    targetExit: [String: ExitPair],
    nowOwner: PortOwner?,
    isListening: Bool
  ) -> Bool {
    guard let snap = snapshot, snap.claimedPort != nil, isListening,
      let oldOwner = snap.claimedOwner, let nowOwner,
      oldOwner.isTrustworthyForAutoRollback,
      PortOwner.matches(old: oldOwner, now: nowOwner),
      let priorExit = snap.measuredPriorExit, !priorExit.isEmpty,
      !targetExit.isEmpty
    else { return false }
    return targetExit.allSatisfy { id, pair in priorExit[id] == pair }
  }
}

enum ProxyTxPhase: String, Codable, Equatable {
  case prepared = "prepared"
  case locking = "locking"
  case prechecked = "prechecked"
  case committing = "committing"
  case applied = "applied"
  case partialOrUncertain = "partial_or_uncertain"
  case restoring = "restoring"
  case recoveryHeld = "recovery_held"
}

enum RecoveryReason: Equatable {
  case initialHandoffFailure
  case steadyStateFailure
  case userManualRestore
  case legacyMigration
}

enum RecoveryDecisionEngine {
  struct Decision: Equatable {
    let allowed: Bool
    let reasonText: String
  }
  static func decide(
    reason: RecoveryReason,
    receipt: ProxyReceipt,
    currentServicesMatchOwned: Bool,
    nowOwner: PortOwner?,
    isListening: Bool,
    targetExit: [String: ExitPair] = [:]
  ) -> Decision {
    if reason == .legacyMigration {
      return Decision(allowed: true, reasonText: "用户明确授权历史收据迁移")
    }
    guard !receipt.isLegacy else {
      return Decision(allowed: false, reasonText: "检测到旧版收据，已阻止自动修改第三方 VPN")
    }
    guard currentServicesMatchOwned else {
      return Decision(allowed: false, reasonText: "当前系统代理已不再完全指向稳定器（可能已被关闭或被其他程序修改），未覆盖")
    }
    switch reason {
    case .initialHandoffFailure, .userManualRestore:
      if let snap = receipt.priorSnapshot {
        let ok = RollbackPolicy.canRollbackInitialHandoff(
          snapshot: snap,
          currentServicesMatchOwned: currentServicesMatchOwned,
          nowOwner: nowOwner,
          isListening: isListening)
        return ok
          ? Decision(allowed: true, reasonText: "前态核验通过")
          : Decision(allowed: false, reasonText: "原代理已失联、身份变化或不可核实，已保持关闭并保留恢复入口")
      }
      if receipt.claimedPort == nil {
        return Decision(allowed: true, reasonText: "无历史端口占用，允许恢复")
      }
      guard isListening, let status = receipt.priorOwnerStatus, status == "verified_user",
        let pid = receipt.priorOwnerPID, pid > 0, let nowOwner,
        nowOwner.status == "verified_user", nowOwner.pid == pid
      else {
        return Decision(allowed: false, reasonText: "原代理身份无法核实或已变更，未自动恢复")
      }
      return Decision(allowed: true, reasonText: "前态属主一致")
    case .steadyStateFailure:
      let ok = RollbackPolicy.canRollbackSteadyState(
        snapshot: receipt.priorSnapshot,
        targetExit: targetExit,
        nowOwner: nowOwner,
        isListening: isListening)
      return ok
        ? Decision(allowed: true, reasonText: "实测原出口与目标一致且属主可信")
        : Decision(allowed: false, reasonText: "稳态故障且原出口或属主无法证明安全，拒绝自动回滚")
    case .legacyMigration:
      return Decision(allowed: true, reasonText: "用户明确授权")
    }
  }
}

// Abstract system proxy store so TAKE-01..TAKE-20 run in isolation without touching macOS preferences.
protocol ProxySystemStore: AnyObject {
  func readEnabledServices() throws -> [(id: String, bsdName: String, dict: Node)]
  func readService(id: String) -> Node?
  func dynamicProxy() -> Node?
  func apply(updates: [String: Node]) throws
  func applyTransactional(
    updates: [String: Node],
    expectedBefore: [String: Node]?,
    ownerCheck: (() throws -> Void)?,
    isCancelled: (() -> Bool)?,
    onPhase: (ProxyTxPhase) throws -> Void,
    didCommit: inout Bool
  ) throws
}

extension ProxySystemStore {
  func applyTransactional(
    updates: [String: Node],
    expectedBefore: [String: Node]?,
    ownerCheck: (() throws -> Void)?,
    isCancelled: (() -> Bool)?,
    onPhase: (ProxyTxPhase) throws -> Void,
    didCommit: inout Bool
  ) throws {
    if isCancelled?() == true { throw Problem("操作已取消或超时，未提交系统代理") }
    try onPhase(.prechecked)
    if let expectedBefore {
      let enabledNow = try readEnabledServices()
      let enabledIDs = Set(enabledNow.map(\.id))
      guard enabledIDs == Set(expectedBefore.keys) else {
        throw Problem("授权期间网络服务列表已变化（含新增/停用），未覆盖")
      }
      for (id, expect) in expectedBefore {
        guard let cur = readService(id: id), NSDictionary(dictionary: cur).isEqual(to: expect) else {
          throw Problem("授权期间系统代理已被修改，已中止接管")
        }
      }
    }
    try ownerCheck?()
    if isCancelled?() == true { throw Problem("操作已取消或超时，未提交系统代理") }
    try onPhase(.committing)
    didCommit = true
    try apply(updates: updates)
    try onPhase(.applied)
  }
}

final class LiveSystemProxyStore: ProxySystemStore {
  func readEnabledServices() throws -> [(id: String, bsdName: String, dict: Node)] {
    if RuntimeEnv.isCandidate || !RuntimeEnv.allowSystemProxyWrite {
      throw Problem("候选隔离模式禁止读取真实系统网络服务")
    }
    guard let prefs = SCPreferencesCreate(nil, "IP Exit Stabilizer" as CFString, nil),
      let set = SCNetworkSetCopyCurrent(prefs),
      let services = SCNetworkSetCopyServices(set) as? [SCNetworkService]
    else { throw Problem("无法读取当前网络服务") }
    var out = [(String, String, Node)]()
    for service in services where SCNetworkServiceGetEnabled(service) {
      guard let id = SCNetworkServiceGetServiceID(service) as String?,
        let iface = SCNetworkServiceGetInterface(service),
        let bsd = SCNetworkInterfaceGetBSDName(iface) as String?, bsd.hasPrefix("en"),
        let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies),
        SCNetworkProtocolGetEnabled(proto)
      else { continue }
      out.append((id, bsd, SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]))
    }
    return out
  }

  func readService(id: String) -> Node? {
    if RuntimeEnv.isCandidate || !RuntimeEnv.allowSystemProxyWrite { return nil }
    guard let prefs = SCPreferencesCreate(nil, "IP Exit Stabilizer" as CFString, nil),
      let set = SCNetworkSetCopyCurrent(prefs),
      let services = SCNetworkSetCopyServices(set) as? [SCNetworkService]
    else { return nil }
    for service in services where (SCNetworkServiceGetServiceID(service) as String?) == id {
      guard let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else { return nil }
      return SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]
    }
    return nil
  }

  func dynamicProxy() -> Node? {
    if RuntimeEnv.isCandidate || !RuntimeEnv.allowSystemProxyWrite { return nil }
    return SCDynamicStoreCopyProxies(nil) as? Node
  }

  func apply(updates: [String: Node]) throws {
    var committed = false
    try applyTransactional(updates: updates, expectedBefore: nil, ownerCheck: nil, isCancelled: nil, onPhase: { _ in }, didCommit: &committed)
  }

  func applyTransactional(
    updates: [String: Node],
    expectedBefore: [String: Node]?,
    ownerCheck: (() throws -> Void)?,
    isCancelled: (() -> Bool)?,
    onPhase: (ProxyTxPhase) throws -> Void,
    didCommit: inout Bool
  ) throws {
    if RuntimeEnv.isCandidate || !RuntimeEnv.allowSystemProxyWrite {
      throw Problem("候选隔离模式禁止修改真实系统代理")
    }
    var localCommit = false
    defer { didCommit = localCommit }
    try ProxyAuthorization.shared.withPreferences(isCancelled: isCancelled) { prefs in
      if isCancelled?() == true { throw Problem("操作已取消或超时，未提交系统代理") }
      try onPhase(.locking)
      guard let set = SCNetworkSetCopyCurrent(prefs),
        let services = SCNetworkSetCopyServices(set) as? [SCNetworkService]
      else { throw Problem("无法确认当前网络服务") }
      // Re-verify FULL enabled service set & proxy config AFTER acquiring SCPreferencesLock (P0-02).
      if let expectedBefore {
        var currentEnabledIDs = Set<String>()
        for service in services where SCNetworkServiceGetEnabled(service) {
          guard let id = SCNetworkServiceGetServiceID(service) as String?,
            let iface = SCNetworkServiceGetInterface(service),
            let bsd = SCNetworkInterfaceGetBSDName(iface) as String?, bsd.hasPrefix("en"),
            let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies),
            SCNetworkProtocolGetEnabled(proto)
          else { continue }
          currentEnabledIDs.insert(id)
          if let expect = expectedBefore[id] {
            let current = SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]
            guard NSDictionary(dictionary: current).isEqual(to: expect) else {
              throw Problem("授权期间系统代理已被其他程序或用户修改，未覆盖")
            }
          }
        }
        guard currentEnabledIDs == Set(expectedBefore.keys) else {
          throw Problem("授权期间网络服务集合已变化（含新增/移除），未覆盖")
        }
      }
      // Re-verify prior proxy owner INSIDE transaction lock before Commit!
      try ownerCheck?()
      if isCancelled?() == true { throw Problem("操作已取消或超时，未提交系统代理") }
      try onPhase(.prechecked)
      var applied = 0
      for service in services {
        guard let id = SCNetworkServiceGetServiceID(service) as String?, let next = updates[id] else { continue }
        guard let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies),
          SCNetworkProtocolGetEnabled(proto)
        else { throw Problem("网络服务代理协议不可用") }
        let current = SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]
        if !NSDictionary(dictionary: current).isEqual(to: next) {
          guard SCNetworkProtocolSetConfiguration(proto, next as CFDictionary) else {
            throw Problem("写入系统代理配置失败")
          }
        }
        applied += 1
      }
      guard applied == updates.count else {
        throw Problem("系统代理服务数量不匹配，未提交")
      }
      try onPhase(.committing)
      // B06: Final cancellation check IMMEDIATELY before committing persistent preferences.
      if isCancelled?() == true { throw Problem("提交前操作已取消或超时，未提交系统代理") }
      guard SCPreferencesCommitChanges(prefs) else {
        throw Problem("系统代理提交失败（未提交持久配置）")
      }
      // Once Commit succeeds, persistent preferences MAY already be mutated even if Apply fails!
      // B06: Never swallow post-commit uncertain-phase errors.
      localCommit = true
      var uncertainErr: Error?
      do {
        try onPhase(.partialOrUncertain)
      } catch {
        uncertainErr = error
      }
      guard SCPreferencesApplyChanges(prefs) else {
        if let uncertainErr {
          throw Problem("系统代理已提交但应用失败，且状态落盘异常（\(uncertainErr.localizedDescription)），已保留现场")
        }
        throw Problem("系统代理已提交但应用失败，已保留恢复收据")
      }
      try onPhase(.applied)
      if let uncertainErr {
        throw Problem("系统代理已应用但提交后收据中间态记录异常（\(uncertainErr.localizedDescription)），已保留恢复收据")
      }
    }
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

  func withPreferences(isCancelled: (() -> Bool)? = nil, _ write: (SCPreferences) throws -> Void) throws {
    if isCancelled?() == true { throw Problem("操作已取消或超时，未请求系统授权") }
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
    if isCancelled?() == true { throw Problem("等待授权期间操作已取消或超时，未提交修改") }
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
  var txID: String?
  var ownerUID: Int?
  var bundleID: String?
  var createdAt: Int?
  var claimedPort: Int?
  var priorOwnerStatus: String?
  var priorOwnerName: String?
  var priorOwnerPID: Int32?
  var priorSnapshot: PriorNetworkSnapshot?
  var txPhase: ProxyTxPhase?
  var committed: Bool?

  var isLegacy: Bool {
    receiptVersion != 2 || prior != PreviousVPN.none || txID == nil || priorSnapshot == nil
  }

  static let schemes = ["HTTP", "HTTPS", "SOCKS"]
  static let keys = schemes.flatMap { [$0 + "Enable", $0 + "Proxy", $0 + "Port"] }

  // Safe file-descriptor read: prevents symlink following, TOCTOU swap, wrong UID, loose mode, oversized files.
  static func loadValidated(from file: URL) throws -> ProxyReceipt {
    let fd = open(file.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else {
      throw Problem("恢复收据无法安全打开或为符号链接，已拒绝自动处理")
    }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0 else { throw Problem("无法校验恢复收据属性") }
    guard (st.st_mode & S_IFMT) == S_IFREG, st.st_nlink == 1 else {
      throw Problem("恢复收据不是安全的普通文件（或存在硬链接），已拒绝自动处理")
    }
    guard st.st_uid == getuid() else {
      throw Problem("恢复收据归属用户不符，已拒绝自动处理")
    }
    guard (st.st_mode & 0o077) == 0 else {
      throw Problem("恢复收据权限过宽，已拒绝自动处理")
    }
    guard st.st_size > 0 && st.st_size <= 262_144 else {
      throw Problem("恢复收据体积异常，已拒绝自动处理")
    }
    var raw = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while raw.count <= 262_144 {
      let n = read(fd, &buf, buf.count)
      if n < 0 { throw Problem("读取恢复收据失败") }
      if n == 0 { break }
      raw.append(contentsOf: buf.prefix(n))
    }
    let data = try JSONDecoder().decode(ProxyReceipt.self, from: raw)
    guard !data.originals.isEmpty else { throw Problem("恢复收据内容为空") }
    if let bid = data.bundleID, let current = Bundle.main.bundleIdentifier, bid != current {
      throw Problem("恢复收据应用标识不符")
    }
    return data
  }

  static func writeExclusively(_ receipt: ProxyReceipt, to file: URL) throws {
    let data = try JSONEncoder().encode(receipt)
    let dir = file.deletingLastPathComponent()
    try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = open(file.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Problem("恢复收据已存在或无法安全创建") }
    defer { close(fd) }
    var ok = true
    data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { ok = false; return }
      var offset = 0
      while offset < raw.count {
        let n = write(fd, base.advanced(by: offset), raw.count - offset)
        if n <= 0 { ok = false; break }
        offset += n
      }
    }
    if ok { ok = (fchmod(fd, 0o600) == 0 && fsync(fd) == 0) }
    guard ok else {
      try? fm.removeItem(at: file)
      throw Problem("写入恢复收据失败")
    }
  }

  static func updatePhase(at file: URL, matchingTxID txID: String?, phase: ProxyTxPhase, committed: Bool) throws {
    var cur = try loadValidated(from: file)
    if let txID, cur.txID != txID {
      throw Problem("恢复收据事务标识不符，已拒绝覆盖他人收据")
    }
    cur.txPhase = phase
    cur.committed = committed
    let data = try JSONEncoder().encode(cur)
    let dir = file.deletingLastPathComponent()
    let tmp = dir.appendingPathComponent(".handoff.\(UUID().uuidString).tmp")
    defer { try? fm.removeItem(at: tmp) }
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Problem("无法创建恢复收据临时文件") }
    var ok = true
    data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { ok = false; return }
      var off = 0
      while off < raw.count {
        let n = write(fd, base.advanced(by: off), raw.count - off)
        if n <= 0 { ok = false; break }
        off += n
      }
    }
    if ok { ok = (fchmod(fd, 0o600) == 0 && fsync(fd) == 0) }
    close(fd)
    guard ok, rename(tmp.path, file.path) == 0 else {
      throw Problem("恢复收据状态更新落盘失败")
    }
    let dfd = open(dir.path, O_RDONLY | O_DIRECTORY)
    guard dfd >= 0 else { throw Problem("恢复收据目录无法同步") }
    let dirOK = (fsync(dfd) == 0)
    close(dfd)
    guard dirOK else { throw Problem("恢复收据目录同步失败") }
  }

  // B06: Race-free receipt removal — verifies inode identity, UID, mode, nlink, bundleID, and txID via dirfd before unlinkat.
  static func removeVerified(
    at file: URL,
    expectedTxID: String?,
    expectedBundleID: String? = Bundle.main.bundleIdentifier
  ) throws {
    let dirURL = file.deletingLastPathComponent()
    let rawDir = dirURL.path
    let normalizedDir = rawDir.hasPrefix("/var/") || rawDir.hasPrefix("/tmp/") ? "/private" + rawDir : rawDir
    let dfd = open(normalizedDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    guard dfd >= 0 else { throw Problem("无法安全打开收据目录") }
    defer { close(dfd) }
    let name = file.lastPathComponent
    let fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else {
      if errno == ENOENT { return }
      throw Problem("收据无法安全打开或为符号链接，已拒绝删除")
    }
    var st1 = stat()
    var raw = Data()
    do {
      defer { close(fd) }
      guard fstat(fd, &st1) == 0,
        (st1.st_mode & S_IFMT) == S_IFREG,
        st1.st_uid == getuid(),
        (st1.st_mode & 0o077) == 0,
        st1.st_nlink == 1,
        st1.st_size > 0 && st1.st_size <= 262_144
      else {
        throw Problem("收据属性异常，已拒绝删除")
      }
      var buf = [UInt8](repeating: 0, count: 4096)
      while raw.count <= 262_144 {
        let n = read(fd, &buf, buf.count)
        if n < 0 { throw Problem("读取收据失败，已拒绝删除") }
        if n == 0 { break }
        raw.append(contentsOf: buf.prefix(n))
      }
    }
    let rec = try JSONDecoder().decode(ProxyReceipt.self, from: raw)
    if let expectedTxID, rec.txID != expectedTxID {
      throw Problem("收据事务标识变化，已拒绝删除他笔收据")
    }
    if let uid = rec.ownerUID, uid != Int(getuid()) {
      throw Problem("收据归属用户不符，已拒绝删除")
    }
    if let expectedBundleID, let bid = rec.bundleID, bid != expectedBundleID {
      throw Problem("收据应用标识不符，已拒绝删除")
    }
    var st2 = stat()
    guard fstatat(dfd, name, &st2, AT_SYMLINK_NOFOLLOW) == 0,
      st2.st_dev == st1.st_dev, st2.st_ino == st1.st_ino, st2.st_nlink == 1
    else {
      throw Problem("删除前收据实体已变化，已拒绝删除")
    }
    guard unlinkat(dfd, name, 0) == 0 else {
      throw Problem("删除恢复收据失败")
    }
    _ = fsync(dfd)
  }

  static func touchesOurs(_ dict: Node) -> Bool {
    let myPort = RuntimeEnv.listenPort
    return schemes.contains { scheme in
      dict[scheme + "Enable"] as? Int == 1
        && ["127.0.0.1", "localhost", "::1"].contains((dict[scheme + "Proxy"] as? String ?? "").lowercased())
        && dict[scheme + "Port"] as? Int == myPort
    }
  }

  static func owns(_ dict: Node) -> Bool {
    let myPort = RuntimeEnv.listenPort
    return Observation.compatible(dict, port: myPort)
      && schemes.allSatisfy {
        dict[$0 + "Enable"] as? Int == 1 && dict[$0 + "Proxy"] as? String == "127.0.0.1"
      }
  }
  static func available(_ dict: Node) -> Bool {
    let myPort = RuntimeEnv.listenPort
    return Observation.compatible(dict, port: myPort)
      && schemes.allSatisfy {
        dict[$0 + "Enable"] as? Int != 1 && dict[$0 + "User"] == nil && dict[$0 + "Password"] == nil
      }
  }
  static func claimable(_ old: Node, vergePort: Int?, allowSelfPort: Bool = false) -> Bool {
    let myPort = RuntimeEnv.listenPort
    if available(old) { return true }
    if allowSelfPort && owns(old) { return true }
    guard let port = vergePort, port != myPort, Observation.compatible(old, port: port)
    else { return false }
    return schemes.allSatisfy { key in
      old[key + "User"] == nil && old[key + "Password"] == nil &&
      (old[key + "Enable"] as? Int != 1 || old[key + "Proxy"] as? String == "127.0.0.1")
    }
  }
  static func pointingHere(_ old: Node, vergePort: Int? = nil, allowSelfPort: Bool = false) throws -> Node {
    guard claimable(old, vergePort: vergePort, allowSelfPort: allowSelfPort) else { throw Problem("已有系统代理或自动配置，请先核对。不会覆盖") }
    let myPort = RuntimeEnv.listenPort
    var next = old
    for key in schemes {
      next[key + "Enable"] = 1
      next[key + "Proxy"] = "127.0.0.1"
      next[key + "Port"] = myPort
    }
    return next
  }
  static func restoring(_ now: Node, _ old: Node, vergePort: Int? = nil) throws -> Node {
    let selected = now.filter { keys.contains($0.key) }
    if NSDictionary(dictionary: selected).isEqual(to: old) { return now }
    // User manually disabled proxy while we ran: keep it disabled instead of forcing old proxy back on.
    if vergePort != nil && available(now) { return now }
    guard owns(now), claimable(old, vergePort: vergePort) else { throw Problem("系统代理已被其他程序修改，未覆盖") }
    var next = now
    for key in keys { next[key] = old[key] }
    return next
  }

  func alreadyRestored(store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore, checkDynamic: Bool = true) -> Bool {
    var count = 0
    var expectedPortByUserOff = true
    var restoredExpectedSample: Node?
    for (id, raw) in originals {
      guard let old = try? PropertyListSerialization.propertyList(from: raw, format: nil) as? Node,
        let now = store.readService(id: id)
      else { return false }
      if Self.touchesOurs(now) { return false }
      let matchesExact = NSDictionary(dictionary: now.filter { Self.keys.contains($0.key) }).isEqual(to: old)
      if matchesExact {
        if !Self.available(old) { expectedPortByUserOff = false }
        restoredExpectedSample = old
        count += 1
        continue
      }
      // User manually disabled proxy while we ran: allow keeping it OFF.
      if (prior == PreviousVPN.none || { if case .verge = prior { return true }; return false }()), Self.available(now) {
        count += 1
        continue
      }
      return false
    }
    guard count == originals.count && count > 0 else { return false }
    if checkDynamic {
      // B06: Dynamic store unreadable/nil or still touching ours MUST NOT be treated as restored!
      guard let dyn = store.dynamicProxy() else { return false }
      if Self.owns(dyn) || Self.touchesOurs(dyn) { return false }
      if expectedPortByUserOff {
        if !Self.available(dyn) { return false }
      } else if !Self.available(dyn) {
        guard let expected = restoredExpectedSample else { return false }
        let dynMatchesExact = NSDictionary(dictionary: dyn.filter { Self.keys.contains($0.key) }).isEqual(to: expected)
        let dynMatchesSchemes: Bool = {
          if dyn["ProxyAutoConfigEnable"] as? Int == 1 || dyn["ProxyAutoDiscoveryEnable"] as? Int == 1 { return false }
          for scheme in Self.schemes {
            let expOn = (expected[scheme + "Enable"] as? Int) == 1
            let dynOn = (dyn[scheme + "Enable"] as? Int) == 1
            if expOn != dynOn { return false }
            if expOn {
              let expHost = (expected[scheme + "Proxy"] as? String ?? "").lowercased()
              let dynHost = (dyn[scheme + "Proxy"] as? String ?? "").lowercased()
              let expPort = expected[scheme + "Port"] as? Int ?? 0
              let dynPort = dyn[scheme + "Port"] as? Int ?? 0
              if expHost != dynHost || expPort != dynPort { return false }
            }
          }
          return true
        }()
        let dynMatchesClaimedPort: Bool = {
          guard let expPort = priorSnapshot?.claimedPort else { return false }
          let anyOn = Self.schemes.contains { (dyn[$0 + "Enable"] as? Int) == 1 }
          return anyOn && Observation.compatible(dyn, port: expPort)
        }()
        if !(dynMatchesExact || dynMatchesSchemes || dynMatchesClaimedPort) { return false }
      }
    }
    return true
  }

  static func apply(
    file: URL,
    previous: PreviousVPN?,
    restore: ProxyReceipt? = nil,
    claimedPort: Int? = nil,
    snapshot: PriorNetworkSnapshot? = nil,
    retired: PriorNetworkSnapshot? = nil,
    store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    isListeningFn: @escaping (Int) -> Bool = listening,
    isCancelled: (() -> Bool)? = nil
  ) throws {
    let invalid = Problem("网络服务或代理配置不匹配，未强制覆盖")
    let previousPort: Int?
    if let claimedPort {
      previousPort = claimedPort
    } else if let prev = previous {
      previousPort = try prev.verifiedPort()
    } else {
      previousPort = nil
    }
    var saved = [String: Data]()
    var updates = [String: Node]()
    var expectedBefore = [String: Node]()
    if let restore {
      for (id, raw) in restore.originals {
        guard let original = try PropertyListSerialization.propertyList(from: raw, format: nil) as? Node,
          let current = store.readService(id: id)
        else { throw invalid }
        let allowPort = previousPort ?? ((original["HTTPEnable"] as? Int == 1) ? (original["HTTPPort"] as? Int) : nil)
        let next = try restoring(current, original, vergePort: allowPort)
        saved[id] = raw
        expectedBefore[id] = current
        updates[id] = next
      }
      guard saved.count == restore.originals.count, !saved.isEmpty else { throw invalid }
      var didCommit = false
      func lockedOwnerCheck() throws {
        guard let port = restore.priorSnapshot?.claimedPort ?? restore.claimedPort,
          let oldOwner = restore.priorSnapshot?.claimedOwner
        else { return }
        guard isListeningFn(port), PortOwner.compare(old: oldOwner, now: ownerLookup(port)) == .verifiedSame else {
          throw Problem("恢复前原上游端口身份已变化或断开，未提交覆盖")
        }
      }
      try store.applyTransactional(
        updates: updates,
        expectedBefore: expectedBefore,
        ownerCheck: restore.priorSnapshot?.claimedPort != nil ? lockedOwnerCheck : nil,
        isCancelled: isCancelled,
        onPhase: { ph in
          try updatePhase(at: file, matchingTxID: restore.txID, phase: ph == .applied ? .restoring : ph, committed: ph == .partialOrUncertain || ph == .applied)
        },
        didCommit: &didCommit)
      return
    }
    let services = try store.readEnabledServices()
    guard !services.isEmpty else { throw invalid }
    for svc in services {
      var baseline = svc.dict
      if let retired {
        guard let old = retired.services.first(where: { $0.serviceID == svc.id }),
          let expected = snapshot?.services.first(where: { $0.serviceID == svc.id }),
          snapshot?.kind == "off", snapshot?.txID == retired.txID, claimedPort == nil,
          services.count == retired.services.count else { throw invalid }
        baseline = try Exclusive.stoppedSettings(svc.dict, port: old.enabledEndpoints.first?.port)
        guard try NetworkServiceSnapshot.capture(serviceID: svc.id, bsdName: svc.bsdName, dict: baseline) == expected
        else { throw invalid }
      }
      let allowSelf = !isolatedTestMode && !RuntimeEnv.isCandidate && retired == nil && claimedPort == nil
      let next = try pointingHere(baseline, vergePort: previousPort, allowSelfPort: allowSelf)
      var origDict = baseline.filter { keys.contains($0.key) }
      if allowSelf && owns(svc.dict) {
        for key in schemes { origDict[key + "Enable"] = 0 }
      }
      saved[svc.id] = try PropertyListSerialization.data(
        fromPropertyList: origDict, format: .binary, options: 0)
      expectedBefore[svc.id] = svc.dict
      updates[svc.id] = next
    }
    guard let previous else { throw invalid }
    let own = claimedPort.map(ownerLookup)
    let txID = snapshot?.txID ?? UUID().uuidString
    var receipt = ProxyReceipt(
      prior: previous,
      originals: saved,
      receiptVersion: 2,
      txID: txID,
      ownerUID: Int(getuid()),
      bundleID: Bundle.main.bundleIdentifier,
      createdAt: Int(Date().timeIntervalSince1970),
      claimedPort: claimedPort,
      priorOwnerStatus: own?.status,
      priorOwnerName: own?.name,
      priorOwnerPID: own?.pid,
      priorSnapshot: snapshot,
      txPhase: .prepared,
      committed: false)
    if case .verge = previous {
      let config = try Observation.read("configs")
      guard let tun = config["tun"] as? Node, tun["enable"] as? Bool == true else { throw invalid }
      receipt.tunnelV6 = tun["inet6-address"] as? [String]
    }
    try writeExclusively(receipt, to: file)
    var didCommit = false
    func installOwnerCheck() throws {
      if let port = retired?.claimedPort, isListeningFn(port) { throw Problem("原代理端口重新上线，已取消") }
      guard let port = claimedPort, let snapOwner = snapshot?.claimedOwner else { return }
      guard isListeningFn(port) else {
        throw Problem("等待授权期间原代理端口 :\(port) 已断开，未提交接管")
      }
      let nowOwner = ownerLookup(port)
      let cmp = PortOwner.compare(old: snapOwner, now: nowOwner)
      guard cmp == .verifiedSame || (snapOwner.status == "privileged_or_unknown" && cmp == .unknownBoth) else {
        throw Problem("等待授权期间原代理端口 :\(port) 身份变化，未提交接管")
      }
    }
    do {
      try store.applyTransactional(
        updates: updates,
        expectedBefore: expectedBefore,
        ownerCheck: claimedPort != nil || retired != nil ? installOwnerCheck : nil,
        isCancelled: isCancelled,
        onPhase: { ph in
          try updatePhase(at: file, matchingTxID: txID, phase: ph, committed: ph == .partialOrUncertain || ph == .applied)
        },
        didCommit: &didCommit)
    } catch {
      if !didCommit {
        if let onDisk = try? loadValidated(from: file), onDisk.txID == txID, onDisk.committed != true {
          try? removeVerified(at: file, expectedTxID: txID)
        }
      } else {
        do {
          try updatePhase(at: file, matchingTxID: txID, phase: .partialOrUncertain, committed: true)
        } catch {
          throw Problem("系统代理已提交但状态不确定且收据标记失败，请保留现场并手动检查")
        }
      }
      throw error
    }
  }
}

struct Takeover {
  let receipt: URL
  var pending: Bool { fm.fileExists(atPath: receipt.path) }

  static func waitForProxy(store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore) throws {
    for _ in 0..<20 {
      if let s = store.dynamicProxy(), ProxyReceipt.owns(s) { return }
      usleep(100_000)
    }
    throw Problem("系统代理未生效")
  }

  func install(
    _ previous: PreviousVPN,
    claimedPort: Int? = nil,
    snapshot: PriorNetworkSnapshot? = nil,
    retired: PriorNetworkSnapshot? = nil,
    store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore,
    routesProvider: @escaping () -> Set<String> = RuntimeEnv.currentRoutes,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    isListeningFn: @escaping (Int) -> Bool = listening,
    isCancelled: (() -> Bool)? = nil,
    verifyFn: (() throws -> Void)? = nil
  ) throws {
    guard !pending else { throw Problem("已有未清理的恢复收据，请先恢复原网络") }
    guard previous == PreviousVPN.none else {
      throw Problem("已禁用自动断开第三方 VPN，请使用「上游端口模式」或「仅本地入口」")
    }
    let myTxID = snapshot?.txID ?? UUID().uuidString
    let mySnap = snapshot.map { s -> PriorNetworkSnapshot in
      if s.txID == myTxID { return s }
      return PriorNetworkSnapshot(
        txID: myTxID, capturedAtEpoch: s.capturedAtEpoch, kind: s.kind, services: s.services,
        claimedPort: s.claimedPort, claimedScheme: s.claimedScheme, claimedOwner: s.claimedOwner,
        measuredPriorExit: s.measuredPriorExit, activeTunnelDetected: s.activeTunnelDetected)
    }
    // Reboot fast-path: if macOS preferences already point all enabled adapters + dynamic proxy to 127.0.0.1:listenPort,
    // record clean OFF originals and persist receipt without triggering interactive SecurityAgent prompts.
    if !isolatedTestMode && !RuntimeEnv.isCandidate && retired == nil && claimedPort == nil,
       let existingSvcs = try? store.readEnabledServices(), !existingSvcs.isEmpty,
       store.dynamicProxy().map(ProxyReceipt.owns) == true,
       existingSvcs.allSatisfy({ ProxyReceipt.owns($0.dict) }) {
      var offOriginals = [String: Data]()
      var offSnaps = [NetworkServiceSnapshot]()
      for svc in existingSvcs {
        var offDict = svc.dict.filter { ProxyReceipt.keys.contains($0.key) }
        for key in ProxyReceipt.schemes { offDict[key + "Enable"] = 0 }
        offOriginals[svc.id] = try PropertyListSerialization.data(fromPropertyList: offDict, format: .binary, options: 0)
        offSnaps.append(try NetworkServiceSnapshot.capture(serviceID: svc.id, bsdName: svc.bsdName, dict: offDict))
      }
      let offPrior = PriorNetworkSnapshot.classify(
        services: offSnaps, routes: routesProvider(), vpnActive: false, vpnUncertain: false,
        ownerLookup: ownerLookup, txID: myTxID)
      let receiptObj = ProxyReceipt(
        prior: .none, originals: offOriginals, receiptVersion: 2, txID: myTxID,
        ownerUID: Int(getuid()), bundleID: Bundle.main.bundleIdentifier,
        createdAt: Int(Date().timeIntervalSince1970), claimedPort: nil,
        priorOwnerStatus: nil, priorOwnerName: nil, priorOwnerPID: nil,
        priorSnapshot: offPrior, txPhase: .applied, committed: true)
      try Self.switchOver(
        claim: { try ProxyReceipt.writeExclusively(receiptObj, to: receipt) },
        disconnect: { },
        verify: {
          if let verifyFn { try verifyFn() }
          else { try checkEnvironment(previewCore, verifySignature: false, owned: true, store: store, routesProvider: routesProvider) }
        },
        rollback: {
          guard pending else { return }
          if let onDisk = try? ProxyReceipt.loadValidated(from: receipt), onDisk.txID == myTxID {
            try? ProxyReceipt.removeVerified(at: receipt, expectedTxID: myTxID)
          }
        })
      return
    }
    try Self.switchOver(
      claim: {
        try ProxyReceipt.apply(
          file: receipt, previous: PreviousVPN.none,
          claimedPort: claimedPort, snapshot: mySnap, retired: retired, store: store,
          ownerLookup: ownerLookup, isListeningFn: isListeningFn, isCancelled: isCancelled)
        if isCancelled?() == true { throw Problem("等待系统代理生效期间操作已取消") }
        try Self.waitForProxy(store: store)
      },
      disconnect: { },
      verify: {
        if let verifyFn { try verifyFn() }
        else {
          // B02: Always verify against the SAME isolated/production store & routesProvider.
          try checkEnvironment(previewCore, verifySignature: false, owned: true, store: store, routesProvider: routesProvider)
        }
      },
      rollback: {
        // P0-02: ONLY roll back a receipt that actually exists AND belongs to THIS txID!
        guard pending else { return }
        if let onDisk = try? ProxyReceipt.loadValidated(from: receipt), onDisk.txID != myTxID {
          return
        }
        try restore(
          reason: .initialHandoffFailure,
          expectedTxID: myTxID,
          store: store,
          ownerLookup: ownerLookup,
          isListeningFn: isListeningFn)
      })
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

  /// Returns true ONLY when a non-legacy receipt is on disk AND neither any recorded service
  /// nor the live dynamic proxy still points to our stabilizer port (e.g. another VPN like :7890 took over).
  func canSafelyDismissExternalReceipt(
    store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore
  ) -> Bool {
    guard pending, let data = try? ProxyReceipt.loadValidated(from: receipt), !data.isLegacy else {
      return false
    }
    guard let dyn = store.dynamicProxy(), !ProxyReceipt.touchesOurs(dyn) else {
      return false
    }
    for id in data.originals.keys {
      guard let cur = store.readService(id: id) else { return false }
      if ProxyReceipt.touchesOurs(cur) { return false }
    }
    return true
  }

  /// Safely removes a stale receipt after explicit user confirmation when the system proxy
  /// is verified NOT to point to our port. Never modifies any system proxy setting.
  func dismissExternalReceipt(
    store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore
  ) throws {
    guard pending else { return }
    let data = try ProxyReceipt.loadValidated(from: receipt)
    guard !data.isLegacy else { throw Problem("旧版历史收据请使用专用入口处理") }
    guard canSafelyDismissExternalReceipt(store: store) else {
      throw Problem("当前系统代理仍指向 127.0.0.1:\(RuntimeEnv.listenPort)，请先恢复原网络再退出")
    }
    try ProxyReceipt.removeVerified(at: receipt, expectedTxID: data.txID)
  }

  // A competing client can replace just the active adapters while dormant en* still point here.
  // Only return fully owned adapters to a proven OFF baseline. Preserve all foreign settings.
  func releaseRemainingOwned(_ data: ProxyReceipt, store: ProxySystemStore) throws -> Bool {
    guard !data.isLegacy, data.priorSnapshot?.kind == "off", data.claimedPort == nil,
      let dynamic = store.dynamicProxy(), !ProxyReceipt.touchesOurs(dynamic) else { return false }
    let services = try store.readEnabledServices()
    guard Set(services.map { $0.id }) == Set(data.originals.keys) else { return false }
    var expected = [String:Node](), updates = [String:Node]()
    for service in services {
      expected[service.id] = service.dict
      guard ProxyReceipt.touchesOurs(service.dict) else { continue }
      guard ProxyReceipt.owns(service.dict), let raw = data.originals[service.id],
        let old = try PropertyListSerialization.propertyList(from:raw, format:nil) as? Node,
        ProxyReceipt.available(old) else { return false }
      updates[service.id] = try ProxyReceipt.restoring(service.dict, old)
    }
    guard !updates.isEmpty, updates.count < services.count else { return false }
    var committed = false
    try store.applyTransactional(updates: updates, expectedBefore: expected, ownerCheck: {
      guard let dyn = store.dynamicProxy(), !ProxyReceipt.touchesOurs(dyn),
        try ProxyReceipt.loadValidated(from: receipt).txID == data.txID
      else { throw Problem("代理或收据已变化，保留现场") }
    }, isCancelled:nil, onPhase: { _ in }, didCommit:&committed)
    guard canSafelyDismissExternalReceipt(store:store) else { throw Problem("仍有网络服务引用稳定器，已保留记录") }
    try ProxyReceipt.removeVerified(at:receipt, expectedTxID:data.txID)
    return true
  }

  // All normal restores route through RecoveryDecisionEngine — never blind-overwrite unsafe/changed targets.
  func restore(
    reason: RecoveryReason = .userManualRestore,
    expectedTxID: String? = nil,
    store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore,
    checkDynamic: Bool = true,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    isListeningFn: @escaping (Int) -> Bool = listening,
    targetExit: [String: ExitPair] = [:]
  ) throws {
    guard pending else { return }
    let data = try ProxyReceipt.loadValidated(from: receipt)
    if let expectedTxID, data.txID != expectedTxID {
      throw Problem("恢复收据不属于当前接管事务，已拒绝修改")
    }
    guard !data.isLegacy else {
      throw Problem("检测到旧版接管收据，已阻止自动修改第三方 VPN；请使用明确的「历史收据迁移/恢复」入口")
    }
    if data.alreadyRestored(store: store, checkDynamic: checkDynamic) {
      try ProxyReceipt.removeVerified(at: receipt, expectedTxID: expectedTxID ?? data.txID)
      return
    }
    let allOwned = data.originals.keys.allSatisfy { id in
      guard let cur = store.readService(id: id) else { return false }
      return ProxyReceipt.owns(cur) || ProxyReceipt.available(cur)
    }
    if reason == .userManualRestore, !allOwned, try releaseRemainingOwned(data, store:store) { return }
    let port = data.priorSnapshot?.claimedPort ?? data.claimedPort
    let nowOwner = port.map(ownerLookup)
    let alive = port.map(isListeningFn) ?? false
    let decision = RecoveryDecisionEngine.decide(
      reason: reason,
      receipt: data,
      currentServicesMatchOwned: allOwned,
      nowOwner: nowOwner,
      isListening: alive,
      targetExit: targetExit)
    guard decision.allowed else {
      let holdErr = (try? ProxyReceipt.updatePhase(at: receipt, matchingTxID: data.txID, phase: .recoveryHeld, committed: data.committed ?? true)) == nil ? "（收据状态落盘失败，请手动核查）" : "（已保留恢复收据）"
      throw Problem(decision.reasonText + holdErr)
    }
    try ProxyReceipt.apply(
      file: receipt, previous: nil, restore: data,
      claimedPort: data.claimedPort, store: store,
      ownerLookup: ownerLookup, isListeningFn: isListeningFn)
    for _ in 0..<20 {
      if data.alreadyRestored(store: store, checkDynamic: checkDynamic) {
        try ProxyReceipt.removeVerified(at: receipt, expectedTxID: expectedTxID ?? data.txID)
        return
      }
      usleep(100_000)
    }
    let holdErr = (try? ProxyReceipt.updatePhase(at: receipt, matchingTxID: data.txID, phase: .recoveryHeld, committed: true)) == nil ? "（收据标记落盘失败）" : "（已保留恢复收据）"
    throw Problem("原系统代理状态未确认" + holdErr)
  }

  func restoreLegacyReceipt(userAuthorized: Bool) throws {
    if RuntimeEnv.isCandidate || !RuntimeEnv.allowSystemProxyWrite {
      throw Problem("候选隔离模式禁止历史收据恢复与真实系统代理写入")
    }
    guard userAuthorized else { throw Problem("需要用户明确授权才能处理历史收据") }
    guard pending else { return }
    let data = try ProxyReceipt.loadValidated(from: receipt)
    try Observation.withLegacyRestoreScope { cap in
      if case .verge = data.prior {
        let alreadyUp = (try? Observation.sample())?.tun == true
        if !alreadyUp {
          try data.prior.setConnected(true, addresses: data.tunnelV6, capability: cap)
        }
      } else if case .system = data.prior {
        try data.prior.setConnected(true, addresses: data.tunnelV6, capability: cap)
      }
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
  func setEnabled(_ enable: Bool, localOnly: Bool = false, exclusive: Bool = false) throws {
    if installing { throw Problem("正在应用网络设置") }
    if !enable {
      cancelBootTakeover()
      startRequested = false
      startError = nil
      cancelAutoReconnect()
      audit.record(source: .uiButton, action: .release, fromState: auditState, toState: .idle)
      if plan != nil || takeover.pending { releaseNetwork(source: .uiButton) }
      return
    }
    if plan != nil || startRequested { return }
    guard !snapshot, !damaged, !takeover.pending else { throw Problem("请先恢复原网络或配置") }
    reconnect.clearDriftLatch()
    cancelAutoReconnect()
    startError = nil
    startRequested = true
    exclusiveRequested = exclusive && !localOnly && !isPortMode && !RuntimeEnv.isCandidate && !isolatedTestMode
    startLocal = localOnly
    startPhase = "waiting_env"
    startDeadline = ContinuousClock.now.advanced(by: .seconds(100))
    audit.record(source: .uiButton, action: .startRequest, fromState: auditState, toState: localOnly ? .startingLocal : .startingOwned)
    log("正在启动 · 读取已保存的线路")
    resumeStart()
  }
  // B03: Throwing start path so ReconnectController receives real errors (never silently swallowed).
  func resumeStartThrowing() throws {
    let store = activeProxyStore
    if isPortMode {
      let bindings = try validatedUpstreamBindings()
      guard !bindings.isEmpty else { throw Problem("请先选择一个可用的本机上游代理端口") }
      if !startLocal {
        let routes = currentRoutes()
        let vpn = try currentVPNInventory()
        let services = try store.readEnabledServices().map {
          try NetworkServiceSnapshot.capture(serviceID: $0.id, bsdName: $0.bsdName, dict: $0.dict)
        }
        let hasExternalTun = RuntimeEnv.isCandidate ? false : ((try? Observation.sample())?.tun == true)
        guard VPNInventory.physical(routes), vpn.active.isEmpty, !vpn.uncertain, !hasExternalTun else {
          throw Problem("检测到活跃 VPN 隧道；为不干扰第三方软件，请改用「仅本地入口」")
        }
        let snap = PriorNetworkSnapshot.classify(
          services: services, routes: routes, vpnActive: !vpn.active.isEmpty,
          vpnUncertain: vpn.uncertain, ownerLookup: currentOwner(of:))
        if snap.kind == "pac" || snap.kind == "multi_protocol_split" || snap.kind == "unknown" {
          throw Problem("原系统代理存在 PAC、多协议冲突或无法核实，未覆盖；可改用「仅开启本地入口」")
        }
        if !RuntimeEnv.isCandidate, let port = snap.claimedPort {
          guard bindings.values.contains(where: { $0.port == port }) else {
            throw Problem("原系统代理端口 :\(port) 未绑定到上游模式，未覆盖")
          }
        }
        claimedSystemProxyPort = RuntimeEnv.isCandidate ? nil : snap.claimedPort
        takeoverContext = TakeoverContext(snapshot: snap, capturedAt: Date())
        handoff = PreviousVPN.none
      } else {
        takeoverContext = nil
        claimedSystemProxyPort = nil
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
      // Only an explicitly confirmed exclusive handoff may stop another VPN.
      let routes = currentRoutes()
      let vpn = try currentVPNInventory()
      let rawServices = try store.readEnabledServices()
      var services = try rawServices.map {
        try NetworkServiceSnapshot.capture(serviceID: $0.id, bsdName: $0.bsdName, dict: $0.dict)
      }
      let hasExternalTun = RuntimeEnv.isCandidate ? false : ((try? Observation.sample())?.tun == true)
      guard VPNInventory.physical(routes), vpn.blocking(routes).isEmpty, !vpn.uncertain,
        !hasExternalTun || exclusiveRequested else {
        throw Problem("检测到第三方 VPN 隧道接管中；稳定器不会关闭其他 VPN，请切换至「上游端口模式」或「仅开启本地入口」")
      }
      var snap = PriorNetworkSnapshot.classify(
        services: services, routes: routes, vpnActive: !vpn.blocking(routes).isEmpty,
        vpnUncertain: vpn.uncertain, ownerLookup: currentOwner(of:))
      if snap.kind == "pac" || snap.kind == "multi_protocol_split" || snap.kind == "unknown" {
        throw Problem("已有其他系统代理或 PAC，未覆盖；可改用「仅开启本地入口」")
      }
      // Handle leftover/dormant self-port (e.g., en4/en5/en6 still at :17891) without blocking main thread!
      if !isolatedTestMode && !RuntimeEnv.isCandidate, snap.claimedPort == previewPort, !isPortListening(previewPort) {
        services = try rawServices.map { svc in
          var cleanDict = svc.dict
          for key in ProxyReceipt.schemes where cleanDict[key + "Port"] as? Int == previewPort {
            cleanDict[key + "Enable"] = 0
          }
          return try NetworkServiceSnapshot.capture(serviceID: svc.id, bsdName: svc.bsdName, dict: cleanDict)
        }
        snap = PriorNetworkSnapshot.classify(
          services: services, routes: routes, vpnActive: !vpn.blocking(routes).isEmpty,
          vpnUncertain: vpn.uncertain, ownerLookup: currentOwner(of:))
      }
      if !RuntimeEnv.isCandidate, let port = snap.claimedPort {
        if exclusiveRequested {
          guard (1024...65535).contains(port), port != previewPort else { throw Problem("原端口不适合独占接管") }
        } else if !upstreams.contains(where: { $0.port == port && $0.usable }) {
          throw Problem("已有其他系统代理端口 :\(port)，未覆盖；可改用「仅开启本地入口」")
        }
      }
      claimedSystemProxyPort = RuntimeEnv.isCandidate ? nil : snap.claimedPort
      takeoverContext = TakeoverContext(snapshot: snap, capturedAt: Date())
      if !RuntimeEnv.isCandidate && !isolatedTestMode {
        for pin in profile.pins.prefix(3).compactMap({ $0 }) {
          guard let host = nodes[pin.name]?["server"] as? String, !host.hasPrefix("127."),
            !["localhost", "::1", "[::1]", "0.0.0.0"].contains(host.lowercased())
          else { throw Problem("私有订阅模式需要可独立使用的远程节点；本机端口请切换至「上游端口模式」") }
        }
      }
      handoff = PreviousVPN.none
    } else {
      takeoverContext = nil
      claimedSystemProxyPort = nil
    }
    try start()
  }
  func resumeStart() {
    guard startRequested, !installing else { return }
    if ContinuousClock.now >= startDeadline {
      failStart("网络尚未就绪，已保留当前设置")
      return
    }
    guard !scanning, !scanningDomestic, !switching, !externalChecking,
      (isolatedTestMode && testSkipEnvCheck) || path != nil
    else { return }
    startRequested = false
    startPhase = "validating"
    do {
      try resumeStartThrowing()
    } catch {
      handoff = nil
      claimedSystemProxyPort = nil
      takeoverContext = nil
      failStart((error as? Problem)?.errorDescription ?? "代理未能启动，原网络保持不变")
    }
  }
  func failStart(_ text: String) {
    retryBootIfNeeded()
    exclusiveRequested = false
    startRequested = false
    startPhase = "idle"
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
    guard ProxyReceipt.claimable(settings, vergePort: try target.verifiedPort())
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
    cancelBootTakeover()
    // P0-05: cancel active update transfer FIRST, before any blocking restore/authorization!
    cancelActiveUpdate("正在恢复原网络，已即时中止更新传输")
    cancelAutoReconnect()
    guard !installing else { return }
    if let token = reclaimToken {
      releaseAfterReclaim = source
      token.cancel()
      engine.relay.suspend()
      log("正在取消代理恢复操作，完成后释放系统代理")
      return
    }
    let expectedTx = takeoverContext?.snapshot.txID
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
      let store = (isolatedTestMode ? testProxyStore : nil) ?? RuntimeEnv.defaultSystemProxyStore
      do {
        let targetExit = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
        try takeover.restore(
          reason: .userManualRestore,
          expectedTxID: expectedTx,
          store: store,
          ownerLookup: currentOwner(of:),
          isListeningFn: isPortListening(_:),
          targetExit: targetExit)
      } catch {
        if source != .quit && !isolatedTestMode && !snapshot
          && takeover.canSafelyDismissExternalReceipt(store: store)
        {
          if confirmPrompt(
            "系统代理已由其他网络接管，清理旧接管记录？",
            "当前系统代理已不再指向 127.0.0.1:\(previewPort)（例如阡陌星云或 Clash 正在运行），为避免破坏当前网络，稳定器不会覆盖系统代理。\n点击「确定」仅清理旧接管记录并恢复待机状态，不影响您当前网络。"
          ) {
            if (try? takeover.dismissExternalReceipt(store: store)) != nil {
              invalidateExternal()
              observation = nil
              stop("已清理旧接管记录 · 保留当前网络", source: source, errorCode: .userStop)
              return
            }
          }
        }
        stop((error as? Problem)?.errorDescription ?? "警告 · 恢复未确认，请检查原网络并点击恢复原网络", source: source, errorCode: .restoreFailed)
        return
      }
      invalidateExternal()
      observation = nil
    }
    stop("已手动停止 · 请核实当前网络", source: source, errorCode: .userStop)
  }
}
