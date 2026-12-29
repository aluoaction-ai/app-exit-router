import Darwin
import Foundation

// Single source of truth for preview / candidate / release isolation boundaries.
// In "candidate" mode, ANY missing or colliding isolation setting fails closed —
// never silently falling back to production paths, ports, LaunchAgent, or live system proxy.
// B01: Candidate identity baked into Info.plist or Bundle ID is IMMUTABLE and cannot be downgraded via env vars.
enum BuildMode: String {
  case preview = "preview"
  case candidate = "candidate"
  case release = "release"
}

enum RuntimeEnv {
  static let productionBundleID = "io.github.aluoaction-ai.router-preview"
  static let legacyProductionBundleIDs: Set<String> = [
    "io.github.aluoaction-ai.router-preview",
    "io.github.aluoaction-ai.ip-exit-router",
    "io.github.aluoaction-ai.router",
  ]
  static let productionDataDirName = "io.github.aluoaction-ai.router-preview"
  static let productionListenPort = 17891
  static let candidateDefaultListenPort = 27891
  static let productionGuardLabel = "io.github.aluoaction-ai.router-preview.guard"
  static let productionInstallDirs = ["/Applications", "/Volumes/MacData/03_Apps/Applications"]

  static var info: [String: Any] { Bundle.main.infoDictionary ?? [:] }

  // Bundle-baked candidate identity can NEVER be downgraded by ROUTER_BUILD_MODE or any environment variable.
  static var isBundledCandidate: Bool {
    if (info["RouterBuildMode"] as? String) == BuildMode.candidate.rawValue {
      return true
    }
    if let bid = Bundle.main.bundleIdentifier, bid.lowercased().contains("candidate") {
      return true
    }
    return false
  }

  static var buildMode: BuildMode {
    if isBundledCandidate {
      return .candidate
    }
    // Non-candidate CLI / test harnesses may opt INTO candidate mode via env var, never downgrade out of it.
    if let envMode = ProcessInfo.processInfo.environment["ROUTER_BUILD_MODE"],
      envMode == BuildMode.candidate.rawValue
    {
      return .candidate
    }
    if let raw = info["RouterBuildMode"] as? String, let parsed = BuildMode(rawValue: raw) {
      return parsed
    }
    return .release
  }

  static var isCandidate: Bool { buildMode == .candidate }

  static var bundleID: String {
    Bundle.main.bundleIdentifier ?? (isCandidate ? "io.github.aluoaction-ai.router-candidate" : productionBundleID)
  }

  static var dataDirectoryURL: URL {
    let appSupport = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
    if isCandidate {
      if let envDir = ProcessInfo.processInfo.environment["ROUTER_CANDIDATE_DATA_DIR"], !envDir.isEmpty {
        return URL(fileURLWithPath: envDir)
      }
      if let plistDir = info["RouterCandidateDataDirName"] as? String, !plistDir.isEmpty {
        return appSupport.appendingPathComponent(plistDir)
      }
      // Return sentinel production path only so validateCandidateIsolation() explicitly rejects it.
      return appSupport.appendingPathComponent(productionDataDirName)
    }
    return appSupport.appendingPathComponent(productionDataDirName)
  }

  static var listenPort: Int {
    if isCandidate {
      if let envPort = ProcessInfo.processInfo.environment["ROUTER_CANDIDATE_PORT"],
        let p = Int(envPort)
      {
        return p
      }
      if let raw = info["RouterListenPort"] {
        if let n = raw as? Int { return n }
        if let s = raw as? String, let n = Int(s) { return n }
      }
      return -1
    }
    if isolatedTestMode,
      let envPort = ProcessInfo.processInfo.environment["ROUTER_TEST_PORT"],
      let p = Int(envPort), (1024...65535).contains(p)
    {
      return p
    }
    return productionListenPort
  }

  static var launchAgentLabel: String {
    if isCandidate {
      return (info["RouterGuardLabel"] as? String) ?? "io.github.aluoaction-ai.router-candidate.guard"
    }
    return productionGuardLabel
  }

  static var launchAgentTarget: URL {
    if isCandidate {
      return dataDirectoryURL.appendingPathComponent("mock_launch_agent/" + launchAgentLabel + ".plist")
    }
    return fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/" + productionGuardLabel + ".plist")
  }

  static var allowSystemProxyWrite: Bool {
    if isCandidate { return false }
    if let b = info["RouterAllowSystemProxyWrite"] as? Bool { return b }
    return true
  }

  static var allowLaunchAgentMutation: Bool {
    if isCandidate { return false }
    if let b = info["RouterAllowLaunchAgent"] as? Bool { return b }
    return true
  }

  static var allowProductionSources: Bool {
    if isCandidate { return false }
    if let b = info["RouterAllowProductionSources"] as? Bool { return b }
    return true
  }

  static var candidateInstallParent: URL {
    dataDirectoryURL.appendingPathComponent("staged_apps")
  }

  static var defaultSystemProxyStore: ProxySystemStore {
    if isCandidate || !allowSystemProxyWrite {
      return SimulatedSystemProxyStore.shared
    }
    return LiveSystemProxyStore()
  }

  // Unified environment route & VPN readers so candidate builds NEVER query live production routes/VPNs.
  static func currentRoutes() -> Set<String> {
    if isCandidate { return ["en0"] }
    return VPNInventory.routes()
  }

  static func currentVPNInventory() throws -> VPNInventory {
    if isCandidate { return VPNInventory() }
    return try VPNInventory.read()
  }

  static func isProductionPath(_ url: URL) -> Bool {
    let resolved = url.resolvingSymlinksInPath().path
    let raw = url.path
    let prodData = fm.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/" + productionDataDirName)
      .resolvingSymlinksInPath().path
    let launchAgentsDir = fm.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/LaunchAgents")
      .resolvingSymlinksInPath().path
    let prodAgent = fm.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/LaunchAgents/" + productionGuardLabel + ".plist")
      .resolvingSymlinksInPath().path
    for p in [resolved, raw] {
      if p == prodData || p.hasPrefix(prodData + "/") { return true }
      if p == prodAgent || p == launchAgentsDir || p.hasPrefix(launchAgentsDir + "/") { return true }
      for dir in productionInstallDirs {
        let d = URL(fileURLWithPath: dir).resolvingSymlinksInPath().path
        if p == d || p.hasPrefix(d + "/") { return true }
      }
    }
    return false
  }

  // Fails closed if ANY candidate isolation invariant is missing or overlaps production.
  static func validateCandidateIsolation(
    bundleIdentifier: String = bundleID,
    dataDir: URL = dataDirectoryURL,
    port: Int = listenPort,
    guardLabel: String = launchAgentLabel,
    guardTarget: URL = launchAgentTarget,
    allowProxyWrite: Bool = allowSystemProxyWrite,
    allowLaunchAgent: Bool = allowLaunchAgentMutation,
    allowProdSources: Bool = allowProductionSources
  ) throws {
    guard !bundleIdentifier.isEmpty,
      !legacyProductionBundleIDs.contains(bundleIdentifier),
      bundleIdentifier.lowercased().contains("candidate")
    else {
      throw Problem("候选隔离校验失败：Bundle ID 缺失或与生产版本重合")
    }
    guard (1024...65535).contains(port),
      port != productionListenPort,
      ![7890, 7897, 7898, 7899, 9090, 9097, 19091, 19092].contains(port)
    else {
      throw Problem("候选隔离校验失败：监听端口缺失、非法或与生产/常见代理端口冲突")
    }
    guard dataDir.path.hasPrefix("/"),
      !isProductionPath(dataDir),
      !dataDir.path.contains(productionDataDirName)
    else {
      throw Problem("候选隔离校验失败：数据目录缺失或与生产目录重合")
    }
    guard guardLabel != productionGuardLabel,
      guardLabel.lowercased().contains("candidate"),
      !isProductionPath(guardTarget)
    else {
      throw Problem("候选隔离校验失败：守护配置与生产 LaunchAgent 重合")
    }
    guard !allowProxyWrite else {
      throw Problem("候选隔离校验失败：候选模式禁止写入真实系统代理")
    }
    guard !allowLaunchAgent else {
      throw Problem("候选隔离校验失败：候选模式禁止注册或修改真实 LaunchAgent")
    }
    guard !allowProdSources else {
      throw Problem("候选隔离校验失败：候选模式禁止读取生产订阅与凭据")
    }
  }
}

// In-memory simulated system proxy store used strictly by candidate builds so no macOS preferences are ever touched.
final class SimulatedSystemProxyStore: ProxySystemStore {
  static let shared = SimulatedSystemProxyStore()
  private let lock = NSLock()
  private var services: [String: (bsd: String, dict: Node)] = [
    "candidate-sim-en0": ("en0", ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0])
  ]
  private var dyn: Node = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]

  func reset(to dict: Node = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]) {
    lock.lock()
    defer { lock.unlock() }
    services = ["candidate-sim-en0": ("en0", dict)]
    dyn = dict
  }

  func simulateExternalProxyChange(_ dict: Node) {
    lock.lock()
    defer { lock.unlock() }
    for (k, v) in services {
      services[k] = (v.bsd, dict)
    }
    dyn = dict
  }

  func readEnabledServices() throws -> [(id: String, bsdName: String, dict: Node)] {
    lock.lock()
    defer { lock.unlock() }
    return services.map { ($0.key, $0.value.bsd, $0.value.dict) }
  }

  func readService(id: String) -> Node? {
    lock.lock()
    defer { lock.unlock() }
    return services[id]?.dict
  }

  func dynamicProxy() -> Node? {
    lock.lock()
    defer { lock.unlock() }
    return dyn
  }

  func apply(updates: [String: Node]) throws {
    lock.lock()
    defer { lock.unlock() }
    for (k, v) in updates {
      guard let cur = services[k] else { throw Problem("模拟网络服务不存在") }
      services[k] = (cur.bsd, v)
      dyn = v
    }
  }
}
