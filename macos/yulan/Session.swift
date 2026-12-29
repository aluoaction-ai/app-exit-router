import AppKit
import Network
import Security
import ServiceManagement
import SystemConfiguration

var previewPort: Int { RuntimeEnv.listenPort }
let mountedCore =
  [Resident.mounted].map { $0 + "/Clash Verge.app/Contents/MacOS/verge-mihomo" }
  .first(where: fm.isExecutableFile(atPath:)) ?? standardCore
var bundledCore: String? {
  let candidate = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/core/verge-mihomo").path
  return fm.isExecutableFile(atPath: candidate) ? candidate : nil
}
var previewCore: String {
  if let envCore = ProcessInfo.processInfo.environment["ROUTER_CORE_PATH"],
    fm.isExecutableFile(atPath: envCore)
  {
    return envCore
  }
  if let b = bundledCore { return b }
  if isolatedTestMode,
    let argCore = CommandLine.arguments.dropFirst().first(where: { !$0.hasPrefix("-") && fm.isExecutableFile(atPath: $0) })
  {
    return argCore
  }
  if fm.isExecutableFile(atPath: mountedCore) { return mountedCore }
  if fm.isExecutableFile(atPath: standardCore) { return standardCore }
  let userApp = fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Clash Verge.app/Contents/MacOS/verge-mihomo").path
  if fm.isExecutableFile(atPath: userApp) { return userApp }
  return standardCore
}
let snapshot = CommandLine.arguments.contains("--snapshot")
let interactionCheck =
  snapshot && CommandLine.arguments.contains("--fixture")
  && CommandLine.arguments.contains("--interaction-check")
func ask(_ title: String, _ detail: String) -> Bool {
  let a = NSAlert()
  a.messageText = title
  a.informativeText = detail
  a.addButton(withTitle: "取消")
  a.addButton(withTitle: "确认")
  return a.runModal() == .alertSecondButtonReturn
}
// B02: Unified environment verification using injected/isolated ProxySystemStore & routesProvider.
func checkEnvironment(
  _ core: String,
  verifySignature: Bool = true,
  owned: Bool = false,
  allowLocalOnly: Bool = false,
  store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore,
  routesProvider: () -> Set<String> = RuntimeEnv.currentRoutes
) throws {
  if !allowLocalOnly {
    guard let settings = store.dynamicProxy(),
      owned ? ProxyReceipt.owns(settings) : ProxyReceipt.available(settings)
    else { throw Problem("系统代理状态不符，拒绝叠加") }
    guard VPNInventory.physical(routesProvider()) else { throw Problem("检测到隧道冲突，未叠加代理") }
  }
  guard verifySignature else { return }
  try verifyCore(core)
}
private final class CoreVerifyCache {
  static let shared = CoreVerifyCache()
  private let lock = NSLock()
  private var verifiedFingerprints = Set<String>()
  private var inspectedCache = [String: CoreDiagnosticInfo]()

  static func fingerprint(for path: String) -> String? {
    let resolved = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    var st = stat()
    guard stat(resolved, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
    return "\(resolved)|\(st.st_ino)|\(st.st_size)|\(st.st_mtimespec.tv_sec).\(st.st_mtimespec.tv_nsec)"
  }

  func isVerified(_ path: String) -> Bool {
    guard let fp = Self.fingerprint(for: path) else { return false }
    lock.lock()
    defer { lock.unlock() }
    return verifiedFingerprints.contains(fp)
  }

  func markVerified(_ path: String) {
    guard let fp = Self.fingerprint(for: path) else { return }
    lock.lock()
    verifiedFingerprints.insert(fp)
    lock.unlock()
  }

  func cachedInfo(for path: String) -> CoreDiagnosticInfo? {
    guard let fp = Self.fingerprint(for: path) else { return nil }
    lock.lock()
    defer { lock.unlock() }
    return inspectedCache[fp]
  }

  func storeInfo(_ info: CoreDiagnosticInfo, for path: String) {
    guard let fp = Self.fingerprint(for: path) else { return }
    lock.lock()
    inspectedCache[fp] = info
    lock.unlock()
  }
}

func verifyCore(_ core: String) throws {
  guard fm.isExecutableFile(atPath: core) else {
    throw Problem("未找到可执行的独立代理内核（verge-mihomo），请在设置中选择可信内核路径或改用上游端口模式")
  }
  if CoreVerifyCache.shared.isVerified(core) { return }
  let arch = (try? Resident.output("/usr/bin/lipo", ["-archs", core])) ?? ""
  guard arch.split(whereSeparator: \.isWhitespace).contains("arm64") else {
    throw Problem("代理内核不支持 arm64 架构")
  }
  let verify = Process()
  verify.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
  verify.arguments = [
    "--verify", "--strict",
    "-R=anchor apple generic and certificate leaf[subject.OU] = \"JPH3Z7PPBB\" and identifier \"verge-mihomo\"",
    core,
  ]
  verify.standardError = FileHandle.nullDevice
  try verify.run()
  verify.waitUntilExit()
  guard verify.terminationStatus == 0 else { throw Problem("内核签名或身份不匹配") }
  CoreVerifyCache.shared.markVerified(core)
}
struct CoreDiagnosticInfo: Equatable {
  let path: String
  let exists: Bool
  let arm64: Bool
  let signed: Bool
  let version: String
  let summary: String
}
func inspectCore(_ core: String) -> CoreDiagnosticInfo {
  guard fm.isExecutableFile(atPath: core) else {
    return CoreDiagnosticInfo(
      path: core, exists: false, arm64: false, signed: false, version: "",
      summary: "未检测到可信独立内核（可在设置中选择内核路径，或直接使用上游端口模式）")
  }
  if let cached = CoreVerifyCache.shared.cachedInfo(for: core) {
    return cached
  }
  let arch = (try? Resident.output("/usr/bin/lipo", ["-archs", core])) ?? ""
  let isArm64 = arch.split(whereSeparator: \.isWhitespace).contains("arm64")
  let isSigned = (try? verifyCore(core)) != nil
  let rawVer = (isSigned && isArm64 ? ((try? Resident.output(core, ["-v"])) ?? "") : "")
    .split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
  let cleanVer = String(rawVer.prefix(64))
  let summary: String
  if isSigned && isArm64 {
    summary = "已核验可信内核（arm64）" + (cleanVer.isEmpty ? "" : " · \(cleanVer)")
  } else if !isArm64 {
    summary = "内核非 arm64 架构，已拒绝使用"
  } else {
    summary = "内核签名校验未通过，已拒绝使用"
  }
  let info = CoreDiagnosticInfo(
    path: core, exists: true, arm64: isArm64, signed: isSigned, version: cleanVer, summary: summary)
  CoreVerifyCache.shared.storeInfo(info, for: core)
  return info
}
func redactSensitiveLog(_ raw: String) -> String {
  var out = raw.replacingOccurrences(of: #"https?://[^\s\)\]]+"#, with: "[链接已脱敏]", options: .regularExpression)
  // Mask any literal IPv4 address outside 127.x.x.x so personal/public IPs never leak into logs.
  let regex = try? NSRegularExpression(pattern: #"\b(?!127\.)(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"#)
  if let regex {
    let range = NSRange(out.startIndex..., in: out)
    out = regex.stringByReplacingMatches(in: out, options: [], range: range, withTemplate: "[IP已隐藏]")
  }
  return out
}

struct TakeoverContext {
  let snapshot: PriorNetworkSnapshot
  let capturedAt: Date
}

enum GroupRuntimeState: String {
  case idle = "idle"
  case startingVerify = "starting_verify"
  case protected = "protected"
  case manualDirect = "manual_direct"
  case warning = "warning"
  case blocked = "blocked"
  case recovering = "recovering"
  case leaseExpired = "lease_expired"
  case stopped = "stopped"
}

struct ProbeContext {
  let epoch: UUID
  let lineIndex: Int
  let groupGeneration: UInt64
  let leaseGeneration: UUID?
  let token: UUID
  let operatingMode: String
  let nodeIdentity: String?
  let baselineRevision: Int
  let upstreamOwner: PortOwner?
  let expected: ExitPair?
  let lockedCountry: String?
}

let isolatedTestMode =
  (Bundle.main.bundleIdentifier == nil && CommandLine.arguments.contains("--isolated-tests"))

final class Session {
  let engine = Engine(), monitor = NWPathMonitor()
  var replacements = [Int:(Engine, Plan)]()
  var countryDraft = [Int:String]()
  // A background attempt must never lock the manual controls.
  var fallbackID: UUID?
  var hotSwitchID: UUID? {
    didSet { if hotSwitchID != nil { fallbackID = nil } }
  }
  var initialSwitchProbe: UUID?
  var manualTarget: (line: Int, name: String)?
  var manualError: (line: Int, message: String)?
  var hotBusy: Bool { hotSwitchID != nil }
  var activeUpdateCancel: UpdateCancellationToken?
  var runtimeUpdatePhase: UpdatePhase = .idle
  var pendingCorruptMessage: String?
  var acknowledgedUnknownPorts = Set<Int>()
  var phaseDeadline = ContinuousClock.now
  var installingSince: ContinuousClock.Instant?
  var installOperationID: UUID?
  var installDeadline: ContinuousClock.Instant?
  var activeLeaseGenerations = [Int: UUID]()
  // B03: Independent fixed-route auto-reconnect state machine + Multi-subscription Keychain vault + GitHub auto-updater.
  let reconnect = ReconnectController()
  lazy var vault = SubscriptionVault(directory: directory)
  lazy var autoUpdater = AutoUpdateCoordinator()
  var rebuildingTakeoverTxID: String?
  var pendingReconnectIntent: FrozenRouteIntent?
  var lastStartupHealth: StartupHealthReport?
  var vaultLoadError: String?
  var observeEnabled = false

  var effectiveCorePath: String {
    if let envCore = ProcessInfo.processInfo.environment["ROUTER_CORE_PATH"],
      fm.isExecutableFile(atPath: envCore)
    {
      return envCore
    }
    if let custom = profile.customCorePath, !custom.isEmpty, fm.isExecutableFile(atPath: custom) {
      return custom
    }
    return previewCore
  }

  var activeProxyStore: ProxySystemStore {
    if isolatedTestMode, let s = testProxyStore { return s }
    return RuntimeEnv.defaultSystemProxyStore
  }

  func currentRoutes() -> Set<String> {
    if isolatedTestMode, let hook = testRoutesProvider { return hook() }
    return RuntimeEnv.currentRoutes()
  }

  func currentVPNInventory() throws -> VPNInventory {
    if isolatedTestMode, let hook = testVPNProvider { return try hook() }
    return try RuntimeEnv.currentVPNInventory()
  }

  func currentProfileFingerprint() -> String {
    FrozenRouteIntent.fingerprint(for: profile, sourceIDs: sourceIDs)
  }

  var autoReconnectPending: Bool { reconnect.isPending }
  var autoReconnectAttempt: Int { reconnect.attempt }
  var autoReconnectReason: String { reconnect.statusText }
  var autoReconnectExhausted: Bool { reconnect.isExhausted }
  var autoReconnectPhase: String { reconnect.phase.rawValue }

  func cancelActiveUpdate(_ why: String) {
    activeUpdateCancel?.cancel(why)
  }

  func cancelAutoReconnect() {
    reconnect.noteUserStop()
    pendingReconnectIntent = nil
    rebuildingTakeoverTxID = nil
  }

  func captureFrozenRouteIntent() -> FrozenRouteIntent? {
    let bindings = isPortMode ? ((try? currentUpstreamBindings()) ?? [:]) : [:]
    let txID = takeoverContext?.snapshot.txID ?? (try? ProxyReceipt.loadValidated(from: takeover.receipt))?.txID
    let wasOwned = takeover.pending || handoff != nil
    let driftBlocked = blockedGroups.union(reconnect.driftSuppressedLines)
    return reconnect.captureIntent(
      operatingMode: isPortMode ? "port" : "subscription",
      wasOwnedTakeover: wasOwned,
      takeoverTxID: txID,
      sourceIDs: sourceIDs,
      profile: profile,
      upstreamBindings: bindings,
      upstreamOwners: upstreamOwners,
      baselineRevision: baselineRevision,
      driftBlockedLines: driftBlocked,
      manualDirectLines: directGroups)
  }

  func handleSystemWillSleep() {
    japanDeadline = nil
    invalidateExternal()
    cancelActiveUpdate("系统即将睡眠，已即时中止更新传输")
    guard plan != nil else { return }
    let intent = captureFrozenRouteIntent()
    reconnect.enterSleep(intent: intent)
    stop("系统即将睡眠 · 唤醒后将自动恢复原固定线路", source: .systemEvent, errorCode: .sleepWake, preserveReconnect: true)
  }

  func handleSystemDidWake() {
    japanDeadline = nil
    invalidateExternal()
    cancelActiveUpdate("系统刚唤醒，已中止旧更新传输")
    autoUpdater.handleWake()
    if plan != nil {
      let intent = captureFrozenRouteIntent()
      stop("系统唤醒 · 将重新核验并恢复原固定线路", source: .systemEvent, errorCode: .sleepWake, preserveReconnect: true)
      if let intent {
        reconnect.triggerReconnect(
          intent: intent, trigger: .sleepWake, reason: "系统唤醒",
          currentFingerprint: currentProfileFingerprint(),
          executeAttempt: { [weak self] frozen, attempt in self?.executeReconnectAttempt(frozen, attempt: attempt) })
      }
      return
    }
    reconnect.handleWake(
      currentFingerprint: currentProfileFingerprint(),
      executeAttempt: { [weak self] frozen, attempt in self?.executeReconnectAttempt(frozen, attempt: attempt) })
    changed?()
    writeHealth()
  }

  func triggerFixedRouteReconnect(trigger: ReconnectTrigger, reasonText: String, frozenIntent: FrozenRouteIntent?) {
    guard !snapshot, !RuntimeEnv.isCandidate, !damaged, let intent = frozenIntent else { return }
    reconnect.triggerReconnect(
      intent: intent, trigger: trigger, reason: reasonText,
      currentFingerprint: currentProfileFingerprint(),
      executeAttempt: { [weak self] frozen, attempt in self?.executeReconnectAttempt(frozen, attempt: attempt) })
    if reconnect.isPending {
      audit.record(source: .systemEvent, action: .reconnectScheduled, fromState: auditState, toState: auditState)
      log(reconnect.statusText)
    } else if reconnect.isExhausted {
      audit.record(source: .systemEvent, action: .reconnectExhausted, fromState: auditState, toState: auditState)
      log("警告 · " + reconnect.statusText)
    }
    writeHealth()
  }

  func executeReconnectAttempt(_ intent: FrozenRouteIntent, attempt: Int) {
    guard !snapshot, !RuntimeEnv.isCandidate, !damaged else { return }
    guard plan == nil, !installing else {
      reconnect.onAttemptFailed(
        error: "入口仍忙碌，等待下一轮重试", fatalNoRetry: false,
        currentFingerprint: currentProfileFingerprint(),
        executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
      return
    }
    guard intent.profileFingerprint == currentProfileFingerprint() else {
      reconnect.noteConfigChanged(currentFingerprint: currentProfileFingerprint())
      log("配置已变更，已取消原固定线路自动重连")
      return
    }
    if !(isolatedTestMode && testSkipEnvCheck), path?.status != .satisfied {
      reconnect.onAttemptFailed(
        error: "网络尚未就绪", fatalNoRetry: false,
        currentFingerprint: currentProfileFingerprint(),
        executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
      log(reconnect.statusText)
      writeHealth()
      return
    }
    // Verify original upstream owner / port BEFORE starting if in port mode.
    if intent.operatingMode == "port" {
      for (port, oldOwner) in intent.upstreamOwners {
        guard isPortListening(port) else {
          reconnect.onAttemptFailed(
            error: "原上游端口 :\(port) 尚未恢复监听", fatalNoRetry: false,
            currentFingerprint: currentProfileFingerprint(),
            executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
          log(reconnect.statusText)
          writeHealth()
          return
        }
        let nowOwn = currentOwner(of: port)
        let cmp = PortOwner.compare(old: oldOwner, now: nowOwn)
        if cmp == .verifiedChanged || cmp == .multiListenerConflict || cmp == .lostVisibility {
          reconnect.onAttemptFailed(
            error: "原上游端口 :\(port) 已被其他进程占用或身份变化，已拒绝自动重连", fatalNoRetry: true,
            currentFingerprint: currentProfileFingerprint(),
            executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
          log("警告 · " + reconnect.statusText)
          writeHealth()
          return
        }
      }
    }
    // Check takeover transaction ownership if originally in system-proxy takeover mode.
    if intent.wasOwnedTakeover {
      if takeover.pending {
        guard let rec = try? ProxyReceipt.loadValidated(from: takeover.receipt),
          !rec.isLegacy,
          let expectedTx = intent.takeoverTxID, rec.txID == expectedTx
        else {
          reconnect.onAttemptFailed(
            error: "原接管事务收据缺失或不匹配，已拒绝自动重建", fatalNoRetry: true,
            currentFingerprint: currentProfileFingerprint(),
            executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
          log("警告 · " + reconnect.statusText)
          writeHealth()
          return
        }
        let store = activeProxyStore
        let stillOwned = rec.originals.keys.allSatisfy { id in
          guard let cur = store.readService(id: id) else { return false }
          return ProxyReceipt.owns(cur)
        }
        guard stillOwned, store.dynamicProxy().map(ProxyReceipt.owns) == true else {
          warn("ownership", "重连期间系统代理已由其他网络接管，浏览器等应用不再受固定出口保护。请核查当前 VPN。")
          reconnect.onAttemptFailed(
            error: "系统代理已被外部修改，已禁止自动重连", fatalNoRetry: true,
            currentFingerprint: currentProfileFingerprint(),
            executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
          log("警告 · " + reconnect.statusText)
          writeHealth()
          return
        }
        // Safe controlled core rebuild while keeping the exact original takeover transaction!
        rebuildingTakeoverTxID = expectedTx
        pendingReconnectIntent = intent
        if let snap = rec.priorSnapshot {
          takeoverContext = TakeoverContext(snapshot: snap, capturedAt: Date())
          claimedSystemProxyPort = snap.claimedPort
        }
        handoff = nil
        do {
          try start(rebuildingOwnedTakeover: true)
        } catch {
          rebuildingTakeoverTxID = nil
          pendingReconnectIntent = nil
          let msg = (error as? Problem)?.errorDescription ?? "重建受控内核失败"
          let fatal = msg.contains("签名") || msg.contains("身份") || msg.contains("冲突")
          reconnect.onAttemptFailed(
            error: msg, fatalNoRetry: fatal,
            currentFingerprint: currentProfileFingerprint(),
            executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
          log(reconnect.statusText)
          writeHealth()
        }
        return
      }
    }
    // Local-only mode or clean post-rollback takeover restart: propagate errors directly (never swallow!).
    pendingReconnectIntent = intent
    startLocal = !intent.wasOwnedTakeover
    do {
      try resumeStartThrowing()
    } catch {
      pendingReconnectIntent = nil
      handoff = nil
      claimedSystemProxyPort = nil
      takeoverContext = nil
      let msg = (error as? Problem)?.errorDescription ?? "原固定线路仍不可用"
      let fatal = msg.contains("身份") || msg.contains("漂移") || msg.contains("抢占") || msg.contains("配置")
      reconnect.onAttemptFailed(
        error: msg, fatalNoRetry: fatal,
        currentFingerprint: currentProfileFingerprint(),
        executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
      log(reconnect.statusText)
      writeHealth()
    }
  }

  func retryReconnectNow() throws {
    try reconnect.retryNow(
      currentFingerprint: currentProfileFingerprint(),
      executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
    log(reconnect.statusText)
    writeHealth()
  }
  var directGroups = Set<Int>()
  var testingCountry = false
  var trials = [String:(binding:Binding, result:String, until:ContinuousClock.Instant)]()
  var profile = Profile(), catalogs = [[String: Node](), [String: Node]()]
  var upstreams = [UpstreamEntry]()
  var scanningUpstreams = false
  var claimedSystemProxyPort: Int?
  var takeoverContext: TakeoverContext?
  var startPhase = "idle"
  var upstreamOwners = [Int: PortOwner]()
  var blockedGroups = Set<Int>()
  var blockedReasons = [Int: String]()
  var expiredGroups = Set<Int>()
  var recoveringGroups = Set<Int>()
  var fallbackCursor = [Int: Int]()
  var nextFallback = [Int: ContinuousClock.Instant]()
  var nextRepair = [Int: ContinuousClock.Instant]()
  var failedChildren = Set<Int>()
  var probeTimeouts = [Int: Int]()
  var probeWarnings = [Int: String]()
  var driftCandidates = [Int: ExitPair]()
  var probeContexts = [Int: ProbeContext]()
  var groupGenerations = [UInt64](repeating: 1, count: 3)
  var baselineRevision = 1
  var groupLastVerified = [Int: Date]()
  var pendingUpdate: PendingUpdateRecord?
  // Test hooks honored strictly when isolatedTestMode is true (never active in app bundles).
  var testProbeSingle: ((Plan, Int, Plan?) throws -> ExitPair)?
  var testProbeAll: ((Plan, Set<String>, [Int: Plan]) throws -> [String: ExitPair])?
  var testOwnerOf: ((Int) -> PortOwner)?
  var testListening: ((Int) -> Bool)?
  #if OFFLINE_GUARD_TESTS
  var offlineSwitchSamples: (Plan, ExitPair, ExitPair)?
  #endif
  var testSkipEnvCheck = false
  var testAskAnswer: ((String, String) -> Bool)?
  var testProxyStore: ProxySystemStore?
  var testRoutesProvider: (() -> Set<String>)?
  var testVPNProvider: (() throws -> VPNInventory)?
  var testForceRollbackUnsafe = false
  var testAutoReclaimOnHijack = false
  #if OFFLINE_GUARD_TESTS
  var beforeMockReclaim: (() -> Void)?
  #endif
  private var hijackReclaimTimes = [ContinuousClock.Instant]()
  var reclaimToken: UpdateCancellationToken?
  var reclaimingProxy: Bool { reclaimToken != nil }
  var releaseAfterReclaim: AuditSource?
  var ownershipLost = false
  var criticalNotice: ((String) -> Void)?
  private var proxyWatch: ProxyWatch?
  private var idleProxyWarning: String?
  private var lastExternalChanges = [String]()
  private var probeRetryAt = [Int: ContinuousClock.Instant]()
  private var pathBeforeChange: NWPath?
  private var routeSampleID = UUID()
  private var pathRecheckPending = false
  private(set) var routeUnconfirmed = false
  private var lastPathProof = ContinuousClock.now.advanced(by: .seconds(-10))
  private var lastNotice = [String: ContinuousClock.Instant]()
  func warn(_ key: String, _ text: String) {
    let now = ContinuousClock.now
    if let until = lastNotice[key], now < until { return }
    lastNotice[key] = now.advanced(by: .seconds(30))
    criticalNotice?(redactSensitiveLog(text))
  }
  private var bootAutoTakeoverPending = false
  private var nextSourceRetry = ContinuousClock.now
  private var bootRetryAt = ContinuousClock.now
  private var bootConnecting = false
  var mockSysProxy: Node?
  var cachedVPNInventory: VPNInventory?
  var cachedRoutes: Set<String>?
  var cachedSysProxy: Node?
  private var cachingSystemState = false
  func refreshSystemStateCache() {
    guard !snapshot, !cachingSystemState else { return }
    // B01: Candidate mode strictly reads isolated simulated state, never production system VPN/routes/proxies.
    if RuntimeEnv.isCandidate {
      self.cachedVPNInventory = VPNInventory()
      self.cachedRoutes = ["en0"]
      self.cachedSysProxy = SimulatedSystemProxyStore.shared.dynamicProxy()
      return
    }
    cachingSystemState = true
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let inv = try? VPNInventory.read()
      let routes = VPNInventory.routes()
      let sys = SCDynamicStoreCopyProxies(nil) as? Node
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        self.cachingSystemState = false
        self.cachedVPNInventory = inv
        if self.plan == nil && !self.starting && !self.enabled.isEmpty && self.cachedRoutes != routes
          && routes.contains(where: { $0.hasPrefix("utun") }) {
          self.warn("other-tunnel", "系统默认路由已进入 VPN 隧道，当前未由稳定器接管。请核对浏览器和其他应用的出口。")
        }
        self.cachedRoutes = routes
        self.cachedSysProxy = sys
      }
    }
  }
  var isPortMode: Bool { profile.operatingMode == "port" }
  var auditState: AuditState {
    if takeover.pending && plan == nil { return .recovery }
    if starting { return .starting }
    if takeover.pending && plan != nil {
      return (blockedGroups.isEmpty && expiredGroups.isEmpty) ? .owned : .ownedDegraded
    }
    if plan != nil {
      return (blockedGroups.isEmpty && expiredGroups.isEmpty) ? .localActive : .localDegraded
    }
    if observation?.tun == true { return .externalTun }
    return .idle
  }
  var stateToken: String { auditState.rawValue }
  func dynamicSelfPorts() -> Set<Int> {
    var set: Set<Int> = [previewPort]
    if let p = plan { set.formUnion(p.ports) }
    for (_, rp) in replacements.values { set.formUnion(rp.ports) }
    return set
  }
  func invalidateGroup(_ i: Int) {
    guard (0..<3).contains(i) else { return }
    groupGenerations[i] &+= 1
    alternateCounts.removeAll()
    probeContexts.removeValue(forKey: i)
    probeRetryAt[i] = nil
    if i == 2 {
      cancelActiveUpdate("浏览器保护线路状态已改变，已即时中止更新传输")
    }
  }
  func groupState(_ i: Int) -> GroupRuntimeState {
    guard (0..<3).contains(i) else { return .idle }
    if plan == nil { return startRequested ? .startingVerify : .idle }
    if recoveringGroups.contains(i) { return .recovering }
    // Block strictly outranks manualDirect and expired states.
    if blockedGroups.contains(i) || engine.relay.isBlocked(i) { return .blocked }
    if !live || pendingFirst { return .startingVerify }
    if directGroups.contains(i) || engine.relay.isDirect(i) { return .manualDirect }
    if expiredGroups.contains(i) || engine.relay.isExpired(i) { return .leaseExpired }
    if ownershipLost || engine.relay.needsProof(i) || probeWarnings[i] != nil { return .warning }
    if engine.relay.linePermitted(i) { return .protected }
    return .stopped
  }
  func confirmPrompt(_ title: String, _ detail: String) -> Bool {
    if isolatedTestMode, let hook = testAskAnswer { return hook(title, detail) }
    return ask(title, detail)
  }
  func currentOwner(of port: Int) -> PortOwner {
    if isolatedTestMode, let hook = testOwnerOf { return hook(port) }
    return UpstreamDiscovery.owner(of: port)
  }
  func isPortListening(_ port: Int) -> Bool {
    if isolatedTestMode, let hook = testListening { return hook(port) }
    return listening(port)
  }
  func allEnabledInactive() -> Bool {
    let indices = (0..<3).filter { enabled.contains(groups[$0]) }
    guard !indices.isEmpty else { return false }
    let expired = engine.relay.expiredLines(indices).union(expiredGroups)
    return indices.allSatisfy {
      blockedGroups.contains($0) || engine.relay.isBlocked($0) || expired.contains($0)
    }
  }
  func allEnabledBlocked() -> Bool {
    let indices = (0..<3).filter { enabled.contains(groups[$0]) }
    return !indices.isEmpty && indices.allSatisfy { blockedGroups.contains($0) || engine.relay.isBlocked($0) }
  }
  func buildUpdateTransportContext(targetVersion: String? = nil) throws -> UpdateTransportContext {
    let txID = UUID().uuidString
    if let plan {
      guard !ownershipLost && !reclaimingProxy && live && !pendingFirst && !starting && !installing && !hotBusy && engine.child?.isRunning == true else {
        throw Problem("稳定器尚未就绪或正在切换，暂不可检查/下载更新")
      }
      let gState = groupState(2)
      guard gState == .protected || gState == .warning,
        !blockedGroups.contains(2), !directGroups.contains(2), !expiredGroups.contains(2),
        driftCandidates[2] == nil,
        engine.relay.linePermitted(2), !engine.relay.isBlocked(2), !engine.relay.isDirect(2),
        plan.ports.indices.contains(2)
      else {
        throw Problem("浏览器保护线路当前不可用（\(gState.rawValue)），已拒绝改选其他分组或直连更新")
      }
      var extPort: Int?
      var extOwner: PortOwner?
      var resolvedNodeID: String?
      if isPortMode {
        // P0-04: NEVER swallow binding errors with try? — missing binding rejects update!
        let bindings = try currentUpstreamBindings()
        guard let spec = bindings[2] else {
          throw Problem("浏览器上游端口未绑定，已拒绝更新（不会改选其他组或直连）")
        }
        guard isPortListening(spec.port) else {
          throw Problem("浏览器上游端口已断开，无法更新")
        }
        let nowExt = currentOwner(of: spec.port)
        guard let oldOwner = upstreamOwners[spec.port] else {
          throw Problem("浏览器上游监听属主尚未记录，已拒绝更新")
        }
        // P0-04: high-security updates accept ONLY .verifiedSame (never .unknownBoth!).
        guard PortOwner.compare(old: oldOwner, now: nowExt) == .verifiedSame else {
          throw Problem("浏览器上游监听身份变化或不可核实，已拒绝更新（不会回退直连或他组）")
        }
        extPort = spec.port
        extOwner = nowExt
        resolvedNodeID = "port:\(spec.port):\(spec.scheme)"
      } else {
        resolvedNodeID = profile.pins[2]?.identity
      }
      guard let nodeID = resolvedNodeID, !nodeID.isEmpty else {
        throw Problem("浏览器线路节点身份缺失，已拒绝更新")
      }
      // B07: Require valid active lease on Browser line 2 and verified live child PID (never skip when child == nil).
      guard engine.relay.lineRemainingSeconds(2) > 0, engine.relay.lineLeaseGeneration(2) != nil else {
        throw Problem("浏览器保护线路缺少有效租约，已拒绝更新")
      }
      let effectivePlan = replacements[2]?.1 ?? plan
      let internalPort = effectivePlan.ports[2]
      let internalOwner = currentOwner(of: internalPort)
      guard internalOwner.isTrustworthyForAutoRollback else {
        throw Problem("浏览器内部通道属主不可核实，已拒绝更新")
      }
      let expectedChild = (replacements[2]?.0 ?? engine).child
      if !(isolatedTestMode && testOwnerOf != nil) {
        guard let child = expectedChild, child.isRunning, child.processIdentifier > 1 else {
          throw Problem("受控内核进程缺失或已退出，已拒绝更新")
        }
        guard internalOwner.pid == child.processIdentifier else {
          throw Problem("浏览器内部通道属主与受控内核进程不符，已拒绝更新")
        }
      }
      let proxy = try Online.resolveProxy(
        selfPorts: [],
        excludedControllers: [],
        internalBrowserPort: internalPort,
        internalOwner: internalOwner,
        systemProxyStore: activeProxyStore)
      return UpdateTransportContext(
        txID: txID,
        operatingMode: isPortMode ? "port" : "subscription",
        sessionEpoch: epoch,
        lineIndex: 2,
        groupGeneration: groupGenerations[2],
        lineRouteVersion: engine.relay.lineRouteVersion(2),
        proxy: proxy,
        internalAuthPassword: effectivePlan.password,
        externalUpstreamPort: extPort,
        externalUpstreamOwner: extOwner,
        nodeIdentity: nodeID,
        baselineRevision: baselineRevision,
        targetVersion: targetVersion)
    }
    guard !takeover.pending && !starting && !installing else {
      throw Problem("当前处于恢复或启动状态，暂不可更新")
    }
    // B07 & Section 3.5: In idle port mode, prefer user's explicit Browser upstream port binding (never swallow error).
    let preferred: Int?
    if isPortMode {
      let bindings = try currentUpstreamBindings()
      guard let browserPort = bindings[2]?.port else {
        throw Problem("上游端口模式未绑定浏览器上游端口，已拒绝更新（不会静默改选其他本地代理）")
      }
      preferred = browserPort
    } else {
      preferred = nil
    }
    let proxy = try Online.resolveProxy(
      preferredPort: preferred,
      strictPreferred: isPortMode,
      selfPorts: dynamicSelfPorts(),
      excludedControllers: UpstreamDiscovery.dynamicExcludedControllers(),
      systemProxyStore: activeProxyStore)
    guard proxy.owner.isTrustworthyForAutoRollback else {
      throw Problem("当前代理端口属主不可核实（privileged/unknown），已拒绝高安全更新操作")
    }
    return UpdateTransportContext(
      txID: txID,
      operatingMode: "idle_external",
      sessionEpoch: epoch,
      lineIndex: nil,
      groupGeneration: 0,
      lineRouteVersion: 0,
      proxy: proxy,
      internalAuthPassword: nil,
      externalUpstreamPort: nil,
      externalUpstreamOwner: nil,
      nodeIdentity: nil,
      baselineRevision: baselineRevision,
      targetVersion: targetVersion)
  }
  func validateUpdateTransport(_ ctx: UpdateTransportContext) throws {
    guard epoch == ctx.sessionEpoch else {
      throw Problem("会话状态已变化，请重新检查更新")
    }
    guard baselineRevision == ctx.baselineRevision else {
      throw Problem("出口基准已更新，请重新检查更新")
    }
    if let line = ctx.lineIndex {
      guard plan != nil, live, !pendingFirst, !hotBusy,
        groupGenerations[line] == ctx.groupGeneration,
        engine.relay.lineRouteVersion(line) == ctx.lineRouteVersion,
        !blockedGroups.contains(line), !directGroups.contains(line), !expiredGroups.contains(line),
        !engine.relay.isBlocked(line), !engine.relay.isDirect(line),
        engine.relay.linePermitted(line)
      else {
        throw Problem("更新所用受保护线路已变化或阻断，已中止更新（未改选其他组或直连）")
      }
      guard let expectedNodeID = ctx.nodeIdentity, !expectedNodeID.isEmpty else {
        throw Problem("更新会话缺少节点身份锁定，已中止")
      }
      let curID: String?
      if isPortMode {
        let bindings = try currentUpstreamBindings()
        curID = bindings[line].map { "port:\($0.port):\($0.scheme)" }
      } else {
        curID = profile.pins[line]?.identity
      }
      guard let actualNodeID = curID, actualNodeID == expectedNodeID else {
        throw Problem("更新所用线路节点身份已改变，请重新检查更新")
      }
      if isPortMode {
        guard let extPort = ctx.externalUpstreamPort, let extOld = ctx.externalUpstreamOwner else {
          throw Problem("端口模式更新会话缺少外部上游锁定，已中止")
        }
        guard isPortListening(extPort),
          PortOwner.compare(old: extOld, now: currentOwner(of: extPort)) == .verifiedSame
        else {
          throw Problem("外部真实上游端口已断开、换主或不可核实，已中止更新")
        }
      }
    } else {
      guard plan == nil, !takeover.pending else {
        throw Problem("运行模式已切换，请重新检查更新")
      }
    }
    try Online.verifyProxyUnchanged(ctx.proxy, ownerLookup: currentOwner(of:))
  }
  lazy var audit = AuditLog(directory: directory, enabled: !snapshot)
  func activeBaseline(_ id: String) -> ExitPair? {
    isPortMode ? profile.upstreamBaseline?[id] : profile.expected[id]
  }
  var sourceURLs = [URL?](repeating: nil, count: 2)
  var sources = [Subscription]()
  var sourceIDs = ["", ""]
  var sourceIssue = ["", ""]
  var scanning = false, scanningDomestic = false
  var localApps = DomesticApp.placeholders
  private let domesticBypassLock = NSLock()
  private var liveAllowedDomesticApps = [DomesticApp]()
  func refreshLiveDomesticBypass() {
    let allowed = localApps.filter { $0.enabled(profile) && $0.url != nil }
    domesticBypassLock.lock()
    liveAllowedDomesticApps = allowed
    domesticBypassLock.unlock()
  }
  func snapshotLiveDomesticApps() -> [DomesticApp] {
    domesticBypassLock.lock()
    defer { domesticBypassLock.unlock() }
    return liveAllowedDomesticApps
  }
  var nodes: [String: Node] {
    profile.dual == true ? catalogs[0].merging(catalogs[1]) { first, _ in first } : catalogs[0]
  }
  var plan: Plan?
  var handoff: PreviousVPN?
  var installing = false
  // Per-process intent only. Never serialize it into the profile or the login job.
  static func requestsJapan(_ args: [String]) -> Bool {
    args == ["--takeover-japan-once"]
      || args == ["--background", "--supervised", "--takeover-japan-once"]
  }
  var savedOnce = false
  var acceptanceUntil: ContinuousClock.Instant?
  // Two-class rollback check using ONLY the true captured PriorNetworkSnapshot (never target/expected).
  var priorMatches: Bool {
    guard let ctx = takeoverContext else { return false }
    let snap = ctx.snapshot
    guard let port = snap.claimedPort else { return false }
    let targetExit = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
    return RollbackPolicy.canRollbackSteadyState(
      snapshot: snap,
      targetExit: targetExit,
      nowOwner: currentOwner(of: port),
      isListening: isPortListening(port))
  }
  static func canRollback(transition: Bool, acceptance: ContinuousClock.Instant?, sameExit: Bool, hasContext: Bool, ownerSafe: Bool) -> Bool {
    guard hasContext, ownerSafe else { return false }
    if transition { return true }
    // Steady-state NEVER blindly rolls back based on a 90s acceptance timer; requires proven sameExit.
    return sameExit
  }
  var japanDeadline: ContinuousClock.Instant?
  // Strict P1-05: ALL enabled lines must be protected with live remaining leases and zero warnings/drifts/expiries.
  var independentVerified: Bool {
    let targetBaseline = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
    let activeIndices = (0..<3).filter { enabled.contains(groups[$0]) }
    guard !activeIndices.isEmpty else { return false }
    return takeover.pending && !ownershipLost && !reclaimingProxy && directGroups.isEmpty && blockedGroups.isEmpty && expiredGroups.isEmpty
      && probeWarnings.isEmpty && driftCandidates.isEmpty && live && !pendingFirst
      && engine.relay.flowing && engine.child?.isRunning == true
      && enabled == Set(groups.prefix(3))
      && activeIndices.allSatisfy { groupState($0) == .protected && engine.relay.lineRemainingSeconds($0) > 0 }
      && matches(targetBaseline, measured, enabled)
  }
  func beginJapanOnce() {
    guard !snapshot, !damaged, autoProbe, profile.externalBaseline?.count == 4,
      !takeoverInUse, plan == nil, !starting, !switching, denied.isEmpty
    else { failStart("日本接管前置条件不满足，未更改网络"); return }
    japanDeadline = ContinuousClock.now.advanced(by: .seconds(90))
    log("正在复核日本 IPv4 线路 · 本次启动有效")
  }
  func checkJapanOnce() {
    guard let until = japanDeadline else { return }
    guard ContinuousClock.now < until, !damaged, denied.isEmpty, !switching,
      plan == nil, !takeoverInUse, !starting, !lostCore, autoProbe
    else {
      japanDeadline = nil
      failStart("本次日本接管已取消，未切换网络")
      return
    }
    guard rounds > 0, !externalChecking, !sampling, !scanning, !scanningDomestic,
      path != nil else { return }
    japanDeadline = nil
    guard armed, alert == nil, external.count == 4, external == profile.externalBaseline,
      path?.status == .satisfied else {
      failStart("原线路 IPv4 核验未通过，未切换网络")
      return
    }
    do {
      if savedOnce {
        try validateSelectedJapan()
        try setEnabled(true)
      } else { _ = try handle("/api/toggle", ["mode": "japan", "enable": "1"]) }
    }
    catch { failStart((error as? Problem)?.errorDescription ?? "日本接管未完成") }
  }
  var exclusiveRequested = false
  var startRequested = false, startLocal = false
  var starting: Bool { startRequested || (plan != nil && (!live || pendingFirst)) }
  var startDeadline = ContinuousClock.now
  var startError: String?
  var firstSample = [String: ExitPair]()

  var takeoverInUse: Bool { handoff != nil || takeover.pending }
  var epoch = UUID(), checking = false, live = false
  var measured = [String: ExitPair]()
  var reason = "未启动 · 仅保护显式接入的 TCP"
  var events = [String]()
  var updated = Date.distantPast
  var path: NWPath?
  var enabled: Set<String> {
    if isPortMode {
      let bindings = (try? currentUpstreamBindings()) ?? [:]
      return Set(groups.indices.prefix(3).compactMap { bindings[$0] == nil ? nil : groups[$0] })
    }
    return Set(groups.indices.prefix(3).compactMap { profile.pins[$0] == nil ? nil : groups[$0] })
  }
  let directory =
    (snapshot || isolatedTestMode)
    ? fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    : RuntimeEnv.dataDirectoryURL
  var file: URL { directory.appendingPathComponent("policy.json") }
  var backup: URL { directory.appendingPathComponent("previous.json") }
  var damaged = false
  var watcher: CoreWatch?
  var activity: NSObjectProtocol?
  var lostCore = false
  func coreExited() {
    if takeoverInUse { return }
    lostCore = true
    if plan == nil && autoProbe { warn("external-core", "Clash 内核已退出，外部出口无法确认，请检查当前网络。") }
    invalidateExternal()
    observation = nil
    nextSample = .now
    // Local-only / Qianmo independent mode does NOT depend on an external Clash process.
    if plan != nil && !isPortMode {
      log("提示 · 外部 Clash 内核已退出；独立本地入口继续运行（未受影响）")
    } else if plan == nil {
      log("警告 · Clash 内核退出，可能发生直连。请暂停联网并检查 TUN")
    }
    writeHealth()
  }
  var changed: (() -> Void)?
  init(observe: Bool = true) {
    engine.relay.onSuspend = { [weak self] in
      self?.cancelActiveUpdate("本机入口已暂停，已即时中止更新传输")
    }
    engine.relay.onLineExpired = { [weak self] listenerID, line, routeVersion, expiredLeaseGen in
      guard let self, self.plan != nil, self.live, !self.pendingFirst,
        self.engine.relay.currentListenerID == listenerID,
        self.engine.relay.lineRouteVersion(line) == (routeVersion &+ 1),
        self.engine.relay.isLastExpiredLease(line, gen: expiredLeaseGen),
        self.engine.relay.isExpired(line)
      else { return }
      self.activeLeaseGenerations.removeValue(forKey: line)
      if !self.blockedGroups.contains(line), !self.directGroups.contains(line) {
        self.expiredGroups.insert(line)
        self.invalidateGroup(line)
        self.audit.record(
          source: .tick, action: .leaseExpired,
          fromState: .flowing, toState: .expired,
          errorCode: .leaseExpired, lineIndex: line)
        let recovery = self.isPortMode ? "请检查上游端口后恢复本组" : "网络恢复后自动复核"
        self.warn("expiry-\(line)", "\(labels[line])未能在 90 秒内完成出口复核，" + recovery)
        self.log("警告 · \(labels[line])租约已过期，" + recovery)
        self.writeHealth()
      }
    }
    engine.relay.onListenerFailed = { [weak self] listenerID in
      guard let self, self.plan != nil, self.engine.relay.currentListenerID == listenerID else { return }
      let frozen = self.captureFrozenRouteIntent()
      self.stop("警告 · 本机入口监听器异常退出，已关闭", source: .systemEvent, errorCode: .coreOrLeaseLost, preserveReconnect: true)
      self.triggerFixedRouteReconnect(trigger: .listenerFailed, reasonText: "本机监听异常退出", frozenIntent: frozen)
    }
    guard !snapshot, observe else { return }
    observeEnabled = true
    if fm.fileExists(atPath: file.path) {
      do {
        profile = try decode(file)
        // Section 5.3: Create a one-time pre-upgrade safety backup before modifying config under a new version.
        createPreUpgradeBackupIfNeeded()
      } catch {
        damaged = true
        reason = "配置损坏 · 请从菜单栏恢复"
      }
    }
    // Load saved multi-subscription vault before health evaluation.
    let vaultLoad = vault.loadAll()
    vaultLoadError = vaultLoad.error
    if !vaultLoad.records.isEmpty {
      let savedSubs = vaultLoad.records.map { $0.asSubscription(fallbackDir: directory) }
      restoreSources(savedSubs)
    }
    // P1-01 & Section 3.6: idempotent WAL reconciliation (including failed new-version `.activating` rollback).
    let reconciled = MacUpdate.reconcileOnStartup(in: directory)
    switch reconciled {
    case .none:
      pendingUpdate = nil
      pendingCorruptMessage = nil
    case .corrupt(let msg):
      pendingUpdate = nil
      pendingCorruptMessage = msg
      log("警告 · 更新事务记录损坏（\(msg)），请打开更新窗口清理后再重试")
    case .loaded(let rec):
      pendingUpdate = rec
      pendingCorruptMessage = nil
    }
    // Section 3.6: 7-point startup health check before confirming newly activated update!
    let health = evaluateStartupHealth()
    lastStartupHealth = health
    if pendingCorruptMessage == nil && health.passed {
      do {
        if try MacUpdate.confirmActivatedIfCurrent(in: directory, health: health) {
          pendingUpdate = MacUpdate.loadPending(in: directory)
          audit.record(source: .startup, action: .updateActivated, fromState: .pendingSwitch, toState: .completed)
          log("新版 v\(MacUpdate.current) 已通过全部启动自检并激活")
        }
      } catch {
        log("提示 · 新版启动确认未完成（\(error.localizedDescription)）")
      }
    }
    autoProbe = profile.periodicEnabled == true && profile.externalBaseline != nil
    // B01: Candidate mode NEVER connects to production Clash unix socket via CoreWatch.
    if !RuntimeEnv.isCandidate {
      if !isolatedTestMode {
        proxyWatch = ProxyWatch { [weak self] in self?.proxyDidChange() }
      }
      watcher = CoreWatch()
      watcher?.onExit = { [weak self] in self?.coreExited() }
    }
    activity = ProcessInfo.processInfo.beginActivity(
      options: [
        .automaticTerminationDisabled, .suddenTerminationDisabled,
        .userInitiatedAllowingIdleSystemSleep,
      ], reason: "监测本机代理与分流状态")
    monitor.pathUpdateHandler = { [weak self] next in
      guard let self else { return }
      let prevPath = self.path
      self.path = next
      guard let old = prevPath, old != next else { return }
      self.invalidateExternal()
      if self.plan != nil, !self.installing, !(self.pendingFirst && self.takeover.pending) {
        // Section 2 Priority 1 #15: debounce short network micro-flaps before stopping & reconnecting.
        if self.pathBeforeChange == nil { self.pathBeforeChange = old }
        let sessionEpoch = self.epoch
        self.reconnect.schedulePathChangeDebounce(delaySeconds: 1.5) { [weak self] in
          guard let self, sessionEpoch == self.epoch else { return }
          let original = self.pathBeforeChange
          self.pathBeforeChange = nil
          guard self.path != original, self.plan != nil, !self.installing, !self.reclaimingProxy,
            !(self.pendingFirst && self.takeover.pending)
          else { return }
          // NWPath can change for DNS or interface metadata while the same
          // fixed exits are healthy. A notification alone must not tear down TCP.
          self.sampleLiveRoute(pathChanged: true)
        }
      }
    }
    monitor.start(queue: .main)
    NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) {
      [weak self] _ in
      self?.handleSystemWillSleep()
    }
    NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) {
      [weak self] _ in
      self?.handleSystemDidWake()
    }
    let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }
    RunLoop.main.add(timer, forMode: .common)
  }
  func createPreUpgradeBackupIfNeeded() {
    let prevVer = profile.lastMigratedVersion ?? "pre-1.10.6"
    guard prevVer != MacUpdate.current, fm.fileExists(atPath: file.path) else { return }
    let safePrev = prevVer.replacingOccurrences(of: #"[^A-Za-z0-9._-]"#, with: "_", options: .regularExpression)
    let backupURL = directory.appendingPathComponent("policy.pre-upgrade-\(safePrev)-to-\(MacUpdate.current).json")
    guard !fm.fileExists(atPath: backupURL.path) else { return }
    guard let data = try? Data(contentsOf: file) else { return }
    let fd = open(backupURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { return }
    data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { return }
      var off = 0
      while off < raw.count {
        let n = write(fd, base.advanced(by: off), raw.count - off)
        if n <= 0 { break }
        off += n
      }
    }
    _ = fchmod(fd, 0o600)
    _ = fsync(fd)
    close(fd)
  }
  func evaluateStartupHealth(plistTarget: URL = Resident.target) -> StartupHealthReport {
    let configOK = !damaged
    let subsOK = (vaultLoadError == nil)
    let kcHealth = vault.secretStore.probeAccess()
    let coreDiag = inspectCore(effectiveCorePath)
    // Core is optional in port mode or before user picks one; if present on disk, it MUST be valid arm64+signed!
    let coreOK = !coreDiag.exists || (coreDiag.arm64 && coreDiag.signed)
    let dataDirOK: Bool = {
      if RuntimeEnv.isCandidate {
        return (try? RuntimeEnv.validateCandidateIsolation()) != nil
      }
      if !fm.fileExists(atPath: directory.path) { return true }
      var st = stat()
      return lstat(directory.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR && st.st_uid == getuid()
    }()
    let daemonOK: Bool = {
      guard let p = pendingUpdate, p.launchAgentUpdated else { return true }
      return Resident.registeredAppPath(at: plistTarget) == p.appPath
    }()
    var issues = [String]()
    if !configOK { issues.append("配置损坏") }
    if !subsOK { issues.append("订阅库损坏") }
    if case .unavailable(let m) = kcHealth { issues.append(m) }
    if !coreOK { issues.append("内核签名或架构异常") }
    if !dataDirOK { issues.append("数据目录异常") }
    if !daemonOK { issues.append("守护引用不匹配") }
    return StartupHealthReport(
      configValid: configOK,
      subscriptionsIntact: subsOK,
      keychainStatus: kcHealth.code,
      coreStatusOK: coreOK,
      dataDirValid: dataDirOK,
      daemonAligned: daemonOK,
      basicInitOK: true,
      detail: issues.isEmpty ? "全部启动自检通过" : issues.joined(separator: "、"))
  }
  func decode(_ url: URL) throws -> Profile {
    let value = try JSONDecoder().decode(Profile.self, from: Data(contentsOf: url))
    if let external = value.externalBaseline {
      _ = try parsePeer(JSONEncoder().encode(external), Set(groups))
    }
    if !value.expected.isEmpty {
      _ = try parsePeer(JSONEncoder().encode(value.expected), Set(value.expected.keys))
    }
    var copy = value
    guard (copy.quarantine ?? []).allSatisfy(groups.indices.contains), copy.pins.count == 4 else {
      throw Problem("配置无效")
    }
    copy.pins = Array(repeating: nil, count: 4)
    _ = try copy.validate([:])
    return value
  }
  func persist(_ next: Profile, restore: Bool = false, verifiedBootReplacement: Bool = false) throws {
    guard !snapshot || interactionCheck, !damaged || restore else { throw Problem("需先恢复配置") }
    try fm.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    func writeStrict0600(_ data: Data, to dest: URL) throws {
      let tmp = directory.appendingPathComponent(".\(dest.lastPathComponent).\(UUID().uuidString).tmp")
      defer { try? fm.removeItem(at: tmp) }
      let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
      guard fd >= 0 else { throw Problem("无法安全写入配置临时文件") }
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
      guard ok, rename(tmp.path, dest.path) == 0 else { throw Problem("配置文件原子落盘失败") }
    }
    if !restore && fm.fileExists(atPath: file.path) {
      _ = try decode(file)
      try writeStrict0600(try Data(contentsOf: file), to: backup)
    }
    var savedNext = next
    savedNext.lastMigratedVersion = MacUpdate.current
    try writeStrict0600(try JSONEncoder().encode(savedNext), to: file)
    profile = savedNext
    autoProbe = savedNext.periodicEnabled == true && savedNext.externalBaseline != nil
    damaged = false
    if verifiedBootReplacement, reconnect.phase == .attempting {
      // The guarded boot route was changed by the verified fallback transaction.
      // Continue retrying the new binding if the rest of startup is interrupted.
      pendingReconnectIntent = captureFrozenRouteIntent()
    } else {
      reconnect.noteConfigChanged(currentFingerprint: currentProfileFingerprint())
    }
  }
  func log(_ message: String) {
    let safe = redactSensitiveLog(message)
    reason = safe
    events = Array(
      ([Date().formatted(date: .omitted, time: .standard) + "  " + safe] + events).prefix(80))
    changed?()
  }
  func stop(
    _ why: String,
    source: AuditSource = .internal,
    errorCode: AuditErrorCode = .stopped,
    preserveReconnect: Bool = false
  ) {
    if [.probeFailed, .incompleteProbe, .coreOrLeaseLost].contains(errorCode) && source != .uiButton && source != .quit {
      retryBootIfNeeded()
    } else { cancelBootTakeover() }
    exclusiveRequested = false
    reclaimToken?.cancel()
    ownershipLost = false
    pathBeforeChange = nil
    routeSampleID = UUID()
    routeUnconfirmed = false
    pathRecheckPending = false
    alternateCounts.removeAll()
    nextRepair.removeAll()
    failedChildren.removeAll()
    nextFallback.removeAll()
    probeRetryAt.removeAll()
    if plan != nil && [.countryMismatch, .baselineMismatch, .ipDrift, .countryDrift, .drift,
       .handoffDrift, .upstreamReplaced, .coreOrLeaseLost, .leaseExpired].contains(errorCode) {
      warn("stop-" + errorCode.rawValue, why)
    }
    // P0-05: cancel active update transfer FIRST before any blocking decision/restore.
    cancelActiveUpdate("入口已停止，已即时中止更新传输")
    let wasAttemptingReconnect = (reconnect.phase == .attempting)
    if source == .uiButton || source == .menu || source == .quit {
      cancelAutoReconnect()
    } else if [.proxyHijack, .countryMismatch, .baselineMismatch, .ipDrift, .countryDrift, .drift, .handoffDrift].contains(errorCode) {
      reconnect.noteDriftOrHijack(reason: why, global: true)
      pendingReconnectIntent = nil
      rebuildingTakeoverTxID = nil
    } else if !preserveReconnect && !wasAttemptingReconnect {
      pendingReconnectIntent = nil
      rebuildingTakeoverTxID = nil
    }
    defer { writeHealth() }
    let prevState = auditState
    let age = updated == .distantPast ? nil : Int(max(0, Date().timeIntervalSince(updated)))
    if starting || takeover.pending { startError = why }
    startRequested = false
    // B06: Always clear ALL install transaction tracking fields on every stop exit path.
    installing = false
    installingSince = nil
    installOperationID = nil
    installDeadline = nil
    firstSample = [:]
    let ctx = takeoverContext
    let expectedTx = ctx?.snapshot.txID
    let store = activeProxyStore
    let ownedStill: Bool = {
      if isolatedTestMode && testForceRollbackUnsafe { return false }
      guard takeover.pending, let rec = try? ProxyReceipt.loadValidated(from: takeover.receipt) else { return false }
      for (id, _) in rec.originals {
        guard let cur = store.readService(id: id), ProxyReceipt.owns(cur) else { return false }
      }
      return true
    }()
    let isTransition = !live || pendingFirst
    let rollback: Bool
    let receiptData = takeover.pending ? (try? ProxyReceipt.loadValidated(from: takeover.receipt)) : nil
    if handoff != nil && takeover.pending && !takeover.isLegacyPending, let rec = receiptData,
      (expectedTx == nil || rec.txID == expectedTx)
    {
      let port = rec.priorSnapshot?.claimedPort ?? rec.claimedPort
      let nowOwner = port.map { currentOwner(of: $0) }
      let alive = port.map { isPortListening($0) } ?? false
      let targetExit = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
      let decision = RecoveryDecisionEngine.decide(
        reason: isTransition ? .initialHandoffFailure : .steadyStateFailure,
        receipt: rec,
        currentServicesMatchOwned: ownedStill,
        nowOwner: nowOwner,
        isListening: alive,
        targetExit: targetExit)
      rollback = decision.allowed
    } else {
      rollback = false
    }
    acceptanceUntil = nil
    handoff = nil
    claimedSystemProxyPort = nil
    takeoverContext = nil
    acknowledgedUnknownPorts.removeAll()
    activeLeaseGenerations.removeAll()
    startPhase = "idle"
    installingSince = nil
    upstreamOwners.removeAll()
    epoch = UUID()
    live = false
    pendingFirst = false
    checking = false
    probeContexts.removeAll()
    groupLastVerified.removeAll()
    expiredGroups.removeAll()
    recoveringGroups.removeAll()
    for i in 0..<3 { groupGenerations[i] &+= 1 }
    plan = nil
    engine.stop()
    hotSwitchID = nil
    fallbackID = nil
    manualTarget = nil
    manualError = nil
    directGroups.removeAll()
    blockedGroups.removeAll()
    blockedReasons.removeAll()
    probeTimeouts.removeAll()
    probeWarnings.removeAll()
    driftCandidates.removeAll()
    countryDraft.removeAll()
    for (child,_) in replacements.values { child.stop() }
    replacements.removeAll()
    let refusedUnsafe = takeover.pending && !rollback && (ctx != nil || receiptData != nil)
    audit.record(
      source: source,
      action: rollback ? .rollback : .stop,
      fromState: prevState,
      toState: takeover.pending && !rollback ? .recovery : .idle,
      rollbackEligible: rollback,
      errorCode: refusedUnsafe ? .rollbackUnsafeRefused : errorCode,
      triggerCode: refusedUnsafe ? errorCode : nil,
      sampleAgeSec: age)
    if rollback {
      installing = true
      defer { installing = false }
      do {
        let targetExit = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
        try takeover.restore(
          reason: isTransition ? .initialHandoffFailure : .steadyStateFailure,
          expectedTxID: receiptData?.txID ?? expectedTx,
          store: store,
          ownerLookup: currentOwner(of:),
          isListeningFn: isPortListening(_:),
          targetExit: targetExit)
        invalidateExternal()
        log(why + " · 已安全恢复原网络设置")
      } catch {
        audit.record(source: source, action: .rollback, fromState: .recovery, toState: .recovery, errorCode: .restoreFailed)
        log("警告 · 自动恢复未确认，已保留收据，请检查原网络并手动恢复")
      }
    } else if refusedUnsafe {
      log(why + " · 原网络出口或属主无法证明安全，未自动回滚（已保留恢复入口）")
    } else {
      log(why)
    }
  }
  func tick() {
    trackContinuity()
    if installing {
      if let dl = installDeadline, ContinuousClock.now >= dl {
        // P1-03: bounded async install timeout — invalidate operation ID so late callbacks cannot commit.
        installOperationID = nil
        installDeadline = nil
        installing = false
        installingSince = nil
        cancelActiveUpdate("系统代理授权超时，已中止更新传输")
        stop("等待系统代理授权超时 · 请在 Mac 上重新开启并确认系统授权", source: .tick, errorCode: .installFailed)
        return
      }
      if let since = installingSince, ContinuousClock.now >= since.advanced(by: .seconds(45)) {
        log("告警 · 系统代理应用耗时异常，请核查系统授权弹窗")
      }
      return
    }
    if savedOnce && takeover.pending && fm.fileExists(atPath:directory.appendingPathComponent("jp3.rollback").path) {
      releaseNetwork()
      savedOnce=false
      return
    }
    if bootAutoTakeoverPending {
      maybeExecuteBootAutoTakeover()
    }
    if startRequested {
      resumeStart()
      return
    }
    checkJapanOnce()
    if !snapshot && ContinuousClock.now >= nextHealth { refreshSystemStateCache() }
    if !RuntimeEnv.isCandidate && !takeoverInUse && plan == nil { observeClash() }
    if takeover.pending && plan != nil && !pendingFirst && ContinuousClock.now >= nextSample {
      nextSample = ContinuousClock.now.advanced(by: .seconds(5))
      sampleLiveRoute(pathChanged: false)
    }
    if !RuntimeEnv.isCandidate, plan == nil, !takeoverInUse, autoProbe, !externalChecking, !switching, !sampling,
      ContinuousClock.now >= nextExternal
    {
      externalCheck()
    }
    if !snapshot && ContinuousClock.now >= nextHealth {
      if autoProbe || rounds > 0 || plan != nil { writeHealth() }
      nextHealth = ContinuousClock.now.advanced(by: .seconds(15))
    }
    if plan != nil && live && !takeoverInUse && !snapshot && !RuntimeEnv.isCandidate && !isolatedTestMode {
      observeIdleProxy(activeProxyStore.dynamicProxy())
    }
    if plan != nil, live, takeoverContext != nil, !takeover.pending {
      warn("ownership", "接管记录缺失，无法确认浏览器等应用的出口，已停止入口。")
      stop("警告 · 接管记录缺失，已停止入口", source: .tick, errorCode: .proxyHijack)
      return
    }
    guard plan != nil else {
      if !snapshot && !RuntimeEnv.isCandidate && !isolatedTestMode { observeIdleProxy(activeProxyStore.dynamicProxy()) }
      return
    }
    if takeover.pending && !(isolatedTestMode && testSkipEnvCheck) {
      checkOwnership()
      guard plan != nil, !ownershipLost else { return }
    }
    if !live && ContinuousClock.now >= phaseDeadline {
      let wasAttempt = (reconnect.phase == .attempting)
      stop("首次接管前核验超时", source: .tick, errorCode: wasAttempt ? .probeFailed : .handoffDrift, preserveReconnect: wasAttempt)
      if wasAttempt {
        reconnect.onAttemptFailed(
          error: "核验超时", fatalNoRetry: false,
          currentFingerprint: currentProfileFingerprint(),
          executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
      }
      return
    }
    if live && pendingFirst && ContinuousClock.now >= startDeadline {
      let wasAttempt = (reconnect.phase == .attempting)
      stop("首次接管复核超时", source: .tick, errorCode: wasAttempt ? .probeFailed : .handoffDrift, preserveReconnect: wasAttempt)
      if wasAttempt {
        reconnect.onAttemptFailed(
          error: "复核超时", fatalNoRetry: false,
          currentFingerprint: currentProfileFingerprint(),
          executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
      }
      return
    }
    if isPortMode && live && !pendingFirst {
      checkUpstreamHealth()
    }
    quarantineFailedReplacements()
    repairInactiveLines()
    let allInactive = allEnabledInactive()
    if engine.child?.isRunning != true
      || !engine.relay.ready
      || (live && !pendingFirst && !engine.relay.flowing && !engine.relay.hasPendingProof && !allInactive && directGroups.isEmpty)
    {
      let frozen = captureFrozenRouteIntent()
      stop("内核或验证失效 · 已停止入口", source: .tick, errorCode: .coreOrLeaseLost, preserveReconnect: true)
      triggerFixedRouteReconnect(trigger: .coreCrash, reasonText: "独立内核退出或验证失效", frozenIntent: frozen)
    } else if live && !pendingFirst && !allInactive {
      let due = Set((0..<3).filter { i in
        enabled.contains(groups[i]) && !blockedGroups.contains(i) && !directGroups.contains(i)
          && !expiredGroups.contains(i) && probeContexts[i] == nil
          && ExitGuard.due(remaining: engine.relay.lineRemainingSeconds(i), retryAt: probeRetryAt[i])
      })
      if !due.isEmpty { verifyLivePerGroup(targets: due) }
    } else if live && pendingFirst && !checking && Date().timeIntervalSince(updated) >= 30 {
      verify()
    }
  }
  // The periodic sample and NWPath debounce share one generation. A delayed
  // result from an older path (or a previous session) may never stop a new one.
  private func sampleLiveRoute(pathChanged: Bool) {
    guard plan != nil, live, !pendingFirst, !installing else { return }
    pathRecheckPending = pathRecheckPending || pathChanged
    let id = UUID(), stamp = epoch
    routeSampleID = id
    let readRoutes = currentRoutes
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let routes = readRoutes()
      DispatchQueue.main.async { [weak self] in
        guard let self, self.epoch == stamp, self.routeSampleID == id else { return }
        self.applyLiveRoute(routes, pathChanged: self.pathRecheckPending)
      }
    }
  }

  func applyLiveRoute(_ routes: Set<String>, pathChanged: Bool) {
    guard plan != nil, live, !pendingFirst, !installing, !reclaimingProxy, !ownershipLost else { return }
    pathRecheckPending = false
    if takeover.pending {
      guard proxyOwnedAcrossStore(activeProxyStore) else { checkOwnership(); return }
      if !VPNInventory.physical(routes) {
        if routes.contains(where: { $0.hasPrefix("utun") || $0.hasPrefix("ppp") || $0.hasPrefix("ipsec") }) {
          warn("route", "检测到其他 VPN 隧道，应用可能绕过固定出口。已停止本地入口，请核查当前 VPN。")
          let frozen = captureFrozenRouteIntent()
          stop("警告 · 出现其他隧道，入口已关闭", source: .tick, errorCode: .pathChange, preserveReconnect: true)
          triggerFixedRouteReconnect(trigger: .pathChange, reasonText: "系统路由变化", frozenIntent: frozen)
          return
        }
        // An unavailable route is not proof of a competing VPN. Keep the
        // listener and deadlines, and reopen protected lines only after proof.
        guard !routeUnconfirmed else { return }
        routeUnconfirmed = true
        let lines = Set((0..<3).filter { enabled.contains(groups[$0]) &&
          !blockedGroups.contains($0) && !expiredGroups.contains($0) && !directGroups.contains($0) })
        engine.relay.holdForProof(lines)
        for i in lines { invalidateGroup(i) }
        audit.record(source: .systemEvent, action: .pathChange, fromState: .owned, toState: .warning, errorCode: .pathChange)
        warn("route-unconfirmed", "网络路径暂时无法核实，已暂停受保护线路。原入口保留，网络恢复后逐组复核。")
        log("网络路径待核实 · 保留入口，等待原线路恢复")
        writeHealth()
        return
      }
    }
    let resumed = routeUnconfirmed
    routeUnconfirmed = false
    guard resumed || (pathChanged && ContinuousClock.now >= lastPathProof.advanced(by: .seconds(5))) else { return }
    lastPathProof = .now
    audit.record(source: .systemEvent, action: .pathChange, fromState: resumed ? .warning : auditState, toState: auditState)
    log(resumed ? "网络路径恢复 · 逐组复核原出口" : "网络路径变化 · 保留当前连接，复核固定出口")
    verifyLivePerGroup()
  }

  var mayRestartForUpdate: Bool {
    plan == nil && !takeoverInUse && !starting && !installing && !switching && !hotBusy
      && !reclaimingProxy && !autoReconnectPending && !bootAutoTakeoverPending && !engine.relay.ready
  }

  func quarantineFailedReplacements() {
    for (i, entry) in replacements where entry.0.child?.isRunning != true {
      guard !blockedGroups.contains(i), !directGroups.contains(i), !recoveringGroups.contains(i) else { continue }
      failedChildren.insert(i)
      blockLine(i, reason: "本组独立内核已退出，正在自动重建原节点", action: .coreExit, errorCode: .coreOrLeaseLost)
    }
  }

  func cancelBootTakeover() { bootAutoTakeoverPending = false; bootConnecting = false }
  func scheduleBootAutoTakeoverIfReady() {
    guard !snapshot, !isolatedTestMode, !RuntimeEnv.isCandidate, RuntimeEnv.allowSystemProxyWrite else { return }
    guard profile.autoTakeoverOnLaunch ?? true else { return }
    bootAutoTakeoverPending = true
    bootRetryAt = .now
  }
  private func cleanupStaleStartupReceiptIfSafe() {
    guard takeover.pending, plan == nil, !takeover.isLegacyPending,
      !RuntimeEnv.isCandidate, !isolatedTestMode else { return }
    let store = activeProxyStore
    if takeover.canSafelyDismissExternalReceipt(store: store) {
      _ = try? takeover.dismissExternalReceipt(store: store)
      return
    }
    // A different primary proxy is insufficient evidence: another adapter
    // may still point at this listener. Retain the receipt for manual recovery.
  }
  func retryBootIfNeeded() {
    guard bootConnecting, !damaged, !isPortMode, !autoReconnectPending else { return }
    bootConnecting = false
    bootAutoTakeoverPending = true
    bootRetryAt = ContinuousClock.now.advanced(by: .seconds(30))
  }
  private func maybeExecuteBootAutoTakeover() {
    if damaged || plan != nil || !(profile.autoTakeoverOnLaunch ?? true) {
      bootAutoTakeoverPending = false
      return
    }
    guard ContinuousClock.now >= bootRetryAt, !autoReconnectPending,
      !scanning, !scanningDomestic, !switching, !externalChecking, !installing,
      !startRequested, path?.status == .satisfied
    else { return }
    if isPortMode {
      guard ((try? validatedUpstreamBindings()) ?? [:]).isEmpty == false else { return }
    } else {
      guard denied.isEmpty, profile.pins.prefix(3).allSatisfy({ $0 != nil }) else { return }
      if nodes.isEmpty || (try? profile.independent.validate(nodes)) == nil {
        if ContinuousClock.now >= nextSourceRetry {
          nextSourceRetry = ContinuousClock.now.advanced(by: .seconds(60))
          scanSources()
        }
        return
      }
    }
    bootAutoTakeoverPending = false
    bootConnecting = true
    cleanupStaleStartupReceiptIfSafe()
    guard !takeover.pending else {
      // Reuse only a committed transaction that still belongs to this listener.
      guard !isPortMode, let rec = try? ProxyReceipt.loadValidated(from: takeover.receipt),
        !rec.isLegacy, rec.committed == true, rec.txPhase == .applied, rec.ownerUID == Int(getuid()),
        rec.bundleID == Bundle.main.bundleIdentifier, rec.priorSnapshot?.txID == rec.txID,
        !isPortListening(previewPort), proxyOwnedAcrossStore(activeProxyStore),
        let intent = captureFrozenRouteIntent() else {
        cancelBootTakeover()
        log("开机自动接管暂停 · 上次接管收据或归属未确认")
        return
      }
      bootConnecting = false
      triggerFixedRouteReconnect(trigger: .coreCrash, reasonText: "恢复原接管事务", frozenIntent: intent)
      return
    }
    do {
      try setEnabled(true)
      log("开机守护已自动发起固定线路接管（防抢网优先权已启用）")
    } catch {
      retryBootIfNeeded()
      log("开机自动接管未立即启动：\((error as? Problem)?.errorDescription ?? error.localizedDescription)")
    }
  }
  func proxyOwnedAcrossStore(_ store: ProxySystemStore) -> Bool {
    guard store.dynamicProxy().map(ProxyReceipt.owns) == true else { return false }
    if isolatedTestMode && !testAutoReclaimOnHijack { return true }
    guard let svcs = try? store.readEnabledServices(), !svcs.isEmpty else { return false }
    return svcs.allSatisfy { ProxyReceipt.owns($0.dict) }
  }
  func proxyDidChange() {
    guard !snapshot, !RuntimeEnv.isCandidate, !installing else { return }
    cachedSysProxy = activeProxyStore.dynamicProxy()
    if plan == nil || !takeoverInUse { observeIdleProxy(cachedSysProxy) }
    else if takeover.pending { checkOwnership() }
    changed?()
  }

  func observeIdleProxy(_ dict: Node?) {
    guard !starting, !bootAutoTakeoverPending, !autoReconnectPending,
      !enabled.isEmpty, autoProbe || profile.expected.isEmpty == false || profile.upstreamBaseline?.isEmpty == false
    else { return }
    let otherProxy = dict.map { d in
      ProxyReceipt.schemes.contains { d[$0 + "Enable"] as? Int == 1 }
        || d["ProxyAutoConfigEnable"] as? Int == 1 || d["ProxyAutoDiscoveryEnable"] as? Int == 1
    } ?? false
    let message = otherProxy ? ExitGuard.foreignProxy(dict).map {
      $0 + "。稳定器未接管系统代理，浏览器等应用可能使用其他出口。"
    } : nil
    guard message != idleProxyWarning else { return }
    idleProxyWarning = message
    if let message {
      warn("external-proxy", message)
      log("警告 · " + message)
      audit.record(source: .systemEvent, action: .upstreamChange, fromState: auditState, toState: .externalAlert, errorCode: .readonlyAlert)
    } else { changed?() }
    writeHealth()
  }

  func checkOwnership() {
    guard plan != nil, takeover.pending, !installing, !reclaimingProxy else { return }
    let store = activeProxyStore
    if proxyOwnedAcrossStore(store) {
      if ownershipLost { ownershipRestored() }
      return
    }
    if !ownershipLost {
      ownershipLost = true
      cachedSysProxy = store.dynamicProxy()
      let detail = ExitGuard.foreignProxy(cachedSysProxy) ?? "部分网卡代理设置已改变"
      let message = detail + "。浏览器、ChatGPT 和 Gemini 可能已绕过固定出口，请先暂停敏感操作。"
      let lines = Set((0..<3).filter { enabled.contains(groups[$0]) && !directGroups.contains($0)
        && !blockedGroups.contains($0) && !expiredGroups.contains($0) })
      engine.relay.holdForProof(lines)
      for i in lines { invalidateGroup(i) }
      cancelActiveUpdate("系统代理已改变，已停止更新传输")
      audit.record(source: .systemEvent, action: .proxyHijack, fromState: auditState, toState: .warning, errorCode: .proxyHijack)
      warn("ownership", message)
      log("警告 · " + message)
      writeHealth()
    }
    guard live, !pendingFirst, (!isolatedTestMode || testAutoReclaimOnHijack),
      !RuntimeEnv.isCandidate, RuntimeEnv.allowSystemProxyWrite, profile.antiHijackEnabled ?? true,
      reclaimHijackedSystemProxy(store: store)
    else {
      stop("警告 · 系统代理已更改，固定出口保护中断，请检查当前 VPN", source: .tick, errorCode: .proxyHijack)
      return
    }
  }

  private func ownershipRestored() {
    ownershipLost = false
    cachedSysProxy = activeProxyStore.dynamicProxy()
    audit.record(source: .tick, action: .proxyHijack, fromState: .warning, toState: .owned)
    log("系统代理已恢复 · 逐组复核原固定出口，核验通过后才恢复转发")
    verifyLivePerGroup()
    writeHealth()
  }

  func reclaimHijackedSystemProxy(store: ProxySystemStore) -> Bool {
    if reclaimingProxy { return true }
    let now = ContinuousClock.now
    if let last = hijackReclaimTimes.last, now < last.advanced(by: .milliseconds(500)) { return true }
    hijackReclaimTimes.removeAll { now >= $0.advanced(by: .seconds(30)) }
    guard hijackReclaimTimes.count < 8, engine.relay.ready,
      let receipt = try? ProxyReceipt.loadValidated(from: takeover.receipt), let tx = receipt.txID,
      let svcs = try? store.readEnabledServices(), !svcs.isEmpty,
      Set(svcs.map { $0.id }) == Set(receipt.originals.keys)
    else { return false }
    hijackReclaimTimes.append(now)
    var updates = [String: Node]()
    for svc in svcs {
      // Never overwrite a PAC, credentials or an unknown remote proxy.
      let port = ProxyReceipt.schemes.compactMap { key in
        svc.dict[key + "Enable"] as? Int == 1 ? svc.dict[key + "Port"] as? Int : nil
      }.first
      guard let next = try? ProxyReceipt.pointingHere(svc.dict, vergePort: port, allowSelfPort: true)
      else { return false }
      updates[svc.id] = next
    }
    let prior = Dictionary(uniqueKeysWithValues: svcs.map { ($0.id, $0.dict) })
    let token = UpdateCancellationToken(), stamp = epoch, file = takeover.receipt
    let target = updates, relay = engine.relay, listener = relay.currentListenerID
    let deadline = now.advanced(by: .seconds(8))
    let apply = {
      var committed = false
      try store.applyTransactional(updates: target, expectedBefore: prior, ownerCheck: {
        guard try ProxyReceipt.loadValidated(from: file).txID == tx else { throw Problem("恢复记录已变更") }
      }, isCancelled: {
        token.isCancelled || ContinuousClock.now >= deadline || !relay.ready || relay.currentListenerID != listener
      }, onPhase: { _ in }, didCommit: &committed)
    }
    #if OFFLINE_GUARD_TESTS
    let mockWait = beforeMockReclaim
    #else
    let mockWait: (() -> Void)? = nil
    #endif
    if isolatedTestMode && mockWait == nil {
      do { try apply() } catch { return false }
      guard proxyOwnedAcrossStore(store) else { return false }
      ownershipRestored()
      return true
    }
    reclaimToken = token
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      mockWait?()
      let result = Result { try apply() }
      for _ in 0..<10 {
        if token.isCancelled || store.dynamicProxy().map(ProxyReceipt.owns) == true { break }
        usleep(50_000)
      }
      DispatchQueue.main.async { [weak self] in
        guard let self, self.reclaimToken === token else { return }
        self.reclaimToken = nil
        if let source = self.releaseAfterReclaim {
          self.releaseAfterReclaim = nil
          self.releaseNetwork(source: source)
          return
        }
        guard stamp == self.epoch, self.plan != nil, self.takeover.pending else { return }
        if self.proxyOwnedAcrossStore(store) {
          self.ownershipRestored()
        } else {
          let why: String
          if case .failure(let err) = result { why = err.localizedDescription }
          else { why = "未能确认全部网卡" }
          self.stop("警告 · 系统代理恢复失败（" + why + "），已停止入口", source: .tick, errorCode: .proxyHijack)
        }
      }
    }
    return true
  }
  func start(rebuildingOwnedTakeover: Bool = false) throws {
    guard !snapshot, !damaged, plan == nil, !enabled.isEmpty, !scanningDomestic,
      (isolatedTestMode && testSkipEnvCheck) || path?.status == .satisfied
    else {
      throw Problem("请确认网络可用并手动选择节点或上游端口")
    }
    let core = effectiveCorePath
    let isLocal = (handoff == nil && !rebuildingOwnedTakeover)
    let store = activeProxyStore
    let routesFn = currentRoutes
    // B01 & B02: Candidate builds STILL verify core signature AND check environment against isolated store!
    if !(isolatedTestMode && testSkipEnvCheck) {
      if rebuildingOwnedTakeover {
        try checkEnvironment(core, verifySignature: true, owned: true, allowLocalOnly: false, store: store, routesProvider: routesFn)
      } else if isLocal {
        try checkEnvironment(core, verifySignature: true, allowLocalOnly: true, store: store, routesProvider: routesFn)
      } else {
        try verifyCore(core)
      }
    }
    if isPortMode {
      // P0-03 gate 1: verify ALL upstream owners BEFORE initial probe!
      try captureAndVerifyUpstreamOwnersForStart()
    }
    let candidate = try candidatePlan(prepare: false)
    if isLocal && !(isolatedTestMode && testSkipEnvCheck) {
      try checkEnvironment(core, verifySignature: false, allowLocalOnly: true, store: store, routesProvider: routesFn)
    }
    try engine.start(core, candidate, previewPort, guarded: true)
    plan = candidate
    idleProxyWarning = nil
    ownershipLost = false
    probeRetryAt.removeAll()
    epoch = UUID()
    activeLeaseGenerations.removeAll()
    startPhase = "pre_verify"
    phaseDeadline = ContinuousClock.now.advanced(by: .seconds(90))
    startDeadline = ContinuousClock.now.advanced(by: .seconds(100))
    blockedGroups.removeAll()
    blockedReasons.removeAll()
    expiredGroups.removeAll()
    recoveringGroups.removeAll()
    probeTimeouts.removeAll()
    probeWarnings.removeAll()
    driftCandidates.removeAll()
    probeContexts.removeAll()
    groupLastVerified.removeAll()
    for i in 0..<3 { groupGenerations[i] &+= 1 }
    verify()
  }
  // P0-03 helper: verify every bound upstream owner before starting, taking over, or renewing initial lease.
  func captureAndVerifyUpstreamOwnersForStart() throws {
    let bindings = try currentUpstreamBindings()
    guard !bindings.isEmpty else { throw Problem("请先选择或绑定可用的上游端口") }
    var fresh = [Int: PortOwner]()
    for port in Set(bindings.values.map(\.port)).sorted() {
      guard isPortListening(port) else { throw Problem("上游端口 127.0.0.1:\(port) 未监听，已阻止启动") }
      let own = currentOwner(of: port)
      if own.status == "conflict" || own.listenerCount > 1 {
        throw Problem("上游端口 127.0.0.1:\(port) 存在多监听进程冲突，已阻止启动")
      }
      if own.status == "not_listening" {
        throw Problem("上游端口 127.0.0.1:\(port) 已断开，已阻止启动")
      }
      if own.status == "privileged_or_unknown" && !acknowledgedUnknownPorts.contains(port) {
        if !(isolatedTestMode && testSkipEnvCheck) {
          guard confirmPrompt(
            "上游端口 :\(port) 属主不可核实，以受限兼容模式启动？",
            "该监听进程可能以 root/特权运行，无法核实唯一身份。\n受限兼容模式不会用于自动回滚或 GitHub 更新。")
          else { throw Problem("已取消，未启动") }
        }
        acknowledgedUnknownPorts.insert(port)
      }
      fresh[port] = own
    }
    upstreamOwners = fresh
  }
  func verifyUpstreamOwnersUnchanged() throws {
    guard isPortMode else { return }
    let bindings = try currentUpstreamBindings()
    guard !bindings.isEmpty else { throw Problem("上游端口绑定已失效") }
    for port in Set(bindings.values.map(\.port)).sorted() {
      guard isPortListening(port) else {
        acknowledgedUnknownPorts.remove(port)
        throw Problem("上游端口 127.0.0.1:\(port) 已断开")
      }
      guard let oldOwner = upstreamOwners[port] else {
        throw Problem("上游端口 127.0.0.1:\(port) 初始属主未记录")
      }
      let nowOwner = currentOwner(of: port)
      let cmp = PortOwner.compare(old: oldOwner, now: nowOwner)
      switch cmp {
      case .verifiedSame:
        continue
      case .unknownBoth:
        if !acknowledgedUnknownPorts.contains(port) {
          throw Problem("上游端口 127.0.0.1:\(port) 属主不可核实且未经本会话确认")
        }
      case .multiListenerConflict:
        acknowledgedUnknownPorts.remove(port)
        throw Problem("上游端口 127.0.0.1:\(port) 出现多监听进程冲突")
      case .lostVisibility, .gainedVisibility, .verifiedChanged:
        acknowledgedUnknownPorts.remove(port)
        throw Problem("上游端口 127.0.0.1:\(port) 监听身份在接管期间发生变化")
      case .notListening:
        acknowledgedUnknownPorts.remove(port)
        throw Problem("上游端口 127.0.0.1:\(port) 已断开")
      }
    }
  }
  // Clone only the current verified IPv4 Japanese binding. No automatic fallback.
  func useCurrentJapan() throws {
    guard armed, let jp = liveNode(0), let raw = nodes[jp], Market.code(jp) == "JP",
      let exit = profile.externalBaseline?[groups[0]], exit.v4.country == "JP"
    else { throw Problem("当前日本 IPv4 线路不可用") }
    var locks = profile.countries ?? [:]
    let pin = try Binding(jp, raw)
    for i in 0..<3 {
      profile.pins[i] = pin
      profile.expected[groups[i]] = exit
      profile.manualRebind?[groups[i]] = nil
      locks[groups[i]] = "JP"
    }
    profile.countries = locks
    if let slot = Int(jp.prefix(1)), (1...2).contains(slot), !sourceIDs[slot - 1].isEmpty {
      var refs = profile.sources ?? [:]
      refs[String(slot - 1)] = sourceIDs[slot - 1]
      profile.sources = refs
    }
  }
  func currentUpstreamBindings() throws -> [Int: UpstreamSpec] {
    var result = [Int: UpstreamSpec]()
    let fallbackPort = profile.primaryUpstreamPort
    let excluded = UpstreamDiscovery.dynamicExcludedControllers()
    for i in 0..<3 {
      let id = groups[i]
      guard let p = profile.upstreamPorts?[id] ?? fallbackPort else { continue }
      guard p != previewPort, !excluded.contains(p),
        (1024...65535).contains(p)
      else { throw Problem("上游端口配置异常或与自身/控制端口冲突") }
      let knownScheme = upstreams.first(where: { $0.port == p })?.scheme
        ?? profile.manualPorts?.first(where: { $0.port == p })?.scheme
      let scheme = (knownScheme == "socks5") ? "socks5" : "http"
      result[i] = UpstreamSpec(port: p, scheme: scheme)
    }
    return result
  }
  func validatedUpstreamBindings() throws -> [Int: UpstreamSpec] {
    let raw = try currentUpstreamBindings()
    guard !raw.isEmpty else { throw Problem("请先选择或添加可用的本机上游端口") }
    var verified = [Int: UpstreamSpec]()
    var cache = [Int: PortCapability]()
    let excluded = UpstreamDiscovery.dynamicExcludedControllers()
    let selfPorts = dynamicSelfPorts()
    for (i, spec) in raw {
      let cap = cache[spec.port] ?? UpstreamDiscovery.classify(port: spec.port, selfPorts: selfPorts, knownControllers: excluded)
      cache[spec.port] = cap
      guard cap.usable else {
        throw Problem("上游端口 127.0.0.1:\(spec.port) 不可用（\(cap.display)）")
      }
      verified[i] = UpstreamSpec(port: spec.port, scheme: cap.preferredScheme)
    }
    return verified
  }
  func candidatePlan(prepare: Bool = false) throws -> Plan {
    refreshLiveDomesticBypass()
    let bypass: LocalBypass = { [weak self] path, pid in
      guard let self else { return false }
      let allowed = self.snapshotLiveDomesticApps()
      return !allowed.isEmpty && DomesticApp.allows(path, pid, allowed)
    }
    if isPortMode {
      let bindings = try validatedUpstreamBindings()
      let pins = (0..<3).map { bindings[$0] == nil ? blocked : localHTTP }
      let firstPort = bindings.values.first?.port ?? 7890
      return try config(
        pins, [:], previewPort, firstPort, profile.independent.extra,
        bypass: bypass, upstreamSpecs: bindings)
    }
    let pins = try profile.independent.validate(nodes)
    var selected = nodes
    if prepare {
      let text = try Resident.output("/sbin/route", ["-n", "get", "default"])
      guard
        let device = text.split(separator: "\n").first(where: { $0.contains("interface:") })?.split(
          separator: " "
        ).last.map(String.init), device.range(of: "^en[0-9]+$", options: .regularExpression) != nil
      else { throw Problem("无法识别固定节点的物理网络接口") }
      // Prefer an endpoint pinned by the current trusted Clash policy, but
      // only when the original subscription matches every other node field.
      let generated = fm.homeDirectoryForCurrentUser.appendingPathComponent(
        "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml")
      let fixed = (try? readNodes(generated, strict: true)) ?? [:]
      var resolved = [String: String]()
      // An isolated country test has one real node. The other lines stay on REJECT.
      for pin in Set(pins.prefix(3)) where pin != blocked {
        guard let host = selected[pin]?["server"] as? String else { throw Problem("固定节点缺失") }
        if let liveIndex = groups.indices.first(where: { liveNode($0) == pin }),
          let key = observation?.targets[liveIndex], var saved = fixed[key],
          let literal = saved["server"] as? String, Observation.publicEndpoint(literal),
          let original = selected[pin]
        {
          saved["server"] = host
          if try Binding(pin, saved) == Binding(pin, original) {
            resolved[host] = literal
          }
        }
        if !Observation.publicEndpoint(host) {
          let address = try resolved[host] ?? Observation.upstreamIPv4(host, allowIndependentFallback: true)
          resolved[host] = address
          selected[pin]?["server"] = address
        }
        selected[pin]?["interface-name"] = device
      }
    }
    let candidate = try config(
      Array(pins.prefix(3)), selected, previewPort, 7897, profile.independent.extra, bypass: bypass)
    return candidate
  }
  func verify() {
    guard let plan, !checking else { return }
    checking = true
    let stamp = epoch
    let ids = enabled
    let overrides = replacements.mapValues { $0.1 }
    let own = takeover.pending
    let isLocal = (handoff == nil && !own)
    let staging = handoff != nil && !own
    let retry = live && !pendingFirst
    let skipEnv = isolatedTestMode && testSkipEnvCheck
    let customAll = isolatedTestMode ? testProbeAll : nil
    let store = activeProxyStore
    let routesFn = currentRoutes
    let core = effectiveCorePath
    if !live { log("正在启动 · 自动检查已选线路") }
    // Only an already committed, still-owned subscription transaction may resume
    // independently. New takeovers and port mode keep their original full gate.
    let expected = profile.independent.expected.filter { ids.contains($0.key) }
    if !live, own, !isPortMode, !staging, !RuntimeEnv.isCandidate,
       let tx = rebuildingTakeoverTxID, reconnect.phase == .attempting,
       !ids.isEmpty, Set(expected.keys) == ids, profile.manualRebind?.isEmpty != false,
       expected.allSatisfy({ profile.countries?[$0.key] == $0.value.v4.country }),
       let pid = engine.child?.processIdentifier {
      let fingerprint = currentProfileFingerprint()
      DispatchQueue.global(qos: .userInitiated).async { [weak self] in
        let samples = Result { () throws -> ResumeSamples in
          try checkEnvironment(core, verifySignature: false, owned: true, store: store, routesProvider: routesFn)
          guard plan.ports.allSatisfy({ owns($0, pid) }) else { throw Problem("内核归属已改变") }
          let value = try ResumeSamples.collect(expected) { try probeSingleLine(plan, $0) }
          try checkEnvironment(core, verifySignature: false, owned: true, store: store, routesProvider: routesFn)
          return value
        }
        DispatchQueue.main.async {
          guard let self, self.epoch == stamp, self.checking, !self.live else { return }
          do {
            let value = try samples.get()
            guard self.rebuildingTakeoverTxID == tx, self.reconnect.phase == .attempting,
              let receipt = try? ProxyReceipt.loadValidated(from: self.takeover.receipt),
              receipt.txID == tx, receipt.committed == true, receipt.txPhase == .applied,
              !self.ownershipLost, !self.routeUnconfirmed, self.proxyOwnedAcrossStore(store),
              self.currentProfileFingerprint() == fingerprint, self.engine.child?.processIdentifier == pid,
              !self.engine.relay.isSuspended else { throw Problem("接管状态已变更") }
            self.measured = value.verified
            self.live = true
            self.pendingFirst = true
            self.finishVerifiedStart(ids: ids, unavailable: value.unavailable, changed: value.changed)
          } catch { self.receive(.failure(error), ids: ids, stamp: stamp) }
        }
      }
      return
    }
    DispatchQueue.global().async { [weak self] in
      let result = Result {
        if !staging && !skipEnv {
          try checkEnvironment(core, verifySignature: false, owned: own, allowLocalOnly: isLocal, store: store, routesProvider: routesFn)
        }
        let sample = try customAll?(plan, ids, overrides) ?? probe(plan, ids, overrides: overrides, retryTransport: retry)
        if staging {
          let repeatSample = try customAll?(plan, ids, overrides) ?? probe(plan, ids, overrides: overrides)
          guard matches(sample, repeatSample, ids) else {
            throw Problem("接管前两次 IPv4 实测不一致，已保留原网络。请手动选择稳定节点。")
          }
        }
        if !staging && !skipEnv {
          try checkEnvironment(core, verifySignature: false, owned: own, allowLocalOnly: isLocal, store: store, routesProvider: routesFn)
        }
        return sample
      }
      DispatchQueue.main.async { [weak self] in
        self?.receive(result, ids: ids, stamp: stamp)
      }
    }
  }
  func blockLine(_ i: Int, reason: String, action: AuditAction = .groupBlock, errorCode: AuditErrorCode = .drift) {
    guard (0..<3).contains(i) else { return }
    invalidateGroup(i)
    if action != .coreExit { failedChildren.remove(i) }
    blockedGroups.insert(i)
    directGroups.remove(i)
    expiredGroups.remove(i)
    blockedReasons[i] = reason
    probeWarnings.removeValue(forKey: i)
    driftCandidates.removeValue(forKey: i)
    let dropped = engine.relay.setBlocked(true, line: i)
    if [.ipDrift, .countryDrift, .drift, .upstreamReplaced, .upstreamConflict].contains(errorCode) {
      reconnect.noteDriftOrHijack(reason: reason, lineIndex: i, global: allEnabledBlocked())
    }
    audit.record(
      source: .probe, action: action,
      fromState: .flowing, toState: .blocked,
      errorCode: errorCode, lineIndex: i)
    writeHealth()
    let activeRemaining = (0..<3).filter { enabled.contains(groups[$0]) && !blockedGroups.contains($0) && !expiredGroups.contains($0) }.count
    let suffix = activeRemaining > 0 ? "其余正常组保持运行" : "全部已启用组已阻断，等待人工复核恢复"
    warn("block-\(i)", labels[i] + "已阻断，请核查后再恢复该组。\n" + reason)
    log("警告 · \(labels[i])已阻断（\(reason)，断开 \(dropped) 条连接），\(suffix)")
  }
  func checkUpstreamHealth() {
    guard isPortMode, !upstreamOwners.isEmpty else { return }
    let bindings: [Int: UpstreamSpec]
    do {
      bindings = try currentUpstreamBindings()
    } catch {
      // P0-04: binding read failure must restrict ALL active non-blocked lines rather than defaulting to empty!
      for i in 0..<3 where !blockedGroups.contains(i) {
        blockLine(i, reason: "上游端口配置读取失败或冲突，已暂停本组", action: .upstreamChange, errorCode: .upstreamConflict)
      }
      return
    }
    for (port, oldOwner) in upstreamOwners {
      let alive = isPortListening(port)
      let affected = bindings.filter { $0.value.port == port }.map(\.key).filter { !blockedGroups.contains($0) }
      guard !affected.isEmpty else { continue }
      if !alive {
        acknowledgedUnknownPorts.remove(port)
        for i in affected {
          blockLine(i, reason: "上游端口 \(port) 已断开，正在等待原上游恢复（未回退直连）", action: .upstreamChange, errorCode: .upstreamDown)
        }
        // B03: Automatically wait & retry for the EXACT original upstream port/owner without disturbing healthy groups!
        let fp = currentProfileFingerprint()
        let baseSnap = profile.upstreamBaseline ?? [:]
        reconnect.scheduleUpstreamPortWait(
          port: port, lines: Set(affected), oldOwner: oldOwner,
          intentFingerprint: fp, expectedBaseline: baseSnap
        ) { [weak self] targetPort, targetLines, origOwner, attemptNum in
          guard let self, let currentPlan = self.plan, self.live, !self.pendingFirst, self.isPortMode else {
            return .fatalAbort("运行状态已改变，停止等待原上游")
          }
          guard self.currentProfileFingerprint() == fp else {
            return .fatalAbort("配置已变更，已取消上游自动恢复")
          }
          guard self.isPortListening(targetPort) else {
            self.log("等待原上游端口 :\(targetPort) 恢复（第 \(attemptNum)/\(ReconnectController.maxAttempts) 次仍未监听）")
            self.writeHealth()
            return .stillDown("上游端口 :\(targetPort) 未监听")
          }
          let nowOwn = self.currentOwner(of: targetPort)
          let cmp = PortOwner.compare(old: origOwner, now: nowOwn)
          switch cmp {
          case .verifiedSame:
            break
          case .verifiedChanged, .multiListenerConflict, .lostVisibility, .gainedVisibility, .unknownBoth:
            let msg = "原上游端口 :\(targetPort) 监听进程身份变化或不可核实，已拒绝自动恢复（请人工核验后恢复）"
            self.log("警告 · " + msg)
            self.writeHealth()
            return .fatalAbort(msg)
          case .notListening:
            return .stillDown("上游端口 :\(targetPort) 未监听")
          }
          // Re-verify exit IPv4 matches original locked baseline BEFORE restoring each affected line!
          var allRecovered = true
          for lineIdx in targetLines.sorted() {
            guard self.blockedGroups.contains(lineIdx) else { continue }
            let id = groups[lineIdx]
            let overridePlan = self.replacements[lineIdx]?.1
            do {
              let sample = try (isolatedTestMode ? self.testProbeSingle : nil)?(currentPlan, lineIdx, overridePlan)
                ?? probeSingleLine(currentPlan, lineIdx, override: overridePlan, retryTransport: false)
              if let expected = baseSnap[id], sample != expected {
                let driftMsg = "\(labels[lineIdx])原上游恢复后出口 IPv4 已变化，已保持阻断等待人工确认"
                self.reconnect.noteDriftOrHijack(reason: driftMsg, lineIndex: lineIdx, global: false)
                self.blockedReasons[lineIdx] = driftMsg
                self.log("警告 · " + driftMsg)
                self.writeHealth()
                return .fatalAbort(driftMsg)
              }
              guard self.engine.relay.restoreProtectedLine(lineIdx, leaseSeconds: 90) else {
                allRecovered = false
                continue
              }
              if let g = self.engine.relay.lineLeaseGeneration(lineIdx) { self.activeLeaseGenerations[lineIdx] = g }
              self.invalidateGroup(lineIdx)
              self.measured[id] = sample
              self.blockedGroups.remove(lineIdx)
              self.expiredGroups.remove(lineIdx)
              self.blockedReasons.removeValue(forKey: lineIdx)
              self.probeTimeouts[lineIdx] = 0
              self.probeWarnings.removeValue(forKey: lineIdx)
              self.driftCandidates.removeValue(forKey: lineIdx)
              self.groupLastVerified[lineIdx] = Date()
              self.updated = Date()
              self.audit.record(
                source: .systemEvent, action: .reconnectSucceeded,
                fromState: .blocked, toState: .flowing, sameBaseline: true, lineIndex: lineIdx, port: targetPort)
              self.log("\(labels[lineIdx]) · 原上游端口 :\(targetPort) 已恢复并通过出口核验")
            } catch {
              allRecovered = false
            }
          }
          self.writeHealth()
          return allRecovered ? .recovered : .stillDown("原上游端口 :\(targetPort) 出口复核暂未通过")
        }
        continue
      }
      let nowOwner = currentOwner(of: port)
      let cmp = PortOwner.compare(old: oldOwner, now: nowOwner)
      switch cmp {
      case .verifiedSame:
        break
      case .unknownBoth:
        // P0-04: unknown-to-unknown can NEVER silently pass unless user explicitly acknowledged that exact port!
        if !acknowledgedUnknownPorts.contains(port) {
          for i in affected {
            blockLine(i, reason: "上游端口 \(port) 属主不可核实，已暂停本组（需人工确认受限兼容）", action: .upstreamChange, errorCode: .upstreamOwnerUnknown)
          }
        }
      case .multiListenerConflict:
        acknowledgedUnknownPorts.remove(port)
        for i in affected {
          blockLine(i, reason: "上游端口 \(port) 出现多监听进程冲突，已暂停本组", action: .upstreamChange, errorCode: .upstreamConflict)
        }
      case .lostVisibility:
        acknowledgedUnknownPorts.remove(port)
        for i in affected {
          blockLine(i, reason: "上游端口 \(port) 监听身份从可核实变为未知，已暂停本组", action: .upstreamChange, errorCode: .upstreamOwnerUnknown)
        }
      case .gainedVisibility, .verifiedChanged:
        acknowledgedUnknownPorts.remove(port)
        for i in affected {
          blockLine(i, reason: "上游端口 \(port) 监听进程已更换，需重验", action: .upstreamChange, errorCode: .upstreamReplaced)
        }
      case .notListening:
        acknowledgedUnknownPorts.remove(port)
        for i in affected {
          blockLine(i, reason: "上游端口 \(port) 已断开，未回退直连", action: .upstreamChange, errorCode: .upstreamDown)
        }
      }
    }
  }
  // Independent per-group probing with immutable ProbeContext:
  // - Validates epoch, groupGeneration, token, mode, baselineRevision, nodeIdentity, and upstreamOwner before committing.
  // - Stale tokens never clear newer tokens and never mutate healthy groups.
  func verifyLivePerGroup(targets: Set<Int>? = nil) {
    guard let plan, live, !pendingFirst, !ownershipLost, !reclaimingProxy, !routeUnconfirmed else { return }
    let overrides = replacements.mapValues { $0.1 }
    let indices = (0..<3).filter {
      (targets == nil || targets!.contains($0))
        && enabled.contains(groups[$0]) && !blockedGroups.contains($0)
        && !directGroups.contains($0) && !expiredGroups.contains($0)
        && probeContexts[$0] == nil
    }
    guard !indices.isEmpty else { return }
    let own = takeover.pending
    let isLocal = !own
    let skipEnv = isolatedTestMode && testSkipEnvCheck
    let customSingle = isolatedTestMode ? testProbeSingle : nil
    let store = activeProxyStore
    let routesFn = currentRoutes
    let core = effectiveCorePath
    // B07: NEVER swallow currentUpstreamBindings() errors in port mode!
    let bindings: [Int: UpstreamSpec]
    if isPortMode {
      do {
        bindings = try currentUpstreamBindings()
      } catch {
        for i in indices {
          blockLine(i, reason: "上游端口配置异常或冲突，已阻断本组", action: .upstreamChange, errorCode: .upstreamConflict)
        }
        return
      }
    } else {
      bindings = [:]
    }
    for i in indices {
      let id = groups[i]
      let expected = activeBaseline(id)
      if engine.relay.needsProof(i) && expected == nil {
        blockLine(i, reason: "缺少原固定出口基准，请人工复核", errorCode: .baselineMismatch)
        continue
      }
      let lockedCountry = isPortMode ? nil : profile.countries?[id]
      let nodeID = isPortMode ? bindings[i].map { "port:\($0.port):\($0.scheme)" } : profile.pins[i]?.identity
      let upOwner = isPortMode ? bindings[i].flatMap { upstreamOwners[$0.port] } : nil
      let leaseGen = engine.relay.lineLeaseGeneration(i)
      // B07: Missing node identity, lease generation, or upstream owner MUST block rather than launching an unbound probe!
      guard let validNodeID = nodeID, !validNodeID.isEmpty else {
        blockLine(i, reason: "节点身份缺失，已阻断本组", action: .groupBlock, errorCode: .baselineMismatch)
        continue
      }
      guard let validLeaseGen = leaseGen else {
        blockLine(i, reason: "租约代际缺失，已阻断本组", action: .leaseExpired, errorCode: .leaseExpired)
        continue
      }
      if isPortMode && upOwner == nil {
        blockLine(i, reason: "上游监听属主未记录，已阻断本组", action: .upstreamChange, errorCode: .upstreamOwnerUnknown)
        continue
      }
      let ctx = ProbeContext(
        epoch: epoch,
        lineIndex: i,
        groupGeneration: groupGenerations[i],
        leaseGeneration: validLeaseGen,
        token: UUID(),
        operatingMode: isPortMode ? "port" : "subscription",
        nodeIdentity: validNodeID,
        baselineRevision: baselineRevision,
        upstreamOwner: upOwner,
        expected: expected,
        lockedCountry: lockedCountry)
      probeContexts[i] = ctx
      let overridePlan = overrides[i]
      DispatchQueue.global(qos: .utility).async { [weak self] in
        let res = Result { () throws -> (ExitPair, ExitPair?) in
          if !skipEnv {
            try checkEnvironment(core, verifySignature: false, owned: own, allowLocalOnly: isLocal, store: store, routesProvider: routesFn)
          }
          let first = try customSingle?(plan, i, overridePlan)
            ?? probeSingleLine(plan, i, override: overridePlan, retryTransport: false)
          let countryBad = (lockedCountry != nil && first.v4.country != lockedCountry)
          let ipBad = (expected != nil && first != expected)
          if countryBad || ipBad {
            let second = try? (customSingle?(plan, i, overridePlan)
              ?? probeSingleLine(plan, i, override: overridePlan, retryTransport: false))
            return (first, second)
          }
          return (first, nil)
        }
        DispatchQueue.main.async { [weak self] in
          guard let self else { return }
          // Commit ONLY when OUR token is still the registered in-flight probe (P1-02).
          guard self.probeContexts[i]?.token == ctx.token else { return }
          self.probeContexts.removeValue(forKey: i)
          guard self.matchesProbeContext(ctx), !self.ownershipLost, !self.reclaimingProxy, !self.routeUnconfirmed else { return }
          if own && !skipEnv && !self.proxyOwnedAcrossStore(store) { self.checkOwnership(); return }
          self.handleLiveGroupProbe(i, result: res, expected: ctx.expected, leaseGen: ctx.leaseGeneration)
        }
      }
    }
  }
  func matchesProbeContext(_ ctx: ProbeContext) -> Bool {
    let i = ctx.lineIndex
    guard plan != nil, live, !pendingFirst,
      epoch == ctx.epoch,
      groupGenerations[i] == ctx.groupGeneration,
      (isPortMode ? "port" : "subscription") == ctx.operatingMode,
      baselineRevision == ctx.baselineRevision,
      !blockedGroups.contains(i), !directGroups.contains(i), !expiredGroups.contains(i),
      !recoveringGroups.contains(i)
    else { return false }
    // B07: Require non-nil leaseGeneration match (never skip when nil).
    guard let capLease = ctx.leaseGeneration, engine.relay.lineLeaseGeneration(i) == capLease else {
      return false
    }
    let curBindings: [Int: UpstreamSpec]
    if isPortMode {
      guard let parsed = try? currentUpstreamBindings() else { return false }
      curBindings = parsed
    } else {
      curBindings = [:]
    }
    let curNodeID = isPortMode ? curBindings[i].map { "port:\($0.port):\($0.scheme)" } : profile.pins[i]?.identity
    guard let curID = curNodeID, let expID = ctx.nodeIdentity, !expID.isEmpty, curID == expID else { return false }
    if isPortMode {
      // B07: Require non-nil upstreamOwner in port mode (never skip when nil).
      guard let oldOwner = ctx.upstreamOwner, let port = curBindings[i]?.port, isPortListening(port) else {
        return false
      }
      let cmp = PortOwner.compare(old: oldOwner, now: currentOwner(of: port))
      if cmp == .unknownBoth {
        if !acknowledgedUnknownPorts.contains(port) { return false }
      } else if cmp != .verifiedSame {
        return false
      }
    }
    return true
  }
  func handleLiveGroupProbe(_ i: Int, result: Result<(ExitPair, ExitPair?), Error>, expected: ExitPair?, leaseGen: UUID? = nil) {
    let id = groups[i]
    let lockedCountry = isPortMode ? nil : profile.countries?[id]
    probeRetryAt[i] = nil
    switch result {
    case .failure(let failure):
      let count = (probeTimeouts[i] ?? 0) + 1
      probeTimeouts[i] = count
      let code: AuditErrorCode = count == 1 ? .timeout1 : (count == 2 ? .timeout2 : .timeoutLimit)
      audit.record(
        source: .probe, action: count == 1 ? .probeTimeout : .probeRetry,
        fromState: .flowing, toState: .warning, errorCode: code, lineIndex: i)
      if !isPortMode, failure is UnreachableLine, expected != nil, driftCandidates[i] == nil,
        !engine.relay.needsProof(i), !routeUnconfirmed, !ownershipLost, !reclaimingProxy,
        engine.relay.renewLine(i, for: 90, expectedLeaseGen: leaseGen) {
        // Maintain the existing pinned transport only. Do not claim a fresh IP observation.
        activeLeaseGenerations[i] = engine.relay.lineLeaseGeneration(i)
      }
      probeRetryAt[i] = ContinuousClock.now.advanced(by: .seconds(count == 1 ? 5 : count == 2 ? 10 : 15))
      probeWarnings[i] = "出口信息暂不可用，保留原线路并自动复核（第 \(count) 次）"
      if count <= 3 || count % 20 == 0 { log(labels[i] + " · " + (probeWarnings[i] ?? "")) }
      if count >= 3, failure is UnreachableLine { _ = beginFailover(i, startup: false) }
      writeHealth()
    case .success(let (first, second)):
      let firstCountryBad = (lockedCountry != nil && first.v4.country != lockedCountry)
      let firstIPBad = (expected != nil && first != expected)
      if firstCountryBad || firstIPBad {
        guard let second else {
          let count = (probeTimeouts[i] ?? 0) + 1
          probeTimeouts[i] = count
          engine.relay.holdForProof([i])
          driftCandidates[i] = first
          warn("suspect-\(i)", labels[i] + "出口异常，复核超时。已暂停该组，正在按原固定出口复核。")
          audit.record(
            source: .probe, action: .probeRetry,
            fromState: .warning, toState: .warning,
            errorCode: .driftTimeout, sameBaseline: false, lineIndex: i)
          probeRetryAt[i] = ContinuousClock.now.advanced(by: .seconds(3))
          probeWarnings[i] = "首次观测到出口异常，复核超时（第 \(count) 次），未判为恢复"
          log("告警 · \(labels[i])首次异常且复核超时（第 \(count) 次），保持告警重试")
          writeHealth()
          return
        }
        let secondCountryBad = (lockedCountry != nil && second.v4.country != lockedCountry)
        let secondIPBad = (expected != nil && second != expected)
        if secondCountryBad || secondIPBad {
          measured[id] = second
          let code: AuditErrorCode = secondCountryBad ? .countryDrift : .ipDrift
          let action: AuditAction = secondCountryBad ? .countryDrift : .ipDrift
          audit.record(source: .probe, action: action, fromState: .flowing, toState: .blocked, errorCode: code, sameBaseline: false, lineIndex: i)
          let why = secondCountryBad
            ? "锁定地区 " + Market.label(lockedCountry ?? "") + "，实测 " + Market.label(second.v4.country)
            : (firstCountryBad ? "复核虽回到同国但 IPv4 已变化，已阻断本组" : "已确认 IPv4 出口漂移，仅阻断本组")
          blockLine(i, reason: why, errorCode: code)
          return
        }
        guard engine.relay.renewLine(i, for: 90, expectedLeaseGen: leaseGen) else {
          blockLine(i, reason: "续租失败，已保持关闭", errorCode: .leaseExpired)
          return
        }
        if let g = engine.relay.lineLeaseGeneration(i) { activeLeaseGenerations[i] = g }
        probeTimeouts[i] = 0
        driftCandidates.removeValue(forKey: i)
        probeWarnings[i] = "短暂出口波动，复核已通过国家与 IPv4 双重核验"
        measured[id] = second
        groupLastVerified[i] = Date()
        updated = Date()
        log("告警 · \(labels[i])短暂出口波动，复核通过国家与原 IPv4")
        writeHealth()
        return
      }
      guard engine.relay.renewLine(i, for: 90, expectedLeaseGen: leaseGen) else {
        blockLine(i, reason: "续租失败，已保持关闭", errorCode: .leaseExpired)
        return
      }
      if let g = engine.relay.lineLeaseGeneration(i) { activeLeaseGenerations[i] = g }
      probeTimeouts[i] = 0
      probeWarnings.removeValue(forKey: i)
      driftCandidates.removeValue(forKey: i)
      measured[id] = first
      groupLastVerified[i] = Date()
      updated = Date()
      writeHealth()
    }
  }
  // A country change owns a private child. Revive that exact plan, never
  // fall back to the original process (its route may point to another country).
  func restartReplacement(_ i: Int, failed: (Engine, Plan)) throws {
    guard !isPortMode, !hotBusy, let baseline = activeBaseline(groups[i]),
      let pin = profile.pins[i], let country = lock(i),
      let base = plan, let current = nodes[pin.name], try Binding(pin.name, current) == pin
    else { throw Problem("无法确认原固定节点，请核对已有 VPN 订阅") }
    if !blockedGroups.contains(i) {
      blockLine(i, reason: "本组内核已退出，重新核验原节点", action: .coreExit, errorCode: .coreOrLeaseLost)
    }
    let stamp = epoch, gen = groupGenerations[i], revision = baselineRevision
    let core = effectiveCorePath, store = activeProxyStore, readRoutes = currentRoutes
    let owned = takeover.pending
    recoveringGroups.insert(i)
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      let child = Engine()
      let result = Result { () throws -> ExitPair in
        try checkEnvironment(core, owned: owned, allowLocalOnly: !owned, store: store, routesProvider: readRoutes)
        try child.start(core, failed.1, previewPort, guarded: true, internalOnly: true)
        let sample = try probeSingleLine(base, i, override: failed.1)
        guard sample == baseline, sample.v4.country == country else { throw Problem("原节点出口不符，保持本组阻断") }
        return sample
      }
      DispatchQueue.main.async { [weak self] in
        var adopted = false
        defer { if !adopted { DispatchQueue.global().async { child.stop() } } }
        guard let self, self.epoch == stamp else { return }
        defer { self.recoveringGroups.remove(i); self.writeHealth(); self.changed?() }
        do {
          let sample = try result.get()
          guard self.groupGenerations[i] == gen, self.baselineRevision == revision, self.blockedGroups.contains(i),
            self.replacements[i]?.0 === failed.0, self.profile.pins[i] == pin, self.takeover.pending == owned,
            !self.routeUnconfirmed, !self.ownershipLost, !self.reclaimingProxy, child.child?.isRunning == true
          else { throw Problem("状态已变化，未恢复本组") }
          try checkEnvironment(core, verifySignature: false, owned: owned, allowLocalOnly: !owned, store: store, routesProvider: readRoutes)
          guard self.engine.relay.restoreProtectedLine(i, leaseSeconds: 90) else { throw Problem("入口尚未就绪") }
          self.failedChildren.remove(i)
          self.replacements[i] = (child, failed.1)
          adopted = true
          self.invalidateGroup(i)
          self.blockedGroups.remove(i)
          self.blockedReasons[i] = nil
          self.probeTimeouts[i] = nil
          self.expiredGroups.remove(i)
          self.activeLeaseGenerations[i] = self.engine.relay.lineLeaseGeneration(i)
          self.measured[groups[i]] = sample
          self.groupLastVerified[i] = Date()
          self.audit.record(source: .uiButton, action: .groupRecover, fromState: .blocked, toState: .flowing, lineIndex: i)
          self.log(labels[i] + " · 已恢复原固定出口，其余组未重连")
        } catch {
          self.blockedReasons[i] = (error as? Problem)?.errorDescription ?? "原内核重建失败，保持本组阻断"
          self.log(labels[i] + " · " + (self.blockedReasons[i] ?? "恢复失败"))
        }
      }
    }
  }

  // Atomic protected-line recovery (used for blocked, expired, AND manual-direct >90s reconnect):
  // verifies generation, owner, node, country & IPv4, clears manualDirect + blockedLines in Relay,
  // installs a fresh monotonic lease, and only commits state if Relay succeeds.
  func recoverBlockedGroup(_ i: Int) throws {
    guard let plan, live, !pendingFirst, (0..<3).contains(i),
      blockedGroups.contains(i) || expiredGroups.contains(i) || directGroups.contains(i)
    else {
      throw Problem("当前组无需恢复或入口未就绪")
    }
    guard !routeUnconfirmed, !ownershipLost, !reclaimingProxy, !recoveringGroups.contains(i) else {
      throw Problem("请等待网络和代理恢复后再重试")
    }
    let startEpoch = epoch
    // P0-03: if recovering from manualDirect, IMMEDIATELY stop DIRECT forwarding BEFORE probing/prompting!
    // Failure/cancel/timeout leaves the group BLOCKED rather than silently continuing DIRECT.
    if directGroups.contains(i) || engine.relay.isDirect(i) {
      directGroups.remove(i)
      blockedGroups.insert(i)
      blockedReasons[i] = "正在从直连切回固定代理（已先阻断旧直连）"
      _ = engine.relay.setBlocked(true, line: i)
      invalidateGroup(i)
      writeHealth()
    }
    if let failed = replacements[i], failed.0.child?.isRunning != true {
      try restartReplacement(i, failed: failed)
      return
    }
    let startGen = groupGenerations[i]
    let startRev = baselineRevision
    recoveringGroups.insert(i)
    defer { recoveringGroups.remove(i); writeHealth() }
    var pendingOwnerUpdate: (port: Int, owner: PortOwner, ackUnknown: Bool)?
    if isPortMode, let spec = try currentUpstreamBindings()[i] {
      guard isPortListening(spec.port) else {
        throw Problem("上游端口 127.0.0.1:\(spec.port) 仍未监听，保持关闭")
      }
      let freshOwner = currentOwner(of: spec.port)
      if freshOwner.status == "not_listening" || freshOwner.status == "conflict" {
        throw Problem("上游端口监听状态异常或冲突，保持关闭")
      }
      var ackUnknown = false
      if let oldOwner = upstreamOwners[spec.port] {
        let cmp = PortOwner.compare(old: oldOwner, now: freshOwner)
        if cmp != .verifiedSame {
          let detail = "端口 127.0.0.1:\(spec.port) 原身份：\(oldOwner.status) / 新身份：\(freshOwner.status)"
          guard confirmPrompt(
            cmp == .unknownBoth ? "上游属主不可核实，仅以受限兼容模式恢复\(labels[i])？" : "上游监听进程身份已变化，确认刷新并继续核验\(labels[i])？",
            detail + "\n受限兼容端口不可用于自动回滚或高安全更新。仅当确认是你本人启动的代理时才可继续。"
          ) else { throw Problem("已取消，保持关闭") }
          guard epoch == startEpoch, groupGenerations[i] == startGen, baselineRevision == startRev, isPortListening(spec.port) else {
            throw Problem("确认期间网络状态已变化，已中止恢复")
          }
          if cmp == .unknownBoth || freshOwner.status == "privileged_or_unknown" { ackUnknown = true }
        }
      } else if freshOwner.status == "privileged_or_unknown" {
        guard confirmPrompt(
          "上游属主不可核实，以受限兼容模式恢复\(labels[i])？",
          "端口 127.0.0.1:\(spec.port) 为特权或不可见进程，无法证明唯一属主；不可用于自动回滚或自动更新。"
        ) else { throw Problem("已取消，保持关闭") }
        ackUnknown = true
      }
      pendingOwnerUpdate = (spec.port, freshOwner, ackUnknown)
    }
    let id = groups[i]
    let overridePlan = replacements[i]?.1
    let sample = try (isolatedTestMode ? testProbeSingle : nil)?(plan, i, overridePlan)
      ?? probeSingleLine(plan, i, override: overridePlan, retryTransport: false)
    guard epoch == startEpoch, groupGenerations[i] == startGen, baselineRevision == startRev else {
      throw Problem("核验期间状态已变化，请重试")
    }
    if let country = isPortMode ? nil : profile.countries?[id], sample.v4.country != country {
      throw Problem("复核地区仍与锁定国家不符（\(sample.v4.country)），保持关闭")
    }
    let baseline = activeBaseline(id)
    var updatedBaseline = false
    if let baseline, sample != baseline {
      guard confirmPrompt(
        "出口 IPv4 已变化，确认更新并恢复\(labels[i])？",
        "新 IPv4 · \(sample.display)\n确认后仅更新本组基准并解除阻断。"
      ) else { throw Problem("已取消，保持关闭") }
      guard epoch == startEpoch, groupGenerations[i] == startGen, baselineRevision == startRev else {
        throw Problem("确认期间状态已变化，已中止恢复")
      }
      if isPortMode, let upd = pendingOwnerUpdate {
        let recheck = currentOwner(of: upd.port)
        let rCmp = PortOwner.compare(old: upd.owner, now: recheck)
        guard isPortListening(upd.port), rCmp == .verifiedSame || (upd.ackUnknown && rCmp == .unknownBoth) else {
          throw Problem("确认期间上游监听进程再次变化，已中止恢复")
        }
      }
      var next = profile
      if isPortMode {
        var map = next.upstreamBaseline ?? [:]
        map[id] = sample
        next.upstreamBaseline = map
      } else {
        next.expected[id] = sample
      }
      try persist(next)
      baselineRevision += 1
      updatedBaseline = true
    }
    // Always re-verify upstream owner right before opening the protected route (even if IPv4 didn't change).
    if isPortMode, let upd = pendingOwnerUpdate {
      let recheck = currentOwner(of: upd.port)
      let rCmp = PortOwner.compare(old: upd.owner, now: recheck)
      guard isPortListening(upd.port), rCmp == .verifiedSame || (upd.ackUnknown && rCmp == .unknownBoth) else {
        throw Problem("放行前上游监听进程变化，保持关闭")
      }
    }
    guard !routeUnconfirmed, !ownershipLost, !reclaimingProxy,
      !takeover.pending || (isolatedTestMode && testSkipEnvCheck) || proxyOwnedAcrossStore(activeProxyStore)
    else { throw Problem("代理状态已变化，本组暂不恢复") }
    // Only commit owner update and clear direct/blocked state AFTER Relay atomically succeeds.
    guard engine.relay.restoreProtectedLine(i, leaseSeconds: 90) else {
      throw Problem("中继线路恢复失败，保持关闭")
    }
    if let upd = pendingOwnerUpdate {
      upstreamOwners[upd.port] = upd.owner
      if upd.ackUnknown { acknowledgedUnknownPorts.insert(upd.port) }
      else { acknowledgedUnknownPorts.remove(upd.port) }
    }
    if let g = engine.relay.lineLeaseGeneration(i) { activeLeaseGenerations[i] = g }
    invalidateGroup(i)
    measured[id] = sample
    directGroups.remove(i)
    blockedGroups.remove(i)
    expiredGroups.remove(i)
    blockedReasons.removeValue(forKey: i)
    probeTimeouts[i] = 0
    probeWarnings.removeValue(forKey: i)
    driftCandidates.removeValue(forKey: i)
    groupLastVerified[i] = Date()
    updated = Date()
    // Explicit manual recovery clears drift latch for this recovered line.
    if blockedGroups.isEmpty { reconnect.clearDriftLatch() }
    audit.record(
      source: .uiButton, action: .groupRecover,
      fromState: .blocked, toState: .flowing,
      sameBaseline: !updatedBaseline, lineIndex: i)
    log("\(labels[i]) · 已人工复核并恢复固定代理")
  }
  func receive(_ result: Result<[String: ExitPair], Error>, ids: Set<String>, stamp: UUID) {
    guard self.epoch == stamp, checking, plan != nil else { return }
    let isReconnectAttempt = (reconnect.phase == .attempting)
    guard case .success(let actual) = result, Set(actual.keys) == ids else {
      let msg: String
      let code: AuditErrorCode
      if case .failure(let unavailable as UnreachableLine) = result {
        if live && pendingFirst && !isPortMode && !firstSample.isEmpty && !RuntimeEnv.isCandidate {
          // Keep the unverified listener closed and the owned transaction intact.
          // A transient provider outage just after handoff must not release the proxy.
          if ContinuousClock.now < startDeadline.advanced(by: .seconds(-20)) {
            let token = epoch
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
              guard let self, self.epoch == token, self.live, self.pendingFirst, self.checking else { return }
              self.checking = false
              self.verify()
            }
            return
          }
        }
        if !live, beginFailover(unavailable.index, startup: true) { return }
        msg = unavailable.localizedDescription
        code = .probeFailed
      } else if case .failure(let problem as Problem) = result {
        msg = problem.errorDescription ?? "线路不可用"
        code = .probeFailed
      } else {
        msg = "出口响应不完整，已停止入口"
        code = .incompleteProbe
      }
      stop(msg, source: .probe, errorCode: code, preserveReconnect: isReconnectAttempt)
      if isReconnectAttempt {
        reconnect.onAttemptFailed(
          error: msg, fatalNoRetry: false,
          currentFingerprint: currentProfileFingerprint(),
          executeAttempt: { [weak self] f, a in self?.executeReconnectAttempt(f, attempt: a) })
        log(reconnect.statusText)
        writeHealth()
      }
      return
    }
    if !isPortMode {
      guard
        actual.allSatisfy({ id, pair in
          guard let country = profile.countries?[id] else { return true }
          return pair.v4.country == country
        })
      else {
        stop("实测出口不符合锁定地区 · 已停止入口", source: .probe, errorCode: .countryMismatch)
        return
      }
    }
    self.measured = actual
    let known = isPortMode
      ? (profile.upstreamBaseline ?? [:]).filter { ids.contains($0.key) }
      : (ids.contains(groups[3]) ? profile.expected : profile.independent.expected)
    if !known.isEmpty && !matches(known, actual, ids) {
      let changes = groups.indices.prefix(3).filter { ids.contains(groups[$0]) && actual[groups[$0]] != known[groups[$0]] }
      // Never enter partial group-blocking while initial handoff (pendingFirst) is still incomplete!
      if live && !pendingFirst {
        checking = false
        for i in changes {
          blockLine(i, reason: "已确认 IPv4 出口漂移，仅阻断本组", errorCode: .ipDrift)
        }
        return
      }
      if live && pendingFirst {
        stop("首次接管复核出口变化", source: .probe, errorCode: .handoffDrift)
        return
      }
      if isPortMode {
        let detail = changes.map { labels[$0] + " · " + (actual[groups[$0]]?.display ?? "") }
        guard confirmPrompt("上游出口 IPv4 已变化，确认更新基准？", detail.joined(separator: "\n") + "\n仅更新本程序记录的基准，不会修改上游 VPN。"),
          stamp == epoch, plan != nil else {
          if stamp == epoch { stop("已取消更新上游基准", source: .uiButton, errorCode: .userCancel) }
          return
        }
        var next = profile
        var map = next.upstreamBaseline ?? [:]
        for (k, v) in actual { map[k] = v }
        next.upstreamBaseline = map
        do {
          try persist(next)
          baselineRevision += 1
        } catch { stop("保存上游基准失败", source: .internal, errorCode: .persistFailed); return }
      } else {
        guard !changes.isEmpty, changes.allSatisfy({ i in
          guard let pin = profile.pins[i] else { return false }
          return profile.manualRebind?[groups[i]] == pin.identity
        }) else { stop("出口不匹配 · 已停止，需手动核实并重设锁", source: .probe, errorCode: .baselineMismatch); return }
        let detail = changes.map { labels[$0] + " · " + (actual[groups[$0]]?.display ?? "") }
        guard confirmPrompt("确认手选节点的新 IPv4？", detail.joined(separator:"\n") + "\n仅更新以上手选组。"),
          stamp == epoch, plan != nil else {
          if stamp == epoch { stop("已取消更新出口", source: .uiButton, errorCode: .userCancel) }
          return
        }
        var next = profile
        next.expected = actual
        next.manualRebind = nil
        do {
          try persist(next)
          baselineRevision += 1
        } catch { stop("保存手选出口失败", source: .internal, errorCode: .persistFailed); return }
      }
    } else if !live && !isPortMode && profile.manualRebind?.isEmpty == false {
      var next = profile
      next.manualRebind = nil
      do { try persist(next) } catch { stop("无法完成手动绑定", source: .internal, errorCode: .persistFailed); return }
    }
    if !self.live {
      firstSample = actual
      if isPortMode {
        // P0-03 gate 2: re-verify ALL upstream owners BEFORE modifying system proxy!
        do { try verifyUpstreamOwnersUnchanged() }
        catch {
          handoff = nil
          stop((error as? Problem)?.errorDescription ?? "接管前上游身份变化，已停止", source: .probe, errorCode: .upstreamReplaced)
          return
        }
      }
      if let prior = handoff {
        guard prior == PreviousVPN.none else {
          handoff = nil
          stop("已禁用自动断开第三方 VPN", source: .internal, errorCode: .installFailed)
          return
        }
        guard engine.child?.isRunning == true, engine.relay.ready else {
          handoff = nil
          stop("内核状态变化", source: .internal, errorCode: .installFailed)
          return
        }
        // P1-03: run takeover.install asynchronously with bounded installDeadline so tick() never freezes.
        log("正在接管 · 自动恢复保护已准备")
        let opID = UUID()
        let startStamp = epoch
        let snapCopy = takeoverContext?.snapshot
        let exclusive = exclusiveRequested && !isPortMode && !isolatedTestMode && !RuntimeEnv.isCandidate
        exclusiveRequested = false
        let claimPort = claimedSystemProxyPort
        let storeRef = activeProxyStore
        let routesFn = currentRoutes
        let receiptCopy = takeover.receipt
        installing = true
        installingSince = .now
        installOperationID = opID
        installDeadline = ContinuousClock.now.advanced(by: .seconds(90))
        checking = false
        let ownerFn: (Int) -> PortOwner = isolatedTestMode && testOwnerOf != nil ? testOwnerOf! : UpstreamDiscovery.owner(of:)
        let listenFn: (Int) -> Bool = isolatedTestMode && testListening != nil ? testListening! : listening
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
          let result = Result {
            let cancelled = { [weak self] () -> Bool in
              guard let self else { return true }
              return DispatchQueue.main.sync { self.installOperationID != opID || self.epoch != startStamp }
            }
            func install(_ effective: PriorNetworkSnapshot?) throws {
              try Takeover(receipt: receiptCopy).install(
                PreviousVPN.none, claimedPort: exclusive ? nil : claimPort,
                snapshot: effective, retired: exclusive ? snapCopy : nil,
                store: storeRef, routesProvider: routesFn, ownerLookup: ownerFn,
                isListeningFn: listenFn, isCancelled: cancelled)
            }
            if exclusive {
              guard let before = snapCopy else { throw Problem("缺少接管前网络快照") }
              return try Exclusive.prepare(before, store: storeRef, cancelled: cancelled) { try install($0) } as PriorNetworkSnapshot?
            }
            try install(snapCopy)
            return snapCopy
          }
          DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            guard self.installOperationID == opID, self.epoch == startStamp else {
              // Timed out or cancelled while waiting — never commit stale state!
              return
            }
            self.installing = false
            self.installingSince = nil
            self.installOperationID = nil
            self.installDeadline = nil
            switch result {
            case .success(let effective):
              if exclusive, let effective {
                self.claimedSystemProxyPort = nil
                self.takeoverContext = TakeoverContext(snapshot: effective, capturedAt: Date())
              }
              self.invalidateExternal()
              self.observation = nil
              self.live = true
              self.pendingFirst = true
              self.startDeadline = ContinuousClock.now.advanced(by: .seconds(100))
              self.verify()
            case .failure(let error):
              self.handoff = nil
              self.stop((error as? Problem)?.errorDescription ?? "接管失败，入口已停止", source: .internal, errorCode: .installFailed)
            }
          }
        }
        return
      }
      // Local-only mode: re-probe through the same fixed nodes after staging completes.
      self.checking = false
      self.live = true
      self.pendingFirst = true
      self.startDeadline = ContinuousClock.now.advanced(by: .seconds(100))
      self.verify()
      return
    }
    if pendingFirst && !firstSample.isEmpty {
      guard firstSample == actual else {
        stop("切换期间出口发生变化，已停止入口", source: .probe, errorCode: .handoffDrift)
        return
      }
      if known.isEmpty {
        var next = profile
        if isPortMode {
          var map = next.upstreamBaseline ?? [:]
          for (k, v) in actual { map[k] = v }
          next.upstreamBaseline = map
        } else {
          next.expected = actual
        }
        do { try persist(next) } catch {
          stop("无法保存出口基准，已停止入口", source: .internal, errorCode: .persistFailed)
          return
        }
      }
      firstSample = [:]
    }
    finishVerifiedStart(ids: ids)
  }
  private func finishVerifiedStart(ids: Set<String>, unavailable: Set<Int> = [], changed: Set<Int> = []) {
    // P0-03 gate 3: verify ALL upstream owners AND internal listener PID right before initial renew!
    if isPortMode {
      do { try verifyUpstreamOwnersUnchanged() }
      catch {
        stop((error as? Problem)?.errorDescription ?? "放行前上游身份变化，已停止入口", source: .probe, errorCode: .upstreamReplaced)
        return
      }
    }
    if let p = plan, !(isolatedTestMode && testSkipEnvCheck), let childPID = engine.child?.processIdentifier, childPID > 1 {
      guard p.ports.allSatisfy({ owns($0, childPID) }) else {
        stop("内部受控内核监听端口归属异常，已停止入口", source: .probe, errorCode: .coreOrLeaseLost)
        return
      }
    }
    if takeover.pending && !(isolatedTestMode && testSkipEnvCheck) && !proxyOwnedAcrossStore(activeProxyStore) {
      checkOwnership()
      return
    }
    guard self.engine.child?.isRunning == true,
      self.engine.relay.renew(for: 90, initial: self.pendingFirst,
        withholding: unavailable.union(changed).union(pendingReconnectIntent?.driftBlockedLines ?? []))
    else {
      self.stop("验证已过期 · 入口已停止", source: .probe, errorCode: .leaseExpired)
      return
    }
    for i in 0..<3 {
      if let g = engine.relay.lineLeaseGeneration(i) { activeLeaseGenerations[i] = g }
    }
    // B03: If reconnecting with previously drift-blocked lines, keep those lines blocked (never auto-unblock drift!).
    let priorDriftBlocked = (pendingReconnectIntent?.driftBlockedLines ?? []).union(changed)
    expiredGroups.formUnion(unavailable.subtracting(priorDriftBlocked))
    for i in expiredGroups {
      probeTimeouts[i] = 1
      probeWarnings[i] = "原节点暂不可达，已隔离。可直接选择另一通道的同国节点"
      audit.record(source: .probe, action: .leaseExpired, fromState: .starting, toState: .expired,
                   errorCode: .probeFailed, lineIndex: i)
    }
    let wasReconnecting = (reconnect.phase == .attempting)
    rebuildingTakeoverTxID = nil
    pendingReconnectIntent = nil
    reconnect.onAttemptSucceeded()
    if !priorDriftBlocked.isEmpty {
      for lineIdx in priorDriftBlocked.sorted() where enabled.contains(groups[lineIdx]) {
        blockLine(lineIdx, reason: "该组此前存在确认漂移，自动重连已保持阻断等待人工复核", errorCode: .ipDrift)
      }
    }
    let now = Date()
    for i in 0..<3 where ids.contains(groups[i]) && !blockedGroups.contains(i) && !expiredGroups.contains(i) {
      groupLastVerified[i] = now
    }
    if pendingFirst && takeover.pending { acceptanceUntil = ContinuousClock.now.advanced(by: .seconds(90)) }
    cancelBootTakeover()
    self.pendingFirst = false
    self.startPhase = "idle"
    self.updated = now
    self.checking = false
    self.startError = nil
    _ = captureFrozenRouteIntent()
    audit.record(
      source: wasReconnecting ? .systemEvent : .internal,
      action: wasReconnecting ? .reconnectSucceeded : .startOK,
      fromState: .starting, toState: takeover.pending ? .owned : .localActive,
      sameBaseline: unavailable.isEmpty && priorDriftBlocked.isEmpty)
    writeHealth()
    if !expiredGroups.isEmpty || !blockedGroups.isEmpty {
      self.log("已恢复核验通过的线路，异常组独立隔离。可在未连通组手动选择节点")
      return
    }
    self.log(wasReconnecting ? "原固定线路已自动重连并通过出口核验" : (takeover.pending ? (isPortMode ? "上游端口代理已开启 · 系统代理已接管" : "代理已开启 · 系统代理已接管") : "本地入口已开启"))
  }
  var pendingFirst = false
  var observation: Observation?
  var external = [String: ExitPair]()
  var externalChecking = false, autoProbe = false
  var nextExternal = ContinuousClock.now
  var externalTime: String?
  var externalWarning: String?
  var sampleID = UUID()
  var rounds = 0, switching = false
  var nextHealth = ContinuousClock.now
  var pending: Set<Int> { Set(profile.quarantine ?? []) }
  var denied: Set<Int> { pending.union(observation?.rejected ?? []) }
  var armed: Bool {
    observation?.capable == true && profile.ruleSeal != nil && observation?.seal == profile.ruleSeal
  }
  var alert: String? {
    if takeover.pending && plan == nil { return "警告 · 入口关闭，请点击恢复原网络并核实 VPN" }
    if plan != nil {
      if !takeoverInUse, let idleProxyWarning { return idleProxyWarning }
      if ownershipLost { return "警告 · 系统代理被更改，浏览器等应用的实际出口未确认" }
      if engine.relay.hasPendingProof { return "警告 · 线路已暂停，正在按原固定出口重新核验" }
      if allEnabledInactive() {
        if !isPortMode && (!expiredGroups.isEmpty || !failedChildren.isEmpty) {
          return "警告 · 正在自动复核到期线路，确认出口漂移的组仍需人工核实"
        }
        return "警告 · 全部已启用组已阻断或租约过期，等待人工复核恢复"
      }
      if !blockedGroups.isEmpty || !expiredGroups.isEmpty {
        let affected = blockedGroups.union(expiredGroups).sorted().map { labels[$0] }.joined(separator: "、")
        return "警告 · " + affected + " 已阻断或过期，其余正常组保持运行"
      }
      if !probeWarnings.isEmpty {
        let names = probeWarnings.keys.sorted().map { labels[$0] }.joined(separator: "、")
        return "告警 · " + names + " 探测超时，正在重试"
      }
      return nil
    }
    if takeoverInUse { return nil }
    if let externalWarning, !external.isEmpty { return externalWarning }
    if let idleProxyWarning { return idleProxyWarning }
    if lostCore { return "警告 · Clash 内核已退出，存在直连风险，请暂停联网并核实出口" }
    if damaged { return "警告 · 配置损坏，请手动恢复" }
    if switching { return "正在核对异常组的阻断状态" }
    if !denied.isEmpty {
      let names = denied.sorted().map { labels[$0] }.joined(separator: "、")
      let done = denied.isSubset(of: observation?.rejected ?? [])
      return "警告 · " + names + (done ? " 已拒绝新连接" : " 阻断未确认")
        + (externalWarning.map { " · " + $0 } ?? "")
    }
    if autoProbe && observation == nil { return "警告 · 无法确认 Clash 状态" }
    if profile.ruleSeal != nil && !armed { return "警告 · 系统路由、Clash 节点或规则变化，阻断能力未确认" }
    if let view = observation, view.tun || autoProbe, let warning = view.warning { return warning }
    return externalWarning
  }
  // Monotonic, per-session counters. A permitted route is not proof that
  // the wider Internet was reachable between two measurements.
  private var allPermittedSince: ContinuousClock.Instant?
  private var longestPermittedSeconds: Int64 = 0
  private var lastContinuityTick: ContinuousClock.Instant?
  private var guardInterruptions = 0
  private var alternateCounts = [Int: Int]()
  private func trackContinuity() {
    let now = ContinuousClock.now
    let gap = lastContinuityTick.map { now > $0.advanced(by: .seconds(10)) } ?? false
    lastContinuityTick = now
    let ready = live && !pendingFirst && takeover.pending && !ownershipLost && !routeUnconfirmed &&
      directGroups.isEmpty && enabled.count == 3 && (0..<3).allSatisfy { engine.relay.linePermitted($0) }
    if !ready || gap {
      if allPermittedSince != nil { guardInterruptions += 1 }
      allPermittedSince = nil
    }
    if ready {
      if allPermittedSince == nil { allPermittedSince = now }
      longestPermittedSeconds = max(longestPermittedSeconds, allPermittedSince?.duration(to: now).components.seconds ?? 0)
    }
  }
  func writeHealth() {
    guard (observeEnabled || watcher != nil), !snapshot, !damaged, fm.fileExists(atPath: file.path) else { return }
    let enabledIndices = (0..<3).filter { enabled.contains(groups[$0]) }
    let expiredNow = engine.relay.expiredLines(enabledIndices).union(expiredGroups)
    let verifiedGroups = enabledIndices.filter { groupState($0) == .protected && engine.relay.lineRemainingSeconds($0) > 0 }
    let statesDict = Dictionary(uniqueKeysWithValues: (0..<3).map { (groups[$0], groupState($0).rawValue) })
    let lastVerifiedDict = Dictionary(uniqueKeysWithValues: groupLastVerified.map { (groups[$0.key], Int($0.value.timeIntervalSince1970)) })
    let remainingDict = Dictionary(uniqueKeysWithValues: enabledIndices.map { (groups[$0], engine.relay.lineRemainingSeconds($0)) })
    if live && alternateCounts.isEmpty && !isPortMode {
      for i in 0..<3 { alternateCounts[i] = samePlanCandidates(i).count }
    }
    let report: Node = [
      "permittedSeconds": allPermittedSince?.duration(to: .now).components.seconds ?? 0,
      "longestPermittedSeconds": longestPermittedSeconds, "guardInterruptions": guardInterruptions,
      "samePlanAlternates": (0..<3).map { alternateCounts[$0] ?? 0 },
      "bootPending": bootAutoTakeoverPending || bootConnecting,
      "autoTakeover": profile.autoTakeoverOnLaunch ?? true,
      "discovery":scanning,"apps":scanningDomestic,"pathReady":path != nil,"observing":sampling,"savedOnce":savedOnce, "activating":starting, "pid": ProcessInfo.processInfo.processIdentifier, "supervised": Resident.managed,
      "watching": watcher?.watching == true, "version": MacUpdate.current,
      "operatingMode": profile.operatingMode ?? "subscription",
      "enabledGroups": enabledIndices,
      "blockedGroups": blockedGroups.sorted(),
      "expiredGroups": expiredNow.sorted(),
      "directGroups": directGroups.sorted(),
      "warningGroups": probeWarnings.keys.sorted(),
      "recoveringGroups": recoveringGroups.sorted(),
      "verifiedGroups": verifiedGroups.sorted(),
      "allInactive": allEnabledInactive(),
      "groupStates": statesDict,
      "groupLastVerifiedEpoch": lastVerifiedDict,
      "groupLeaseRemainingSec": remainingDict,
      "updatePhase": runtimeUpdatePhase != .idle ? runtimeUpdatePhase.rawValue : (pendingCorruptMessage != nil ? "corrupt" : (pendingUpdate?.phase ?? "idle")),
      "pendingCorrupt": pendingCorruptMessage != nil,
      "autoReconnectPending": autoReconnectPending,
      "autoReconnectAttempt": autoReconnectAttempt,
      "autoReconnectPhase": autoReconnectPhase,
      "autoReconnectExhausted": autoReconnectExhausted,
      "autoReconnectReason": autoReconnectReason,
      "buildMode": RuntimeEnv.buildMode.rawValue,
      "timeoutGroups": probeWarnings.keys.sorted(),
      "heartbeat": Int(Date().timeIntervalSince1970),
      "routeUnconfirmed": routeUnconfirmed, "owned": takeover.pending && plan != nil && !ownershipLost, "independentVerified": independentVerified,
      "independentCheck": independentVerified ? Int(updated.timeIntervalSince1970) : 0,
      "startFailed": startError != nil, "failedClosed": takeover.pending && plan == nil, "waitingJapan": japanDeadline != nil,
      "periodic": autoProbe, "armed": armed, "rounds": rounds, "sampling": externalChecking,
      "verified": external.count == 4 && profile.externalBaseline == external && alert == nil,
      "matched": groups.filter {
        external[$0] != nil && external[$0] == profile.externalBaseline?[$0]
      }.count,
      "rejected": observation?.rejected.count ?? 0, "warning": alert != nil,
      "active": observation?.rows.count ?? 0,
      "last": externalTime ?? "",
      "nextSeconds": max(0, ContinuousClock.now.duration(to: nextExternal).components.seconds),
    ]
    // Section 5.7: Write health.json strictly 0600 atomically with O_NOFOLLOW.
    if let data = try? JSONSerialization.data(withJSONObject: report) {
      try? SubscriptionVault.writeStrict0600(data, to: directory.appendingPathComponent("health.json"), in: directory)
    }
  }
  func externalCheck() {
    guard !snapshot, !takeoverInUse, !externalChecking, !switching, let view = observation,
      view.guarded
    else {
      return
    }
    externalChecking = true
    let stamp = sampleID
    let baseline = profile.externalBaseline
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let measured = try? Round.run(view, baseline)
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        self.externalChecking = false
        guard stamp == self.sampleID else {
          self.nextExternal = .now
          return
        }
        self.rounds += 1
        self.nextExternal = ContinuousClock.now.advanced(by: .seconds(30))
        defer { self.writeHealth() }
        guard let measured, self.observation?.guarded == true else {
          self.external = [:]
          self.externalTime = nil
          self.externalWarning = "警告 · 出口探测失败或路径已改变"
          self.log(self.externalWarning!)
          return
        }
        self.external = measured.samples
        if self.armed && measured.samples == baseline { self.lostCore = false }
        self.externalTime = Date().formatted(date: .omitted, time: .standard)
        self.externalWarning = nil
        if !measured.incomplete.isEmpty {
          self.externalWarning = "警告 · 部分探针失败，保留原节点"
        } else if let baseline, measured.samples.contains(where: { baseline[$0.key] != $0.value }) {
          self.externalWarning = "警告 · 出口数据变化，请核查"
        }
        let changes = ExitGuard.changedGroups(samples: measured.samples,
          expected: self.isPortMode ? (self.profile.upstreamBaseline ?? [:]) : self.profile.expected,
          countries: self.isPortMode ? [:] : (self.profile.countries ?? [:]))
        defer { self.lastExternalChanges = changes }
        if !changes.isEmpty {
          let text = changes.joined(separator: "、") + "与稳定器固定出口不符。当前由外部 VPN 控制，请核查。"
          self.externalWarning = "警告 · " + text
          if changes != self.lastExternalChanges { self.warn("external-drift", text) }
          self.audit.record(source: .probe, action: .ipDrift, fromState: .externalTun, toState: .externalAlert,
            errorCode: .readonlyAlert, sameBaseline: false)
          self.log("警告 · " + text)
        } else if !measured.confirmed.isEmpty && self.armed {
          self.latch(measured.confirmed)
        } else {
          self.log(self.alert ?? (baseline == nil ? "探针已完成 · 等待确认基准" : "四组 IPv4 出口符合基准"))
        }
      }
    }
  }
  // External Clash monitoring is strictly read-only: confirmed drift warns only, never writes third-party selectors.
  func latch(_ indices: Set<Int>) {
    guard !indices.isEmpty else { return }
    let names = indices.sorted().map { labels[$0] }.joined(separator: "、")
    externalWarning = "警告 · 外部 VPN 出口变化（" + names + "），只读监控未改动第三方策略"
    audit.record(
      source: .probe, action: .ipDrift,
      fromState: .externalTun, toState: .externalAlert,
      errorCode: .readonlyAlert, sameBaseline: false)
    warn("external-drift", externalWarning!)
    log(externalWarning!)
    writeHealth()
  }
  func scanUpstreams() {
    guard !snapshot, !scanningUpstreams else { return }
    scanningUpstreams = true
    let manual = profile.manualPorts ?? []
    var selfPorts: Set<Int> = [previewPort]
    if let p = plan { selfPorts.formUnion(p.ports) }
    // B01: Candidate mode NEVER scans production VPN configs or production proxy ports.
    let isCand = RuntimeEnv.isCandidate
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let inv = isCand ? VPNInventory() : (try? VPNInventory.read())
      let found = UpstreamDiscovery.discover(
        manual: manual, selfPorts: selfPorts, vpnInventory: inv, routes: isCand ? ["en0"] : nil)
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        self.scanningUpstreams = false
        self.upstreams = found
        self.changed?()
      }
    }
  }
  func recover(_ i: Int) throws {
    audit.record(source: .uiButton, action: .thirdPartyWriteBlocked, fromState: auditState, toState: auditState, errorCode: .thirdPartyBlocked, lineIndex: i)
    throw Problem("已禁用修改第三方 VPN 策略组，请在原客户端自行恢复")
  }
  func invalidateExternal() {
    sampleID = UUID()
    external = [:]
    externalTime = nil
    if autoProbe { nextExternal = .now }
  }
  private var sampling = false
  private var nextSample = ContinuousClock.now
  private var retryAfter = ContinuousClock.now
  func observeClash() {
    // B01: Candidate mode never connects to real Clash control interface.
    guard !RuntimeEnv.isCandidate, !snapshot, !sampling, !switching, ContinuousClock.now >= nextSample else { return }
    sampling = true
    nextSample = ContinuousClock.now.advanced(by: .seconds(5))
    let stamp = sampleID
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let result = try? Observation.sample()
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        self.sampling = false
        guard !self.takeoverInUse, self.plan == nil, !self.switching, stamp == self.sampleID else { return }
        let prior = self.alert
        let last = self.observation
        self.observation = result
        if last?.seal != result?.seal || last?.guarded != result?.guarded
          || last?.rejected != result?.rejected || last?.port != result?.port
        {
          self.invalidateExternal()
        }
        if self.autoProbe && (last?.guarded == true && result?.guarded != true
          || result?.tun == true && (result?.warning != nil || !self.armed)) {
          if last?.guarded != result?.guarded || last?.seal != result?.seal || last?.warning != result?.warning {
            self.warn("external-policy", "外部 VPN 的路由或分组策略未通过核验，浏览器等应用的出口可能已变化。")
          }
        }
        // Local-only mode must NOT depend on or stop due to Clash TUN.
        // Never mutate third-party Clash groups automatically; alert only.
        if let view = result, self.armed, ContinuousClock.now >= self.retryAfter {
          let missing = self.pending.subtracting(view.rejected)
          if !missing.isEmpty {
            self.retryAfter = ContinuousClock.now.advanced(by: .seconds(60))
            self.externalWarning = "警告 · 外部 VPN 策略状态变化（只读监控，未改动第三方设置）"
            self.log(self.externalWarning!)
            self.writeHealth()
            return
          }
        }
        if self.alert != prior || last?.guarded != result?.guarded
          || (last == nil && result == nil && self.events.isEmpty && self.autoProbe)
        {
          self.log(self.alert ?? (self.armed ? "固定策略已核实 · 等待 IPv4 核验" : "请核查当前代理状态"))
          self.writeHealth()
        }
      }
    }
  }
}

extension Session {
  static let ticketName = "once.jp3"
  var ticket: URL { directory.appendingPathComponent(Self.ticketName) }
  func validateSelectedJapan() throws {
    let pool = nodes
    let ids = Set(groups.prefix(3))
    guard profile.dual == false, !damaged, !takeover.pending,
      sources.contains(where:{ $0.id == sourceIDs[0] }),
      sourceIDs[0] == profile.sources?["0"], let binding = profile.pins[0],
      Market.code(binding.name) == "JP",
      profile.pins.prefix(3).allSatisfy({ $0 == binding }),
      let expected = profile.expected[groups[0]], expected.v4.country == "JP",
      ids.allSatisfy({ profile.countries?[$0] == "JP" && profile.expected[$0] == expected }),
      profile.manualRebind?.isEmpty != false, enabled == ids,
      case .verge = try validatedVPN(VPNInventory.read(), VPNInventory.routes())
    else { throw Problem("订阅、线路或原网络有变化，取消接管") }
    _ = try profile.independent.validate(pool)
    guard let prefs = SCPreferencesCreate(nil,"Proxy read-only check" as CFString,nil),
      let set = SCNetworkSetCopyCurrent(prefs), let services = SCNetworkSetCopyServices(set) as? [SCNetworkService] else {throw Problem("无法检查服务")}
    var count=0
    for svc in services where SCNetworkServiceGetEnabled(svc) {
      guard let iface=SCNetworkServiceGetInterface(svc),
        let name=SCNetworkInterfaceGetBSDName(iface) as String?,name.hasPrefix("en") else {continue}
      guard let proto=SCNetworkServiceCopyProtocol(svc,kSCNetworkProtocolTypeProxies),
        SCNetworkProtocolGetEnabled(proto) else { throw Problem("系统代理不可用") }
      let original=SCNetworkProtocolGetConfiguration(proto) as? Node ?? [:]
      let owned=try ProxyReceipt.pointingHere(original,vergePort:observation?.port)
      let old=original.filter {ProxyReceipt.keys.contains($0.key)}
      let restored=try ProxyReceipt.restoring(owned,old,vergePort:observation?.port)
      guard NSDictionary(dictionary:original).isEqual(to:restored) else {throw Problem("还原模拟失败")}
      count+=1
    }
    guard count>0 else {throw Problem("无可用网络服务")}
  }
  func claimSavedOnce() -> Bool {
    guard CommandLine.arguments.dropFirst().elementsEqual(["--background","--supervised","--saved-jp-once"]),
      let attrs=try? fm.attributesOfItem(atPath:ticket.path),
      attrs[.type] as? FileAttributeType == .typeRegular,attrs[.ownerAccountID] as? Int == Int(getuid()),
      attrs[.posixPermissions] as? Int == 384, let date=attrs[.modificationDate] as? Date,
      (0..<120).contains(-date.timeIntervalSinceNow), let candidate=try? Data(contentsOf:ticket),
      candidate == (try? Data(contentsOf:file)) else {return false}
    do {try fm.removeItem(at:ticket); return true} catch {return false}
  }
}
