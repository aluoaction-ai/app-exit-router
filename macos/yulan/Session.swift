import AppKit
import Network
import Security
import ServiceManagement
import SystemConfiguration

let previewPort = 17891
let mountedCore =
  [Resident.mounted].map { $0 + "/Clash Verge.app/Contents/MacOS/verge-mihomo" }
  .first(where: fm.isExecutableFile(atPath:)) ?? standardCore
let previewCore = fm.isExecutableFile(atPath: mountedCore) ? mountedCore : standardCore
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
func checkEnvironment(_ core: String, verifySignature: Bool = true, owned: Bool = false, allowLocalOnly: Bool = false) throws {
  if !allowLocalOnly {
    guard let settings = SCDynamicStoreCopyProxies(nil) as? Node,
      owned ? ProxyReceipt.owns(settings) : ProxyReceipt.available(settings)
    else { throw Problem("系统代理状态不符，拒绝叠加") }
    guard VPNInventory.physical(VPNInventory.routes()) else { throw Problem("检测到隧道冲突，未叠加代理") }
  }
  guard verifySignature else { return }
  try verifyCore(core)
}
func verifyCore(_ core: String) throws {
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
}

struct TakeoverContext {
  let claimedPort: Int?
  let claimedOwner: PortOwner?
  let priorBaseline: [String: ExitPair]?
  let capturedAt: Date
}

let isolatedTestMode =
  (Bundle.main.bundleIdentifier == nil && CommandLine.arguments.contains("--isolated-tests"))

final class Session {
  let engine = Engine(), monitor = NWPathMonitor()
  var replacements = [Int:(Engine, Plan)]()
  var countryDraft = [Int:String]()
  var hotBusy = false
  var directGroups = Set<Int>()
  var testingCountry = false
  var trials = [String:(binding:Binding, result:String, until:ContinuousClock.Instant)]()
  var profile = Profile(), catalogs = [[String: Node](), [String: Node]()]
  var upstreams = [UpstreamEntry]()
  var scanningUpstreams = false
  var claimedSystemProxyPort: Int?
  var takeoverContext: TakeoverContext?
  var upstreamOwners = [Int: PortOwner]()
  var blockedGroups = Set<Int>()
  var blockedReasons = [Int: String]()
  var probeTimeouts = [Int: Int]()
  var probeWarnings = [Int: String]()
  var driftCandidates = [Int: ExitPair]()
  var probeTokens = [Int: UUID]()
  var groupLastVerified = [Int: Date]()
  var pendingUpdate: PendingUpdateRecord?
  // Test hooks honored strictly when isolatedTestMode is true (never active in app bundles).
  var testProbeSingle: ((Plan, Int, Plan?) throws -> ExitPair)?
  var testProbeAll: ((Plan, Set<String>, [Int: Plan]) throws -> [String: ExitPair])?
  var testOwnerOf: ((Int) -> PortOwner)?
  var testListening: ((Int) -> Bool)?
  var testSkipEnvCheck = false
  var testAskAnswer: ((String, String) -> Bool)?
  var mockOccupied = Session.parseMockOccupied()
  var mockSysProxy: Node?
  var isPortMode: Bool { profile.operatingMode == "port" }
  var auditState: AuditState {
    if takeover.pending && plan == nil { return .recovery }
    if starting { return .starting }
    if takeover.pending && plan != nil { return blockedGroups.isEmpty ? .owned : .ownedDegraded }
    if plan != nil { return blockedGroups.isEmpty ? .localActive : .localDegraded }
    if observation?.tun == true { return .externalTun }
    return .idle
  }
  var stateToken: String { auditState.rawValue }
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
  func allEnabledBlocked() -> Bool {
    let indices = (0..<3).filter { enabled.contains(groups[$0]) }
    return !indices.isEmpty && indices.allSatisfy { blockedGroups.contains($0) }
  }
  func resolveUpdateProxy() throws -> VerifiedProxy {
    if plan != nil && live && !pendingFirst && engine.child?.isRunning == true
      && engine.relay.linePermitted(2) && !directGroups.contains(2) && !blockedGroups.contains(2)
    {
      return try Online.resolveProxy(selfOwnedPort: previewPort)
    }
    if isPortMode, let p = profile.primaryUpstreamPort {
      return try Online.resolveProxy(preferredPort: p)
    }
    return try Online.resolveProxy()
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
  // Only compare against the baseline & owner captured right before THIS handoff.
  // Never rely on historical Clash externalBaseline to decide rollback safety.
  var priorMatches: Bool {
    guard let ctx = takeoverContext else { return false }
    if let port = ctx.claimedPort {
      guard isPortListening(port) else { return false }
      if let oldOwner = ctx.claimedOwner {
        let nowOwner = currentOwner(of: port)
        guard PortOwner.matches(old: oldOwner, now: nowOwner) else { return false }
      }
      guard let baseline = ctx.priorBaseline, !baseline.isEmpty else { return false }
      let targetExpected = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
      return baseline.allSatisfy { id, pair in targetExpected[id] == pair }
    }
    return true
  }
  static func canRollback(transition: Bool, acceptance: ContinuousClock.Instant?, sameExit: Bool, hasContext: Bool, ownerSafe: Bool) -> Bool {
    guard hasContext, ownerSafe else { return false }
    return transition || (acceptance.map { ContinuousClock.now < $0 } ?? false) || sameExit
  }
  var japanDeadline: ContinuousClock.Instant?
  var independentVerified: Bool {
    let targetBaseline = isPortMode ? (profile.upstreamBaseline ?? [:]) : profile.independent.expected
    return takeover.pending && directGroups.isEmpty && blockedGroups.isEmpty && live && !pendingFirst
      && engine.relay.flowing && engine.child?.isRunning == true
      && enabled == Set(groups.prefix(3))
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
    : fm.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Application Support/io.github.aluoaction-ai.router-preview")
  var file: URL { directory.appendingPathComponent("policy.json") }
  var backup: URL { directory.appendingPathComponent("previous.json") }
  var damaged = false
  var watcher: CoreWatch?
  var activity: NSObjectProtocol?
  var lostCore = false
  func coreExited() {
    if takeoverInUse { return }
    lostCore = true
    invalidateExternal()
    observation = nil
    nextSample = .now
    if plan != nil { stop("警告 · 内核已退出，独立入口已关闭") }
    log("警告 · Clash 内核退出，可能发生直连。请暂停联网并检查 TUN")
    writeHealth()
  }
  var changed: (() -> Void)?
  init(observe: Bool = true) {
    guard !snapshot, observe else { return }
    if fm.fileExists(atPath: file.path) {
      do { profile = try decode(file) } catch {
        damaged = true
        reason = "配置损坏 · 请从菜单栏恢复"
      }
    }
    pendingUpdate = MacUpdate.loadPending(in: directory)
    autoProbe = profile.periodicEnabled == true && profile.externalBaseline != nil
    watcher = CoreWatch()
    watcher?.onExit = { [weak self] in self?.coreExited() }
    activity = ProcessInfo.processInfo.beginActivity(
      options: [
        .automaticTerminationDisabled, .suddenTerminationDisabled,
        .userInitiatedAllowingIdleSystemSleep,
      ], reason: "监测本机代理与分流状态")
    monitor.pathUpdateHandler = { [weak self] next in
      guard let self else { return }
      if let old = self.path, old != next { self.invalidateExternal() }
      if let old = self.path, old != next, self.plan != nil, !self.installing,
        !(self.pendingFirst && self.takeover.pending)
      {
        self.stop("网络路径变化 · 需重新验证", source: .systemEvent, errorCode: .pathChange)
      }
      self.path = next
    }
    monitor.start(queue: .main)
    for name in [NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification] {
      NSWorkspace.shared.notificationCenter.addObserver(forName: name, object: nil, queue: .main) {
        [weak self] _ in
        self?.japanDeadline = nil
        self?.invalidateExternal()
        if self?.plan != nil { self?.stop("睡眠或唤醒 · 需重新验证", source: .systemEvent, errorCode: .sleepWake) }
      }
    }
    Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }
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
  func persist(_ next: Profile, restore: Bool = false) throws {
    guard !snapshot || interactionCheck, !damaged || restore else { throw Problem("需先恢复配置") }
    try fm.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    if !restore && fm.fileExists(atPath: file.path) {
      _ = try decode(file)
      try Data(contentsOf: file).write(to: backup, options: .atomic)
    }
    try JSONEncoder().encode(next).write(to: file, options: .atomic)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    profile = next
    autoProbe = next.periodicEnabled == true && next.externalBaseline != nil
    damaged = false
  }
  func log(_ message: String) {
    reason = message
    events = Array(
      ([Date().formatted(date: .omitted, time: .standard) + "  " + message] + events).prefix(80))
    changed?()
  }
  func stop(_ why: String, source: AuditSource = .internal, errorCode: AuditErrorCode = .stopped) {
    defer { writeHealth() }
    let prevState = auditState
    let age = updated == .distantPast ? nil : Int(max(0, Date().timeIntervalSince(updated)))
    if starting || takeover.pending { startError = why }
    startRequested = false
    firstSample = [:]
    let ctx = takeoverContext
    let ownerSafe: Bool = {
      guard let ctx else { return false }
      guard let port = ctx.claimedPort else { return true }
      guard isPortListening(port) else { return false }
      guard let oldOwner = ctx.claimedOwner else { return true }
      return PortOwner.matches(old: oldOwner, now: currentOwner(of: port))
    }()
    // Revert only when THIS session owns a verified v2 receipt and the prior proxy owner is unchanged.
    // Never auto-mutate legacy third-party VPN receipts.
    let rollback = handoff != nil && takeover.pending && !takeover.isLegacyPending &&
      Self.canRollback(
        transition: !live || pendingFirst,
        acceptance: acceptanceUntil,
        sameExit: priorMatches,
        hasContext: ctx != nil,
        ownerSafe: ownerSafe)
    acceptanceUntil = nil
    handoff = nil
    claimedSystemProxyPort = nil
    takeoverContext = nil
    upstreamOwners.removeAll()
    epoch = UUID()
    live = false
    pendingFirst = false
    checking = false
    probeTokens.removeAll()
    groupLastVerified.removeAll()
    plan = nil
    engine.stop()
    hotBusy = false
    directGroups.removeAll()
    blockedGroups.removeAll()
    blockedReasons.removeAll()
    probeTimeouts.removeAll()
    probeWarnings.removeAll()
    driftCandidates.removeAll()
    countryDraft.removeAll()
    for (child,_) in replacements.values { child.stop() }
    replacements.removeAll()
    audit.record(
      source: source,
      action: rollback ? .rollback : .stop,
      fromState: prevState,
      toState: takeover.pending && !rollback ? .recovery : .idle,
      rollbackEligible: rollback,
      errorCode: errorCode,
      sampleAgeSec: age)
    if rollback {
      installing = true
      defer { installing = false }
      do {
        try takeover.restore()
        invalidateExternal()
        log(why + " · 已恢复原网络设置")
      } catch {
        audit.record(source: source, action: .rollback, fromState: .recovery, toState: .recovery, errorCode: .restoreFailed)
        log("警告 · 恢复未确认，请检查原 VPN 并点击恢复原网络")
      }
    } else {
      log(why)
    }
  }
  func tick() {
    if installing { return }
    if savedOnce && takeover.pending && fm.fileExists(atPath:directory.appendingPathComponent("jp3.rollback").path) {
      releaseNetwork()
      savedOnce=false
      return
    }
    if startRequested {
      resumeStart()
      return
    }
    checkJapanOnce()
    if !takeoverInUse && plan == nil { observeClash() }
    if takeover.pending && plan != nil && !pendingFirst && ContinuousClock.now >= nextSample {
      nextSample = ContinuousClock.now.advanced(by: .seconds(5))
      let stamp = epoch
      DispatchQueue.global(qos: .utility).async { [weak self] in
        let clean = VPNInventory.physical(VPNInventory.routes())
        DispatchQueue.main.async { [weak self] in
          guard let self, stamp == self.epoch, !clean, !self.installing else { return }
          self.stop("警告 · 出现其他隧道或路由变化，入口已关闭", source: .tick, errorCode: .pathChange)
        }
      }
    }
    if plan == nil, !takeoverInUse, autoProbe, !externalChecking, !switching, !sampling,
      ContinuousClock.now >= nextExternal
    {
      externalCheck()
    }
    if !snapshot && (autoProbe || rounds > 0) && ContinuousClock.now >= nextHealth {
      writeHealth()
      nextHealth = ContinuousClock.now.advanced(by: .seconds(15))
    }
    guard plan != nil else { return }
    if takeover.pending && !(isolatedTestMode && testSkipEnvCheck)
      && (SCDynamicStoreCopyProxies(nil) as? Node).map(ProxyReceipt.owns) != true
    {
      stop("警告 · 系统代理被更改，已停止入口", source: .tick, errorCode: .proxyHijack)
      return
    }
    if live && pendingFirst && ContinuousClock.now >= startDeadline {
      stop("首次接管复核超时，已回滚入口", source: .tick, errorCode: .handoffDrift)
      return
    }
    if isPortMode && live && !pendingFirst {
      checkUpstreamHealth()
    }
    let allBlocked = allEnabledBlocked()
    if replacements.values.contains(where: { $0.0.child?.isRunning != true })
      || engine.child?.isRunning != true
      || !engine.relay.ready
      || (live && !pendingFirst && !engine.relay.flowing && !allBlocked)
    {
      stop("内核或验证失效 · 已停止入口", source: .tick, errorCode: .coreOrLeaseLost)
    } else if live && !pendingFirst && !allBlocked {
      let due = (0..<3).contains { i in
        guard enabled.contains(groups[i]), !blockedGroups.contains(i), !directGroups.contains(i),
          probeTokens[i] == nil
        else { return false }
        let last = groupLastVerified[i] ?? updated
        return Date().timeIntervalSince(last) >= 30
      }
      if due { verifyLivePerGroup() }
    } else if live && pendingFirst && !checking && Date().timeIntervalSince(updated) >= 30 {
      verify()
    }
  }
  func start() throws {
    guard !snapshot, !damaged, plan == nil, !enabled.isEmpty, !scanningDomestic,
      (isolatedTestMode && testSkipEnvCheck) || path?.status == .satisfied
    else {
      throw Problem("请确认网络可用并手动选择节点或上游端口")
    }
    let isLocal = (handoff == nil)
    if !(isolatedTestMode && testSkipEnvCheck) {
      if isLocal {
        try checkEnvironment(previewCore, allowLocalOnly: true)
      } else {
        try verifyCore(previewCore)
      }
    }
    let candidate = try candidatePlan(prepare: false)
    if isLocal && !(isolatedTestMode && testSkipEnvCheck) {
      try checkEnvironment(previewCore, allowLocalOnly: true)
    }
    try engine.start(previewCore, candidate, previewPort, guarded: true)
    if isPortMode {
      upstreamOwners.removeAll()
      let bindings = (try? currentUpstreamBindings()) ?? [:]
      for port in Set(bindings.values.map(\.port)) {
        upstreamOwners[port] = currentOwner(of: port)
      }
    }
    plan = candidate
    epoch = UUID()
    startDeadline = ContinuousClock.now.advanced(by: .seconds(100))
    blockedGroups.removeAll()
    blockedReasons.removeAll()
    probeTimeouts.removeAll()
    probeWarnings.removeAll()
    driftCandidates.removeAll()
    probeTokens.removeAll()
    groupLastVerified.removeAll()
    verify()
  }
  // Clone only the current verified IPv4 Japanese binding. No automatic fallback.
  func useCurrentJapan() throws {
    guard armed, let jp = liveNode(0), let raw = nodes[jp], Market.code(jp) == "JP",
      let exit = profile.externalBaseline?[groups[0]], exit.v4.country == "JP"
    else { throw Problem("当前日本 IPv4 线路不可用") }
    var locks = profile.countries ?? [:]
    let pin = try Binding(jp, raw)
    for i in 0..<3 {
      if let old = lock(i), old != "JP" { try requireClosed(i) }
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
    for i in 0..<3 {
      let id = groups[i]
      guard let p = profile.upstreamPorts?[id] ?? fallbackPort else { continue }
      guard p != previewPort, !UpstreamDiscovery.reservedControlPorts.contains(p),
        (1024...65535).contains(p)
      else { throw Problem("上游端口配置异常或与自身端口冲突") }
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
    for (i, spec) in raw {
      let cap = cache[spec.port] ?? UpstreamDiscovery.classify(port: spec.port, selfPorts: [previewPort])
      cache[spec.port] = cap
      guard cap.usable else {
        throw Problem("上游端口 127.0.0.1:\(spec.port) 不可用（\(cap.display)）")
      }
      verified[i] = UpstreamSpec(port: spec.port, scheme: cap.preferredScheme)
    }
    return verified
  }
  func candidatePlan(prepare: Bool = false) throws -> Plan {
    let allowed = localApps.filter { $0.enabled(profile) && $0.url != nil }
    let bypass: LocalBypass = { path, pid in !allowed.isEmpty && DomesticApp.allows(path, pid, allowed) }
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
          let address = try resolved[host] ?? Observation.upstreamIPv4(host)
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
    if !live { log("正在启动 · 自动检查已选线路") }
    DispatchQueue.global().async { [weak self] in
      let result = Result {
        if !staging && !skipEnv { try checkEnvironment(previewCore, verifySignature: false, owned: own, allowLocalOnly: isLocal) }
        let sample = try customAll?(plan, ids, overrides) ?? probe(plan, ids, overrides: overrides, retryTransport: retry)
        if staging {
          let repeatSample = try customAll?(plan, ids, overrides) ?? probe(plan, ids, overrides: overrides)
          guard matches(sample, repeatSample, ids) else {
            throw Problem("接管前两次 IPv4 实测不一致，已保留原网络。请手动选择稳定节点。")
          }
        }
        if !staging && !skipEnv { try checkEnvironment(previewCore, verifySignature: false, owned: own, allowLocalOnly: isLocal) }
        return sample
      }
      DispatchQueue.main.async { [weak self] in
        self?.receive(result, ids: ids, stamp: stamp)
      }
    }
  }
  func blockLine(_ i: Int, reason: String, action: AuditAction = .groupBlock, errorCode: AuditErrorCode = .drift) {
    guard (0..<3).contains(i) else { return }
    blockedGroups.insert(i)
    blockedReasons[i] = reason
    probeWarnings.removeValue(forKey: i)
    driftCandidates.removeValue(forKey: i)
    let dropped = engine.relay.setBlocked(true, line: i)
    audit.record(
      source: .probe, action: action,
      fromState: .flowing, toState: .blocked,
      errorCode: errorCode, lineIndex: i)
    writeHealth()
    log("警告 · \(labels[i])已阻断（\(reason)，断开 \(dropped) 条连接），其余正常组保持运行")
  }
  func checkUpstreamHealth() {
    guard isPortMode, !upstreamOwners.isEmpty else { return }
    let bindings = (try? currentUpstreamBindings()) ?? [:]
    for (port, oldOwner) in upstreamOwners {
      let alive = isPortListening(port)
      let affected = bindings.filter { $0.value.port == port }.map(\.key).filter { !blockedGroups.contains($0) }
      guard !affected.isEmpty else { continue }
      if !alive {
        for i in affected {
          blockLine(i, reason: "上游端口 \(port) 已断开，未回退直连", action: .upstreamChange, errorCode: .upstreamDown)
        }
        continue
      }
      let nowOwner = currentOwner(of: port)
      if !PortOwner.matches(old: oldOwner, now: nowOwner) {
        let code: AuditErrorCode =
          (oldOwner.status == "verified_user" && nowOwner.status == "privileged_or_unknown")
          ? .upstreamOwnerUnknown : .upstreamReplaced
        let why = code == .upstreamOwnerUnknown
          ? "上游端口 \(port) 监听身份从可核实变为未知，已暂停本组"
          : "上游端口 \(port) 监听进程已更换，需重验"
        for i in affected {
          blockLine(i, reason: why, action: .upstreamChange, errorCode: code)
        }
      }
    }
  }
  // Independent per-group probing during steady state:
  // - Uses per-line token so epoch changes (hot switch) ALWAYS clean up their own task.
  // - Never extends another group's lease; each healthy group renews ONLY its own relay line.
  // - Any first sample failing country OR IPv4 requires a clean repeat matching BOTH country AND IPv4.
  func verifyLivePerGroup(targets: Set<Int>? = nil) {
    guard let plan, live, !pendingFirst else { return }
    let stamp = epoch
    let overrides = replacements.mapValues { $0.1 }
    let indices = (0..<3).filter {
      (targets == nil || targets!.contains($0))
        && enabled.contains(groups[$0]) && !blockedGroups.contains($0) && !directGroups.contains($0)
        && probeTokens[$0] == nil
    }
    guard !indices.isEmpty else { return }
    let own = takeover.pending
    let isLocal = !own
    let skipEnv = isolatedTestMode && testSkipEnvCheck
    let customSingle = isolatedTestMode ? testProbeSingle : nil
    for i in indices {
      let token = UUID()
      probeTokens[i] = token
      let id = groups[i]
      let expected = activeBaseline(id)
      let lockedCountry = isPortMode ? nil : profile.countries?[id]
      let overridePlan = overrides[i]
      DispatchQueue.global(qos: .utility).async { [weak self] in
        let res = Result { () throws -> (ExitPair, ExitPair?) in
          if !skipEnv {
            try checkEnvironment(previewCore, verifySignature: false, owned: own, allowLocalOnly: isLocal)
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
          // Always clear this task's own token even if epoch changed during hot switch!
          if self.probeTokens[i] == token {
            self.probeTokens.removeValue(forKey: i)
          }
          guard self.epoch == stamp, self.plan != nil, self.live, !self.pendingFirst else { return }
          guard !self.blockedGroups.contains(i), !self.directGroups.contains(i) else { return }
          self.handleLiveGroupProbe(i, result: res, expected: expected)
        }
      }
    }
  }
  func handleLiveGroupProbe(_ i: Int, result: Result<(ExitPair, ExitPair?), Error>, expected: ExitPair?) {
    let id = groups[i]
    let lockedCountry = isPortMode ? nil : profile.countries?[id]
    switch result {
    case .failure:
      let count = (probeTimeouts[i] ?? 0) + 1
      probeTimeouts[i] = count
      let code: AuditErrorCode = count == 1 ? .timeout1 : (count == 2 ? .timeout2 : .timeoutLimit)
      audit.record(
        source: .probe, action: count == 1 ? .probeTimeout : .probeRetry,
        fromState: .flowing, toState: count >= 3 ? .blocked : .warning,
        errorCode: code, lineIndex: i)
      if count >= 3 {
        blockLine(i, reason: "连续 \(count) 次探测失败，已阻断本组", action: .groupBlock, errorCode: .timeoutLimit)
      } else {
        probeWarnings[i] = "单次探测超时（第 \(count)/3 次），正在重试，保持当前节点"
        log("告警 · \(labels[i])探测超时（第 \(count)/3 次），保留原节点重试")
        writeHealth()
      }
    case .success(let (first, second)):
      let firstCountryBad = (lockedCountry != nil && first.v4.country != lockedCountry)
      let firstIPBad = (expected != nil && first != expected)
      if firstCountryBad || firstIPBad {
        guard let second else {
          // Review timed out or failed: NEVER claim recovered!
          let count = (probeTimeouts[i] ?? 0) + 1
          probeTimeouts[i] = count
          driftCandidates[i] = first
          audit.record(
            source: .probe, action: .probeRetry,
            fromState: .warning, toState: count >= 3 ? .blocked : .warning,
            errorCode: .driftTimeout, sameBaseline: false, lineIndex: i)
          if count >= 3 {
            blockLine(i, reason: "出口异常且复核持续超时，已阻断本组", errorCode: .driftTimeout)
          } else {
            probeWarnings[i] = "首次观测到出口异常，复核超时（第 \(count)/3 次），未判为恢复"
            log("告警 · \(labels[i])首次异常且复核超时（第 \(count)/3 次），保持告警重试")
            writeHealth()
          }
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
            ? "实测出口地区与锁定地区不符，已阻断本组"
            : (firstCountryBad ? "复核虽回到同国但 IPv4 已变化，已阻断本组" : "已确认 IPv4 出口漂移，仅阻断本组")
          blockLine(i, reason: why, errorCode: code)
          return
        }
        // Only treat as transient recovery if second passed BOTH country AND exact IPv4 baseline.
        probeTimeouts[i] = 0
        driftCandidates.removeValue(forKey: i)
        probeWarnings[i] = "短暂出口波动，复核已通过国家与 IPv4 双重核验"
        measured[id] = second
        groupLastVerified[i] = Date()
        updated = Date()
        _ = engine.relay.renewLine(i, for: 90)
        log("告警 · \(labels[i])短暂出口波动，复核通过国家与原 IPv4")
        writeHealth()
        return
      }
      probeTimeouts[i] = 0
      probeWarnings.removeValue(forKey: i)
      driftCandidates.removeValue(forKey: i)
      measured[id] = first
      groupLastVerified[i] = Date()
      _ = engine.relay.renewLine(i, for: 90)
      updated = Date()
      writeHealth()
    }
  }
  func recoverBlockedGroup(_ i: Int) throws {
    guard let plan, live, !pendingFirst, blockedGroups.contains(i), (0..<3).contains(i) else {
      throw Problem("当前组无需恢复或入口未就绪")
    }
    if isPortMode, let spec = try currentUpstreamBindings()[i] {
      guard isPortListening(spec.port) else {
        throw Problem("上游端口 127.0.0.1:\(spec.port) 仍未监听，保持阻断")
      }
      let freshOwner = currentOwner(of: spec.port)
      if freshOwner.status == "not_listening" {
        throw Problem("上游端口监听状态异常，保持阻断")
      }
      if let oldOwner = upstreamOwners[spec.port], !PortOwner.matches(old: oldOwner, now: freshOwner) {
        let detail = "端口 127.0.0.1:\(spec.port) 原身份：\(oldOwner.status) / 新身份：\(freshOwner.status)"
        guard confirmPrompt(
          "上游监听进程身份已变化，确认刷新并继续核验\(labels[i])？",
          detail + "\n仅当确认是你本人重启或切换了 VPN 客户端后才可继续。"
        ) else { throw Problem("已取消，保持阻断") }
      }
      upstreamOwners[spec.port] = freshOwner
    }
    let id = groups[i]
    let overridePlan = replacements[i]?.1
    let sample = try (isolatedTestMode ? testProbeSingle : nil)?(plan, i, overridePlan)
      ?? probeSingleLine(plan, i, override: overridePlan, retryTransport: false)
    if let country = isPortMode ? nil : profile.countries?[id], sample.v4.country != country {
      throw Problem("复核地区仍与锁定国家不符（\(sample.v4.country)），保持阻断")
    }
    let baseline = activeBaseline(id)
    if let baseline, sample != baseline {
      guard confirmPrompt(
        "出口 IPv4 已变化，确认更新并恢复\(labels[i])？",
        "新 IPv4 · \(sample.display)\n确认后仅更新本组基准并解除阻断。"
      ) else { throw Problem("已取消，保持阻断") }
      var next = profile
      if isPortMode {
        var map = next.upstreamBaseline ?? [:]
        map[id] = sample
        next.upstreamBaseline = map
      } else {
        next.expected[id] = sample
      }
      try persist(next)
    }
    measured[id] = sample
    blockedGroups.remove(i)
    blockedReasons.removeValue(forKey: i)
    probeTimeouts[i] = 0
    probeWarnings.removeValue(forKey: i)
    driftCandidates.removeValue(forKey: i)
    _ = engine.relay.setBlocked(false, line: i)
    _ = engine.relay.renewLine(i, for: 90)
    groupLastVerified[i] = Date()
    updated = Date()
    audit.record(source: .uiButton, action: .groupRecover, fromState: .blocked, toState: .flowing, lineIndex: i)
    writeHealth()
    log("\(labels[i]) · 已人工复核并恢复放行")
  }
  func receive(_ result: Result<[String: ExitPair], Error>, ids: Set<String>, stamp: UUID) {
    guard self.epoch == stamp, checking, plan != nil else { return }
    guard case .success(let actual) = result, Set(actual.keys) == ids else {
      if case .failure(let problem as Problem) = result {
        stop(problem.errorDescription ?? "线路不可用", source: .probe, errorCode: .probeFailed)
      } else {
        stop("出口响应不完整，已停止入口", source: .probe, errorCode: .incompleteProbe)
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
        stop("首次接管复核出口变化，已回滚入口", source: .probe, errorCode: .handoffDrift)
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
        do { try persist(next) } catch { stop("保存上游基准失败", source: .internal, errorCode: .persistFailed); return }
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
        do { try persist(next) } catch { stop("保存手选出口失败", source: .internal, errorCode: .persistFailed); return }
      }
    } else if !live && !isPortMode && profile.manualRebind?.isEmpty == false {
      var next = profile
      next.manualRebind = nil
      do { try persist(next) } catch { stop("无法完成手动绑定", source: .internal, errorCode: .persistFailed); return }
    }
    if !self.live {
      firstSample = actual
      if let prior = handoff {
        log("正在接管 · 自动恢复保护已准备")
        installing = true
        defer { installing = false }
        do {
          guard prior == PreviousVPN.none else { throw Problem("已禁用自动断开第三方 VPN") }
          guard engine.child?.isRunning == true, engine.relay.ready else {
            throw Problem("内核状态变化")
          }
          try takeover.install(PreviousVPN.none, claimedPort: claimedSystemProxyPort)
          invalidateExternal()
          observation = nil
        } catch {
          handoff = nil
          stop((error as? Problem)?.errorDescription ?? "接管失败，入口已停止", source: .internal, errorCode: .installFailed)
          return
        }
      }
      // Re-probe through the same fixed nodes after the route changes.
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
    guard self.engine.child?.isRunning == true,
      self.engine.relay.renew(for: 90, initial: self.pendingFirst)
    else {
      self.stop("验证已过期 · 入口已停止", source: .probe, errorCode: .leaseExpired)
      return
    }
    let now = Date()
    for i in 0..<3 where ids.contains(groups[i]) && !blockedGroups.contains(i) {
      groupLastVerified[i] = now
    }
    if pendingFirst && takeover.pending { acceptanceUntil = ContinuousClock.now.advanced(by: .seconds(90)) }
    self.pendingFirst = false
    self.updated = now
    self.checking = false
    self.startError = nil
    audit.record(
      source: .internal, action: .startOK,
      fromState: .starting, toState: takeover.pending ? .owned : .localActive,
      sameBaseline: true)
    writeHealth()
    self.log(takeover.pending ? (isPortMode ? "上游端口代理已开启 · 系统代理已接管" : "代理已开启 · 系统代理已接管") : "本地入口已开启")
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
      if !blockedGroups.isEmpty {
        let names = blockedGroups.sorted().map { labels[$0] }.joined(separator: "、")
        return "警告 · " + names + " 已阻断，其余正常组保持运行"
      }
      if !probeWarnings.isEmpty {
        let names = probeWarnings.keys.sorted().map { labels[$0] }.joined(separator: "、")
        return "告警 · " + names + " 探测超时，正在重试"
      }
      return nil
    }
    if takeoverInUse { return nil }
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
  func writeHealth() {
    guard watcher != nil, !snapshot, !damaged, fm.fileExists(atPath: file.path) else { return }
    let report: Node = [
      "discovery":scanning,"apps":scanningDomestic,"pathReady":path != nil,"observing":sampling,"savedOnce":savedOnce, "activating":starting, "pid": ProcessInfo.processInfo.processIdentifier, "supervised": Resident.managed,
      "watching": watcher?.watching == true, "version": MacUpdate.current,
      "operatingMode": profile.operatingMode ?? "subscription",
      "blockedGroups": blockedGroups.sorted(),
      "timeoutGroups": probeWarnings.keys.sorted(),
      "heartbeat": Int(Date().timeIntervalSince1970),
      "owned": takeover.pending, "independentVerified": independentVerified,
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
    try? JSONSerialization.data(withJSONObject: report).write(
      to: directory.appendingPathComponent("health.json"), options: .atomic)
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
        self.nextExternal = ContinuousClock.now.advanced(by: .seconds(self.rounds == 1 ? 30 : 300))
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
        if !measured.confirmed.isEmpty && self.armed {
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
    log(externalWarning!)
    writeHealth()
  }
  func scanUpstreams() {
    guard !snapshot, !scanningUpstreams else { return }
    scanningUpstreams = true
    let manual = profile.manualPorts ?? []
    var selfPorts: Set<Int> = [previewPort]
    if let p = plan { selfPorts.formUnion(p.ports) }
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let inv = try? VPNInventory.read()
      let found = UpstreamDiscovery.discover(manual: manual, selfPorts: selfPorts, vpnInventory: inv)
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
    guard !snapshot, !sampling, !switching, ContinuousClock.now >= nextSample else { return }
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
