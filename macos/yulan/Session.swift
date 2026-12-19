import AppKit
import Network
import Security
import ServiceManagement
import SystemConfiguration

let previewPort = 17891
let previewCore =
  "/Volumes/MacData/03_mac_ruanjian/yingyong/Clash Verge.app/Contents/MacOS/verge-mihomo"
let snapshot = CommandLine.arguments.contains("--snapshot")
func ask(_ title: String, _ detail: String) -> Bool {
  let a = NSAlert()
  a.messageText = title
  a.informativeText = detail
  a.addButton(withTitle: "取消")
  a.addButton(withTitle: "确认")
  return a.runModal() == .alertSecondButtonReturn
}
func checkEnvironment(_ core: String, verifySignature: Bool = true) throws {
  guard let settings = SCDynamicStoreCopyProxies(nil) as? Node,
    ![
      "HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable",
      "ProxyAutoDiscoveryEnable",
    ].contains(where: { settings[$0] as? Int == 1 })
  else { throw Problem("已有系统代理或状态未知，拒绝叠加") }
  for ip in ["1.1.1.1", "200.1.1.1", "2606:4700:4700::1111"] {
    let task = Process()
    let pipe = Pipe()
    task.executableURL = URL(fileURLWithPath: "/sbin/route")
    task.arguments = ["-n", "get", ip]
    task.standardOutput = pipe
    task.standardError = FileHandle.nullDevice
    try task.run()
    task.waitUntilExit()
    let result = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    guard task.terminationStatus == 0, result.contains("interface: en") else {
      throw Problem("发现隧道路由或双栈路由不明确，禁止叠加。请保持当前网络。")
    }
  }
  guard verifySignature else { return }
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

final class Session {
  let engine = Engine(), monitor = NWPathMonitor()
  var profile = Profile(), catalogs = [[String: Node](), [String: Node]()]
  var sourceURLs = [URL?](repeating: nil, count: 2)
  var sources = [Subscription]()
  var sourceIDs = ["", ""]
  var sourceIssue = ["", ""]
  var scanning = false
  var nodes: [String: Node] {
    profile.dual == true ? catalogs[0].merging(catalogs[1]) { first, _ in first } : catalogs[0]
  }
  var plan: Plan?
  var epoch = UUID(), checking = false, live = false
  var measured = [String: ExitPair]()
  var reason = "未启动 · 仅保护显式接入的 TCP"
  var events = [String]()
  var updated = Date.distantPast
  var path: NWPath?
  var enabled: Set<String> {
    Set(groups.indices.compactMap { profile.pins[$0] == nil ? nil : groups[$0] })
  }
  let directory = fm.homeDirectoryForCurrentUser.appendingPathComponent(
    "Library/Application Support/io.github.aluoaction-ai.router-preview")
  var file: URL { directory.appendingPathComponent("policy.json") }
  var backup: URL { directory.appendingPathComponent("previous.json") }
  var damaged = false
  var watcher: CoreWatch?
  var activity: NSObjectProtocol?
  var lostCore = false
  func coreExited() {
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
      if let old = self.path, old != next, self.plan != nil { self.stop("网络路径变化 · 需重新验证") }
      self.path = next
    }
    monitor.start(queue: .main)
    for name in [NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification] {
      NSWorkspace.shared.notificationCenter.addObserver(forName: name, object: nil, queue: .main) {
        [weak self] _ in
        self?.invalidateExternal()
        if self?.plan != nil { self?.stop("睡眠或唤醒 · 需重新验证") }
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
    guard !snapshot, !damaged || restore else { throw Problem("需先恢复配置") }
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
  func stop(_ why: String) {
    epoch = UUID()
    live = false
    pendingFirst = false
    checking = false
    plan = nil
    engine.stop()
    log(why)
  }
  func tick() {
    observeClash()
    if autoProbe, !externalChecking, !switching, !sampling, ContinuousClock.now >= nextExternal {
      externalCheck()
    }
    if !snapshot && (autoProbe || rounds > 0) && ContinuousClock.now >= nextHealth {
      writeHealth()
      nextHealth = ContinuousClock.now.advanced(by: .seconds(15))
    }
    guard plan != nil else { return }
    if engine.child?.isRunning != true || !engine.relay.ready
      || (live && !pendingFirst && !engine.relay.flowing)
    {
      stop("内核或验证失效 · 已停止入口")
    } else if live && !checking && Date().timeIntervalSince(updated) >= 30 {
      verify()
    }
  }
  func start() throws {
    guard !snapshot, !damaged, plan == nil, !enabled.isEmpty, path?.status == .satisfied else {
      throw Problem("请确认网络可用并手动选择节点")
    }
    let pins = try profile.validate(nodes)
    try checkEnvironment(previewCore)
    let candidate = try config(pins, nodes, previewPort, 7897, profile.extra)
    guard
      ask(
        "仅启动独立本地入口？",
        "本机不会修改系统代理或 TUN。将通过各固定通道向 IPinfo 检查 IPv4 和 IPv6，每轮完成 30 秒后复查。检查存在间隔，不能防止系统旁路。")
    else { return }
    try checkEnvironment(previewCore)
    try engine.start(previewCore, candidate, previewPort, guarded: true)
    plan = candidate
    epoch = UUID()
    verify()
  }
  func verify() {
    guard let plan, !checking else { return }
    checking = true
    let stamp = epoch
    let ids = enabled
    if !live { log("验证中 · 入口拒绝流量") }
    DispatchQueue.global().async { [weak self] in
      let result = Result {
        try checkEnvironment(previewCore, verifySignature: false)
        let sample = try probe(plan, ids)
        try checkEnvironment(previewCore, verifySignature: false)
        return sample
      }
      DispatchQueue.main.async { [weak self] in
        self?.receive(result, ids: ids, stamp: stamp)
      }
    }
  }
  func receive(_ result: Result<[String: ExitPair], Error>, ids: Set<String>, stamp: UUID) {
    guard self.epoch == stamp, checking, plan != nil else { return }
    guard case .success(let actual) = result, Set(actual.keys) == ids else {
      self.stop("网络环境或出口验证失败 · 已停止入口")
      return
    }
    guard
      actual.allSatisfy({ id, pair in
        guard let country = profile.countries?[id] else { return true }
        return pair.v4.country == country && pair.v6.country == country
      })
    else {
      stop("实测出口不符合锁定地区 · 已停止入口")
      return
    }
    self.measured = actual
    let known = self.profile.expected
    if !known.isEmpty && !matches(known, actual, ids) {
      self.stop("出口不匹配 · 已停止，需手动核实并重设锁")
      return
    }
    if !self.live {
      let details = groups.indices.compactMap { i in
        actual[groups[i]].map { labels[i] + "\n" + $0.display }
      }.joined(separator: "\n")
      let approved = ask("确认双栈出口并放行本地入口？", details)
      guard stamp == self.epoch else { return }
      guard approved else {
        self.stop("未确认 · 入口已关闭")
        return
      }
      if known.isEmpty {
        var saved = self.profile
        saved.expected = actual
        do { try self.persist(saved) } catch {
          self.stop("保存失败 · 入口已关闭")
          return
        }
      }
      // Re-probe after the modal dialog before releasing even one connection.
      self.checking = false
      self.live = true
      self.pendingFirst = true
      self.verify()
      return
    }
    guard self.engine.child?.isRunning == true,
      self.engine.relay.renew(for: 90, initial: self.pendingFirst)
    else {
      self.stop("验证已过期 · 入口已停止")
      return
    }
    self.pendingFirst = false
    self.updated = Date()
    self.checking = false
    self.log("本地 TCP · 出口比对通过")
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
      "pid": ProcessInfo.processInfo.processIdentifier, "supervised": Resident.managed,
      "watching": watcher?.watching == true, "version": MacUpdate.current,
      "heartbeat": Int(Date().timeIntervalSince1970),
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
    guard !snapshot, !externalChecking, !switching, let view = observation, view.guarded else {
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
          self.log(self.alert ?? (baseline == nil ? "探针已完成 · 等待确认基准" : "四组双栈出口符合基准"))
        }
      }
    }
  }
  func latch(_ indices: Set<Int>) {
    guard !indices.isEmpty, !switching, armed, let seal = profile.ruleSeal else { return }
    switching = true
    var next = profile
    next.quarantine = pending.union(indices).sorted()
    do { try persist(next) } catch { externalWarning = "警告 · 阻断标记保存失败" }
    log("警告 · 正在阻断已确认异常的组")
    DispatchQueue.global().async {
      var ok = true
      for i in indices.sorted() {
        do { try GroupGuard.change(i, seal: seal, block: true) } catch { ok = false }
      }
      let result = try? Observation.sample()
      let success = ok
      DispatchQueue.main.async {
        self.switching = false
        self.observation = result
        self.invalidateExternal()
        self.nextSample = .now
        if !success { self.externalWarning = "警告 · 阻断或旧连接清理未确认" }
        self.log(self.alert ?? "警告 · 请复核分流")
        self.writeHealth()
      }
    }
  }
  func recover(_ i: Int) throws {
    guard armed, denied.contains(i), !switching, !externalChecking, let seal = profile.ruleSeal
    else { throw Problem("暂时无法安全恢复") }
    guard ask("手动恢复" + labels[i] + "？", "将重新放行原固定节点并立即复测。若公网地址仍然不同，核验完成前可能产生流量。请先退出该组应用。") else {
      return
    }
    guard !switching, !externalChecking, armed, profile.ruleSeal == seal, denied.contains(i) else {
      throw Problem("请稍后重新核实")
    }
    try GroupGuard.change(i, seal: seal, block: false)
    var next = profile
    next.quarantine = pending.subtracting([i]).sorted()
    do { try persist(next) } catch {
      try? GroupGuard.change(i, seal: seal, block: true)
      throw error
    }
    invalidateExternal()
    observation = try? Observation.sample()
    externalCheck()
    log("已恢复原固定节点 · 正在核验")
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
        guard !self.switching, stamp == self.sampleID else { return }
        let prior = self.alert
        let last = self.observation
        self.observation = result
        if last?.seal != result?.seal || last?.guarded != result?.guarded
          || last?.rejected != result?.rejected || last?.port != result?.port
        {
          self.invalidateExternal()
        }
        if self.plan != nil && result?.tun == true { self.stop("检测到外部 TUN · 已停止入口") }
        if let view = result, self.armed, ContinuousClock.now >= self.retryAfter {
          let missing = self.pending.subtracting(view.rejected)
          if !missing.isEmpty {
            self.retryAfter = ContinuousClock.now.advanced(by: .seconds(30))
            self.latch(missing)
            return
          }
        }
        if self.alert != prior || last?.guarded != result?.guarded
          || (last == nil && result == nil && self.events.isEmpty && self.autoProbe)
        {
          self.log(self.alert ?? (self.armed ? "固定策略已核实 · 等待双栈核验" : "请核查当前代理状态"))
          self.writeHealth()
        }
      }
    }
  }
}
