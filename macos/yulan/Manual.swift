import AppKit

// The country picker concerns explicit apps, not every process using the browser default.
enum CountryGate {
  static func occupied(_ paths: [String], _ rules: [String:String]) -> Set<Int> {
    Set(occupiedMap(paths, rules).keys)
  }
  static let protectedSystemNames: Set<String> = [
    "ipexitstabilizer", "verge-mihomo", "finder", "windowserver", "loginwindow", "launchd", "dock",
  ]
  static func matchLine(_ path: String, _ names: [String: Int], _ rules: [String: String]) -> Int? {
    guard !path.isEmpty else { return nil }
    let procLower = URL(fileURLWithPath: path).lastPathComponent.lowercased()
    if protectedSystemNames.contains(procLower) { return nil }
    if path.hasSuffix("/com.apple.WebKit.Networking") &&
      rules.keys.allSatisfy({ $0.lowercased() != "com.apple.webkit.networking" }) { return nil }
    let line = routeIndex(path, names)
    if line < 3 { return line }
    if let range = path.range(of: ".app/Contents/") {
      let appBase = URL(fileURLWithPath: String(path[..<range.lowerBound])).lastPathComponent.lowercased()
      if protectedSystemNames.contains(appBase) { return nil }
      if let i = names[appBase] { return i }
    }
    return nil
  }
  static func buildLookup(_ rules: [String: String]) -> [String: Int] {
    var names = [String: Int]()
    for (i, list) in appNames.enumerated() {
      for name in list { names[name.lowercased()] = i }
    }
    for (name, id) in rules {
      guard let i = groups.prefix(3).firstIndex(of: id) else { continue }
      names[name.lowercased()] = i
      names["/" + name.lowercased()] = i
    }
    return names
  }
  static func occupiedMap(_ paths: [String], _ rules: [String:String]) -> [Int: [String]] {
    let names = buildLookup(rules)
    var result = [Int: Set<String>]()
    for path in paths where !path.isEmpty {
      if let matchedLine = matchLine(path, names, rules) {
        let procName = URL(fileURLWithPath: path).lastPathComponent
        var set = result[matchedLine] ?? []
        if set.count < 6 { set.insert(procName) }
        result[matchedLine] = set
      }
    }
    return result.mapValues { $0.sorted() }
  }
  static func matchingEntries(
    _ rows: [(pid: Int32, uid: uid_t, path: String)],
    rules: [String: String],
    selfPID: Int32 = getpid(),
    currentUID: uid_t = getuid()
  ) -> [Int: [(pid: Int32, name: String, path: String)]] {
    let names = buildLookup(rules)
    var out = [Int: [(pid: Int32, name: String, path: String)]]()
    for row in rows {
      guard row.pid > 1, row.pid != selfPID, row.uid == currentUID else { continue }
      guard let matchedLine = matchLine(row.path, names, rules) else { continue }
      let display: String
      if let range = row.path.range(of: ".app/Contents/") {
        display = URL(fileURLWithPath: String(row.path[..<range.lowerBound])).lastPathComponent
      } else {
        display = URL(fileURLWithPath: row.path).lastPathComponent
      }
      out[matchedLine, default: []].append((row.pid, display, row.path))
    }
    return out
  }
}
extension Session {
  static func parseMockOccupied() -> Set<Int> {
    guard interactionCheck,
      let idx = CommandLine.arguments.firstIndex(of: "--mock-occupied"),
      idx + 1 < CommandLine.arguments.count
    else { return [] }
    return Set(CommandLine.arguments[idx + 1].split(separator: ",").compactMap { Int($0) }.filter { (0..<3).contains($0) })
  }
  func occupiedDetail() -> [Int: [String]] {
    if snapshot {
      if interactionCheck && !mockOccupied.isEmpty {
        let demo = [["ChatGPT", "Codex"], ["Antigravity"], ["Google Chrome"]]
        return Dictionary(uniqueKeysWithValues: mockOccupied.map { ($0, demo[$0]) })
      }
      return [:]
    }
    guard let text = try? Resident.output("/bin/ps", ["-ax", "-o", "comm="]), !text.isEmpty
    else { return [0: ["进程状态待核实"], 1: ["进程状态待核实"], 2: ["进程状态待核实"]] }
    let paths = text.split(separator: "\n").map { $0.trimmingCharacters(in:.whitespaces) }
    return CountryGate.occupiedMap(paths, profile.independent.rules)
  }
  func occupiedGroups() -> Set<Int> {
    Set(occupiedDetail().keys)
  }
  func requireClosed(_ i: Int) throws {
    let procs = occupiedDetail()[i] ?? []
    if !procs.isEmpty {
      let detail = procs.prefix(3).joined(separator: "、")
      throw Problem("请先完全退出" + labels[i] + "（" + detail + "）后再更换国家")
    }
  }
  func quitOccupiedApps(groupIndex i: Int) throws -> (closed: Int, remaining: [String]) {
    guard !snapshot, !RuntimeEnv.isCandidate else {
      throw Problem("当前预览或隔离模式禁止退出外部应用")
    }
    guard (0..<3).contains(i) else { throw Problem("未知分组") }
    let raw = (try? Resident.output("/bin/ps", ["-ax", "-o", "pid=,uid=,comm="])) ?? ""
    var rows = [(pid: Int32, uid: uid_t, path: String)]()
    for line in raw.split(separator: "\n") {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      guard !trimmed.isEmpty else { continue }
      let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0 == " " || $0 == "\t" })
      guard parts.count == 3, let pid = Int32(parts[0]), let uid = uid_t(parts[1]) else { continue }
      rows.append((pid, uid, String(parts[2])))
    }
    let matched = CountryGate.matchingEntries(rows, rules: profile.independent.rules)[i] ?? []
    guard !matched.isEmpty else { return (0, []) }
    let displayNames = Array(Set(matched.map(\.name))).sorted()
    guard confirmPrompt(
      "退出\(labels[i])的占用应用？",
      "将温和关闭以下应用以便立即更换锁定国家：\(displayNames.prefix(5).joined(separator: "、"))。\n未保存内容将由各应用自行提示保存，不会影响当前代理或其他分组。"
    ) else {
      throw Problem("已取消，未退出任何应用")
    }
    let matchedPIDSet = Set(matched.map(\.pid))
    let matchedBundles: Set<String> = Set(matched.compactMap { entry -> String? in
      guard let r = entry.path.range(of: ".app/Contents/") else { return nil }
      return String(entry.path[..<r.lowerBound]) + ".app"
    })
    let selfBundleID = Bundle.main.bundleIdentifier ?? ""
    let myPID = getpid()
    var signaledPIDs = Set<Int32>()
    for app in NSWorkspace.shared.runningApplications {
      let pid = app.processIdentifier
      guard pid > 1, pid != myPID, app.bundleIdentifier != selfBundleID else { continue }
      let bundleMatch = app.bundleURL.map { matchedBundles.contains($0.path) || matchedBundles.contains($0.resolvingSymlinksInPath().path) } ?? false
      if matchedPIDSet.contains(pid) || bundleMatch {
        if app.terminate() {
          signaledPIDs.insert(pid)
        }
      }
    }
    // Politely SIGTERM matched non-GUI CLI processes owned by the current user (e.g. codex CLI).
    for entry in matched {
      if signaledPIDs.contains(entry.pid) { continue }
      let insideMatchedBundle = entry.path.range(of: ".app/Contents/").map {
        matchedBundles.contains(String(entry.path[..<$0.lowerBound]) + ".app")
      } ?? false
      if insideMatchedBundle { continue }
      if kill(entry.pid, SIGTERM) == 0 {
        signaledPIDs.insert(entry.pid)
      }
    }
    // Give apps up to 2.0s to finish graceful shutdown so the country picker unlocks right away.
    let deadline = Date().addingTimeInterval(2.0)
    while Date() < deadline {
      if (occupiedDetail()[i] ?? []).isEmpty { break }
      usleep(100_000)
    }
    let remaining = occupiedDetail()[i] ?? []
    if remaining.isEmpty {
      log(labels[i] + " · 已退出占用应用，现在可以直接更换国家")
    } else {
      log(labels[i] + " · 已请求退出应用，仍有进程未关闭：\(remaining.prefix(3).joined(separator: "、"))")
    }
    return (signaledPIDs.count, remaining)
  }
  var maySwitch: Bool {
    live && !pendingFirst && !starting && !installing && !damaged && !switching
      && plan != nil && engine.relay.flowing && engine.child?.isRunning == true
  }
  var mayRecoverDirectOrBlocked: Bool {
    live && !pendingFirst && !starting && !installing && !damaged && !switching
      && plan != nil && engine.relay.ready && engine.child?.isRunning == true
  }
  func liveChange(_ path: String, _ body: [String:String]) throws {
    guard let id = body["group"] ?? body["id"],
      let i = groups.prefix(3).firstIndex(of: id) else { throw Problem("请等待线路就绪") }
    if path == "/api/route-lines", body["action"] == "set_bypass" {
      guard ["0","1"].contains(body["bypass_direct"] ?? ""), takeover.pending else {
        throw Problem("请先接管系统代理")
      }
      let value = body["bypass_direct"] == "1"
      guard !hotBusy else { throw Problem("正在切换节点，请稍候") }
      if value == directGroups.contains(i) { return }
      let stamp = epoch
      if value {
        guard maySwitch || (mayRecoverDirectOrBlocked && !directGroups.isEmpty) else {
          throw Problem("请等待线路就绪")
        }
        guard !blockedGroups.contains(i), !engine.relay.isBlocked(i) else {
          throw Problem("本组因出口异常已阻断，不能切换为直连")
        }
        guard confirmPrompt("断开" + labels[i] + "的代理？", "将使用本机原网络，可能暴露真实公网 IP。" + (i == 2 ? "未单独分流的应用也会直连。" : "") + "仅本次接管有效。")
        else { throw Problem("已取消，仍使用固定节点") }
        guard stamp == epoch, maySwitch || (mayRecoverDirectOrBlocked && !directGroups.isEmpty), !hotBusy else {
          throw Problem("网络状态已改变")
        }
        if !(isolatedTestMode && testSkipEnvCheck) {
          try checkEnvironment(effectiveCorePath, verifySignature: false, owned: true, allowLocalOnly: false, store: activeProxyStore, routesProvider: currentRoutes)
        }
        try engine.relay.setDirect(true, line: i)
        activeLeaseGenerations.removeValue(forKey: i)
        invalidateGroup(i)
        directGroups.insert(i)
        expiredGroups.remove(i)
        audit.record(
          source: .uiButton, action: .manualDirect,
          fromState: .proxied, toState: .direct,
          lineIndex: i)
        writeHealth()
        log(labels[i] + " · 已手动直连（存在真实 IP 暴露风险）")
        return
      } else {
        // Reconnecting from direct works even when ALL groups are direct/blocked/expired (never gated on relay.flowing!).
        guard mayRecoverDirectOrBlocked else { throw Problem("入口未就绪，请重新接管") }
        try recoverBlockedGroup(i)
        return
      }
    }
    guard maySwitch, !hotBusy else { throw Problem("请等待线路就绪") }
    if path == "/api/clear-stall" {
      startError = nil
      let n = engine.relay.clear(line:i)
      log(labels[i] + " · 清理了 \(n) 条旧连接，节点保持不变")
      return
    }
    guard !directGroups.contains(i) else {
      throw Problem("请先接上代理再更换线路")
    }
    guard !isPortMode else {
      throw Problem("上游端口模式下请在原客户端选择节点；稳定器不会改写第三方策略")
    }
    if path == "/api/route-lines" {
      guard body["action"] == "update", let cc = body["country"], Market.valid(cc),
        nodes.keys.contains(where:{ Market.code($0) == cc }) else { throw Problem("缺少该地区的节点") }
      if cc != lock(i) { try requireClosed(i) }
      countryDraft[i] = cc == lock(i) ? nil : cc
      log(countryDraft[i] == nil ? "已取消修改" : "请选择新地区的节点，当前出口仍保留")
      return
    }
    guard path == "/api/select", let name = body["node"], let cc = countryDraft[i] ?? lock(i),
      Market.code(name) == cc, let raw = nodes[name], let host = raw["server"] as? String,
      !host.contains(":"), !host.hasPrefix("127."), host.lowercased() != "localhost",
      host != "0.0.0.0" else { throw Problem("请选择锁定地区的远程 IPv4 节点") }
    let changingCountry = cc != lock(i)
    if changingCountry { try requireClosed(i) }
    let binding = try Binding(name,raw)
    if profile.pins[i] == binding { throw Problem("已使用该固定节点，可点击清卡顿") }
    let own = takeover.pending
    let stamp = epoch
    let startGen = groupGenerations[i]
    let startRev = baselineRevision
    let switchID = UUID()
    hotSwitchID = switchID
    startError = nil
    log("正在隔离核验新节点 · 现有连接保持不变")
    let switchCore = effectiveCorePath
    let switchStore = activeProxyStore
    let switchRoutes = currentRoutes
    DispatchQueue.global(qos:.userInitiated).async {
      let spare = Engine()
      let result = Result { () throws -> (Plan, ExitPair) in
        try checkEnvironment(switchCore, owned: own, allowLocalOnly: !own, store: switchStore, routesProvider: switchRoutes)
        var endpoint = raw
        if !Observation.publicEndpoint(host) {
          do {
            endpoint["server"] = try Observation.upstreamIPv4(host, allowIndependentFallback: true)
          } catch {
            throw Problem((error as? Problem)?.errorDescription ?? "节点域名无法解析，请改用 IPv4 节点")
          }
        }
        var pins = Array(repeating:blocked,count:3)
        pins[i] = name
        let candidate = try config(pins, [name:endpoint], previewPort, 7897, "")
        try spare.start(switchCore,candidate,previewPort,guarded:true,internalOnly:true)
        guard let sample = try probe(candidate,[id])[id], sample.v4.country == cc
        else { throw Problem("新节点的 IPv4 国家不符") }
        return (candidate,sample)
      }
      DispatchQueue.main.async {
        guard stamp == self.epoch, self.groupGenerations[i] == startGen, self.hotSwitchID == switchID else {
          self.finishHotSwitch(id: switchID, spare: spare, error: nil)
          return
        }
        do {
          let (candidate,sample) = try result.get()
          guard self.maySwitch, self.baselineRevision == startRev else { throw Problem("原线路状态已变化") }
          if changingCountry { try self.requireClosed(i) }
          if self.profile.expected[id] != sample || self.profile.pins[i]?.name == name {
            guard self.confirmPrompt("切换" + labels[i] + "的固定出口？",
              name + "\n新 IPv4 · " + sample.display + "\n确认后替换本组基准并断开本组旧连接。")
            else { throw Problem("已取消切换") }
          }
          guard stamp == self.epoch, self.groupGenerations[i] == startGen,
                self.baselineRevision == startRev, self.maySwitch,
                self.hotSwitchID == switchID else {
            self.finishHotSwitch(id: switchID, spare: spare, error: Problem("切换期间状态已变化"))
            return
          }
          DispatchQueue.global(qos:.userInitiated).async {
            let confirmed = try? probe(candidate,[id])[id]
            DispatchQueue.main.async {
              guard stamp == self.epoch, self.groupGenerations[i] == startGen,
                    self.hotSwitchID == switchID else {
                self.finishHotSwitch(id: switchID, spare: spare, error: nil)
                return
              }
              do {
                guard confirmed == sample, self.maySwitch, spare.child?.isRunning == true,
                  self.takeover.pending == own, self.baselineRevision == startRev,
                  let original = self.nodes[name], try Binding(name,original) == binding
                else { throw Problem("复核不一致或入口已关闭") }
                try checkEnvironment(switchCore, verifySignature: false, owned: own, allowLocalOnly: !own, store: switchStore, routesProvider: switchRoutes)
                if changingCountry { try self.requireClosed(i) }
                var next = self.profile
                let baselineChanged = (next.expected[id] != sample)
                next.pins[i] = binding
                next.expected[id] = sample
                next.manualRebind?[id] = nil
                var locks = next.countries ?? [:]
                locks[id] = cc
                next.countries = locks
                if let slot = Int(name.prefix(1)), (1...2).contains(slot), !self.sourceIDs[slot-1].isEmpty {
                  var refs = next.sources ?? [:]
                  refs[String(slot-1)] = self.sourceIDs[slot-1]
                  next.sources = refs
                }
                _ = try next.independent.validate(self.nodes)
                try self.engine.relay.replace(line:i, with:candidate) { try self.persist(next) }
                let retired = self.replacements.updateValue((spare,candidate),forKey:i)
                // Only invalidate THIS group — leave other healthy groups' probes intact!
                self.invalidateGroup(i)
                if baselineChanged { self.baselineRevision += 1 }
                guard self.engine.relay.restoreProtectedLine(i, leaseSeconds: 90) else {
                  self.blockLine(i, reason: "切换后租约建立失败，已阻断本组", errorCode: .leaseExpired)
                  self.finishHotSwitch(id: switchID, spare: nil, error: nil)
                  if let retired { DispatchQueue.global().async { retired.0.stop() } }
                  return
                }
                self.countryDraft[i] = nil
                self.directGroups.remove(i)
                self.blockedGroups.remove(i)
                self.expiredGroups.remove(i)
                if let gen = self.engine.relay.lineLeaseGeneration(i) { self.activeLeaseGenerations[i] = gen }
                self.blockedReasons.removeValue(forKey: i)
                self.driftCandidates.removeValue(forKey: i)
                self.probeTimeouts[i] = nil
                self.probeWarnings[i] = nil
                self.groupLastVerified[i] = Date()
                self.updated = Date()
                self.measured[id] = sample
                self.finishHotSwitch(id: switchID, spare: nil, error: nil)
                let activeState: AuditState = self.takeover.pending ? .owned : .localActive
                self.audit.record(
                  source: .uiButton, action: .presetSave,
                  fromState: activeState, toState: activeState, lineIndex: i)
                self.log(labels[i] + " · 已切换并锁定新 IPv4，仅本组重连")
                self.verifyLivePerGroup(targets: [i])
                if let retired { DispatchQueue.global().async { retired.0.stop() } }
              } catch { self.finishHotSwitch(id: switchID, spare: spare, error: error) }
            }
          }
        } catch {
          self.finishHotSwitch(id: switchID, spare: stamp == self.epoch ? spare : spare, error: stamp == self.epoch ? error : nil)
        }
      }
    }
  }
  func finishHotSwitch(id: UUID, spare: Engine?, error: Error?) {
    if hotSwitchID == id {
      hotSwitchID = nil
      if let error {
        let message = ((error as? Problem)?.errorDescription ?? "切换失败") + " · 原节点未更换"
        startError = message
        log(message)
      }
    }
    if let spare { DispatchQueue.global().async { spare.stop() } }
  }
}

extension Session {
  static func swappedName(_ key: String) -> String {
    if key.hasPrefix("1 · ") { return "2 · " + key.dropFirst(4) }
    if key.hasPrefix("2 · ") { return "1 · " + key.dropFirst(4) }
    return key
  }
  static func swappedCatalogs(_ catalogs: [[String:Node]]) -> [[String:Node]] {
    catalogs.reversed().map { catalog in
      Dictionary(uniqueKeysWithValues: catalog.map { (swappedName($0.key),$0.value) })
    }
  }
  // Tests use a detached in-memory copy. No public relay, system proxy, or pin writes.
  func testCountry(_ i:Int,slot:Int) throws {
    guard !snapshot, !testingCountry, !hotBusy, !starting, !scanning, !damaged, !installing,
      (0..<3).contains(i), (1...2).contains(slot), let country = countryDraft[i] ?? lock(i),
      !takeover.pending || live else { throw Problem("请先锁定国家并等待线路就绪") }
    let tester = Session(observe:false)
    tester.profile = profile
    tester.profile.pins = [nil,nil,nil,nil]
    tester.profile.countries = [groups[i]:country]
    tester.catalogs = catalogs
    tester.sources = sources
    tester.sourceIDs = sourceIDs
    tester.observation = observation
    let items = catalogs[slot-1].keys.filter { Market.code($0)==country }.sorted()
    guard !items.isEmpty else { throw Problem("没有同国候选") }
    let useTunnel = plan == nil && observation?.tun == true
    let owned = takeover.pending
    let stamp = epoch
    let id = groups[i]
    let testCore = effectiveCorePath
    let testStore = activeProxyStore
    let testRoutes = currentRoutes
    try verifyCore(testCore)
    testingCountry = true
    for key in items { trials[key] = nil }
    DispatchQueue.global(qos:.utility).async { [weak self] in
      defer { DispatchQueue.main.async { [weak self] in self?.testingCountry = false } }
      for key in items {
        guard DispatchQueue.main.sync(execute:{ [weak self] in
          guard let self else { return false }
          return stamp == self.epoch && !self.starting && !self.hotBusy && !self.installing
            && self.sourceIDs == tester.sourceIDs && self.takeover.pending == owned
        }) else { return }
        guard let raw = tester.nodes[key], let binding = try? Binding(key,raw),
          let host = raw["server"] as? String, !host.contains(":"), !host.hasPrefix("127."),
          !["0.0.0.0","localhost"].contains(host.lowercased()) else { continue }
        let result:String
        do {
          if useTunnel {
            guard let view = try? Observation.sample(), view.guarded, view.seal == tester.observation?.seal else { return }
          } else { try checkEnvironment(testCore,verifySignature:false,owned:owned,store:testStore,routesProvider:testRoutes) }
          tester.profile.pins[i] = binding
          let candidate = try tester.candidatePlan(prepare:useTunnel)
          let spare = Engine()
          defer { spare.stop() }
          try spare.start(testCore,candidate,previewPort,guarded:true,internalOnly:true)
          let start = ContinuousClock.now
          guard let a = try probe(candidate,[id])[id] else { throw Problem("无结果") }
          let time = start.duration(to:.now).components
          let ms = time.seconds * 1000 + time.attoseconds / 1_000_000_000_000_000
          if a.v4.country != country { result = "地区不符" }
          else if try probe(candidate,[id])[id] != a { result = "出口变化" }
          else { result = "两次一致 · " + String(ms) + " ms" }
        } catch {
          let message = (error as? Problem)?.errorDescription ?? ""
          if message.contains("网络代码 35") { result = "握手失败" }
          else if message.contains("网络代码 22") { result = "检测服务拒绝请求" }
          else if message.contains("网络代码 28") { result = "检测超时" }
          else { result = "检测失败" }
        }
        DispatchQueue.main.async { [weak self] in
          guard let self, self.epoch == stamp, self.sourceIDs == tester.sourceIDs else { return }
          self.trials[key] = (binding,result,ContinuousClock.now.advanced(by:.seconds(300)))
        }
      }
    }
  }
  func promotedSources() throws -> Profile {
    guard profile.dual == true, catalogs.count == 2, !catalogs[1].isEmpty,
      !starting, !installing, !hotBusy, !scanning, !switching, !takeover.pending || plan != nil
    else { throw Problem("请先载入备用订阅或等待当前操作完成") }
    var next = profile
    var refs = [String:String]()
    for i in 0..<2 {
      if !sourceIDs[i].isEmpty { refs[String(1-i)] = sourceIDs[i] }
      else if sourceURLs[i] != nil { refs[String(1-i)] = "manual" }
      else if let old = profile.sources?[String(i)] { refs[String(1-i)] = old }
    }
    next.sources = refs
    for i in 0..<3 {
      guard let pin = profile.pins[i] else { continue }
      // A label swap must never rebind a stale subscription or change the exit.
      next.pins[i] = pin.renumbered(Self.swappedName(pin.name))
    }
    return next
  }
}
