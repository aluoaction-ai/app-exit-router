import AppKit

private final class SwitchConfirmation: @unchecked Sendable {
  let done = DispatchGroup()
  private(set) var sample: ExitPair?
  func start(_ read: @escaping () -> ExitPair?) {
    DispatchQueue.global(qos: .userInitiated).async(group: done) { self.sample = read() }
  }
}

extension Session {
  private func switchCoreReady(_ candidate: Engine) -> Bool {
    #if OFFLINE_GUARD_TESTS
    return isolatedTestMode && offlineSwitchSamples != nil
    #else
    return candidate.child?.isRunning == true
    #endif
  }
  var maySwitch: Bool {
    live && !pendingFirst && !starting && !installing && !damaged && !switching && !ownershipLost && !reclaimingProxy && !routeUnconfirmed
      && plan != nil && engine.relay.flowing && switchCoreReady(engine)
  }
  // A dead old node cannot prove itself before the user can replace it.
  // Only a *new*, twice verified, explicitly confirmed node may reopen this group.
  func canChooseNode(_ i: Int) -> Bool {
    guard !isPortMode, !directGroups.contains(i), !blockedGroups.contains(i),
          !engine.relay.isBlocked(i), !recoveringGroups.contains(i), !engine.relay.needsProof(i),
          !engine.relay.isSuspended, driftCandidates[i] == nil else { return false }
    return maySwitch || (live && !pendingFirst && !starting && !installing && !damaged &&
      !switching && !ownershipLost && !reclaimingProxy && !routeUnconfirmed &&
      plan != nil && engine.relay.ready && switchCoreReady(engine) && engine.relay.isExpired(i))
  }
  var mayRecoverDirectOrBlocked: Bool {
    live && !pendingFirst && !starting && !installing && !damaged && !switching && !ownershipLost && !reclaimingProxy && !routeUnconfirmed
      && plan != nil && engine.relay.ready && engine.child?.isRunning == true
  }
  // Stage an additional saved source without replacing a live sibling's catalog.
  // Existing subscriptions always keep their real slot, regardless of which row opened the selector.
  func liveSourceChange(_ body: [String:String]) throws {
    guard let group = body["group"], let i = groups.prefix(3).firstIndex(of: group),
      let rawName = body["name"], let sourceID = body["source"], let slot = Int(body["slot"] ?? ""),
      (slot == 1 || (slot == 2 && profile.dual == true)), !scanning,
      let source = sources.first(where: { $0.id == sourceID }), !source.quotaExhausted,
      let target = source.nodes[rawName], let cc = countryDraft[i] ?? lock(i), Market.code(rawName) == cc
    else { throw Problem("请选择有效订阅和本组锁定地区的节点") }
    let enabledSlots = profile.dual == true ? [0,1] : [0]
    let existing = enabledSlots.first { sourceIDs[$0] == sourceID || source.aliasIDs.contains(sourceIDs[$0]) }
    let free = ([slot-1] + enabledSlots).first { s in
      !(0..<3).contains { j in j != i && profile.pins[j]?.name.hasPrefix("\(s+1) · ") == true }
    }
    guard let index = existing ?? free else { throw Problem("两条通道都有其他组在使用，请先将其中一组移到另一通道") }
    let key = "\(index+1) · " + rawName
    if existing != nil {
      guard let original = nodes[key], try Binding(key,original) == Binding(key,target) else {
        throw Problem("订阅内容已变化，请刷新后重选")
      }
    }
    try liveChange("/api/select", ["group":group,"node":key], staged: existing == nil ? source : nil)
  }
  func liveChange(_ path: String, _ body: [String:String], staged: Subscription? = nil) throws {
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
    guard (path == "/api/clear-stall" ? maySwitch : canChooseNode(i)), !hotBusy, !recoveringGroups.contains(i) else { throw Problem("请等待线路就绪") }
    if path == "/api/clear-stall" {
      startError = nil
      let n = engine.relay.clear(line:i)
      log(labels[i] + " · 清理了 \(n) 条旧连接，节点保持不变")
      return
    }
    guard canChooseNode(i)
    else { throw Problem("请先恢复本组并核验出口") }
    guard !directGroups.contains(i) else {
      throw Problem("请先接上代理再更换线路")
    }
    guard !isPortMode else {
      throw Problem("上游端口模式下请在原客户端选择节点；稳定器不会改写第三方策略")
    }
    if path == "/api/route-lines" {
      guard body["action"] == "update", let cc = body["country"], Market.valid(cc),
        nodes.keys.contains(where:{ Market.code($0) == cc }) else { throw Problem("缺少该地区的节点") }
      fallbackID = nil
      manualError = nil
      countryDraft[i] = cc == lock(i) ? nil : cc
      log(countryDraft[i] == nil ? "已取消修改" : "请选择新地区的节点，当前出口仍保留")
      return
    }
    guard path == "/api/select", let name = body["node"], let cc = countryDraft[i] ?? lock(i),
      Market.code(name) == cc, let raw = staged?.nodes[String(name.dropFirst(4))] ?? nodes[name], let host = raw["server"] as? String,
      !host.contains(":"), !host.hasPrefix("127."), host.lowercased() != "localhost",
      host != "0.0.0.0" else { throw Problem("请选择锁定地区的远程 IPv4 节点") }
    let binding = try Binding(name,raw)
    if profile.pins[i] == binding { throw Problem("已使用该固定节点，可点击清卡顿") }
    let own = takeover.pending
    let stamp = epoch
    let startGen = groupGenerations[i]
    let startRev = baselineRevision
    let startSources = sourceIDs
    #if OFFLINE_GUARD_TESTS
    guard let fixture = offlineSwitchSamples, isolatedTestMode else { throw Problem("离线测试缺少样本") }
    #else
    let hasExternalClash = (observation != nil)
    #endif
    let switchID = UUID()
    hotSwitchID = switchID
    initialSwitchProbe = switchID
    manualTarget = (i, name)
    manualError = nil
    audit.record(source: .uiButton, action: .manualSwitch, fromState: auditState, toState: .pendingSwitch, lineIndex: i)
    startError = nil
    log("正在快速隔离核验新节点 · 现有连接保持不变")
    // DNS and failed endpoints must not hold every control indefinitely.
    // A delayed probe can only dispose of its private core after this token expires.
    DispatchQueue.main.asyncAfter(deadline: .now() + 14) { [weak self] in
      guard let self, self.hotSwitchID == switchID, self.manualTarget?.line == i,
            self.initialSwitchProbe == switchID else { return }
      self.finishHotSwitch(id: switchID, spare: nil, error: Problem("新节点核验超时，请换一个节点"))
    }
    let switchCore = effectiveCorePath
    let switchStore = activeProxyStore
    let switchRoutes = currentRoutes
    DispatchQueue.global(qos:.userInitiated).async { [self] in
      let spare = Engine()
      let result = Result { () throws -> (Plan, ExitPair) in
        #if OFFLINE_GUARD_TESTS
        guard fixture.1.v4.country == cc else { throw Problem("新节点的 IPv4 国家不符") }
        return (fixture.0, fixture.1)
        #else
        try checkEnvironment(switchCore, owned: own, allowLocalOnly: !own, store: switchStore, routesProvider: switchRoutes)
        var endpoint = raw
        if !Observation.publicEndpoint(host) {
          do {
            endpoint["server"] = hasExternalClash
              ? try Observation.upstreamIPv4(host, allowIndependentFallback: true)
              : try Observation.independentIPv4Resolve(host)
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
        #endif
      }
      DispatchQueue.main.async {
        guard stamp == self.epoch, self.groupGenerations[i] == startGen, self.hotSwitchID == switchID else {
          self.finishHotSwitch(id: switchID, spare: spare, error: Problem("核验期间线路状态已改变"))
          return
        }
        do {
          self.initialSwitchProbe = nil
          let (candidate,sample) = try result.get()
          guard self.canChooseNode(i), self.baselineRevision == startRev else { throw Problem("原线路状态已变化") }
          let needsConfirm = self.engine.relay.isExpired(i) || self.profile.expected[id] != sample || self.profile.pins[i]?.name == name
          // The second network request can run while the native confirmation is open.
          // Never wait on the main queue or reuse an old sample after a long prompt.
          let confirmation = SwitchConfirmation()
          let started = ContinuousClock.now
          let secondSample: () -> ExitPair? = {
            #if OFFLINE_GUARD_TESTS
            return fixture.2
            #else
            return try? probeSingleLine(candidate, i)
            #endif
          }
          confirmation.start(secondSample)
          if needsConfirm {
            guard self.confirmPrompt("切换" + labels[i] + "的固定出口？",
              name + "\n新 IPv4 · " + sample.display + "\n应用保持打开。确认后仅本组旧连接会断开并需要重连，其他组保持原线路。")
            else { throw Problem("已取消切换") }
          }
          guard stamp == self.epoch, self.groupGenerations[i] == startGen,
                self.baselineRevision == startRev, self.canChooseNode(i),
                self.hotSwitchID == switchID else {
            self.finishHotSwitch(id: switchID, spare: spare, error: Problem("切换期间状态已变化"))
            return
          }
          func commitSwitch(confirmed: ExitPair?) {
            guard stamp == self.epoch, self.groupGenerations[i] == startGen,
                  self.hotSwitchID == switchID else {
              self.finishHotSwitch(id: switchID, spare: spare, error: Problem("核验期间线路状态已改变"))
              return
            }
            do {
              guard confirmed == sample, self.canChooseNode(i), self.switchCoreReady(spare),
                self.takeover.pending == own, self.baselineRevision == startRev,
                self.sourceIDs == startSources, !self.scanning || staged == nil,
                let original = staged?.nodes[String(name.dropFirst(4))] ?? self.nodes[name],
                try Binding(name,original) == binding
              else { throw Problem("复核不一致或入口已关闭") }
              try checkEnvironment(switchCore, verifySignature: false, owned: own, allowLocalOnly: !own, store: switchStore, routesProvider: switchRoutes)
              #if !OFFLINE_GUARD_TESTS
              guard let pid = spare.child?.processIdentifier, owns(candidate.ports[i], pid),
                    !own || self.proxyOwnedAcrossStore(switchStore) else { throw Problem("线路归属已改变") }
              #endif
              var next = self.profile
              let baselineChanged = (next.expected[id] != sample)
              next.pins[i] = binding
              next.expected[id] = sample
              next.manualRebind?[id] = nil
              var locks = next.countries ?? [:]
              locks[id] = cc
              next.countries = locks
              guard let slot = Int(name.prefix(1)), (1...2).contains(slot) else { throw Problem("通道已变化") }
              var pool = self.nodes
              if let staged {
                guard let fresh = self.sources.first(where: { $0.id == staged.id }), !fresh.quotaExhausted,
                  let raw = fresh.nodes[String(name.dropFirst(4))], try Binding(name,raw) == binding,
                  !(0..<3).contains(where: { $0 != i && next.pins[$0]?.name.hasPrefix("\(slot) · ") == true })
                else { throw Problem("订阅或分组已变化") }
                pool = pool.filter { !$0.key.hasPrefix("\(slot) · ") }
                pool[name] = raw
              }
              let ref = staged?.id ?? self.sourceIDs[slot-1]
              if !ref.isEmpty {
                var refs = next.sources ?? [:]
                refs[String(slot-1)] = ref
                next.sources = refs
              }
              _ = try next.independent.validate(pool)
              try self.engine.relay.replace(line:i, with:candidate, allowReverified: self.engine.relay.isExpired(i)) { try self.persist(next) }
              if let staged {
                self.load(staged,slot-1)
                self.trials = self.trials.filter { !$0.key.hasPrefix("\(slot) · ") }
              }
              let retired = self.replacements.updateValue((spare,candidate),forKey:i)
              // Only invalidate THIS group — leave other healthy groups' probes intact!
              self.invalidateGroup(i)
              if baselineChanged { self.baselineRevision += 1 }
              self.nextFallback[i] = nil
              self.fallbackCursor[i] = nil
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
          DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self, self.hotSwitchID == switchID else { return }
            self.finishHotSwitch(id: switchID, spare: nil, error: Problem("新出口复核超时"))
          }
          confirmation.done.notify(queue: .main) {
            guard self.epoch == stamp, self.hotSwitchID == switchID else {
              self.finishHotSwitch(id: switchID, spare: spare, error: nil)
              return
            }
            guard let confirmed = confirmation.sample, confirmed == sample else {
              self.finishHotSwitch(id: switchID, spare: spare, error: Problem("新节点两次核验不一致或无法连接"))
              return
            }
            if ContinuousClock.now < started.advanced(by: .seconds(10)) {
              commitSwitch(confirmed: confirmed)
            } else {
              DispatchQueue.global(qos:.userInitiated).async {
                let fresh = secondSample()
                DispatchQueue.main.async { commitSwitch(confirmed: fresh) }
              }
            }
          }
        } catch {
          self.finishHotSwitch(id: switchID, spare: spare, error: stamp == self.epoch ? error : nil)
        }
      }
    }
  }
  func finishHotSwitch(id: UUID, spare: Engine?, error: Error?) {
    if hotSwitchID == id {
      hotSwitchID = nil
      initialSwitchProbe = nil
      let target = manualTarget
      manualTarget = nil
      if let error, let target {
        let why = (error as? Problem)?.errorDescription ?? (error as? UnreachableLine)?.errorDescription ?? "新节点未通过核验"
        let message = why + " · 原节点未更换"
        manualError = (target.line, message)
        audit.record(source: .uiButton, action: .manualSwitch, fromState: .pendingSwitch, toState: .cancelled,
                     errorCode: why.contains("取消") ? .userCancel : .probeFailed, lineIndex: target.line)
        log(labels[target.line] + " · " + message)
      }
      writeHealth()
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
