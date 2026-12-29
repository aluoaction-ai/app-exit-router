import Foundation

// An HTTP response over authenticated TLS (even a 403) proves connectivity.
// A local execution error or an unclassified error never authorizes a change.
private enum Reachability {
  case reachable, down, unknown
  static func check(_ plan: Plan, _ i: Int) -> Reachability {
    guard plan.ports.indices.contains(i) else { return .unknown }
    for url in ["https://www.gstatic.com/generate_204", "https://www.apple.com/library/test/success.html"] {
      let task = Process(), input = Pipe()
      task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
      task.environment = ["PATH": "/usr/bin:/bin"]
      task.arguments = ["-q", "-4", "-s", "-I", "--connect-timeout", "3", "--max-time", "5",
                        "--noproxy", "", "--proxy", "http://127.0.0.1:\(plan.ports[i])", "--config", "-", url]
      task.standardInput = input
      task.standardOutput = FileHandle.nullDevice
      task.standardError = FileHandle.nullDevice
      do {
        try task.run()
        try input.fileHandleForReading.close()
        try input.fileHandleForWriting.write(contentsOf: Data("proxy-user = \"router:\(plan.password)\"\n".utf8))
        try input.fileHandleForWriting.close()
        task.waitUntilExit()
      } catch {
        try? input.fileHandleForWriting.close()
        if task.isRunning { task.terminate() }
        return .unknown
      }
      if task.terminationStatus == 0 { return .reachable }
      guard [7, 28, 35, 52, 55, 56, 97].contains(task.terminationStatus) else { return .unknown }
    }
    return .down
  }
}

extension Session {
  // Resolve the saved subscription as well as its slot. A rediscovered slot can
  // belong to a different provider after an import, refresh or promotion.
  func samePlanCandidates(_ i: Int) -> [Binding] {
    guard (0..<3).contains(i), !isPortMode, let pin = profile.pins[i],
      let cc = profile.countries?[groups[i]], Market.valid(cc), Market.code(pin.name) == cc,
      let slot = (0..<2).first(where: { pin.name.hasPrefix("\($0+1) · ") }),
      slot == 0 || profile.dual == true, let ref = profile.sources?[String(slot)], !ref.isEmpty,
      !sourceIDs[slot].isEmpty, sourceIDs[slot] == ref ||
        sources.contains(where: { $0.id == sourceIDs[slot] && $0.aliasIDs.contains(ref) }),
      let raw = catalogs[slot][pin.name], (try? Binding(pin.name, raw)) == pin
    else { return [] }
    return catalogs[slot].keys.sorted().compactMap { name in
      guard name.hasPrefix("\(slot+1) · "), name != pin.name, Market.code(name) == cc,
        let node = catalogs[slot][name], let binding = try? Binding(name, node), binding.identity != pin.identity,
        let host = node["server"] as? String, !host.contains(":"), !host.hasPrefix("127."),
        host != "0.0.0.0", host.lowercased() != "localhost"
      else { return nil }
      return binding
    }
  }

  // One spare at a time. Rotate past unusable candidates on subsequent rounds.
  // Nothing from WebView can request this path or bypass its reachability checks.
  func beginFailover(_ i: Int, startup: Bool) -> Bool {
    guard (0..<3).contains(i), !snapshot, !isolatedTestMode, !RuntimeEnv.isCandidate, !isPortMode, !damaged,
      !hotBusy, fallbackID == nil, !switching, !scanning, !installing, !ownershipLost, !reclaimingProxy, !routeUnconfirmed,
      !blockedGroups.contains(i), !directGroups.contains(i), !recoveringGroups.contains(i),
      !reconnect.driftSuppressedLines.contains(i), driftCandidates[i] == nil, countryDraft[i] == nil,
      let base = plan, let original = profile.pins[i], let cc = lock(i),
      let baseline = activeBaseline(groups[i]), baseline.v4.country == cc,
      profile.manualRebind?[groups[i]] == nil, path?.status == .satisfied,
      startup ? (!live && checking) : (live && !pendingFirst && (probeTimeouts[i] ?? 0) >= 3),
      nextFallback[i].map({ .now >= $0 }) ?? true, !engine.relay.hasRecentReply(i)
    else { return false }
    let options = samePlanCandidates(i)
    guard !options.isEmpty else { return false }
    let cursor = (fallbackCursor[i] ?? 0) % options.count
    let binding = options[cursor]
    guard let raw = nodes[binding.name], let host = raw["server"] as? String else { return false }
    let originalPlan = replacements[i]?.1 ?? base
    let token = UUID(), stamp = epoch, generation = groupGenerations[i], rev = baselineRevision
    let owned = takeover.pending, ids = enabled, source = sourceIDs, core = effectiveCorePath
    let externalClash = observation != nil, readRoutes = currentRoutes, store = activeProxyStore
    let relay = engine.relay, route = relay.lineRouteVersion(i)
    let originalEngine = replacements[i]?.0 ?? engine
    guard let pid = originalEngine.child?.processIdentifier, originalEngine.child?.isRunning == true else { return false }
    if startup { hotSwitchID = token } else { fallbackID = token }
    nextFallback[i] = ContinuousClock.now.advanced(by: .seconds(20))
    fallbackCursor[i] = (cursor + 1) % options.count
    if startup { phaseDeadline = ContinuousClock.now.advanced(by: .seconds(100)) }
    DispatchQueue.global(qos: .utility).async { [weak self] in
      let spare = Engine()
      let result = Result { () throws -> (Plan, ExitPair) in
        guard originalPlan.ports.indices.contains(i), VPNInventory.physical(readRoutes()), owns(originalPlan.ports[i], pid),
          !relay.hasRecentReply(i), Reachability.check(originalPlan, i) == .down
        else { throw Problem("原线路仍可用或状态未确认") }
        if owned { try checkEnvironment(core, owned: true, store: store, routesProvider: readRoutes) }
        else { try verifyCore(core) }
        var endpoint = raw
        if !Observation.publicEndpoint(host) {
          endpoint["server"] = externalClash
            ? try Observation.upstreamIPv4(host, allowIndependentFallback: true)
            : try Observation.independentIPv4Resolve(host)
        }
        guard let ip = endpoint["server"] as? String, Observation.publicEndpoint(ip) else { throw Problem("备用地址无效") }
        var pins = Array(repeating: blocked, count: 3)
        pins[i] = binding.name
        let candidate = try config(pins, [binding.name: endpoint], previewPort, 7897, "")
        try spare.start(core, candidate, previewPort, guarded: true, internalOnly: true)
        let sample = try probeSingleLine(candidate, i)
        guard sample.v4.country == cc, Reachability.check(candidate, i) == .reachable,
          !relay.hasRecentReply(i), Reachability.check(originalPlan, i) == .down,
          (try? probeSingleLine(originalPlan, i)) == nil,
          try probeSingleLine(candidate, i) == sample
        else { throw Problem("备用线路复核未通过或原线路已恢复") }
        return (candidate, sample)
      }
      DispatchQueue.main.async { [weak self] in
        var adopted = false
        defer { if !adopted { DispatchQueue.global().async { spare.stop() } } }
        guard let self, self.epoch == stamp else { return }
        if startup {
          guard self.hotSwitchID == token else { return }
          self.hotSwitchID = nil
        } else {
          guard self.fallbackID == token else { return }
          self.fallbackID = nil
          guard !self.hotBusy else { return }
        }
        do {
          let (candidate, sample) = try result.get()
          guard self.groupGenerations[i] == generation, self.baselineRevision == rev,
            self.sourceIDs == source, self.profile.pins[i] == original, self.activeBaseline(groups[i]) == baseline,
            self.samePlanCandidates(i).contains(binding), self.countryDraft[i] == nil,
            self.takeover.pending == owned, !self.ownershipLost, !self.routeUnconfirmed, !self.reclaimingProxy,
            !self.switching, !self.installing, !self.damaged, !self.scanning, self.lock(i) == cc,
            !self.recoveringGroups.contains(i), !self.blockedGroups.contains(i), !self.directGroups.contains(i),
            self.driftCandidates[i] == nil, self.path?.status == .satisfied, VPNInventory.physical(readRoutes()),
            !owned || self.proxyOwnedAcrossStore(store), relay.lineRouteVersion(i) == route,
            !relay.hasRecentReply(i), originalEngine.child?.isRunning == true, owns(originalPlan.ports[i], pid),
            spare.child?.isRunning == true, let newPID = spare.child?.processIdentifier, owns(candidate.ports[i], newPID),
            startup ? (!self.live && self.checking) : (self.live && !self.pendingFirst && (self.probeTimeouts[i] ?? 0) >= 3)
          else { throw Problem("状态已变更，取消换线") }
          var next = self.profile
          next.pins[i] = binding
          next.expected[groups[i]] = sample
          _ = try next.independent.validate(self.nodes)
          if startup {
            try relay.stageBeforeFirstLease(line: i, with: candidate) { try self.persist(next, verifiedBootReplacement: true) }
          } else {
            try relay.replace(line: i, with: candidate, allowReverified: true) { try self.persist(next) }
          }
          let retired = self.replacements.updateValue((spare, candidate), forKey: i)
          adopted = true
          if let retired { DispatchQueue.global().async { retired.0.stop() } }
          self.invalidateGroup(i)
          self.baselineRevision += 1
          self.probeTimeouts[i] = nil
          self.probeWarnings[i] = nil
          self.expiredGroups.remove(i)
          self.activeLeaseGenerations[i] = relay.lineLeaseGeneration(i)
          self.measured[groups[i]] = sample
          self.groupLastVerified[i] = Date()
          self.nextFallback[i] = ContinuousClock.now.advanced(by: .seconds(60))
          self.audit.record(source: .probe, action: .lineFailover, fromState: .warning,
                            toState: startup ? .starting : .flowing, lineIndex: i)
          self.log(labels[i] + " · 原线路不可达，已核验并锁定同套餐同国备用节点")
          if startup {
            self.checking = false
            self.phaseDeadline = ContinuousClock.now.advanced(by: .seconds(90))
            self.verify()
          } else { self.writeHealth() }
        } catch {
          if !startup {
            self.audit.record(source: .probe, action: .fallbackSkipped, fromState: .warning,
                              toState: .warning, errorCode: .probeFailed, lineIndex: i)
          }
          if startup {
            // A failed spare must go back through the normal boot/reconnect retry path.
            self.receive(.failure(Problem("原线路暂不可用，保留配置等待重试")), ids: ids, stamp: stamp)
          }
        }
      }
    }
    return true
  }

  // A long path outage can outlast a suspended lease. Only the original
  // country + IP can reopen it without a verified same-subscription switch.
  func repairInactiveLines() {
    guard let base = plan, live, !pendingFirst, !isPortMode, !hotBusy, !switching,
      !ownershipLost, !reclaimingProxy, !routeUnconfirmed, !damaged,
      !snapshot, !RuntimeEnv.isCandidate, !isolatedTestMode, path?.status == .satisfied
    else { return }
    for i in failedChildren.union(expiredGroups).sorted() {
      guard !directGroups.contains(i), !recoveringGroups.contains(i),
        nextRepair[i].map({ .now >= $0 }) ?? true else { continue }
      nextRepair[i] = ContinuousClock.now.advanced(by: .seconds(15))
      if failedChildren.contains(i) {
        if blockedGroups.contains(i), let entry = replacements[i], entry.0.child?.isRunning != true {
          try? restartReplacement(i, failed: entry)
        } else { failedChildren.remove(i) }
        continue
      }
      guard !blockedGroups.contains(i), let expected = activeBaseline(groups[i]), let cc = lock(i),
        expected.v4.country == cc, let pin = profile.pins[i], engine.relay.isExpired(i)
      else { continue }
      let stamp = epoch, gen = groupGenerations[i], rev = baselineRevision, owned = takeover.pending
      let store = activeProxyStore, readRoutes = currentRoutes, core = effectiveCorePath
      let current = replacements[i]?.1 ?? base, child = replacements[i]?.0 ?? engine
      guard let pid = child.child?.processIdentifier, child.child?.isRunning == true else { continue }
      // Periodic repair is speculative. Leave the manual selector available.
      DispatchQueue.global(qos: .utility).async { [weak self] in
        let result = Result { () throws -> ExitPair in
          try checkEnvironment(core, owned: owned, allowLocalOnly: !owned, store: store, routesProvider: readRoutes)
          guard owns(current.ports[i], pid) else { throw Problem("内核未就绪") }
          return try probeSingleLine(current, i)
        }
        DispatchQueue.main.async { [weak self] in
          guard let self, self.epoch == stamp else { return }
          guard !self.hotBusy, !self.recoveringGroups.contains(i), self.groupGenerations[i] == gen, self.baselineRevision == rev, self.profile.pins[i] == pin,
            self.expiredGroups.contains(i), self.engine.relay.isExpired(i), !self.blockedGroups.contains(i),
            !self.directGroups.contains(i), !self.ownershipLost, !self.reclaimingProxy, !self.routeUnconfirmed,
            self.takeover.pending == owned, !owned || self.proxyOwnedAcrossStore(store),
            child.child?.isRunning == true, owns(current.ports[i], pid), VPNInventory.physical(readRoutes())
          else { return }
          switch result {
          case .success(let sample):
            guard sample == expected else {
              self.driftCandidates[i] = sample
              self.probeWarnings[i] = "出口变化，等待原固定出口恢复"
              self.writeHealth()
              return
            }
            guard self.engine.relay.restoreProtectedLine(i, leaseSeconds: 90) else { return }
            self.invalidateGroup(i)
            self.expiredGroups.remove(i)
            self.activeLeaseGenerations[i] = self.engine.relay.lineLeaseGeneration(i)
            self.probeTimeouts[i] = nil
            self.probeWarnings[i] = nil
            self.driftCandidates[i] = nil
            self.groupLastVerified[i] = Date()
            self.measured[groups[i]] = sample
            self.audit.record(source: .tick, action: .groupRecover, fromState: .expired, toState: .flowing, lineIndex: i)
            self.writeHealth()
          case .failure(let error):
            if error is UnreachableLine {
              self.probeTimeouts[i, default: 0] += 1
              if self.probeTimeouts[i, default: 0] >= 3 {
                self.probeWarnings[i] = "原节点不可达，正在检查同套餐同国备选。也可手动选择另一通道"
              }
              _ = self.beginFailover(i, startup: false)
            }
          }
        }
      }
    }
  }
}
