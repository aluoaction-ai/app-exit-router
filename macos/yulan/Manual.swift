import AppKit

// The country picker concerns explicit apps, not every process using the browser default.
enum CountryGate {
  static func occupied(_ paths: [String], _ rules: [String:String]) -> Set<Int> {
    var names = [String:Int]()
    for (i,list) in appNames.enumerated() {
      for name in list { names[name.lowercased()] = i }
    }
    for (name,id) in rules {
      guard let i = groups.prefix(3).firstIndex(of: id) else { continue }
      names[name.lowercased()] = i
      names["/" + name.lowercased()] = i
    }
    var result = Set<Int>()
    for path in paths where !path.isEmpty {
      // Shared WebKit networking also serves our own dashboard. Safari itself is tracked.
      if path.hasSuffix("/com.apple.WebKit.Networking") &&
          rules.keys.allSatisfy({ $0.lowercased() != "com.apple.webkit.networking" }) { continue }
      let line = routeIndex(path, names)
      if line < 3 { result.insert(line); continue }
      if let range = path.range(of: ".app/Contents/") {
        let name = URL(fileURLWithPath: String(path[..<range.lowerBound])).lastPathComponent
        if let i = names[name.lowercased()] { result.insert(i) }
      }
    }
    return result
  }
}
extension Session {
  func occupiedGroups() -> Set<Int> {
    if snapshot { return [] }
    guard let text = try? Resident.output("/bin/ps", ["-ax", "-o", "comm="]), !text.isEmpty
    else { return [0,1,2] }
    let paths = text.split(separator: "\n").map { $0.trimmingCharacters(in:.whitespaces) }
    return CountryGate.occupied(paths, profile.independent.rules)
  }
  func requireClosed(_ i: Int) throws {
    if occupiedGroups().contains(i) { throw Problem("请先完全退出" + labels[i] + "及相关后台进程再改国家") }
  }
  var maySwitch: Bool {
    live && !pendingFirst && !starting && !installing && !damaged && !switching
      && plan != nil && engine.relay.flowing && engine.child?.isRunning == true
  }
  func liveChange(_ path: String, _ body: [String:String]) throws {
    guard maySwitch, !hotBusy, let id = body["group"] ?? body["id"],
      let i = groups.prefix(3).firstIndex(of: id) else { throw Problem("请等待线路就绪") }
    if path == "/api/clear-stall" {
      startError = nil
      let n = engine.relay.clear(line:i)
      log(labels[i] + " · 清理了 \(n) 条旧连接，节点保持不变")
      return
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
    hotBusy = true
    startError = nil
    log("正在隔离核验新节点 · 现有连接保持不变")
    DispatchQueue.global(qos:.userInitiated).async {
      let spare = Engine()
      let result = Result { () throws -> (Plan, ExitPair) in
        try checkEnvironment(previewCore, owned:own)
        var endpoint = raw
        if !Observation.publicEndpoint(host) {
          endpoint["server"] = try Observation.upstreamIPv4(host)
        }
        var pins = Array(repeating:blocked,count:3)
        pins[i] = name
        let candidate = try config(pins, [name:endpoint], previewPort, 7897, "")
        try spare.start(previewCore,candidate,previewPort,guarded:true,internalOnly:true)
        guard let sample = try probe(candidate,[id])[id], sample.v4.country == cc
        else { throw Problem("新节点的 IPv4 国家不符") }
        return (candidate,sample)
      }
      DispatchQueue.main.async {
        guard stamp == self.epoch, self.hotBusy else { spare.stop(); return }
        do {
          let (candidate,sample) = try result.get()
          guard self.maySwitch else { throw Problem("原线路状态已变化") }
          if changingCountry { try self.requireClosed(i) }
          if self.profile.expected[id] != sample || self.profile.pins[i]?.name == name {
            guard ask("切换" + labels[i] + "的固定出口？",
              name + "\n新 IPv4 · " + sample.display + "\n确认后替换本组基准并断开本组旧连接。")
            else { throw Problem("已取消切换") }
          }
          guard stamp == self.epoch, self.maySwitch else { spare.stop(); return }
          DispatchQueue.global(qos:.userInitiated).async {
            let confirmed = try? probe(candidate,[id])[id]
            DispatchQueue.main.async {
              guard stamp == self.epoch else { spare.stop(); return }
              do {
                guard confirmed == sample, self.maySwitch, spare.child?.isRunning == true,
                  self.takeover.pending == own, self.hotBusy,
                  let original = self.nodes[name], try Binding(name,original) == binding
                else { throw Problem("复核不一致或入口已关闭") }
                try checkEnvironment(previewCore,verifySignature:false,owned:own)
                if changingCountry { try self.requireClosed(i) }
                var next = self.profile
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
                self.epoch = UUID()
                self.checking = false
                self.countryDraft[i] = nil
                self.measured[id] = sample
                self.hotBusy = false
                self.log(labels[i] + " · 已切换并锁定新 IPv4，仅本组重连")
                self.verify()
                if let retired { DispatchQueue.global().async { retired.0.stop() } }
              } catch { self.cancelSwitch(error, spare) }
            }
          }
        } catch {
          if stamp == self.epoch { self.cancelSwitch(error, spare) } else { spare.stop() }
        }
      }
    }
  }
  private func cancelSwitch(_ error: Error,_ spare: Engine) {
    hotBusy = false
    let message = ((error as? Problem)?.errorDescription ?? "切换失败") + " · 原节点未更换"
    startError = message
    log(message)
    DispatchQueue.global().async { spare.stop() }
  }
}
