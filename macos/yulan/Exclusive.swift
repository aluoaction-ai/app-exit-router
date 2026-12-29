import AppKit
import Foundation

// Only an explicit, foreground subscription-mode request can reach the privileged step.
enum Exclusive {
  static let clients = ["io.github.clash-verge-rev.clash-verge-rev", "com.qianmoltd.qianmo", "com.follow.clash"]
  static let labels = ["io.github.clash-verge-rev.clash-verge-rev.service", "com.qianmoltd.qianmo.Helper"]
  static func runningJobs() -> String {
    zip(labels, ["v","q"]).compactMap { label, key in
      (try? Resident.output("/bin/launchctl", ["print", "system/" + label])) == nil ? nil : key
    }.joined()
  }
  static func psRowsUTF8() throws -> String {
    let p = Process()
    let pipe = Pipe()
    defer {
      try? pipe.fileHandleForReading.close()
      try? pipe.fileHandleForWriting.close()
    }
    p.executableURL = URL(fileURLWithPath: "/bin/ps")
    p.arguments = ["-axo", "uid=,comm="]
    p.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"]
    p.standardOutput = pipe
    p.standardError = pipe
    try p.run()
    try? pipe.fileHandleForWriting.close()
    let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    guard p.terminationStatus == 0 else { throw Problem("本机进程检查失败") }
    return text
  }
  static func externalCoreJobs() -> String {
    guard let rows = try? psRowsUTF8() else { return "" }
    var hasV = false, hasQ = false
    for line in rows.split(separator: "\n") {
      let parts = line.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
      guard parts.count == 2, parts[0] == "0" else { continue }
      if parts[1].hasSuffix("/verge-mihomo") { hasV = true }
      if parts[1].hasSuffix("/QianmoCore") { hasQ = true }
    }
    return (hasV ? "v" : "") + (hasQ ? "q" : "")
  }
  static func hasExternalCore() throws -> Bool {
    let rows = try psRowsUTF8()
    return rows.split(separator: "\n").contains { line in
      let parts = line.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
      return parts.count == 2 && parts[0] == "0" &&
        (parts[1].hasSuffix("/verge-mihomo") || parts[1].hasSuffix("/QianmoCore"))
    }
  }
  static func hasStaleFakeIPDNS() -> Bool {
    guard let raw = try? Resident.output("/usr/sbin/networksetup", ["-listallnetworkservices"]) else { return false }
    let services = raw.split(separator: "\n").dropFirst().map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
    for svc in services where !svc.isEmpty && !svc.hasPrefix("*") {
      guard let dnsRaw = try? Resident.output("/usr/sbin/networksetup", ["-getdnsservers", svc]) else { continue }
      let lines = dnsRaw.split(separator: "\n").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
      guard !lines.isEmpty, !lines.contains(where: { $0.contains("There aren") }) else { continue }
      if lines.allSatisfy({ $0 == "198.18.0.1" || $0 == "198.18.0.2" }) { return true }
    }
    return false
  }
  static func run(_ action: String, _ jobs: String) throws {
    guard !jobs.isEmpty else { return }
    guard RuntimeEnv.buildMode == .release, RuntimeEnv.allowSystemProxyWrite, !snapshot,
      let script = Bundle.main.path(forResource: "exclusive_takeover", ofType: "sh")
    else { throw Problem("当前版本不支持独占接管") }
    do {
      _ = try Resident.output("/bin/bash", [script, action, jobs])
    } catch { throw Problem("后台服务操作未完成，请核对管理员授权和服务状态") }
  }
  static func clearDeadForeignProxy(store: ProxySystemStore, deadPort: Int) -> Bool {
    guard !isolatedTestMode, !RuntimeEnv.isCandidate, !snapshot else { return false }
    guard let services = try? store.readEnabledServices(), !services.isEmpty else { return false }
    var updates = [String: Node]()
    var expected = [String: Node]()
    for svc in services {
      expected[svc.id] = svc.dict
      var next = svc.dict
      var changed = false
      for key in ProxyReceipt.schemes {
        if next[key + "Enable"] as? Int == 1 && (next[key + "Port"] as? Int) == deadPort {
          next[key + "Enable"] = 0
          changed = true
        }
      }
      if changed { updates[svc.id] = next }
    }
    guard !updates.isEmpty else { return false }
    var didCommit = false
    do {
      try store.applyTransactional(updates: updates, expectedBefore: expected, ownerCheck: nil, isCancelled: nil, onPhase: { _ in }, didCommit: &didCommit)
      return true
    } catch {
      return false
    }
  }
  static func stoppedSettings(_ original: Node, port: Int?) throws -> Node {
    guard ProxyReceipt.claimable(original, vergePort: port) else {
      throw Problem("出现未知代理或自动配置，未覆盖")
    }
    var next = original
    for key in ProxyReceipt.schemes where next[key + "Enable"] as? Int == 1 {
      next[key + "Enable"] = 0
    }
    return next
  }
  static func prepare(_ before: PriorNetworkSnapshot, store: ProxySystemStore,
                      cancelled: @escaping () -> Bool, install: (PriorNetworkSnapshot) throws -> Void) throws -> PriorNetworkSnapshot {
    guard !RuntimeEnv.isCandidate, !snapshot, !cancelled() else { throw Problem("已取消独占接管") }
    let activeJobs = runningJobs()
    let orphanJobs = externalCoreJobs()
    var jobs = ""
    if activeJobs.contains("v") || orphanJobs.contains("v") { jobs.append("v") }
    if activeJobs.contains("q") || orphanJobs.contains("q") { jobs.append("q") }
    if jobs.isEmpty && hasStaleFakeIPDNS() { jobs = "q" }
    let apps = clients.flatMap { NSRunningApplication.runningApplications(withBundleIdentifier: $0) }
    let reopen = apps.compactMap { $0.bundleURL }
    let port = before.claimedPort
    if let port, jobs.isEmpty, apps.isEmpty, listening(port) {
      throw Problem("未找到对应后台服务，未关闭未知代理")
    }
    // Exit frontend VPN clients first so they cannot reactivate XPC helpers during bootout/disable.
    for app in apps where !app.isTerminated { _ = app.terminate() }
    for _ in 0..<30 {
      if apps.allSatisfy({ $0.isTerminated }) || cancelled() { break }
      usleep(100_000)
    }
    for app in apps where !app.isTerminated { _ = app.forceTerminate() }
    for _ in 0..<20 {
      if apps.allSatisfy({ $0.isTerminated }) || cancelled() { break }
      usleep(100_000)
    }
    do {
      try run("--stop", jobs)
    } catch {
      DispatchQueue.main.async { for url in reopen { NSWorkspace.shared.open(url) } }
      throw error
    }
    do {
      guard !cancelled() else { throw Problem("授权已超时") }
      for _ in 0..<50 {
        if apps.allSatisfy({ $0.isTerminated })
          && port.map({ !listening($0) }) != false
          && runningJobs().isEmpty
          && ((try? !hasExternalCore()) == true)
        { break }
        usleep(100_000)
      }
      guard apps.allSatisfy({ $0.isTerminated }), port.map({ !listening($0) }) != false,
        runningJobs().isEmpty, try !hasExternalCore(), !cancelled() else {
        throw Problem("原代理仍在运行或已重启，请核对后台服务")
      }
      let routes = VPNInventory.routes()
      let vpn = try VPNInventory.read()
      guard VPNInventory.physical(routes), !vpn.uncertain, vpn.blocking(routes).isEmpty,
        (try? Observation.sample())?.tun != true else { throw Problem("仍有公网隧道接管，已中止") }
      let services = try store.readEnabledServices()
      guard !services.isEmpty, Set(services.map { $0.id }) == Set(before.services.map { $0.serviceID })
      else { throw Problem("网络服务已变化") }
      let clean = try services.map { svc in
        let old = before.services.first { $0.serviceID == svc.id }
        let next = try stoppedSettings(svc.dict, port: old?.enabledEndpoints.first?.port)
        return try NetworkServiceSnapshot.capture(serviceID: svc.id, bsdName: svc.bsdName, dict: next)
      }
      let snap = PriorNetworkSnapshot.classify(services: clean, routes: routes, vpnActive: false,
        vpnUncertain: false, ownerLookup: UpstreamDiscovery.owner(of:), txID: before.txID)
      guard snap.kind == "off", !cancelled() else { throw Problem("代理未释放，已中止接管") }
      try install(snap)
      return snap
    } catch {
      if store.dynamicProxy().map(ProxyReceipt.touchesOurs) == true { throw error }
      try run("--restore", jobs)
      DispatchQueue.main.async { for url in reopen { NSWorkspace.shared.open(url) } }
      throw error
    }
  }
}

extension Session {
  func requestExclusive() throws {
    guard !snapshot, !isolatedTestMode, RuntimeEnv.buildMode == .release, !isPortMode,
      !starting, !installing, plan == nil, !takeover.pending, !damaged, countryDraft.isEmpty
    else { throw Problem("请先恢复原网络、完成节点选择并使用订阅模式") }
    guard confirmPrompt("停止其他代理并接管？",
      "固定节点预检通过后，将退出 Clash Verge 和阡陌星云，停用这两个后台服务，并关闭已释放的本机代理。可能短暂直连。关闭稳定器后系统代理保持关闭，恢复旧服务需使用恢复脚本。不会退出其他 VPN。")
    else { return }
    try setEnabled(true, exclusive: true)
  }
}
