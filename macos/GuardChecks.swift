#if OFFLINE_GUARD_TESTS
import Foundation
import Darwin

// This target excludes the application entry point. All state lives in a
// temporary directory, with in-memory proxies, clocks, leases and probe data.
private final class DeferralClock: UpdateSchedulerClock {
  var now = Date(timeIntervalSince1970: 10000)
  var delays = [TimeInterval]()
  func schedule(after seconds: TimeInterval, _ block: @escaping () -> Void) -> () -> Void {
    delays.append(seconds)
    return {}
  }
}

@main struct GuardChecks {
  static func main() throws {
    precondition(isolatedTestMode && !snapshot)
    func exitPair(_ ip: String, _ country: String) throws -> ExitPair {
      let bytes = try JSONSerialization.data(withJSONObject:
        ["ip": ip, "country": country, "region": "test", "asn": "AS64496"])
      return try ExitPair(v4: Address(bytes, family: AF_INET))
    }
    let jp = try exitPair("192.0.2.1", "JP"), hk = try exitPair("192.0.2.2", "HK")
    let connect = ReplyEvidence(.connect)
    precondition(!connect.received(Data("HTTP/1.1 200 Connection".utf8)))
    precondition(!connect.received(Data(" established\r\n\r\n".utf8)))
    precondition(connect.received(Data([22,3,3,0,50])))
    let failed = ReplyEvidence(.connect)
    precondition(!failed.received(Data("HTTP/1.1 502 Bad Gateway\r\n\r\nerror".utf8)))
    precondition(!failed.received(Data("local error".utf8)))
    let socks = ReplyEvidence(.socks)
    precondition(!socks.received(Data([5,0,0,1,127,0,0,1,0,0])))
    precondition(socks.received(Data([1,2,3])))
    let mixed = ReplyEvidence(.connect)
    precondition(mixed.received(Data("HTTP/1.1 200 OK\r\n\r\npayload".utf8)))
    let bothJP = Dictionary(uniqueKeysWithValues: groups.prefix(3).map { ($0,jp) })
    let split = try ResumeSamples.collect(bothJP) { i in
      if i == 1 { throw UnreachableLine(index: i, code: 35) }
      return i == 0 ? jp : hk
    }
    precondition(split.verified == [groups[0]: jp] && split.unavailable == [1] && split.changed == [2])
    var pass = 0
    let late = try ResumeSamples.collect([groups[0]:jp]) { _ in
      pass += 1
      return pass == 1 ? jp : hk
    }
    precondition(late.changed == [0] && late.verified.isEmpty)
    let gateTest = Relay()
    gateTest.prepareOfflineLines()
    precondition(gateTest.renew(for:90,initial:true,withholding:[1,2]))
    precondition(gateTest.linePermitted(0) && !gateTest.linePermitted(1) && !gateTest.linePermitted(2))
    precondition(gateTest.isExpired(1) && gateTest.lineLeaseGeneration(2) == nil)
    print("PASS local proxy ACK excluded, mixed restart outcomes, second sample drift and per-line closed gate")
    for code: Int32 in [7, 22, 28, 35, 56] {
      let value = ProbePair.run(["a","b"], fetch: { name in
        if name == "a" { return (nil, code) }
        usleep(1_000)
        return (jp.v4, 0)
      }, succeeded: { precondition($0 == "b") }, failed: { precondition($0 == "a" && $1 == code) })
      precondition(value.address == jp.v4)
    }
    let raced = ProbePair.run(["a","b"], stagger: .milliseconds(1), fetch: { name in
      if name == "a" { usleep(40_000); return (nil, 28) }
      return (jp.v4, 0)
    }, succeeded: { precondition($0 == "b") }, failed: { _,_ in preconditionFailure() })
    precondition(raced.address == jp.v4)
    let both = ProbePair.run(["a","b"], fetch: { _ in (nil, 22) },
      succeeded: { _ in preconditionFailure() }, failed: { _,_ in })
    precondition(both.address == nil && both.lastCode == 22)
    print("PASS early failure, staggered winner, both providers unavailable")
    let now = ContinuousClock.now
    precondition(!ExitGuard.due(remaining: 80, retryAt: nil))
    precondition(ExitGuard.due(remaining: 65, retryAt: nil))
    precondition(!ExitGuard.due(remaining: 55, retryAt: now.advanced(by: .seconds(5)), now: now))
    precondition(ExitGuard.due(remaining: 48, retryAt: now, now: now))
    precondition(ExitGuard.due(remaining: 11, retryAt: now.advanced(by: .seconds(5)), now: now))
    precondition(!ExitGuard.due(remaining: 0, retryAt: now, now: now))
    print("PASS independent renewal deadlines and bounded retries")
    let row = "tcp4 0 0 127.0.0.1.7897 *.* LISTEN 0 0 131072 131072 verge-mihomo:9876 00180"
    precondition(UpstreamDiscovery.matchesVergeListener(row, port: 7897, peer: 9876))
    precondition(!UpstreamDiscovery.matchesVergeListener(row, port: 7897, peer: 9999))
    precondition(!UpstreamDiscovery.matchesVergeListener(row + "\n" + row, port: 7897, peer: 9876))
    precondition(!UpstreamDiscovery.matchesVergeListener(row.replacingOccurrences(of: "127.0.0.1", with: "*"), port: 7897, peer: 9876))
    let rootPeer = PortOwner(status:"verified_verge", name:"verge-mihomo", pid:9876, startTime:"clock-a", execPath:standardCore, listenerCount:1)
    let restarted = PortOwner(status:"verified_verge", name:"verge-mihomo", pid:9876, startTime:"clock-b", execPath:standardCore, listenerCount:1)
    precondition(PortOwner.matches(old:rootPeer, now:rootPeer) && !PortOwner.matches(old:rootPeer, now:restarted))
    precondition(!rootPeer.isTrustworthyForAutoRollback)
    print("PASS root control peer, TCP listener, restart and ambiguity checks")
    let trial = Session(observe: false)
    trial.testProxyStore = SimulatedSystemProxyStore()
    trial.testRoutesProvider = { ["en0"] }
    trial.testSkipEnvCheck = true
    trial.testAskAnswer = { _,_ in true }
    let trialDir = trial.directory
    defer { try? fm.removeItem(at: trialDir) }
    let support = trialDir.appendingPathComponent("Support")
    let configRoot = trialDir.appendingPathComponent("DotConfig")
    let vendorDir = configRoot.appendingPathComponent("clash-verge")
    try fm.createDirectory(at: vendorDir, withIntermediateDirectories: true)
    let external = vendorDir.appendingPathComponent("config.json")
    let original = try JSONSerialization.data(withJSONObject: ["proxies":[
      ["name":"日本 01", "type":"http", "server":"jp.example.invalid", "port":1234] as Node]])
    try original.write(to: external)
    precondition(Subscription.scan(in:support).isEmpty)
    let subscriptions = Subscription.scan(in:support, dotConfig:configRoot)
    precondition(subscriptions.count == 1 && subscriptions[0].vendor == "Clash Verge Rev")
    precondition(subscriptions[0].nodes.count == 1 && !subscriptions[0].isSavedVault)
    precondition((try? Data(contentsOf:external)) == original)
    let oversized = Subscription.quotaSummary(upload: .max, download: .max, total: 1, expire: 0)
    precondition(oversized.exhausted && oversized.quota.contains("100%"))
    print("PASS read-only VPN subscription discovery including dot-config, no bundled plan or quota overflow")
    let clock = DeferralClock()
    let updater = AutoUpdateCoordinator(clock: clock)
    updater.getStateDir = { trialDir }
    updater.resolveContext = { throw Problem("正在切换线路") }
    var deferred = ""
    updater.onPersistCheckStatus = { _, message, _ in deferred = message }
    for _ in 0..<4 { updater.triggerCheck(manual: false) }
    precondition(clock.delays == [30,120,600,21600] && deferred.contains("正在切换线路") && !updater.inFlight)
    print("PASS temporary update deferral preserves cause and uses bounded retry intervals")
    precondition(trial.mayRestartForUpdate)
    let jpRaw: Node = ["type":"http","server":"example.invalid","port":1234]
    let hkRaw: Node = ["type":"http","server":"hk.example.invalid","port":1235]
    trial.catalogs = [["1 · 日本 01":jpRaw,"1 · 香港 01":hkRaw],[:]]
    let trialPin = try Binding("1 · 日本 01", jpRaw)
    for i in 0..<3 { trial.profile.pins[i] = trialPin; trial.profile.expected[groups[i]] = jp }
    trial.profile.countries = Dictionary(uniqueKeysWithValues: groups.prefix(3).map { ($0, "JP") })
    let fakePlan = Plan(bypass:nil, data:Data(), names:[:], ports:[0,0,0], password:"")
    trial.sourceIDs = ["primary", "other"]
    trial.profile.sources = ["0": "primary", "1": "other"]
    trial.catalogs[0]["1 · 日本 02"] = ["type":"http","server":"spare.invalid","port":1236]
    trial.catalogs[1]["2 · 日本 03"] = ["type":"http","server":"other.invalid","port":1237]
    precondition(trial.samePlanCandidates(0).map { $0.name } == ["1 · 日本 02"])
    trial.sourceIDs[0] = "substituted"
    precondition(trial.samePlanCandidates(0).isEmpty)
    trial.sourceIDs[0] = "primary"
    trial.plan = fakePlan
    trial.live = true
    let mem = trial.engine.relay
    mem.prepareOfflineLines()
    precondition(mem.renew(for:90,initial:true))
    let identity = mem.currentListenerID
    precondition(!trial.mayRestartForUpdate && mem.flowing)
    print("PASS restart is refused while a live relay is in use")
    trial.offlineSwitchSamples = (fakePlan,hk,jp)
    trial.testProbeSingle = { _,i,_ in i == 2 ? hk : jp }
    func drainTrial() {
      let end = Date().addingTimeInterval(3)
      while (trial.hotBusy || !trial.probeContexts.isEmpty) && Date() < end {
        RunLoop.main.run(until: Date().addingTimeInterval(0.01))
      }
      precondition(!trial.hotBusy && trial.probeContexts.isEmpty)
    }
    let versions = (0..<3).map { mem.lineRouteVersion($0) }
    let leases = (0..<3).map { mem.lineLeaseGeneration($0) }
    let chooseHK = ["group":groups[2],"node":"1 · 香港 01"]
    for i in 0..<3 {
      try trial.liveChange("/api/route-lines", ["id":groups[i],"action":"update","country":"HK"])
      precondition(trial.countryDraft[i] == "HK" && trial.profile.pins[i] == trialPin && mem.linePermitted(i))
      if i != 2 { try trial.liveChange("/api/route-lines", ["id":groups[i],"action":"update","country":"JP"]) }
    }
    precondition((try? trial.handle("/api/group/quit-apps", ["id":groups[2]])) == nil)
    try trial.liveChange("/api/select",chooseHK)
    drainTrial()
    precondition(trial.profile.pins[2] == trialPin && trial.profile.expected[groups[2]] == jp)
    precondition(versions == (0..<3).map { mem.lineRouteVersion($0) })
    trial.offlineSwitchSamples = (fakePlan,hk,hk)
    trial.testAskAnswer = { _,_ in false }
    try trial.liveChange("/api/select",chooseHK)
    drainTrial()
    precondition(trial.profile.pins[2] == trialPin && leases == (0..<3).map { mem.lineLeaseGeneration($0) })
    print("PASS all three groups can edit countries, old quit endpoint removed, mismatch and cancel preserve connections")
    trial.testAskAnswer = { _,_ in true }
    try trial.liveChange("/api/select",chooseHK)
    drainTrial()
    precondition(trial.profile.pins[2]?.name == chooseHK["node"] && trial.profile.expected[groups[2]] == hk)
    precondition(trial.countryDraft[2] == nil && trial.profile.countries?[groups[2]] == "HK")
    precondition(mem.lineRouteVersion(2) == versions[2] + 1 && mem.lineLeaseGeneration(2) != leases[2])
    precondition((0...1).allSatisfy { mem.lineRouteVersion($0) == versions[$0] && mem.lineLeaseGeneration($0) == leases[$0] })
    precondition(mem.currentListenerID == identity && (0..<3).allSatisfy { mem.linePermitted($0) })
    print("PASS verified live JP to HK switch commits exactly one route and leaves two independent leases untouched")
    trial.quarantineFailedReplacements()
    precondition(trial.blockedGroups == [2] && mem.linePermitted(0) && mem.linePermitted(1) && !mem.linePermitted(2))
    precondition(trial.plan != nil && mem.currentListenerID == identity)
    precondition((try? mem.replace(line:2,with:fakePlan) { preconditionFailure() }) == nil)
    print("PASS replacement failure is scoped to its own group, no fallback to a different country")
    let heldLease = mem.lineLeaseGeneration(0)
    do {
      try mem.replace(line:0,with:fakePlan) { throw Problem("write failed") }
      preconditionFailure()
    } catch {}
    precondition(mem.lineLeaseGeneration(0) == heldLease && mem.lineRouteVersion(0) == versions[0])
    print("PASS failed persistence preserves the current route and lease")
    let dual = Session(observe:false)
    defer { try? fm.removeItem(at:dual.directory) }
    dual.profile.dual = true
    dual.catalogs = trial.catalogs
    dual.sourceIDs = ["one","two"]
    dual.profile.sources = ["0":"one","1":"two"]
    dual.profile.countries = Dictionary(uniqueKeysWithValues: groups.prefix(3).map { ($0,"JP") })
    for i in 0..<3 { dual.profile.pins[i] = trialPin; dual.profile.expected[groups[i]] = jp }
    dual.plan = fakePlan
    dual.live = true
    dual.testSkipEnvCheck = true
    dual.testAskAnswer = { _,_ in true }
    dual.testProbeSingle = { _,_,_ in jp }
    dual.offlineSwitchSamples = (fakePlan,jp,jp)
    dual.engine.relay.prepareOfflineLines()
    precondition(dual.engine.relay.renew(for:90,initial:true,withholding:[1]))
    dual.expiredGroups.insert(1)
    dual.fallbackID = UUID()
    let retained = dual.engine.relay.lineLeaseGeneration(0)
    precondition(dual.canChooseNode(1) && !dual.hotBusy && !dual.engine.relay.linePermitted(1))
    try dual.liveChange("/api/select",["group":groups[1],"node":"2 · 日本 03"])
    let cancelID = dual.hotSwitchID!.uuidString
    let cancelPath = "/api/select/cancel?group=" + groups[1] + "&token=" + cancelID
    _ = try dual.handle(cancelPath, [:])
    precondition(!dual.hotBusy && dual.profile.pins[1] == trialPin && !dual.engine.relay.linePermitted(1))
    precondition((try? dual.handle(cancelPath, [:])) == nil)
    for slot in [2,1,2,1] {
      let node = slot == 2 ? "2 · 日本 03" : "1 · 日本 01"
      try dual.liveChange("/api/select",["group":groups[1],"node":node])
      precondition(dual.fallbackID == nil && dual.manualTarget?.name == node)
      let end = Date().addingTimeInterval(3)
      while (dual.hotBusy || !dual.probeContexts.isEmpty) && Date() < end { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
      precondition(!dual.hotBusy && dual.profile.pins[1]?.name == node && dual.manualError == nil)
      precondition(dual.engine.relay.linePermitted(1) && dual.engine.relay.lineLeaseGeneration(0) == retained)
    }
    precondition(dual.expiredGroups.isEmpty && dual.engine.relay.lineRouteVersion(1) == 4)
    let third = Subscription(idOverride:"third", file:external, vendor:"Demo", title:"C", active:false,
                             nodes:["日本 04": ["type":"http","server":"three.invalid","port":1238]])
    let second = Subscription(idOverride:"two", file:external, vendor:"Demo", title:"B", active:false,
                              nodes:["日本 03":dual.catalogs[1]["2 · 日本 03"]!])
    dual.sources = [second,third]
    func quick(_ name: String, _ source: String, _ accept: Bool) throws {
      dual.testAskAnswer = { _,_ in accept }
      _ = try dual.handle("/api/channels/apply",["group":groups[1],"slot":"1","name":name,"source":source])
      let end = Date().addingTimeInterval(3)
      while (dual.hotBusy || !dual.probeContexts.isEmpty) && Date() < end { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
      precondition(!dual.hotBusy && dual.engine.relay.lineLeaseGeneration(0) == retained)
    }
    try quick("日本 03","two",true)
    precondition(dual.profile.pins[1]?.name == "2 · 日本 03" && dual.sourceIDs == ["one","two"])
    let jp2 = try exitPair("192.0.2.88","JP")
    dual.offlineSwitchSamples = (fakePlan,jp2,jp2)
    dual.testProbeSingle = { _,i,_ in i == 1 ? jp2 : jp }
    try quick("日本 04","third",false)
    precondition(dual.sourceIDs == ["one","two"] && dual.profile.pins[1]?.name == "2 · 日本 03")
    try quick("日本 04","third",true)
    precondition(dual.sourceIDs == ["one","third"] && dual.profile.pins[1]?.name == "2 · 日本 04")
    precondition(dual.profile.pins[0] == trialPin && dual.profile.pins[2] == trialPin)
    precondition((try? dual.profile.independent.validate(dual.nodes)) != nil)
    print("PASS active top-row switch, staged source cancellation, replacement and sibling preservation")
    dual.blockedGroups.insert(1)
    precondition(!dual.canChooseNode(1))
    print("PASS manual preemption, expired-line recovery and four 1/2 subscription switches with sibling lease intact")
    let session = Session(observe: false)
    let store = SimulatedSystemProxyStore()
    session.testProxyStore = store
    session.testRoutesProvider = { ["en0"] }
    session.testAutoReclaimOnHijack = true
    session.testSkipEnvCheck = true
    try fm.createDirectory(at: session.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: session.directory) }
    let pin = try Binding("1 · JP", ["type":"http","server":"example.invalid","port":1234])
    for i in 0..<3 { session.profile.pins[i] = pin; session.profile.expected[groups[i]] = jp }
    session.profile.countries = Dictionary(uniqueKeysWithValues: groups.prefix(3).map { ($0, "JP") })
    var alerts = [String]()
    session.criticalNotice = { alerts.append($0) }
    var foreign = Node()
    for key in ProxyReceipt.schemes {
      foreign[key + "Enable"] = 1
      foreign[key + "Proxy"] = "127.0.0.1"
      foreign[key + "Port"] = 7897
    }
    let proxyService = try NetworkServiceSnapshot.capture(serviceID:"mock", bsdName:"en0", dict:foreign)
    let before = PriorNetworkSnapshot.classify(services:[proxyService], routes:["en0"], vpnActive:false, vpnUncertain:false, ownerLookup:{ _ in rootPeer })
    precondition(RollbackPolicy.canRollbackInitialHandoff(snapshot:before, currentServicesMatchOwned:true, nowOwner:rootPeer, isListening:true))
    precondition(!RollbackPolicy.canRollbackInitialHandoff(snapshot:before, currentServicesMatchOwned:true, nowOwner:restarted, isListening:true))
    precondition(!RollbackPolicy.canRollbackSteadyState(snapshot:before, targetExit:[:], nowOwner:rootPeer, isListening:true))
    print("PASS manual restore requires original peer and never grants automatic fallback")
    session.observeIdleProxy(foreign)
    session.observeIdleProxy(foreign)
    precondition(alerts.count == 1 && alerts[0].contains("7897") && alerts[0].contains("浏览器"))
    session.observeIdleProxy([:])
    let diff = ExitGuard.changedGroups(samples: [groups[0]: jp, groups[2]: hk], expected: session.profile.expected,
      countries: session.profile.countries!)
    precondition(diff.count == 1 && diff[0].contains("浏览器") && diff[0].contains("香港"))
    precondition(ExitGuard.changedGroups(samples: [:], expected: session.profile.expected, countries: [:]).isEmpty)
    print("PASS idle external proxy deduplication and browser JP to HK warning")
    let services = try store.readEnabledServices().map {
      try NetworkServiceSnapshot.capture(serviceID: $0.id, bsdName: $0.bsdName, dict: $0.dict)
    }
    let prior = PriorNetworkSnapshot.classify(services: services, routes: ["en0"], vpnActive: false, vpnUncertain: false,
      ownerLookup: { _ in preconditionFailure() })
    try session.takeover.install(.none, claimedPort: nil, snapshot: prior, store: store, routesProvider: { ["en0"] },
      verifyFn: { precondition(ProxyReceipt.owns(store.dynamicProxy()!)) })
    let relay = session.engine.relay
    relay.prepareOfflineLines()
    precondition(relay.renew(for: 90, initial: true))
    session.plan = Plan(bypass:nil, data:Data(), names:[:], ports:[0,0,0], password:"")
    session.live = true
    session.testProbeSingle = { _,_,_ in jp }
    func waitForRouteProof() {
      let until = Date().addingTimeInterval(3)
      while !session.probeContexts.isEmpty && Date() < until { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
      precondition(session.probeContexts.isEmpty)
    }
    let routeID = relay.currentListenerID
    let previous = (0..<3).map { relay.lineRouteVersion($0) }
    let previousLease = relay.lineLeaseGeneration(0)
    session.applyLiveRoute(["en0","no-v6"], pathChanged:true)
    waitForRouteProof()
    precondition(relay.lineLeaseGeneration(0) != previousLease && relay.currentListenerID == routeID)
    precondition(previous == (0..<3).map { relay.lineRouteVersion($0) })
    precondition((0..<3).allSatisfy { relay.linePermitted($0) } && !session.autoReconnectPending)
    precondition(ProxyReceipt.owns(store.dynamicProxy()!) && session.takeover.pending)
    print("PASS physical path notification rechecks in place without tearing down the listener or routes")
    let liveLease = relay.lineLeaseGeneration(0)
    session.applyLiveRoute(["?"], pathChanged:true)
    session.verifyLivePerGroup()
    precondition(session.routeUnconfirmed && relay.hasPendingProof && session.probeContexts.isEmpty)
    precondition(!relay.linePermitted(0) && relay.lineLeaseGeneration(0) == liveLease)
    session.applyLiveRoute(["en0"], pathChanged:false)
    waitForRouteProof()
    precondition(!session.routeUnconfirmed && relay.currentListenerID == routeID && !relay.hasPendingProof)
    precondition(relay.lineLeaseGeneration(0) != liveLease && (0..<3).allSatisfy { relay.linePermitted($0) })
    print("PASS unknown path holds traffic until proof without blind renewal or listener restart")
    precondition(alerts.last?.contains("网络路径") == true)
    alerts.removeLast()
    session.testProbeSingle = { _, i, _ in i == 2 ? hk : jp }
    store.simulateExternalProxyChange(foreign)
    session.checkOwnership()
    precondition(alerts.count == 2 && alerts.last!.contains("7897"))
    precondition(ProxyReceipt.owns(store.dynamicProxy()!))
    precondition(relay.hasPendingProof && !relay.flowing && !relay.linePermitted(2))
    let end = Date().addingTimeInterval(3)
    while !session.probeContexts.isEmpty && Date() < end { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
    precondition(session.probeContexts.isEmpty && session.blockedGroups == [2])
    precondition(!relay.linePermitted(2) && relay.linePermitted(1) && relay.linePermitted(0))
    precondition(session.profile.expected[groups[2]] == jp && session.profile.pins[2] == pin)
    precondition(alerts.last!.contains("浏览器") && alerts.last!.contains("香港"))
    print("PASS reclaim rechecks all groups, quarantines HK browser only and retains JP pin")
    let saved = relay.lineLeaseGeneration(1)
    session.handleLiveGroupProbe(0, result: .failure(Problem("offline")), expected: jp)
    session.handleLiveGroupProbe(0, result: .failure(Problem("offline")), expected: jp)
    precondition(session.probeTimeouts[0] == 2)
    let beforeTimeout = relay.lineLeaseGeneration(0)
    for _ in 0..<4 {
      session.handleLiveGroupProbe(0, result: .failure(UnreachableLine(index: 0, code: 28)),
        expected: jp, leaseGen: relay.lineLeaseGeneration(0))
    }
    precondition(session.probeTimeouts[0] == 6 && relay.linePermitted(0) && relay.lineLeaseGeneration(0) != beforeTimeout)
    precondition(!session.blockedGroups.contains(0) && relay.lineLeaseGeneration(1) == saved)
    session.handleLiveGroupProbe(0, result: .success((jp,nil)), expected: jp)
    precondition(session.probeTimeouts[0] == 0 && relay.linePermitted(0) && relay.lineLeaseGeneration(1) == saved)
    session.handleLiveGroupProbe(0, result: .success((hk,nil)), expected: jp)
    precondition(!relay.linePermitted(0) && relay.linePermitted(1))
    session.handleLiveGroupProbe(0, result: .success((jp,nil)), expected: jp)
    precondition(relay.linePermitted(0))
    precondition(relay.renewLine(1, for: 1, expectedLeaseGen: saved))
    RunLoop.main.run(until: Date().addingTimeInterval(1.2))
    precondition(!relay.linePermitted(1) && relay.linePermitted(0) && session.expiredGroups == [1])
    precondition(!relay.renewLine(1, for: 90, expectedLeaseGen: saved))
    print("PASS six timeouts then recovery, uncertain drift hold, expiry and stale lease rejection")
    let beforeRecovery = relay.lineLeaseGeneration(0)
    let recovery = try session.handle("/api/group/recover", ["id":groups[1]])
    precondition(recovery["ok"] as? Bool == true && relay.linePermitted(1) && session.expiredGroups.isEmpty)
    precondition(relay.lineLeaseGeneration(0) == beforeRecovery && !relay.linePermitted(2))
    precondition(session.groupState(1) == .protected && session.blockedGroups == [2])
    print("PASS expired-only group can recover through the bridge without resetting healthy or blocked siblings")
    let token = UpdateCancellationToken()
    session.reclaimToken = token
    session.releaseNetwork(source: .uiButton)
    precondition(session.releaseAfterReclaim == .uiButton && token.isCancelled && relay.isSuspended)
    session.reclaimToken = nil
    session.releaseAfterReclaim = nil
    session.releaseNetwork(source: .uiButton)
    precondition(!session.takeover.pending && ProxyReceipt.available(store.dynamicProxy()!))
    print("PASS stop cancels outstanding reclaim and restores original mock settings")
    // Exercise the same asynchronous worker used by the app, pausing it
    // before the write. A user stop must win without restoring over the VPN.
    let delayed = Session(observe:false)
    let delayedStore = SimulatedSystemProxyStore()
    delayed.testProxyStore = delayedStore
    delayed.testAutoReclaimOnHijack = true
    delayed.testAskAnswer = { _, _ in true }
    try fm.createDirectory(at: delayed.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: delayed.directory) }
    try delayed.takeover.install(.none, claimedPort:nil, snapshot: prior, store:delayedStore,
      routesProvider: { ["en0"] }, verifyFn: {})
    delayed.engine.relay.prepareOfflineLines()
    precondition(delayed.engine.relay.renew(for:90, initial:true))
    delayed.live = true
    delayed.plan = Plan(bypass:nil, data:Data(), names:[:], ports:[0,0,0], password:"")
    delayed.profile.pins[2] = pin
    let gate = DispatchSemaphore(value:0)
    delayed.beforeMockReclaim = { gate.wait() }
    delayedStore.simulateExternalProxyChange(foreign)
    delayed.checkOwnership()
    precondition(delayed.reclaimingProxy && delayed.ownershipLost)
    delayed.releaseNetwork(source:.uiButton)
    gate.signal()
    let limit = Date().addingTimeInterval(3)
    while delayed.reclaimingProxy && Date() < limit { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
    precondition(!delayed.reclaimingProxy && delayed.plan == nil)
    precondition(delayedStore.dynamicProxy()?["HTTPPort"] as? Int == 7897)
    precondition(delayed.takeover.pending)
    let held = delayed.audit.snapshot().first { $0["trigger_code"] != nil }
    precondition(held?["trigger_code"] as? String == "restore_failed")
    print("PASS late async reclaim cannot overwrite a stopped session or third-party proxy")
    let audit = AuditLog(directory: session.directory, enabled: false)
    audit.record(source: .systemEvent, action: .stop, fromState: .owned, toState: .recovery,
      errorCode: .rollbackUnsafeRefused, triggerCode: .pathChange)
    let entry = audit.snapshot()[0]
    precondition(entry["trigger_code"] as? String == "path_change" && entry["error_code"] as? String == "rollback_unsafe_refused")
    print("PASS trigger and rollback reason retained without credentials")
  }
}
#endif
