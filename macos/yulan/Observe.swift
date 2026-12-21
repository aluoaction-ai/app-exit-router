import CryptoKit
import Foundation
import SystemConfiguration

// Observations are local snapshots. Mutations are separately gated in GroupGuard.
struct Observation {
  var rows = [[String: String]]()
  var tun = false, automatic = 0, stale = 0, direct = 0, unclassified = 0
  var mode = "未知"
  var port = 0
  var targets = [String]()
  var manual = [Bool](repeating: false, count: 4)
  var sessions = [Int](repeating: 0, count: 4)
  var rejected = Set<Int>()
  var ready = Set<Int>()
  var seal = ""
  var tunChoices = [Int:Bool]()
  var pathOK = false
  var guarded: Bool { tun && pathOK && mode == "规则" && manual.allSatisfy { $0 } }
  var capable: Bool { guarded && ready.count == 4 && !seal.isEmpty }
  var warning: String? {
    if !guarded { return "警告 ·  IPv4 路由、TUN、系统代理或固定规则异常" }
    if direct + stale + automatic > 0 { return "警告 · 发现直连、旧路径或自动策略" }
    if !rejected.isEmpty { return "警告 · 部分应用组正在拒绝连接" }
    return nil
  }
  static let names = ["Guard-OpenAI", "Guard-Google", "Guard-Browser", "Guard-Other"]
  mutating func checkGroups(_ proxies: [String: Node], _ rules: [Node]) {
    rejected.removeAll()
    ready.removeAll()
    targets = Self.names.map { (proxies[$0]?["all"] as? [String])?.first ?? "" }
    manual = Self.names.map { id in
      guard let group = proxies[id], group["type"] as? String == "Selector",
        let selected = group["now"] as? String,
        let list = group["all"] as? [String], let pin = list.first,
        let index = Self.names.firstIndex(of: id),
        list == [pin] || list == [pin, "REJECT"], list.contains(selected),
        let kind = proxies[pin]?["type"] as? String,
        ["AnyTLS", "Vless", "Vmess", "Shadowsocks", "Trojan", "Hysteria2", "Tuic"].contains(kind)
      else { return false }
      if list.count == 2 { ready.insert(index) }
      if selected == "REJECT" { rejected.insert(index) }
      return rules.contains {
        $0["proxy"] as? String == id
          && (id == "Guard-Other"
            ? $0["type"] as? String == "Match" : $0["type"] as? String == "ProcessPathRegex")
      }
    }
  }
  var status: String {
    "Clash · " + mode + " · 固定组 \(manual.filter{$0}.count)/4" + " · "
      + (tun ? "TUN 已启用" : "TUN 未启用")
      + " · 受关注连接 \(rows.count) 条 · 直连 \(direct) · 自动策略 \(automatic) · 旧路径 \(stale) · 待识别 \(unclassified)"
  }
  static func read(_ path: String) throws -> Node {
    guard ["configs", "connections", "proxies", "rules"].contains(path) else {
      throw Problem("接口不可用")
    }
    return try exchange(path, "GET", nil)
  }
  // Hard safety invariant: third-party VPN mutation is disabled in all normal paths.
  // Explicit legacy recovery passes a non-forgeable capability token with NO lock held across callbacks.
  struct LegacyRestoreCapability {
    fileprivate init() {}
  }
  private static let recorderLock = NSLock()
  private static var _testRequestRecorder: ((String, String) -> Void)?
  static var allowThirdPartyMutation: Bool { false }
  static var testRequestRecorder: ((String, String) -> Void)? {
    get {
      recorderLock.lock()
      defer { recorderLock.unlock() }
      return _testRequestRecorder
    }
    set {
      recorderLock.lock()
      defer { recorderLock.unlock() }
      _testRequestRecorder = newValue
    }
  }
  static func withLegacyRestoreScope<T>(_ body: (LegacyRestoreCapability) throws -> T) throws -> T {
    try body(LegacyRestoreCapability())
  }
  static func setGroup(_ i: Int, _ value: String, capability: LegacyRestoreCapability? = nil) throws {
    guard capability != nil else {
      throw Problem("已禁用对第三方 VPN 策略组的写入操作")
    }
    guard names.indices.contains(i) else { throw Problem("未知分组") }
    _ = try exchange("proxies/" + names[i], "PUT", ["name": value], capability: capability)
  }
  static func tunName(_ i: Int) -> String { "IPExit-TUN-" + String(i) }
  static func tunStates(_ proxies: [String:Node], _ rules:[Node]) -> [Int:Bool] {
    var result = [Int:Bool]()
    for i in 0..<3 {
      let key = tunName(i)
      guard let selector = proxies[key], selector["type"] as? String == "Selector",
        selector["all"] as? [String] == [names[i],"REJECT"],
        let value = selector["now"] as? String, [names[i],"REJECT"].contains(value),
        let first = rules.firstIndex(where:{ $0["proxy"] as? String == names[i] })
      else { continue }
      let original = rules.compactMap { rule -> String? in
        guard rule["proxy"] as? String == names[i],
          let type = rule["type"] as? String, ["ProcessPathRegex","ProcessName"].contains(type),
          let path = rule["payload"] as? String, !path.isEmpty else { return nil }
        return "((InType,TUN) && (" + type + "," + path + "))"
      }
      let scoped = rules.prefix(first).filter { $0["proxy"] as? String == key }
      guard !original.isEmpty, scoped.count == original.count,
        scoped.allSatisfy({ ($0["type"] as? String)?.lowercased() == "and"
          && ($0["extra"] as? Node)?["disabled"] as? Bool != true }),
        scoped.compactMap({ $0["payload"] as? String }).sorted() == original.sorted()
      else { continue }
      result[i] = value == names[i]
    }
    return result
  }
  static func setTUNGroup(_ i: Int, on: Bool, seal: String, capability: LegacyRestoreCapability? = nil) throws -> Observation {
    guard capability != nil else {
      throw Problem("已禁用修改第三方 VPN 的 TUN 分组开关，请在原客户端自行操作")
    }
    let prior = try sample()
    guard (0..<3).contains(i), prior.capable, prior.seal == seal,
      prior.tunChoices[i] != nil, prior.warning == nil else { throw Problem("未核实 TUN 分组策略") }
    if prior.tunChoices[i] != on {
      _ = try exchange("proxies/" + tunName(i), "PUT", ["name":on ? names[i] : "REJECT"], capability: capability)
    }
    let final = try sample()
    guard final.capable, final.seal == seal, final.tunChoices[i] == on else {
      throw Problem("TUN 分组变更未确认")
    }
    if !on {
      func remaining() throws -> [Node] {
        let raw = try read("connections")["connections"]
        if raw is NSNull { return [] }
        guard let rows = raw as? [Node] else { throw Problem("无法核对旧连接") }
        return rows.filter { ($0["chains"] as? [String])?.last == tunName(i) }
      }
      for row in try remaining() {
        if let id = UUID(uuidString: row["id"] as? String ?? "") { try? closeConnection(id, capability: capability) }
      }
      guard try remaining().isEmpty else { throw Problem("已拒绝本组新 TUN 连接，旧连接尚未完全断开") }
    }
    return final
  }
  static func closeConnection(_ id: UUID, capability: LegacyRestoreCapability? = nil) throws {
    guard capability != nil else {
      throw Problem("已禁用关闭第三方 VPN 的连接，稳定器只清理自身持有的连接")
    }
    _ = try exchange("connections/" + id.uuidString.lowercased(), "DELETE", nil, capability: capability)
  }
  // Resolve only the provider's transport hostname using the already selected Clash DNS (if running),
  // falling back to system IPv4 A-record resolution when Clash socket is absent (decouples independent mode).
  static func upstreamIPv4(_ host: String, allowIndependentFallback: Bool = false) throws -> String {
    guard host.range(of: "^[a-zA-Z0-9.-]{1,253}$", options: .regularExpression) != nil else {
      throw Problem("节点地址不合法")
    }
    if let answer = try? exchange("dns/query?type=A&name=" + host, "GET", nil),
      let rows = answer["Answer"] as? [Node]
    {
      for row in rows where row["type"] as? Int == 1 {
        if let ip = row["data"] as? String, publicEndpoint(ip) { return ip }
      }
      if !allowIndependentFallback {
        throw Problem("节点 DNS 只返回了虚拟或非公网地址")
      }
    } else if !allowIndependentFallback {
      throw Problem("当前 Clash 无法解析固定节点地址")
    }
    return try independentIPv4Resolve(host)
  }
  // Strict IPv4-only A-record lookup for transport node hostnames ONLY (never used for app traffic).
  static func independentIPv4Resolve(_ host: String) throws -> String {
    guard host.range(of: "^[a-zA-Z0-9.-]{1,253}$", options: .regularExpression) != nil else {
      throw Problem("节点地址不合法")
    }
    var hints = addrinfo()
    hints.ai_family = AF_INET
    hints.ai_socktype = SOCK_STREAM
    var res: UnsafeMutablePointer<addrinfo>?
    let rc = getaddrinfo(host, nil, &hints, &res)
    guard rc == 0, let head = res else {
      throw Problem("独立 IPv4 DNS 无法解析节点域名，请检查网络或改用 IPv4 节点")
    }
    defer { freeaddrinfo(head) }
    var cursor: UnsafeMutablePointer<addrinfo>? = head
    while let info = cursor {
      if info.pointee.ai_family == AF_INET, let addrPtr = info.pointee.ai_addr {
        var sin = sockaddr_in()
        memcpy(&sin, addrPtr, MemoryLayout<sockaddr_in>.size)
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
          let ip = String(cString: buf)
          if publicEndpoint(ip) { return ip }
        }
      }
      cursor = info.pointee.ai_next
    }
    throw Problem("独立 IPv4 DNS 未返回公网节点地址")
  }
  static func publicEndpoint(_ ip: String) -> Bool {
    var a = in_addr()
    guard inet_pton(AF_INET, ip, &a) == 1 else { return false }
    let u = UInt32(bigEndian: a.s_addr)
    let x = u >> 24
    let y = (u >> 16) & 255
    if x == 0 || x == 10 || x == 127 || x >= 224 || (x == 100 && (64...127).contains(y))
      || (x == 169 && y == 254) || (x == 172 && (16...31).contains(y))
      || (x == 192 && (y == 168 || y == 0)) || (x == 198 && (y == 18 || y == 19))
    {
      return false
    }
    return true
  }
  static func enableTunnel(_ enabled: Bool, addresses: [String]? = nil, capability: LegacyRestoreCapability? = nil) throws {
    guard capability != nil else {
      throw Problem("已禁用修改第三方 VPN 的 TUN 模式，请在原客户端自行操作")
    }
    var tun: Node = ["enable": enabled]
    if enabled, let addresses, !addresses.isEmpty { tun["inet6-address"] = addresses }
    _ = try exchange("configs", "PATCH", ["tun": tun], capability: capability)
  }
  private static func exchange(_ path: String, _ method: String, _ body: Node?, capability: LegacyRestoreCapability? = nil) throws -> Node {
    if RuntimeEnv.isCandidate {
      throw Problem("候选隔离模式禁止访问外部 Clash 控制接口")
    }
    if isolatedTestMode, let rec = testRequestRecorder { rec(method, path) }
    if method != "GET" && capability == nil {
      throw Problem("已拦截对第三方 VPN 的写请求（" + method + "）")
    }
    let socket = "/tmp/verge/verge-mihomo.sock"
    let attributes = try fm.attributesOfItem(atPath: socket)
    guard attributes[.type] as? FileAttributeType == .typeSocket,
      attributes[.ownerAccountID] as? Int == 0
    else { throw Problem("本地接口不可用") }
    let dns = path.hasPrefix("dns/query?")
    let task = Process()
    let stream = Pipe()
    let input: Pipe? = (dns || body != nil) ? Pipe() : nil
    defer {
      try? stream.fileHandleForReading.close()
      try? stream.fileHandleForWriting.close()
      try? input?.fileHandleForReading.close()
      try? input?.fileHandleForWriting.close()
    }
    task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    task.environment = ["PATH": "/usr/bin:/bin"]
    task.arguments = [
      "-q", "-fsS", "--max-filesize", "8388608", "--max-time", "2", "--unix-socket", socket,
      "-X", method, "-H", "Content-Type: application/json",
      dns ? "--config" : "http://localhost/" + path,
    ]
    if dns, let input {
      task.arguments! += ["-"]
      task.standardInput = input
    }
    if body != nil, let input {
      task.arguments! += ["--data-binary", "@-"]
      task.standardInput = input
    }
    task.standardOutput = stream
    task.standardError = FileHandle.nullDevice
    try task.run()
    try? stream.fileHandleForWriting.close()
    try? input?.fileHandleForReading.close()
    if dns, let input {
      try input.fileHandleForWriting.write(
        contentsOf: Data(("url = \"http://localhost/" + path + "\"\n").utf8))
      try input.fileHandleForWriting.close()
    }
    if let body, let input {
      try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: body))
      try input.fileHandleForWriting.close()
    }
    let bytes = stream.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    if method != "GET", task.terminationStatus == 0, bytes.isEmpty { return [:] }
    guard task.terminationStatus == 0,
      let d = try JSONSerialization.jsonObject(with: bytes) as? Node
    else { throw Problem("读取失败") }
    return d
  }
  // A system proxy pointing at this same loopback listener is not a second provider.
  static func compatible(_ settings: Node, port: Int) -> Bool {
    guard (1024...65535).contains(port),
      settings["ProxyAutoConfigEnable"] as? Int != 1,
      settings["ProxyAutoDiscoveryEnable"] as? Int != 1
    else { return false }
    for key in ["HTTP", "HTTPS", "SOCKS"] where settings[key + "Enable"] as? Int == 1 {
      guard let host = settings[key + "Proxy"] as? String,
        ["127.0.0.1", "localhost", "::1"].contains(host.lowercased()),
        settings[key + "Port"] as? Int == port
      else { return false }
    }
    return true
  }
  static func sample() throws -> Observation {
    if RuntimeEnv.isCandidate {
      throw Problem("候选隔离模式禁止连接外部 Clash 接口")
    }
    let cfg = try read("configs")
    guard let proxies = try read("proxies")["proxies"] as? [String: Node],
      let raw = try read("connections")["connections"],
      let tun = (cfg["tun"] as? Node)?["enable"] as? Bool
    else { throw Problem("不可用") }
    var view = Observation()
    view.tun = tun
    view.port = cfg["mixed-port"] as? Int ?? 0
    let rules = try read("rules")["rules"] as? [Node] ?? []
    view.checkGroups(proxies, rules)
    view.tunChoices = tunStates(proxies,rules)
    let spec = rules.map { r in ["type", "payload", "proxy"].map { r[$0] as? String ?? "" } }
    let data = try JSONEncoder().encode([view.targets] + spec)
    view.seal = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    if let device = (cfg["tun"] as? Node)?["device"] as? String, device.hasPrefix("utun"),
      cfg["find-process-mode"] as? String == "always",
      let settings = SCDynamicStoreCopyProxies(nil) as? Node
    {
      view.pathOK = compatible(settings, port: view.port) && systemRoutesMatch(device)
    }
    view.mode =
      ["rule": "规则", "global": "全局", "direct": "直连"][cfg["mode"] as? String ?? ""] ?? "未知"
    guard raw is NSNull || raw is [Node] else { throw Problem("连接不可用") }
    for connection in raw as? [Node] ?? [] { view.inspect(connection, proxies) }
    return view
  }
  mutating func inspect(_ conn: Node, _ proxies: [String: Node]) {
    guard let meta = conn["metadata"] as? Node, meta["type"] as? String != "Inner" else { return }
    let path = (meta["processPath"] as? String ?? "").lowercased()
    let name = (meta["process"] as? String ?? "").lowercased()
    let host = (meta["host"] as? String ?? "").lowercased()
    func domain(_ suffix: String) -> Bool { host == suffix || host.hasSuffix("." + suffix) }
    let target: String
    if ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"].contains(where: domain)
    {
      target = "OpenAI"
    } else if ["googleapis.com", "gemini.google.com", "antigravity.google"].contains(where: domain)
    {
      target = "Google 服务"
    } else {
      target = "其他"
    }
    var app = "未归属"
    if name.contains("codex") || path.contains("/codex.app/") {
      app = "Codex"
    } else if path.contains("/chatgpt.app/") || name == "chatgpt" {
      app = "ChatGPT"
    } else if path.contains("/antigravity.app/") || name.hasPrefix("antigravity")
      || name == "language_server_macos_arm"
    {
      app = "Antigravity"
    } else if name.hasPrefix("gemini") || path.contains("/gemini.app/") {
      app = "Gemini"
    } else if name == "com.apple.webkit.networking" {
      app = "共享 WebKit"
    } else if [
      "google chrome", "quark", "safari", "firefox", "microsoft edge", "brave browser", "arc",
    ].contains(where: {
      name == $0 || name.hasPrefix($0 + " helper") || path.contains("/" + $0 + ".app/")
    }) {
      app = "浏览器"
    }
    guard app != "未归属" || target != "其他" else { return }
    let chain = conn["chains"] as? [String] ?? []
    if let i = Self.names.indices.first(where: { chain.contains(Self.names[$0]) }) { sessions[i] += 1 }
    let types = chain.map { proxies[$0]?["type"] as? String ?? "Unknown" }
    let activeAuto = types.contains { ["URLTest", "Fallback", "LoadBalance"].contains($0) }
    let old = chain.indices.dropFirst().contains { i in
      guard let now = proxies[chain[i]]?["now"] as? String else { return false }
      return now != chain[i - 1]
    }
    let verdict: String
    if types.contains("Direct") {
      direct += 1
      verdict = "直连 · 需核查"
    } else if types.contains("Reject") || types.contains("RejectDrop") {
      verdict = "拒绝"
    } else if old {
      stale += 1
      verdict = "旧路径 · 与当前选择不同"
    } else if activeAuto {
      automatic += 1
      verdict = "自动策略"
    } else if !types.isEmpty && types.dropFirst().allSatisfy({ $0 == "Selector" })
      && [
        "AnyTLS", "Vless", "Vmess", "Shadowsocks", "Trojan", "Hysteria2", "Tuic", "Http", "Socks5",
      ].contains(types[0])
    {
      verdict = types.count > 1 ? "手动链 · 未核实 IP" : "单节点 · 未核实 IP"
    } else {
      unclassified += 1
      verdict = "待核实"
    }
    let protoName = meta["network"] as? String == "udp" ? "UDP" : "TCP"
    rows.append(["proc": app, "host": target + " · " + protoName, "chain": verdict])
  }
}
