import Foundation

// No profile reads, node credentials, configuration changes or outbound requests.
struct Observation {
  var rows = [[String: String]]()
  var tun = false, automatic = 0, stale = 0, direct = 0, unclassified = 0
  var mode = "未知"
  var port = 0
  var targets = [String]()
  var manual = [Bool](repeating: false, count: 4)
  var sessions = [Int](repeating: 0, count: 4)
  var guarded: Bool { tun && mode == "规则" && manual.allSatisfy { $0 } }
  static let names = ["Guard-OpenAI", "Guard-Google", "Guard-Browser", "Guard-Other"]
  mutating func checkGroups(_ proxies: [String: Node], _ rules: [Node]) {
    targets = Self.names.map { proxies[$0]?["now"] as? String ?? "" }
    manual = Self.names.map { id in
      guard let group = proxies[id], group["type"] as? String == "Selector",
        let selected = group["now"] as? String,
        group["all"] as? [String] == [selected],
        let kind = proxies[selected]?["type"] as? String,
        ["AnyTLS", "Vless", "Vmess", "Shadowsocks", "Trojan", "Hysteria2", "Tuic"].contains(kind)
      else { return false }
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
    let socket = "/tmp/verge/verge-mihomo.sock"
    let attributes = try fm.attributesOfItem(atPath: socket)
    guard attributes[.type] as? FileAttributeType == .typeSocket,
      attributes[.ownerAccountID] as? Int == 0,
      ["configs", "connections", "proxies", "rules"].contains(path)
    else { throw Problem("本地接口不可用") }
    let task = Process()
    let stream = Pipe()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    task.environment = ["PATH": "/usr/bin:/bin"]
    task.arguments = [
      "-q", "-fsS", "--max-filesize", "8388608", "--max-time", "2", "--unix-socket", socket,
      "http://localhost/" + path,
    ]
    task.standardOutput = stream
    task.standardError = FileHandle.nullDevice
    try task.run()
    let bytes = stream.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0,
      let d = try JSONSerialization.jsonObject(with: bytes) as? Node
    else { throw Problem("读取失败") }
    return d
  }
  static func sample() throws -> Observation {
    let cfg = try read("configs")
    guard let proxies = try read("proxies")["proxies"] as? [String: Node],
      let connections = try read("connections")["connections"] as? [Node],
      let tun = (cfg["tun"] as? Node)?["enable"] as? Bool
    else { throw Problem("不可用") }
    var view = Observation()
    view.tun = tun
    view.port = cfg["mixed-port"] as? Int ?? 0
    view.checkGroups(proxies, try read("rules")["rules"] as? [Node] ?? [])
    view.mode =
      ["rule": "规则", "global": "全局", "direct": "直连"][cfg["mode"] as? String ?? ""] ?? "未知"
    for connection in connections { view.inspect(connection, proxies) }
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
    if name.contains("codex") {
      app = "Codex"
    } else if path.contains("/chatgpt.app/") || name == "chatgpt" {
      app = "ChatGPT"
    } else if path.contains("/antigravity.app/") || name.hasPrefix("antigravity") {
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
    if let last = chain.last, let i = Self.names.firstIndex(of: last) { sessions[i] += 1 }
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
