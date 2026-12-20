import AppKit
import Darwin
import Foundation
import SystemConfiguration

enum PortCapability: String, Codable {
  case mixed = "mixed"
  case http = "http"
  case socks5 = "socks5"
  case authRequired = "auth_required"
  case controlAPI = "control_api"
  case selfPort = "self_port"
  case tunOnly = "tun_only"
  case plainHTTP = "plain_http"
  case unreachable = "unreachable"

  var usable: Bool {
    self == .mixed || self == .http || self == .socks5
  }

  var display: String {
    switch self {
    case .mixed: return "HTTP + SOCKS5 混合端口"
    case .http: return "HTTP 代理端口"
    case .socks5: return "SOCKS5 代理端口"
    case .authRequired: return "需要认证（暂不支持无密调用）"
    case .controlAPI: return "控制接口（已排除，禁止作为上游）"
    case .selfPort: return "稳定器自身端口（已排除，防止回环）"
    case .tunOnly: return "仅系统隧道（未提供可用本机代理端口）"
    case .plainHTTP: return "普通 HTTP 服务（非代理端口，已排除）"
    case .unreachable: return "未监听或无响应"
    }
  }

  var preferredScheme: String {
    self == .socks5 ? "socks5" : "http"
  }
}

struct PortOwner: Codable, Equatable {
  let status: String  // "verified_user" | "privileged_or_unknown" | "not_listening" | "tunnel_only"
  let name: String
  let pid: Int32

  static func matches(old: PortOwner, now: PortOwner) -> Bool {
    guard now.status != "not_listening" else { return false }
    if old.status == "verified_user" {
      // Losing visibility from verified_user -> privileged_or_unknown MUST be treated as owner change.
      return now.status == "verified_user" && now.pid == old.pid && now.name == old.name
    }
    if old.status == "privileged_or_unknown" && now.status == "verified_user" {
      return false
    }
    return old.status == now.status
  }
}

struct VerifiedProxy: Equatable {
  let port: Int
  let scheme: String  // "http" | "socks5"
  let owner: PortOwner
  let sourceLabel: String

  var curlProxyURL: String {
    (scheme == "socks5" ? "socks5h://127.0.0.1:" : "http://127.0.0.1:") + String(port)
  }
}

struct ManualPort: Codable, Equatable {
  let port: Int
  var label: String
  var scheme: String  // "auto" | "http" | "socks5"
}

struct UpstreamEntry: Codable, Equatable {
  let id: String
  let vendor: String
  let label: String
  let port: Int
  let capability: PortCapability
  let manual: Bool
  let running: Bool
  let ownerStatus: String
  let ownerName: String
  let ownerPID: Int32
  let systemProxyTarget: Bool
  let controllerExcluded: Bool
  let note: String

  var usable: Bool { capability.usable }
  var scheme: String { capability.preferredScheme }
  var owner: PortOwner { PortOwner(status: ownerStatus, name: ownerName, pid: ownerPID) }

  var dict: Node {
    [
      "id": id,
      "vendor": vendor,
      "label": label,
      "port": port,
      "capability": capability.rawValue,
      "capability_text": capability.display,
      "usable": usable,
      "scheme": scheme,
      "manual": manual,
      "running": running,
      "owner_status": ownerStatus,
      "owner_name": ownerName,
      "owner_pid": Int(ownerPID),
      "system_proxy_target": systemProxyTarget,
      "controller_excluded": controllerExcluded,
      "note": note,
    ]
  }
}

struct NetworkControllerStatus: Equatable {
  let kind: String
  let label: String
  let port: Int
  let detail: String
  let externalConflict: Bool

  var dict: Node {
    [
      "kind": kind,
      "label": label,
      "port": port,
      "detail": detail,
      "external_conflict": externalConflict,
    ]
  }
}

enum UpstreamDiscovery {
  static let reservedControlPorts: Set<Int> = [9090, 9097, 19091, 19092]

  // Only reads safe integer port keys and tun.enable boolean. Never reads URLs, proxies, or secrets.
  static func readSafeConfigPorts(_ file: URL) -> (proxyPorts: [Int], controllerPorts: Set<Int>, tunEnabled: Bool) {
    guard file.resolvingSymlinksInPath().path == file.path,
      let attrs = try? fm.attributesOfItem(atPath: file.path),
      let size = (attrs[.size] as? NSNumber)?.intValue, size <= 2_097_152,
      let text = try? String(contentsOf: file, encoding: .utf8)
    else { return ([], [], false) }
    var proxies = [Int]()
    var controllers = Set<Int>()
    var inTun = false
    var tunEnabled = false
    for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
      let line = String(rawLine)
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
      let isTopLevel = !line.hasPrefix(" ") && !line.hasPrefix("\t")
      if isTopLevel {
        inTun = trimmed.hasPrefix("tun:")
      } else if inTun && trimmed.hasPrefix("enable:") {
        let val = trimmed.dropFirst("enable:".count).trimmingCharacters(in: .whitespaces).lowercased()
        tunEnabled = (val == "true" || val == "1")
      }
      guard isTopLevel else { continue }
      for key in ["mixed-port:", "port:", "socks-port:"] {
        if trimmed.hasPrefix(key) {
          let val = trimmed.dropFirst(key.count).trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
          if let p = Int(val), (1024...65535).contains(p), !proxies.contains(p) {
            proxies.append(p)
          }
        }
      }
      if trimmed.hasPrefix("external-controller:") {
        let val = trimmed.dropFirst("external-controller:".count).trimmingCharacters(in: .whitespacesAndNewlines)
          .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if let colon = val.lastIndex(of: ":"), let p = Int(val[val.index(after: colon)...]), (1024...65535).contains(p) {
          controllers.insert(p)
        }
      }
    }
    return (proxies, controllers, tunEnabled)
  }

  private static func connectLoopback(_ port: Int, timeoutMs: Int = 350) -> Int32 {
    guard (1024...65535).contains(port) else { return -1 }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var flags = fcntl(fd, F_GETFL, 0)
    if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = UInt16(port).bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let rc = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    if rc != 0 && errno != EINPROGRESS {
      close(fd)
      return -1
    }
    if rc != 0 {
      var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
      let pr = poll(&pfd, 1, Int32(timeoutMs))
      if pr <= 0 { close(fd); return -1 }
      var soErr: Int32 = 0
      var len = socklen_t(MemoryLayout<Int32>.size)
      if getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) != 0 || soErr != 0 {
        close(fd)
        return -1
      }
    }
    flags = fcntl(fd, F_GETFL, 0)
    if flags >= 0 { _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) }
    var tv = timeval(tv_sec: 0, tv_usec: Int32(min(timeoutMs, 900) * 1000))
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    return fd
  }

  private static func exchangeLoopback(_ port: Int, request: String) -> String? {
    let fd = connectLoopback(port, timeoutMs: 350)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    let sent = request.withCString { send(fd, $0, strlen($0), 0) }
    guard sent > 0 else { return nil }
    var bytes = [UInt8](repeating: 0, count: 1024)
    let n = recv(fd, &bytes, bytes.count, 0)
    guard n > 0 else { return nil }
    return String(decoding: bytes.prefix(n), as: UTF8.self)
  }

  private static func probeSOCKS5(_ port: Int) -> (ok: Bool, authRequired: Bool) {
    let fd = connectLoopback(port, timeoutMs: 350)
    guard fd >= 0 else { return (false, false) }
    defer { close(fd) }
    let hello: [UInt8] = [0x05, 0x01, 0x00]
    guard hello.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == 3 else {
      return (false, false)
    }
    var buf = [UInt8](repeating: 0, count: 4)
    let n = recv(fd, &buf, buf.count, 0)
    guard n >= 2, buf[0] == 0x05 else { return (false, false) }
    if buf[1] == 0x00 { return (true, false) }
    if buf[1] == 0x02 { return (false, true) }
    return (false, false)
  }

  // Strictly distinguishes real HTTP proxies from Clash/Mihomo control APIs and ordinary HTTP servers.
  // Uses CONNECT example.invalid:0 (non-routable port 0) so no outbound connection is ever opened.
  private static func probeHTTPProxy(_ port: Int) -> (isProxy: Bool, authRequired: Bool, isControlAPI: Bool, isPlainHTTP: Bool) {
    if let rootReply = exchangeLoopback(
      port, request: "GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n")
    {
      let lower = rootReply.lowercased()
      if lower.contains("\"hello\":\"mihomo\"") || lower.contains("\"hello\": \"mihomo\"")
        || lower.contains("\"hello\":\"clash\"") || lower.contains("\"hello\": \"clash\"")
        || (lower.contains("application/json") && lower.contains("unauthorized"))
      {
        return (false, false, true, false)
      }
      if lower.contains("proxy-authenticate:") || lower.contains(" 407 ") {
        return (false, true, false, false)
      }
    }
    guard let connectReply = exchangeLoopback(
      port, request: "CONNECT example.invalid:0 HTTP/1.1\r\nHost: example.invalid:0\r\nConnection: close\r\n\r\n"),
      connectReply.hasPrefix("HTTP/1.")
    else { return (false, false, false, false) }
    let lower = connectReply.lowercased()
    let firstLine = connectReply.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? ""
    if firstLine.contains(" 407 ") || lower.contains("proxy-authenticate:") {
      return (false, true, false, false)
    }
    // Ordinary web servers reject CONNECT with 404/405/501 or serve an HTML page on GET /.
    if firstLine.contains(" 404 ") || firstLine.contains(" 405 ") || firstLine.contains(" 501 ") {
      return (false, false, false, true)
    }
    // Real HTTP proxies reply 400/403/502/503 (never 200 to port 0, never HTML dev-server responses).
    let statusOKForProxy = firstLine.contains(" 400 ") || firstLine.contains(" 403 ")
      || firstLine.contains(" 502 ") || firstLine.contains(" 503 ")
    if statusOKForProxy && !lower.contains("content-type: text/html") {
      return (true, false, false, false)
    }
    if firstLine.contains(" 200 ") {
      return (false, false, false, true)
    }
    return (false, false, false, false)
  }

  static func classify(
    port: Int,
    selfPorts: Set<Int> = [previewPort],
    knownControllers: Set<Int> = reservedControlPorts
  ) -> PortCapability {
    if selfPorts.contains(port) { return .selfPort }
    if knownControllers.contains(port) { return .controlAPI }
    guard listening(port) else { return .unreachable }
    let socks = probeSOCKS5(port)
    let http = probeHTTPProxy(port)
    if http.isControlAPI { return .controlAPI }
    if socks.authRequired || http.authRequired { return .authRequired }
    if socks.ok && http.isProxy { return .mixed }
    if socks.ok { return .socks5 }
    if http.isProxy { return .http }
    if http.isPlainHTTP { return .plainHTTP }
    return .unreachable
  }

  static func owner(of port: Int) -> PortOwner {
    guard listening(port) else { return PortOwner(status: "not_listening", name: "", pid: 0) }
    let raw = (try? Resident.output("/usr/sbin/lsof", ["-nP", "-Fpc", "-iTCP:\(port)", "-sTCP:LISTEN"])) ?? ""
    var pid: Int32 = 0
    var name = ""
    for line in raw.split(separator: "\n") {
      if line.hasPrefix("p"), let parsed = Int32(line.dropFirst()) { pid = parsed }
      if line.hasPrefix("c") { name = String(line.dropFirst()) }
    }
    if pid > 0 { return PortOwner(status: "verified_user", name: name, pid: pid) }
    return PortOwner(status: "privileged_or_unknown", name: "", pid: 0)
  }

  // Never infer VPN vendor strictly from a port number. Require matching verified process name.
  static func attributedVendor(owner: PortOwner) -> String? {
    guard owner.status == "verified_user", !owner.name.isEmpty else { return nil }
    let lower = owner.name.lowercased()
    if lower.contains("verge-mihomo") || lower.contains("clash-verge") { return "Clash Verge Rev" }
    if lower.contains("qianmo") || lower.contains("flclash") { return "阡陌星云 / FlClash" }
    if lower.contains("clashx") { return "ClashX" }
    if lower.contains("mihomo") { return "Mihomo" }
    if lower.contains("sing-box") { return "sing-box" }
    if lower.contains("surge") { return "Surge" }
    if lower.contains("karing") { return "Karing" }
    if lower.contains("nekoray") { return "Nekoray" }
    return owner.name
  }

  static func validateManualPort(
    _ port: Int,
    existing: [ManualPort],
    selfPorts: Set<Int>,
    knownControllers: Set<Int>
  ) throws -> PortCapability {
    guard (1024...65535).contains(port) else { throw Problem("请输入 1024–65535 之间的本机端口") }
    guard !selfPorts.contains(port) else { throw Problem("不能添加稳定器自身端口，防止代理回环") }
    guard !knownControllers.contains(port) else { throw Problem("该端口为控制接口，不能作为代理上游") }
    guard !existing.contains(where: { $0.port == port }) else { throw Problem("该端口已存在于手动列表") }
    let cap = classify(port: port, selfPorts: selfPorts, knownControllers: knownControllers)
    if cap == .controlAPI { throw Problem("检测到该端口是控制接口，已拒绝添加") }
    if cap == .selfPort { throw Problem("检测到该端口为稳定器自身端口，已拒绝添加") }
    if cap == .plainHTTP { throw Problem("检测到该端口是普通 HTTP 服务（非代理），已拒绝添加") }
    if cap == .authRequired { throw Problem("检测到该端口需要认证，暂不支持无密调用") }
    return cap
  }

  static func currentSystemProxyPorts() -> (ports: Set<Int>, hasPAC: Bool, enabled: Bool) {
    guard let s = SCDynamicStoreCopyProxies(nil) as? Node else { return ([], false, false) }
    let pac = (s["ProxyAutoConfigEnable"] as? Int == 1) || (s["ProxyAutoDiscoveryEnable"] as? Int == 1)
    var ports = Set<Int>()
    var enabled = false
    for scheme in ["HTTP", "HTTPS", "SOCKS"] where s[scheme + "Enable"] as? Int == 1 {
      enabled = true
      if let host = (s[scheme + "Proxy"] as? String)?.lowercased(),
        ["127.0.0.1", "localhost", "::1"].contains(host),
        let p = s[scheme + "Port"] as? Int, (1...65535).contains(p)
      {
        ports.insert(p)
      }
    }
    return (ports, pac, enabled)
  }

  static func runningVPNApps() -> [(vendor: String, bundleID: String, running: Bool)] {
    let known = [
      ("Clash Verge Rev", "io.github.clash-verge-rev.clash-verge-rev"),
      ("阡陌星云", "com.qianmoltd.qianmo"),
      ("FlClash", "com.follow.clash"),
      ("Mihomo Party", "party.mihomo.app"),
      ("ClashX", "com.west2online.ClashX"),
      ("ClashX Pro", "com.west2online.ClashXPro"),
      ("Shadowrocket", "com.liguangming.Shadowrocket"),
      ("Surge", "com.nssurge.surge-mac"),
      ("Karing", "com.nebula.karing"),
      ("sing-box", "io.nekohasekai.sfa"),
      ("v2rayN", "org.v2rayn.v2rayN"),
      ("Nekoray", "moe.nekoray.desktop"),
    ]
    let runningIDs = Set(NSWorkspace.shared.runningApplications.compactMap { $0.bundleIdentifier })
    var out = [(String, String, Bool)]()
    for (vendor, bid) in known {
      let running = runningIDs.contains(bid)
      let installed = running || NSWorkspace.shared.urlForApplication(withBundleIdentifier: bid) != nil
      if installed { out.append((vendor, bid, running)) }
    }
    return out
  }

  static func discover(
    manual: [ManualPort] = [],
    selfPorts: Set<Int> = [previewPort],
    root: URL = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support"),
    vpnInventory: VPNInventory? = nil,
    routes: Set<String>? = nil,
    probeLoopback: Bool = true
  ) -> [UpstreamEntry] {
    var entries = [UpstreamEntry]()
    var seenPorts = Set<Int>()
    var knownControllers = reservedControlPorts
    let sysProxy = probeLoopback ? currentSystemProxyPorts() : (ports: Set<Int>(), hasPAC: false, enabled: false)

    let vendorConfigs: [(vendor: String, folder: String, file: String, defaultPorts: [Int])] = [
      ("Clash Verge Rev", "io.github.clash-verge-rev.clash-verge-rev", "config.yaml", [7897, 7898, 7899]),
      ("阡陌星云", "com.qianmoltd.qianmo", "config.yaml", [7890]),
      ("FlClash", "com.follow.clash", "config.yaml", [7890]),
      ("Mihomo Party", "mihomo-party", "config.yaml", [7890]),
      ("ClashX", "com.west2online.ClashX", "config.yaml", [7890]),
      ("ClashX Pro", "com.west2online.ClashXPro", "config.yaml", [7890]),
    ]

    let installedApps = probeLoopback ? runningVPNApps() : []
    var vendorsWithUsablePort = Set<String>()

    // Only collect candidate ports + known controller ports; never attribute vendor solely by port number.
    var candidatePorts = Set<Int>([7890, 7897, 7898, 7899, 10808, 10809, 2080, 6152, 6153])
    var configHintVendorByPort = [Int: String]()
    for spec in vendorConfigs {
      let cfgFile = root.appendingPathComponent(spec.folder).appendingPathComponent(spec.file)
      let exists = fm.fileExists(atPath: cfgFile.path)
      let appInfo = installedApps.first { $0.vendor == spec.vendor }
      guard exists || appInfo != nil else { continue }
      let parsed = readSafeConfigPorts(cfgFile)
      knownControllers.formUnion(parsed.controllerPorts)
      for p in parsed.proxyPorts {
        candidatePorts.insert(p)
        if configHintVendorByPort[p] == nil {
          configHintVendorByPort[p] = spec.vendor
        }
      }
      if appInfo?.running == true || exists {
        candidatePorts.formUnion(spec.defaultPorts)
      }
    }

    if probeLoopback {
      for port in candidatePorts.sorted() where !seenPorts.contains(port) {
        let cap = classify(port: port, selfPorts: selfPorts, knownControllers: knownControllers)
        guard cap != .unreachable && cap != .plainHTTP else { continue }
        seenPorts.insert(port)
        let own = owner(of: port)
        let sysMatch = sysProxy.ports.contains(port)
        let verifiedVendor = attributedVendor(owner: own)
        let displayVendor: String
        let label: String
        let note: String
        if let verifiedVendor {
          displayVendor = verifiedVendor
          label = "\(verifiedVendor) · 127.0.0.1:\(port)"
          note = sysMatch ? "已核实进程归属（当前系统代理指向此端口）" : "已核实进程监听"
          if cap.usable { vendorsWithUsablePort.insert(verifiedVendor) }
        } else {
          // Do NOT claim a vendor name without verified process ownership.
          let hint = configHintVendorByPort[port].map { "配置提示可能是 \($0)，" } ?? ""
          displayVendor = "未核实归属"
          label = "本机端口 · 127.0.0.1:\(port)"
          if cap == .controlAPI {
            note = "控制接口已排除"
          } else if cap == .authRequired {
            note = "需认证，暂不支持调用"
          } else {
            note = "\(hint)特权或不可见进程，无法核实归属" + (sysMatch ? "（当前系统代理指向此端口）" : "")
          }
        }
        entries.append(
          UpstreamEntry(
            id: "port:\(port)",
            vendor: displayVendor,
            label: label,
            port: port,
            capability: cap,
            manual: false,
            running: true,
            ownerStatus: own.status,
            ownerName: own.name,
            ownerPID: own.pid,
            systemProxyTarget: sysMatch,
            controllerExcluded: cap == .controlAPI,
            note: note
          ))
      }
    }

    for item in manual {
      let cap = probeLoopback
        ? classify(port: item.port, selfPorts: selfPorts, knownControllers: knownControllers)
        : .unreachable
      let own = probeLoopback ? owner(of: item.port) : PortOwner(status: "not_listening", name: "", pid: 0)
      seenPorts.insert(item.port)
      entries.removeAll { $0.port == item.port }
      let title = item.label.trimmingCharacters(in: .whitespaces).isEmpty ? "手动端口" : item.label
      entries.append(
        UpstreamEntry(
          id: "manual:\(item.port)",
          vendor: title,
          label: "\(title) · 127.0.0.1:\(item.port)",
          port: item.port,
          capability: cap,
          manual: true,
          running: cap != .unreachable,
          ownerStatus: own.status,
          ownerName: own.name,
          ownerPID: own.pid,
          systemProxyTarget: sysProxy.ports.contains(item.port),
          controllerExcluded: cap == .controlAPI,
          note: cap == .unreachable ? "当前未监听" : (cap.usable ? (own.status == "verified_user" ? "手动添加并已核验进程" : "手动添加（无法核实进程归属）") : cap.display)
        ))
    }

    for app in installedApps where app.running && !vendorsWithUsablePort.contains(app.vendor) {
      entries.append(
        UpstreamEntry(
          id: "tun:\(app.bundleID)",
          vendor: app.vendor,
          label: "\(app.vendor) · 仅系统隧道或归属未核实",
          port: 0,
          capability: .tunOnly,
          manual: false,
          running: true,
          ownerStatus: "tunnel_only",
          ownerName: app.vendor,
          ownerPID: 0,
          systemProxyTarget: false,
          controllerExcluded: false,
          note: "未核实到该客户端拥有的可用本机代理端口"
        ))
    }

    let inv = vpnInventory ?? (probeLoopback ? try? VPNInventory.read() : nil)
    if let inv {
      for id in inv.active.sorted(by: { $0.uuidString < $1.uuidString }) {
        let title = inv.services[id] ?? "系统 VPN"
        if entries.contains(where: { $0.capability == .tunOnly && $0.vendor == title }) { continue }
        entries.append(
          UpstreamEntry(
            id: "sysvpn:\(id.uuidString)",
            vendor: title,
            label: "\(title) · 系统 VPN 隧道",
            port: 0,
            capability: .tunOnly,
            manual: false,
            running: true,
            ownerStatus: "tunnel_only",
            ownerName: title,
            ownerPID: 0,
            systemProxyTarget: false,
            controllerExcluded: false,
            note: "仅提供系统隧道，无可用本机代理端口"
          ))
      }
    }

    return entries.sorted { a, b in
      if a.usable != b.usable { return a.usable && !b.usable }
      if a.systemProxyTarget != b.systemProxyTarget { return a.systemProxyTarget && !b.systemProxyTarget }
      if a.manual != b.manual { return a.manual && !b.manual }
      return a.port < b.port
    }
  }

  static func controllerStatus(
    owned: Bool,
    localActive: Bool,
    recovery: Bool,
    clashObservation: Observation?,
    upstreams: [UpstreamEntry],
    sysProxySettings: Node? = SCDynamicStoreCopyProxies(nil) as? Node,
    vpnInventory: VPNInventory? = nil,
    routes: Set<String>? = nil
  ) -> NetworkControllerStatus {
    if recovery {
      return NetworkControllerStatus(
        kind: "recovery", label: "待恢复原网络", port: previewPort,
        detail: "上次接管记录尚未清理，请确认原网络并点击恢复", externalConflict: true)
    }
    if owned {
      return NetworkControllerStatus(
        kind: "stabilizer_owned", label: "稳定器已接管系统代理", port: previewPort,
        detail: "遵循系统代理的 TCP 经 127.0.0.1:\(previewPort) 转发", externalConflict: false)
    }
    let hasTun = clashObservation?.tun == true
    let activeSysVPN = !(vpnInventory?.active.isEmpty ?? true)
    let utunRoute = routes?.contains(where: { $0.hasPrefix("utun") }) == true
    if hasTun {
      return NetworkControllerStatus(
        kind: "clash_tun", label: "Clash TUN 接管", port: clashObservation?.port ?? 0,
        detail: localActive ? "仅本地入口 127.0.0.1:\(previewPort) 并行运行中，未改动外部 TUN" : "只读监控外部 Clash TUN，不会改动其配置或节点",
        externalConflict: true)
    }
    if activeSysVPN || utunRoute {
      return NetworkControllerStatus(
        kind: "system_vpn", label: "系统 VPN 隧道接管", port: 0,
        detail: localActive ? "仅本地入口并行运行中，未改动系统 VPN" : "检测到活跃系统隧道（不会自动断开第三方 VPN）",
        externalConflict: true)
    }
    if let s = sysProxySettings {
      let pac = (s["ProxyAutoConfigEnable"] as? Int == 1) || (s["ProxyAutoDiscoveryEnable"] as? Int == 1)
      if pac {
        return NetworkControllerStatus(
          kind: "conflict", label: "自动代理 / PAC 接管", port: 0,
          detail: "检测到系统 PAC 或自动发现代理，未覆盖", externalConflict: true)
      }
      var ports = Set<Int>()
      var anyEnabled = false
      var nonLocal = false
      for scheme in ["HTTP", "HTTPS", "SOCKS"] where s[scheme + "Enable"] as? Int == 1 {
        anyEnabled = true
        let host = (s[scheme + "Proxy"] as? String ?? "").lowercased()
        let p = s[scheme + "Port"] as? Int ?? 0
        if ["127.0.0.1", "localhost", "::1"].contains(host), p > 0 {
          ports.insert(p)
        } else {
          nonLocal = true
        }
      }
      if nonLocal || ports.count > 1 {
        return NetworkControllerStatus(
          kind: "conflict", label: "多代理或外部代理冲突", port: 0,
          detail: "系统代理存在多个入口或非本机地址，未覆盖", externalConflict: true)
      }
      if let p = ports.first {
        if p == previewPort {
          return NetworkControllerStatus(
            kind: "stabilizer_owned", label: "稳定器已接管系统代理", port: p,
            detail: "系统代理指向 127.0.0.1:\(p)", externalConflict: false)
        }
        if let hit = upstreams.first(where: { $0.port == p }), hit.ownerStatus == "verified_user" {
          let kind = hit.vendor.contains("阡陌") ? "qianmo_proxy"
            : hit.vendor == "Clash Verge Rev" ? "clash_proxy" : "other_local_proxy"
          return NetworkControllerStatus(
            kind: kind, label: "系统代理由 \(hit.vendor) 提供", port: p,
            detail: localActive ? "稳定器仅本地入口 127.0.0.1:\(previewPort) 运行中" : "当前流量由外部客户端 127.0.0.1:\(p) 处理",
            externalConflict: false)
        }
        return NetworkControllerStatus(
          kind: "other_local_proxy", label: "系统代理指向本机端口 \(p)（归属待核实）", port: p,
          detail: localActive ? "稳定器仅本地入口 127.0.0.1:\(previewPort) 运行中" : "无法从当前用户核实监听进程归属",
          externalConflict: false)
      }
      if !anyEnabled {
        if localActive {
          return NetworkControllerStatus(
            kind: "stabilizer_local", label: "仅本地入口运行中", port: previewPort,
            detail: "系统代理未更改，需在应用内显式填入 127.0.0.1:\(previewPort)", externalConflict: false)
        }
        return NetworkControllerStatus(
          kind: "direct", label: "当前未开启系统代理（直连）", port: 0,
          detail: "未检测到代理接管者", externalConflict: false)
      }
    }
    return NetworkControllerStatus(
      kind: "unknown", label: "网络控制者待核实", port: 0,
      detail: "无法确认当前系统代理与隧道状态", externalConflict: false)
  }
}
