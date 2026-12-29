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
  case indeterminate = "indeterminate"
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
    case .indeterminate: return "协议不确定（未确认是否为可用代理）"
    case .unreachable: return "未监听或无响应"
    }
  }

  var preferredScheme: String {
    self == .socks5 ? "socks5" : "http"
  }
}

enum OwnerComparison: String, Equatable {
  case verifiedSame = "verified_same"
  case verifiedChanged = "verified_changed"
  case lostVisibility = "lost_visibility"
  case gainedVisibility = "gained_visibility"
  case unknownBoth = "unknown_both"
  case notListening = "not_listening"
  case multiListenerConflict = "multi_listener_conflict"
}

struct PortOwner: Codable, Equatable {
  let status: String  // "verified_user" | "verified_verge" | "privileged_or_unknown" | "not_listening" | "tunnel_only" | "conflict"
  let name: String
  let pid: Int32
  let startTime: String
  let execPath: String
  let listenerCount: Int

  init(
    status: String,
    name: String,
    pid: Int32,
    startTime: String = "",
    execPath: String = "",
    listenerCount: Int? = nil
  ) {
    self.status = status
    self.name = name
    self.pid = pid
    self.startTime = startTime
    self.execPath = execPath
    // -1 means listener count could NOT be enumerated (NEVER fabricate 1 for privileged/unknown).
    self.listenerCount = listenerCount ?? (status == "not_listening" ? 0 : (status == "conflict" ? 2 : (status == "verified_user" ? 1 : -1)))
  }

  var isTrustworthyForAutoRollback: Bool {
    status == "verified_user" && pid > 0 && listenerCount == 1
      && !startTime.isEmpty && !execPath.isEmpty
  }

  // A privileged Clash service is eligible for restoration only with an
  // independently verified root control socket AND an exact TCP listener match.
  // It remains excluded from trusted update transport and steady-state rollback.
  var verifiedVerge: Bool {
    status == "verified_verge" && pid > 1 && listenerCount == 1 && name == "verge-mihomo"
      && !startTime.isEmpty && [standardCore, Resident.mounted + "/Clash Verge.app/Contents/MacOS/verge-mihomo"].contains(execPath)
  }

  static func compare(old: PortOwner, now: PortOwner) -> OwnerComparison {
    if now.status == "not_listening" { return .notListening }
    if now.status == "conflict" || now.listenerCount > 1 { return .multiListenerConflict }
    if old.verifiedVerge || now.verifiedVerge {
      guard old.verifiedVerge else { return .gainedVisibility }
      guard now.verifiedVerge else { return .lostVisibility }
      return old == now ? .verifiedSame : .verifiedChanged
    }
    if old.status == "verified_user" {
      guard now.status == "verified_user" else { return .lostVisibility }
      // Missing startTime or execPath is visibility loss, never silently skipped.
      if (!old.startTime.isEmpty && now.startTime.isEmpty) || (!old.execPath.isEmpty && now.execPath.isEmpty) {
        return .lostVisibility
      }
      if (old.startTime.isEmpty && !now.startTime.isEmpty) || (old.execPath.isEmpty && !now.execPath.isEmpty) {
        return .lostVisibility
      }
      if old.startTime.isEmpty || old.execPath.isEmpty {
        return (now.pid == old.pid && now.name == old.name) ? .unknownBoth : .verifiedChanged
      }
      let sameCore = (now.pid == old.pid && now.name == old.name)
      let sameStart = (old.startTime == now.startTime)
      let samePath = (old.execPath == now.execPath)
      return (sameCore && sameStart && samePath) ? .verifiedSame : .verifiedChanged
    }
    if now.status == "verified_user" { return .gainedVisibility }
    // Two unreadable/unknown owners can NEVER prove they are the same process.
    return .unknownBoth
  }

  static func matches(old: PortOwner, now: PortOwner) -> Bool {
    compare(old: old, now: now) == .verifiedSame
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
    if RuntimeEnv.isCandidate && !isolatedTestMode {
      let candRoot = RuntimeEnv.dataDirectoryURL.resolvingSymlinksInPath().path
      let resolvedFile = file.resolvingSymlinksInPath().path
      if !resolvedFile.hasPrefix(candRoot + "/") {
        return ([], [], false)
      }
    }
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
    var noSigPipe: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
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

  private static func exchangeLoopback(_ port: Int, request: String, stopAfterHeaders: Bool = true, maxBytes: Int = 4096) -> String? {
    let fd = connectLoopback(port, timeoutMs: 400)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    let sent = request.withCString { ptr -> Int in
      let total = strlen(ptr)
      var offset = 0
      while offset < total {
        let n = send(fd, ptr.advanced(by: offset), total - offset, 0)
        if n <= 0 { return -1 }
        offset += n
      }
      return offset
    }
    guard sent > 0 else { return nil }
    var collected = Data()
    var chunk = [UInt8](repeating: 0, count: 1024)
    let terminator = Data([13, 10, 13, 10])
    while collected.count < maxBytes {
      let n = recv(fd, &chunk, min(chunk.count, maxBytes - collected.count), 0)
      if n <= 0 { break }
      collected.append(contentsOf: chunk.prefix(n))
      if stopAfterHeaders && collected.range(of: terminator) != nil {
        // Read briefly for small JSON bodies (e.g. {"hello":"mihomo"}) if content-length is tiny
        let head = String(decoding: collected, as: UTF8.self).lowercased()
        if head.contains("content-type: application/json") && collected.range(of: Data("}".utf8)) == nil {
          continue
        }
        break
      }
    }
    guard !collected.isEmpty else { return nil }
    return String(decoding: collected, as: UTF8.self)
  }

  private static func probeSOCKS5(_ port: Int) -> (ok: Bool, authRequired: Bool, rejected: Bool) {
    let fd = connectLoopback(port, timeoutMs: 400)
    guard fd >= 0 else { return (false, false, false) }
    defer { close(fd) }
    let hello: [UInt8] = [0x05, 0x01, 0x00]
    guard hello.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == 3 else {
      return (false, false, false)
    }
    // Loop to handle fragmented 1+1 byte SOCKS5 greeting responses.
    var buf = [UInt8]()
    var tmp = [UInt8](repeating: 0, count: 4)
    while buf.count < 2 {
      let n = recv(fd, &tmp, min(tmp.count, 2 - buf.count), 0)
      if n <= 0 { break }
      buf.append(contentsOf: tmp.prefix(n))
    }
    guard buf.count >= 2, buf[0] == 0x05 else { return (false, false, false) }
    if buf[1] == 0x00 { return (true, false, false) }
    if buf[1] == 0x02 { return (false, true, false) }
    if buf[1] == 0xFF { return (false, false, true) }
    return (false, false, true)
  }

  private static func httpStatusCode(_ reply: String) -> Int? {
    guard let firstLine = reply.split(separator: "\r\n", maxSplits: 1).first else { return nil }
    let line = String(firstLine)
    guard line.range(of: #"^HTTP/1\.[01] [0-9]{3}\b"#, options: .regularExpression) != nil else { return nil }
    let parts = line.split(separator: " ")
    guard parts.count >= 2 else { return nil }
    return Int(parts[1])
  }

  private static func looksLikeWebServer(_ reply: String) -> Bool {
    let lower = reply.lowercased()
    if lower.contains("content-type: text/html") || lower.contains("<html") || lower.contains("<!doctype") {
      return true
    }
    let banners = ["server: nginx", "server: apache", "server: werkzeug", "server: uvicorn",
                   "server: simplehttp", "server: basehttp", "server: gunicorn", "x-powered-by: express"]
    return banners.contains { lower.contains($0) }
  }

  // Strictly distinguishes real HTTP proxies from Clash/Mihomo control APIs and ordinary HTTP servers.
  // Uses GET / + CONNECT example.invalid:0 + mandatory absolute-URI GET example.invalid:0 (no outbound traffic).
  private static func probeHTTPProxy(_ port: Int) -> (isProxy: Bool, authRequired: Bool, isControlAPI: Bool, isPlainHTTP: Bool, indeterminate: Bool) {
    var sawHTMLOrWebBanner = false
    var rootLooksWeb = false
    if let rootReply = exchangeLoopback(
      port, request: "GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n")
    {
      let lower = rootReply.lowercased()
      if lower.contains("\"hello\":\"mihomo\"") || lower.contains("\"hello\": \"mihomo\"")
        || lower.contains("\"hello\":\"clash\"") || lower.contains("\"hello\": \"clash\"")
        || (lower.contains("application/json") && lower.contains("unauthorized"))
      {
        return (false, false, true, false, false)
      }
      let rootCode = httpStatusCode(rootReply)
      if rootCode == 407 || lower.contains("proxy-authenticate:") {
        return (false, true, false, false, false)
      }
      if looksLikeWebServer(rootReply) {
        sawHTMLOrWebBanner = true
      }
      if let rc = rootCode, [200, 301, 302, 304, 404].contains(rc) {
        rootLooksWeb = true
      }
    }
    guard let connectReply = exchangeLoopback(
      port, request: "CONNECT example.invalid:0 HTTP/1.1\r\nHost: example.invalid:0\r\nConnection: close\r\n\r\n"),
      let code = httpStatusCode(connectReply)
    else { return (false, false, false, false, false) }
    let lower = connectReply.lowercased()
    if code == 407 || lower.contains("proxy-authenticate:") {
      return (false, true, false, false, false)
    }
    if [200, 404, 405, 501].contains(code) {
      return (false, false, false, true, false)
    }
    if looksLikeWebServer(connectReply) || sawHTMLOrWebBanner || rootLooksWeb {
      return (false, false, false, true, false)
    }
    guard [400, 403, 502, 503].contains(code) else {
      return (false, false, false, false, true)
    }
    // Mandatory cross-check with absolute-URI proxy request to non-routable target (port 0).
    // Missing/inconclusive response becomes .indeterminate rather than guessing .http proxy.
    guard let absReply = exchangeLoopback(
      port, request: "GET http://example.invalid:0/ HTTP/1.1\r\nHost: example.invalid:0\r\nConnection: close\r\n\r\n"),
      let absCode = httpStatusCode(absReply)
    else {
      return (false, false, false, false, true)
    }
    let absLower = absReply.lowercased()
    if absCode == 407 || absLower.contains("proxy-authenticate:") {
      return (false, true, false, false, false)
    }
    if [200, 404, 405, 501].contains(absCode) || looksLikeWebServer(absReply) {
      return (false, false, false, true, false)
    }
    if [400, 403, 502, 503].contains(absCode) {
      // P2-05: Require POSITIVE proxy evidence on 400/403/502/503 responses.
      // Generic plain-text/JSON web/REST error servers without proxy indicators become .indeterminate.
      let proxyKeywords = [
        "proxy-agent:", "proxy-connection:", "proxy-authenticate:", "proxy-support:",
        "via:", "x-squid-error:", "squid/", "tinyproxy", "privoxy", "mihomo", "clash",
        "sing-box", "bad gateway", "proxy error", "cannot connect", "connection refused",
        "unsupported protocol", "invalid proxy", "tunnel",
      ]
      let hasProxyEvidence = proxyKeywords.contains { lower.contains($0) || absLower.contains($0) }
      if !hasProxyEvidence {
        return (false, false, false, false, true)
      }
      return (true, false, false, false, false)
    }
    return (false, false, false, false, true)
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
    if http.indeterminate || socks.rejected { return .indeterminate }
    return .unreachable
  }

  static func dynamicExcludedControllers(
    root: URL? = nil,
    extraPorts: Set<Int> = []
  ) -> Set<Int> {
    var controllers = reservedControlPorts.union(extraPorts)
    if root == nil && (RuntimeEnv.isCandidate || !RuntimeEnv.allowProductionSources) {
      return controllers
    }
    let effectiveRoot = root ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
    let folders = [
      ("io.github.clash-verge-rev.clash-verge-rev", "config.yaml"),
      ("io.github.clash-verge-rev.clash-verge-rev", "verge.yaml"),
      ("com.qianmoltd.qianmo", "config.yaml"),
      ("com.follow.clash", "config.yaml"),
      ("mihomo-party", "config.yaml"),
      ("com.west2online.ClashX", "config.yaml"),
      ("com.west2online.ClashXPro", "config.yaml"),
    ]
    for (folder, file) in folders {
      let cfg = effectiveRoot.appendingPathComponent(folder).appendingPathComponent(file)
      if fm.fileExists(atPath: cfg.path) {
        controllers.formUnion(readSafeConfigPorts(cfg).controllerPorts)
      }
    }
    return controllers
  }

  static func matchesVergeListener(_ table: String, port: Int, peer: Int32) -> Bool {
    guard peer > 1, (1024...65535).contains(port) else { return false }
    var found = false
    for row in table.split(whereSeparator: \.isNewline) {
      let cols = row.split(whereSeparator: \.isWhitespace)
      guard cols.count >= 6, cols[0].hasPrefix("tcp"), cols[5] == "LISTEN",
        cols[3].hasSuffix(".\(port)") else { continue }
      guard !found, cols[0] == "tcp4", cols[3] == "127.0.0.1.\(port)",
        cols.count > 10, cols[10] == "verge-mihomo:\(peer)" else { return false }
      found = true
    }
    return found
  }

  private static func privilegedVerge(port: Int) -> PortOwner? {
    guard !RuntimeEnv.isCandidate, !isolatedTestMode, !snapshot else { return nil }
    let peer = routerControlPID()
    guard peer > 1,
      let table = try? Resident.output("/usr/sbin/netstat", ["-anv", "-p", "tcp"]),
      matchesVergeListener(table, port: port, peer: peer),
      let start = try? Resident.output("/bin/ps", ["-p", String(peer), "-o", "lstart="]),
      let path = try? Resident.output("/bin/ps", ["-p", String(peer), "-o", "comm="]),
      routerControlPID() == peer else { return nil }
    let owner = PortOwner(status: "verified_verge", name: "verge-mihomo", pid: peer,
      startTime: start.trimmingCharacters(in: .whitespacesAndNewlines),
      execPath: path.trimmingCharacters(in: .whitespacesAndNewlines), listenerCount: 1)
    return owner.verifiedVerge ? owner : nil
  }

  static func owner(of port: Int) -> PortOwner {
    guard listening(port) else { return PortOwner(status: "not_listening", name: "", pid: 0) }
    let raw = (try? Resident.output("/usr/sbin/lsof", ["-nP", "-Fpcn", "-iTCP:\(port)", "-sTCP:LISTEN"])) ?? ""
    var records = [(pid: Int32, name: String)]()
    var curPID: Int32 = 0
    var curName = ""
    for line in raw.split(separator: "\n") {
      if line.hasPrefix("p"), let parsed = Int32(line.dropFirst()) {
        if curPID > 0 { records.append((curPID, curName)) }
        curPID = parsed
        curName = ""
      } else if line.hasPrefix("c") {
        curName = String(line.dropFirst())
      }
    }
    if curPID > 0 { records.append((curPID, curName)) }
    let uniquePIDs = Set(records.map(\.pid))
    if uniquePIDs.count > 1 {
      return PortOwner(status: "conflict", name: "multiple", pid: 0, listenerCount: uniquePIDs.count)
    }
    if let only = records.first, only.pid > 0 {
      let start = ((try? Resident.output("/bin/ps", ["-p", String(only.pid), "-o", "lstart="])) ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
      let exec = ((try? Resident.output("/bin/ps", ["-p", String(only.pid), "-o", "comm="])) ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
      return PortOwner(
        status: "verified_user",
        name: only.name,
        pid: only.pid,
        startTime: start,
        execPath: exec,
        listenerCount: 1)
    }
    if let verified = privilegedVerge(port: port) { return verified }
    // Unenumerated (e.g. root) listener count MUST be -1 (unknown), never fabricated as 1.
    return PortOwner(status: "privileged_or_unknown", name: "", pid: 0, startTime: "", execPath: "", listenerCount: -1)
  }

  // Never infer VPN vendor strictly from a port number. Require matching verified process name.
  static func attributedVendor(owner: PortOwner) -> String? {
    if owner.verifiedVerge { return "Clash Verge Rev" }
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
    if cap == .indeterminate { throw Problem("该端口协议不确定，未能证实为可用代理，已拒绝添加") }
    if cap == .authRequired { throw Problem("检测到该端口需要认证，暂不支持无密调用") }
    let own = owner(of: port)
    if own.status == "conflict" { throw Problem("检测到该端口存在多个监听进程冲突，已拒绝添加") }
    return cap
  }

  static func currentSystemProxyPorts(
    store: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore
  ) -> (ports: Set<Int>, hasPAC: Bool, enabled: Bool) {
    guard let s = store.dynamicProxy() else { return ([], false, false) }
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
    if RuntimeEnv.isCandidate { return [] }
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
    root: URL? = nil,
    vpnInventory: VPNInventory? = nil,
    routes: Set<String>? = nil,
    probeLoopback: Bool = true
  ) -> [UpstreamEntry] {
    var entries = [UpstreamEntry]()
    var seenPorts = Set<Int>()
    var knownControllers = reservedControlPorts
    let allowThirdPartyScan = !(RuntimeEnv.isCandidate && root == nil)
    let effectiveRoot = root ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
    let sysProxy = probeLoopback ? currentSystemProxyPorts() : (ports: Set<Int>(), hasPAC: false, enabled: false)

    let vendorConfigs: [(vendor: String, folder: String, file: String, defaultPorts: [Int])] = [
      ("Clash Verge Rev", "io.github.clash-verge-rev.clash-verge-rev", "config.yaml", [7897, 7898, 7899]),
      ("阡陌星云", "com.qianmoltd.qianmo", "config.yaml", [7890]),
      ("FlClash", "com.follow.clash", "config.yaml", [7890]),
      ("Mihomo Party", "mihomo-party", "config.yaml", [7890]),
      ("ClashX", "com.west2online.ClashX", "config.yaml", [7890]),
      ("ClashX Pro", "com.west2online.ClashXPro", "config.yaml", [7890]),
    ]

    let installedApps = (probeLoopback && allowThirdPartyScan) ? runningVPNApps() : []
    var vendorsWithUsablePort = Set<String>()

    // B01: In candidate mode, NEVER scan third-party configs or probe well-known production proxy ports.
    var candidatePorts = allowThirdPartyScan
      ? Set<Int>([7890, 7897, 7898, 7899, 10808, 10809, 2080, 6152, 6153])
      : Set<Int>()
    var configHintVendorByPort = [Int: String]()
    if allowThirdPartyScan {
      for spec in vendorConfigs {
        let cfgFile = effectiveRoot.appendingPathComponent(spec.folder).appendingPathComponent(spec.file)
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

    let inv = vpnInventory ?? ((probeLoopback && allowThirdPartyScan) ? try? VPNInventory.read() : nil)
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
    sysProxySettings: Node? = RuntimeEnv.defaultSystemProxyStore.dynamicProxy(),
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
    let activeSysVPN = !(vpnInventory?.blocking(routes ?? []).isEmpty ?? true)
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
        if let hit = upstreams.first(where: { $0.port == p }), ["verified_user", "verified_verge"].contains(hit.ownerStatus) {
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
