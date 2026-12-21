import AppKit
import Foundation

// Thread-safe cooperative + hard-kill cancellation token for in-flight update/online curl transfers.
final class UpdateCancellationToken: @unchecked Sendable {
  private let lock = NSLock()
  private var _cancelled = false
  private var _reason: String?
  private weak var activeProcess: Process?
  private var _lastAttachedPID: pid_t = 0

  var lastAttachedPID: pid_t {
    lock.lock()
    defer { lock.unlock() }
    return _lastAttachedPID
  }

  var isCancelled: Bool {
    lock.lock()
    defer { lock.unlock() }
    return _cancelled
  }

  var reason: String? {
    lock.lock()
    defer { lock.unlock() }
    return _reason
  }

  func attach(_ process: Process) {
    lock.lock()
    let already = _cancelled
    _lastAttachedPID = process.processIdentifier
    if !already { activeProcess = process }
    lock.unlock()
    if already { killProcess(process) }
  }

  func detach(_ process: Process) {
    lock.lock()
    if activeProcess === process { activeProcess = nil }
    lock.unlock()
  }

  func cancel(_ why: String = "更新所用受保护线路已变化或阻断，已中止传输") {
    lock.lock()
    if _cancelled { lock.unlock(); return }
    _cancelled = true
    _reason = why
    let proc = activeProcess
    activeProcess = nil
    lock.unlock()
    if let proc { killProcess(proc) }
  }

  private func killProcess(_ p: Process) {
    guard p.isRunning else { return }
    p.terminate()
    let pid = p.processIdentifier
    DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .milliseconds(250)) {
      if pid > 1 && p.isRunning { kill(pid, SIGKILL) }
    }
  }
}

// Immutable snapshot locking an entire update or online-subscription operation
// to ONE verified route/proxy, internal+external owner, route version, node identity, and baseline revision.
// Never falls back direct, never disables TLS, never switches VPN or group mid-flight.
struct UpdateTransportContext: Equatable {
  let txID: String
  let operatingMode: String       // "subscription" | "port" | "idle_external"
  let sessionEpoch: UUID
  let lineIndex: Int?             // 2 for Browser when stabilizer is active
  let groupGeneration: UInt64
  let lineRouteVersion: UInt64
  let proxy: VerifiedProxy
  let internalAuthPassword: String? // Passed via curl stdin --config - ONLY (never argv/logs)
  let externalUpstreamPort: Int?
  let externalUpstreamOwner: PortOwner?
  let nodeIdentity: String?
  let baselineRevision: Int
  let targetVersion: String?
}

enum Online {
  static func validate(_ raw: String) throws -> URL {
    guard raw.utf8.count <= 4096, raw.utf8.allSatisfy({ $0 > 32 && $0 < 127 }),
      !raw.contains("\\"), !raw.contains("\""), let parts = URLComponents(string: raw),
      parts.scheme == "https", let host = parts.host, host.contains("."), !host.hasSuffix(".local"),
      host.range(of: "^[A-Za-z0-9.-]+[A-Za-z]$", options: .regularExpression) != nil,
      parts.user == nil, parts.password == nil, parts.fragment == nil,
      parts.port == nil || parts.port == 443,
      let url = parts.url
    else { throw Problem("只接受合法的 HTTPS 域名链接") }
    return url
  }

  static func prompt() throws -> URL? {
    let dialog = NSAlert()
    dialog.messageText = "导入 HTTPS 订阅"
    dialog.informativeText = "仅通过已核实的本机代理入口读取，禁止重定向与直连回退。链接仅保留到退出，刷新需手动操作。请确认来源可信。"
    let secret = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 420, height: 26))
    secret.placeholderString = "HTTPS 订阅地址"
    dialog.accessoryView = secret
    dialog.addButton(withTitle: "取消")
    dialog.addButton(withTitle: "读取")
    guard dialog.runModal() == .alertSecondButtonReturn else { return nil }
    return try validate(secret.stringValue)
  }

  static func resolveProxy(
    preferredPort: Int? = nil,
    strictPreferred: Bool = false,
    selfPorts: Set<Int> = [previewPort],
    excludedControllers: Set<Int>? = nil,
    internalBrowserPort: Int? = nil,
    internalOwner: PortOwner? = nil,
    systemProxyStore: ProxySystemStore = RuntimeEnv.defaultSystemProxyStore
  ) throws -> VerifiedProxy {
    let controllers = excludedControllers ?? UpstreamDiscovery.dynamicExcludedControllers()
    if let p = internalBrowserPort {
      guard listening(p) else { throw Problem("受保护浏览器内部通道未就绪，已取消（不会改选其他线路或直连）") }
      let owner = internalOwner ?? UpstreamDiscovery.owner(of: p)
      return VerifiedProxy(port: p, scheme: "http", owner: owner, sourceLabel: "浏览器保护线路（内部通道）")
    }
    if let p = preferredPort {
      guard (1024...65535).contains(p), !selfPorts.contains(p), !controllers.contains(p) else {
        throw Problem("所选上游端口 :\(p) 非法或与自身/控制端口冲突，已拒绝改选其他代理或直连")
      }
      let cap = UpstreamDiscovery.classify(port: p, selfPorts: selfPorts, knownControllers: controllers)
      guard cap.usable else { throw Problem("所选上游端口 :\(p) 不可用（\(cap.display)），未改用其他 VPN") }
      let owner = UpstreamDiscovery.owner(of: p)
      let name = UpstreamDiscovery.attributedVendor(owner: owner) ?? "本机端口（归属待核实）"
      return VerifiedProxy(port: p, scheme: cap.preferredScheme, owner: owner, sourceLabel: "\(name) :\(p)")
    }
    if strictPreferred {
      throw Problem("上游端口模式未指定有效本机代理端口，已拒绝改选其他系统代理")
    }
    let sys = UpstreamDiscovery.currentSystemProxyPorts(store: systemProxyStore)
    guard !sys.hasPAC else {
      throw Problem("检测到系统 PAC/自动代理，请先在「上游端口模式」选择明确端口（不会静默改选）")
    }
    if sys.ports.count > 1 {
      throw Problem("检测到多个冲突的系统代理端口，请先在「上游端口模式」明确选择入口")
    }
    if let p = sys.ports.first {
      guard !selfPorts.contains(p), !controllers.contains(p) else {
        throw Problem("当前系统代理 :\(p) 指向稳定器自身或控制端口，已拒绝使用")
      }
      let cap = UpstreamDiscovery.classify(port: p, selfPorts: selfPorts, knownControllers: controllers)
      guard cap.usable else { throw Problem("当前系统代理 :\(p) 不兼容（\(cap.display)），已取消下载") }
      let owner = UpstreamDiscovery.owner(of: p)
      let name = UpstreamDiscovery.attributedVendor(owner: owner) ?? "系统代理（归属待核实）"
      return VerifiedProxy(port: p, scheme: cap.preferredScheme, owner: owner, sourceLabel: "\(name) :\(p)")
    }
    throw Problem("未确认可用的本机代理入口，请先开启代理或在「上游端口模式」选定端口（不会回退直连）")
  }

  // High-security operations (updates/online fetch) accept ONLY .verifiedSame (P0-04).
  static func verifyProxyUnchanged(_ proxy: VerifiedProxy, ownerLookup: (Int) -> PortOwner = UpstreamDiscovery.owner(of:)) throws {
    guard listening(proxy.port) else {
      throw Problem("代理端口 :\(proxy.port) 已断开，已中止操作（未改用其他 VPN 或直连）")
    }
    let now = ownerLookup(proxy.port)
    let cmp = PortOwner.compare(old: proxy.owner, now: now)
    switch cmp {
    case .verifiedSame:
      return
    case .unknownBoth, .lostVisibility:
      throw Problem("代理端口 :\(proxy.port) 监听进程身份不可核实，已中止高安全操作（未回退直连）")
    case .multiListenerConflict:
      throw Problem("代理端口 :\(proxy.port) 出现多监听进程冲突，已中止操作")
    default:
      throw Problem("代理端口 :\(proxy.port) 监听进程已更换，已中止操作")
    }
  }

  static func isAllowedOfficialHost(_ host: String) -> Bool {
    ["api.github.com", "github.com", "release-assets.githubusercontent.com"].contains(host)
  }

  // Shared cancellable curl runner with active 250ms background owner monitoring (P0-05).
  // Used by both Online.fetch() and isolated streaming-cancellation tests so zero test-only shortcuts exist.
  static func executeCancellableCurl(
    urlString: String,
    proxy: VerifiedProxy,
    proto: String = "=https",
    limit: Int,
    maxTimeSec: Int,
    internalAuthPassword: String? = nil,
    writeOut: String,
    cancelToken: UpdateCancellationToken? = nil,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    externalOwnerCheck: (() -> String?)? = nil,
    onChunkReceived: ((Int) -> Void)? = nil
  ) throws -> (bytes: Data, exitCode: Int32) {
    if cancelToken?.isCancelled == true {
      throw Problem(cancelToken?.reason ?? "传输已中止")
    }
    let p = Process()
    let input = Pipe()
    let output = Pipe()
    defer {
      try? input.fileHandleForReading.close()
      try? input.fileHandleForWriting.close()
      try? output.fileHandleForReading.close()
      try? output.fileHandleForWriting.close()
    }
    p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    p.environment = ["PATH": "/usr/bin:/bin"]
    p.arguments = [
      "-q", "-N", "-4", "-fsS", "--proto", proto, "--globoff", "--max-time", String(maxTimeSec),
      "--max-filesize", String(limit), "--noproxy", "", "--proxy", proxy.curlProxyURL,
      "--config", "-", "--write-out", writeOut,
    ]
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    try p.run()
    try? input.fileHandleForReading.close()
    try? output.fileHandleForWriting.close()
    cancelToken?.attach(p)
    // Continuous background owner watch during blocked curl read() calls.
    let monitorQueue = DispatchQueue(label: "router.online.watch")
    let monitor = DispatchSource.makeTimerSource(queue: monitorQueue)
    monitor.schedule(deadline: .now() + .milliseconds(200), repeating: .milliseconds(250))
    monitor.setEventHandler { [weak p] in
      guard let proc = p, proc.isRunning else { return }
      if cancelToken?.isCancelled == true {
        proc.terminate()
        return
      }
      do {
        try verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
        if let errMsg = externalOwnerCheck?() {
          cancelToken?.cancel(errMsg)
          if proc.isRunning { proc.terminate() }
        }
      } catch {
        let msg = (error as? Problem)?.errorDescription ?? "传输期间代理身份变化，已中止"
        cancelToken?.cancel(msg)
        if proc.isRunning { proc.terminate() }
      }
    }
    monitor.resume()
    defer {
      monitor.cancel()
      cancelToken?.detach(p)
      if p.isRunning { p.terminate() }
    }
    var cfgLines = "url = \"\(urlString)\"\n"
    if let pw = internalAuthPassword, !pw.isEmpty, !pw.contains("\n"), !pw.contains("\"") {
      cfgLines += "proxy-user = \"router:\(pw)\"\n"
    }
    try input.fileHandleForWriting.write(contentsOf: Data(cfgLines.utf8))
    try input.fileHandleForWriting.close()
    var bytes = Data()
    let rfd = output.fileHandleForReading.fileDescriptor
    var buf = [UInt8](repeating: 0, count: 65536)
    while true {
      if cancelToken?.isCancelled == true {
        throw Problem(cancelToken?.reason ?? "传输已中止")
      }
      let n = read(rfd, &buf, buf.count)
      if n <= 0 {
        if n < 0 && errno == EINTR { continue }
        break
      }
      if cancelToken?.isCancelled == true {
        throw Problem(cancelToken?.reason ?? "传输已中止")
      }
      guard bytes.count + n <= limit + 512 else { throw Problem("响应超出限制") }
      bytes.append(contentsOf: buf.prefix(n))
      onChunkReceived?(bytes.count)
    }
    p.waitUntilExit()
    if cancelToken?.isCancelled == true {
      throw Problem(cancelToken?.reason ?? "传输已中止")
    }
    return (bytes, p.terminationStatus)
  }

  static func fetch(
    _ url: URL,
    asset: Bool = false,
    proxy pinnedProxy: VerifiedProxy? = nil,
    internalAuthPassword: String? = nil,
    allowOfficialHostsOnly: Bool = false,
    redirectsRemaining: Int = 1,
    preflightCheck: (() throws -> Void)? = nil,
    cancelToken: UpdateCancellationToken? = nil,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    externalOwnerCheck: (() -> String?)? = nil
  ) throws -> Data {
    let checked = try validate(url.absoluteString)
    if allowOfficialHostsOnly {
      guard isAllowedOfficialHost(checked.host ?? "") else {
        throw Problem("非官方更新域名，已拒绝")
      }
    }
    if cancelToken?.isCancelled == true {
      throw Problem(cancelToken?.reason ?? "传输已中止")
    }
    let proxy = try pinnedProxy ?? resolveProxy()
    try preflightCheck?()
    try verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
    let limit = asset ? 32 * 1024 * 1024 : 8 * 1024 * 1024
    let (bytes, termCode) = try executeCancellableCurl(
      urlString: checked.absoluteString,
      proxy: proxy,
      proto: "=https",
      limit: limit,
      maxTimeSec: asset ? 90 : 25,
      internalAuthPassword: internalAuthPassword,
      writeOut: asset ? "\n%{redirect_url}\n%{http_code}" : "%{http_code}",
      cancelToken: cancelToken,
      ownerLookup: ownerLookup,
      externalOwnerCheck: externalOwnerCheck)
    if asset, termCode == 0, bytes.suffix(3) == Data("302".utf8),
      redirectsRemaining > 0,
      checked.host == "github.com",
      let text = String(data: bytes.dropLast(4), encoding: .utf8),
      let last = text.split(separator: "\n").last, let redirected = URL(string: String(last)),
      redirected.host == "release-assets.githubusercontent.com"
    {
      try preflightCheck?()
      try verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
      return try fetch(
        redirected, asset: true, proxy: proxy,
        internalAuthPassword: internalAuthPassword,
        allowOfficialHostsOnly: allowOfficialHostsOnly,
        redirectsRemaining: redirectsRemaining - 1,
        preflightCheck: preflightCheck,
        cancelToken: cancelToken,
        ownerLookup: ownerLookup,
        externalOwnerCheck: externalOwnerCheck)
    }
    guard termCode == 0, bytes.count >= 3 else {
      throw Problem("下载未成功（网络错误或代理断开，未回退直连）")
    }
    let codeStr = String(decoding: bytes.suffix(3), as: UTF8.self)
    if codeStr == "403" || codeStr == "429" {
      throw Problem("GitHub 接口触发限流（HTTP \(codeStr)），已自动退避稍后重试")
    }
    guard codeStr == "200" else {
      throw Problem("下载未成功（HTTP \(codeStr)，未回退直连）")
    }
    try preflightCheck?()
    try verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
    return Data(bytes.dropLast(asset ? 5 : 3))
  }
}
