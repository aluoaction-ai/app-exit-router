import AppKit

// Only a native secure field can supply a subscription. The bridge never sees its URL.
// Never falls back to direct internet, never disables TLS, never switches proxies mid-operation.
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

  static func resolveProxy(preferredPort: Int? = nil, selfOwnedPort: Int? = nil) throws -> VerifiedProxy {
    if let p = selfOwnedPort {
      guard listening(p) else { throw Problem("稳定器本地入口未监听，已取消请求（不会回退直连）") }
      let owner = UpstreamDiscovery.owner(of: p)
      return VerifiedProxy(port: p, scheme: "http", owner: owner, sourceLabel: "稳定器入口 :\(p)")
    }
    if let p = preferredPort, (1024...65535).contains(p), p != previewPort,
      !UpstreamDiscovery.reservedControlPorts.contains(p)
    {
      let cap = UpstreamDiscovery.classify(port: p, selfPorts: [previewPort])
      guard cap.usable else { throw Problem("所选上游端口 :\(p) 不可用（\(cap.display)），未改用其他 VPN") }
      let owner = UpstreamDiscovery.owner(of: p)
      let name = UpstreamDiscovery.attributedVendor(owner: owner) ?? "本机端口"
      return VerifiedProxy(port: p, scheme: cap.preferredScheme, owner: owner, sourceLabel: "\(name) :\(p)")
    }
    let sys = UpstreamDiscovery.currentSystemProxyPorts()
    if !sys.hasPAC, sys.ports.count == 1, let p = sys.ports.first,
      p != previewPort, !UpstreamDiscovery.reservedControlPorts.contains(p)
    {
      let cap = UpstreamDiscovery.classify(port: p, selfPorts: [previewPort])
      guard cap.usable else { throw Problem("当前系统代理 :\(p) 不兼容（\(cap.display)），已取消下载") }
      let owner = UpstreamDiscovery.owner(of: p)
      let name = UpstreamDiscovery.attributedVendor(owner: owner) ?? "系统代理"
      return VerifiedProxy(port: p, scheme: cap.preferredScheme, owner: owner, sourceLabel: "\(name) :\(p)")
    }
    if let sample = try? Observation.sample(), sample.guarded, (1024...65535).contains(sample.port) {
      let cap = UpstreamDiscovery.classify(port: sample.port, selfPorts: [previewPort])
      guard cap.usable else { throw Problem("观察到的本机代理 :\(sample.port) 不可用") }
      let owner = UpstreamDiscovery.owner(of: sample.port)
      return VerifiedProxy(port: sample.port, scheme: cap.preferredScheme, owner: owner, sourceLabel: "Clash :\(sample.port)")
    }
    throw Problem("未确认可用的本机代理入口，已取消下载（不会回退直连）")
  }

  static func verifyProxyUnchanged(_ proxy: VerifiedProxy) throws {
    guard listening(proxy.port) else {
      throw Problem("代理端口 :\(proxy.port) 已断开，已中止操作（未改用其他 VPN）")
    }
    let now = UpstreamDiscovery.owner(of: proxy.port)
    guard PortOwner.matches(old: proxy.owner, now: now) else {
      throw Problem("代理端口 :\(proxy.port) 监听进程已更换，已中止操作")
    }
  }

  static func fetch(
    _ url: URL,
    asset: Bool = false,
    proxy pinnedProxy: VerifiedProxy? = nil,
    allowOfficialHostsOnly: Bool = false,
    redirectsRemaining: Int = 1
  ) throws -> Data {
    let checked = try validate(url.absoluteString)
    if allowOfficialHostsOnly {
      guard ["api.github.com", "github.com", "release-assets.githubusercontent.com"]
        .contains(checked.host ?? "") else { throw Problem("非官方更新域名") }
    }
    let proxy = try pinnedProxy ?? resolveProxy()
    try verifyProxyUnchanged(proxy)
    let limit = asset ? 32 * 1024 * 1024 : 8 * 1024 * 1024
    let p = Process()
    let input = Pipe()
    let output = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    p.environment = ["PATH": "/usr/bin:/bin"]
    p.arguments = [
      "-q", "-4", "-fsS", "--proto", "=https", "--globoff", "--max-time", asset ? "90" : "25",
      "--max-filesize", String(limit), "--noproxy", "", "--proxy", proxy.curlProxyURL,
      "--config", "-",
      "--write-out", asset ? "\n%{redirect_url}\n%{http_code}" : "%{http_code}",
    ]
    p.standardInput = input
    p.standardOutput = output
    p.standardError = FileHandle.nullDevice
    try p.run()
    defer { if p.isRunning { p.terminate() } }
    try input.fileHandleForWriting.write(
      contentsOf: Data("url = \"\(checked.absoluteString)\"\n".utf8))
    try input.fileHandleForWriting.close()
    var bytes = Data()
    while let chunk = try output.fileHandleForReading.read(upToCount: 65536), !chunk.isEmpty {
      guard bytes.count + chunk.count <= limit + 5 else { throw Problem("响应超出限制") }
      bytes.append(chunk)
    }
    p.waitUntilExit()
    if asset, p.terminationStatus == 0, bytes.suffix(3) == Data("302".utf8),
      redirectsRemaining > 0,
      checked.host == "github.com",
      let text = String(data: bytes.dropLast(4), encoding: .utf8),
      let last = text.split(separator: "\n").last, let redirected = URL(string: String(last)),
      redirected.host == "release-assets.githubusercontent.com"
    {
      // Re-verify the exact same proxy snapshot across redirect!
      try verifyProxyUnchanged(proxy)
      return try fetch(
        redirected, asset: true, proxy: proxy,
        allowOfficialHostsOnly: allowOfficialHostsOnly,
        redirectsRemaining: redirectsRemaining - 1)
    }
    guard p.terminationStatus == 0, bytes.count > 3, bytes.suffix(3) == Data("200".utf8) else {
      throw Problem("下载未成功（网络错误或代理断开，未回退直连）")
    }
    try verifyProxyUnchanged(proxy)
    return Data(bytes.dropLast(asset ? 5 : 3))
  }
}
