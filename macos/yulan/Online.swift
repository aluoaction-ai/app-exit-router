import AppKit

// Only a native secure field can supply a subscription. The bridge never sees its URL.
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
    dialog.informativeText = "仅通过现有 Clash 本地入口读取，禁止重定向。链接仅保留到退出，刷新需手动操作。请确认来源可信。"
    let secret = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 420, height: 26))
    secret.placeholderString = "HTTPS 订阅地址"
    dialog.accessoryView = secret
    dialog.addButton(withTitle: "取消")
    dialog.addButton(withTitle: "读取")
    guard dialog.runModal() == .alertSecondButtonReturn else { return nil }
    return try validate(secret.stringValue)
  }
  static func fetch(_ url: URL, asset: Bool = false, independent: Bool = false) throws -> Data {
    let checked = try validate(url.absoluteString)
    let limit = asset ? 32 * 1024 * 1024 : 8 * 1024 * 1024
    let port: Int
    if independent {
      guard ["api.github.com", "github.com", "release-assets.githubusercontent.com"]
        .contains(checked.host ?? "") else { throw Problem("非官方更新域名") }
      try checkEnvironment(previewCore, verifySignature: false, owned: true)
      port = previewPort
    } else {
      // Allow any verified loopback upstream proxy (Qianmo, Clash Verge, or user-configured port).
      // Never falls back to direct internet.
      let sys = UpstreamDiscovery.currentSystemProxyPorts()
      if let sysPort = sys.ports.first, sys.ports.count == 1, !sys.hasPAC,
        UpstreamDiscovery.classify(port: sysPort).usable
      {
        port = sysPort
      } else if let sample = try? Observation.sample(), sample.guarded, sample.port > 0, sample.port < 65536 {
        port = sample.port
      } else {
        throw Problem("未确认可用的本机代理入口，已取消下载（不会回退直连）")
      }
    }
    let p = Process()
    let input = Pipe()
    let output = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    p.environment = ["PATH": "/usr/bin:/bin"]
    p.arguments = [
      "-q", "-4", "-fsS", "--proto", "=https", "--globoff", "--max-time", asset ? "90" : "25",
      "--max-filesize",
      String(limit), "--noproxy", "", "--proxy", "http://127.0.0.1:\(port)", "--config", "-",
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
      checked.host == "github.com",
      let text = String(data: bytes.dropLast(4), encoding: .utf8),
      let last = text.split(separator: "\n").last, let redirected = URL(string: String(last)),
      redirected.host == "release-assets.githubusercontent.com"
    {
      return try fetch(redirected, asset: true, independent: independent)
    }
    guard p.terminationStatus == 0, bytes.count > 3, bytes.suffix(3) == Data("200".utf8) else {
      throw Problem("下载未成功，保留原通道")
    }
    return Data(bytes.dropLast(asset ? 5 : 3))
  }
}
