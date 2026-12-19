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
  static func fetch(_ url: URL) throws -> Data {
    let checked = try validate(url.absoluteString)
    let sample = try Observation.sample()
    guard sample.guarded, sample.port > 0, sample.port < 65536 else {
      throw Problem("未确认 Clash 手动策略与本地端口，已取消下载")
    }
    let p = Process()
    let input = Pipe()
    let output = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    p.environment = ["PATH": "/usr/bin:/bin"]
    p.arguments = [
      "-q", "-fsS", "--proto", "=https", "--globoff", "--max-time", "15", "--max-filesize",
      "8388608", "--noproxy", "", "--proxy", "http://127.0.0.1:\(sample.port)", "--config", "-",
      "--write-out", "%{http_code}",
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
      guard bytes.count + chunk.count <= 8_388_611 else { throw Problem("响应超出限制") }
      bytes.append(chunk)
    }
    p.waitUntilExit()
    guard p.terminationStatus == 0, bytes.count > 3, bytes.suffix(3) == Data("200".utf8) else {
      throw Problem("下载未成功，保留原通道")
    }
    return Data(bytes.dropLast(3))
  }
  static func checkRelease() throws -> String {
    let url = try validate(
      "https://api.github.com/repos/aluoaction-ai/app-exit-router/releases/latest")
    guard let result = try JSONSerialization.jsonObject(with: fetch(url)) as? Node,
      let tag = result["tag_name"] as? String,
      tag.range(of: "^v[0-9]+[.][0-9]+[.][0-9]+$", options: .regularExpression) != nil,
      result["html_url"] as? String
        == "https://github.com/aluoaction-ai/app-exit-router/releases/tag/" + tag
    else { throw Problem("无法验证官方发布信息") }
    return tag
  }
}
