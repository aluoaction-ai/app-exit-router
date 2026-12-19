import CryptoKit
import Foundation

struct MacUpdate {
  static var current: String {
    Bundle.main.object(forInfoDictionaryKey: "RouterVersion") as? String ?? "1.10.0-preview.6"
  }
  static let repo = "aluoaction-ai/app-exit-router"
  static let base = "https://github.com/" + repo + "/releases/"
  static let verifier = "hbU/nqsQt1ghmec/PS8TCjHYcnefOJvXUAXGTfSiIUQ="
  let tag: String, version: String
  let size: Int, digest: String, signed: Bool
  var file: String { "IPExitStabilizer-macOS-arm64-v" + version + ".zip" }
  var url: String { Self.base + "download/" + tag + "/" + file }
  var available: Bool { signed && Self.newer(version, than: Self.current) }
  static func newer(_ lhs: String, than rhs: String) -> Bool {
    let a = lhs.split(separator: ".").compactMap { Int($0) }
    let b = rhs.split(separator: "-")[0].split(separator: ".").compactMap { Int($0) }
    return a.count == 3 && b.count == 3
      && (b.lexicographicallyPrecedes(a) || a == b && rhs.contains("-preview."))
  }
  static func parse(_ data: Data) throws -> MacUpdate {
    guard let releases = try JSONSerialization.jsonObject(with: data) as? [Node] else {
      throw Problem("发布列表无效")
    }
    var result: MacUpdate?
    for item in releases {
      guard item["draft"] as? Bool == false, item["prerelease"] as? Bool == false,
        let tag = item["tag_name"] as? String,
        tag.range(
          of: "^(macos-)?v[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$", options: .regularExpression)
          != nil,
        item["html_url"] as? String == base + "tag/" + tag, let assets = item["assets"] as? [Node]
      else { continue }
      let version = String(tag.dropFirst(tag.hasPrefix("macos-") ? 7 : 1))
      let name = "IPExitStabilizer-macOS-arm64-v" + version + ".zip"
      func asset(_ key: String) -> Node? {
        let found = assets.filter { $0["name"] as? String == key }
        guard found.count == 1, found[0]["state"] as? String == "uploaded",
          found[0]["browser_download_url"] as? String == base + "download/" + tag + "/" + key
        else { return nil }
        return found[0]
      }
      guard let archive = asset(name), let size = archive["size"] as? Int,
        (1...33_554_432).contains(size),
        let digest = archive["digest"] as? String,
        digest.range(of: "^sha256:[0-9a-f]{64}$", options: .regularExpression) != nil
      else { continue }
      let signed = asset(name + ".sig")?["size"] as? Int == 64 && tag.hasPrefix("macos-v")
      let value = MacUpdate(tag: tag, version: version, size: size, digest: digest, signed: signed)
      if let best = result {
        if best.signed && !signed { continue }
        if best.signed == signed && !newer(version, than: best.version) { continue }
      }
      result = value
    }
    guard let result else { throw Problem("未找到 macOS arm64 正式包") }
    return result
  }
  static func latest(independent: Bool = false) throws -> MacUpdate {
    try parse(
      Online.fetch(
        Online.validate("https://api.github.com/repos/" + repo + "/releases?per_page=40"), independent: independent))
  }
  func verify(_ data: Data, _ sig: Data) throws {
    let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    let key = try Curve25519.Signing.PublicKey(
      rawRepresentation: Data(base64Encoded: Self.verifier)!)
    guard data.count == size, "sha256:" + hash == digest, sig.count == 64,
      key.isValidSignature(sig, for: Data((file + "\n").utf8) + data)
    else { throw Problem("Mac 包校验失败，保留当前版本") }
  }
  func download(independent: Bool = false) throws -> Data {
    let sig = try Online.fetch(Online.validate(url + ".sig"), asset: true, independent: independent)
    let archive = try Online.fetch(Online.validate(url), asset: true, independent: independent)
    try verify(archive, sig)
    return archive
  }
  func install(independent: Bool = false) throws -> URL {
    guard available else { throw Problem("没有可安装的新版") }
    let parent = try Resident.installDirectory(Bundle.main.bundleURL.deletingLastPathComponent())
    return try unpack(download(independent: independent), in: parent)
  }
  private func unpack(_ archive: Data, in parent: URL) throws -> URL {
    let dir = parent.appendingPathComponent(".router-" + UUID().uuidString)
    try fm.createDirectory(
      at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: dir) }
    let zip = dir.appendingPathComponent(file)
    try archive.write(to: zip, options: .withoutOverwriting)
    let entries = try Resident.output("/usr/bin/unzip", ["-Z1", zip.path]).split(separator: "\n")
    guard !entries.isEmpty, entries.count < 200,
      entries.allSatisfy({
        $0.hasPrefix("IPExitStabilizer.app/") && !$0.contains("..") && !$0.contains("\\")
      })
    else { throw Problem("Mac 包结构异常") }
    _ = try Resident.output("/usr/bin/ditto", ["-x", "-k", zip.path, dir.path])
    let app = dir.appendingPathComponent("IPExitStabilizer.app")
    guard let bundle = Bundle(url: app), bundle.bundleIdentifier == Bundle.main.bundleIdentifier,
      bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == version,
      bundle.object(forInfoDictionaryKey: "RouterVersion") as? String == version,
      let next = Int(bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""),
      let now = Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""),
      next > now,
      bundle.executableURL?.lastPathComponent == "IPExitStabilizer"
    else { throw Problem("包标识或构建号不符") }
    _ = try Resident.output("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
    let dest = parent.appendingPathComponent("IPExitStabilizer-macOS-" + version + ".app")
    guard !fm.fileExists(atPath: dest.path) else { throw Problem("此版本已安装") }
    try fm.moveItem(at: app, to: dest)
    if Resident.registered {
      do { try Resident.register(dest) } catch {
        try? fm.moveItem(at: dest, to: app)
        throw error
      }
    }
    return dest
  }
}
