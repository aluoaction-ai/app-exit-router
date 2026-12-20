import CryptoKit
import Foundation

struct PendingUpdateRecord: Codable, Equatable {
  let version: String
  let build: Int
  let appPath: String
  let previousVersion: String
  let previousPlistBase64: String?
  let installedAt: Int
}

struct MacUpdate {
  static var current: String {
    Bundle.main.object(forInfoDictionaryKey: "RouterVersion") as? String ?? "1.10.6-preview.2"
  }
  static var currentBuild: Int {
    Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 0
  }
  static var isPreviewBuild: Bool { current.contains("-preview.") }
  static let repo = "aluoaction-ai/app-exit-router"
  static let base = "https://github.com/" + repo + "/releases/"
  static let verifier = "hbU/nqsQt1ghmec/PS8TCjHYcnefOJvXUAXGTfSiIUQ="

  let tag: String
  let version: String
  let size: Int
  let digest: String
  let signed: Bool
  let prerelease: Bool

  var file: String { "IPExitStabilizer-macOS-arm64-v" + version + ".zip" }
  var url: String { Self.base + "download/" + tag + "/" + file }
  var available: Bool { signed && Self.isUpgrade(version, prerelease: prerelease, over: Self.current) }

  static func parseVersion(_ raw: String) -> (core: [Int], preview: Int?)? {
    let parts = raw.split(separator: "-", maxSplits: 1)
    let nums = parts[0].split(separator: ".").compactMap { Int($0) }
    guard nums.count == 3 else { return nil }
    if parts.count == 1 { return (nums, nil) }
    let tail = String(parts[1])
    guard tail.hasPrefix("preview."), let n = Int(tail.dropFirst("preview.".count)), n >= 0 else {
      return nil
    }
    return (nums, n)
  }

  // Stable builds NEVER upgrade or downgrade to preview builds.
  // Preview builds upgrade to stable >= base version (never downgrade to an older stable).
  static func isUpgrade(
    _ candidate: String,
    prerelease: Bool = false,
    over installed: String,
    allowPreviewChannel: Bool = false
  ) -> Bool {
    guard let a = parseVersion(candidate), let b = parseVersion(installed) else { return false }
    if (prerelease || a.preview != nil) {
      guard allowPreviewChannel, b.preview != nil else { return false }
      if a.core != b.core { return b.core.lexicographicallyPrecedes(a.core) }
      guard let ap = a.preview, let bp = b.preview else { return false }
      return ap > bp
    }
    // Candidate is stable.
    if b.core.lexicographicallyPrecedes(a.core) { return true }
    if a.core == b.core && b.preview != nil { return true }
    return false
  }

  static func newer(_ lhs: String, than rhs: String) -> Bool {
    isUpgrade(lhs, prerelease: lhs.contains("-preview."), over: rhs, allowPreviewChannel: rhs.contains("-preview."))
  }

  static func parse(
    _ data: Data,
    installedVersion: String = current,
    allowPreviewChannel: Bool = false
  ) throws -> MacUpdate {
    guard let releases = try JSONSerialization.jsonObject(with: data) as? [Node] else {
      throw Problem("发布列表无效")
    }
    return try selectBest(
      from: releases, installedVersion: installedVersion, allowPreviewChannel: allowPreviewChannel)
  }

  static func selectBest(
    from releases: [Node],
    installedVersion: String = current,
    allowPreviewChannel: Bool = false
  ) throws -> MacUpdate {
    let installedIsPreview = installedVersion.contains("-preview.")
    let allowPrerelease = allowPreviewChannel && installedIsPreview
    var result: MacUpdate?
    for item in releases {
      guard item["draft"] as? Bool == false,
        let isPre = item["prerelease"] as? Bool,
        (!isPre || allowPrerelease),
        let tag = item["tag_name"] as? String,
        tag.hasPrefix("macos-v"),
        tag.range(
          of: isPre
            ? "^macos-v[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}-preview[.][0-9]{1,5}$"
            : "^macos-v[0-9]{1,5}[.][0-9]{1,5}[.][0-9]{1,5}$",
          options: .regularExpression) != nil,
        item["html_url"] as? String == base + "tag/" + tag,
        let assets = item["assets"] as? [Node]
      else { continue }
      let version = String(tag.dropFirst("macos-v".count))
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
      let signed = asset(name + ".sig")?["size"] as? Int == 64
      let value = MacUpdate(
        tag: tag, version: version, size: size, digest: digest, signed: signed, prerelease: isPre)
      if let best = result {
        if best.signed && !signed { continue }
        if best.signed == signed && !isUpgrade(version, prerelease: isPre, over: best.version, allowPreviewChannel: allowPrerelease) {
          continue
        }
      }
      result = value
    }
    guard let result else { throw Problem("未找到 macOS arm64 专属发布包（macos-v*）") }
    return result
  }

  // Paginates GitHub Releases API (up to 10 pages × 100 entries) using a single pinned proxy.
  static func latest(
    proxy: VerifiedProxy,
    installedVersion: String = current,
    allowPreviewChannel: Bool = false,
    fetchPage: ((Int, VerifiedProxy) throws -> Data)? = nil
  ) throws -> MacUpdate {
    var collected = [Node]()
    for page in 1...10 {
      try Online.verifyProxyUnchanged(proxy)
      let raw: Data
      if let fetchPage {
        raw = try fetchPage(page, proxy)
      } else {
        let url = try Online.validate("https://api.github.com/repos/" + repo + "/releases?per_page=100&page=\(page)")
        raw = try Online.fetch(url, proxy: proxy, allowOfficialHostsOnly: true)
      }
      guard let items = try JSONSerialization.jsonObject(with: raw) as? [Node] else {
        throw Problem("发布列表格式无效")
      }
      if items.isEmpty { break }
      collected.append(contentsOf: items)
      if items.count < 100 { break }
    }
    return try selectBest(
      from: collected, installedVersion: installedVersion, allowPreviewChannel: allowPreviewChannel)
  }

  func verify(_ data: Data, _ sig: Data, publicKeyBase64: String = MacUpdate.verifier) throws {
    let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    guard let keyBytes = Data(base64Encoded: publicKeyBase64),
      let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyBytes)
    else { throw Problem("更新公钥无效") }
    guard data.count == size, "sha256:" + hash == digest, sig.count == 64,
      key.isValidSignature(sig, for: Data((file + "\n").utf8) + data)
    else { throw Problem("Mac 包签名或摘要校验失败，已保留当前版本") }
  }

  func download(
    proxy: VerifiedProxy,
    publicKeyBase64: String = MacUpdate.verifier,
    fetchAsset: ((URL, VerifiedProxy) throws -> Data)? = nil
  ) throws -> Data {
    try Online.verifyProxyUnchanged(proxy)
    let sigURL = try Online.validate(url + ".sig")
    let zipURL = try Online.validate(url)
    let sig: Data
    let archive: Data
    if let fetchAsset {
      sig = try fetchAsset(sigURL, proxy)
      try Online.verifyProxyUnchanged(proxy)
      archive = try fetchAsset(zipURL, proxy)
    } else {
      sig = try Online.fetch(sigURL, asset: true, proxy: proxy, allowOfficialHostsOnly: true)
      try Online.verifyProxyUnchanged(proxy)
      archive = try Online.fetch(zipURL, asset: true, proxy: proxy, allowOfficialHostsOnly: true)
    }
    try Online.verifyProxyUnchanged(proxy)
    try verify(archive, sig, publicKeyBase64: publicKeyBase64)
    return archive
  }

  func install(
    proxy: VerifiedProxy,
    stateDir: URL,
    parentOverride: URL? = nil,
    plistTarget: URL = Resident.target,
    registerFn: ((URL, URL) throws -> Void)? = nil
  ) throws -> PendingUpdateRecord {
    guard available else { throw Problem("没有可安装的新版") }
    let parent = try parentOverride ?? Resident.installDirectory(Bundle.main.bundleURL.deletingLastPathComponent())
    let archive = try download(proxy: proxy)
    return try unpack(
      archive, in: parent, stateDir: stateDir, plistTarget: plistTarget, registerFn: registerFn)
  }

  func unpack(
    _ archive: Data,
    in parent: URL,
    stateDir: URL,
    plistTarget: URL = Resident.target,
    expectedBundleID: String = Bundle.main.bundleIdentifier ?? "io.github.aluoaction-ai.router-preview",
    currentBuildNumber: Int = MacUpdate.currentBuild,
    currentVersionString: String = MacUpdate.current,
    verifyCodesign: Bool = true,
    registerFn: ((URL, URL) throws -> Void)? = nil
  ) throws -> PendingUpdateRecord {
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
    else { throw Problem("Mac 包内部应用结构异常（须为 IPExitStabilizer.app/）") }
    _ = try Resident.output("/usr/bin/ditto", ["-x", "-k", zip.path, dir.path])
    let app = dir.appendingPathComponent("IPExitStabilizer.app")
    guard let bundle = Bundle(url: app), bundle.bundleIdentifier == expectedBundleID,
      bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == version.split(separator: "-")[0].description,
      bundle.object(forInfoDictionaryKey: "RouterVersion") as? String == version,
      let nextBuild = Int(bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""),
      nextBuild > currentBuildNumber,
      bundle.executableURL?.lastPathComponent == "IPExitStabilizer"
    else { throw Problem("包标识、版本号或构建号不符") }
    if verifyCodesign {
      _ = try Resident.output("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
    }
    let dest = parent.appendingPathComponent("IPExitStabilizer-macOS-" + version + ".app")
    guard !fm.fileExists(atPath: dest.path) else { throw Problem("此版本已安装（\(dest.lastPathComponent)）") }
    let previousPlist = Resident.readRegisteredData(at: plistTarget)
    let shouldRegister = previousPlist != nil && (registerFn != nil || Resident.registered)
    try fm.moveItem(at: app, to: dest)
    if shouldRegister {
      do {
        if let registerFn {
          try registerFn(dest, plistTarget)
        } else {
          try Resident.register(dest, to: plistTarget)
        }
      } catch {
        // Atomic rollback of BOTH LaunchAgent plist AND staged app bundle.
        if let previousPlist {
          try? Resident.writePlistAtomically(previousPlist, to: plistTarget)
        } else {
          try? fm.removeItem(at: plistTarget)
        }
        try? fm.removeItem(at: dest)
        throw Problem("登录守护切换失败，已回滚原守护与安装包")
      }
    }
    let record = PendingUpdateRecord(
      version: version,
      build: nextBuild,
      appPath: dest.path,
      previousVersion: currentVersionString,
      previousPlistBase64: previousPlist?.base64EncodedString(),
      installedAt: Int(Date().timeIntervalSince1970))
    do {
      try Self.savePending(record, in: stateDir)
    } catch {
      if shouldRegister {
        if let previousPlist {
          try? Resident.writePlistAtomically(previousPlist, to: plistTarget)
        } else {
          try? fm.removeItem(at: plistTarget)
        }
      }
      try? fm.removeItem(at: dest)
      throw Problem("无法保存待切换状态，已回滚本次安装")
    }
    return record
  }

  static func pendingFile(in stateDir: URL) -> URL {
    stateDir.appendingPathComponent("pending_update.json")
  }

  static func loadPending(in stateDir: URL) -> PendingUpdateRecord? {
    let url = pendingFile(in: stateDir)
    guard let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(PendingUpdateRecord.self, from: data)
  }

  static func savePending(_ record: PendingUpdateRecord, in stateDir: URL) throws {
    try fm.createDirectory(at: stateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let url = pendingFile(in: stateDir)
    try JSONEncoder().encode(record).write(to: url, options: .atomic)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
  }

  static func rollbackPending(in stateDir: URL, plistTarget: URL = Resident.target) throws {
    guard let pending = loadPending(in: stateDir) else { throw Problem("没有待切换的新版记录") }
    if let b64 = pending.previousPlistBase64, let oldData = Data(base64Encoded: b64) {
      try Resident.writePlistAtomically(oldData, to: plistTarget)
    }
    try? fm.removeItem(at: pendingFile(in: stateDir))
  }
}
