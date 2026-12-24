import AppKit
import CryptoKit
import Darwin
import Foundation

enum UpdatePhase: String, Codable, Equatable {
  case idle = "idle"
  case checking = "checking"
  case available = "available"
  case downloading = "downloading"
  case verifying = "verifying"
  case preparing = "preparing"
  case staged = "staged"
  case registering = "registering"
  case switchPending = "switchPending"
  case activating = "activating"
  case completed = "completed"
  case rollingBack = "rollingBack"
  case rollbackFailed = "rollbackFailed"
  case failed = "failed"
  case cancelled = "cancelled"
}

enum PendingLoadResult: Equatable {
  case none
  case loaded(PendingUpdateRecord)
  case corrupt(String)
}

struct PendingUpdateRecord: Codable, Equatable {
  let txID: String
  let phase: String
  let version: String
  let build: Int
  let appPath: String
  let installParent: String
  let bundleID: String
  let previousVersion: String
  let previousAppPath: String?
  let previousLaunchAgentLabel: String?
  let previousProgramArguments: [String]?
  let previousPlistSHA256: String?
  let previousPlistBase64: String?
  let expectedNewPlistBase64: String?
  let newPlistSHA256: String?
  let launchAgentUpdated: Bool
  let installedAt: Int
  var lastError: String?
  // B05 & Section 3.6: strong ownership proof + activation loop guard (optional for backward compatibility).
  var stagedInstallDigest: String?
  var stagedCDHash: String?
  var activationAttempts: Int?

  var needsSwitch: Bool {
    phase == UpdatePhase.switchPending.rawValue || phase == UpdatePhase.staged.rawValue
  }

  var isActivating: Bool {
    phase == UpdatePhase.activating.rawValue
  }

  var isInterrupted: Bool {
    phase == UpdatePhase.preparing.rawValue
      || phase == UpdatePhase.registering.rawValue
      || phase == UpdatePhase.rollingBack.rawValue
  }

  var blocksNewInstall: Bool {
    needsSwitch || isActivating || phase == UpdatePhase.rollbackFailed.rawValue || isInterrupted
  }
}

struct StartupHealthReport: Equatable {
  let configValid: Bool
  let subscriptionsIntact: Bool
  let keychainStatus: String // "ok" | "pending_auth" | "unavailable"
  let coreStatusOK: Bool
  let dataDirValid: Bool
  let daemonAligned: Bool
  let basicInitOK: Bool
  let detail: String

  var passed: Bool {
    configValid && subscriptionsIntact
      && (keychainStatus == "ok" || keychainStatus == "pending_auth")
      && coreStatusOK && dataDirValid && daemonAligned && basicInitOK
  }
}

struct MacUpdate: Equatable {
  static var current: String {
    Bundle.main.object(forInfoDictionaryKey: "RouterVersion") as? String ?? "1.10.10"
  }
  static var currentBuild: Int {
    Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 11032
  }
  static var isPreviewBuild: Bool { current.contains("-preview.") }
  static let repo = "aluoaction-ai/app-exit-router"
  static let base = "https://github.com/" + repo + "/releases/"
  static let verifier = "hbU/nqsQt1ghmec/PS8TCjHYcnefOJvXUAXGTfSiIUQ="
  static let maxUncompressedBytes = 120 * 1024 * 1024

  let tag: String
  let version: String
  let size: Int
  let digest: String       // "sha256:<64hex>" or "" if deferred to .sha256 asset
  let signed: Bool
  let prerelease: Bool
  let hasSHA256Asset: Bool

  init(
    tag: String, version: String, size: Int, digest: String, signed: Bool, prerelease: Bool,
    hasSHA256Asset: Bool = false
  ) {
    self.tag = tag
    self.version = version
    self.size = size
    self.digest = digest
    self.signed = signed
    self.prerelease = prerelease
    self.hasSHA256Asset = hasSHA256Asset
  }

  var file: String { "IPExitStabilizer-macOS-arm64-v" + version + ".zip" }
  var url: String { Self.base + "download/" + tag + "/" + file }
  var sha256URL: String { url + ".sha256" }

  func isAvailable(
    installedVersion: String = MacUpdate.current,
    allowPreviewChannel: Bool = false
  ) -> Bool {
    signed && (!digest.isEmpty || hasSHA256Asset)
      && Self.isUpgrade(version, prerelease: prerelease, over: installedVersion, allowPreviewChannel: allowPreviewChannel)
  }

  var available: Bool {
    isAvailable(installedVersion: Self.current, allowPreviewChannel: Self.isPreviewBuild)
  }

  static func parseVersion(_ raw: String) -> (core: [Int], preview: Int?)? {
    let parts = raw.split(separator: "-", maxSplits: 1)
    let nums = parts[0].split(separator: ".").compactMap { Int($0) }
    guard nums.count == 3, nums.allSatisfy({ $0 >= 0 && $0 < 100_000 }) else { return nil }
    if parts.count == 1 { return (nums, nil) }
    let tail = String(parts[1])
    guard tail.hasPrefix("preview."), let n = Int(tail.dropFirst("preview.".count)), n >= 0, n < 100_000 else {
      return nil
    }
    return (nums, n)
  }

  // Strict total order across ALL valid versions (stable > preview for same core).
  static func compareVersions(_ lhs: String, _ rhs: String) -> ComparisonResult? {
    guard let a = parseVersion(lhs), let b = parseVersion(rhs) else { return nil }
    if a.core != b.core {
      return b.core.lexicographicallyPrecedes(a.core) ? .orderedDescending : .orderedAscending
    }
    switch (a.preview, b.preview) {
    case (nil, nil): return .orderedSame
    case (nil, .some): return .orderedDescending
    case (.some, nil): return .orderedAscending
    case (.some(let ap), .some(let bp)):
      if ap == bp { return .orderedSame }
      return ap > bp ? .orderedDescending : .orderedAscending
    }
  }

  static func isUpgrade(
    _ candidate: String,
    prerelease: Bool = false,
    over installed: String,
    allowPreviewChannel: Bool = false
  ) -> Bool {
    guard let a = parseVersion(candidate), let b = parseVersion(installed),
      let ord = compareVersions(candidate, installed)
    else { return false }
    if prerelease || a.preview != nil {
      // Stable builds NEVER upgrade or downgrade to preview builds.
      guard allowPreviewChannel, b.preview != nil else { return false }
      return ord == .orderedDescending
    }
    return ord == .orderedDescending
  }

  static func newer(_ lhs: String, than rhs: String) -> Bool {
    isUpgrade(lhs, prerelease: lhs.contains("-preview."), over: rhs, allowPreviewChannel: rhs.contains("-preview."))
  }

  // Parse strict `<64-hex>  <expectedFilename>` or `<64-hex> *<expectedFilename>` or bare `<64-hex>` .sha256 file.
  static func parseSHA256File(_ data: Data, expectedFilename: String) throws -> String {
    guard data.count > 0 && data.count <= 512,
      let text = String(data: data, encoding: .utf8)
    else { throw Problem("摘要文件格式无效") }
    let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    guard lines.count == 1 else { throw Problem("摘要文件包含多余行") }
    let line = lines[0]
    let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
    guard let hex = parts.first.map({ String($0).lowercased() }),
      hex.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
    else { throw Problem("SHA-256 摘要格式无效") }
    if parts.count >= 2 {
      let rawName = String(parts[1])
      let cleanName = rawName.hasPrefix("*") ? String(rawName.dropFirst()) : rawName
      guard cleanName == expectedFilename else {
        throw Problem("摘要文件目标名称不匹配")
      }
    }
    return "sha256:" + hex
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
        (1...33_554_432).contains(size)
      else { continue }
      let rawDigest = archive["digest"] as? String ?? ""
      let validDigest = rawDigest.range(of: "^sha256:[0-9a-f]{64}$", options: .regularExpression) != nil
      let shaAssetSize = asset(name + ".sha256")?["size"] as? Int ?? 0
      let hasSHA = (64...512).contains(shaAssetSize)
      guard validDigest || hasSHA else { continue }
      let signed = asset(name + ".sig")?["size"] as? Int == 64
      let value = MacUpdate(
        tag: tag, version: version, size: size, digest: validDigest ? rawDigest : "",
        signed: signed, prerelease: isPre, hasSHA256Asset: hasSHA)
      if let best = result {
        if best.signed && !signed { continue }
        if best.signed == signed {
          guard let ord = compareVersions(version, best.version), ord == .orderedDescending else {
            continue
          }
        }
      }
      result = value
    }
    guard let result else { throw Problem("未找到 macOS arm64 专属发布包（macos-v*）") }
    return result
  }

  // Paginates GitHub Releases API (up to 10 pages × 100 entries) using ONE pinned proxy & preflight check.
  static func latest(
    proxy: VerifiedProxy,
    internalAuthPassword: String? = nil,
    installedVersion: String = current,
    allowPreviewChannel: Bool = false,
    preflightCheck: (() throws -> Void)? = nil,
    cancelToken: UpdateCancellationToken? = nil,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    externalOwnerCheck: (() -> String?)? = nil,
    fetchPage: ((Int, VerifiedProxy) throws -> Data)? = nil
  ) throws -> MacUpdate {
    var collected = [Node]()
    for page in 1...10 {
      if cancelToken?.isCancelled == true { throw Problem(cancelToken?.reason ?? "更新检查已中止") }
      try preflightCheck?()
      try Online.verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
      let raw: Data
      if let fetchPage {
        raw = try fetchPage(page, proxy)
      } else {
        let url = try Online.validate("https://api.github.com/repos/" + repo + "/releases?per_page=100&page=\(page)")
        raw = try Online.fetch(
          url, proxy: proxy, internalAuthPassword: internalAuthPassword,
          allowOfficialHostsOnly: true, preflightCheck: preflightCheck,
          cancelToken: cancelToken, ownerLookup: ownerLookup,
          externalOwnerCheck: externalOwnerCheck)
      }
      guard let items = try JSONSerialization.jsonObject(with: raw) as? [Node] else {
        throw Problem("发布列表格式无效或触发限流")
      }
      if items.isEmpty { break }
      collected.append(contentsOf: items)
      if items.count < 100 { break }
    }
    return try selectBest(
      from: collected, installedVersion: installedVersion, allowPreviewChannel: allowPreviewChannel)
  }

  func verify(
    _ data: Data,
    _ sig: Data,
    publicKeyBase64: String = MacUpdate.verifier,
    expectedDigestOverride: String? = nil
  ) throws {
    let expectedDigest = expectedDigestOverride ?? digest
    guard expectedDigest.range(of: "^sha256:[0-9a-f]{64}$", options: .regularExpression) != nil else {
      throw Problem("缺少有效的 SHA-256 摘要，已拒绝安装")
    }
    let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    guard let keyBytes = Data(base64Encoded: publicKeyBase64),
      let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyBytes)
    else { throw Problem("更新公钥无效") }
    guard data.count == size, "sha256:" + hash == expectedDigest, sig.count == 64,
      key.isValidSignature(sig, for: Data((file + "\n").utf8) + data)
    else { throw Problem("Mac 包签名或摘要校验失败，已保留当前版本") }
  }

  func download(
    proxy: VerifiedProxy,
    internalAuthPassword: String? = nil,
    publicKeyBase64: String = MacUpdate.verifier,
    preflightCheck: (() throws -> Void)? = nil,
    cancelToken: UpdateCancellationToken? = nil,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    externalOwnerCheck: (() -> String?)? = nil,
    fetchAsset: ((URL, VerifiedProxy) throws -> Data)? = nil
  ) throws -> Data {
    if cancelToken?.isCancelled == true { throw Problem(cancelToken?.reason ?? "下载已中止") }
    try preflightCheck?()
    try Online.verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
    let sigURL = try Online.validate(url + ".sig")
    let zipURL = try Online.validate(url)
    func pull(_ targetURL: URL) throws -> Data {
      if cancelToken?.isCancelled == true { throw Problem(cancelToken?.reason ?? "下载已中止") }
      try preflightCheck?()
      try Online.verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
      if let fetchAsset {
        return try fetchAsset(targetURL, proxy)
      }
      return try Online.fetch(
        targetURL, asset: true, proxy: proxy, internalAuthPassword: internalAuthPassword,
        allowOfficialHostsOnly: true, preflightCheck: preflightCheck,
        cancelToken: cancelToken, ownerLookup: ownerLookup,
        externalOwnerCheck: externalOwnerCheck)
    }
    var effectiveDigest = digest
    if hasSHA256Asset {
      let shaData = try pull(try Online.validate(sha256URL))
      let parsedSHA = try Self.parseSHA256File(shaData, expectedFilename: file)
      if !effectiveDigest.isEmpty && effectiveDigest != parsedSHA {
        throw Problem("发布摘要文件与 GitHub 资产摘要不一致，已拒绝安装")
      }
      effectiveDigest = parsedSHA
    }
    guard !effectiveDigest.isEmpty else {
      throw Problem("发布包缺少 SHA-256 摘要，已拒绝安装")
    }
    let sig = try pull(sigURL)
    let archive = try pull(zipURL)
    if cancelToken?.isCancelled == true { throw Problem(cancelToken?.reason ?? "下载已中止") }
    try preflightCheck?()
    try Online.verifyProxyUnchanged(proxy, ownerLookup: ownerLookup)
    try verify(archive, sig, publicKeyBase64: publicKeyBase64, expectedDigestOverride: effectiveDigest)
    return archive
  }

  // Structural ZIP validation via /usr/bin/python3 zipfile (no fragile column splitting).
  @discardableResult
  static func validateZipEntries(zipPath: URL) throws -> [String] {
    let pyPath = "/usr/bin/python3"
    guard fm.isExecutableFile(atPath: pyPath) else {
      throw Problem("缺少 /usr/bin/python3，无法执行更新包结构安全校验")
    }
    let pyScript = #"""
import json, stat, sys, unicodedata, zipfile
zp, limit = sys.argv[1], int(sys.argv[2])
try:
    zf = zipfile.ZipFile(zp, "r")
except Exception:
    sys.stderr.write("bad zip\n"); sys.exit(2)
with zf:
    infos = zf.infolist()
    if not infos or len(infos) >= 200:
        sys.stderr.write("entry count invalid\n"); sys.exit(3)
    seen_nfc = set()
    seen_nfd = set()
    manifest = []
    total = 0
    total_comp = 0
    for info in infos:
        name = info.filename
        if info.flag_bits & 0x1:
            sys.stderr.write("encrypted entry rejected\n"); sys.exit(4)
        if not name.startswith("IPExitStabilizer.app/") or name.startswith("/") or "\\" in name:
            sys.stderr.write("bad prefix or slash\n"); sys.exit(5)
        if any(ord(c) < 32 or ord(c) == 127 for c in name):
            sys.stderr.write("control char rejected\n"); sys.exit(6)
        stripped = name.rstrip("/")
        parts = stripped.split("/")
        if any(p in ("", ".", "..") for p in parts):
            sys.stderr.write("empty, dot, or traversal segment rejected\n"); sys.exit(7)
        mode = (info.external_attr >> 16)
        ftype = stat.S_IFMT(mode)
        if ftype == stat.S_IFLNK:
            sys.stderr.write("symlink rejected\n"); sys.exit(8)
        if ftype not in (0, stat.S_IFREG, stat.S_IFDIR):
            sys.stderr.write("special file rejected\n"); sys.exit(9)
        norm_nfc = unicodedata.normalize("NFC", stripped).casefold()
        norm_nfd = unicodedata.normalize("NFD", stripped).casefold()
        if norm_nfc in seen_nfc or norm_nfd in seen_nfd:
            sys.stderr.write("normalized duplicate rejected\n"); sys.exit(10)
        seen_nfc.add(norm_nfc)
        seen_nfd.add(norm_nfd)
        if info.file_size < 0 or info.compress_size < 0:
            sys.stderr.write("negative size rejected\n"); sys.exit(11)
        total += info.file_size
        total_comp += info.compress_size
        if total > limit:
            sys.stderr.write("uncompressed limit exceeded\n"); sys.exit(12)
        if info.file_size > 1_048_576 and info.compress_size > 0 and (info.file_size / info.compress_size) > 50:
            sys.stderr.write("zip bomb ratio rejected\n"); sys.exit(13)
        if stripped != "IPExitStabilizer.app":
            rel = stripped[len("IPExitStabilizer.app/"):]
            manifest.append(unicodedata.normalize("NFC", rel))
    if total > 1_048_576 and total_comp > 0 and (total / total_comp) > 50:
        sys.stderr.write("aggregate zip bomb ratio rejected\n"); sys.exit(14)
    print(json.dumps(sorted(set(manifest))))
"""#
    let p = Process()
    let out = Pipe()
    defer {
      try? out.fileHandleForReading.close()
      try? out.fileHandleForWriting.close()
    }
    p.executableURL = URL(fileURLWithPath: pyPath)
    p.arguments = ["-c", pyScript, zipPath.path, String(maxUncompressedBytes)]
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    try p.run()
    try? out.fileHandleForWriting.close()
    let raw = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    guard p.terminationStatus == 0,
      let manifest = try? JSONSerialization.jsonObject(with: raw) as? [String]
    else {
      throw Problem("Mac 包结构校验失败（含异常路径段、加密、软链接、Unicode 重名或压缩比超限）")
    }
    return manifest
  }

  private static func validateExtractedTree(at root: URL, expectedManifest: [String]? = nil) throws {
    let entries = try fm.contentsOfDirectory(atPath: root.path).filter { !$0.hasSuffix(".zip") }
    guard entries == ["IPExitStabilizer.app"] else {
      throw Problem("Mac 包解压顶层结构异常")
    }
    let app = root.appendingPathComponent("IPExitStabilizer.app")
    let appPrefix = app.resolvingSymlinksInPath().path + "/"
    var totalBytes = 0
    var count = 0
    var extracted = Set<String>()
    guard let e = fm.enumerator(at: app, includingPropertiesForKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey, .fileSizeKey], options: []) else {
      throw Problem("无法复核解压目录树")
    }
    for case let item as URL in e {
      var st = stat()
      guard lstat(item.path, &st) == 0 else { throw Problem("无法检查解压条目") }
      let ft = st.st_mode & S_IFMT
      guard ft == S_IFREG || ft == S_IFDIR else {
        throw Problem("解压结果包含符号链接或非常规文件")
      }
      if ft == S_IFREG { totalBytes += Int(st.st_size) }
      count += 1
      guard count < 200, totalBytes <= maxUncompressedBytes else {
        throw Problem("解压结果条目数或体积超出限制")
      }
      let resolved = item.resolvingSymlinksInPath().path
      if resolved.hasPrefix(appPrefix) {
        let rel = String(resolved.dropFirst(appPrefix.count))
        extracted.insert(rel.precomposedStringWithCanonicalMapping)
      }
    }
    if let expectedManifest {
      let expSet = Set(expectedManifest.map { $0.precomposedStringWithCanonicalMapping })
      let extra = extracted.subtracting(expSet).filter { rel in
        var st = stat()
        let full = app.appendingPathComponent(rel).path
        return lstat(full, &st) == 0 && (st.st_mode & S_IFMT) != S_IFDIR
      }
      let missing = expSet.subtracting(extracted)
      guard extra.isEmpty && missing.isEmpty else {
        throw Problem("解压前后文件清单不一致，已拒绝安装")
      }
    }
  }

  // B05: Deterministic ownership fingerprint of a staged app bundle (Info.plist + executable + optional CDHash).
  static func computeBundleOwnershipDigest(at appURL: URL, cdHash: String? = nil) throws -> String {
    var lst = stat()
    guard lstat(appURL.path, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFDIR else {
      throw Problem("目标应用不是普通目录")
    }
    let plistURL = appURL.appendingPathComponent("Contents/Info.plist")
    let execURL = appURL.appendingPathComponent("Contents/MacOS/IPExitStabilizer")
    var pst = stat(), est = stat()
    guard lstat(plistURL.path, &pst) == 0, (pst.st_mode & S_IFMT) == S_IFREG,
      lstat(execURL.path, &est) == 0, (est.st_mode & S_IFMT) == S_IFREG
    else {
      throw Problem("目标应用缺少常规 Info.plist 或可执行文件")
    }
    let plistBytes = try Data(contentsOf: plistURL)
    let execBytes = try Data(contentsOf: execURL)
    var hasher = SHA256()
    hasher.update(data: Data("plist\n".utf8))
    hasher.update(data: plistBytes)
    hasher.update(data: Data("\nexec\n".utf8))
    hasher.update(data: execBytes)
    if let cd = cdHash ?? Resident.cdHash(of: appURL) {
      hasher.update(data: Data("\ncdhash\n".utf8))
      hasher.update(data: Data(cd.utf8))
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
  }

  // B04: Always re-read actual on-disk LaunchAgent state rather than trusting an in-memory boolean.
  // Returns true ONLY when the daemon on disk is proven NOT referencing targetAppPath (and restored if modified).
  private static func ensureDaemonSafeBeforeDelete(
    targetAppPath: String,
    plistTarget: URL,
    previousPlist: Data?,
    previousSHA: String?,
    expectedNewSHA: String?,
    expectedLabel: String?
  ) -> (safe: Bool, error: String?) {
    let normTarget = URL(fileURLWithPath: targetAppPath).resolvingSymlinksInPath().path
    switch Resident.plistStatus(at: plistTarget) {
    case .absent:
      if previousPlist != nil {
        // Daemon plist unexpectedly vanished while we expected a previous plist -> uncertain!
        return (false, "原登录守护配置丢失，状态不确定，已保留新应用避免断链")
      }
      return (true, nil)
    case .unreadableOrUnsafe(let why):
      return (false, "\(why)，无法确认守护引用，已保留新应用")
    case .readable(let curData, let curAppPath):
      let curSHA = SHA256.hash(data: curData).map { String(format: "%02x", $0) }.joined()
      let curNorm = curAppPath.map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }
      let pointsToTarget = (curNorm == normTarget || curAppPath == targetAppPath)
      if let previousSHA, curSHA == previousSHA, !pointsToTarget {
        return (true, nil)
      }
      if !pointsToTarget && previousPlist == nil {
        return (true, nil)
      }
      // If on-disk plist matches our expectedNewSHA OR points directly to our staged targetAppPath,
      // attempt conditional restore to previousPlist ONLY when it matches our transaction!
      let matchesOurWrite = (expectedNewSHA != nil && curSHA == expectedNewSHA)
        || (expectedNewSHA == nil && pointsToTarget)
      if matchesOurWrite {
        guard let previousPlist else {
          return (false, "守护仍引用新应用且缺少原守护备份，已保留新应用避免断链")
        }
        let prevActualSHA = SHA256.hash(data: previousPlist).map { String(format: "%02x", $0) }.joined()
        if let previousSHA, prevActualSHA != previousSHA {
          return (false, "原守护备份摘要不符，拒绝恢复并保留新应用")
        }
        guard let info = try? PropertyListSerialization.propertyList(from: previousPlist, format: nil) as? Node,
          info["Label"] as? String == (expectedLabel ?? Resident.label),
          let args = info["ProgramArguments"] as? [String], args.count >= 5
        else {
          return (false, "原守护备份结构异常，拒绝恢复并保留新应用")
        }
        do {
          try Resident.writePlistAtomically(previousPlist, to: plistTarget)
          // Re-read & re-verify on disk!
          if case .readable(let verifiedData, let verifiedPath) = Resident.plistStatus(at: plistTarget),
            verifiedData == previousPlist
          {
            let vNorm = verifiedPath.map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }
            if vNorm != normTarget && verifiedPath != targetAppPath {
              return (true, nil)
            }
          }
          return (false, "原守护恢复后复核失败，已保留新应用避免断链")
        } catch {
          return (false, "原守护恢复失败（\(error.localizedDescription)），已保留新应用")
        }
      }
      if pointsToTarget {
        return (false, "检测到守护配置已被外部修改且仍引用新应用，拒绝覆盖并保留新应用")
      }
      // Plist was externally changed to point to something else entirely — do NOT overwrite plist,
      // and treat rollback as uncertain so caller preserves record & warns user!
      return (false, "检测到守护配置已被外部修改，拒绝覆盖并保留现场")
    }
  }

  // B05: Unified strict ownership proof required by EVERY deletion path before removing a staged app.
  static func verifyOwnedRemovalTarget(
    appPath: String,
    installParent: String,
    expectedBundleID: String,
    expectedVersion: String,
    expectedBuild: Int,
    expectedDigest: String?,
    expectedCDHash: String?,
    previousAppPath: String?,
    plistTarget: URL,
    allowIsolatedParent: Bool = isolatedTestMode
  ) throws -> URL {
    let targetURL = URL(fileURLWithPath: appPath)
    let parentURL = URL(fileURLWithPath: installParent)
    // 1. Trusted install parent directory
    if !allowIsolatedParent {
      _ = try Resident.installDirectory(parentURL)
    } else if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(parentURL) {
      throw Problem("候选隔离模式禁止操作生产安装目录")
    }
    let resolvedParent = parentURL.resolvingSymlinksInPath()
    let expectedName = "IPExitStabilizer-macOS-" + expectedVersion + ".app"
    // 2. Target path & non-symlink entity check
    var lst = stat()
    guard lstat(targetURL.path, &lst) == 0 else {
      throw Problem("待删除目标不存在")
    }
    guard (lst.st_mode & S_IFMT) == S_IFDIR else {
      throw Problem("待删除目标不是普通应用目录（可能为符号链接），已拒绝删除")
    }
    let resolvedTarget = targetURL.resolvingSymlinksInPath()
    guard resolvedTarget.deletingLastPathComponent().path == resolvedParent.path,
      resolvedTarget.lastPathComponent == expectedName
    else {
      throw Problem("待删除目标路径与受信任父目录或预期版本名不符，已拒绝删除")
    }
    // 3. Not current running app & not original previous app
    let currentRunningApp = Bundle.main.bundleURL.resolvingSymlinksInPath().path
    guard resolvedTarget.path != currentRunningApp else {
      throw Problem("禁止删除当前正在运行的应用本体")
    }
    if let prev = previousAppPath, !prev.isEmpty {
      let prevResolved = URL(fileURLWithPath: prev).resolvingSymlinksInPath().path
      guard resolvedTarget.path != prevResolved else {
        throw Problem("禁止删除更新前的旧版本应用")
      }
    }
    // 4. Not currently running as another process
    let isRunning = NSWorkspace.shared.runningApplications.contains {
      $0.bundleURL?.resolvingSymlinksInPath().path == resolvedTarget.path
    }
    guard !isRunning else {
      throw Problem("目标版本应用正在运行，已拒绝删除")
    }
    // 5. Bundle ID, RouterVersion, and Build match exactly
    guard let b = Bundle(url: targetURL),
      b.bundleIdentifier == expectedBundleID,
      b.object(forInfoDictionaryKey: "RouterVersion") as? String == expectedVersion,
      Int(b.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") == expectedBuild
    else {
      throw Problem("待删除应用的 Bundle ID、版本号或构建号与本次更新不符，已拒绝删除")
    }
    // 6. Signature/install digest proof from THIS update transaction
    guard let expectedDigest, !expectedDigest.isEmpty else {
      throw Problem("缺少本次更新生成的归属摘要，无法证明删除归属，已拒绝删除")
    }
    let liveCDHash = Resident.cdHash(of: targetURL)
    if let expectedCDHash, !expectedCDHash.isEmpty {
      guard liveCDHash == expectedCDHash else {
        throw Problem("目标应用签名摘要（CDHash）与本次安装记录不符，已拒绝删除")
      }
    }
    let liveDigest = try computeBundleOwnershipDigest(at: targetURL, cdHash: expectedCDHash != nil ? liveCDHash : nil)
    guard liveDigest == expectedDigest else {
      throw Problem("目标应用归属摘要核对失败，可能已被替换，已拒绝删除")
    }
    // 7. Re-read live daemon plist to confirm daemon is NOT referencing targetURL
    switch Resident.plistStatus(at: plistTarget) {
    case .absent:
      break
    case .unreadableOrUnsafe:
      throw Problem("登录守护配置无法安全核实，已拒绝删除目标应用")
    case .readable(_, let regApp):
      if let regApp {
        let regNorm = URL(fileURLWithPath: regApp).resolvingSymlinksInPath().path
        guard regNorm != resolvedTarget.path && regApp != targetURL.path else {
          throw Problem("登录守护仍在引用目标应用，已拒绝删除")
        }
      }
    }
    return targetURL
  }

  static func safelyRemoveStagedApp(
    appPath: String,
    installParent: String,
    expectedBundleID: String,
    expectedVersion: String,
    expectedBuild: Int,
    expectedDigest: String?,
    expectedCDHash: String?,
    previousAppPath: String?,
    plistTarget: URL,
    allowIsolatedParent: Bool = isolatedTestMode
  ) throws {
    // Verify twice right before removal to narrow TOCTOU window and guarantee full ownership proof.
    let verified = try verifyOwnedRemovalTarget(
      appPath: appPath, installParent: installParent, expectedBundleID: expectedBundleID,
      expectedVersion: expectedVersion, expectedBuild: expectedBuild,
      expectedDigest: expectedDigest, expectedCDHash: expectedCDHash,
      previousAppPath: previousAppPath, plistTarget: plistTarget,
      allowIsolatedParent: allowIsolatedParent)
    var lst = stat()
    guard lstat(verified.path, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFDIR else {
      throw Problem("删除前复核目标实体已变化，已拒绝删除")
    }
    try fm.removeItem(at: verified)
  }

  // Verified download cache for "auto_download (manual install)" mode.
  static func cacheDirectory(in stateDir: URL) -> URL {
    stateDir.appendingPathComponent("update_cache")
  }

  func saveVerifiedArchiveToCache(_ archive: Data, in stateDir: URL) throws -> URL {
    let dir = Self.cacheDirectory(in: stateDir)
    try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let dest = dir.appendingPathComponent(file)
    let tmp = dir.appendingPathComponent(".\(file).\(UUID().uuidString).tmp")
    defer { try? fm.removeItem(at: tmp) }
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Problem("无法写入更新缓存") }
    var ok = true
    archive.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { ok = false; return }
      var off = 0
      while off < raw.count {
        let n = write(fd, base.advanced(by: off), raw.count - off)
        if n <= 0 { ok = false; break }
        off += n
      }
    }
    if ok { ok = (fchmod(fd, 0o600) == 0 && fsync(fd) == 0) }
    close(fd)
    guard ok, rename(tmp.path, dest.path) == 0 else { throw Problem("更新缓存原子落盘失败") }
    return dest
  }

  func install(
    proxy: VerifiedProxy,
    internalAuthPassword: String? = nil,
    stateDir: URL,
    allowPreviewChannel: Bool = false,
    parentOverride: URL? = nil,
    plistTarget: URL = Resident.target,
    publicKeyBase64: String = MacUpdate.verifier,
    verifyCodesign: Bool = true,
    verifyArm64: Bool = true,
    preflightCheck: (() throws -> Void)? = nil,
    cancelToken: UpdateCancellationToken? = nil,
    ownerLookup: @escaping (Int) -> PortOwner = UpstreamDiscovery.owner(of:),
    externalOwnerCheck: (() -> String?)? = nil,
    fetchAsset: ((URL, VerifiedProxy) throws -> Data)? = nil,
    registerFn: ((URL, URL) throws -> Void)? = nil,
    onPhase: ((UpdatePhase) -> Void)? = nil
  ) throws -> PendingUpdateRecord {
    guard isAvailable(installedVersion: Self.current, allowPreviewChannel: allowPreviewChannel) else {
      throw Problem("没有可安装的新版或未开启预览版更新通道")
    }
    switch Self.loadPendingState(in: stateDir) {
    case .none: break
    case .corrupt(let msg): throw Problem("更新事务记录损坏（\(msg)），请先点击「恢复未完成更新」或手动清理")
    case .loaded(let existing):
      if existing.blocksNewInstall {
        throw Problem(existing.phase == UpdatePhase.rollbackFailed.rawValue ? "上次更新回滚未完成，禁止启动新更新，请先处理恢复状态" : "已有待处理更新事务，请先完成或撤销")
      }
    }
    let parent: URL
    if let parentOverride {
      if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(parentOverride) {
        throw Problem("候选隔离模式禁止安装到生产目录")
      }
      parent = parentOverride
    } else if RuntimeEnv.isCandidate {
      let cp = RuntimeEnv.candidateInstallParent
      try fm.createDirectory(at: cp, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      parent = cp
    } else {
      parent = try Resident.installDirectory(Bundle.main.bundleURL.deletingLastPathComponent())
    }
    onPhase?(.downloading)
    let archive = try download(
      proxy: proxy, internalAuthPassword: internalAuthPassword,
      publicKeyBase64: publicKeyBase64,
      preflightCheck: preflightCheck, cancelToken: cancelToken,
      ownerLookup: ownerLookup, externalOwnerCheck: externalOwnerCheck,
      fetchAsset: fetchAsset)
    if cancelToken?.isCancelled == true { throw Problem(cancelToken?.reason ?? "下载已中止，未安装") }
    try preflightCheck?()
    onPhase?(.verifying)
    return try unpack(
      archive, in: parent, stateDir: stateDir, plistTarget: plistTarget,
      verifyCodesign: verifyCodesign, verifyArm64: verifyArm64,
      preflightCheck: preflightCheck, cancelToken: cancelToken,
      registerFn: registerFn, onPhase: onPhase)
  }

  func unpack(
    _ archive: Data,
    in parent: URL,
    stateDir: URL,
    plistTarget: URL = Resident.target,
    expectedBundleID: String = Bundle.main.bundleIdentifier ?? RuntimeEnv.productionBundleID,
    currentBuildNumber: Int = MacUpdate.currentBuild,
    currentVersionString: String = MacUpdate.current,
    previousAppPath: String? = Bundle.main.bundleURL.path,
    verifyCodesign: Bool = true,
    verifyArm64: Bool = true,
    preflightCheck: (() throws -> Void)? = nil,
    cancelToken: UpdateCancellationToken? = nil,
    registerFn: ((URL, URL) throws -> Void)? = nil,
    precomputedPlistFn: ((URL) throws -> Data)? = nil,
    postRegisterHook: (() throws -> Void)? = nil,
    onPhase: ((UpdatePhase) -> Void)? = nil
  ) throws -> PendingUpdateRecord {
    if RuntimeEnv.isCandidate && (RuntimeEnv.isProductionPath(parent) || RuntimeEnv.isProductionPath(plistTarget)) {
      throw Problem("候选隔离模式禁止触碰生产安装目录或 LaunchAgent")
    }
    switch Self.loadPendingState(in: stateDir) {
    case .none: break
    case .corrupt(let msg): throw Problem("更新事务记录损坏（\(msg)），禁止叠加安装")
    case .loaded(let existing):
      if existing.blocksNewInstall {
        throw Problem(existing.phase == UpdatePhase.rollbackFailed.rawValue ? "上次更新回滚未完成，禁止叠加安装" : "已有未完成的更新事务")
      }
    }
    func assertStillValid() throws {
      if cancelToken?.isCancelled == true { throw Problem(cancelToken?.reason ?? "更新事务已取消") }
      try preflightCheck?()
    }
    try assertStillValid()
    onPhase?(.verifying)
    let dir = parent.appendingPathComponent(".router-" + UUID().uuidString)
    try fm.createDirectory(
      at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: dir) }
    let zip = dir.appendingPathComponent(file)
    try archive.write(to: zip, options: .withoutOverwriting)
    let zipManifest = try Self.validateZipEntries(zipPath: zip)
    try assertStillValid()
    _ = try Resident.output("/usr/bin/ditto", ["-x", "-k", zip.path, dir.path])
    try Self.validateExtractedTree(at: dir, expectedManifest: zipManifest)
    try assertStillValid()
    let app = dir.appendingPathComponent("IPExitStabilizer.app")
    guard let bundle = Bundle(url: app), bundle.bundleIdentifier == expectedBundleID,
      bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == version.split(separator: "-")[0].description,
      bundle.object(forInfoDictionaryKey: "RouterVersion") as? String == version,
      let nextBuild = Int(bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""),
      nextBuild > currentBuildNumber,
      bundle.executableURL?.lastPathComponent == "IPExitStabilizer"
    else { throw Problem("包标识、版本号或构建号不符") }
    if verifyArm64, let execPath = bundle.executableURL?.path {
      let arch = (try? Resident.output("/usr/bin/lipo", ["-archs", execPath])) ?? ""
      guard arch.split(whereSeparator: \.isWhitespace).contains("arm64") else {
        throw Problem("安装包可执行文件不含 arm64 架构")
      }
    }
    if verifyCodesign {
      _ = try Resident.output("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
    }
    let stagedCDHash = Resident.cdHash(of: app)
    let stagedDigest = try Self.computeBundleOwnershipDigest(at: app, cdHash: stagedCDHash)
    try assertStillValid()
    let dest = parent.appendingPathComponent("IPExitStabilizer-macOS-" + version + ".app")
    guard !fm.fileExists(atPath: dest.path) else {
      throw Problem("此版本已安装（\(dest.lastPathComponent)）")
    }
    let previousPlist = Resident.readRegisteredData(at: plistTarget)
    let previousInfo = previousPlist.flatMap {
      try? PropertyListSerialization.propertyList(from: $0, format: nil) as? Node
    }
    let previousSHA = previousPlist.map {
      SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined()
    }
    let shouldRegister = previousPlist != nil && !RuntimeEnv.isCandidate && (registerFn != nil || Resident.registered)
    let txID = UUID().uuidString
    func makeRecord(
      phase: UpdatePhase,
      expectedNewData: Data? = nil,
      newSHA: String? = nil,
      updated: Bool = false,
      lastError: String? = nil
    ) -> PendingUpdateRecord {
      PendingUpdateRecord(
        txID: txID, phase: phase.rawValue, version: version, build: nextBuild,
        appPath: dest.path, installParent: parent.path, bundleID: expectedBundleID,
        previousVersion: currentVersionString, previousAppPath: previousAppPath,
        previousLaunchAgentLabel: previousInfo?["Label"] as? String,
        previousProgramArguments: previousInfo?["ProgramArguments"] as? [String],
        previousPlistSHA256: previousSHA,
        previousPlistBase64: previousPlist?.base64EncodedString(),
        expectedNewPlistBase64: expectedNewData?.base64EncodedString(),
        newPlistSHA256: newSHA,
        launchAgentUpdated: updated,
        installedAt: Int(Date().timeIntervalSince1970),
        lastError: lastError,
        stagedInstallDigest: stagedDigest,
        stagedCDHash: stagedCDHash,
        activationAttempts: 0)
    }
    // WAL step 1: persist preparing record BEFORE moving the new app bundle into installParent.
    onPhase?(.preparing)
    try Self.savePending(makeRecord(phase: .preparing), in: stateDir)
    do {
      try assertStillValid()
      try fm.moveItem(at: app, to: dest)
    } catch {
      try? fm.removeItem(at: Self.pendingFile(in: stateDir))
      throw error
    }
    var expectedNewData: Data?
    var newPlistSHA: String?
    var daemonUpdatedConfirmed = false
    if shouldRegister {
      do {
        onPhase?(.registering)
        if let precomputedPlistFn {
          expectedNewData = try precomputedPlistFn(dest)
        } else if registerFn == nil {
          expectedNewData = try Resident.buildPlistData(for: dest).data
        }
        if let d = expectedNewData {
          newPlistSHA = SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
        }
        try Self.savePending(makeRecord(phase: .registering, expectedNewData: expectedNewData, newSHA: newPlistSHA, updated: false), in: stateDir)
        try assertStillValid()
        if let registerFn {
          try registerFn(dest, plistTarget)
        } else if let d = expectedNewData {
          try Resident.writePlistAtomically(d, to: plistTarget)
          guard Resident.registeredAppPath(at: plistTarget) == dest.path else {
            throw Problem("登录守护写后校验失败")
          }
        } else {
          try Resident.register(dest, to: plistTarget)
        }
        guard let written = Resident.readRegisteredData(at: plistTarget) else {
          throw Problem("写后无法安全读取新守护配置")
        }
        let writtenSHA = SHA256.hash(data: written).map { String(format: "%02x", $0) }.joined()
        if let expected = newPlistSHA, writtenSHA != expected {
          throw Problem("写入的登录守护内容与预生成摘要不符")
        }
        newPlistSHA = writtenSHA
        expectedNewData = written
        daemonUpdatedConfirmed = true
        try postRegisterHook?()
      } catch {
        // B04 & B05: NEVER trust an in-memory boolean! Always re-read actual daemon plist on disk
        // and verify strict ownership before touching dest.
        var rollbackErrors = [String]()
        onPhase?(.rollingBack)
        do {
          try Self.savePending(makeRecord(phase: .rollingBack, expectedNewData: expectedNewData, newSHA: newPlistSHA, updated: daemonUpdatedConfirmed, lastError: error.localizedDescription), in: stateDir)
        } catch {
          rollbackErrors.append("回滚中事务记录落盘失败")
        }
        let daemonRes = Self.ensureDaemonSafeBeforeDelete(
          targetAppPath: dest.path, plistTarget: plistTarget,
          previousPlist: previousPlist, previousSHA: previousSHA,
          expectedNewSHA: newPlistSHA, expectedLabel: previousInfo?["Label"] as? String)
        if let derr = daemonRes.error {
          rollbackErrors.append(derr)
        }
        if daemonRes.safe {
          do {
            try Self.safelyRemoveStagedApp(
              appPath: dest.path, installParent: parent.path, expectedBundleID: expectedBundleID,
              expectedVersion: version, expectedBuild: nextBuild,
              expectedDigest: stagedDigest, expectedCDHash: stagedCDHash,
              previousAppPath: previousAppPath, plistTarget: plistTarget)
          } catch {
            rollbackErrors.append("暂存新包清理失败（\(error.localizedDescription)）")
          }
        }
        if !rollbackErrors.isEmpty {
          onPhase?(.rollbackFailed)
          let errJoined = rollbackErrors.joined(separator: "、")
          do {
            try Self.savePending(makeRecord(phase: .rollbackFailed, expectedNewData: expectedNewData, newSHA: newPlistSHA, updated: true, lastError: errJoined), in: stateDir)
          } catch {
            throw Problem("守护切换失败且回滚未完成（\(errJoined)、回滚失败标记落盘失败），请保留现有应用并手动核查")
          }
          throw Problem("守护切换失败且回滚未完成（\(errJoined)），请保留现有应用并手动核查")
        }
        try? fm.removeItem(at: Self.pendingFile(in: stateDir))
        throw Problem("登录守护切换失败，已完整回滚原守护与安装包")
      }
    } else {
      onPhase?(.staged)
      do {
        try Self.savePending(makeRecord(phase: .staged), in: stateDir)
      } catch {
        // B05: Use verified ownership removal even in staged save failure!
        do {
          try Self.safelyRemoveStagedApp(
            appPath: dest.path, installParent: parent.path, expectedBundleID: expectedBundleID,
            expectedVersion: version, expectedBuild: nextBuild,
            expectedDigest: stagedDigest, expectedCDHash: stagedCDHash,
            previousAppPath: previousAppPath, plistTarget: plistTarget)
          try? fm.removeItem(at: Self.pendingFile(in: stateDir))
          throw Problem("事务记录更新失败，已完整清理新包")
        } catch let rmErr as Problem {
          throw rmErr
        } catch {
          throw Problem("事务记录更新失败且新包清理未完成，请手动核查安装目录")
        }
      }
    }
    let finalPhase: UpdatePhase = shouldRegister ? .switchPending : .staged
    let record = makeRecord(phase: finalPhase, expectedNewData: expectedNewData, newSHA: newPlistSHA, updated: daemonUpdatedConfirmed)
    do {
      try Self.savePending(record, in: stateDir)
      onPhase?(finalPhase)
    } catch {
      var rollbackErrors = [String]()
      let daemonRes = Self.ensureDaemonSafeBeforeDelete(
        targetAppPath: dest.path, plistTarget: plistTarget,
        previousPlist: previousPlist, previousSHA: previousSHA,
        expectedNewSHA: newPlistSHA, expectedLabel: previousInfo?["Label"] as? String)
      if let derr = daemonRes.error {
        rollbackErrors.append(derr)
      }
      if daemonRes.safe {
        do {
          try Self.safelyRemoveStagedApp(
            appPath: dest.path, installParent: parent.path, expectedBundleID: expectedBundleID,
            expectedVersion: version, expectedBuild: nextBuild,
            expectedDigest: stagedDigest, expectedCDHash: stagedCDHash,
            previousAppPath: previousAppPath, plistTarget: plistTarget)
        } catch {
          rollbackErrors.append("暂存新包清理失败")
        }
      }
      if !rollbackErrors.isEmpty {
        onPhase?(.rollbackFailed)
        let msg = rollbackErrors.joined(separator: "、")
        do {
          try Self.savePending(makeRecord(phase: .rollbackFailed, expectedNewData: expectedNewData, newSHA: newPlistSHA, updated: daemonUpdatedConfirmed, lastError: msg), in: stateDir)
        } catch {
          throw Problem("无法保存待切换状态且回滚与标记均失败（\(msg)）")
        }
        throw Problem("无法保存待切换状态且回滚未完成（\(msg)）")
      }
      try? fm.removeItem(at: Self.pendingFile(in: stateDir))
      throw Problem("无法保存待切换状态，已完整回滚本次安装")
    }
    if !isolatedTestMode && !RuntimeEnv.isCandidate {
      _ = Resident.syncDesktopShortcut(to: dest)
    }
    return record
  }

  static func pendingFile(in stateDir: URL) -> URL {
    stateDir.appendingPathComponent("pending_update.json")
  }

  static func loadPendingState(in stateDir: URL) -> PendingLoadResult {
    let url = pendingFile(in: stateDir)
    var lst = stat()
    if lstat(url.path, &lst) != 0 {
      return errno == ENOENT ? .none : .corrupt("无法读取事务记录属性")
    }
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { return .corrupt("事务记录不可安全打开或为符号链接") }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0,
      (st.st_mode & S_IFMT) == S_IFREG,
      st.st_uid == getuid(),
      st.st_nlink == 1,
      (st.st_mode & 0o077) == 0,
      st.st_size > 0 && st.st_size <= 262_144
    else { return .corrupt("事务记录类型、权限或体积异常") }
    var data = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while data.count <= 262_144 {
      let n = read(fd, &buf, buf.count)
      if n < 0 { return .corrupt("事务记录读取中断") }
      if n == 0 { break }
      data.append(contentsOf: buf.prefix(n))
    }
    guard let rec = try? JSONDecoder().decode(PendingUpdateRecord.self, from: data),
      !rec.txID.isEmpty, !rec.version.isEmpty, !rec.appPath.isEmpty,
      !rec.bundleID.isEmpty
    else { return .corrupt("事务记录 JSON 损坏或缺少关键字段") }
    if let currentBid = Bundle.main.bundleIdentifier, rec.bundleID != currentBid {
      return .corrupt("事务记录应用标识与当前应用不符")
    }
    return .loaded(rec)
  }

  static func loadPending(in stateDir: URL) -> PendingUpdateRecord? {
    if case .loaded(let rec) = loadPendingState(in: stateDir) { return rec }
    return nil
  }

  // Verify a staged/switchPending app bundle right before handing off on restart or "立即更新并重启".
  static func verifyStagedAppForActivation(
    _ pending: PendingUpdateRecord,
    verifyCodesign: Bool = true,
    verifyArm64: Bool = true,
    allowIsolatedParent: Bool = isolatedTestMode
  ) throws -> URL {
    let targetURL = URL(fileURLWithPath: pending.appPath)
    let parentURL = URL(fileURLWithPath: pending.installParent)
    if !allowIsolatedParent {
      _ = try Resident.installDirectory(parentURL)
    } else if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(parentURL) {
      throw Problem("候选隔离模式禁止激活生产目录应用")
    }
    var lst = stat()
    guard lstat(targetURL.path, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFDIR else {
      throw Problem("待切换的新版本应用不存在或不是普通应用包")
    }
    let resolvedTarget = targetURL.resolvingSymlinksInPath()
    let resolvedParent = parentURL.resolvingSymlinksInPath()
    guard resolvedTarget.deletingLastPathComponent().path == resolvedParent.path,
      resolvedTarget.lastPathComponent == "IPExitStabilizer-macOS-\(pending.version).app"
    else {
      throw Problem("待切换的新版本应用路径异常")
    }
    guard let bundle = Bundle(url: targetURL),
      bundle.bundleIdentifier == pending.bundleID,
      bundle.object(forInfoDictionaryKey: "RouterVersion") as? String == pending.version,
      Int(bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") == pending.build,
      let execURL = bundle.executableURL, execURL.lastPathComponent == "IPExitStabilizer"
    else {
      throw Problem("待切换的新版本应用标识、版本或构建号不符")
    }
    if verifyArm64 {
      let arch = (try? Resident.output("/usr/bin/lipo", ["-archs", execURL.path])) ?? ""
      guard arch.split(whereSeparator: \.isWhitespace).contains("arm64") else {
        throw Problem("待切换的新版本缺少 arm64 架构")
      }
    }
    if verifyCodesign {
      _ = try Resident.output("/usr/bin/codesign", ["--verify", "--deep", "--strict", targetURL.path])
    }
    if let expDigest = pending.stagedInstallDigest, !expDigest.isEmpty {
      let liveCD = Resident.cdHash(of: targetURL)
      if let expCD = pending.stagedCDHash, !expCD.isEmpty {
        guard liveCD == expCD else { throw Problem("待切换的新版本签名摘要已变化") }
      }
      let liveDigest = try computeBundleOwnershipDigest(at: targetURL, cdHash: pending.stagedCDHash != nil ? liveCD : nil)
      guard liveDigest == expDigest else {
        throw Problem("待切换的新版本完整性摘要不符")
      }
    }
    return targetURL
  }

  // Transition pending update to `.activating` before launching the new version.
  // Enforces max 1 auto-activation attempt so a broken new version never loops infinitely.
  static func markActivating(
    in stateDir: URL,
    verifyCodesign: Bool = true,
    verifyArm64: Bool = true,
    allowIsolatedParent: Bool = isolatedTestMode
  ) throws -> (record: PendingUpdateRecord, appURL: URL) {
    guard case .loaded(var rec) = loadPendingState(in: stateDir), rec.needsSwitch else {
      throw Problem("没有可切换的待激活新版本")
    }
    let attempts = rec.activationAttempts ?? 0
    guard attempts < 1 else {
      throw Problem("新版本已尝试激活但未通过启动自检，已阻止重复切换并保留旧版本")
    }
    let appURL = try verifyStagedAppForActivation(
      rec, verifyCodesign: verifyCodesign, verifyArm64: verifyArm64,
      allowIsolatedParent: allowIsolatedParent)
    rec = PendingUpdateRecord(
      txID: rec.txID, phase: UpdatePhase.activating.rawValue, version: rec.version, build: rec.build,
      appPath: rec.appPath, installParent: rec.installParent, bundleID: rec.bundleID,
      previousVersion: rec.previousVersion, previousAppPath: rec.previousAppPath,
      previousLaunchAgentLabel: rec.previousLaunchAgentLabel,
      previousProgramArguments: rec.previousProgramArguments,
      previousPlistSHA256: rec.previousPlistSHA256,
      previousPlistBase64: rec.previousPlistBase64,
      expectedNewPlistBase64: rec.expectedNewPlistBase64,
      newPlistSHA256: rec.newPlistSHA256,
      launchAgentUpdated: rec.launchAgentUpdated,
      installedAt: rec.installedAt,
      lastError: nil,
      stagedInstallDigest: rec.stagedInstallDigest,
      stagedCDHash: rec.stagedCDHash,
      activationAttempts: attempts + 1)
    try savePending(rec, in: stateDir)
    return (rec, appURL)
  }

  // Idempotent crash & failed-boot reconciliation run on startup.
  @discardableResult
  static func reconcileOnStartup(
    in stateDir: URL,
    plistTarget: URL = Resident.target,
    runningVersion: String = current,
    runningBuild: Int = currentBuild,
    runningAppPath: String = Bundle.main.bundleURL.path
  ) -> PendingLoadResult {
    switch loadPendingState(in: stateDir) {
    case .none: return .none
    case .corrupt(let msg): return .corrupt(msg)
    case .loaded(var rec):
      let appExists = fm.fileExists(atPath: rec.appPath)
      let curPlistData = Resident.readRegisteredData(at: plistTarget)
      let curSHA = curPlistData.map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
      func withPhase(_ ph: UpdatePhase, updated: Bool? = nil, err: String? = nil) -> PendingUpdateRecord {
        PendingUpdateRecord(
          txID: rec.txID, phase: ph.rawValue, version: rec.version, build: rec.build,
          appPath: rec.appPath, installParent: rec.installParent, bundleID: rec.bundleID,
          previousVersion: rec.previousVersion, previousAppPath: rec.previousAppPath,
          previousLaunchAgentLabel: rec.previousLaunchAgentLabel,
          previousProgramArguments: rec.previousProgramArguments,
          previousPlistSHA256: rec.previousPlistSHA256,
          previousPlistBase64: rec.previousPlistBase64,
          expectedNewPlistBase64: rec.expectedNewPlistBase64,
          newPlistSHA256: rec.newPlistSHA256,
          launchAgentUpdated: updated ?? rec.launchAgentUpdated,
          installedAt: rec.installedAt,
          lastError: err ?? rec.lastError,
          stagedInstallDigest: rec.stagedInstallDigest,
          stagedCDHash: rec.stagedCDHash,
          activationAttempts: rec.activationAttempts)
      }
      // If we are running the OLD version and the WAL is stuck in `.activating`, the new version failed to complete startup!
      let runningNorm = URL(fileURLWithPath: runningAppPath).resolvingSymlinksInPath().path
      let targetNorm = URL(fileURLWithPath: rec.appPath).resolvingSymlinksInPath().path
      if rec.isActivating && (runningVersion != rec.version || runningBuild != rec.build || runningNorm != targetNorm) {
        // Attempt safe automatic rollback to restore old daemon while keeping old version intact!
        do {
          try rollbackPending(in: stateDir, plistTarget: plistTarget, removeStagedApp: true)
          return .none
        } catch {
          rec = withPhase(.rollbackFailed, err: "新版启动未通过自检，自动回滚未完全完成：\(error.localizedDescription)")
          try? savePending(rec, in: stateDir)
          return .loaded(rec)
        }
      }
      guard rec.isInterrupted else { return .loaded(rec) }
      if rec.phase == UpdatePhase.preparing.rawValue {
        if !appExists && (rec.previousPlistSHA256 == nil || curSHA == rec.previousPlistSHA256) {
          try? fm.removeItem(at: pendingFile(in: stateDir))
          return .none
        }
        if appExists && (rec.previousPlistSHA256 == nil || curSHA == rec.previousPlistSHA256) {
          rec = withPhase(.staged, updated: false, err: "检测到上次安装中断，已转为可清理暂存态")
          try? savePending(rec, in: stateDir)
          return .loaded(rec)
        }
      }
      if rec.phase == UpdatePhase.registering.rawValue || rec.phase == UpdatePhase.rollingBack.rawValue {
        if let expNew = rec.newPlistSHA256, curSHA == expNew, appExists {
          rec = withPhase(.switchPending, updated: true, err: "检测到上次守护切换已写入但未收尾，可激活或撤销")
          try? savePending(rec, in: stateDir)
          return .loaded(rec)
        }
        if let prevSHA = rec.previousPlistSHA256, curSHA == prevSHA {
          rec = withPhase(appExists ? .staged : .completed, updated: false, err: appExists ? "守护未改变，可安全清理暂存新包" : nil)
          if !appExists {
            try? fm.removeItem(at: pendingFile(in: stateDir))
            return .none
          }
          try? savePending(rec, in: stateDir)
          return .loaded(rec)
        }
        rec = withPhase(.rollbackFailed, err: "启动复核发现守护配置与前后摘要均不符，请人工检查后清理记录")
        try? savePending(rec, in: stateDir)
        return .loaded(rec)
      }
      return .loaded(rec)
    }
  }

  static func savePending(_ record: PendingUpdateRecord, in stateDir: URL) throws {
    try fm.createDirectory(at: stateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let url = pendingFile(in: stateDir)
    let tmp = stateDir.appendingPathComponent(".pending_update.\(UUID().uuidString).tmp")
    defer { try? fm.removeItem(at: tmp) }
    let data = try JSONEncoder().encode(record)
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Problem("无法创建更新事务记录") }
    var ok = true
    data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { ok = false; return }
      var offset = 0
      while offset < raw.count {
        let n = write(fd, base.advanced(by: offset), raw.count - offset)
        if n <= 0 { ok = false; break }
        offset += n
      }
    }
    if ok { ok = (fchmod(fd, 0o600) == 0 && fsync(fd) == 0) }
    close(fd)
    guard ok, rename(tmp.path, url.path) == 0 else { throw Problem("更新事务记录落盘失败") }
    let dfd = open(stateDir.path, O_RDONLY | O_DIRECTORY)
    if dfd >= 0 { _ = fsync(dfd); close(dfd) }
  }

  // Called once the newly launched version passes ALL 7 startup health checks (Section 3.6).
  static func confirmActivatedIfCurrent(
    in stateDir: URL,
    runningVersion: String = current,
    runningBuild: Int = currentBuild,
    runningAppPath: String = Bundle.main.bundleURL.path,
    verifyAppPath: Bool = true,
    health: StartupHealthReport? = nil
  ) throws -> Bool {
    guard let pending = loadPending(in: stateDir),
      pending.version == runningVersion,
      pending.build == runningBuild,
      pending.needsSwitch || pending.isActivating
    else { return false }
    if let health, !health.passed {
      throw Problem("新版本启动自检未通过（\(health.detail)），拒绝标记激活完成")
    }
    if verifyAppPath {
      let curPath = URL(fileURLWithPath: runningAppPath).resolvingSymlinksInPath().path
      let expPath = URL(fileURLWithPath: pending.appPath).resolvingSymlinksInPath().path
      guard curPath == expPath else { return false }
    }
    let completed = PendingUpdateRecord(
      txID: pending.txID, phase: UpdatePhase.completed.rawValue,
      version: pending.version, build: pending.build,
      appPath: pending.appPath, installParent: pending.installParent,
      bundleID: pending.bundleID, previousVersion: pending.previousVersion,
      previousAppPath: pending.previousAppPath,
      previousLaunchAgentLabel: pending.previousLaunchAgentLabel,
      previousProgramArguments: pending.previousProgramArguments,
      previousPlistSHA256: pending.previousPlistSHA256,
      previousPlistBase64: nil,
      expectedNewPlistBase64: nil,
      newPlistSHA256: pending.newPlistSHA256,
      launchAgentUpdated: pending.launchAgentUpdated,
      installedAt: Int(Date().timeIntervalSince1970),
      lastError: nil,
      stagedInstallDigest: pending.stagedInstallDigest,
      stagedCDHash: pending.stagedCDHash,
      activationAttempts: pending.activationAttempts)
    try savePending(completed, in: stateDir)
    if !isolatedTestMode && !RuntimeEnv.isCandidate {
      _ = Resident.syncDesktopShortcut(to: URL(fileURLWithPath: runningAppPath))
    }
    return true
  }

  static func rollbackPending(
    in stateDir: URL,
    plistTarget: URL = Resident.target,
    removeStagedApp: Bool = true,
    allowIsolatedParent: Bool = isolatedTestMode
  ) throws {
    let pending: PendingUpdateRecord
    switch loadPendingState(in: stateDir) {
    case .none: throw Problem("没有待切换的新版记录")
    case .corrupt(let msg): throw Problem("更新事务记录损坏（\(msg)），请手动清理事务文件后再重试")
    case .loaded(let r): pending = r
    }
    guard pending.needsSwitch || pending.isActivating || pending.isInterrupted || pending.phase == UpdatePhase.rollbackFailed.rawValue else {
      throw Problem("当前更新事务已完成或无法撤销")
    }
    if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(plistTarget) {
      throw Problem("候选隔离模式禁止修改生产 LaunchAgent")
    }
    // B05 step 1: validate ALL target-app removal ownership criteria BEFORE mutating plist!
    let targetExists = fm.fileExists(atPath: pending.appPath)
    if removeStagedApp && targetExists {
      // Pre-check everything except daemon reference (which we restore in step 2).
      let targetURL = URL(fileURLWithPath: pending.appPath)
      let parentURL = URL(fileURLWithPath: pending.installParent)
      if !allowIsolatedParent {
        _ = try Resident.installDirectory(parentURL)
      } else if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(parentURL) {
        throw Problem("候选隔离模式禁止操作生产目录")
      }
      var lst = stat()
      guard lstat(targetURL.path, &lst) == 0, (lst.st_mode & S_IFMT) == S_IFDIR else {
        throw Problem("待清理暂存包不是普通应用目录，已拒绝删除")
      }
      let resolvedTarget = targetURL.resolvingSymlinksInPath()
      let resolvedParent = parentURL.resolvingSymlinksInPath()
      guard resolvedTarget.deletingLastPathComponent().path == resolvedParent.path,
        resolvedTarget.lastPathComponent == "IPExitStabilizer-macOS-\(pending.version).app"
      else {
        throw Problem("待清理目标路径或版本名不符，已拒绝删除")
      }
      guard resolvedTarget.path != Bundle.main.bundleURL.resolvingSymlinksInPath().path else {
        throw Problem("禁止删除当前正在运行的应用")
      }
      if let prev = pending.previousAppPath, !prev.isEmpty {
        guard resolvedTarget.path != URL(fileURLWithPath: prev).resolvingSymlinksInPath().path else {
          throw Problem("禁止删除更新前旧版本应用")
        }
      }
      let running = NSWorkspace.shared.runningApplications.contains {
        $0.bundleURL?.resolvingSymlinksInPath().path == resolvedTarget.path
      }
      guard !running else {
        throw Problem("目标版本正在运行，已拒绝撤销与删除")
      }
      guard let b = Bundle(url: targetURL),
        b.bundleIdentifier == pending.bundleID,
        b.object(forInfoDictionaryKey: "RouterVersion") as? String == pending.version,
        Int(b.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") == pending.build
      else {
        throw Problem("待清理应用无法解析或标识/版本/构建号不符，已拒绝删除")
      }
      guard let expectedDigest = pending.stagedInstallDigest, !expectedDigest.isEmpty else {
        throw Problem("更新记录缺少安装归属摘要，无法证明目标应用归属，已拒绝删除")
      }
      let liveCD = Resident.cdHash(of: targetURL)
      if let expCD = pending.stagedCDHash, !expCD.isEmpty, liveCD != expCD {
        throw Problem("待清理应用签名摘要与本次更新不符，已拒绝删除")
      }
      let liveDigest = try computeBundleOwnershipDigest(at: targetURL, cdHash: pending.stagedCDHash != nil ? liveCD : nil)
      guard liveDigest == expectedDigest else {
        throw Problem("待清理应用归属摘要不符（可能已被替换），已拒绝删除")
      }
    }
    // B04 step 2: ALWAYS inspect actual on-disk LaunchAgent (never rely solely on launchAgentUpdated bool!).
    let needsDaemonCheck = pending.launchAgentUpdated
      || pending.previousPlistSHA256 != nil
      || pending.newPlistSHA256 != nil
      || (Resident.registeredAppPath(at: plistTarget).map {
        URL(fileURLWithPath: $0).resolvingSymlinksInPath().path
          == URL(fileURLWithPath: pending.appPath).resolvingSymlinksInPath().path
      } ?? false)
    if needsDaemonCheck {
      let prevData = pending.previousPlistBase64.flatMap { Data(base64Encoded: $0) }
      let daemonRes = ensureDaemonSafeBeforeDelete(
        targetAppPath: pending.appPath, plistTarget: plistTarget,
        previousPlist: prevData, previousSHA: pending.previousPlistSHA256,
        expectedNewSHA: pending.newPlistSHA256, expectedLabel: pending.previousLaunchAgentLabel)
      guard daemonRes.safe else {
        throw Problem(daemonRes.error ?? "守护状态未确认恢复，已拒绝覆盖并保留新应用")
      }
    }
    // B05 step 3: ONLY remove staged app after LaunchAgent is re-verified safe AND re-confirming ownership right before unlink!
    if removeStagedApp && targetExists {
      try safelyRemoveStagedApp(
        appPath: pending.appPath, installParent: pending.installParent,
        expectedBundleID: pending.bundleID, expectedVersion: pending.version,
        expectedBuild: pending.build, expectedDigest: pending.stagedInstallDigest,
        expectedCDHash: pending.stagedCDHash, previousAppPath: pending.previousAppPath,
        plistTarget: plistTarget, allowIsolatedParent: allowIsolatedParent)
    }
    try fm.removeItem(at: pendingFile(in: stateDir))
    if !isolatedTestMode && !RuntimeEnv.isCandidate,
      let prev = pending.previousAppPath, !prev.isEmpty
    {
      _ = Resident.syncDesktopShortcut(to: URL(fileURLWithPath: prev))
    }
  }

  static func clearCorruptPending(in stateDir: URL) throws {
    let url = pendingFile(in: stateDir)
    guard fm.fileExists(atPath: url.path) else { return }
    let backup = stateDir.appendingPathComponent("pending_update.corrupt.\(Int(Date().timeIntervalSince1970))")
    try fm.moveItem(at: url, to: backup)
  }
}
