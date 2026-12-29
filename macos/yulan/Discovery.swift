import AppKit
import CryptoKit

struct LocalSource {
  let label: String
  let file: URL

  static func discover(
    in root: URL? = nil, dotConfig: URL? = nil
  ) -> [LocalSource] {
    if root == nil && (RuntimeEnv.isCandidate || !RuntimeEnv.allowProductionSources) {
      return []
    }
    let vendorsAppSupport = [
      ("Clash Verge Rev", "io.github.clash-verge-rev.clash-verge-rev"),
      ("阡陌星云", "com.qianmoltd.qianmo"),
      ("FlClash", "com.follow.clash"),
      ("Mihomo Party", "mihomo-party"), ("Clash Party", "clash-party"),
      ("Clash Nyanpasu", "clash-nyanpasu"), ("Sparkle", "sparkle"),
      ("Clash Mi", "com.github.clashmi"), ("ClashX", "com.west2online.ClashX"),
      ("ClashX Pro", "com.west2online.ClashXPro"),
    ]
    let vendorsDotConfig = [
      ("ClashX", "clash"),
      ("Clash Verge Rev", "io.github.clash-verge-rev.clash-verge-rev"),
      ("Clash Verge Rev", "clash-verge"),
      ("Mihomo Party", "mihomo-party"),
      ("Clash Nyanpasu", "clash-nyanpasu"),
      ("Sparkle", "sparkle"),
      ("FlClash", "flclash"),
    ]
    let home = fm.homeDirectoryForCurrentUser
    // With a supplied fixture root never fall through to the user's home.
    var searchRoots = [(root ?? home.appendingPathComponent("Library/Application Support"), vendorsAppSupport)]
    if let config = dotConfig ?? (root == nil ? home.appendingPathComponent(".config") : nil) {
      searchRoots.append((config, vendorsDotConfig))
    }
    var found = [LocalSource]()
    var seenPaths = Set<String>()
    for (rootDir, vendors) in searchRoots {
      for (name, folder) in vendors {
        let base = rootDir.appendingPathComponent(folder)
        guard base.resolvingSymlinksInPath().path == base.path,
          let files = fm.enumerator(
            at: base,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey],
            options: [.skipsHiddenFiles, .skipsPackageDescendants])
        else { continue }
        var index = 0
        for case let url as URL in files {
          if files.level > 4
            || ["logs", "ruleset", "cache", "webview"].contains(url.lastPathComponent.lowercased())
          {
            files.skipDescendants()
            continue
          }
          guard ["yaml", "yml", "json"].contains(url.pathExtension.lowercased()),
            !["verge.yaml", "profiles.yaml", "clash-verge-check.yaml", "dns_config.yaml"].contains(
              url.lastPathComponent),
            let info = try? url.resourceValues(forKeys: [
              .isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey,
            ]),
            info.isSymbolicLink == false, info.isRegularFile == true,
            (info.fileSize ?? 0) <= 8_388_608,
            url.resolvingSymlinksInPath().path.hasPrefix(base.path + "/"),
            !seenPaths.contains(url.path),
            let handle = try? FileHandle(forReadingFrom: url)
          else { continue }
          defer { try? handle.close() }
          guard let bytes = try? handle.read(upToCount: 65536),
            String(decoding: bytes, as: UTF8.self).range(
              of: "(?m)(?:^proxies|\"proxies\"):[ \\t]*", options: .regularExpression) != nil
          else { continue }
          seenPaths.insert(url.path)
          index += 1
          let title = url.lastPathComponent == "clash-verge.yaml" ? "当前生成配置" : "本地候选 \(index)"
          found.append(LocalSource(label: "\(name) · \(title)", file: url))
          if index >= 32 { break }
        }
      }
    }
    return found
  }
  static func choose(_ slot: Int) throws -> URL? {
    let sources = discover()
    guard !sources.isEmpty else { throw Problem("未找到含独立节点的本地 YAML，请手动选择文件") }
    let alert = NSAlert()
    alert.messageText = "导入到通道 \(slot+1)"
    alert.informativeText = "仅读取选定文件中的独立节点。不会执行订阅脚本或修改原客户端，文件路径仅在本次会话保留。"
    let menu = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 320, height: 28))
    menu.addItems(withTitles: sources.map { $0.label })
    alert.accessoryView = menu
    alert.addButton(withTitle: "取消")
    alert.addButton(withTitle: "导入")
    guard alert.runModal() == .alertSecondButtonReturn,
      sources.indices.contains(menu.indexOfSelectedItem)
    else { return nil }
    return sources[menu.indexOfSelectedItem].file
  }
}

enum Market {
  static let codes = Set(Locale.Region.isoRegions.map { $0.identifier }.filter { $0.count == 2 })
  static func valid(_ code: String) -> Bool { codes.contains(code) }
  static func label(_ code: String) -> String {
    let special = ["HK": "香港", "TW": "台湾", "MO": "澳门"]
    return special[code] ?? Locale(identifier: "zh_Hans").localizedString(forRegionCode: code)
      ?? code
  }
  static let aliases = [
    "JP": ["日本", "东京", "大阪", "东京", "東京", "Japan", "Tokyo", "Osaka"],
    "US": ["美国", "美國", "洛杉矶", "西雅图", "美西", "美东", "United States", "USA"],
    "HK": ["香港", "Hong Kong", "HongKong"], "TW": ["台灣", "台湾", "台北", "Taiwan"],
    "SG": ["新加坡", "狮城", "Singapore"], "KR": ["韩国", "韓國", "首尔", "Korea"],
    "GB": ["英国", "英國", "伦敦", "London", "United Kingdom", "UK"],
    "DE": ["德国", "德國", "Germany"], "CA": ["加拿大", "Canada"], "AU": ["澳大利亚", "澳洲", "Australia"],
    "FR": ["法国", "France"], "NL": ["荷兰", "Netherlands"], "IN": ["印度", "India"],
    "MO": ["澳门", "澳門"], "TH": ["泰国", "Thailand"], "VN": ["越南", "Vietnam"],
    "TR": ["土耳其", "Turkey"], "IT": ["意大利", "Italy"], "RU": ["俄罗斯", "Russia"],
  ]
  static func code(_ name: String) -> String? {
    let flags = Set(
      name.compactMap { c -> String? in
        let points = c.unicodeScalars.map { $0.value }
        guard points.count == 2, points.allSatisfy({ (0x1F1E6...0x1F1FF).contains($0) }) else {
          return nil
        }
        return String(decoding: points.map { UInt8($0 - 0x1F1E6 + 65) }, as: UTF8.self)
      }.filter(valid))
    if !flags.isEmpty { return flags.count == 1 ? flags.first : nil }
    let words = Set(name.uppercased().split { !$0.isASCII || !$0.isLetter }.map(String.init))
    let matches = aliases.filter { id, keys in
      words.contains(id)
        || keys.contains { key in
          key.count <= 3 && key.first?.isASCII == true
            ? words.contains(key) : name.localizedCaseInsensitiveContains(key)
        }
    }
    return matches.count == 1 ? matches.first?.key : nil
  }
}

struct Subscription {
  let idOverride: String?
  let file: URL
  let vendor: String
  let title: String
  let active: Bool
  let nodes: [String: Node]
  let quotaText: String
  let expireText: String
  let quotaExhausted: Bool
  let isSavedVault: Bool
  let kind: String
  let maskedHint: String
  let lastRefreshError: String
  var aliasIDs: [String]

  init(
    idOverride: String? = nil,
    file: URL, vendor: String, title: String, active: Bool, nodes: [String: Node],
    quotaText: String = "", expireText: String = "", quotaExhausted: Bool = false,
    isSavedVault: Bool = false, kind: String = "discovered",
    maskedHint: String = "", lastRefreshError: String = "", aliasIDs: [String] = []
  ) {
    self.idOverride = idOverride
    self.file = file
    self.vendor = vendor
    self.title = title
    self.active = active
    self.nodes = nodes
    self.quotaText = quotaText
    self.expireText = expireText
    self.quotaExhausted = quotaExhausted
    self.isSavedVault = isSavedVault
    self.kind = kind
    self.maskedHint = maskedHint
    self.lastRefreshError = lastRefreshError
    self.aliasIDs = aliasIDs
  }

  var id: String { idOverride ?? Self.digest(Data(file.path.utf8)) }
  static func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }
  static func usable(_ imported: [String: Node]) -> [String: Node] {
    imported.filter { name, node in
      name.count <= 180 && !name.contains("://") && !name.contains("\0") && Market.code(name) != nil
        && (try? Binding(name, node)) != nil
    }
  }
  static func formatBytes(_ bytes: Int64) -> String {
    if bytes <= 0 { return "0 B" }
    let gb = Double(bytes) / 1_073_741_824.0
    if gb >= 1 { return String(format: "%.1f GB", gb) }
    let mb = Double(bytes) / 1_048_576.0
    return String(format: "%.0f MB", max(1, mb))
  }
  static func quotaSummary(upload: Int64, download: Int64, total: Int64, expire: Int64) -> (
    quota: String, expiry: String, exhausted: Bool
  ) {
    var quota = ""
    var expiry = ""
    var exhausted = false
    if total > 0 {
      let (sum, overflow) = max(0, upload).addingReportingOverflow(max(0, download))
      let used = overflow ? Int64.max : sum
      let pct = used >= total ? 100 : Int((Double(used) / Double(total)) * 100.0)
      quota = "已用 \(formatBytes(used)) / \(formatBytes(total)) (\(pct)%)"
      if used >= total { exhausted = true }
    }
    if expire > 0 {
      let date = Date(timeIntervalSince1970: TimeInterval(expire))
      let fmt = DateFormatter()
      fmt.dateFormat = "yyyy-MM-dd"
      expiry = "到期 " + fmt.string(from: date)
      if date < Date() { exhausted = true }
    }
    return (quota, expiry, exhausted)
  }
  // Only project non-sensitive profile metadata & integer quota counters. Never send a profile URL to WebKit.
  static func profiles(_ base: URL) -> [(file: URL, title: String, active: Bool, quota: String, expiry: String, exhausted: Bool)] {
    let index = base.appendingPathComponent("profiles.yaml")
    guard index.resolvingSymlinksInPath().path == index.path,
      let size = (try? index.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size <= 2_097_152
    else { return [] }
    let script = """
      x=YAML.safe_load(File.read(ARGV[0]))
      puts JSON.generate(x.fetch('items').select{|a| %w[local remote].include?(a['type'])}.map{|a|
        e = a['extra'].is_a?(Hash) ? a['extra'] : {}
        [a['file'], a['name'], a['uid']==x['current'], e['upload'].to_i, e['download'].to_i, e['total'].to_i, e['expire'].to_i]
      })
      """
    guard
      let raw = try? Resident.output(
        "/usr/bin/ruby", ["--disable-gems", "-ryaml", "-rjson", "-e", script, index.path]),
      let rows = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [[Any]]
    else { return [] }
    return rows.compactMap { row in
      guard row.count >= 3, let name = row[0] as? String, !name.contains("/"), !name.hasPrefix(".")
      else { return nil }
      let path = base.appendingPathComponent("profiles").appendingPathComponent(name)
      guard path.resolvingSymlinksInPath().path == path.path else { return nil }
      let rawTitle = row[1] as? String ?? ""
      let trimmedTitle = rawTitle.trimmingCharacters(in: .whitespacesAndNewlines)
      let safe = !trimmedTitle.isEmpty && trimmedTitle.count <= 48
        && !trimmedTitle.contains("://")
        && !trimmedTitle.unicodeScalars.contains(where: {
          CharacterSet.controlCharacters.contains($0) || CharacterSet.newlines.contains($0)
        })
      let ul = (row.count > 3 ? (row[3] as? NSNumber)?.int64Value : nil) ?? 0
      let dl = (row.count > 4 ? (row[4] as? NSNumber)?.int64Value : nil) ?? 0
      let tot = (row.count > 5 ? (row[5] as? NSNumber)?.int64Value : nil) ?? 0
      let exp = (row.count > 6 ? (row[6] as? NSNumber)?.int64Value : nil) ?? 0
      let q = quotaSummary(upload: ul, download: dl, total: tot, expire: exp)
      return (path, safe ? trimmedTitle : "本地订阅", row[2] as? Bool == true, q.quota, q.expiry, q.exhausted)
    }
  }
  static func scan(
    in root: URL? = nil, dotConfig: URL? = nil
  ) -> [Subscription] {
    if root == nil && (RuntimeEnv.isCandidate || !RuntimeEnv.allowProductionSources) {
      return []
    }
    let effectiveRoot = root ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
    let clash = effectiveRoot.appendingPathComponent("io.github.clash-verge-rev.clash-verge-rev")
    let profiles = profiles(clash)
    var found = [Subscription]()
    var seenIndex = [String: Int]()
    func add(
      _ file: URL, _ vendor: String, _ title: String, _ active: Bool,
      quota: String = "", expiry: String = "", exhausted: Bool = false
    ) {
      guard let list = try? readNodes(file, strict: true) else { return }
      let safe = usable(list)
      guard !safe.isEmpty,
        let json = try? JSONSerialization.data(withJSONObject: safe, options: .sortedKeys)
      else { return }
      let dedupeKey = vendor + digest(json)
      if let existingIdx = seenIndex[dedupeKey] {
        // Preserve the deduped file's path digest as an alias ID so legacy policy.json
        // referencing e.g. com.qianmoltd.qianmo/config.yaml still restores seamlessly!
        let altID = Self.digest(Data(file.path.utf8))
        if found[existingIdx].id != altID && !found[existingIdx].aliasIDs.contains(altID) {
          found[existingIdx].aliasIDs.append(altID)
        }
        return
      }
      seenIndex[dedupeKey] = found.count
      found.append(
        Subscription(
          file: file, vendor: vendor, title: title, active: active, nodes: safe,
          quotaText: quota, expireText: expiry, quotaExhausted: exhausted))
    }
    for item in profiles.sorted(by: { $0.active && !$1.active }).prefix(32) {
      add(item.file, "Clash Verge Rev", item.title, item.active,
          quota: item.quota, expiry: item.expiry, exhausted: item.exhausted)
    }
    // Prefer profile source YAMLs before generated config.yaml files.
    let locals = LocalSource.discover(in: root, dotConfig: dotConfig).sorted { a, b in
      let aProf = a.file.path.contains("/profiles/")
      let bProf = b.file.path.contains("/profiles/")
      if aProf != bProf { return aProf && !bProf }
      return a.file.path < b.file.path
    }
    for local in locals {
      let isClash = local.file.path.hasPrefix(clash.path + "/")
      if isClash && !profiles.isEmpty { continue }
      let vendor = local.label.components(separatedBy: " · ")[0]
      let baseName = local.file.lastPathComponent.lowercased()
      let title: String
      if baseName == "config.yaml" || baseName == "clash-verge.yaml" {
        title = "当前生成配置"
      } else {
        title = "本地订阅 " + String(found.filter { $0.vendor == vendor }.count + 1)
      }
      add(local.file, vendor, title, false)
    }
    return found
  }
}
