import AppKit
import CryptoKit

struct LocalSource {
  let label: String
  let file: URL

  static func discover(
    in root: URL = fm.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Application Support")
  ) -> [LocalSource] {
    let vendors = [
      ("Clash Verge Rev", "io.github.clash-verge-rev.clash-verge-rev"),
      ("阡陌星云", "com.qianmoltd.qianmo"),
      ("FlClash", "com.follow.clash"),
      ("Mihomo Party", "mihomo-party"), ("Clash Party", "clash-party"),
      ("Clash Mi", "com.github.clashmi"), ("ClashX", "com.west2online.ClashX"),
      ("ClashX Pro", "com.west2online.ClashXPro"),
    ]
    var found = [LocalSource]()
    for (name, folder) in vendors {
      let base = root.appendingPathComponent(folder)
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
          let handle = try? FileHandle(forReadingFrom: url)
        else { continue }
        defer { try? handle.close() }
        guard let bytes = try? handle.read(upToCount: 65536),
          String(decoding: bytes, as: UTF8.self).range(
            of: "(?m)(?:^proxies|\"proxies\"):[ \\t]*", options: .regularExpression) != nil
        else { continue }
        index += 1
        let title = url.lastPathComponent == "clash-verge.yaml" ? "当前生成配置" : "本地候选 \(index)"
        found.append(LocalSource(label: "\(name) · \(title)", file: url))
        if index >= 32 { break }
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
  let file: URL
  let vendor: String
  let title: String
  let active: Bool
  let nodes: [String: Node]
  var id: String { Self.digest(Data(file.path.utf8)) }
  static func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }
  static func usable(_ imported: [String: Node]) -> [String: Node] {
    imported.filter { name, node in
      name.count <= 180 && !name.contains("://") && !name.contains("\0") && Market.code(name) != nil
        && (try? Binding(name, node)) != nil
    }
  }
  // Only project non-sensitive profile metadata. Never send a profile URL to WebKit.
  static func profiles(_ base: URL) -> [(URL, String, Bool)] {
    let index = base.appendingPathComponent("profiles.yaml")
    guard index.resolvingSymlinksInPath().path == index.path,
      let size = (try? index.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size <= 2_097_152
    else { return [] }
    let script = """
      x=YAML.safe_load(File.read(ARGV[0]))
      puts JSON.generate(x.fetch('items').select{|a| %w[local remote].include?(a['type'])}.map{|a| [a['file'],a['name'],a['uid']==x['current']]})
      """
    guard
      let raw = try? Resident.output(
        "/usr/bin/ruby", ["--disable-gems", "-ryaml", "-rjson", "-e", script, index.path]),
      let rows = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [[Any]]
    else { return [] }
    return rows.compactMap { row in
      guard row.count == 3, let name = row[0] as? String, !name.contains("/"), !name.hasPrefix(".")
      else { return nil }
      let path = base.appendingPathComponent("profiles").appendingPathComponent(name)
      guard path.resolvingSymlinksInPath().path == path.path else { return nil }
      let title = row[1] as? String ?? ""
      let safe = title.range(of: "^[\\p{L}\\p{N} _.-]{1,36}$", options: .regularExpression) != nil
      return (path, safe ? title : "本地订阅", row[2] as? Bool == true)
    }
  }
  static func scan(
    in root: URL = fm.homeDirectoryForCurrentUser.appendingPathComponent(
      "Library/Application Support")
  ) -> [Subscription] {
    let clash = root.appendingPathComponent("io.github.clash-verge-rev.clash-verge-rev")
    let profiles = profiles(clash)
    var found = [Subscription]()
    var seen = Set<String>()
    func add(_ file: URL, _ vendor: String, _ title: String, _ active: Bool) {
      guard let list = try? readNodes(file, strict: true) else { return }
      let safe = usable(list)
      guard !safe.isEmpty,
        let json = try? JSONSerialization.data(withJSONObject: safe, options: .sortedKeys),
        seen.insert(vendor + digest(json)).inserted
      else { return }
      found.append(
        Subscription(file: file, vendor: vendor, title: title, active: active, nodes: safe))
    }
    for item in profiles.sorted(by: { $0.2 && !$1.2 }).prefix(32) {
      add(item.0, "Clash Verge Rev", item.1, item.2)
    }
    for local in LocalSource.discover(in: root).sorted(by: { $0.file.path < $1.file.path }) {
      let isClash = local.file.path.hasPrefix(clash.path + "/")
      if isClash && !profiles.isEmpty { continue }
      let vendor = local.label.components(separatedBy: " · ")[0]
      add(
        local.file, vendor, "本地订阅 " + String(found.filter { $0.vendor == vendor }.count + 1), false)
    }
    return found
  }
}
