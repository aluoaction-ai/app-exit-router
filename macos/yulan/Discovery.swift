import AppKit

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
        guard ["yaml", "yml"].contains(url.pathExtension.lowercased()),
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
            of: "(?m)^proxies:[ \\t]*", options: .regularExpression) != nil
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
