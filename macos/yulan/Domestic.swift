import AppKit
import Security

struct DomesticApp {
  let name, id, team: String
  let url: URL?
  let preset: Bool
  var key: String { id + "@" + team }
  func enabled(_ profile: Profile) -> Bool {
    profile.localApps?[key] ?? (preset ? profile.localApps?[id] ?? true : false)
  }
  static let defaults = [
    ("微信", "com.tencent.xinWeChat", "5A4RE8SF68"),
    ("QQ", "com.tencent.qq", "FN2V63AD2J"),
    ("钉钉", "com.alibaba.DingTalkMac", "XN6U3EV979"),
    ("飞书", "com.electron.lark", "XY6NLV7YTS"),
    ("网易云音乐", "com.netease.163music", "43B53CMF9D"),
    ("QQ 音乐", "com.tencent.QQMusicMac", ""),
  ]
  static func candidate(_ name: String, _ id: String, _ languages: [String], _ schemes: [String])
    -> Bool
  {
    let lower = (name + " " + id).lowercased()
    guard !id.hasPrefix("com.apple."),
      !schemes.contains(where: { ["http", "https"].contains($0.lowercased()) }),
      ![
        "chatgpt", "openai", "codex", "anthropic", "claude", "google", "gemini", "antigravity",
        "chrome", "chromium", "quark", "browser", "webkit", "firefox", "brave", "edge", "safari",
        "vivaldi", "opera", "thebrowser", "浏览器", "夸克", "clash", "vpn", "mihomo", "router-preview",
      ].contains(where: lower.contains)
    else { return false }
    return name.range(of: "[一-鿿]", options: .regularExpression) != nil
      || languages.contains(where: {
        let code = $0.lowercased().replacingOccurrences(of: "_", with: "-")
        return code.hasPrefix("zh-hans") || code == "zh-cn" || code == "zh"
      })
  }
  static func signature(_ url: URL) -> (String, String)? {
    var code: SecStaticCode?
    var info: CFDictionary?
    guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == 0, let code,
      SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        == 0,
      let d = info as? Node, let id = d[kSecCodeInfoIdentifier as String] as? String,
      let team = d[kSecCodeInfoTeamIdentifier as String] as? String,
      team.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil
    else { return nil }
    return (id, team)
  }
  static var placeholders: [DomesticApp] {
    defaults.map { DomesticApp(name: $0.0, id: $0.1, team: $0.2, url: nil, preset: true) }
  }
  static func scan(_ running: [URL], approved: Set<String>? = nil) -> [DomesticApp] {
    var items = placeholders
    var paths = running
    let roots = [
      URL(fileURLWithPath: "/Applications"),
      fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications"),
      URL(fileURLWithPath: Resident.mounted),
    ]
    for root in roots where approved == nil {
      let entries =
        (try? fm.contentsOfDirectory(
          at: root, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)) ?? []
      paths += entries.filter { $0.pathExtension == "app" }
    }
    var seen = Set<String>()
    for raw in paths {
      let file = raw.resolvingSymlinksInPath()
      guard file.pathExtension == "app", !file.path.contains(".app/Contents/"),
        let b = Bundle(url: file), let id = b.bundleIdentifier, approved?.contains(id) != false, !seen.contains(id),
        id.range(of: "^[a-zA-Z0-9._-]{1,180}$", options: .regularExpression) != nil
      else { continue }
      let index = defaults.firstIndex { $0.1 == id }
      let name = String(
        ((b.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
          ?? file.deletingPathExtension().lastPathComponent).prefix(64))
      let schemes = (b.infoDictionary?["CFBundleURLTypes"] as? [Node] ?? []).flatMap {
        $0["CFBundleURLSchemes"] as? [String] ?? []
      }
      guard
        index != nil
          || candidate(name, id, b.localizations + [b.developmentLocalization ?? ""], schemes),
        let (signedID, team) = signature(file), signedID == id
      else { continue }
      if let index {
        let entry = defaults[index]
        guard entry.2.isEmpty || entry.2 == team else { continue }
        items[index] = DomesticApp(name: entry.0, id: id, team: team, url: file, preset: true)
      } else {
        items.append(DomesticApp(name: name, id: id, team: team, url: file, preset: false))
      }
      seen.insert(id)
    }
    return items
  }
  // Require both the registered bundle and a running process signed by its team.
  static func allows(_ path: String, _ pid: Int32, _ entries: [DomesticApp]) -> Bool {
    guard pid > 0,
      let app = entries.first(where: { item in
        guard let root = item.url else { return false }
        return path.hasPrefix(root.path + "/Contents/MacOS/")
          || path.hasPrefix(root.path + "/Contents/Frameworks/")
      }), let root = app.url, let (id, team) = signature(root), team == app.team, id == app.id
    else { return false }
    var guest: SecCode?
    var req: SecRequirement?
    let attrs = [kSecGuestAttributePid as String: pid] as CFDictionary
    // App Store distribution certificates need not put the app's team in the leaf OU.
    // Match signed team metadata on the running process and validate Apple's anchor.
    let rule = "anchor apple generic"
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == 0, let guest,
      SecRequirementCreateWithString(rule as CFString, [], &req) == 0, let req,
      SecCodeCheckValidity(guest, [], req) == 0
    else { return false }
    var current: CFURL?
    var staticCode: SecStaticCode?
    var metadata: CFDictionary?
    guard SecCodeCopyStaticCode(guest, [], &staticCode) == 0, let staticCode,
      SecCodeCopySigningInformation(
        staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &metadata) == 0,
      let signed = metadata as? Node,
      signed[kSecCodeInfoTeamIdentifier as String] as? String == team,
      SecCodeCopyPath(staticCode, [], &current) == 0, let current
    else { return false }
    let codeURL = (current as URL).resolvingSymlinksInPath()
    if codeURL.path == root.path {
      return signed[kSecCodeInfoIdentifier as String] as? String == id
    }
    return codeURL.path.hasPrefix(root.path + "/Contents/Frameworks/")
      && (codeURL.path == path || path.hasPrefix(codeURL.path + "/"))
  }
}

extension Session {
  static func approvedIDs(_ profile:Profile) -> Set<String> {
    let enabled = DomesticApp.placeholders.filter { $0.enabled(profile) }.map { $0.id }
    let extra = (profile.localApps ?? [:]).compactMap { key,value in value ? key.split(separator:"@").first.map(String.init) : nil }
    return Set(enabled + extra)
  }
  static func approvedURLs(_ ids:Set<String>) -> [URL] {
    let running=NSWorkspace.shared.runningApplications.compactMap { app -> URL? in
      guard let id=app.bundleIdentifier, ids.contains(id) else {return nil}
      return app.bundleURL
    }
    return running + ids.compactMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier:$0) }
  }
  func scanDomestic(approvedOnly:Bool = false) {
    if approvedOnly && !snapshot && plan == nil {
      guard !scanningDomestic else {return}
      scanningDomestic=true
      let ids=Self.approvedIDs(profile)
      let paths=Self.approvedURLs(ids)
      DispatchQueue.global(qos:.userInitiated).async {
        let found=DomesticApp.scan(paths,approved:ids)
        DispatchQueue.main.async {
          self.scanningDomestic=false
          if self.plan==nil {
            self.localApps=found
            self.refreshLiveDomesticBypass()
          }
          self.changed?()
        }
      }
      return
    }
    guard !snapshot, !scanningDomestic else { return }
    scanningDomestic = true
    let paths =
      NSWorkspace.shared.runningApplications.compactMap { $0.bundleURL }
      + DomesticApp.defaults.compactMap {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0.1)
      }
    DispatchQueue.global(qos: .utility).async {
      let apps = DomesticApp.scan(paths)
      DispatchQueue.main.async {
        self.scanningDomestic = false
        self.localApps = apps
        self.refreshLiveDomesticBypass()
        self.changed?()
      }
    }
  }
}
