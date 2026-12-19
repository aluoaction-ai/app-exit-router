import ServiceManagement
import WebKit

extension Session {
  var running: [String] {
    snapshot
      ? []
      : Array(
        Set(
          NSWorkspace.shared.runningApplications.compactMap { $0.executableURL?.lastPathComponent })
      ).sorted()
  }
  func status() -> Node {
    let valid = !damaged && (try? profile.validate(nodes)) != nil
    let flowing = live && !pendingFirst && engine.relay.flowing
    var rules = profile.rules
    for (i, list) in appNames.enumerated() {
      for name in list where !rules.keys.contains(where: { $0.lowercased() == name.lowercased() }) {
        rules[name] = groups[i]
      }
    }
    let rows: [Node] = rules.keys.sorted().map {
      ["process": $0, "target": rules[$0]!, "note": profile.notes[$0] ?? "内置"]
    }
    let lines: [Node] = groups.indices.map { i in
      let id = groups[i]
      let pin = profile.pins[i]
      let bound = rules.filter { $0.value == id }.keys.sorted()
      let info = measured[id]?.display ?? "尚未验证"
      let locked = profile.expected[id]?.display ?? "未锁定"
      return [
        "id": id, "name": labels[i], "builtin": true,
        "icon": ["gpt", "gemini", "browser", "custom"][i],
        "bound_apps": bound, "node": pin?.name ?? "REJECT",
        "options": [blocked] + nodes.keys.sorted(),
        "country_name": profile.expected[id]?.v4.country ?? "待核验",
        "country": profile.expected[id]?.v4.country ?? "",
        "clash_sample": external[id]?.display ?? "未核验",
        "clash_expected": profile.externalBaseline?[id]?.display ?? "未绑定",
        "actual": info, "expected": locked, "ok": flowing && pin != nil,
      ]
    }
    return [
      "clash": observation?.status ?? "Clash · 无可用快照",
      "clash_tun": observation?.tun ?? false, "conns": observation?.rows ?? [],
      "guarded": observation?.guarded ?? false, "guard_groups": observation?.manual ?? [],
      "guard_counts": observation?.sessions ?? [], "observed_port": observation?.port ?? 0,
      "online": sourceURLs.map { $0?.scheme == "https" },
      "sampling": externalChecking, "periodic": autoProbe, "observed_at": externalTime ?? "",
      "external_alert": alert ?? "", "armed": armed, "denied": denied.sorted(), "rounds": rounds,
      "next_check": max(0, ContinuousClock.now.duration(to: nextExternal).components.seconds),
      "bound": profile.externalBaseline != nil,
      "version": "1.10.0-preview.5", "proxy_addr": "127.0.0.1:\(previewPort)", "reason": reason,
      "active": plan != nil, "paused": !flowing, "port_alive": engine.relay.ready, "valid": valid,
      "sources_loaded": sourceURLs.map { $0 != nil }, "counts": catalogs.map { $0.count },
      "route_lines": lines, "app_rules": rows, "running_processes": running,
      "all_nodes": nodes.keys.sorted(),
      "settings": ["theme": profile.theme, "auto_start": SMAppService.mainApp.status == .enabled]
        as Node,
      "logs": events.joined(separator: "\n"), "connections": engine.relay.count,
      "last_probe": updated == .distantPast
        ? "—" : updated.formatted(date: .omitted, time: .standard),
    ]
  }
  func applyCatalog(_ imported: [String: Node], _ i: Int, _ url: URL) throws {
    guard plan == nil else { throw Problem("入口正在运行，更新已取消") }
    var fresh = [String: Node]()
    for (key, node) in imported {
      let name = "\(i+1) · " + key
      guard (try? Binding(name, node)) != nil else { continue }
      fresh[name] = node
    }
    guard !fresh.isEmpty else { throw Problem("没有合规节点，保留原通道") }
    sourceURLs[i] = url
    catalogs[i] = fresh
    measured = [:]
    log((try? profile.validate(nodes)) == nil ? "节点缺失或身份变化 · 禁止启动" : "通道已载入 · 等待验证")
  }
  func handle(_ url: String, _ body: [String: String]) throws -> Node {
    guard let parts = URLComponents(string: url), url.hasPrefix("/api/") else {
      throw Problem("无效请求")
    }
    func q(_ key: String) -> String {
      parts.queryItems?.first(where: { $0.name == key })?.value ?? ""
    }
    let ok: Node = ["ok": true]
    switch parts.path {
    case "/api/status": return status()
    case "/api/processes": return ["processes": running]
    default: break
    }
    guard !snapshot else { throw Problem("只读预览") }
    switch parts.path {
    case "/api/toggle":
      if plan == nil { try start() } else { stop("手动停止 · 不改变系统路由") }
      return ok
    case "/api/external/recover":
      guard let i = Int(q("index")) else { throw Problem("未知分组") }
      try recover(i)
      return ok
    case "/api/external/confirm":
      guard denied.isEmpty, !switching, let before = observation, before.warning == nil else {
        throw Problem("请先核实已有告警与阻断状态")
      }
      guard !externalChecking, observation?.guarded == true, external.count == 4 else {
        throw Problem("请先完成四组检测")
      }
      let sample = external
      let text = groups.indices.compactMap { i in
        sample[groups[i]].map { labels[i] + "\n" + $0.display }
      }.joined(separator: "\n")
      guard
        ask(
          "确认替换 Clash 出口比对基准？",
          text + (before.capable ? "\n连续两次测到同一新 IP 时仅阻断异常组，超时仅告警。" : "\n当前策略仅支持告警。")),
        sample == external, before.seal == observation?.seal,
        !externalChecking
      else { return ok }
      var next = profile
      next.externalBaseline = sample
      next.ruleSeal = before.capable ? before.seal : nil
      try persist(next)
      externalWarning = nil
      log(armed ? "已保存基准 · 已启用分组阻断" : "已保存基准 · 仅告警")
      return ok
    case "/api/external/periodic":
      if !autoProbe {
        guard profile.externalBaseline != nil, observation?.guarded == true else {
          throw Problem("请核验并确认基准后启用")
        }
        guard
          ask(
            "保存并启用定期核验？",
            "启动时复核两次，此后每五分钟通过 Clash 检查八个地址。超时告警。启用分组阻断时，确认 IP 改变将拒绝该组连接。退出后停止，下次启动自动恢复。")
        else {
          return ok
        }
      }
      var next = profile
      next.periodicEnabled = !autoProbe
      try persist(next)
      log(autoProbe ? "定期核验已启用" : "定期核验已暂停")
      nextExternal = .now
      return ok
    case "/api/probe":
      if observation?.guarded == true {
        guard !externalChecking else { throw Problem("正在核验") }
        externalCheck()
        return ok
      }
      guard live, !checking else { throw Problem("需先启动并完成首次验证") }
      verify()
      return ok
    case "/api/settings/set":
      if ["dark", "light"].contains(q("theme")) {
        var next = profile
        next.theme = q("theme")
        try persist(next)
      } else if ["0", "1"].contains(q("auto_start")) {
        guard Bundle.main.bundlePath.hasPrefix("/Applications/") else {
          throw Problem("独立预览未安装，不注册登录项")
        }
        if q("auto_start") == "1" {
          try SMAppService.mainApp.register()
        } else {
          try SMAppService.mainApp.unregister()
        }
      } else {
        throw Problem("此平台未支持")
      }
      return ok
    default: break
    }
    guard plan == nil else { throw Problem("请先停止本地入口再编辑，避免热切换") }
    var next = profile
    switch parts.path {
    case "/api/import", "/api/discover", "/api/sources/refresh":
      let i = q("slot") == "2" ? 1 : 0
      let url: URL
      if parts.path == "/api/discover" {
        guard let selected = try LocalSource.choose(i) else { return ok }
        url = selected
      } else if parts.path == "/api/sources/refresh" {
        guard let previous = sourceURLs[i] else { throw Problem("请先选择本地文件") }
        url = previous
      } else {
        let panel = NSOpenPanel()
        panel.message = "仅选择可信的 Clash YAML 或 JSON，凭据仅用于本次会话"
        guard panel.runModal() == .OK, let selected = panel.url else { return ok }
        url = selected
      }
      let imported = try readNodes(url, strict: true)
      try applyCatalog(imported, i, url)
      return ok
    case "/api/select":
      guard let i = groups.firstIndex(of: q("group")) else { throw Problem("无效线路") }
      let name = q("node")
      if name == blocked {
        next.pins[i] = nil
      } else {
        guard let node = nodes[name] else { throw Problem("找不到节点") }
        let pin = try Binding(name, node)
        guard
          ask(
            "确认手动绑定？",
            labels[i] + "\n" + name + "\n身份摘要 " + String(pin.identity.prefix(16))
              + "\n若更改身份，原出口锁仍会生效。")
        else { throw Problem("已取消") }
        next.pins[i] = pin
      }
      measured = [:]
    case "/api/peer":
      let watching = observation?.tun == true
      guard watching || !enabled.isEmpty else { throw Problem("请先选择固定节点") }
      let panel = NSAlert()
      panel.messageText = "多设备共用预期出口"
      panel.informativeText = "仅在可信设备之间人工比对。下方是当前基准，可粘贴另一台设备已确认的双栈 JSON。不会自动联网同步。"
      let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 430, height: 168))
      let view = NSTextView(frame: scroll.bounds)
      view.isRichText = false
      view.isAutomaticQuoteSubstitutionEnabled = false
      view.string = String(
        decoding: try JSONEncoder().encode(watching ? next.externalBaseline ?? [:] : next.expected),
        as: UTF8.self)
      scroll.documentView = view
      scroll.hasVerticalScroller = true
      panel.accessoryView = scroll
      panel.addButton(withTitle: "取消")
      panel.addButton(withTitle: "核对")
      guard panel.runModal() == .alertSecondButtonReturn else { return ok }
      let imported = try parsePeer(Data(view.string.utf8), watching ? Set(groups) : enabled)
      if watching {
        guard external.count == 4 else { throw Problem("请先核验本机四组出口") }
        let differences = groups.indices.filter { imported[groups[$0]] != external[groups[$0]] }.map
        { labels[$0] }
        let result = NSAlert()
        result.messageText = differences.isEmpty ? "与本机四组实测一致" : "与本机实测不同"
        result.informativeText = differences.joined(separator: "、") + "\n本机基准保持不变。"
        result.runModal()
        return ok
      }
      let details = groups.indices.compactMap { i in
        imported[groups[i]].map { labels[i] + "\n" + $0.display }
      }.joined(separator: "\n")
      guard ask("替换本机预期出口？", details) else { return ok }
      next.expected = imported
      measured = [:]
    case "/api/unlock":
      guard ask("清除全部预期出口？", "仅清除锁定基准。下次需重新确认全部通道，不会自动放行。") else { return ok }
      next.expected = [:]
      measured = [:]
    case "/api/app-rules":
      let name = body["process"] ?? ""
      let old = body["old_process"] ?? name
      let id = body["target"] ?? ""
      switch body["action"] {
      case "reset":
        next.rules = [:]
        next.notes = [:]
      case "delete", "upsert":
        guard validProcess(name) else { throw Problem("无效进程名") }
        if body["action"] == "delete", next.rules[name] == nil { throw Problem("内置规则只可覆盖") }
        for key in Array(next.rules.keys)
        where [old.lowercased(), name.lowercased()].contains(key.lowercased()) {
          next.rules[key] = nil
          next.notes[key] = nil
        }
        if body["action"] == "upsert" {
          guard groups.contains(id) else { throw Problem("禁止直连或未知目标") }
          next.rules[name] = id
          next.notes[name] = body["note"] ?? ""
        }
      default: throw Problem("未知操作")
      }
    default: throw Problem("当前 Mac 预览版不支持此操作")
    }
    try persist(next)
    log("配置已保存 · 未启动入口")
    return ok
  }
}
