import ServiceManagement
import SystemConfiguration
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
  func tunHint(_ i:Int) -> String {
    guard plan == nil else { return "独立入口仅接管 TCP，未启用 TUN" }
    guard let view = observation, view.tun else { return "未检测到受支持的 TUN" }
    guard let on = view.tunChoices[i] else { return "Clash 全局接管，当前策略无分组开关" }
    if !armed { return "请先核对并绑定分组策略" }
    return on ? "本组 TUN 流量走固定节点" : "仅允许显式代理，阻断本组 TUN 流量"
  }
  func status() -> Node {
    let valid = !damaged && (try? profile.independent.validate(nodes)) != nil
    let ownershipOK = !ownershipLost && (!takeover.pending || snapshot || activeProxyStore.dynamicProxy().map(ProxyReceipt.owns) == true)
    let flowing = live && !pendingFirst && ownershipOK && engine.relay.flowing
    var rules = profile.independent.rules
    for (i, list) in appNames.enumerated() {
      for name in list where !rules.keys.contains(where: { $0.lowercased() == name.lowercased() }) {
        rules[name] = groups[i]
      }
    }
    let rows: [Node] = rules.keys.sorted().map {
      ["process": $0, "target": rules[$0]!, "note": profile.notes[$0] ?? "内置"]
    }
    let pool = nodes
    let byCountry = Dictionary(
      grouping: pool.keys.compactMap { key in Market.code(key).map { ($0, key) } }, by: { $0.0 })
    let regions: [Node] = Set(byCountry.keys).union(
      groups.indices.prefix(3).compactMap { lock($0) }
    ).sorted()
      .map { cc in
        ["code": cc, "name": Market.label(cc), "count": byCountry[cc]?.count ?? 0]
      }
    var tested = [String:String]()
    for (key,trial) in trials where trial.until > .now {
      if let node = pool[key], (try? Binding(key,node)) == trial.binding { tested[key] = trial.result }
    }
    var portBindings = [Int: UpstreamSpec]()
    var upstreamBindingError = ""
    if isPortMode {
      do { portBindings = try currentUpstreamBindings() }
      catch { upstreamBindingError = (error as? Problem)?.errorDescription ?? "上游端口绑定异常" }
    }
    let portCounts = Dictionary(grouping: portBindings.values.map(\.port), by: { $0 }).mapValues(\.count)
    let expiredNow = engine.relay.expiredLines((0..<3).filter { enabled.contains(groups[$0]) }).union(expiredGroups)
    let lines: [Node] = groups.indices.prefix(3).map { i in
      let id = groups[i]
      let pin = profile.pins[i]
      let draftCC = countryDraft[i]
      let country = draftCC ?? lock(i) ?? ""
      let choices = (byCountry[country] ?? []).map { $0.1 }.sorted()
      let current = liveNode(i)
      let chosen = draftCC == nil ? (pin?.name ?? "") : ""
      let missing =
        pin.map { item in
          guard let raw = pool[item.name], let actual = try? Binding(item.name, raw) else {
            return true
          }
          return actual != item
        } ?? false
      let bound = rules.filter { $0.value == id }.keys.sorted()
      let info = measured[id]?.display ?? "尚未验证"
      let locked = (isPortMode ? profile.upstreamBaseline?[id] : profile.expected[id])?.display ?? "未锁定"
      let boundSpec = portBindings[i]
      let boundEntry = boundSpec.flatMap { spec in upstreams.first { $0.port == spec.port } }
      let sharedCount = boundSpec.map { portCounts[$0.port] ?? 0 } ?? 0
      let followsUpstream = isPortMode && (sharedCount > 1 || boundSpec != nil)
      let portIndependent = isPortMode && boundSpec != nil && sharedCount == 1
      let isBlocked = blockedGroups.contains(i) || engine.relay.isBlocked(i)
      let isExpired = expiredNow.contains(i) && !isBlocked
      let canSelect = canChooseNode(i)
      let canCountry = plan == nil ? !starting && !isPortMode : canSelect
      let gState = groupState(i)
      let verifiedFresh = flowing && gState == .protected && !isBlocked && !isExpired && probeWarnings[i] == nil && driftCandidates[i] == nil && !directGroups.contains(i)
      return [
        "id": id, "name": labels[i], "builtin": true,
        "group_state": gState.rawValue,
        "bypass_direct": directGroups.contains(i) || engine.relay.isDirect(i),
        "blocked_group": isBlocked,
        "lease_expired": isExpired,
        "blocked_reason": blockedReasons[i] ?? (isExpired ? "租约已过期并停止转发，请点击「恢复本组」重新核验" : ""),
        "probe_warning": engine.relay.needsProof(i) ? (routeUnconfirmed ? "网络路径待核实，保留入口并暂停本组" : "已暂停，等待原线路复核") : (probeWarnings[i] ?? ""),
        "probe_timeouts": probeTimeouts[i] ?? 0,
        "last_verified_ts": Int(groupLastVerified[i]?.timeIntervalSince1970 ?? 0),
        "tun_scoped": false,
        // Never show a historical country as currently verified when warning/timeout/expired/blocked.
        "measured_country": verifiedFresh ? (measured[id]?.v4.country ?? "") : "",
        "tun_enabled": false,
        "can_tun": false,
        "tun_hint": "已禁用修改第三方 VPN 的 TUN 开关",
        "can_country": canCountry,
        "pending_country": draftCC != nil, "draft_country": draftCC ?? "",
        "can_switch": canSelect, "can_clear": maySwitch,
        "switch_target": manualTarget?.line == i ? (manualTarget?.name ?? "") : "",
        "switch_id": manualTarget?.line == i ? (hotSwitchID?.uuidString ?? "") : "",
        "switch_error": manualError?.line == i ? (manualError?.message ?? "") : "",
        "icon": ["gpt", "gemini", "browser", "custom"][i],
        "bound_apps": bound, "node": choices.contains(chosen) && !missing ? chosen : "",
        "options": choices, "country": country,
        "country_name": country.isEmpty ? "待锁定" : Market.label(country),
        "current_node": current ?? "", "missing": missing, "preset": pin != nil,
        "actual_country": external[id]?.v4.country ?? "",
        "clash_sample": external[id]?.display ?? "未核验",
        "clash_expected": profile.externalBaseline?[id]?.display ?? "未绑定",
        "actual": verifiedFresh ? info : "尚未验证", "expected": locked, "ok": verifiedFresh && (isPortMode ? boundSpec != nil : pin != nil),
        "upstream_port": boundSpec?.port ?? 0,
        "upstream_scheme": boundSpec?.scheme ?? "",
        "upstream_label": boundEntry?.label ?? (boundSpec.map { "127.0.0.1:\($0.port)" } ?? ""),
        "follows_upstream": followsUpstream,
        "port_independent": portIndependent,
        "shared_upstream_count": sharedCount,
      ]
    }
    let subscriptions: [Node] = sources.map {
      [
        "id": $0.id, "vendor": $0.vendor, "title": $0.title, "active": $0.active,
        "count": $0.nodes.count,
        "node_names": $0.nodes.keys.sorted().map { ["name": $0, "country": Market.code($0) ?? ""] },
        "quota_text": $0.quotaText, "expire_text": $0.expireText,
        "quota_exhausted": $0.quotaExhausted,
        "saved_vault": $0.isSavedVault,
        "kind": $0.kind,
        "masked_hint": $0.maskedHint,
        "last_refresh_error": $0.lastRefreshError,
      ]
    }
    let sysProxyForController: Node? = snapshot ? mockSysProxy : (RuntimeEnv.isCandidate ? SimulatedSystemProxyStore.shared.dynamicProxy() : activeProxyStore.dynamicProxy())
    var controller = UpstreamDiscovery.controllerStatus(
      owned: takeover.pending && plan != nil && ownershipOK,
      localActive: plan != nil && !takeover.pending,
      recovery: takeover.pending && plan == nil,
      clashObservation: observation,
      upstreams: upstreams,
      sysProxySettings: sysProxyForController,
      vpnInventory: snapshot ? nil : cachedVPNInventory,
      routes: snapshot ? nil : cachedRoutes
    )
    if takeover.pending && plan != nil, let sys = sysProxyForController, !ProxyReceipt.owns(sys) {
      controller = NetworkControllerStatus(
        kind: "conflict", label: "异常 · 系统代理与接管状态不一致", port: previewPort,
        detail: "稳定器仍在运行但当前系统代理未指向 127.0.0.1:\(previewPort)，请立即核查", externalConflict: true)
    }
    let distinctBoundPorts = Set(portBindings.values.map(\.port))
    let sharedWarning: String
    if isPortMode && portBindings.isEmpty {
      sharedWarning = "请选择或添加一个可用的本机代理端口（不会改动第三方 VPN）。"
    } else if isPortMode && distinctBoundPorts.count == 1 && portBindings.count > 1 {
      sharedWarning = "三组当前共用同一个本机端口（127.0.0.1:\(distinctBoundPorts.first!)），无法独立锁定三个国家，仅显示「跟随上游」与实测出口。"
    } else if isPortMode && distinctBoundPorts.count < portBindings.count {
      sharedWarning = "部分分组共用同一上游端口，共享端口的分组将跟随上游策略。"
    } else {
      sharedWarning = ""
    }
    let updateProxyHint: String = {
      if plan != nil {
        if live && !pendingFirst && engine.child?.isRunning == true
          && !blockedGroups.contains(2) && !directGroups.contains(2)
          && !expiredNow.contains(2) && driftCandidates[2] == nil
          && engine.relay.linePermitted(2)
        {
          return "浏览器保护线路（内部通道）"
        }
        return "浏览器保护线路不可用（已拒绝改选）"
      }
      if isPortMode, let p = portBindings[2]?.port ?? profile.primaryUpstreamPort,
        let hit = upstreams.first(where: { $0.port == p && $0.usable })
      {
        return "\(hit.vendor) :\(p) (\(hit.scheme.uppercased()))"
      }
      if let hit = upstreams.first(where: { $0.systemProxyTarget && $0.usable }) {
        return "\(hit.vendor) :\(hit.port) (\(hit.scheme.uppercased()))"
      }
      return ""
    }()
    let visiblePending: Any = {
      guard let p = pendingUpdate, p.needsSwitch || p.isInterrupted || p.phase == UpdatePhase.rollbackFailed.rawValue else {
        return NSNull()
      }
      return [
        "version": p.version, "build": p.build, "phase": p.phase,
        "previous_version": p.previousVersion,
        "launch_agent_updated": p.launchAgentUpdated,
        "installed_at": p.installedAt,
        "last_error": p.lastError ?? "",
      ] as Node
    }()
    let effectiveUpdatePhase = runtimeUpdatePhase != .idle
      ? runtimeUpdatePhase.rawValue
      : (pendingCorruptMessage != nil ? "corrupt" : (pendingUpdate?.phase ?? "idle"))
    let slot0Pinned = plan != nil && profile.pins.prefix(3).contains { $0?.name.hasPrefix("1 · ") == true }
    let slot1Pinned = plan != nil && profile.pins.prefix(3).contains { $0?.name.hasPrefix("2 · ") == true }
    return [
      "operating_mode": isPortMode ? "port" : "subscription",
      "controller": controller.dict,
      "upstreams": upstreams.map(\.dict),
      "scanning_upstreams": scanningUpstreams,
      "primary_upstream_port": profile.primaryUpstreamPort ?? 0,
      "shared_upstream_warning": sharedWarning,
      "blocked_groups": blockedGroups.sorted(),
      "expired_groups": expiredNow.sorted(),
      "all_inactive": allEnabledInactive(),
      "legacy_receipt": takeover.isLegacyPending,
      "pending_update": visiblePending,
      "update_phase": effectiveUpdatePhase,
      "pending_corrupt": pendingCorruptMessage != nil,
      "pending_corrupt_msg": pendingCorruptMessage ?? "",
      "auto_reconnect_pending": autoReconnectPending,
      "auto_reconnect_attempt": autoReconnectAttempt,
      "auto_reconnect_phase": autoReconnectPhase,
      "auto_reconnect_exhausted": autoReconnectExhausted,
      "auto_reconnect_can_retry": reconnect.canManualRetry,
      "auto_reconnect_reason": autoReconnectReason,
      "upstream_binding_error": upstreamBindingError,
      "build_mode": RuntimeEnv.buildMode.rawValue,
      "update_proxy_hint": updateProxyHint,
      "update_notification": autoUpdater.notificationText,
      "update_downloaded_version": autoUpdater.downloadedVersion ?? "",
      "core_info": {
        let info = snapshot
          ? CoreDiagnosticInfo(path: effectiveCorePath, exists: true, arm64: true, signed: true, version: "Mihomo arm64", summary: "已核验可信内核（arm64）")
          : inspectCore(effectiveCorePath)
        return [
          "path": info.path, "exists": info.exists, "arm64": info.arm64,
          "signed": info.signed, "version": info.version, "summary": info.summary,
        ] as Node
      }(),
      "keychain_health": lastStartupHealth?.keychainStatus ?? "ok",
      "audit_events": audit.snapshot(limit: 40),
      "subscriptions": subscriptions, "source_ids": sourceIDs, "source_issues": sourceIssue,
      "scanning": scanning, "app_scan": scanningDomestic,
      "local_apps": localApps.map { item -> Node in
        [
          "name": item.name, "id": item.id, "present": item.url != nil, "preset": item.preset,
          "enabled": item.enabled(profile),
        ]
      },
      "countries": regions, "dual": profile.dual == true,
      "clash": observation?.status ?? "Clash · 无可用快照",
      "tun_known": observation != nil, "clash_tun": observation?.tun ?? false, "conns": observation?.rows ?? [],
      "guarded": observation?.guarded ?? false, "guard_groups": observation?.manual ?? [],
      "guard_counts": observation?.sessions ?? [], "observed_port": observation?.port ?? 0,
      "online": sourceURLs.map { $0?.scheme == "https" },
      "sampling": externalChecking, "periodic": autoProbe, "observed_at": externalTime ?? "",
      "external_alert": alert ?? "", "armed": armed, "denied": denied.sorted(), "rounds": rounds,
      "next_check": max(0, ContinuousClock.now.duration(to: nextExternal).components.seconds),
      "bound": profile.externalBaseline != nil,
      "version": MacUpdate.current, "supervised": Resident.managed,
      "watching": watcher?.watching == true, "proxy_addr": "127.0.0.1:\(previewPort)",
      "japan_available": armed && liveNode(0) != nil
        && profile.externalBaseline?[groups[0]]?.v4.country == "JP"
        && denied.isEmpty,
      "testing_country": testingCountry, "trial_results": tested,
      "hot_busy": hotBusy, "reason": reason, "busy": installing, "starting": starting, "start_error": startError ?? "",
      "recovery": takeover.pending && plan == nil,
      "owned": takeover.pending && plan != nil && ownershipOK,
      "ownership_lost": takeover.pending && plan != nil && !ownershipOK,
      "awaiting_proof": engine.relay.hasPendingProof,
      "active": plan != nil, "paused": !flowing, "port_alive": engine.relay.ready, "valid": valid,
      "sources_loaded": sourceURLs.map { $0 != nil }, "counts": catalogs.map { $0.count },
      "slot_pinned": [slot0Pinned, slot1Pinned],
      "route_lines": lines, "app_rules": rows, "running_processes": running,
      "all_nodes": nodes.keys.sorted(),
      "settings": [
        "dual_vpn_channels": profile.dual == true, "theme": profile.theme,
        "auto_start": Resident.registered,
        "auto_takeover_on_launch": profile.autoTakeoverOnLaunch ?? true,
        "anti_hijack_enabled": profile.antiHijackEnabled ?? true,
        "preview_updates": MacUpdate.isPreviewBuild,
        "auto_update_enabled": profile.autoUpdateEnabled ?? true,
        "auto_update_mode": profile.autoUpdateMode ?? AutoUpdateMode.autoInstall.rawValue,
        "skipped_update_version": profile.skippedUpdateVersion ?? "",
        "last_update_check_at": profile.lastUpdateCheckAt ?? 0,
        "last_update_check_result": profile.lastUpdateCheckResult ?? "尚未检查",
        "last_update_check_version": profile.lastUpdateCheckVersion ?? "",
      ]
        as Node,
      "logs": events.joined(separator: "\n"), "connections": engine.relay.count,
      "last_probe": updated == .distantPast
        ? "—" : updated.formatted(date: .omitted, time: .standard),
    ]
  }
  func applyCatalog(_ imported: [String: Node], _ i: Int, _ url: URL) throws {
    guard plan == nil else { throw Problem("入口正在运行，更新已取消") }
    var fresh = [String: Node]()
    for (key, node) in Subscription.usable(imported) {
      let name = "\(i+1) · " + key
      guard (try? Binding(name, node)) != nil else { continue }
      fresh[name] = node
    }
    guard !fresh.isEmpty else { throw Problem("没有合规节点，保留原通道") }
    guard i == 0 || profile.dual == true else { throw Problem("请先在设置中开启双通道") }
    if !sourceIDs[i].isEmpty && sourceURLs[i] == url,
      let idx = sources.firstIndex(where: { $0.id == sourceIDs[i] })
    {
      let old = sources[idx]
      let refreshed = Subscription(
        file: url, vendor: old.vendor, title: old.title, active: old.active,
        nodes: Subscription.usable(imported))
      sources[idx] = refreshed
      load(refreshed, i)
      log("已重新读取订阅 · 未更改现网")
      return
    }
    var next = profile
    var refs = next.sources ?? [:]
    refs[String(i)] = "manual"
    next.sources = refs
    try persist(next)
    sourceIDs[i] = ""
    sourceIssue[i] = ""
    sourceURLs[i] = url
    catalogs[i] = fresh
    measured = [:]
    log((try? profile.independent.validate(nodes)) == nil ? "节点缺失或身份变化 · 禁止启动" : "通道已载入 · 等待验证")
  }
  func handle(_ url: String, _ body: [String: String]) throws -> Node {
    guard let parts = URLComponents(string: url.replacingOccurrences(of: "+", with: "%20")),
      url.hasPrefix("/api/")
    else {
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
    if snapshot && interactionCheck && parts.path == "/api/fixture/reopen" {
      profile = try decode(file)
      return ok
    }
    guard
      !snapshot
        || (interactionCheck
          && [
            "/api/route-lines", "/api/select", "/api/domestic/set", "/api/domestic/batch", "/api/channels/promote",
            "/api/settings/set", "/api/draft/cancel", "/api/clear-pin", "/api/mode/set",
            "/api/upstreams/bind", "/api/upstreams/scan", "/api/tun", "/api/external/recover",
            "/api/group/recover", "/api/reconnect/retry", "/api/update/skip", "/api/update/clear-skip",
            "/api/subscriptions/rename", "/api/subscriptions/delete", "/api/subscriptions/set-primary",
          ].contains(parts.path))
    else { throw Problem("只读预览") }
    if q("slot") == "2" && profile.dual != true { throw Problem("请先在设置中开启双通道") }
    if installing || switching { throw Problem("正在处理异常组，请稍候") }
    switch parts.path {
    case "/api/audit/events":
      return ["ok": true, "events": audit.snapshot(limit: 40)]
    case "/api/mode/set":
      guard plan == nil, !starting else { throw Problem("请先停止代理再切换工作模式") }
      guard let mode = body["mode"] ?? (q("mode").isEmpty ? nil : q("mode")),
        ["subscription", "port"].contains(mode) else { throw Problem("未知工作模式") }
      let prevMode: AuditState = isPortMode ? .portMode : .subscriptionMode
      let nextMode: AuditState = mode == "port" ? .portMode : .subscriptionMode
      var next = profile
      next.operatingMode = mode
      try persist(next)
      countryDraft.removeAll()
      audit.record(source: .uiButton, action: .modeSwitch, fromState: prevMode, toState: nextMode)
      if mode == "port" && !snapshot { scanUpstreams() }
      log(mode == "port" ? "已切换至上游本机代理端口模式 · 不改动第三方 VPN" : "已切换至私有订阅引擎模式")
      return ok
    case "/api/upstreams/scan":
      if !snapshot { scanUpstreams() }
      return ok
    case "/api/upstreams/add":
      guard !snapshot else { throw Problem("只读预览") }
      guard let rawPort = body["port"], let port = Int(rawPort.trimmingCharacters(in: .whitespaces)) else {
        throw Problem("请输入有效的端口号")
      }
      let label = String((body["label"] ?? "").trimmingCharacters(in: .whitespaces).prefix(40))
      var selfPorts: Set<Int> = [previewPort]
      if let p = plan { selfPorts.formUnion(p.ports) }
      let cap = try UpstreamDiscovery.validateManualPort(
        port, existing: profile.manualPorts ?? [],
        selfPorts: selfPorts, knownControllers: UpstreamDiscovery.reservedControlPorts)
      var next = profile
      var list = next.manualPorts ?? []
      list.append(ManualPort(port: port, label: label.isEmpty ? "手动端口" : label, scheme: cap.preferredScheme))
      next.manualPorts = list
      try persist(next)
      scanUpstreams()
      log("已添加本机端口 127.0.0.1:\(port)（\(cap.display)）")
      return ok
    case "/api/upstreams/remove":
      guard plan == nil, !starting else { throw Problem("请先停止代理再移除端口") }
      guard let rawPort = body["port"], let port = Int(rawPort) else { throw Problem("缺少端口号") }
      var next = profile
      next.manualPorts?.removeAll { $0.port == port }
      if next.primaryUpstreamPort == port { next.primaryUpstreamPort = nil }
      if let map = next.upstreamPorts {
        next.upstreamPorts = map.filter { $0.value != port }
      }
      try persist(next)
      if !snapshot { scanUpstreams() }
      log("已移除手动端口 127.0.0.1:\(port)")
      return ok
    case "/api/upstreams/bind":
      guard plan == nil, !starting else { throw Problem("请先停止代理再修改上游端口绑定") }
      let rawPort = body["port"] ?? "0"
      guard let port = Int(rawPort) else { throw Problem("端口无效") }
      if port != 0 {
        guard (1024...65535).contains(port), port != previewPort,
          !UpstreamDiscovery.reservedControlPorts.contains(port),
          snapshot || upstreams.contains(where: { $0.port == port && $0.usable })
        else { throw Problem("该端口不可用或不是兼容的本机代理入口") }
      }
      var next = profile
      if let groupId = body["group"], !groupId.isEmpty {
        guard groups.prefix(3).contains(groupId) else { throw Problem("未知分组") }
        var map = next.upstreamPorts ?? [:]
        if port == 0 { map.removeValue(forKey: groupId) } else { map[groupId] = port }
        next.upstreamPorts = map
      } else {
        next.primaryUpstreamPort = (port == 0) ? nil : port
      }
      try persist(next)
      audit.record(source: .uiButton, action: .upstreamChange, fromState: .idle, toState: .idle, port: port > 0 ? port : nil)
      log(port == 0 ? "已清除上游端口绑定" : "已绑定上游端口 127.0.0.1:\(port)")
      return ok
    case "/api/draft/cancel":
      guard let id = body["id"] ?? (q("id").isEmpty ? nil : q("id")),
        let i = groups.prefix(3).firstIndex(of: id) else { throw Problem("未知分组") }
      countryDraft[i] = nil
      audit.record(source: .uiButton, action: .presetDraft, fromState: .draft, toState: .cancelled, lineIndex: i)
      log("已取消国家更改，保留原固定节点与基准")
      return ok
    case "/api/legacy/restore":
      // B01: Candidate mode strictly forbids legacy receipt restoration & production system proxy writes.
      if RuntimeEnv.isCandidate || !RuntimeEnv.allowSystemProxyWrite {
        throw Problem("候选隔离模式禁止历史收据恢复与真实系统代理写入")
      }
      guard takeover.pending, takeover.isLegacyPending else {
        throw Problem("当前没有待处理的旧版接管收据")
      }
      guard ask(
        "恢复旧版接管收据？",
        "检测到旧版 handoff.json 收据，可能涉及第三方 VPN 隧道。仅在确认你本人要尝试恢复时继续；否则请在原 VPN 客户端中手动检查。")
      else { return ["ok": true, "cancelled": true] }
      try takeover.restoreLegacyReceipt(userAuthorized: true)
      audit.record(source: .uiButton, action: .legacyRestorePrompt, fromState: .recovery, toState: .idle)
      log("已按用户授权处理旧版收据，请核对原 VPN 客户端状态")
      return ok
    case "/api/update/rollback":
      switch MacUpdate.loadPendingState(in: directory) {
      case .none:
        throw Problem("没有待切换或未完成的新版更新记录")
      case .corrupt(let msg):
        guard ask("清理损坏的更新事务记录？", "检测到记录损坏（\(msg)）。将备份原文件后清理记录，不会修改当前运行应用或登录守护。") else {
          return ["ok": true, "cancelled": true]
        }
        try MacUpdate.clearCorruptPending(in: directory)
        pendingCorruptMessage = nil
        pendingUpdate = nil
        runtimeUpdatePhase = .idle
        log("已备份并清理损坏的更新记录")
        return ok
      case .loaded:
        guard ask(
          "撤销待切换/未完成的更新？",
          "将条件核验并恢复登录守护到更新前配置（如未被外部修改），随后清理本次暂存包；当前运行版本不受影响。")
        else { return ["ok": true, "cancelled": true] }
        do {
          try MacUpdate.rollbackPending(in: directory)
        } catch {
          pendingUpdate = MacUpdate.loadPending(in: directory)
          audit.record(source: .update, action: .updateRollback, fromState: .pendingSwitch, toState: .rollbackFailed, errorCode: .updateRollbackFailed)
          throw error
        }
        pendingUpdate = nil
        pendingCorruptMessage = nil
        runtimeUpdatePhase = .idle
        audit.record(source: .update, action: .updateRollback, fromState: .pendingSwitch, toState: .idle)
        log("已撤销并清理更新事务，保留当前版本")
        return ok
      }
    case "/api/reconnect/retry":
      try retryReconnectNow()
      return ok
    case "/api/update/skip":
      let ver = (body["version"] ?? q("version")).trimmingCharacters(in: .whitespacesAndNewlines)
      guard !ver.isEmpty, MacUpdate.parseVersion(ver) != nil else { throw Problem("版本号无效") }
      var next = profile
      next.skippedUpdateVersion = ver
      try persist(next)
      autoUpdater.clearNotification()
      log("已跳过版本 v\(ver)（更高正式版本发布时仍会自动提示）")
      return ok
    case "/api/update/clear-skip":
      var next = profile
      next.skippedUpdateVersion = nil
      try persist(next)
      log("已清除跳过的版本标记")
      return ok
    case "/api/subscriptions/rename":
      guard plan == nil, !starting else { throw Problem("请先停止代理再重命名订阅") }
      guard let id = body["id"], !id.isEmpty, let title = body["title"], !title.trimmingCharacters(in: .whitespaces).isEmpty else {
        throw Problem("请提供订阅标识与新名称")
      }
      let updatedMeta = try vault.rename(id: id, newTitle: title)
      reloadMergedSources()
      log("已重命名订阅为「\(updatedMeta.title)」")
      return ok
    case "/api/subscriptions/delete":
      guard plan == nil, !starting else { throw Problem("请先停止代理再删除订阅") }
      guard let id = body["id"], !id.isEmpty else { throw Problem("缺少订阅标识") }
      try vault.remove(id: id)
      var next = profile
      for slot in 0..<2 where sourceIDs[slot] == id {
        sourceIDs[slot] = ""
        sourceURLs[slot] = nil
        catalogs[slot] = [:]
        next.sources?.removeValue(forKey: String(slot))
      }
      try persist(next)
      reloadMergedSources()
      log("已从订阅库移除（未改动任何第三方 VPN 磁盘文件）")
      return ok
    case "/api/subscriptions/set-primary":
      guard plan == nil, !starting else { throw Problem("请先停止代理再设置默认主订阅") }
      guard let id = body["id"], !id.isEmpty else { throw Problem("缺少订阅标识") }
      if sources.first(where: { $0.id == id })?.isSavedVault == true {
        _ = try vault.setDefaultPrimary(id: id)
      }
      guard let item = sources.first(where: { $0.id == id }) else { throw Problem("找不到该订阅") }
      var next = profile
      var refs = next.sources ?? [:]
      refs["0"] = item.id
      if refs["1"] == item.id { refs.removeValue(forKey: "1") }
      next.sources = refs
      try persist(next)
      reloadMergedSources()
      load(item, 0)
      log("已将「\(item.title)」设为默认主订阅（未改动已固定节点）")
      return ok
    case "/api/subscriptions/save-local":
      guard plan == nil, !starting else { throw Problem("请先停止代理再导入订阅") }
      let slot = (body["slot"] == "2" || q("slot") == "2") ? 1 : 0
      let panel = NSOpenPanel()
      panel.message = "选择可信的 Clash YAML / JSON 文件保存到多订阅库"
      guard panel.runModal() == .OK, let selected = panel.url else { return ["ok": true, "cancelled": true] }
      let imported = try readNodes(selected, strict: true)
      let title = (body["title"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty
        ? selected.deletingPathExtension().lastPathComponent
        : (body["title"] ?? "")
      let rec = try vault.addLocalFile(title: title, vendor: "本地 Clash 订阅", fileURL: selected, importedNodes: imported)
      let sub = rec.asSubscription(fallbackDir: directory)
      reloadMergedSources()
      if slot == 0 || profile.dual == true {
        var next = profile
        var refs = next.sources ?? [:]
        refs[String(slot)] = sub.id
        next.sources = refs
        try persist(next)
        load(sub, slot)
      }
      log("已保存本地订阅「\(sub.title)」（\(sub.nodes.count) 个节点），重启后自动恢复")
      return ["ok": true, "id": sub.id]
    case "/api/group/recover":
      guard let id = body["id"] ?? (q("id").isEmpty ? nil : q("id")),
        let i = groups.prefix(3).firstIndex(of: id) else { throw Problem("未知分组") }
      if snapshot && interactionCheck {
        blockedGroups.remove(i)
        blockedReasons.removeValue(forKey: i)
        return ok
      }
      try recoverBlockedGroup(i)
      return ["ok": true, "recovering": recoveringGroups.contains(i)]
    case "/api/test-country":
      guard let i = groups.prefix(3).firstIndex(of:q("id")), let slot = Int(q("slot")),
        slot == 1 || (slot == 2 && profile.dual == true) else { throw Problem("请选择通道") }
      try testCountry(i,slot:slot)
      return ok
    case "/api/toggle":
      guard let value = body["enable"], ["0", "1"].contains(value) else { throw Problem("缺少开关状态") }
      if value == "1" && !countryDraft.isEmpty {
        throw Problem("存在未完成的国家更改草稿，请先选定同国节点或点击「取消更改」")
      }
      if value == "1" && body["mode"] == "exclusive" {
        try requestExclusive()
        return ok
      }
      if value == "1" && body["mode"] == "japan" {
        guard !starting, plan == nil, !scanning, !damaged, !takeover.pending, denied.isEmpty,
          let now = try? Observation.sample(), now.capable, now.warning == nil,
          now.seal == profile.ruleSeal,
          now.targets == observation?.targets
        else { throw Problem("当前固定策略不可用，未更改预设") }
        let old = profile
        do {
          try useCurrentJapan()
          try persist(profile)
        } catch {
          profile = old
          throw error
        }
      }
      try setEnabled(value == "1", localOnly: body["mode"] == "local")
      return ok
    case "/api/tun":
      audit.record(source: .uiButton, action: .thirdPartyWriteBlocked, fromState: auditState, toState: auditState, errorCode: .thirdPartyBlocked)
      throw Problem("已禁用修改第三方 VPN 的 TUN 开关，请在原客户端自行操作")
    case "/api/external/recover":
      guard let i = Int(q("index")) else { throw Problem("未知分组") }
      try recover(i)
      return ok
    case "/api/external/confirm":
      guard !switching, let before = observation, before.warning == nil else {
        throw Problem("请先核实已有告警")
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
          "确认记录外部 Clash 只读比对基准？",
          text + "\n新架构下仅做只读监控与告警，不会改动 Clash 策略组。"),
        sample == external, before.seal == observation?.seal,
        !externalChecking
      else { return ok }
      var next = profile
      next.externalBaseline = sample
      next.ruleSeal = nil
      try persist(next)
      externalWarning = nil
      log("已保存只读比对基准 · 仅告警不改第三方策略")
      return ok
    case "/api/external/periodic":
      if !autoProbe {
        guard profile.externalBaseline != nil, observation?.guarded == true else {
          throw Problem("请核验并确认基准后启用")
        }
        guard
          ask(
            "保存并启用定期核验？",
            "在可核验的 Clash TUN 下，每轮结束 30 秒后复查各组的 IPv4 出口。仅监控和告警，不修改 Clash。退出后停止，下次启动自动恢复。")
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
      if plan != nil && live && !pendingFirst {
        verifyLivePerGroup()
        return ok
      }
      if observation?.guarded == true {
        guard !externalChecking else { throw Problem("正在核验") }
        externalCheck()
        return ok
      }
      guard live, !checking else { throw Problem("需先启动并完成首次验证") }
      verify()
      return ok
    case "/api/channels/apply":
      guard plan != nil else { throw Problem("代理状态已变化，请重选") }
      try liveSourceChange(body)
      return ok
    case "/api/select/cancel":
      guard let token = hotSwitchID, let target = manualTarget,
            q("token") == token.uuidString, q("group") == groups[target.line] else {
        throw Problem("切换已结束，请核对当前节点")
      }
      finishHotSwitch(id: token, spare: nil, error: Problem("已取消切换"))
      return ok
    case "/api/channels/promote":
      guard !scanning, profile.dual == true, !catalogs[1].isEmpty else {
        throw Problem("请先打开双通道并载入第二条订阅")
      }
      let promoted = try promotedSources()
      try persist(promoted)
      fallbackID = nil
      manualError = nil
      // P2-01: clear stale trial results completely after primary/secondary swap.
      trials = [:]
      sourceURLs.swapAt(0,1)
      sourceIDs.swapAt(0,1)
      sourceIssue.swapAt(0,1)
      catalogs = Self.swappedCatalogs(catalogs)
      countryDraft.removeAll()
      audit.record(source: .uiButton, action: .promote, fromState: auditState, toState: auditState)
      log("已交换主备订阅，原固定节点和出口基准保持不变")
      return ok
    case "/api/settings/set":
      if snapshot && q("dual_vpn_channels").isEmpty { throw Problem("只读预览") }
      if ["0", "1"].contains(q("dual_vpn_channels")) {
        guard !starting, !hotBusy, !scanning else { throw Problem("请等待操作完成") }
        let oldSourceIDs = sourceIDs
        let oldCatalogs = catalogs
        let oldSourceURLs = sourceURLs
        let oldDraft = countryDraft
        var next = profile
        next.dual = q("dual_vpn_channels") == "1"
        var clearDuplicateSlot1 = false
        if next.dual == true {
          let existingSlot1ID = next.sources?["1"] ?? sourceIDs[1]
          let slot0Item = sources.first(where: { $0.id == sourceIDs[0] || $0.aliasIDs.contains(sourceIDs[0]) })
          let existingSlot1Valid = !existingSlot1ID.isEmpty && sources.contains(where: { item in
            let matches = (item.id == existingSlot1ID || item.aliasIDs.contains(existingSlot1ID))
            let sameAsSlot0 = !sourceIDs[0].isEmpty && (item.id == sourceIDs[0] || item.aliasIDs.contains(sourceIDs[0]) || (slot0Item?.aliasIDs.contains(item.id) == true))
            return matches && !sameAsSlot0
          })
          if !existingSlot1Valid {
            if let item = bestDistinctSubscription(excluding: sourceIDs[0], preferredOtherVendorThan: slot0Item?.vendor) {
              var refs = next.sources ?? [:]
              refs["1"] = item.id
              next.sources = refs
            } else if !sourceIDs[0].isEmpty && sourceIDs[0] == sourceIDs[1] {
              next.sources?.removeValue(forKey: "1")
              clearDuplicateSlot1 = true
            }
          }
        }
        var affectedLines = [Int]()
        if next.dual != true {
          affectedLines = (0..<3).filter { next.pins[$0]?.name.hasPrefix("2 · ") == true }
          if !affectedLines.isEmpty {
            guard plan == nil else { throw Problem("请先将使用备用订阅的组手动切到主通道，再关闭双通道") }
            let names = affectedLines.map { labels[$0] }.joined(separator: "、")
            guard confirmPrompt("只保留主通道？", names + "仍在使用备用订阅。将清除这些组的节点选择，保留国家和基准。请在主通道重新选节点，期间禁止启动。") else {
              throw Problem("已保留双通道")
            }
          }
          for i in affectedLines {
            next.pins[i] = nil
            next.manualRebind?[groups[i]] = nil
          }
        }
        do {
          try persist(next)
        } catch {
          sourceIDs = oldSourceIDs
          catalogs = oldCatalogs
          sourceURLs = oldSourceURLs
          countryDraft = oldDraft
          throw error
        }
        if clearDuplicateSlot1 {
          sourceIDs[1] = ""
          catalogs[1] = [:]
          sourceURLs[1] = nil
        }
        for i in affectedLines { countryDraft[i] = nil }
        if next.dual == true {
          let desiredID = next.sources?["1"] ?? sourceIDs[1]
          if !desiredID.isEmpty,
            let spare = sources.first(where: { $0.id == desiredID || $0.aliasIDs.contains(desiredID) }),
            (catalogs[1].isEmpty || sourceIDs[1] != spare.id)
          {
            load(spare, 1)
          }
        }
        audit.record(source: .uiButton, action: .dualToggle, fromState: auditState, toState: auditState)
        log(next.dual == true ? "双通道已开启 · 不自动切换" : "单通道已开启")
      } else if ["dark", "light"].contains(q("theme")) {
        var next = profile
        next.theme = q("theme")
        try persist(next)
      } else if ["0", "1"].contains(q("auto_start")) {
        if RuntimeEnv.isCandidate || !RuntimeEnv.allowLaunchAgentMutation {
          throw Problem("候选隔离模式禁止注册或修改登录守护")
        }
        if q("auto_start") == "1" {
          try Resident.register(Bundle.main.bundleURL)
        } else {
          try Resident.disable()
        }
        log("登录守护设置已保存并同步 launchd")
      } else if ["0", "1"].contains(q("auto_takeover_on_launch")) || ["0", "1"].contains(body["auto_takeover_on_launch"] ?? "") {
        let raw = body["auto_takeover_on_launch"] ?? q("auto_takeover_on_launch")
        var next = profile
        next.autoTakeoverOnLaunch = (raw == "1")
        try persist(next)
        if next.autoTakeoverOnLaunch == false { cancelBootTakeover() }
        log(next.autoTakeoverOnLaunch == true ? "已开启开机/守护启动时自动接管" : "已关闭启动时自动接管")
      } else if ["0", "1"].contains(q("anti_hijack_enabled")) || ["0", "1"].contains(body["anti_hijack_enabled"] ?? "") {
        let raw = body["anti_hijack_enabled"] ?? q("anti_hijack_enabled")
        var next = profile
        next.antiHijackEnabled = (raw == "1")
        try persist(next)
        if next.antiHijackEnabled == false { reclaimToken?.cancel() }
        log(next.antiHijackEnabled == true ? "已开启防抢网最高优先级（被修改自动夺回）" : "已关闭自动夺回系统代理")
      } else if ["0", "1"].contains(q("auto_update_enabled")) || ["0", "1"].contains(body["auto_update_enabled"] ?? "") {
        let raw = body["auto_update_enabled"] ?? q("auto_update_enabled")
        var next = profile
        next.autoUpdateEnabled = (raw == "1")
        try persist(next)
        autoUpdater.applySettingsChanged()
        log(next.autoUpdateEnabled == true ? "已开启 GitHub 自动检查更新" : "已关闭自动检查更新（仍可随时手动检查）")
      } else if let modeVal = body["auto_update_mode"] ?? (q("auto_update_mode").isEmpty ? nil : q("auto_update_mode")),
        AutoUpdateMode(rawValue: modeVal) != nil
      {
        var next = profile
        next.autoUpdateMode = modeVal
        try persist(next)
        log("自动更新策略已更新为：\(AutoUpdateMode(rawValue: modeVal)!.display)")
      } else if q("choose_core") == "1" || body["choose_core"] == "1" {
        guard !snapshot, plan == nil, !starting else { throw Problem("请先停止代理再更改独立内核路径") }
        let panel = NSOpenPanel()
        panel.message = "选择可信的 arm64 Mihomo 内核可执行文件（如 verge-mihomo）"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let chosen = panel.url else { return ["ok": true, "cancelled": true] }
        try verifyCore(chosen.path)
        var next = profile
        next.customCorePath = chosen.path
        try persist(next)
        log("已核验并保存可信独立内核路径")
      } else {
        throw Problem("此平台未支持")
      }
      return ok
    case "/api/domestic/scan":
      scanDomestic()
      return ok
    case "/api/domestic/set":
      guard !scanningDomestic, let app = localApps.first(where: { $0.id == body["id"] }),
        let value = body["enabled"], ["0", "1"].contains(value)
      else { throw Problem("请重新扫描应用") }
      if value == "1" && !app.preset && !snapshot && !isolatedTestMode {
        guard
          confirmPrompt("允许「" + app.name + "」直连本地网络？", app.id + "\n支持简体中文不代表应用来自中国大陆。该应用将看到本地公网 IP，请确认应用身份。")
        else { return ok }
      }
      var nextDom = profile
      var choices = nextDom.localApps ?? [:]
      choices[app.key] = (value == "1")
      if app.preset { choices[app.id] = value == "1" }
      nextDom.localApps = choices
      try persist(nextDom)
      refreshLiveDomesticBypass()
      log(plan != nil ? "已更新直连应用「\(app.name)」（新连接立即生效）" : "已保存直连选择 · 独立接管后生效")
      return ok
    case "/api/domestic/batch":
      guard !scanningDomestic else { throw Problem("正在扫描应用，请稍候") }
      var nextDom = profile
      var choices = nextDom.localApps ?? [:]
      let mode = body["mode"] ?? ""
      if mode == "presets" {
        for app in localApps {
          choices[app.key] = app.preset
          if app.preset { choices[app.id] = true }
        }
        nextDom.localApps = choices
        try persist(nextDom)
        refreshLiveDomesticBypass()
        log(plan != nil ? "已恢复默认大陆应用直连（新连接立即生效）" : "已恢复默认大陆应用直连")
        return ["ok": true, "updated": localApps.count]
      }
      let enableSet = Set((body["enable_ids"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty })
      let disableSet = Set((body["disable_ids"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty })
      let singleIDs = (body["ids"] ?? "").split(separator: ",").map(String.init).filter { !$0.isEmpty }
      let singleVal = body["enabled"]
      var toEnable = [DomesticApp]()
      var toDisable = [DomesticApp]()
      if !enableSet.isEmpty || !disableSet.isEmpty {
        toEnable = localApps.filter { enableSet.contains($0.id) }
        toDisable = localApps.filter { disableSet.contains($0.id) }
      } else if let singleVal, ["0", "1"].contains(singleVal) {
        let targets: [DomesticApp]
        if body["ids"] == "*" {
          targets = localApps
        } else {
          let wanted = Set(singleIDs)
          targets = localApps.filter { wanted.contains($0.id) }
        }
        if singleVal == "1" { toEnable = targets } else { toDisable = targets }
      } else {
        throw Problem("批量参数无效")
      }
      let newlyEnabledCandidates = toEnable.filter { !$0.preset && !$0.enabled(profile) }
      if !newlyEnabledCandidates.isEmpty && !snapshot && !isolatedTestMode {
        let preview = newlyEnabledCandidates.prefix(5).map(\.name).joined(separator: "、")
        let suffix = newlyEnabledCandidates.count > 5 ? " 等 \(newlyEnabledCandidates.count) 款" : ""
        guard confirmPrompt(
          "批量允许 \(newlyEnabledCandidates.count) 款候选应用直连？",
          "包含：\(preview)\(suffix)。\n这些应用的新连接将使用本地公网 IP，仅对已签名应用本体生效。"
        ) else {
          return ["ok": true, "cancelled": true]
        }
      }
      var changedCount = 0
      for app in toEnable {
        if !app.enabled(profile) { changedCount += 1 }
        choices[app.key] = true
        if app.preset { choices[app.id] = true }
      }
      for app in toDisable {
        if app.enabled(profile) { changedCount += 1 }
        choices[app.key] = false
        if app.preset { choices[app.id] = false }
      }
      nextDom.localApps = choices
      try persist(nextDom)
      refreshLiveDomesticBypass()
      log(plan != nil ? "已批量更新 \(changedCount) 款大陆应用直连（新连接立即生效）" : "已批量保存 \(changedCount) 款大陆应用直连")
      return ["ok": true, "updated": changedCount]
    default: break
    }
    if plan != nil && ["/api/route-lines","/api/select","/api/clear-stall"].contains(parts.path) {
      var params = body
      if params["group"] == nil && parts.path == "/api/select" { params["group"] = q("group") }
      if params["node"] == nil { params["node"] = q("node") }
      try liveChange(parts.path, params)
      return ok
    }
    switch parts.path {
    case "/api/channels/refresh":
      guard !starting, !hotBusy, !installing, !switching else { throw Problem("请等待当前操作完成") }
      scanSources()
      return ok
    case "/api/channels/switch":
      guard !starting, !hotBusy, !installing, !switching else { throw Problem("请等待当前操作完成") }
      let slot = q("slot") == "2" ? 1 : 0
      let targetID = q("id")
      guard !scanning, let item = sources.first(where: { $0.id == targetID || $0.aliasIDs.contains(targetID) }) else {
        throw Problem("请刷新订阅后重选")
      }
      let otherID = sourceIDs[1 - slot]
      let otherAliases = Set(sources.first(where: { $0.id == otherID || $0.aliasIDs.contains(otherID) })?.aliasIDs ?? [])
      let isSameAsOther = !otherID.isEmpty && (item.id == otherID || item.aliasIDs.contains(otherID) || otherAliases.contains(item.id))
      guard !isSameAsOther || profile.dual != true else {
        throw Problem("两个通道不能重复选择同一订阅")
      }
      if plan != nil {
        let prefix = "\(slot+1) · "
        let slotPinned = profile.pins.prefix(3).contains { $0?.name.hasPrefix(prefix) == true }
        if slotPinned {
          let label = slot == 0 ? "主通道 1" : "备用通道 2"
          let other = slot == 0 ? "备用通道 2" : "主通道 1"
          throw Problem("\(label)正被当前线路使用，请先在下方将线路切到\(other)（或停止代理后再更换\(label)）")
        }
      }
      if item.isSavedVault {
        var next = profile
        var refs = next.sources ?? [:]
        refs[String(slot)] = item.id
        next.sources = refs
        try persist(next)
        trials = trials.filter { !$0.key.hasPrefix("\(slot+1) · ") }
        load(item, slot)
        log("已切换至已保存订阅「\(item.title)」· 未改动已固定节点")
        return ok
      }
      let imported = try readNodes(item.file, strict: true)
      let usable = Subscription.usable(imported)
      guard !usable.isEmpty,
        try JSONSerialization.data(withJSONObject: usable, options: .sortedKeys)
          == JSONSerialization.data(withJSONObject: item.nodes, options: .sortedKeys)
      else { throw Problem("订阅已变化，请先刷新通道") }
      var next = profile
      var refs = next.sources ?? [:]
      refs[String(slot)] = item.id
      next.sources = refs
      try persist(next)
      trials = trials.filter { !$0.key.hasPrefix("\(slot+1) · ") }
      load(item, slot)
      log("已载入订阅「\(item.title)」· 现网节点未切换")
      return ok
    default:
      break
    }
    guard plan == nil, !starting else { throw Problem("请先停止本地入口再编辑") }
    startError = nil
    let oldMeasured = measured
    let oldDraft = countryDraft
    let oldTrials = trials
    let oldBaselineRev = baselineRevision
    var next = profile
    switch parts.path {
    case "/api/use-current":
      guard !scanning, !externalChecking, armed, alert == nil, external.count == 4,
        external == profile.externalBaseline
      else { throw Problem("请先核验当前四组出口") }
      var locks = next.countries ?? [:]
      for j in groups.indices.prefix(3) {
        guard let name = liveNode(j), let raw = nodes[name], let cc = Market.code(name),
          let sample = external[groups[j]], sample.v4.country == cc
        else {
          throw Problem("请先载入当前 Clash 订阅，并确认节点标签与实测地区一致")
        }
        next.pins[j] = try Binding(name, raw)
        locks[groups[j]] = cc
      }
      let stamp = sampleID
      guard
        ask(
          "沿用已核验的三组出口？",
          "会替换这三组的国家、固定节点和基准，未单独分流的应用跟随浏览器。当前 Clash 保持不变。\n"
            + groups.prefix(3).compactMap { locks[$0].map(Market.label) }.joined(separator: " · ")),
        stamp == sampleID, armed, alert == nil, !externalChecking,
        external == profile.externalBaseline
      else { return ok }
      next.countries = locks
      next.manualRebind = nil
      next.expected = external.filter { $0.key != groups[3] }
      try persist(next)
      log("已绑定三组预设与基准 · 现网仍由 Clash 接管")
      return ok
    case "/api/route-lines":
      guard body["action"] == "update", let id = body["id"],
        let i = groups.prefix(3).firstIndex(of: id),
        let country = body["country"], Market.valid(country),
        nodes.keys.contains(where: { Market.code($0) == country })
      else { throw Problem("订阅缺少该地区节点") }
      // Idle preset editing never requires closing running apps!
      // Store as a draft until a valid same-country node is chosen, preserving the original pin & baseline.
      if let previous = lock(i), previous == country {
        countryDraft[i] = nil
        audit.record(source: .uiButton, action: .presetDraft, fromState: .draft, toState: .idle, lineIndex: i)
        log("已取消国家更改，保留原预设")
        return ok
      }
      if profile.pins[i] != nil {
        countryDraft[i] = country
        audit.record(source: .uiButton, action: .presetDraft, fromState: .idle, toState: .draft, lineIndex: i)
        log("已选择预设国家「" + Market.label(country) + "」草稿 · 请选择同国节点后生效（原绑定暂保留）")
        return ok
      }
      var locks = next.countries ?? [:]
      locks[id] = country
      next.countries = locks
      countryDraft[i] = nil
      do { try persist(next) } catch { countryDraft = oldDraft; throw error }
      audit.record(source: .uiButton, action: .presetSave, fromState: .idle, toState: .idle, lineIndex: i)
      log("已锁定" + Market.label(country) + " · 请手动选择同地区节点，现网未变")
      return ok
    case "/api/clear-pin":
      guard let i = groups.prefix(3).firstIndex(of: q("group")) else { throw Problem("未知组") }
      countryDraft[i] = nil
      next.pins[i] = nil
      next.countries?.removeValue(forKey: groups[i])
      do { try persist(next) } catch { countryDraft = oldDraft; throw error }
      audit.record(source: .uiButton, action: .presetSave, fromState: .idle, toState: .idle, lineIndex: i)
      log("已清除独立预设 · 当前分流未变")
      return ok
    case "/api/import", "/api/discover", "/api/sources/refresh":
      let i = q("slot") == "2" ? 1 : 0
      if parts.path == "/api/sources/refresh" {
        let targetID = body["id"] ?? (q("id").isEmpty ? sourceIDs[i] : q("id"))
        if !targetID.isEmpty, let item = sources.first(where: { $0.id == targetID }), item.isSavedVault {
          guard item.kind == "local_file" else {
            throw Problem("在线订阅请通过主界面刷新按钮触发代理刷新")
          }
          do {
            let imported = try readNodes(item.file, strict: true)
            let updated = try vault.recordRefreshSuccess(id: item.id, importedNodes: imported)
            reloadMergedSources()
            if sourceIDs[i] == item.id {
              load(updated.asSubscription(fallbackDir: directory), i)
            }
            log("已刷新本地订阅「\(updated.meta.title)」（\(updated.nodes.count) 个节点），已固定节点未更改")
            return ok
          } catch {
            let msg = (error as? Problem)?.errorDescription ?? "刷新失败"
            try? vault.recordRefreshFailure(id: item.id, message: msg)
            reloadMergedSources()
            throw Problem("刷新失败（\(msg)），已保留上一份有效配置")
          }
        }
        if !sourceIDs[i].isEmpty {
          scanSources()
          return ok
        }
        guard let previous = sourceURLs[i] else { throw Problem("请先选择本地文件") }
        let imported = try readNodes(previous, strict: true)
        try applyCatalog(imported, i, previous)
        return ok
      }
      let url: URL
      if parts.path == "/api/discover" {
        guard let selected = try LocalSource.choose(i) else { return ok }
        url = selected
      } else {
        let panel = NSOpenPanel()
        panel.message = "仅选择可信的 Clash YAML 或 JSON，将安全保存至多订阅库"
        guard panel.runModal() == .OK, let selected = panel.url else { return ok }
        url = selected
      }
      let imported = try readNodes(url, strict: true)
      if parts.path == "/api/import" {
        let rec = try vault.addLocalFile(
          title: url.deletingPathExtension().lastPathComponent,
          vendor: "本地 Clash 订阅",
          fileURL: url,
          importedNodes: imported)
        let sub = rec.asSubscription(fallbackDir: directory)
        var next = profile
        var refs = next.sources ?? [:]
        refs[String(i)] = sub.id
        next.sources = refs
        try persist(next)
        reloadMergedSources()
        load(sub, i)
        log("已导入并保存本地订阅「\(sub.title)」（\(sub.nodes.count) 个节点），重启后自动恢复")
        return ok
      }
      try applyCatalog(imported, i, url)
      return ok
    case "/api/select":
      guard let i = groups.prefix(3).firstIndex(of: body["group"] ?? q("group")) else {
        throw Problem("无效线路")
      }
      let name = body["node"] ?? q("node")
      if name == blocked {
        next.pins[i] = nil
        countryDraft[i] = nil
      } else {
        guard let country = countryDraft[i] ?? lock(i) else { throw Problem("请在本组第 1 项选择国家或地区，选中即锁定") }
        guard let node = nodes[name] else { throw Problem("当前订阅中找不到这个节点，请刷新订阅") }
        guard Market.code(name) == country else { throw Problem("节点与已锁定地区不符，请重选节点") }
        var locks = next.countries ?? [:]
        locks[groups[i]] = country
        next.countries = locks
        let pin = try Binding(name, node)
        if let old = next.pins[i], old.name == name, old != pin {
          guard confirmPrompt(
            "同名节点的地址或身份已改变，确认重新绑定？",
            labels[i] + "\n" + name + "\n身份摘要 " + String(pin.identity.prefix(16))
              + "\n不会修改第三方 VPN 正在使用的节点。独立入口将核验 IPv4 地区及原出口基准。")
          else {
            throw Problem("已取消，保留原绑定")
          }
          // Invalidate cached trial result when node identity changes under the same name.
          trials[name] = nil
        }
        if next.pins[i] != pin && !next.expected.isEmpty {
          var pending = next.manualRebind ?? [:]
          pending[groups[i]] = pin.identity
          next.manualRebind = pending
        }
        next.pins[i] = pin
        countryDraft[i] = nil
        if let slot = Int(name.prefix(1)), (1...2).contains(slot), !sourceIDs[slot - 1].isEmpty {
          var sources = next.sources ?? [:]
          sources[String(slot - 1)] = sourceIDs[slot - 1]
          next.sources = sources
        }
      }
      measured = [:]
    case "/api/peer":
      let externalMode = (!isPortMode && plan == nil && observation?.tun == true)
      let upstreamMode = isPortMode
      let requiredKeys: Set<String>
      let titleText: String
      let currentMap: [String: ExitPair]
      if externalMode {
        requiredKeys = Set(groups)
        titleText = "多设备核对 · 外部 Clash 只读基准"
        currentMap = next.externalBaseline ?? [:]
      } else if upstreamMode {
        guard !enabled.isEmpty else { throw Problem("请先绑定可用的本机上游端口") }
        requiredKeys = enabled
        titleText = "多设备核对 · 上游端口基准"
        currentMap = (next.upstreamBaseline ?? [:]).filter { requiredKeys.contains($0.key) }
      } else {
        guard !enabled.isEmpty else { throw Problem("请先选择固定节点") }
        requiredKeys = enabled
        titleText = "多设备核对 · 私有订阅独立基准"
        currentMap = next.independent.expected
      }
      let panel = NSAlert()
      panel.messageText = titleText
      panel.informativeText = "三类基准（独立订阅 / 上游端口 / 外部只读）严格隔离，互不混用。可粘贴另一台设备已确认的 IPv4 JSON 进行核对，不会自动联网同步。"
      let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 430, height: 168))
      let view = NSTextView(frame: scroll.bounds)
      view.isRichText = false
      view.isAutomaticQuoteSubstitutionEnabled = false
      view.string = String(
        decoding: try JSONEncoder().encode(currentMap),
        as: UTF8.self)
      scroll.documentView = view
      scroll.hasVerticalScroller = true
      panel.accessoryView = scroll
      panel.addButton(withTitle: "取消")
      panel.addButton(withTitle: "核对")
      guard panel.runModal() == .alertSecondButtonReturn else { return ok }
      let imported = try parsePeer(Data(view.string.utf8), requiredKeys)
      if externalMode {
        guard external.count == 4 else { throw Problem("请先核验本机四组出口") }
        let differences = groups.indices.filter { imported[groups[$0]] != external[groups[$0]] }.map
        { labels[$0] }
        let result = NSAlert()
        result.messageText = differences.isEmpty ? "与本机四组实测一致" : "与本机实测不同"
        result.informativeText = differences.joined(separator: "、") + "\n仅比对外部只读基准，不会修改第三方 VPN 或其他模式基准。"
        result.runModal()
        return ok
      }
      let details = groups.indices.compactMap { i in
        imported[groups[i]].map { labels[i] + "\n" + $0.display }
      }.joined(separator: "\n")
      if upstreamMode {
        guard confirmPrompt("替换上游端口模式的预期出口基准？", details + "\n仅影响上游端口模式。") else { return ok }
        var map = next.upstreamBaseline ?? [:]
        for (k, v) in imported { map[k] = v }
        next.upstreamBaseline = map
      } else {
        guard confirmPrompt("替换私有订阅模式的预期出口基准？", details + "\n仅影响私有订阅模式。") else { return ok }
        next.manualRebind = nil
        next.expected = imported
      }
      baselineRevision += 1
      measured = [:]
    case "/api/unlock":
      if isPortMode {
        guard confirmPrompt("清除上游端口模式的出口基准？", "仅清除上游端口模式基准，不影响私有订阅或外部只读基准。") else { return ok }
        next.upstreamBaseline = [:]
      } else {
        guard confirmPrompt("清除私有订阅模式的预期出口？", "仅清除独立订阅锁定基准，不影响上游端口或外部只读基准。下次需重新确认，不会自动放行。") else { return ok }
        next.manualRebind = nil
        next.expected = [:]
      }
      baselineRevision += 1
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
          guard groups.prefix(3).contains(id) else { throw Problem("禁止直连或未知目标") }
          next.rules[name] = id
          next.notes[name] = body["note"] ?? ""
        }
      default: throw Problem("未知操作")
      }
    default: throw Problem("当前 macOS 版不支持此操作")
    }
    do {
      try persist(next)
    } catch {
      measured = oldMeasured
      countryDraft = oldDraft
      trials = oldTrials
      baselineRevision = oldBaselineRev
      throw error
    }
    log("独立入口预设已保存 · 当前网络未变")
    return ok
  }
}

extension Session {
  func bestDistinctSubscription(excluding otherID: String, preferredOtherVendorThan vendor: String?) -> Subscription? {
    let otherAliases = Set(sources.first(where: { $0.id == otherID || $0.aliasIDs.contains(otherID) })?.aliasIDs ?? [])
    let candidates = sources.filter { item in
      item.id != otherID
        && (otherID.isEmpty || !item.aliasIDs.contains(otherID))
        && !otherAliases.contains(item.id)
    }
    if let vendor, !vendor.isEmpty {
      if let diffVendorHealthy = candidates.first(where: { $0.vendor != vendor && !$0.quotaExhausted }) {
        return diffVendorHealthy
      }
    }
    if let anyHealthy = candidates.first(where: { !$0.quotaExhausted }) {
      return anyHealthy
    }
    if let vendor, !vendor.isEmpty, let diffVendor = candidates.first(where: { $0.vendor != vendor }) {
      return diffVendor
    }
    return candidates.first
  }
  func mergedSourcesList(discovered: [Subscription]) -> [Subscription] {
    let vaultRecords = vault.loadAll().records
    let saved = vaultRecords.map { $0.asSubscription(fallbackDir: directory) }
    var merged = [Subscription]()
    var matchedDiscoveredIDs = Set<String>()
    for sv in saved {
      if sv.kind == "saved_copy",
        let live = discovered.first(where: { $0.id == sv.id || $0.aliasIDs.contains(sv.id) })
      {
        var upgraded = live
        for alt in [sv.id] + sv.aliasIDs where upgraded.id != alt && !upgraded.aliasIDs.contains(alt) {
          upgraded.aliasIDs.append(alt)
        }
        merged.append(upgraded)
        matchedDiscoveredIDs.insert(live.id)
      } else {
        merged.append(sv)
      }
    }
    let alreadyIDs = Set(merged.flatMap { [$0.id] + $0.aliasIDs })
    for item in discovered where !matchedDiscoveredIDs.contains(item.id) && !alreadyIDs.contains(item.id) {
      merged.append(item)
    }
    return merged
  }
  func reloadMergedSources() {
    let existingDiscovered = sources.filter { !$0.isSavedVault }
    let merged = mergedSourcesList(discovered: existingDiscovered)
    restoreSources(merged)
  }
  func scanSources() {
    guard !snapshot, !scanning else { return }
    scanning = true
    let isCand = RuntimeEnv.isCandidate
    DispatchQueue.global(qos: .utility).async {
      let discovered = isCand ? [] : Subscription.scan()
      DispatchQueue.main.async {
        self.scanning = false
        let merged = self.mergedSourcesList(discovered: discovered)
        self.restoreSources(merged)
        self.log(merged.isEmpty ? "未发现可用订阅 · 可跟随已运行的 VPN 端口，或导入已有订阅" : "已加载 \(merged.count) 份订阅 · 当前分流未变")
      }
    }
  }
  static func restoredSource(_ list: [Subscription], slot: Int, profile: Profile) -> Subscription? {
    let prefix = "\(slot+1) · "
    let saved = profile.pins.prefix(3).compactMap { $0 }.filter { $0.name.hasPrefix(prefix) }
    if saved.isEmpty { return slot == 0 ? list.first { $0.active } : nil }
    let matches = list.filter { source in
      saved.allSatisfy { binding in
        let rawName = String(binding.name.dropFirst(prefix.count))
        guard let raw = source.nodes[rawName] else { return false }
        return (try? Binding(binding.name, raw)) == binding
      }
    }
    if matches.count == 1 { return matches.first }
    return matches.first { $0.active } ?? (slot == 0 ? list.first { $0.active } : nil)
  }
  func restoreSources(_ list: [Subscription]) {
    sources = list
    for i in 0..<2 {
      if sourceURLs[i] != nil && sourceIDs[i].isEmpty { continue }
      if plan != nil {
        let slotPrefix = "\(i+1) · "
        let slotPinned = profile.pins.prefix(3).contains { $0?.name.hasPrefix(slotPrefix) == true }
        if slotPinned && !sourceIDs[i].isEmpty && !catalogs[i].isEmpty {
          continue
        }
      }
      let wanted = profile.sources?[String(i)] ?? (sourceIDs[i].isEmpty ? nil : sourceIDs[i])
      var selected: Subscription?
      if let wanted {
        selected = list.first { $0.id == wanted || $0.aliasIDs.contains(wanted) }
      } else {
        selected = Self.restoredSource(list, slot: i, profile: profile)
      }
      if i == 1 && profile.dual == true {
        let slot0ID = sourceIDs[0]
        let slot0Item = list.first(where: { $0.id == slot0ID || $0.aliasIDs.contains(slot0ID) })
        let duplicatesSlot0 = selected.map { s in
          !slot0ID.isEmpty && (s.id == slot0ID || s.aliasIDs.contains(slot0ID) || (slot0Item?.aliasIDs.contains(s.id) == true))
        } ?? false
        if selected == nil || duplicatesSlot0 {
          selected = bestDistinctSubscription(excluding: slot0ID, preferredOtherVendorThan: slot0Item?.vendor)
        }
      }
      guard let item = selected else {
        if wanted != nil && plan == nil {
          sourceIssue[i] = wanted == "manual" ? "请重新导入手动来源" : "原订阅不可用，请重选"
          catalogs[i] = [:]
          sourceURLs[i] = nil
          sourceIDs[i] = ""
        }
        continue
      }
      load(item, i)
    }
  }
  func load(_ item: Subscription, _ i: Int) {
    sourceURLs[i] = item.file
    sourceIDs[i] = item.id
    sourceIssue[i] = ""
    catalogs[i] = Dictionary(
      uniqueKeysWithValues: item.nodes.map { ("\(i+1) · " + $0.key, $0.value) })
    if plan == nil {
      measured = [:]
    }
  }
  func lock(_ i: Int) -> String? {
    let id = groups[i]
    if let cc = profile.countries?[id] { return cc }
    if let pin = profile.pins[i] { return Market.code(pin.name) }
    return nil
  }
  func liveNode(_ i: Int) -> String? {
    guard let o = observation, o.guardableIndex(i), !denied.contains(i),
      let current = sources.first(where: { $0.active && $0.vendor == "Clash Verge Rev" }),
      let slot = sourceIDs.firstIndex(of: current.id), slot == 0 || profile.dual == true
    else { return nil }
    let name = "\(slot+1) · " + o.targets[i]
    return nodes[name] != nil ? name : nil
  }
}
extension Observation {
  func guardableIndex(_ i: Int) -> Bool {
    tun && targets.indices.contains(i) && manual.indices.contains(i) && manual[i]
  }
}
