import WebKit

final class Host: NSObject, NSApplicationDelegate, WKScriptMessageHandlerWithReply,
  WKNavigationDelegate, WKUIDelegate, NSWindowDelegate
{
  let session = Session()
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: snapshot && CommandLine.arguments.contains("--narrow") ? 980 : 1320, height: 950),
    styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
  var downloading = false
  var offered: MacUpdate?
  var offeredContext: UpdateTransportContext?
  var offeredAllowPreview = false
  var updateRequestSeq = 0
  var updatePhase: UpdatePhase = .idle {
    didSet { session.runtimeUpdatePhase = updatePhase }
  }
  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool
  {
    show()
    return true
  }
  var web: WKWebView!
  let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
  func applicationDidFinishLaunching(_ notification: Notification) {
    let menu = NSMenu()
    let file = NSMenu()
    let edit = NSMenu()
    menu.addItem(withTitle: "应用", action: nil, keyEquivalent: "").submenu = file
    file.addItem(
      withTitle: "退出", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    menu.addItem(withTitle: "编辑", action: nil, keyEquivalent: "").submenu = edit
    for (t, s, k) in [
      ("剪切", "cut:", "x"), ("复制", "copy:", "c"), ("粘贴", "paste:", "v"), ("全选", "selectAll:", "a"),
    ] { edit.addItem(withTitle: t, action: Selector(s), keyEquivalent: k) }
    NSApp.mainMenu = menu
    let tray = NSMenu()
    for (t, s) in [
      ("打开稳定器", #selector(show)),
      ("隐藏窗口", #selector(hideWindow)),
      ("停止代理 / 恢复原网络", #selector(halt)),
      ("恢复上一份配置", #selector(restore)),
      ("退出", #selector(quit)),
    ] {
      tray.addItem(withTitle: t, action: s, keyEquivalent: "").target = self
    }
    item.menu = tray
    item.button?.title = "出口 · 停"
    session.changed = { [weak self] in
      guard let self else { return }
      self.item.button?.title =
        !self.session.blockedGroups.isEmpty
        ? "出口 · 阻断"
        : self.session.alert != nil || self.session.reason.contains("警告")
        ? "出口 · 警告"
        : self.session.engine.relay.flowing
          ? (self.session.isPortMode ? "出口 · 上游" : "出口 · TCP")
          : self.session.observation?.guarded == true ? "出口 · 监控" : "出口 · 停"
      self.item.button?.toolTip = self.session.reason
      self.web.evaluateJavaScript("refresh()")
    }
    let config = WKWebViewConfiguration()
    config.websiteDataStore = .nonPersistent()
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "router")
    let js = try! String(
      contentsOf: Bundle.main.url(forResource: "adapter", withExtension: "js")!, encoding: .utf8)
    config.userContentController.addUserScript(
      WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: true))
    web = WKWebView(frame: window.contentView!.bounds, configuration: config)
    web.navigationDelegate = self
    web.uiDelegate = self
    window.delegate = self
    window.isReleasedWhenClosed = false
    window.title = "IP 出口稳定器 · macOS " + MacUpdate.current
    window.contentView = web
    window.center()
    if snapshot && CommandLine.arguments.contains("--show-routing") {
      session.observation = try? Observation.sample()
      session.reason = "Clash 只读快照 · 独立入口关闭"
    }
    if snapshot && CommandLine.arguments.contains("--fixture") {
      let file = URL(fileURLWithPath: "/example.invalid/fixture.yaml")
      let demo: [String: Node] = [
        "日本 01": ["type": "ss", "server": "example.invalid", "port": 443],
        "香港 01": ["type": "ss", "server": "example.invalid", "port": 443],
        "🇯🇵 日本 + 02 #&%": ["type": "ss", "server": "example.invalid", "port": 443],
      ]
      session.restoreSources([
        Subscription(
          file: file, vendor: "Clash Verge Rev", title: "模拟订阅", active: true, nodes: demo,
          quotaText: "已用 14.0 GB / 100.0 GB (14%)", expireText: "到期 2027-01-13")
      ])
      session.profile.countries = Dictionary(
        uniqueKeysWithValues: groups.enumerated().map { ($0.element, $0.offset == 0 ? "JP" : "HK") }
      )
      session.profile.dual = CommandLine.arguments.contains("--dual")
      if session.profile.dual == true {
        let spare = Subscription(
          file: file.deletingLastPathComponent().appendingPathComponent("second.yaml"),
          vendor: "阡陌星云", title: "模拟订阅 B", active: false, nodes: demo)
        session.sources.append(spare)
        session.load(spare, 1)
      }
      session.upstreams = [
        UpstreamEntry(
          id: "port:7890", vendor: "阡陌星云", label: "阡陌星云 · 127.0.0.1:7890", port: 7890,
          capability: .mixed, manual: false, running: true, ownerStatus: "privileged_or_unknown",
          ownerName: "", ownerPID: 0, systemProxyTarget: true, controllerExcluded: false,
          note: "当前系统代理指向此端口"),
        UpstreamEntry(
          id: "port:7897", vendor: "Clash Verge Rev", label: "Clash Verge Rev · 127.0.0.1:7897", port: 7897,
          capability: .mixed, manual: false, running: true, ownerStatus: "privileged_or_unknown",
          ownerName: "", ownerPID: 0, systemProxyTarget: false, controllerExcluded: false,
          note: "本机回环可用"),
        UpstreamEntry(
          id: "port:9097", vendor: "Clash Verge Rev", label: "Clash Verge Rev · 127.0.0.1:9097", port: 9097,
          capability: .controlAPI, manual: false, running: true, ownerStatus: "privileged_or_unknown",
          ownerName: "", ownerPID: 0, systemProxyTarget: false, controllerExcluded: true,
          note: "控制接口已排除"),
        UpstreamEntry(
          id: "tun:com.example.tunonly", vendor: "示例隧道VPN", label: "示例隧道VPN · 仅系统隧道", port: 0,
          capability: .tunOnly, manual: false, running: true, ownerStatus: "tunnel_only",
          ownerName: "示例隧道VPN", ownerPID: 0, systemProxyTarget: false, controllerExcluded: false,
          note: "已发现但未提供可用本机代理端口"),
      ]
      session.mockSysProxy = [
        "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890,
        "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": 7890,
        "SOCKSEnable": 1, "SOCKSProxy": "127.0.0.1", "SOCKSPort": 7890,
      ]
      if CommandLine.arguments.contains("--example-port") || CommandLine.arguments.contains("--example-port-multi") {
        session.profile.operatingMode = "port"
        session.profile.primaryUpstreamPort = 7890
        if CommandLine.arguments.contains("--example-port-multi") {
          session.profile.upstreamPorts = [groups[0]: 7890, groups[1]: 7897, groups[2]: 7897]
        }
      }
      session.reason = "模拟环境 · 仅供界面验收"
    }
    if !snapshot {
      session.scanSources()
      session.scanUpstreams()
      session.savedOnce = session.claimSavedOnce()
      session.scanDomestic(approvedOnly:true)
      if session.savedOnce || Session.requestsJapan(Array(CommandLine.arguments.dropFirst())) {
        session.beginJapanOnce()
      }
      if session.takeover.pending { session.log("警告 · 上次接管未结束，请核查并恢复原网络") }
    }
    if !snapshot && !CommandLine.arguments.contains("--background") { show() }
    web.loadHTMLString(
      try! String(
        contentsOf: Bundle.main.url(forResource: "index", withExtension: "html")!, encoding: .utf8),
      baseURL: nil)
  }
  @objc func show() {
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }
  @objc func hideWindow() { window.orderOut(nil) }
  @objc func halt() { session.japanDeadline = nil; session.releaseNetwork(source: .menu) }
  @objc func quit() { NSApp.terminate(nil) }
  @objc func restore() {
    guard !snapshot, session.denied.isEmpty, !session.switching, !session.externalChecking,
      session.plan == nil, ask("恢复上一份本机配置？", "不包含订阅内容。恢复后需重新验证。")
    else { return }
    do {
      let saved = try session.decode(session.backup)
      guard (saved.quarantine ?? []).isEmpty else { throw Problem("该备份存在未解除的阻断") }
      try session.persist(saved, restore: true)
      session.invalidateExternal()
      session.measured = [:]
      session.sourceIDs = ["", ""]
      session.sourceURLs = [nil, nil]
      session.catalogs = [[:], [:]]
      session.scanSources()
      session.log("已恢复 · 入口关闭")
    } catch { session.log("备份不可用 · 入口关闭") }
  }
  func windowShouldClose(_ sender: NSWindow) -> Bool {
    sender.orderOut(nil)
    return false
  }
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if session.installing { return .terminateCancel }
    if session.takeover.pending {
      if session.takeover.isLegacyPending {
        session.engine.stop()
        session.audit.record(
          source: .quit, action: .legacyRestorePrompt,
          fromState: .recovery, toState: .recovery, errorCode: .legacyReceiptHeld)
        let info = NSAlert()
        info.messageText = "检测到旧版接管收据，已跳过自动恢复第三方 VPN"
        info.informativeText = "为避免干扰第三方软件，退出时不会自动修改 Clash 或系统 VPN。如需恢复，请下次启动后点击「历史收据恢复」。"
        info.runModal()
        return .terminateNow
      }
      session.releaseNetwork(source: .quit)
      if session.takeover.pending { return .terminateCancel }
    } else if session.plan != nil {
      session.stop("程序退出 · 已停止本地代理", source: .quit, errorCode: .appQuit)
    }
    return .terminateNow
  }
  func applicationWillTerminate(_ n: Notification) { session.engine.stop() }
  func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { session.stop("界面异常 · 已停止入口") }
  func webView(
    _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
    decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
  ) {
    decisionHandler(
      action.request.url?.absoluteString == "about:blank" && action.navigationType == .other
        ? .allow : .cancel)
  }
  func webView(
    _ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
    initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void
  ) { completionHandler(ask("确认操作", message)) }
  func userContentController(
    _ userContentController: WKUserContentController, didReceive message: WKScriptMessage,
    replyHandler: @escaping (Any?, String?) -> Void
  ) {
    guard message.frameInfo.isMainFrame, message.webView === web,
      let payload = message.body as? Node,
      let url = payload["url"] as? String
    else {
      replyHandler(nil, "Invalid")
      return
    }
    do {
      let endpoint = URLComponents(string: url)
      let i = endpoint?.queryItems?.first(where: { $0.name == "slot" })?.value == "2" ? 1 : 0
      if i == 1 && session.profile.dual != true { throw Problem("请先在设置中开启双通道") }
      if !["/api/status", "/api/processes"].contains(endpoint?.path ?? "") {
        session.japanDeadline = nil
      }
      let refreshing =
        endpoint?.path == "/api/sources/refresh" && session.sourceURLs[i]?.scheme == "https"
      let release = endpoint?.path == "/api/update/check"
      if endpoint?.path == "/api/update/status" {
        let pending = session.pendingUpdate.flatMap { p -> Node? in
          guard p.needsSwitch || p.isInterrupted || p.phase == UpdatePhase.rollbackFailed.rawValue else { return nil }
          return [
            "version": p.version, "build": p.build, "phase": p.phase,
            "previous_version": p.previousVersion,
            "launch_agent_updated": p.launchAgentUpdated,
            "last_error": p.lastError ?? "",
          ]
        }
        let pLabel: String = offeredContext?.proxy.sourceLabel ?? ""
        let pScheme: String = offeredContext?.proxy.scheme.uppercased() ?? ""
        let pendingVal: Any = pending ?? NSNull()
        replyHandler([
          "ok": true,
          "phase": session.pendingCorruptMessage != nil ? "corrupt" : (pending != nil ? (pending?["phase"] ?? updatePhase.rawValue) : updatePhase.rawValue),
          "downloading": downloading,
          "has_offer": offered != nil,
          "offer_version": (offered?.version ?? "") as String,
          "offer_prerelease": (offered?.prerelease ?? false) as Bool,
          "proxy_label": pLabel,
          "proxy_scheme": pScheme,
          "pending_corrupt": session.pendingCorruptMessage != nil,
          "pending_corrupt_msg": (session.pendingCorruptMessage ?? "") as String,
          "pending_update": pendingVal,
        ], nil)
        return
      }
      if !snapshot && (release || endpoint?.path == "/api/update/install") {
        guard !downloading, !session.switching, !session.starting else {
          throw Problem("请等待当前网络操作完成")
        }
        let body = payload["body"] as? [String: String] ?? [:]
        let allowPreview: Bool
        if let raw = body["allow_preview"] {
          allowPreview = (raw == "1") && MacUpdate.isPreviewBuild
        } else {
          allowPreview = MacUpdate.isPreviewBuild
        }
        let item = release ? nil : offered
        let ctx: UpdateTransportContext
        if release {
          offered = nil
          offeredContext = nil
          offeredAllowPreview = allowPreview
          ctx = try session.buildUpdateTransportContext()
          updatePhase = .checking
        } else {
          guard let item, let oldCtx = offeredContext,
            item.isAvailable(installedVersion: MacUpdate.current, allowPreviewChannel: offeredAllowPreview)
          else {
            throw Problem("请先点击「重试检查」确认可用更新与受保护代理入口")
          }
          switch MacUpdate.loadPendingState(in: session.directory) {
          case .none: break
          case .corrupt(let msg):
            throw Problem("更新事务记录损坏（\(msg)），请先点击「清理损坏记录」")
          case .loaded(let pending):
            if pending.blocksNewInstall {
              throw Problem(pending.phase == UpdatePhase.rollbackFailed.rawValue ? "上次更新回滚未完成，禁止启动新更新，请先手动核查恢复状态" : "已有未完成或待切换版本 v\(pending.version)，请先切换或撤销后再安装")
            }
          }
          try session.validateUpdateTransport(oldCtx)
          ctx = oldCtx
          guard
            ask(
              "安装 macOS " + item.version + "？",
              "将锁定 \(ctx.proxy.sourceLabel)（\(ctx.proxy.scheme.uppercased())）下载并校验 SHA-256、Ed25519 签名与 ZIP 结构。并行安装并保留当前版本；若启用登录守护，失败将完整回滚。")
          else {
            updatePhase = .cancelled
            replyHandler(["ok": true, "cancelled": true, "phase": UpdatePhase.cancelled.rawValue], nil)
            return
          }
          updatePhase = .downloading
        }
        updateRequestSeq &+= 1
        let mySeq = updateRequestSeq
        let cancelToken = UpdateCancellationToken()
        session.activeUpdateCancel?.cancel("已发起新的更新任务")
        session.activeUpdateCancel = cancelToken
        downloading = true
        let stateDir = session.directory
        let effectiveAllowPreview = release ? allowPreview : offeredAllowPreview
        DispatchQueue.global(qos: .utility).async {
          let preflight: () throws -> Void = {
            var failure: Error?
            DispatchQueue.main.sync {
              do {
                if self.updateRequestSeq != mySeq { throw Problem("更新任务已被新检查取代") }
                try self.session.validateUpdateTransport(ctx)
              } catch { failure = error }
            }
            if let failure {
              cancelToken.cancel((failure as? Problem)?.errorDescription ?? "受保护线路已变更")
              throw failure
            }
          }
          let extCheck: (() -> String?)? = {
            guard let extPort = ctx.externalUpstreamPort, let extOld = ctx.externalUpstreamOwner else { return nil }
            guard listening(extPort), PortOwner.compare(old: extOld, now: UpstreamDiscovery.owner(of: extPort)) == .verifiedSame else {
              return "外部真实上游端口已断开、换主或不可核实，已即时中止更新"
            }
            return nil
          }
          let result = Result { () throws -> (MacUpdate?, PendingUpdateRecord?) in
            if let item {
              let record = try item.install(
                proxy: ctx.proxy,
                internalAuthPassword: ctx.internalAuthPassword,
                stateDir: stateDir,
                allowPreviewChannel: effectiveAllowPreview,
                preflightCheck: preflight,
                cancelToken: cancelToken,
                ownerLookup: { self.session.currentOwner(of: $0) },
                externalOwnerCheck: extCheck)
              return (nil, record)
            }
            let found = try MacUpdate.latest(
              proxy: ctx.proxy,
              internalAuthPassword: ctx.internalAuthPassword,
              installedVersion: MacUpdate.current,
              allowPreviewChannel: effectiveAllowPreview,
              preflightCheck: preflight,
              cancelToken: cancelToken,
              ownerLookup: { self.session.currentOwner(of: $0) },
              externalOwnerCheck: extCheck)
            return (found, nil)
          }
          DispatchQueue.main.async {
            if self.session.activeUpdateCancel === cancelToken {
              self.session.activeUpdateCancel = nil
            }
            if self.updateRequestSeq == mySeq { self.downloading = false }
            guard self.updateRequestSeq == mySeq else {
              replyHandler(["ok": false, "stale": true, "error": "已发起新的更新检查"], nil)
              return
            }
            do {
              let (found, installedRecord) = try result.get()
              if let found {
                let isAvail = found.isAvailable(installedVersion: MacUpdate.current, allowPreviewChannel: effectiveAllowPreview)
                self.offered = isAvail ? found : nil
                self.offeredContext = isAvail ? ctx : nil
                self.updatePhase = isAvail ? .available : .idle
                self.session.audit.record(
                  source: .update, action: .updateCheck,
                  fromState: self.session.auditState, toState: self.session.auditState)
                replyHandler(
                  [
                    "ok": true,
                    "phase": self.updatePhase.rawValue,
                    "tag": found.version,
                    "version": found.version,
                    "signed": found.signed,
                    "available": isAvail,
                    "prerelease": found.prerelease,
                    "allow_preview": effectiveAllowPreview,
                    "proxy_label": ctx.proxy.sourceLabel,
                    "proxy_scheme": ctx.proxy.scheme.uppercased(),
                    "pending_update": self.session.pendingUpdate.flatMap { p -> Node? in
                      guard p.needsSwitch || p.phase == UpdatePhase.rollbackFailed.rawValue else { return nil }
                      return ["version": p.version, "phase": p.phase, "previous_version": p.previousVersion, "launch_agent_updated": p.launchAgentUpdated]
                    } ?? NSNull(),
                  ], nil)
              } else if let installedRecord {
                self.offered = nil
                self.offeredContext = nil
                self.session.pendingUpdate = installedRecord
                self.updatePhase = installedRecord.launchAgentUpdated ? .switchPending : .staged
                self.session.audit.record(
                  source: .update, action: .updateInstall,
                  fromState: self.session.auditState, toState: .pendingSwitch)
                replyHandler(
                  [
                    "ok": true,
                    "phase": self.updatePhase.rawValue,
                    "installed": true,
                    "version": installedRecord.version,
                    "launch_agent_updated": installedRecord.launchAgentUpdated,
                    "proxy_label": ctx.proxy.sourceLabel,
                    "proxy_scheme": ctx.proxy.scheme.uppercased(),
                    "pending_update": [
                      "version": installedRecord.version,
                      "phase": installedRecord.phase,
                      "previous_version": installedRecord.previousVersion,
                      "launch_agent_updated": installedRecord.launchAgentUpdated,
                    ] as Node,
                  ], nil)
              } else {
                self.updatePhase = .failed
                replyHandler(["ok": false, "phase": "failed", "error": "未收到更新结果", "can_retry": true], nil)
              }
            } catch {
              let msg = (error as? Problem)?.errorDescription ?? "更新失败，现有版本继续运行"
              if release {
                self.offered = nil
                self.offeredContext = nil
              }
              self.updatePhase = msg.contains("回滚未完成") ? .rollbackFailed : .failed
              self.session.audit.record(
                source: .update, action: release ? .updateCheck : .updateInstall,
                fromState: self.session.auditState,
                toState: self.updatePhase == .rollbackFailed ? .rollbackFailed : self.session.auditState,
                errorCode: self.updatePhase == .rollbackFailed ? .updateRollbackFailed : (release ? .updateVerifyFailed : .updateInstallFailed))
              replyHandler(
                [
                  "ok": false,
                  "phase": self.updatePhase.rawValue,
                  "error": msg,
                  "proxy_label": ctx.proxy.sourceLabel,
                  "proxy_scheme": ctx.proxy.scheme.uppercased(),
                  "can_retry": true,
                  "needs_recheck": release || msg.contains("代理") || msg.contains("变化") || msg.contains("线路"),
                ], nil)
            }
          }
        }
        return
      }
      if !snapshot && (refreshing || endpoint?.path == "/api/online") {
        guard !downloading, session.plan == nil else { throw Problem("请等待操作完成或停止本地入口") }
        let ctx = try session.buildUpdateTransportContext()
        let remote = refreshing ? session.sourceURLs[i] : try Online.prompt()
        guard let source = remote else {
          replyHandler(["ok": true], nil)
          return
        }
        let cancelToken = UpdateCancellationToken()
        session.activeUpdateCancel?.cancel("已发起新的订阅读取")
        session.activeUpdateCancel = cancelToken
        downloading = true
        DispatchQueue.global(qos: .utility).async {
          let preflight: () throws -> Void = {
            var failure: Error?
            DispatchQueue.main.sync {
              do { try self.session.validateUpdateTransport(ctx) }
              catch { failure = error }
            }
            if let failure {
              cancelToken.cancel((failure as? Problem)?.errorDescription ?? "代理状态已变更")
              throw failure
            }
          }
          let result = Result {
            try parseNodes(
              Online.fetch(
                source, proxy: ctx.proxy, internalAuthPassword: ctx.internalAuthPassword,
                preflightCheck: preflight, cancelToken: cancelToken),
              strict: true)
          }
          DispatchQueue.main.async {
            if self.session.activeUpdateCancel === cancelToken {
              self.session.activeUpdateCancel = nil
            }
            self.downloading = false
            do {
              try self.session.applyCatalog(result.get(), i, source)
              replyHandler(["ok": true], nil)
            } catch {
              replyHandler(
                ["ok": false, "error": (error as? Problem)?.errorDescription ?? "无法完成验证，保留现有配置"],
                nil)
            }
          }
        }
        return
      }
      if downloading
        && !["/api/status", "/api/processes", "/api/toggle"].contains(endpoint?.path ?? "")
      {
        throw Problem("请等待当前下载完成")
      }
      replyHandler(try session.handle(url, payload["body"] as? [String: String] ?? [:]), nil)
    } catch {
      replyHandler(
        ["ok": false, "error": (error as? Problem)?.errorDescription ?? "操作失败，未输出敏感信息"], nil)
    }
  }
  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    guard snapshot else { return }
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
      if interactionCheck {
        for warning in ["警告 · 出口探测失败", "警告 · 出口探测失败", "入口已停止", "需重新验证"] {
          self.session.log(warning)
          guard !self.window.isVisible, self.item.button?.toolTip == warning else { exit(7) }
        }
        print("PASS background warnings leave the window hidden")
        self.web.callAsyncJavaScript(Self.interaction, arguments: [
          "exampleClash":CommandLine.arguments.contains("--example-clash"),
          "exampleActive":CommandLine.arguments.contains("--example-active"),
          "exampleDark":CommandLine.arguments.contains("--example-dark"),
          "examplePort":CommandLine.arguments.contains("--example-port") || CommandLine.arguments.contains("--example-port-multi"),
          "exampleBlocked":CommandLine.arguments.contains("--example-blocked"),
          "exampleAllBlocked":CommandLine.arguments.contains("--example-all-blocked"),
          "exampleRecovery":CommandLine.arguments.contains("--example-recovery"),
          "exampleUpdateCheck":CommandLine.arguments.contains("--example-update-check"),
          "exampleUpdateDownload":CommandLine.arguments.contains("--example-update-download"),
          "exampleUpdateOK":CommandLine.arguments.contains("--example-update-ok"),
          "exampleUpdateErr":CommandLine.arguments.contains("--example-update-err"),
          "exampleUpdateRollback":CommandLine.arguments.contains("--example-update-rollback")
        ], in: nil, in: .page) {
          outcome in
          do {
            guard try outcome.get() as? Bool == true else { exit(3) }
            let skipPersistCheck = CommandLine.arguments.contains(where: {
              ["--example-port", "--example-port-multi", "--example-update-check",
               "--example-update-download", "--example-update-ok", "--example-update-err",
               "--example-update-rollback", "--example-recovery"].contains($0)
            })
            if !skipPersistCheck {
              let saved = try self.session.decode(self.session.file)
              guard saved.pins[3] == nil, saved.pins.prefix(3).allSatisfy({ $0 != nil }),
                saved.countries?[groups[0]] == "JP"
              else {
                exit(4)
              }
              print(
                "PASS WKWebView country, channel, node, refresh, persisted",
                saved.dual == true ? "dual" : "single")
            } else {
              print("PASS WKWebView modal/port fixture verified")
            }
            try? fm.removeItem(at: self.session.directory)
            self.capture()
          } catch {
            print("UI test failed", error)
            exit(5)
          }
        }
      } else {
        self.capture()
      }
    }
  }
  static let interaction = """
    const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
    const assert=(ok,why)=>{if(!ok)throw new Error(why);};
    const choose=(menu,val)=>{
      assert(menu && !menu.disabled,'disabled '+val);
      menu.value=val;assert(menu.value===val,'missing option '+val);
      menu.dispatchEvent(new Event('change',{bubbles:true}));
    };
    const until=async f=>{
      for(let j=0;j<80;j++){await wait(50);if(f())return;}
      throw new Error('timeout '+f);
    };
    const toggle=document.getElementById('btnToggle');
    assert(!toggle.disabled&&toggle.textContent==='接管代理','initially off');
    const cards0=Array.from(document.querySelectorAll('.route-card'));
    assert(cards0.length===3,'must have exactly 3 cards');
    assert(!cards0.some(c=>c.textContent.includes('夸克')),'browser card must not mention quark');
    assert(!cards0.some(c=>c.textContent.includes('其他应用')),'no other-apps card');
    if(exampleRecovery){
      const origReq=request;
      request=async(url,opts={})=>{
        const r=await origReq(url,opts);
        if(url!=='/api/status')return r;
        const d=await r.json();
        Object.assign(d,{recovery:true,active:false,owned:false,paused:true,legacy_receipt:true,
          start_error:'原网络出口或属主无法证明安全，未自动回滚（已保留恢复入口）',
          controller:{kind:'recovery',label:'待恢复原网络',port:17891,detail:'请核实原 VPN 与系统代理',external_conflict:true}});
        return {ok:true,json:async()=>d};
      };
      await refresh();
      assert(document.getElementById('btnToggle').textContent==='恢复原网络','recovery CTA');
      assert(!document.querySelector('.mac-legacy-bar').hidden,'legacy bar visible');
      return true;
    }
    if(exampleUpdateCheck||exampleUpdateDownload||exampleUpdateOK||exampleUpdateErr||exampleUpdateRollback){
      const origReq=request;
      let installCalls=0;
      request=async(url,opts={})=>{
        if(url==='/api/update/status'){
          return {ok:true,json:async()=>({ok:true,phase:'idle',pending_update:null})};
        }
        if(url==='/api/update/check'){
          if(exampleUpdateErr){
            return {ok:false,json:async()=>({ok:false,phase:'failed',error:'代理端口 :7890 监听进程已更换，已中止操作（未回退直连）',proxy_label:'阡陌星云 :7890',proxy_scheme:'HTTP',can_retry:true,needs_recheck:true})};
          }
          if(exampleUpdateRollback){
            return {ok:true,json:async()=>({ok:true,phase:'rollbackFailed',tag:'1.10.6-preview.5',version:'1.10.6-preview.5',signed:true,available:false,prerelease:true,proxy_label:'浏览器保护线路（内部通道）',proxy_scheme:'HTTP',pending_update:{version:'1.10.6-preview.5',phase:'rollbackFailed',previous_version:latestStatus?.version||'1.10.6-preview.5',launch_agent_updated:true,last_error:'检测到守护配置已被外部修改，拒绝覆盖'}})}
          }
          return {ok:true,json:async()=>({ok:true,phase:'available',tag:'1.10.6',version:'1.10.6',signed:true,available:true,prerelease:false,proxy_label:'浏览器保护线路（内部通道）',proxy_scheme:'HTTP',pending_update:null})};
        }
        if(url==='/api/update/install'){
          installCalls++;
          if(exampleUpdateDownload){
            await wait(10000);
          }
          return {ok:true,json:async()=>({ok:true,phase:'switchPending',installed:true,version:'1.10.6',launch_agent_updated:true,proxy_label:'浏览器保护线路（内部通道）',proxy_scheme:'HTTP',pending_update:{version:'1.10.6',phase:'switchPending',previous_version:latestStatus?.version||'1.10.6-preview.5',launch_agent_updated:true}})};
        }
        if(url==='/api/update/rollback'){
          return {ok:true,json:async()=>({ok:true})};
        }
        return origReq(url,opts);
      };
      await openUpdateModal();
      await wait(120);
      assert(document.getElementById('updateModal').classList.contains('open'),'update modal open');
      if(exampleUpdateCheck){
        assert(document.getElementById('updateBody').textContent.includes('1.10.6'),'update available shown');
        return true;
      }
      if(exampleUpdateDownload){
        document.getElementById('updateInstallBtn').click();
        await wait(120);
        assert(document.getElementById('updateBody').textContent.includes('正在校验并下载'),'downloading shown');
        return true;
      }
      if(exampleUpdateOK){
        document.getElementById('updateInstallBtn').click();
        await until(()=>installCalls===1&&document.getElementById('updateBody').textContent.includes('待切换'));
        assert(document.getElementById('updateBody').textContent.includes('撤销待切换'),'rollback button rendered');
        return true;
      }
      if(exampleUpdateRollback){
        assert(document.getElementById('updateBody').textContent.includes('回滚未完成'),'rollback failed warning visible');
        return true;
      }
      assert(document.getElementById('updateBody').textContent.includes('监听进程已更换')&&document.getElementById('updateBody').textContent.includes('未回退直连'),'update error visible');
      assert(document.getElementById('updateRetryBtn'),'retry button rendered');
      return true;
    }
    if(examplePort){
      const upPanel=document.querySelector('.mac-upstream-panel');
      assert(upPanel&&!upPanel.hidden,'upstream panel visible in port mode');
      assert(upPanel.textContent.includes('控制接口'),'control API clearly labeled');
      assert(upPanel.textContent.includes('仅系统隧道'),'TUN-only VPN clearly labeled');
      assert(document.getElementById('macCloseTun').hidden,'never offer closing third-party TUN');
      assert(cards0.every(c=>c.querySelector('.card-country-sel').disabled),'port mode disables fake country lock');
      assert(cards0.some(c=>c.querySelector('.latency-pill').textContent==='跟随上游'),'honest follows-upstream badge');
      return true;
    }
    const original=request;
    const intents=[],modes=[];
    let mode='ready';
    request=async(url,opts={})=>{
      if(url==='/api/toggle'){
        intents.push(JSON.parse(opts.body).enable);modes.push(JSON.parse(opts.body).mode);
        await wait(80);
        mode=intents.length===1?'waiting':'ready';
        return {ok:true,json:async()=>({ok:true})};
      }
      const response=await original(url,opts);
      if(url!=='/api/status')return response;
      const data=await response.json();
      if(mode==='waiting')data.starting=true;
      if(mode==='recovery')data.recovery=true;
      if(mode==='monitored'){
        data.clash_tun=true;data.owned=false;data.guarded=true;
        data.controller={kind:'clash_tun',label:'Clash TUN 接管',port:7897,detail:'只读监控',external_conflict:true};
        data.guard_groups=[true,true,true];data.guard_counts=[0,0,0];
        data.route_lines.forEach((l,i)=>{
          l.country='JP';l.actual_country=i?'HK':'JP';l.preset=true;
          l.clash_expected=l.clash_sample='fixture';
        });
      }
      if(mode==='failed')data.start_error='模拟线路握手失败';
      if(mode==='on'){
        data.active=true;data.owned=true;data.paused=false;data.clash_tun=false;
        data.controller={kind:'stabilizer_owned',label:'稳定器已接管系统代理',port:17891,detail:'遵循系统代理的 TCP 经 127.0.0.1:17891 转发',external_conflict:false};
        data.route_lines.forEach(l=>{l.measured_country='JP';l.ok=true;});
      }
      return {ok:true,json:async()=>data};
    };
    toggle.click();toggle.click();await wait(160);await refresh();
    assert(intents.join('')==='1'&&toggle.disabled,'one enable request');
    mode='failed';await refresh();await refresh();
    assert(!toggle.disabled&&document.getElementById('healthAlertText').textContent.includes('模拟线路握手失败'),'visible error');
    mode='recovery';await refresh();
    assert(toggle.textContent==='恢复原网络','recovery state');
    mode='monitored';await refresh();
    assert(toggle.textContent==='接管代理'&&document.getElementById('statusText').textContent.includes('Clash 后台 TUN'),'monitor after recovery');
    const closeTun=document.getElementById('macCloseTun');
    const badges=()=>Array.from(document.querySelectorAll('.route-card .latency-pill'),n=>n.textContent);
    assert(closeTun.hidden,'never show close third-party TUN');
    assert(document.getElementById('macLocalOnlyBtn').offsetWidth>0,'offer local-only mode on TUN conflict');
    assert(badges()[2].includes('香港'),'real browser region shown');
    assert(![...document.querySelectorAll('.mac-report')].some(n=>n.textContent),'compact cards');
    assert(![...document.querySelectorAll('.route-card [role=switch]')].some(n=>n.offsetWidth),'no fake group TUN');
    toggle.click();await wait(160);await refresh();
    assert(intents.join('')==='11'&&modes[1]==='system','one takeover request');
    mode='on';await refresh();
    assert(closeTun.hidden&&badges().every(t=>t.includes('日本')),'live JP after takeover');
    assert(toggle.textContent==='关闭代理','on');
    toggle.click();await wait(160);await refresh();
    assert(intents.join('')==='110'&&toggle.textContent==='接管代理','off');
    request=original;
    const cards=Array.from(document.querySelectorAll('.route-card'));
    assert(cards.length===3&&latestStatus.route_lines.length===3,'cards');
    if(latestStatus.dual){
      const promote=document.querySelector('.mac-promote');
      const oldPrimary=latestStatus.source_ids[0],newPrimary=latestStatus.source_ids[1];
      assert(promote&&!promote.disabled&&oldPrimary!==newPrimary,'promote available');
      promote.click();await until(()=>latestStatus.source_ids[0]===newPrimary);
      await saveSetting('dual_vpn_channels',false);
      await until(()=>!latestStatus.dual&&latestStatus.source_ids[0]===newPrimary);
      await saveSetting('dual_vpn_channels',true);
      await until(()=>latestStatus.dual&&!promote.disabled);
      promote.click();await until(()=>latestStatus.source_ids[0]===oldPrimary);
    }
    switchTab('whitelist');
    assert(document.querySelectorAll('#domesticList input:checked').length===6,'six direct defaults');
    const check=document.querySelector('#domesticList input');
    check.click();
    await until(()=>latestStatus.local_apps[0].enabled===false);
    switchTab('rules');
    // Even with --mock-occupied 0,2, IDLE preset editing MUST remain enabled!
    for(let i=0;i<3;i++){
      const card=cards[i],sel=card.querySelector('.card-node-sel'),country=card.querySelector('.card-country-sel');
      assert(!country.disabled,'idle country preset must stay editable even when apps are running');
      if(i===0){
        choose(country,'HK');
        await until(()=>latestStatus.route_lines[i].country==='HK');
        assert([...sel.options].every(o=>!o.value.includes('日本')),'wrong country options');
      }
      choose(country,'JP');
      await until(()=>latestStatus.route_lines[i].country==='JP');
      const slot=card.querySelector('.channel-lock select');
      const channel=latestStatus.dual&&i%2===0?'2':'1';
      if(latestStatus.dual){
        choose(slot,channel);await until(()=>!sel.disabled);
        assert([...sel.options].every(o=>!o.value||o.value.startsWith(channel+' · ')),'wrong slot');
      }else assert(!slot,'extra channel');
      const option=sel.options[1];
      sel.focus();await refresh();await refresh();
      if(i===0)await wait(3300);
      assert(card.isConnected&&sel.isConnected&&option===sel.options[1],'refresh replaced selector');
      const node=channel+' · '+(i%2?'日本 01':'🇯🇵 日本 + 02 #&%');
      choose(sel,node);
      await until(()=>latestStatus.route_lines[i].preset&&latestStatus.route_lines[i].node===node);
      assert(sel.value===node,'save reset selection');
      if(i===0){
        assert(!country.disabled,'idle country editable after pin saved');
        choose(country,'HK');
        await until(()=>latestStatus.route_lines[0].pending_country===true);
        const cancelBtn=card.querySelector('.mac-reset');
        assert(cancelBtn&&cancelBtn.textContent==='取消更改','cancel draft button visible');
        cancelBtn.click();
        await until(()=>latestStatus.route_lines[0].pending_country===false&&latestStatus.route_lines[0].country==='JP'&&latestStatus.route_lines[0].node===node);
      }
    }
    const err=await (await request('/api/select',{body:JSON.stringify({group:latestStatus.route_lines[0].id,node:'1 · 香港 01'})})).json();
    assert(!err.ok&&err.error.includes('不符'),'wrong region accepted');
    const loaded=await (await request('/api/fixture/reopen')).json();
    await refresh();
    assert(loaded.ok&&!latestStatus.local_apps[0].enabled&&latestStatus.route_lines.every((l,i)=>l.preset&&l.country==='JP'&&cards[i].querySelector('.card-node-sel').value===l.node),'reload');
    assert(cards.every(card=>card.querySelector('.mac-reset').offsetWidth&&!card.querySelector('.mac-actions').offsetHeight),'compact presets');
    const sent=[],countryTests=[];
    let blockedCountry=true;
    request=async(url,opts={})=>{
      if(url.startsWith('/api/test-country?')){
        countryTests.push(new URLSearchParams(url.split('?')[1]));
        return {ok:true,json:async()=>({ok:true})};
      }
      if(['/api/select','/api/clear-stall','/api/route-lines'].includes(url)){
        sent.push([url,JSON.parse(opts.body)]);
        return {ok:true,json:async()=>({ok:true})};
      }
      const response=await original(url,opts);
      if(url!=='/api/status')return response;
      const data=await response.json();
      data.active=true;data.owned=true;data.paused=false;
      data.route_lines.forEach(l=>{l.can_switch=true;l.can_clear=true;l.can_country=!blockedCountry;});
      return {ok:true,json:async()=>data};
    };
    await refresh();
    const first=cards[0],menu=first.querySelector('.card-node-sel'),large=first.querySelector('.card-country-sel');
    const clear=first.querySelector('.rc-controls button:not(.mac-country-test)');
    for(const card of cards){
      const row=card.querySelector('.rc-controls'),tools=row.querySelector('.mac-node-tools');
      const buttons=tools.querySelectorAll('button');
      assert(buttons.length===2&&[...buttons,tools].every(b=>b.offsetWidth&&b.scrollWidth<=b.clientWidth+1),'tool clipping');
      assert(row.scrollWidth<=row.clientWidth+1&&card.querySelector('.mac-actions').offsetHeight===0,'empty tool row');
      const sel=row.querySelector('select').getBoundingClientRect(),pair=tools.getBoundingClientRect();
      assert(sel.top===pair.top&&sel.height===pair.height&&sel.right<pair.left,'node layout');
    }
    const bypass=first.querySelector('.rc-top-right button');
    assert(first.querySelector('.mac-country-test')?.offsetWidth&&!first.querySelector('.mac-country-test').disabled,'country test button');
    assert(bypass&&!bypass.disabled&&bypass.offsetWidth&&bypass.textContent==='断开代理','independent switch');
    assert(clear&&clear.offsetWidth&&!clear.disabled&&large.disabled&&!menu.disabled,'live controls');
    first.querySelector('.mac-country-test').click();
    await until(()=>countryTests.length===1);
    assert(countryTests[0].get('id')===latestStatus.route_lines[0].id&&sent.length===0,'scoped country test');
    clear.click();await until(()=>sent.length===1&&!menu.disabled);
    assert(sent[0][0]==='/api/clear-stall'&&sent[0][1].id===latestStatus.route_lines[0].id,'scoped clear');
    const alt=[...menu.options].find(o=>o.value&&o.value!==menu.value);
    assert(alt,'second same-country node');
    choose(menu,alt.value);await until(()=>sent.length===2&&!menu.disabled);
    assert(sent[1][0]==='/api/select'&&sent[1][1].node===alt.value,'live selection');
    blockedCountry=false;await refresh();
    choose(large,'HK');await until(()=>sent.length===3);
    assert(sent[2][0]==='/api/route-lines'&&sent[2][1].country==='HK','country after close');
    await until(()=>!bypass.disabled);
    bypass.click();await until(()=>sent.length===4);
    assert(sent[3][1].action==='set_bypass'&&sent[3][1].bypass_direct==='1'&&sent[3][1].id===latestStatus.route_lines[0].id,'one group direct');
    request=original;await refresh();
    if(exampleAllBlocked){
      request=async(url,opts={})=>{
        const response=await original(url,opts);
        if(url!=='/api/status')return response;
        const data=await response.json();
        Object.assign(data,{active:true,owned:true,paused:true,all_inactive:true,clash_tun:false,watching:true,supervised:true,
          controller:{kind:'stabilizer_owned',label:'稳定器已接管系统代理',port:17891,detail:'遵循系统代理的 TCP 经 127.0.0.1:17891 转发',external_conflict:false},
          blocked_groups:[0,1,2],expired_groups:[],reason:'警告 · 全部已启用组已阻断，等待人工复核恢复',port_alive:true});
        data.route_lines.forEach(l=>{
          const node=l.node.slice(0,4)+'日本 03 · 东京专线';
          Object.assign(l,{
            can_switch:false,can_clear:true,can_country:false,group_state:'blocked',
            measured_country:'',ok:false,blocked_group:true,
            blocked_reason:'出口异常或上游失联，已阻断本组（等待人工复核）',
            options:[node,...l.options],node
          });
        });
        return {ok:true,json:async()=>data};
      };
      await refresh();
      document.getAnimations().forEach(a=>{if(a instanceof CSSTransition)a.finish();});
      assert(!document.getElementById('statusText').textContent.includes('其余保持运行'),'all blocked must not say healthy groups remain');
      assert(cards.every(c=>c.querySelector('.latency-pill').textContent==='已阻断'),'all 3 cards show blocked');
    }else if(exampleBlocked){
      request=async(url,opts={})=>{
        const response=await original(url,opts);
        if(url!=='/api/status')return response;
        const data=await response.json();
        if(exampleDark)data.settings.theme='dark';
        Object.assign(data,{active:true,owned:true,paused:false,clash_tun:false,watching:true,supervised:true,
          controller:{kind:'stabilizer_owned',label:'稳定器已接管系统代理',port:17891,detail:'遵循系统代理的 TCP 经 127.0.0.1:17891 转发',external_conflict:false},
          blocked_groups:[1],reason:'警告 · 1 组已阻断，其余保持运行',port_alive:true});
        data.route_lines.forEach((l,i)=>{
          const node=l.node.slice(0,4)+'日本 03 · 东京专线';
          Object.assign(l,{
            can_switch:i!==1,can_clear:true,can_country:false,
            occupied_procs:i===0?['ChatGPT','Codex']:[],
            measured_country:i===1?'':'JP',ok:i!==1,
            blocked_group:i===1,blocked_reason:i===1?'已确认 IPv4 出口漂移，仅阻断本组':'',
            probe_warning:i===2?'单次探测超时（第 1/3 次），正在重试，保持当前节点':'',
            options:[node,...l.options],node
          });
        });
        return {ok:true,json:async()=>data};
      };
      await refresh();
      document.getAnimations().forEach(a=>{if(a instanceof CSSTransition)a.finish();});
      assert(cards[0].querySelector('.mac-inline-note').textContent.includes('Codex'),'visible occupied process names');
      assert(cards[1].querySelector('.latency-pill').textContent==='已阻断','single group blocked');
      assert(cards[1].querySelector('.mac-reset').textContent==='恢复本组','recover button visible on blocked group');
      assert(cards[0].querySelector('.latency-pill').textContent.includes('日本'),'healthy group stays flowing');
      assert(cards[2].querySelector('.mac-inline-note').textContent.includes('超时'),'single timeout warning visible');
    }else if(exampleActive){
      request=async(url,opts={})=>{
        const response=await original(url,opts);
        if(url!=='/api/status')return response;
        const data=await response.json();
        if(exampleDark)data.settings.theme='dark';
        Object.assign(data,{active:true,owned:true,paused:false,clash_tun:false,watching:true,supervised:true,
          controller:{kind:'stabilizer_owned',label:'稳定器已接管系统代理',port:17891,detail:'遵循系统代理的 TCP 经 127.0.0.1:17891 转发',external_conflict:false},
          reason:'稳定器接管中 · 模拟数据',port_alive:true});
        data.route_lines.forEach(l=>{
          const node=l.node.slice(0,4)+'日本 03 · 东京专线';
          Object.assign(l,{can_switch:true,can_clear:true,can_country:false,measured_country:'JP',ok:true,
            options:[node,...l.options],node});
        });
        return {ok:true,json:async()=>data};
      };
      await refresh();
      // The hidden snapshot window may suspend CSS transitions mid-theme.
      document.getAnimations().forEach(a=>{if(a instanceof CSSTransition)a.finish();});
      if(exampleDark)assert(document.documentElement.dataset.theme==='dark','dark mode');
      for(const card of cards){
        const test=card.querySelector('.mac-country-test'),clear=card.querySelector('.mac-node-tools .btn:last-child');
        assert(getComputedStyle(test).color===getComputedStyle(clear).color&&getComputedStyle(test).opacity==='1','tool contrast');
      }
      const rows=cards.map(card=>card.querySelector('.rc-controls').getBoundingClientRect());
      assert(rows.every(r=>Math.abs(r.top-rows[0].top)<1),'uneven node rows');
      assert(cards.every(card=>!card.querySelector('.mac-country-test').disabled),'inactive test');
    }else if(exampleClash){
      request=async(url,opts={})=>{
        const response=await original(url,opts);
        if(url!=='/api/status')return response;
        const data=await response.json();
        data.clash_tun=true;data.owned=false;data.guarded=true;data.observed_port=7897;
        data.guard_groups=[true,true,true];data.guard_counts=[0,0,0];
        data.clash='Clash · 模拟数据';
        data.route_lines.forEach((l,i)=>{
          l.actual_country=i?'HK':'JP';
          l.clash_sample=l.clash_expected='fixture';
        });
        return {ok:true,json:async()=>data};
      };
      await refresh();
    }
    return true;
    """
  func capture() {
    self.web.evaluateJavaScript(
      "document.getAnimations().forEach(a=>{if(a instanceof CSSTransition)a.finish();}); [document.querySelectorAll('.route-card').length,document.querySelectorAll('#rulesBody tr').length,document.getElementById('statusText').textContent, document.querySelectorAll('.card-country-sel').length,document.querySelectorAll('.card-node-sel')[0]?.options.length, getComputedStyle(document.getElementById('channelRow2')).display,document.getElementById('chkDualVpn').checked,document.getElementById('quickSubSel').options.length, document.getElementById('routesGrid').getBoundingClientRect().top, document.getElementById('routesGrid').getBoundingClientRect().bottom]"
    ) { result, error in
      print(result ?? "UI error")
      let config = WKSnapshotConfiguration()
      if CommandLine.arguments.contains("--cards-only"), let values = result as? [Any],
        values.count == 10, let top = values[8] as? CGFloat, let bottom = values[9] as? CGFloat {
        config.rect = CGRect(x: 0, y: floor(top)-7, width: self.web.bounds.width,
          height: ceil(bottom)-floor(top)+18).intersection(self.web.bounds)
      }
      self.web.takeSnapshot(with: config) { image, _ in
        guard let data = image?.tiffRepresentation,
          let png = NSBitmapImageRep(data: data)?.representation(using: .png, properties: [:])
        else { exit(2) }
        try! png.write(to: URL(fileURLWithPath: CommandLine.arguments.last!))
        NSApp.terminate(nil)
      }
    }
  }
}
// Diagnostic path uses only a closed loopback relay. No system settings, no handoff.
if CommandLine.arguments.contains("--check-pins") || CommandLine.arguments.contains("--check-saved-pins") {
  do {
    let test = Session(observe: false)
    test.profile = try test.decode(test.file)
    test.restoreSources(Subscription.scan())
    test.localApps = DomesticApp.scan([])
    test.observation = try Observation.sample()
    let saved = CommandLine.arguments.contains("--check-saved-pins")
    if !saved { try test.useCurrentJapan() }
    if saved && test.profile.dual == true && !test.catalogs[1].isEmpty {
      let swapped = try test.promotedSources()
      let restored = Session(observe:false)
      restored.profile = swapped
      restored.restoreSources(test.sources)
      _ = try restored.profile.independent.validate(restored.nodes)
      guard restored.sourceIDs == Array(test.sourceIDs.reversed()),
        restored.profile.expected == test.profile.expected else { throw Problem("主备预演不一致") }
      print("PASS primary swap on detected subscriptions, no changes saved")
    }
    let view = try Observation.sample()
    guard view.capable, view.warning == nil, view.seal == test.profile.ruleSeal,
      test.enabled.count == 3, test.pending.isEmpty, !test.takeover.pending
    else { throw Problem("环境或固定节点未就绪") }
    try verifyCore(previewCore)
    let candidate = try test.candidatePlan(prepare: true)

    try test.engine.start(previewCore, candidate, previewPort, guarded: true)
    defer { test.engine.stop() }
    guard !test.engine.relay.flowing else { throw Problem("入口状态错误") }
    var passed = 0
    for id in groups.prefix(3) {
      do {
        let result = try probe(candidate, [id])
        guard let pair = result[id], let cc = test.profile.countries?[id] else { continue }
        let region = pair.v4.country == cc
        let match = test.profile.expected[id] == pair
        print("probe", id, "country matches", region, "JP", cc == "JP", "same as baseline", match)
        if region && match { passed += 1 }
      } catch { print("probe", id, (error as? Problem)?.errorDescription ?? "不可用") }
    }
    guard passed == 3, !test.engine.relay.flowing else { throw Problem("未能通过三组测试") }
    print("PASS selected subscriptions through isolated core, gate closed")
  } catch {
    print((error as? Problem)?.errorDescription ?? "测试失败")
    exit(1)
  }
  exit(0)
}
if CommandLine.arguments.contains("--check-apps") {
  let apps = DomesticApp.scan(
    NSWorkspace.shared.runningApplications.compactMap { $0.bundleURL }
      + DomesticApp.defaults.compactMap {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0.1)
      })
  let running = NSWorkspace.shared.runningApplications.filter { app in
    apps.contains { $0.preset && $0.url != nil && $0.id == app.bundleIdentifier }
  }
  let trusted = running.filter {
    DomesticApp.allows(
      $0.executableURL?.path ?? "", $0.processIdentifier, apps.filter { $0.preset })
  }
  print("running presets", running.count, "trusted", trusted.count)
  guard trusted.count == running.count else { exit(6) }
  print(
    "installed presets", apps.filter { $0.preset && $0.url != nil }.count, "additional candidates",
    apps.filter { !$0.preset }.count)
  exit(0)
}
if CommandLine.arguments.contains("--check-sources") {
  do {
    let test = Session(observe: false)
    test.profile = try test.decode(test.file)
    test.observation = try Observation.sample()
    test.restoreSources(Subscription.scan())
    let state = test.status()
    print("Qianmo slots", test.sourceIDs.map { id in test.sources.contains { $0.id == id && $0.vendor == "阡陌星云" } })
    let lines = state["route_lines"] as! [Node]
    print(
      "vendors", Set(test.sources.map { $0.vendor }).count, "sources", test.sources.count, "counts",
      test.sources.map { $0.nodes.count }, "loaded", test.nodes.count, "armed", test.armed,
      "selected", lines.map { ($0["node"] as? String ?? "").count > 0 }, "choices",
      lines.map { ($0["options"] as? [String])?.count ?? 0 })
    guard test.armed, lines.allSatisfy({ ($0["current_node"] as? String ?? "") != "" })
      || (test.profile.dual == false && test.enabled == Set(groups.prefix(3))
        && (try? test.profile.independent.validate(test.nodes)) != nil) else {
      exit(2)
    }
    if CommandLine.arguments.contains("--test-country") {
      guard let slot = Int(CommandLine.arguments.last ?? ""), (1...2).contains(slot) else { exit(5) }
      let original = try Data(contentsOf:test.file)
      _ = try test.handle("/api/test-country?id=" + groups[0] + "&slot=" + String(slot),[:])
      let deadline = Date().addingTimeInterval(180)
      while test.testingCountry && Date() < deadline {
        RunLoop.current.run(until:Date().addingTimeInterval(0.15))
      }
      guard !test.testingCountry, !test.trials.isEmpty, !test.engine.relay.flowing,
        try Data(contentsOf:test.file) == original else { exit(6) }
      print("country test complete, profile unchanged",test.trials.count,
        "two observations matched",test.trials.values.filter { $0.result.hasPrefix("两次一致") }.count,
        "handshake failed",test.trials.values.filter { $0.result == "握手失败" }.count)
    }
    if CommandLine.arguments.contains("--verify-exits") {
      let real = try RouteProbe.check()
      let baseline = test.profile.externalBaseline
      print("IPv4 matches", groups.filter { real[$0] == baseline?[$0] }.count,
        "JP by group", groups.map { real[$0]?.v4.country == "JP" })
      guard baseline == real else { exit(3) }
      test.external = real
      let inventory = try VPNInventory.read()
      let target = try test.validatedVPN(inventory, VPNInventory.routes())
      guard case .verge = target else { exit(4) }
      try verifyCore(previewCore)
      print("PASS read-only takeover preflight, active tunnel matched, core signature verified")
    }
    exit(0)
  } catch {
    print((error as? Problem)?.errorDescription ?? "检查未完成")
    exit(1)
  }
}
if CommandLine.arguments.contains("--register-login") {
  do {
    try Resident.register(Bundle.main.bundleURL)
    print("登录守护已配置")
    exit(0)
  } catch {
    print(error.localizedDescription)
    exit(1)
  }
}
if CommandLine.arguments.contains("--enroll") {
  do {
    let session = Session(observe: false)
    let baseline = try parsePeer(FileHandle.standardInput.readDataToEndOfFile(), Set(groups))
    let start = try Observation.sample()
    guard start.capable, start.warning == nil, !fm.fileExists(atPath: session.file.path),
      try RouteProbe.check() == baseline
    else { throw Problem("未通过基准比对") }
    let end = try Observation.sample()
    guard end.capable, end.warning == nil, start.seal == end.seal,
      !fm.fileExists(atPath: session.file.path)
    else { throw Problem("现有配置或网络已变化") }
    var initial = Profile()
    initial.periodicEnabled = true
    initial.externalBaseline = baseline
    initial.ruleSeal = end.seal
    try session.persist(initial)
    print("已核验并绑定四组出口，启用定期核验与异常分组阻断")
    exit(0)
  } catch {
    print("未完成初始化", error.localizedDescription)
    exit(1)
  }
}
if CommandLine.arguments.contains("--routes") {
  do {
    let result = try RouteProbe.check()
    for id in groups {
      if let pair = result[id] {
        print(id, pair.v4.country, pair.v4.asn, "(IP redacted)")
      }
    }
    exit(0)
  } catch {
    print("未完成四组核实", error.localizedDescription)
    exit(1)
  }
}
if CommandLine.arguments.contains("--check-release") {
  do {
    let allowPre = CommandLine.arguments.contains("--allow-preview") || (MacUpdate.isPreviewBuild && !CommandLine.arguments.contains("--stable-only"))
    let proxy = try Online.resolveProxy()
    guard proxy.owner.isTrustworthyForAutoRollback else {
      print("代理属主不可核实，已拒绝高安全更新检查")
      exit(1)
    }
    let release = try MacUpdate.latest(proxy: proxy, allowPreviewChannel: allowPre)
    print("macOS arm64", release.version, "available", release.isAvailable(allowPreviewChannel: allowPre), "signed", release.signed, "preview_channel", allowPre, "proxy", proxy.scheme)
    exit(0)
  } catch {
    print("官方版本不可用")
    exit(1)
  }
}
if CommandLine.arguments.contains("--audit") {
  do {
    let report = try Observation.sample()
    print(report.status)
    for (label, rows) in Dictionary(grouping: report.rows, by: { $0["proc"] ?? "" }) {
      print(label, rows.count)
    }
    print("本地 YAML 候选", LocalSource.discover().count)
    exit(0)
  } catch {
    print("无法读取 Clash 本地状态")
    exit(1)
  }
}
if CommandLine.arguments.contains("--verify-candidate-isolation") {
  do {
    guard RuntimeEnv.isCandidate else {
      throw Problem("当前产物不是 candidate 隔离构建模式")
    }
    try RuntimeEnv.validateCandidateIsolation()
    guard !RuntimeEnv.isProductionPath(RuntimeEnv.dataDirectoryURL),
      !RuntimeEnv.isProductionPath(Resident.target),
      !RuntimeEnv.isProductionPath(RuntimeEnv.candidateInstallParent),
      RuntimeEnv.defaultSystemProxyStore is SimulatedSystemProxyStore,
      Subscription.scan().isEmpty,
      LocalSource.discover().isEmpty,
      !RuntimeEnv.allowSystemProxyWrite,
      !RuntimeEnv.allowLaunchAgentMutation,
      !RuntimeEnv.allowProductionSources
    else {
      throw Problem("候选隔离边界断言未通过")
    }
    // Verify LaunchAgent register/disable and LiveSystemProxyStore hard-fail in candidate mode.
    var regBlocked = false
    do { try Resident.register(Bundle.main.bundleURL) } catch { regBlocked = true }
    guard regBlocked else { throw Problem("候选模式未拦截 LaunchAgent 注册") }
    var disBlocked = false
    do { try Resident.disable() } catch { disBlocked = true }
    guard disBlocked else { throw Problem("候选模式未拦截 LaunchAgent 禁用") }
    var liveBlocked = false
    do { try LiveSystemProxyStore().apply(updates: [:]) } catch { liveBlocked = true }
    guard liveBlocked else { throw Problem("候选模式未拦截真实系统代理写入") }
    print("PASS candidate isolation verified: bundle=\(RuntimeEnv.bundleID) port=\(RuntimeEnv.listenPort) data=\(RuntimeEnv.dataDirectoryURL.lastPathComponent)")
    exit(0)
  } catch {
    fputs("FAIL \(error.localizedDescription)\n", stderr)
    exit(78)
  }
}
if RuntimeEnv.isCandidate && !snapshot {
  do {
    try RuntimeEnv.validateCandidateIsolation()
  } catch {
    fputs("FAIL candidate isolation rejected startup: \(error.localizedDescription)\n", stderr)
    exit(78)
  }
}
if !snapshot {
  let other = NSRunningApplication.runningApplications(
    withBundleIdentifier: Bundle.main.bundleIdentifier ?? ""
  ).first { $0.processIdentifier != getpid() && !$0.isTerminated }
  if let other {
    if !Resident.managed {
      other.activate(options: [.activateAllWindows])
      exit(0)
    }
    exit(75)
  }
  if RuntimeEnv.isCandidate {
    let lockDir = RuntimeEnv.dataDirectoryURL
    try? fm.createDirectory(at: lockDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let lockPath = lockDir.appendingPathComponent(".instance.lock").path
    let fd = open(lockPath, O_WRONLY | O_CREAT | O_NOFOLLOW, 0o600)
    if fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) != 0 {
      close(fd)
      fputs("候选实例已在运行\n", stderr)
      exit(75)
    }
  }
}
let app = NSApplication.shared
let host = Host()
app.setActivationPolicy(snapshot ? .accessory : .regular)
app.delegate = host
app.run()
