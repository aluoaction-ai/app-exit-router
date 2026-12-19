import WebKit

final class Host: NSObject, NSApplicationDelegate, WKScriptMessageHandlerWithReply,
  WKNavigationDelegate, WKUIDelegate, NSWindowDelegate
{
  let session = Session()
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1320, height: 950),
    styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
  var downloading = false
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
      ("打开稳定器", #selector(show)), ("停止本地入口", #selector(halt)), ("恢复上一份配置", #selector(restore)),
      ("退出", #selector(quit)),
    ] {
      tray.addItem(withTitle: t, action: s, keyEquivalent: "").target = self
    }
    item.menu = tray
    item.button?.title = "出口 · 停"
    session.changed = { [weak self] in
      guard let self else { return }
      self.item.button?.title =
        self.session.alert != nil || self.session.reason.contains("警告")
        ? "出口 · 警告"
        : self.session.observation?.guarded == true
          ? "出口 · 监控" : self.session.engine.relay.flowing ? "出口 · TCP" : "出口 · 停"
      self.item.button?.toolTip = self.session.reason
      self.web.evaluateJavaScript("refresh()")
      if self.session.reason.contains("警告") || self.session.reason.contains("已停止")
        || self.session.reason.contains("需重新验证")
      {
        self.show()
        NSApp.requestUserAttention(.criticalRequest)
      }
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
    window.title = "IP 出口稳定器 · macOS 预览"
    window.contentView = web
    window.center()
    if snapshot && CommandLine.arguments.contains("--show-routing") {
      session.observation = try? Observation.sample()
      session.reason = "Clash 只读快照 · 独立入口关闭"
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
  @objc func halt() { session.stop("已从菜单栏停止") }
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
      session.log("已恢复 · 入口关闭")
    } catch { session.log("备份不可用 · 入口关闭") }
  }
  func windowShouldClose(_ sender: NSWindow) -> Bool {
    sender.orderOut(nil)
    return false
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
      let refreshing =
        endpoint?.path == "/api/sources/refresh" && session.sourceURLs[i]?.scheme == "https"
      let release = endpoint?.path == "/api/update/check"
      if !snapshot && (release || refreshing || endpoint?.path == "/api/online") {
        guard !downloading, release || session.plan == nil else { throw Problem("请等待操作完成或停止本地入口") }
        var remote: URL?
        if !release {
          remote = refreshing ? session.sourceURLs[i] : try Online.prompt()
          guard remote != nil else {
            replyHandler(["ok": true], nil)
            return
          }
        }
        let source = remote
        downloading = true
        DispatchQueue.global(qos: .utility).async {
          let result = Result { () throws -> (String, [String: Node]) in
            if let source { return ("", try parseNodes(Online.fetch(source), strict: true)) }
            return (try Online.checkRelease(), [:])
          }
          DispatchQueue.main.async {
            self.downloading = false
            do {
              let (tag, nodes) = try result.get()
              if let source { try self.session.applyCatalog(nodes, i, source) }
              replyHandler(["ok": true, "tag": tag], nil)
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
      self.web.evaluateJavaScript(
        "[document.querySelectorAll('.route-card').length,document.querySelectorAll('#rulesBody tr').length,document.getElementById('statusText').textContent]"
      ) { result, error in
        print(result ?? "UI error")
        self.web.takeSnapshot(with: nil) { image, _ in
          guard let data = image?.tiffRepresentation,
            let png = NSBitmapImageRep(data: data)?.representation(using: .png, properties: [:])
          else { exit(2) }
          try! png.write(to: URL(fileURLWithPath: CommandLine.arguments.last!))
          NSApp.terminate(nil)
        }
      }
    }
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
    for id in groups { print(id, result[id]!.display) }
    exit(0)
  } catch {
    print("未完成四组核实", error.localizedDescription)
    exit(1)
  }
}
if CommandLine.arguments.contains("--check-release") {
  do {
    print(try Online.checkRelease())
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
let app = NSApplication.shared
let host = Host()
app.setActivationPolicy(snapshot ? .accessory : .regular)
app.delegate = host
app.run()
