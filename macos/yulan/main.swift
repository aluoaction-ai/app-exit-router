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
      ("打开稳定器", #selector(show)), ("关闭代理并恢复原网络", #selector(halt)), ("恢复上一份配置", #selector(restore)),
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
          file: file, vendor: "Clash Verge Rev", title: "模拟订阅", active: true, nodes: demo)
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
      session.reason = "模拟订阅 · 仅供界面验收"
    }
    if !snapshot {
      session.scanSources()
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
  @objc func halt() { session.japanDeadline = nil; session.releaseNetwork() }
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
      session.releaseNetwork()
      if session.takeover.pending { return .terminateCancel }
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
      if !snapshot && (release || endpoint?.path == "/api/update/install") {
        let independent = session.independentVerified
        guard !downloading, !session.switching, !session.starting,
          independent || (session.plan == nil && !session.takeoverInUse) else {
          throw Problem("请等待线路核验完成")
        }
        let item = release ? nil : offered
        if !release {
          guard let item, item.available, (independent || session.armed), session.alert == nil else {
            throw Problem("请重新检查更新及网络状态")
          }
          guard
            ask(
              "安装 macOS " + item.version + "？",
              "将通过当前固定通道下载，并验证发布签名与文件摘要。并行安装，保留现有版本。启用登录守护时下次登录切换。")
          else {
            replyHandler(["ok": true, "cancelled": true], nil)
            return
          }
        }
        offered = nil
        downloading = true
        DispatchQueue.global(qos: .utility).async {
          let result = Result { () throws -> MacUpdate? in
            if let item {
              _ = try item.install(independent: independent)
              return nil
            }
            return try MacUpdate.latest(independent: independent)
          }
          DispatchQueue.main.async {
            self.downloading = false
            do {
              let found = try result.get()
              self.offered = found
              replyHandler(
                [
                  "ok": true, "tag": found?.version ?? "", "signed": found?.signed ?? false,
                  "available": found?.available ?? false,
                ], nil)
            } catch {
              replyHandler(
                ["ok": false, "error": (error as? Problem)?.errorDescription ?? "更新失败，现有版本继续运行"],
                nil)
            }
          }
        }
        return
      }
      if !snapshot && (refreshing || endpoint?.path == "/api/online") {
        guard !downloading, session.plan == nil else { throw Problem("请等待操作完成或停止本地入口") }
        let remote = refreshing ? session.sourceURLs[i] : try Online.prompt()
        guard let source = remote else {
          replyHandler(["ok": true], nil)
          return
        }
        downloading = true
        DispatchQueue.global(qos: .utility).async {
          let result = Result { try parseNodes(Online.fetch(source), strict: true) }
          DispatchQueue.main.async {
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
          "exampleDark":CommandLine.arguments.contains("--example-dark")
        ], in: nil, in: .page) {
          outcome in
          do {
            guard try outcome.get() as? Bool == true else { exit(3) }
            let saved = try self.session.decode(self.session.file)
            guard saved.pins[3] == nil, saved.pins.prefix(3).allSatisfy({ $0 != nil }),
              saved.countries?[groups[0]] == "JP"
            else {
              exit(4)
            }
            try fm.removeItem(at: self.session.directory)
            print(
              "PASS WKWebView country, channel, node, refresh, persisted three pins",
              saved.dual == true ? "dual" : "single")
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
        data.guard_groups=[true,true,true];data.guard_counts=[0,0,0];
        data.route_lines.forEach((l,i)=>{
          l.country='JP';l.actual_country=i?'HK':'JP';l.preset=true;
          l.clash_expected=l.clash_sample='fixture';
        });
      }
      if(mode==='failed')data.start_error='模拟线路握手失败';
      if(mode==='on'){
        data.active=true;data.owned=true;data.paused=false;data.clash_tun=false;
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
    assert(closeTun.offsetWidth&&!closeTun.disabled&&badges()[2].includes('香港'),'Clash owner and real browser region');
    assert(document.getElementById('routeSummary').textContent.includes('2 组'),'two mismatched presets');
    assert(![...document.querySelectorAll('.mac-report')].some(n=>n.textContent),'compact cards');
    assert(![...document.querySelectorAll('.route-card [role=switch]')].some(n=>n.offsetWidth),'no fake group TUN');
    closeTun.click();closeTun.click();await wait(170);await refresh();
    assert(intents.join('')==='11'&&modes[1]==='system','one guarded takeover using saved pins');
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
    for(let i=0;i<3;i++){
      const card=cards[i],sel=card.querySelector('.card-node-sel'),country=card.querySelector('.card-country-sel');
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
    if(exampleActive){
      request=async(url,opts={})=>{
        const response=await original(url,opts);
        if(url!=='/api/status')return response;
        const data=await response.json();
        if(exampleDark)data.settings.theme='dark';
        Object.assign(data,{active:true,owned:true,paused:false,clash_tun:false,watching:true,supervised:true,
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
      "[document.querySelectorAll('.route-card').length,document.querySelectorAll('#rulesBody tr').length,document.getElementById('statusText').textContent, document.querySelectorAll('.card-country-sel').length,document.querySelectorAll('.card-node-sel')[0]?.options.length, getComputedStyle(document.getElementById('channelRow2')).display,document.getElementById('chkDualVpn').checked,document.getElementById('quickSubSel').options.length, document.getElementById('routesGrid').getBoundingClientRect().top, document.getElementById('routesGrid').getBoundingClientRect().bottom]"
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
    for id in groups { print(id, result[id]!.display) }
    exit(0)
  } catch {
    print("未完成四组核实", error.localizedDescription)
    exit(1)
  }
}
if CommandLine.arguments.contains("--check-release") {
  do {
    let release = try MacUpdate.latest()
    print("macOS arm64", release.version, "available", release.available, "signed", release.signed)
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
}
let app = NSApplication.shared
let host = Host()
app.setActivationPolicy(snapshot ? .accessory : .regular)
app.delegate = host
app.run()
