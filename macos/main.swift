import AppKit

final class Controller:NSObject,NSApplicationDelegate {
    let window=NSWindow(contentRect:NSRect(x:0,y:0,width:700,height:620),styleMask:[.titled,.closable,.miniaturizable],backing:.buffered,defer:false)
    let engine=Engine(), prefs=UserDefaults.standard
    var menus=[NSPopUpButton](), edit=[NSControl](), nodes=[String:Node]()
    let port=NSTextField(), upstream=NSTextField(), rules=NSTextView()
    let status=NSTextField(wrappingLabelWithString:""), source=NSTextField(labelWithString:""), coreLabel=NSTextField(labelWithString:"")
    let toggle=NSButton()
    var core=standardCore, busy=false, activePort=0
    func place(_ v:NSView,_ x:Int,_ y:Int,_ w:Int,_ h:Int) {
        v.frame=NSRect(x:x,y:620-y-h,width:w,height:h)
        window.contentView!.addSubview(v)
    }
    func label(_ s:String,_ x:Int,_ y:Int,_ w:Int,_ size:CGFloat=13,_ bold:Bool=false){
        let l=NSTextField(labelWithString:s)
        l.font = .systemFont(ofSize:size,weight:bold ? .semibold:.regular)
        place(l,x,y,w,Int(size)+9)
    }
    func button(_ title:String,_ act:Selector,_ x:Int,_ y:Int,_ w:Int){
        let b=NSButton(title:title,target:self,action:act)
        b.bezelStyle = .rounded
        place(b,x,y,w,32)
        if act == #selector(choose) || act == #selector(load) {edit.append(b)}
    }
    func applicationDidFinishLaunching(_ n:Notification){
        window.title="IP 出口稳定器  ·  Mac  1.9.0"
        window.isReleasedWhenClosed=false
        let main=NSMenu(), app=NSMenu(), editing=NSMenu()
        main.addItem(withTitle:"应用",action:nil,keyEquivalent:"").submenu=app
        app.addItem(withTitle:"退出 IP 出口稳定器",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        main.addItem(withTitle:"编辑",action:nil,keyEquivalent:"").submenu=editing
        for (t,s,k) in [("剪切","cut:","x"),("复制","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")] {editing.addItem(withTitle:t,action:Selector(s),keyEquivalent:k)}
        NSApp.mainMenu=main
        label("固定应用出口",26,20,340,24,true)
        label("仅本机 · 手动选线 · 不自动换节点",382,29,300,13)
        label("01   连接来源",28,72,180,15,true)
        button("选择 Mihomo…",#selector(choose),24,97,151)
        button("导入节点文件…",#selector(load),24,133,151)
        place(coreLabel,190,104,485,21);place(source,190,141,485,21)
        for l in [coreLabel,source] {l.lineBreakMode = .byTruncatingMiddle}
        if let path=prefs.string(forKey:"core") {core=path}
        coreLabel.stringValue=core
        source.stringValue="可用本机代理端口，或导入可信的 Clash YAML / JSON"
        label("入口端口",28,181,80);label("本机上游端口",345,181,130)
        for (field,x,key,value) in [(port,116,"port","17891"),(upstream,475,"upstream","7890")] {
            field.stringValue=prefs.string(forKey:key) ?? value;place(field,x,177,112,25);edit.append(field)
        }
        label("02   固定线路",28,225,180,15,true)
        for i in 0..<4 {
            label("\(i+1)    "+labels[i],30,260+i*34,246)
            let m=NSPopUpButton(frame:.zero,pullsDown:false)
            menus.append(m); edit.append(m);place(m,273,254+i*34,400,30)
        }
        populate(prefs.stringArray(forKey:"pins") ?? Array(repeating:blocked,count:4))
        label("03   自定义进程（选填）",28,405,260,15,true)
        label("每行一个，例如 Firefox=3，优先于内置规则",315,407,366,12)
        let scroll=NSScrollView()
        scroll.hasVerticalScroller=true;scroll.borderType = .bezelBorder
        rules.isRichText=false;rules.isAutomaticQuoteSubstitutionEnabled=false
        rules.font = .monospacedSystemFont(ofSize:13,weight:.regular)
        rules.string=prefs.string(forKey:"rules") ?? ""
        rules.frame=NSRect(x:0,y:0,width:620,height:52)
        rules.isVerticallyResizable=true;rules.autoresizingMask = [.width];rules.textContainer?.widthTracksTextView=true
        scroll.documentView=rules;place(scroll,28,435,642,62)
        toggle.title="启动本地代理";toggle.target=self;toggle.action=#selector(change);toggle.bezelStyle = .rounded
        place(toggle,22,512,160,36)
        button("复制入口",#selector(copyPort),192,514,120)
        button("打开网络设置",#selector(settings),316,514,146)
        status.stringValue="已停止。仅处理发往入口的流量，不修改系统代理。先为需要的分组选好节点。"
        status.textColor = .secondaryLabelColor
        place(status,28,560,646,47)
        window.center();window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)
        Timer.scheduledTimer(timeInterval:3,target:self,selector:#selector(poll),userInfo:nil,repeats:true)
    }
    func populate(_ pins:[String]){
        for (i,m) in menus.enumerated() {
            m.removeAllItems();m.addItems(withTitles:special+nodes.keys.sorted())
            let pin=pins.indices.contains(i) ? pins[i]:blocked
            if m.indexOfItem(withTitle:pin)<0 {m.addItem(withTitle:pin)}
            m.selectItem(withTitle:pin)
        }
    }
    var chosen:[String] {menus.map{$0.titleOfSelectedItem ?? blocked}}
    @objc func choose(){
        let p=NSOpenPanel();p.message="请选择可信的 Mihomo 内核。按 ⌘⇧G 可输入文件路径。"
        if p.runModal() == .OK,let url=p.url,fm.isExecutableFile(atPath:url.path) {core=url.path;coreLabel.stringValue=core}
    }
    @objc func load(){
        let p=NSOpenPanel();p.message="仅导入本地可信文件中的独立节点，不执行订阅里的规则。"
        guard p.runModal() == .OK,let url=p.url else {return}
        do {
            let old=chosen
            nodes=try readNodes(url);populate(old)
            source.stringValue="\(url.lastPathComponent) · \(nodes.count) 个节点"
            status.stringValue="已导入。请核对节点名称和地区，缺少原固定节点会阻止启动。"
        } catch { status.stringValue=error.localizedDescription }
    }
    @objc func copyPort(){
        guard let v=Int(port.stringValue),(1024...65535).contains(v) else {return}
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString("127.0.0.1:\(v)",forType:.string)
        status.stringValue="入口已复制。请在目标软件中设置 HTTP 或 SOCKS5 代理，停用前先撤销该设置。"
    }
    @objc func settings(){if let url=URL(string:"x-apple.systempreferences:com.apple.Network-Settings.extension"){NSWorkspace.shared.open(url)}}
    func controls(_ running:Bool){
        edit.forEach{$0.isEnabled = !running};rules.isEditable = !running
        toggle.title=running ? "停止本地代理":"启动本地代理";toggle.isEnabled=true
    }
    @objc func poll(){
        if !busy && activePort != 0 && (engine.child?.isRunning != true || !engine.relay.ready) {
            engine.stop();activePort=0;controls(false);status.stringValue="入口断开，已停止。请检查内核。没有切换到其他线路。"
        }
    }
    @objc func change(){
        guard !busy else {return}
        if activePort != 0 {engine.stop();activePort=0;controls(false);status.stringValue="已停止。若手动指定过代理，请同步撤销。";return}
        do {
            guard let p=Int(port.stringValue),let u=Int(upstream.stringValue) else {throw Problem("请输入数字端口。")}
            let pins=chosen
            let data=try config(pins,nodes,p,u,rules.string)
            guard !pins.allSatisfy({$0==blocked}) else {throw Problem("所有线路都设为拒绝连接，请先选择节点。")}
            if (pins.contains(localHTTP) || pins.contains(localSOCKS)) && !listening(u) {throw Problem("本机上游未监听，请核对端口并启动上游客户端。")}
            let alert=NSAlert();alert.messageText="使用此内核启动本地代理？"
            alert.informativeText=core+"\n仅运行你信任的程序。上游代理可能自行换线，请在上游关闭自动选择。"
            alert.addButton(withTitle:"启动");alert.addButton(withTitle:"取消")
            guard alert.runModal() == .alertFirstButtonReturn else {return}
            busy=true;controls(true);toggle.isEnabled=false;status.stringValue="正在验证配置与入口…"
            DispatchQueue.global().async { [self] in
                let result=Result {try engine.start(core,data,p)}
                DispatchQueue.main.async { [self] in
                    busy=false
                    switch result {
                    case .success:
                        activePort=p
                        prefs.set(pins,forKey:"pins");prefs.set(core,forKey:"core");prefs.set(rules.string,forKey:"rules")
                        prefs.set(String(p),forKey:"port");prefs.set(String(u),forKey:"upstream")
                        controls(true);status.stringValue="正在监听 127.0.0.1:\(p) · HTTP / SOCKS5。未接管系统网络。退出前请撤销客户端代理。"
                    case .failure(let error):
                        controls(false);status.stringValue=error.localizedDescription
                    }
                }
            }
        } catch {status.stringValue=error.localizedDescription}
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool {true}
    func windowShouldClose(_ sender:NSWindow)->Bool {!busy}
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply { busy ? .terminateCancel:.terminateNow }
    func applicationWillTerminate(_ n:Notification){engine.stop()}
}
extension Controller:NSWindowDelegate {}
if NSRunningApplication.runningApplications(withBundleIdentifier:"io.github.aluoaction-ai.ip-exit-router").contains(where:{$0.processIdentifier != getpid()}) {exit(0)}
let app=NSApplication.shared
let delegate=Controller()
delegate.window.delegate=delegate
app.setActivationPolicy(.regular)
app.delegate=delegate
app.run()
