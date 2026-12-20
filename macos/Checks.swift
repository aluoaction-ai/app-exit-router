import Foundation
import Darwin
func request(_ port:Int,half:Bool=false) throws -> String {
    let fd=socket(AF_INET,SOCK_STREAM,0)
    guard fd>=0 else {throw Problem("socket")}
    defer { close(fd) }
    var tv=timeval(tv_sec:3,tv_usec:0)
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,socklen_t(MemoryLayout<timeval>.size))
    var a=sockaddr_in()
    a.sin_len=UInt8(MemoryLayout<sockaddr_in>.size);a.sin_family=sa_family_t(AF_INET)
    a.sin_port=UInt16(port).bigEndian;a.sin_addr.s_addr=inet_addr("127.0.0.1")
    guard withUnsafePointer(to:&a,{ $0.withMemoryRebound(to:sockaddr.self,capacity:1){connect(fd,$0,socklen_t(MemoryLayout<sockaddr_in>.size)) == 0}}) else {throw Problem("connect")}
    let q="GET http://example.invalid/check HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n"
    _=q.withCString {write(fd,$0,strlen($0))}
    if half {shutdown(fd,SHUT_WR)}
    var bytes=[UInt8](repeating:0,count:4096),text=""
    while true {
        let n=read(fd,&bytes,bytes.count)
        if n<=0 {break}
        text+=String(decoding:bytes.prefix(n),as:UTF8.self)
    }
    return text
}
@main struct Check {
    static func main() {
        do { try run() } catch {print("FAIL",error.localizedDescription);exit(1)}
    }
    static func run() throws {
        precondition(!Session.requestsJapan([]))
        precondition(!Session.requestsJapan(["--background","--supervised"]))
        precondition(!Session.requestsJapan(["--snapshot","--takeover-japan-once"]))
        precondition(!Session.requestsJapan(["--takeover-japan-once","--takeover-japan-once"]))
        precondition(Session.canRollback(transition:true,acceptance:nil,sameExit:false))
        precondition(Session.canRollback(transition:false,acceptance:ContinuousClock.now.advanced(by:.seconds(1)),sameExit:false))
        precondition(!Session.canRollback(transition:false,acceptance:ContinuousClock.now.advanced(by:.seconds(-1)),sameExit:false))
        precondition(!Session.canRollback(transition:false,acceptance:nil,sameExit:false))
        precondition(Session.canRollback(transition:false,acceptance:nil,sameExit:true))
        print("PASS failed handoff restores, established mismatched tunnel stays closed")
        precondition(Session.requestsJapan(["--takeover-japan-once"]))
        precondition(Session.requestsJapan(["--background","--supervised","--takeover-japan-once"]))
        let oneShot=Session(observe:false)
        oneShot.beginJapanOnce()
        precondition(oneShot.japanDeadline == nil && !oneShot.independentVerified && oneShot.plan == nil)
        oneShot.autoProbe=true
        oneShot.japanDeadline = .now
        oneShot.checkJapanOnce()
        precondition(oneShot.japanDeadline == nil && oneShot.startError != nil && !oneShot.startRequested)
        precondition((try? Online.fetch(URL(string:"https://example.invalid")!,independent:true)) == nil)
        print("PASS one-shot Japan: explicit intent, idle login, missing baseline, expiration, GitHub allowlist")
        let core=CommandLine.arguments[1], dir=fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:false)
        defer {try? fm.removeItem(at:dir)}
        let file=dir.appendingPathComponent("mock.yaml")
        let sample="proxies:\n  - {name: JP, type: http, server: 127.0.0.1, port: 36782}\n  - {name: US, type: http, server: 127.0.0.1, port: 36783}\n"
        try sample.write(to:file,atomically:true,encoding:.utf8)
        let vendor=dir.appendingPathComponent("com.qianmoltd.qianmo")
        try fm.createDirectory(at:vendor,withIntermediateDirectories:true)
        try fm.copyItem(at:file,to:vendor.appendingPathComponent("mock.yaml"))
        try fm.createSymbolicLink(at:vendor.appendingPathComponent("link.yaml"),withDestinationURL:file)
        precondition(LocalSource.discover(in:dir).count==1)
        let party=dir.appendingPathComponent("mihomo-party")
        try fm.createDirectory(at:party,withIntermediateDirectories:true)
        try fm.copyItem(at:file,to:party.appendingPathComponent("mock.yml"))
        precondition(Set(Subscription.scan(in:dir).map{$0.vendor})==Set(["阡陌星云","Mihomo Party"]))
        let sid=UUID()
        let inventory=VPNInventory.parse("* (Connected)   \(sid.uuidString) VPN (com.example.test) \"Demo\" [VPN]")
        precondition(inventory.services[sid]=="Demo" && inventory.active==[sid])
        let detected=try inventory.target(seal:nil,routes:["utun4"])
        precondition(detected == .system(sid))
        precondition((try? inventory.target(seal:"seal",routes:["utun4"])) == nil)
        precondition((try? VPNInventory().target(seal:nil,routes:["utun1"])) == nil)
        precondition((try? VPNInventory().target(seal:"seal",routes:["utun1"])) == .verge("seal"))
        precondition((try? VPNInventory.parse("unknown").target(seal:nil,routes:["en0"])) == nil)
        let original:Node=["HTTPEnable":0,"HTTPPort":8080,"ExceptionsList":["example.invalid"]]
        let ours=try ProxyReceipt.pointingHere(original)
        precondition(ProxyReceipt.owns(ours))
        let restoredProxy=try ProxyReceipt.restoring(ours,original.filter{ProxyReceipt.keys.contains($0.key)})
        precondition(NSDictionary(dictionary:original).isEqual(to:restoredProxy))
        var hijack=ours
        hijack["HTTPSPort"]=9090
        precondition((try? ProxyReceipt.restoring(hijack,[:]))==nil)
        precondition((try? ProxyReceipt.pointingHere(["ProxyAutoConfigEnable":1]))==nil)
        for failure in 0...3 {
            var trace=[Int]()
            func step(_ i:Int)throws{trace.append(i);if i==failure{throw Problem("simulated")}}
            do {
                try Takeover.switchOver(claim:{try step(0)},disconnect:{try step(1)},verify:{try step(2)},rollback:{trace.append(4)})
                precondition(failure==3 && trace==[0,1,2])
            } catch {precondition(trace==Array(0...failure)+[4])}
        }
        print("PASS VPN discovery, ambiguous tunnel refusal, guarded handoff order, failure rollback, proxy ownership")
        let realProbe=dir.appendingPathComponent("fixture")
        try Data("fixture".utf8).write(to:realProbe)
        try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:realProbe.path)
        let alias=dir.appendingPathComponent("legacy")
        try fm.createSymbolicLink(at:alias,withDestinationURL:realProbe)
        precondition(RouteProbe.sameExecutable(realProbe.path,alias))
        precondition(!RouteProbe.sameExecutable(file.path,alias))
        precondition(VPNInventory.physical(["en0","no-v6"]))
        precondition(!VPNInventory.physical(["en0","utun2"]))
        let idle=Session(observe:false)
        idle.scanning=true
        try idle.setEnabled(true)
        try idle.setEnabled(true)
        precondition(idle.starting && idle.plan==nil)
        try idle.setEnabled(false)
        precondition(!idle.starting && idle.plan==nil)
        print("PASS canonical probe path, physical routes, idle start, queued click and cancel")
        let targetNames=["A","B","B","B"]
        precondition(RouteProbe.matchesRoute(0,chain:["A","Guard-OpenAI"],targets:targetNames))
        precondition(!RouteProbe.matchesRoute(0,chain:["B","Guard-OpenAI"],targets:targetNames))
        precondition(!RouteProbe.matchesRoute(1,chain:["B","Guard-Browser"],targets:targetNames))
        precondition(!RouteProbe.matchesRoute(2,chain:["B","auto","Guard-Browser"],targets:targetNames))
        func mockRelease(_ tag:String,_ version:String,valid:Bool=true) -> Node {
            let file="IPExitStabilizer-macOS-arm64-v"+version+".zip"
            let names = valid ? [file,file+".sig","windows.exe"]:["Windows-Setup.exe"]
            let assets:[Node]=names.map {name in
                ["name":name,"size":64,"state":"uploaded","browser_download_url":MacUpdate.base+"download/"+tag+"/"+name,"digest":"sha256:"+String(repeating:"a",count:64)]
            }
            return ["tag_name":tag,"html_url":MacUpdate.base+"tag/"+tag,"prerelease":false,"draft":false,"assets":assets]
        }
        let official=mockRelease("macos-v1.11.0","1.11.0")
        var untrustedRelease=mockRelease("macos-v2.0.0","2.0.0")
        untrustedRelease["html_url"]="https://example.invalid"
        var preview=mockRelease("macos-v3.0.0","3.0.0")
        preview["prerelease"]=true
        let windows=mockRelease("v4.0.0","4.0.0",valid:false)
        let picked=try MacUpdate.parse(JSONSerialization.data(withJSONObject:[untrustedRelease,preview,windows,official]))
        precondition(picked.available && picked.version=="1.11.0")
        precondition((try? MacUpdate.parse(JSONSerialization.data(withJSONObject:[windows,untrustedRelease,preview])))==nil)
        precondition(!MacUpdate.newer("1.9.0",than:MacUpdate.current) && !MacUpdate.newer("1.11.0",than:"1.11.0"))
        precondition((try? picked.verify(Data(count:64),Data(count:64)))==nil)
        let sleeper=Process()
        sleeper.executableURL=URL(fileURLWithPath:"/bin/sleep")
        sleeper.arguments=["0.3"]
        try sleeper.run()
        let childID=sleeper.processIdentifier
        precondition(!CoreWatch.gone(childID) && !CoreWatch.gone(0))
        sleeper.waitUntilExit()
        precondition(CoreWatch.gone(childID))
        print("PASS macOS-only stable updates, invalid origin, downgrade, signature failure, process exit detection")
        let endpoint=try Online.validate("https://example.invalid/source")
        precondition(endpoint.host=="example.invalid")
        for bad in ["http://example.invalid","https://127.0.0.1","https://example.invalid:9999","https://example.invalid/\n","https://example.invalid/\""] {
            precondition((try? Online.validate(bad))==nil)
        }
        let proxy:Node=["HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":7897,"SOCKSEnable":1,"SOCKSProxy":"127.0.0.1","SOCKSPort":7897]
        precondition(Observation.compatible(proxy,port:7897))
        precondition(!Observation.compatible(proxy,port:7898))
        precondition(!Observation.compatible(["ProxyAutoConfigEnable":1],port:7897))
        precondition(!Observation.compatible(["HTTPEnable":1,"HTTPProxy":"example.invalid","HTTPPort":7897],port:7897))
        precondition(Market.code("🇯🇵 01")=="JP" && Market.code("通道 · 香港 1")=="HK")
        precondition(Market.code("🇯🇵 🇭🇰")==nil && Market.code("unknown")==nil)
        let sampleNode:Node=["type":"ss","server":"example.invalid","port":443]
        let testSources=Session(observe:false)
        let one=Subscription(file:dir.appendingPathComponent("a.yaml"),vendor:"Clash Verge Rev",title:"demo",active:true,nodes:["日本 01":sampleNode,"香港 01":sampleNode])
        let two=Subscription(file:dir.appendingPathComponent("b.yaml"),vendor:"B",title:"demo2",active:false,nodes:["日本 02":sampleNode])
        var remembered=Profile()
        remembered.pins[0]=try Binding("1 · 日本 02",sampleNode)
        precondition(Session.restoredSource([one,two],slot:0,profile:remembered)?.id==two.id)
        testSources.restoreSources([one,two])
        testSources.load(two,1)
        precondition(testSources.nodes.count==2 && testSources.profile.dual != true)
        testSources.profile.dual=true
        testSources.profile.countries=[groups[0]:"JP"]
        testSources.profile.pins[0]=try Binding("2 · 日本 02",sampleNode)
        let swapped = try testSources.promotedSources()
        precondition(swapped.pins[0]?.name=="1 · 日本 02" && swapped.pins[0]?.identity == testSources.profile.pins[0]?.identity && swapped.sources?["0"]==two.id)
        let tunKey=Observation.tunName(0)
        let tunRule:Node=["type":"AND","proxy":tunKey,"payload":"((InType,TUN) && (ProcessPathRegex,demo))"]
        let sourceRule:Node=["type":"ProcessPathRegex","proxy":Observation.names[0],"payload":"demo"]
        let tunOff:Node=["type":"Selector","all":[Observation.names[0],"REJECT"],"now":"REJECT"]
        precondition(Observation.tunStates([tunKey:tunOff],[tunRule,sourceRule])[0]==false)
        precondition(Observation.tunStates([tunKey:tunOff],[sourceRule,tunRule]).isEmpty)
        precondition(Observation.tunStates([tunKey:tunOff],[]).isEmpty)
        print("PASS secondary promotion preserves node identity, TUN capability gating")
        precondition(testSources.nodes.count==3 && (try? testSources.profile.validate(testSources.nodes)) != nil)
        testSources.profile.countries=[groups[0]:"HK"]
        precondition((try? testSources.profile.validate(testSources.nodes))==nil)
        testSources.profile.dual=false
        precondition((try? testSources.profile.validate(testSources.nodes))==nil)
        testSources.restoreSources([two])
        precondition(testSources.nodes.isEmpty)
        print("PASS same endpoint vs competing proxy, regions, single/dual channels, unavailable source and server-side lock")
        var guarded=Observation()
        guarded.tun=true;guarded.pathOK=true;guarded.mode="规则"
        var map=[String:Node]()
        map["leaf"]=["type":"AnyTLS"]
        let rulesForGuard:[Node]=Observation.names.map {id in
            map[id]=["type":"Selector","all":["leaf"],"now":"leaf"]
            return ["proxy":id,"type":id=="Guard-Other" ? "Match":"ProcessPathRegex"]
        }
        guarded.checkGroups(map,rulesForGuard)
        precondition(guarded.guarded)
        guarded.seal="mock"
        precondition(!guarded.capable)
        for name in Observation.names {map[name]!["all"]=["leaf","REJECT"]}
        map[Observation.names[1]]!["now"]="REJECT"
        guarded.checkGroups(map,rulesForGuard)
        precondition(guarded.capable && guarded.rejected==[1])
        precondition(GroupGuard.eligible(guarded,"mock",1) && !GroupGuard.eligible(guarded,"changed",1))
        guarded.pathOK=false
        precondition(!guarded.capable)
        guarded.pathOK=true
        let id=UUID(), other=UUID()
        let rows:[Node]=[["id":id.uuidString,"chains":["leaf","Guard-Google"]],["id":other.uuidString,"chains":["leaf","Guard-Browser"]]]
        precondition(GroupGuard.ids(rows,1)==[id] && GroupGuard.ids(rows,0).isEmpty)
        precondition(!RouteProbe.matchesRoute(3,chain:["B","other"],targets:targetNames))
        map[Observation.names[1]]!["all"]=["leaf","DIRECT"]
        guarded.checkGroups(map,rulesForGuard)
        precondition(!guarded.guarded)
        map[Observation.names[1]]!["all"]=["leaf","REJECT"]
        map["leaf"]=["type":"Direct"]
        guarded.checkGroups(map,rulesForGuard)
        precondition(!guarded.guarded)
        print("PASS source URL restrictions and manual-only guard detection")
        var audit=Observation()
        let testMap:[String:Node]=["pin":["type":"AnyTLS"],"group":["type":"Selector","now":"pin"],"old":["type":"Vless"],"auto":["type":"URLTest","now":"pin"],"direct":["type":"Direct"]]
        for route in [["pin","group"],["old","group"],["pin","auto"],["direct"],["unknown"]] {
            audit.inspect(["metadata":["process":"codex","host":"private.invalid"],"chains":route],testMap)
        }
        precondition(audit.rows.count==5 && audit.stale==1 && audit.automatic==1 && audit.direct==1 && audit.unclassified==1)
        precondition(!String(describing:audit.rows).contains("private.invalid"))
        print("PASS source discovery, symlink exclusion, route classification and privacy")
        let nodes=try readNodes(file)
        precondition(nodes.count==2)
        let p=36791, pins=[blocked,blocked,"JP","US"]
        precondition((try? config(pins,[:],p,36782,"")) == nil)
        precondition((try? config(pins,nodes,p,p,"")) == nil)
        precondition((try? config(pins,nodes,p,36782,"invalid")) == nil)
        print("PASS import, missing pin, invalid rule and port loop")
        let helper="/Applications/Quark.app/Contents/Frameworks/Test/Quark Helper"
        let inherited=try config(pins,nodes,p,36782,"Quark=1")
        let override=try config(pins,nodes,p,36782,"Quark=1\nQuark Helper=2")
        precondition(routeIndex(helper,inherited.names)==0 && routeIndex(helper,override.names)==1)
        precondition(routeIndex(helper+" (Network)",inherited.names)==0)
        print("PASS helper inheritance and explicit override")
        var profile=Profile()
        profile.pins[2]=try Binding("JP",nodes["JP"]!)
        profile.pins[3]=try Binding("US",nodes["US"]!)
        let restored=try JSONDecoder().decode(Profile.self,from:JSONEncoder().encode(profile))
        let confirmed=try restored.validate(nodes)
        precondition(confirmed==pins)
        for field in ["server","port","type","password"] {
            var changed=nodes
            changed["JP"]![field]="changed"
            precondition((try? restored.validate(changed))==nil)
        }
        precondition((try? restored.validate([:]))==nil)
        precondition((try? JSONDecoder().decode(Profile.self,from:Data([123])))==nil)
        for name in ["","a/b","X=1","Z\nA"," a"] {precondition(!validProcess(name))}
        func sampleIP(_ ip:String,_ family:Int32) throws -> Address {
            try Address(JSONSerialization.data(withJSONObject:["ip":ip,"country":"ZZ","region":"Test","org":"AS64512 Lab"]),family:family)
        }
        let four=try sampleIP("192.0.2.1",AF_INET), six=try sampleIP("2001:db8::1",AF_INET6)
        let a=ExitPair(v4:four,v6:six)
        let b=try ExitPair(v4:sampleIP("192.0.2.2",AF_INET),v6:six)
        let c=try ExitPair(v4:four,v6:sampleIP("2001:db8::2",AF_INET6))
        precondition(Round.changed(a.v4,b.v4,b.v4) && a == c)
        precondition(!Round.changed(a.v4,b.v4,nil) && !Round.changed(a.v4,b.v4,a.v4))
        precondition(ExitPair(v4:four) == a)
        print("PASS two readings, timeout, rule seal, wrong path, reject-only and scoped connection selection")
        let watcher=Session(observe:false)
        let sampleFile=dir.appendingPathComponent("sample.json")
        var sampleProfile=Profile()
        let allPairs=Dictionary(uniqueKeysWithValues:groups.map {($0,a)})
        sampleProfile.externalBaseline=allPairs
        sampleProfile.ruleSeal="mock"
        sampleProfile.periodicEnabled=true
        sampleProfile.quarantine=[1]
        try JSONEncoder().encode(sampleProfile).write(to:sampleFile)
        watcher.profile=try watcher.decode(sampleFile)
        watcher.autoProbe=watcher.profile.periodicEnabled==true
        precondition(watcher.profile.externalBaseline==allPairs && watcher.denied==[1])
        map["leaf"]=["type":"AnyTLS"]
        guarded.checkGroups(map,rulesForGuard)
        watcher.observation=guarded
        precondition(watcher.armed && watcher.alert?.contains("已拒绝")==true)
        watcher.observation?.rejected=[]
        precondition(watcher.alert?.contains("未确认")==true)
        watcher.observation?.seal="different"
        precondition(!watcher.armed)
        watcher.external=allPairs
        watcher.externalTime="old"
        let previousSample=watcher.sampleID
        watcher.coreExited()
        precondition(watcher.lostCore && !watcher.armed && watcher.observation==nil)
        precondition(watcher.external.isEmpty && watcher.externalTime==nil && previousSample != watcher.sampleID)
        precondition(watcher.profile.externalBaseline==allPairs && watcher.pending==[1])
        sampleProfile.quarantine=[4]
        try JSONEncoder().encode(sampleProfile).write(to:sampleFile)
        precondition((try? watcher.decode(sampleFile))==nil)
        sampleProfile.quarantine=[]
        sampleProfile.externalBaseline=[groups[0]:a]
        try JSONEncoder().encode(sampleProfile).write(to:sampleFile)
        precondition((try? watcher.decode(sampleFile))==nil)
        print("PASS monitor profile round trip, quarantine, invalidation, incomplete baseline and invalid index")
        let expected=["group":a]
        let peer=try JSONEncoder().encode(expected)
        let parsed=try parsePeer(peer,["group"])
        precondition(parsed==expected && (try? parsePeer(peer,["other"]))==nil)
        let invalid=try JSONEncoder().encode(["group":ExitPair(v4:six,v6:four)])
        precondition((try? parsePeer(invalid,["group"]))==nil)
        for _ in 0..<10000 { precondition(matches(expected,expected,["group"])) }
        for bad in [[:],["group":b],["new":a]] {precondition(!matches(expected,bad,["group"]))}
        precondition(!matches([:],[:],[]))
        print("PASS identity, corrupt settings, 10000 comparisons, drift and incomplete measurements")
        let engine=Engine()
        defer { engine.stop() }
        precondition(DomesticApp.candidate("Example","org.example.news",["zh-Hans"],[]))
        precondition(!DomesticApp.candidate("浏览器","org.example.browser",["zh-Hans"],[]))
        precondition(!DomesticApp.candidate("Codex","com.openai.codex",["zh-CN"],[]))
        precondition(!DomesticApp.candidate("Example","org.test",["zh-Hans"],["https"]))
        precondition(!DomesticApp.allows("/tmp/WeChat",1,DomesticApp.placeholders))
        let three=Array(confirmed.prefix(3))
        let independent=try config(three,nodes,p,36782,"")
        precondition(independent.ports.count==3 && routeIndex("/tmp/Unlisted",independent.names)==2)
        let allow:LocalBypass={_,_ in true}
        precondition(resolvedLine("/tmp/ChatGPT",1,independent.names,allow)==0)
        precondition(resolvedLine("/tmp/Gemini",1,independent.names,allow)==1)
        precondition(resolvedLine("/tmp/Google Chrome",1,independent.names,allow)==2)
        precondition(resolvedLine("/tmp/WeChat",1,independent.names,allow)==3)
        precondition(resolvedLine("/tmp/WeChat",0,independent.names,allow)==2)
        for directMode in [false,true] {
            let preview=try config(three,nodes,p,36782,"",bypass:{path,_ in directMode && path.hasSuffix("/curl")})
            let manifest=try JSONSerialization.jsonObject(with:preview.data) as! Node
            precondition((manifest["proxy-groups"] as! [Node]).count==3 && preview.ports.count==4)
            try engine.start(core,preview,p,guarded:true)
            precondition(engine.relay.renew(for:8,initial:true))
            let curl=Process(),pipe=Pipe()
            curl.executableURL=URL(fileURLWithPath:"/usr/bin/curl")
            curl.arguments=["-q","--max-time","4","--noproxy","","--proxy","http://127.0.0.1:\(p)","-s","http://127.0.0.1:36783/check"]
            curl.standardOutput=pipe
            try curl.run()
            let reply=String(decoding:pipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
            curl.waitUntilExit()
            guard reply.contains(directMode ? "MOCK-US":"MOCK-JP") else {throw Problem("direct exception or default port mismatch")}
            if !directMode {
                for value in [true,false] {
                    try engine.relay.setDirect(value,line:2)
                    let response=try Resident.output("/usr/bin/curl",curl.arguments!)
                    precondition(response.contains(value ? "MOCK-US":"MOCK-JP"))
                }
                print("PASS browser explicit disconnect and reconnect")
            }
            engine.relay.suspend()
            precondition(!engine.relay.flowing)
            engine.stop()
        }
        print("PASS browser default port, signed-app policy filters, explicit local bypass, closed gate")
        let originalProxy:Node=["HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":7897]
        let claimed=try ProxyReceipt.pointingHere(originalProxy,vergePort:7897)
        let restoredVerge=try ProxyReceipt.restoring(claimed,originalProxy,vergePort:7897)
        precondition(NSDictionary(dictionary:restoredVerge).isEqual(to:originalProxy))
        let off:Node=["HTTPEnable":0,"HTTPProxy":"127.0.0.1","HTTPPort":7897]
        let keepOff=try ProxyReceipt.restoring(off,originalProxy,vergePort:7897)
        precondition(NSDictionary(dictionary:keepOff).isEqual(to:off))
        precondition((try? ProxyReceipt.restoring(off,originalProxy)) == nil)
        let foreign:Node=["HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":8999]
        precondition((try? ProxyReceipt.restoring(foreign,originalProxy,vergePort:7897)) == nil)
        precondition(!ProxyReceipt.claimable(originalProxy,vergePort:nil))
        precondition(!ProxyReceipt.claimable(originalProxy,vergePort:8888))
        var pac=originalProxy;pac["ProxyAutoConfigEnable"]=1
        precondition(!ProxyReceipt.claimable(pac,vergePort:7897))
        precondition(CountryGate.occupied(["/tmp/Codex","/tmp/Antigravity Helper","/tmp/Safari"],[:]) == [0,1,2])
        precondition(CountryGate.occupied(["/tmp/Custom"],["Custom":groups[1]]) == [1])
        precondition(CountryGate.occupied(["/tmp/Unrelated"],[:]).isEmpty)
        let manifest=try JSONSerialization.jsonObject(with:independent.data) as! Node
        precondition(manifest["ipv6"] as? Bool == false)
        precondition((manifest["rules"] as! [String]).first=="IP-CIDR6,::/0,REJECT,no-resolve")
        precondition((manifest["proxies"] as! [Node]).allSatisfy{$0["ip-version"] as? String=="ipv4"})
        let v6Node:Node=["type":"http","server":"2001:db8::1","port":36782]
        precondition((try? config(["v6",blocked,blocked],["v6":v6Node],p,36782,""))==nil)
        print("PASS IPv4 only, country gate, strict Clash port claim, PAC refusal and proxy restore")
        let left=try config(["JP","JP","JP"],nodes,p,36782,"")
        let right=try config([blocked,blocked,"US"],nodes,p,36782,"")
        let replacement=Engine()
        try engine.start(core,left,p,guarded:true)
        try replacement.start(core,right,p,guarded:true,internalOnly:true)
        precondition(engine.relay.renew(for:20,initial:true))
        let initialResponse=try request(p)
        precondition(initialResponse.contains("MOCK-JP"))
        do {
            try engine.relay.replace(line:2,with:right) { throw Problem("mock write failure") }
            throw Problem("failed write unexpectedly committed")
        } catch let err as Problem where err.errorDescription=="mock write failure" {}
        let stillPinned=try request(p)
        precondition(stillPinned.contains("MOCK-JP"))
        try engine.relay.replace(line:2,with:right) {}
        let changedResponse=try request(p)
        precondition(changedResponse.contains("MOCK-US"))
        _ = engine.relay.clear(line:2)
        let sameResponse=try request(p)
        precondition(sameResponse.contains("MOCK-US"))
        replacement.stop()
        precondition(!((try? request(p)) ?? "").contains("MOCK-JP"))
        engine.stop()
        print("PASS hot switch with separate credentials, failed commit, clear without change, no fallback")
        let gated=try config(confirmed,nodes,p,36782,"")
        let escapedNode:Node=["type":"http","server":"127.0.0.1","port":36782,"password":"example/with/slashes"]
        let escaped=try config(["test","test","test"],["test":escapedNode],p,36782,"")
        precondition(!String(decoding:escaped.data,as:UTF8.self).contains("\\/"))
        try engine.start(core,escaped,p,guarded:true)
        engine.stop()
        let root=try JSONSerialization.jsonObject(with:gated.data) as! Node
        for line in root["proxy-groups"] as! [Node] {
            let options=line["proxies"] as! [String]
            precondition(line["type"] as? String=="select" && options.count==1 && options[0] != "DIRECT")
        }
        try engine.start(core,gated,p,guarded:true)
        func denied()->Bool { !((try? request(p)) ?? "").contains("MOCK-") }
        precondition(denied())
        precondition(engine.relay.renew(for:2,initial:true))
        precondition(!denied())
        sleep(3)
        precondition(!engine.relay.renew(for:2,initial:false) && denied())
        engine.stop()
        let session=Session(observe:false)
        session.profile=profile
        let baseline=[groups[2]:a,groups[3]:a]
        session.profile.expected=baseline
        for event in ["drift","failure","crash","sleep","path"] {
            try session.engine.start(core,gated,p,guarded:true)
            session.plan=gated
            session.live=true;session.pendingFirst=true;session.checking=true
            let stamp=session.epoch
            let selected=Set(baseline.keys)
            session.receive(.success(baseline),ids:selected,stamp:stamp)
            precondition(session.engine.relay.flowing && !denied())
            session.checking=true
            switch event {
            case "drift":
                session.receive(.success([groups[2]:b,groups[3]:a]),ids:selected,stamp:stamp)
                session.receive(.success(baseline),ids:selected,stamp:stamp)
                // Drift isolates ONLY line 2 in our own relay; healthy lines stay online.
                precondition(session.plan != nil && session.blockedGroups == [2] && denied())
                session.stop("cleanup after drift test")
            case "failure": session.receive(.failure(Problem("mock")),ids:selected,stamp:stamp)
            case "crash":
                kill(session.engine.child!.processIdentifier,SIGKILL)
                session.engine.child!.waitUntilExit()
                session.tick()
            default: session.stop(event)
            }
            session.receive(.success(baseline),ids:selected,stamp:stamp)
            precondition(session.plan==nil && !session.engine.relay.flowing && denied())
            precondition(session.profile.expected==baseline)
        }
        print("PASS relay shutdown on drift, probe error, child SIGKILL, simulated stop and stale results")
        if ProcessInfo.processInfo.environment["ROUTER_SOAK"]=="1" {
            try engine.start(core,gated,p,guarded:true)
            precondition(engine.relay.renew(for:8,initial:true))
            for round in 0..<60 {
                if round%4==0 {precondition(engine.relay.renew(for:8,initial:false))}
                let reply=try request(p)
                guard reply.contains("MOCK-JP") && !reply.contains("MOCK-US") else {throw Problem("fixed pin drift")}
                sleep(1)
            }
            engine.stop()
            print("PASS fixed pin 60 seconds, 60 transactions, renewal")
        }
        var failed=nodes
        failed["JP"]!["port"]=36784
        let offline=try config(pins,failed,p,36782,"")
        try engine.start(core,offline,p,guarded:true)
        precondition(engine.relay.renew(for:10,initial:true) && denied())
        engine.child!.terminate()
        engine.child!.waitUntilExit()
        precondition(denied())
        engine.stop()
        print("PASS closed startup, expiry, failed upstream, isolated child exit")
        for (rule,expected) in [("","JP"),("Quark=4","US"),("Quark=1","BLOCK"),("","JP")] {
            let data=try config(pins,nodes,p,36782,rule)
            try engine.start(core,data,p)
            let internalResponse=try request(data.ports[2])
            guard !internalResponse.contains("MOCK-") else {throw Problem("unauthenticated internal listener")}
            let other=Engine()
            precondition((try? other.start(core,data,p)) == nil)
            for count in 0..<10 {
                let response=try request(p,half:count==1)
                let got=response.contains("MOCK-JP") ? "JP":response.contains("MOCK-US") ? "US":"BLOCK"
                guard got==expected else {throw Problem("expected \(expected), got \(got)")}
            }
            for scheme in ["http","socks5h"] {
            let curl=Process(),pipe=Pipe()
            curl.executableURL=URL(fileURLWithPath:"/usr/bin/curl")
            curl.arguments=["-q","--max-time","4","--noproxy","","--proxy","\(scheme)://127.0.0.1:\(p)","-s","http://example.invalid/control"]
            curl.standardOutput=pipe
            try curl.run();curl.waitUntilExit()
            guard String(decoding:pipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)=="MOCK-US" else {throw Problem("control process")}
            }
            let jobs=(0..<8).map { _ -> (Process,Pipe) in
                let task=Process(), stream=Pipe()
                task.executableURL=URL(fileURLWithPath:"/usr/bin/curl")
                task.arguments=["-q","--max-time","6","--noproxy","","--proxy","http://127.0.0.1:\(p)","-s","http://example.invalid/parallel"]
                task.standardOutput=stream
                return (task,stream)
            }
            for (task,_) in jobs {try task.run()}
            for (task,stream) in jobs {
                task.waitUntilExit()
                guard String(decoding:stream.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)=="MOCK-US" else {throw Problem("parallel control")}
            }
            engine.stop()
            precondition(!listening(p))
            print("PASS Quark ×10",expected,"port released")
        }
        // --- Phase 5 new invariant tests (1.10.6) ---
        // 1. Resident canonical English directory check (old pinyin paths rejected)
        precondition((try? Resident.installDirectory(URL(fileURLWithPath:"/Volumes/MacData/03_Apps/Applications"))) != nil)
        precondition((try? Resident.installDirectory(URL(fileURLWithPath:"/Volumes/MacData/03_Apps/yingyong"))) == nil)
        precondition((try? Resident.installDirectory(URL(fileURLWithPath:"/Volumes/MacData/03_mac_ruanjian/yingyong"))) == nil)
        print("PASS Resident accepts canonical English path and rejects legacy paths")

        // 2. Hard read-only third-party VPN invariant
        precondition(!Observation.allowThirdPartyMutation)
        precondition((try? Observation.setGroup(0,"REJECT")) == nil)
        precondition((try? Observation.setTUNGroup(0,on:false,seal:"mock")) == nil)
        precondition((try? Observation.closeConnection(UUID())) == nil)
        precondition((try? Observation.enableTunnel(false)) == nil)
        precondition((try? GroupGuard.change(0,seal:"mock",block:true)) == nil)
        print("PASS third-party VPN mutations are hard-blocked")

        // 3. AuditLog redaction & rotation
        let auditDir=dir.appendingPathComponent("audit")
        let auditLog=AuditLog(directory:auditDir,enabled:true)
        auditLog.record(source:.uiButton,action:.stop,fromState:"owned",toState:"idle",errorCode:"bad_secret=token:123/ip")
        let auditText=try String(contentsOf:auditDir.appendingPathComponent("events.jsonl"),encoding:.utf8)
        precondition(!auditText.contains("=") && !auditText.contains(":") || auditText.contains("\"error_code\":\"bad_secrettoken123ip\""))
        precondition(auditLog.snapshot().count==1)
        print("PASS AuditLog writes redacted structured JSONL")

        // 4. Upstream discovery: classify mock HTTP proxy, mock controller API, self port, and controllerStatus
        let mockCtrl=try Resident.output("/bin/sh",["-c","echo ok"]).isEmpty ? false : true
        _ = mockCtrl
        // Spawn a tiny loopback mock Clash controller returning {"hello":"mihomo"}
        let ctrlSock=socket(AF_INET,SOCK_STREAM,0)
        precondition(ctrlSock>=0)
        defer { close(ctrlSock) }
        var caddr=sockaddr_in()
        caddr.sin_len=UInt8(MemoryLayout<sockaddr_in>.size);caddr.sin_family=sa_family_t(AF_INET)
        caddr.sin_port=0;caddr.sin_addr.s_addr=inet_addr("127.0.0.1")
        let bound=withUnsafePointer(to:&caddr){$0.withMemoryRebound(to:sockaddr.self,capacity:1){bind(ctrlSock,$0,socklen_t(MemoryLayout<sockaddr_in>.size))}}
        precondition(bound==0 && listen(ctrlSock,4)==0)
        var clen=socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to:&caddr){$0.withMemoryRebound(to:sockaddr.self,capacity:1){getsockname(ctrlSock,$0,&clen)}}
        let ctrlPort=Int(UInt16(bigEndian:caddr.sin_port))
        let ctrlDone=DispatchQueue(label:"mock.ctrl")
        ctrlDone.async {
            while true {
                let c=accept(ctrlSock,nil,nil)
                if c<0 { break }
                var buf=[UInt8](repeating:0,count:512)
                _ = recv(c,&buf,buf.count,0)
                let reply="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"hello\":\"mihomo\"}\r\n"
                _ = reply.withCString { send(c,$0,strlen($0),0) }
                close(c)
            }
        }
        precondition(UpstreamDiscovery.classify(port:36782,selfPorts:[previewPort],knownControllers:[]) == .http)
        precondition(UpstreamDiscovery.classify(port:ctrlPort,selfPorts:[previewPort],knownControllers:[]) == .controlAPI)
        precondition(UpstreamDiscovery.classify(port:previewPort,selfPorts:[previewPort],knownControllers:[]) == .selfPort)
        precondition((try? UpstreamDiscovery.validateManualPort(ctrlPort,existing:[],selfPorts:[previewPort],knownControllers:[])) == nil)
        precondition((try? UpstreamDiscovery.validateManualPort(previewPort,existing:[],selfPorts:[previewPort],knownControllers:[])) == nil)
        let demoUp=[UpstreamEntry(id:"port:7890",vendor:"阡陌星云",label:"阡陌星云 · 127.0.0.1:7890",port:7890,capability:.mixed,manual:false,running:true,ownerStatus:"privileged_or_unknown",ownerName:"",ownerPID:0,systemProxyTarget:true,controllerExcluded:false,note:"")]
        let ctrlQianmo=UpstreamDiscovery.controllerStatus(owned:false,localActive:false,recovery:false,clashObservation:nil,upstreams:demoUp,sysProxySettings:["HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":7890],vpnInventory:nil,routes:["en0"])
        precondition(ctrlQianmo.kind=="qianmo_proxy" && ctrlQianmo.label.contains("阡陌星云"))
        let ctrlDirect=UpstreamDiscovery.controllerStatus(owned:false,localActive:false,recovery:false,clashObservation:nil,upstreams:[],sysProxySettings:["HTTPEnable":0],vpnInventory:nil,routes:["en0"])
        precondition(ctrlDirect.kind=="direct")
        let ctrlLocal=UpstreamDiscovery.controllerStatus(owned:false,localActive:true,recovery:false,clashObservation:nil,upstreams:[],sysProxySettings:["HTTPEnable":0],vpnInventory:nil,routes:["en0"])
        precondition(ctrlLocal.kind=="stabilizer_local")
        print("PASS upstream protocol classification, control-API/self-port rejection, network controller detection")

        // 5. Idle country draft editing while occupied + atomic commit + active occupancy error names
        let occMap=CountryGate.occupiedMap(["/Applications/Codex.app/Contents/MacOS/Codex","/Volumes/MacData/03_Apps/Applications/IPExitStabilizer.app/Contents/MacOS/IPExitStabilizer","/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],[:])
        precondition(occMap[0]?.contains("Codex")==true && occMap[2]?.contains("Google Chrome")==true && occMap[1]==nil)
        let draftSession=Session(observe:false)
        let jpNode:Node=["type":"http","server":"127.0.0.1","port":36782]
        let hkNode:Node=["type":"http","server":"127.0.0.1","port":36783]
        draftSession.catalogs=[["1 · 日本 01":jpNode,"1 · 香港 01":hkNode],[:]]
        draftSession.profile.countries=[groups[0]:"JP"]
        draftSession.profile.pins[0]=try Binding("1 · 日本 01",jpNode)
        // Idle edit creates draft without destroying saved pin
        _ = try draftSession.handle("/api/route-lines",["action":"update","id":groups[0],"country":"HK"])
        precondition(draftSession.countryDraft[0]=="HK" && draftSession.profile.pins[0]?.name=="1 · 日本 01" && draftSession.profile.countries?[groups[0]]=="JP")
        // Cancel restores cleanly
        _ = try draftSession.handle("/api/draft/cancel",["id":groups[0]])
        precondition(draftSession.countryDraft[0]==nil && draftSession.profile.pins[0]?.name=="1 · 日本 01")
        // Re-draft and atomically select HK node
        _ = try draftSession.handle("/api/route-lines",["action":"update","id":groups[0],"country":"HK"])
        _ = try draftSession.handle("/api/select",["group":groups[0],"node":"1 · 香港 01"])
        precondition(draftSession.countryDraft[0]==nil && draftSession.profile.countries?[groups[0]]=="HK" && draftSession.profile.pins[0]?.name=="1 · 香港 01")
        print("PASS idle country draft preserves pin/baseline and commits atomically")

        // 6. Per-group upstream port mode (distinct ports, anti-loop)
        precondition((try? config([localHTTP,localHTTP,localHTTP],[:],p,36782,"",upstreamSpecs:[0:UpstreamSpec(port:p,scheme:"http")])) == nil)
        let multiUp=try config([localHTTP,localHTTP,localHTTP],[:],p,36782,"",upstreamSpecs:[0:UpstreamSpec(port:36782,scheme:"http"),1:UpstreamSpec(port:36783,scheme:"http"),2:UpstreamSpec(port:36782,scheme:"http")])
        try engine.start(core,multiUp,p,guarded:true)
        precondition(engine.relay.renew(for:15,initial:true))
        // Quark (line 2) routes to 36782 -> MOCK-JP; default curl (line 2 if unlisted or explicit rule)
        let upResp1=try request(p)
        precondition(upResp1.contains("MOCK-JP"))
        // Simulate single timeout warning on line 0: must NOT block or close relay!
        let probeSess=Session(observe:false)
        probeSess.plan=multiUp;probeSess.live=true;probeSess.pendingFirst=false
        probeSess.handleLiveGroupProbe(0,result:.failure(Problem("timeout")),expected:ExitPair(v4:four))
        precondition(probeSess.blockedGroups.isEmpty && probeSess.probeTimeouts[0]==1 && probeSess.probeWarnings[0] != nil)
        probeSess.handleLiveGroupProbe(0,result:.failure(Problem("timeout")),expected:ExitPair(v4:four))
        precondition(probeSess.blockedGroups.isEmpty && probeSess.probeTimeouts[0]==2)
        probeSess.handleLiveGroupProbe(0,result:.failure(Problem("timeout")),expected:ExitPair(v4:four))
        precondition(probeSess.blockedGroups==[0])
        // Confirmed drift on line 1 blocks ONLY line 1
        probeSess.handleLiveGroupProbe(1,result:.success((b,b)),expected:ExitPair(v4:four))
        precondition(probeSess.blockedGroups==[0,1])
        // Transient single drift followed by matching sample warns without blocking line 2
        probeSess.handleLiveGroupProbe(2,result:.success((b,a)),expected:ExitPair(v4:four))
        precondition(!probeSess.blockedGroups.contains(2) && probeSess.probeWarnings[2] != nil)
        // Per-line block in real Relay blocks ONLY line 2 (Quark) while curl (line 1) stays flowing on MOCK-US!
        engine.stop()
        let isolatedUp=try config([localHTTP,localHTTP,localHTTP],[:],p,36782,"curl=2",upstreamSpecs:[0:UpstreamSpec(port:36782,scheme:"http"),1:UpstreamSpec(port:36783,scheme:"http"),2:UpstreamSpec(port:36782,scheme:"http")])
        try engine.start(core,isolatedUp,p,guarded:true)
        precondition(engine.relay.renew(for:15,initial:true))
        let rBefore=try request(p)
        precondition(rBefore.contains("MOCK-JP"))
        _ = engine.relay.setBlocked(true,line:2)
        precondition(!((try? request(p)) ?? "").contains("MOCK-"))
        let healthyCurl=Process(), healthyPipe=Pipe()
        healthyCurl.executableURL=URL(fileURLWithPath:"/usr/bin/curl")
        healthyCurl.arguments=["-q","--max-time","4","--noproxy","","--proxy","http://127.0.0.1:\(p)","-s","http://example.invalid/healthy"]
        healthyCurl.standardOutput=healthyPipe
        try healthyCurl.run();healthyCurl.waitUntilExit()
        let healthyReply=String(decoding:healthyPipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
        precondition(healthyReply.contains("MOCK-US"))
        _ = engine.relay.setBlocked(false,line:2)
        let rAfter=try request(p)
        precondition(rAfter.contains("MOCK-JP"))
        engine.stop()
        // Verify auditLog actually rotated cleanly when > 256 KB
        let bigDir=dir.appendingPathComponent("audit_rot")
        let bigLog=AuditLog(directory:bigDir,enabled:true)
        for idx in 0..<1800 { bigLog.record(source:.probe,action:.probeRetry,fromState:"flowing",toState:"warning",errorCode:"timeout_\(idx)") }
        precondition(fm.fileExists(atPath:bigDir.appendingPathComponent("events.jsonl.1").path))
        print("PASS per-group upstream port mode, single timeout retry, 3-timeout block, confirmed drift isolation, live healthy-group preservation, audit rotation")
    }
}
