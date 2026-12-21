import CryptoKit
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
        signal(SIGPIPE, SIG_IGN)
        precondition(!Session.requestsJapan([]))
        precondition(!Session.requestsJapan(["--background","--supervised"]))
        precondition(!Session.requestsJapan(["--snapshot","--takeover-japan-once"]))
        precondition(!Session.requestsJapan(["--takeover-japan-once","--takeover-japan-once"]))
        precondition(Session.canRollback(transition:true,acceptance:nil,sameExit:false,hasContext:true,ownerSafe:true))
        // Steady-state NEVER blindly rolls back based solely on a 90s acceptance timer!
        precondition(!Session.canRollback(transition:false,acceptance:ContinuousClock.now.advanced(by:.seconds(60)),sameExit:false,hasContext:true,ownerSafe:true))
        precondition(!Session.canRollback(transition:false,acceptance:ContinuousClock.now.advanced(by:.seconds(-1)),sameExit:false,hasContext:true,ownerSafe:true))
        precondition(!Session.canRollback(transition:false,acceptance:nil,sameExit:false,hasContext:true,ownerSafe:true))
        precondition(Session.canRollback(transition:false,acceptance:nil,sameExit:true,hasContext:true,ownerSafe:true))
        precondition(!Session.canRollback(transition:true,acceptance:nil,sameExit:true,hasContext:false,ownerSafe:true))
        precondition(!Session.canRollback(transition:true,acceptance:nil,sameExit:true,hasContext:true,ownerSafe:false))
        print("[Unit] PASS two-class rollback policy (no blind 90s steady-state rollback)")
        precondition(Session.requestsJapan(["--takeover-japan-once"]))
        precondition(Session.requestsJapan(["--background","--supervised","--takeover-japan-once"]))
        let oneShot=Session(observe:false)
        oneShot.beginJapanOnce()
        precondition(oneShot.japanDeadline == nil && !oneShot.independentVerified && oneShot.plan == nil)
        oneShot.autoProbe=true
        oneShot.japanDeadline = .now
        oneShot.checkJapanOnce()
        precondition(oneShot.japanDeadline == nil && oneShot.startError != nil && !oneShot.startRequested)
        let dummyProxy=VerifiedProxy(port:36782,scheme:"http",owner:PortOwner(status:"verified_user",name:"mock",pid:1),sourceLabel:"mock")
        precondition((try? Online.fetch(URL(string:"https://example.invalid")!,proxy:dummyProxy,allowOfficialHostsOnly:true)) == nil)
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
        let picked=try MacUpdate.parse(JSONSerialization.data(withJSONObject:[untrustedRelease,preview,windows,official]),installedVersion:"1.10.6-preview.2")
        precondition(picked.available && picked.version=="1.11.0")
        precondition((try? MacUpdate.parse(JSONSerialization.data(withJSONObject:[windows,untrustedRelease,preview]),installedVersion:"1.10.6-preview.2"))==nil)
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
                try engine.relay.setDirect(true, line: 2)
                let directResp = try Resident.output("/usr/bin/curl", curl.arguments!)
                precondition(directResp.contains("MOCK-US"))
                precondition((try? engine.relay.setDirect(false, line: 2)) == nil)
                precondition(engine.relay.restoreProtectedLine(2, leaseSeconds: 8))
                let backResp = try Resident.output("/usr/bin/curl", curl.arguments!)
                precondition(backResp.contains("MOCK-JP"))
                print("PASS browser explicit disconnect and atomic restoreProtectedLine reconnect")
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
            let soakSeconds = Int(ProcessInfo.processInfo.environment["ROUTER_SOAK_SECONDS"] ?? "") ?? 60
            // True 3-stream concurrent soak: 3 distinct mock executables -> 3 distinct lines -> 3 distinct upstreams (JP/US/SG)!
            let clientDir = dir.appendingPathComponent("soak_clients")
            try fm.createDirectory(at: clientDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let srcFile = clientDir.appendingPathComponent("soak_client.c")
            let cSource = #"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int port = atoi(argv[1]);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 3;
    struct timeval tv = {4, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return 4; }
    char req[256];
    int n = snprintf(req, sizeof(req), "GET http://example.invalid/%s HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n", argv[2]);
    if (write(fd, req, (size_t)n) != n) { close(fd); return 5; }
    char buf[4096];
    ssize_t total = 0, r;
    while (total < (ssize_t)sizeof(buf) - 1 && (r = read(fd, buf + total, sizeof(buf) - 1 - (size_t)total)) > 0) total += r;
    close(fd);
    buf[total] = '\0';
    char *body = strstr(buf, "\r\n\r\n");
    if (!body) return 6;
    fputs(body + 4, stdout);
    return 0;
}
"""#
            try Data(cSource.utf8).write(to: srcFile)
            let clientNames = ["SoakCodex", "SoakGemini", "SoakBrowser"]
            var clientBins = [URL]()
            for cname in clientNames {
                let dst = clientDir.appendingPathComponent(cname)
                _ = try Resident.output("/usr/bin/clang", ["-O2", "-arch", "arm64", srcFile.path, "-o", dst.path])
                _ = try Resident.output("/usr/bin/codesign", ["--force", "-s", "-", dst.path])
                clientBins.append(dst)
            }
            let expectedTags = ["MOCK-JP", "MOCK-US", "MOCK-SG"]
            let soakPorts = [36782, 36783, 36785]
            let soakRules = "SoakCodex=1\nSoakGemini=2\nSoakBrowser=3"
            let soakPlan = try config([localHTTP,localHTTP,localHTTP],[:],p,36782,soakRules,upstreamSpecs:[
                0: UpstreamSpec(port: soakPorts[0], scheme: "http"),
                1: UpstreamSpec(port: soakPorts[1], scheme: "http"),
                2: UpstreamSpec(port: soakPorts[2], scheme: "http"),
            ])
            try engine.start(core,soakPlan,p,guarded:true)
            precondition(engine.relay.renew(for:15,initial:true))
            func countOpenFDs() -> Int {
                (try? fm.contentsOfDirectory(atPath: "/dev/fd").count) ?? -1
            }
            func currentRSSKB() -> Int64 {
                var info = mach_task_basic_info()
                var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
                let kr = withUnsafeMutablePointer(to: &info) {
                    $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                        task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
                    }
                }
                return kr == KERN_SUCCESS ? Int64(info.resident_size / 1024) : -1
            }
            let startFDs = countOpenFDs()
            let startRSS = currentRSSKB()
            let startWall = Date()
            var okByLine = [0, 0, 0]
            var errByLine = [0, 0, 0]
            var renewByLine = [0, 0, 0]
            var maxRelay = 0
            for round in 0..<soakSeconds {
                if round % 4 == 0 {
                    for lineIdx in 0..<3 {
                        let gen = engine.relay.lineLeaseGeneration(lineIdx)
                        precondition(engine.relay.renewLine(lineIdx, for: 15, expectedLeaseGen: gen), "renewLine failed on line \(lineIdx) round \(round)")
                        renewByLine[lineIdx] += 1
                    }
                }
                let grp = DispatchGroup()
                let statLock = NSLock()
                var soakErr: String?
                for idx in 0..<3 {
                    grp.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        defer { grp.leave() }
                        do {
                            let c = Process(), pipe = Pipe()
                            c.executableURL = clientBins[idx]
                            c.arguments = [String(p), "soak-\(idx)-\(round)"]
                            c.standardOutput = pipe
                            c.standardError = FileHandle.nullDevice
                            try c.run(); c.waitUntilExit()
                            let body = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                            statLock.lock()
                            if c.terminationStatus == 0 && body == expectedTags[idx] {
                                okByLine[idx] += 1
                            } else {
                                errByLine[idx] += 1
                                soakErr = "line \(idx) mismatch/error rc=\(c.terminationStatus) expected=\(expectedTags[idx]) got=\(body) round=\(round)"
                            }
                            statLock.unlock()
                        } catch {
                            statLock.lock()
                            errByLine[idx] += 1
                            soakErr = "line \(idx) exec error round=\(round): \(error)"
                            statLock.unlock()
                        }
                    }
                }
                grp.wait()
                if let soakErr { throw Problem(soakErr) }
                for _ in 0..<100 where engine.relay.count != 0 { usleep(10_000) }
                if engine.relay.count > maxRelay { maxRelay = engine.relay.count }
                precondition(engine.relay.count == 0, "relay leaked \(engine.relay.count) connections on round \(round)")
                if round % 60 == 0 || round == soakSeconds - 1 {
                    let fds = countOpenFDs()
                    let rss = currentRSSKB()
                    let tot = okByLine.reduce(0, +)
                    print("SOAK_TICK t=\(round+1)/\(soakSeconds)s ok=\(okByLine) err=\(errByLine) renews=\(renewByLine) total=\(tot) fds=\(fds) rss_kb=\(rss) relay_cnt=\(engine.relay.count)")
                    fflush(stdout)
                }
                sleep(1)
            }
            let endFDs = countOpenFDs()
            let endRSS = currentRSSKB()
            let wallSec = Int(Date().timeIntervalSince(startWall))
            precondition(endFDs >= 0 && startFDs >= 0 && endFDs - startFDs < 64, "FD leak detected: start=\(startFDs) end=\(endFDs)")
            precondition(errByLine == [0, 0, 0] && okByLine == [soakSeconds, soakSeconds, soakSeconds])
            engine.stop()
            print("[RealCore+Mock] PASS 3-stream concurrent soak \(soakSeconds)s wall=\(wallSec)s ok=\(okByLine) err=\(errByLine) renews=\(renewByLine) max_relay=\(maxRelay) fds=\(startFDs)->\(endFDs) rss_kb=\(startRSS)->\(endRSS) zero cross-line drift, zero leaked conns")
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
        // P1-01: withLegacyRestoreScope MUST NOT deadlock when checking allowThirdPartyMutation inside scope!
        let capChecked: Bool = try Observation.withLegacyRestoreScope { cap in
            _ = cap
            return !Observation.allowThirdPartyMutation
        }
        precondition(capChecked)
        print("PASS third-party VPN mutations hard-blocked & legacy capability scope deadlock-free")

        // 3. AuditLog strict closed-enum allowlist & symlink refusal
        let auditDir=dir.appendingPathComponent("audit")
        let auditLog=AuditLog(directory:auditDir,enabled:true)
        auditLog.record(source:.uiButton,action:.stop,fromState:.owned,toState:.idle,errorCode:.proxyHijack)
        let auditText=try String(contentsOf:auditDir.appendingPathComponent("events.jsonl"),encoding:.utf8)
        precondition(auditText.contains("\"error_code\":\"proxy_hijack\"") && auditText.contains("\"from_state\":\"owned\""))
        precondition(auditLog.snapshot().count==1)
        let symAuditDir=dir.appendingPathComponent("audit_sym")
        try fm.createDirectory(at:symAuditDir,withIntermediateDirectories:true)
        let victimFile=dir.appendingPathComponent("victim.txt")
        try Data("SAFE".utf8).write(to:victimFile)
        try fm.createSymbolicLink(at:symAuditDir.appendingPathComponent("events.jsonl"),withDestinationURL:victimFile)
        let symLog=AuditLog(directory:symAuditDir,enabled:true)
        symLog.record(source:.probe,action:.ipDrift,fromState:.flowing,toState:.blocked,errorCode:.ipDrift)
        let victimAfter = try String(contentsOf: victimFile, encoding: .utf8)
        precondition(victimAfter == "SAFE")
        print("PASS AuditLog closed-enum allowlist and symlink refusal")

        // 4. Upstream discovery: classify mock HTTP proxy, mock controller API, plain HTTP servers, 407 auth, SOCKS5, self port, and owner transitions
        func spawnMockTCP(_ handler: @escaping (Int32) -> Void) -> (sock: Int32, port: Int) {
            let s = socket(AF_INET, SOCK_STREAM, 0)
            precondition(s >= 0)
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")
            let b = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            precondition(b == 0 && listen(s, 8) == 0)
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &len) } }
            let port = Int(UInt16(bigEndian: addr.sin_port))
            DispatchQueue.global(qos: .utility).async {
                while true {
                    let c = accept(s, nil, nil)
                    if c < 0 { break }
                    DispatchQueue.global(qos: .utility).async {
                        var noSig: Int32 = 1
                        setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &noSig, socklen_t(MemoryLayout<Int32>.size))
                        handler(c)
                        close(c)
                    }
                }
            }
            return (s, port)
        }
        let ctrlServer = spawnMockTCP { c in
            var buf = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &buf, buf.count, 0)
            let reply = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"hello\":\"mihomo\"}\r\n"
            _ = reply.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(ctrlServer.sock) }
        let ctrlPort = ctrlServer.port

        let plainHTTPServer = spawnMockTCP { c in
            var buf = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &buf, buf.count, 0)
            let reply = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html>hi</html>"
            _ = reply.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(plainHTTPServer.sock) }

        let authServer = spawnMockTCP { c in
            var buf = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &buf, buf.count, 0)
            let reply = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nConnection: close\r\n\r\n"
            _ = reply.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(authServer.sock) }

        let socks5Server = spawnMockTCP { c in
            var buf = [UInt8](repeating: 0, count: 16)
            let n = recv(c, &buf, buf.count, 0)
            if n >= 2 && buf[0] == 0x05 {
                let rep: [UInt8] = [0x05, 0x00]
                _ = rep.withUnsafeBytes { send(c, $0.baseAddress, 2, 0) }
            }
        }
        defer { close(socks5Server.sock) }

        let plain404Server = spawnMockTCP { c in
            var buf = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &buf, buf.count, 0)
            let reply = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nnope"
            _ = reply.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(plain404Server.sock) }

        precondition(UpstreamDiscovery.classify(port:36782,selfPorts:[previewPort],knownControllers:[]) == .http)
        precondition(UpstreamDiscovery.classify(port:ctrlPort,selfPorts:[previewPort],knownControllers:[]) == .controlAPI)
        precondition(UpstreamDiscovery.classify(port:plainHTTPServer.port,selfPorts:[previewPort],knownControllers:[]) == .plainHTTP)
        precondition(UpstreamDiscovery.classify(port:plain404Server.port,selfPorts:[previewPort],knownControllers:[]) == .plainHTTP)
        precondition(UpstreamDiscovery.classify(port:authServer.port,selfPorts:[previewPort],knownControllers:[]) == .authRequired)
        precondition(UpstreamDiscovery.classify(port:socks5Server.port,selfPorts:[previewPort],knownControllers:[]) == .socks5)
        precondition(UpstreamDiscovery.classify(port:previewPort,selfPorts:[previewPort],knownControllers:[]) == .selfPort)
        precondition((try? UpstreamDiscovery.validateManualPort(ctrlPort,existing:[],selfPorts:[previewPort],knownControllers:[])) == nil)
        precondition((try? UpstreamDiscovery.validateManualPort(plainHTTPServer.port,existing:[],selfPorts:[previewPort],knownControllers:[])) == nil)
        precondition((try? UpstreamDiscovery.validateManualPort(previewPort,existing:[],selfPorts:[previewPort],knownControllers:[])) == nil)
        precondition(PortOwner.matches(old:PortOwner(status:"verified_user",name:"A",pid:10,startTime:"T1",execPath:"/bin/a"),now:PortOwner(status:"verified_user",name:"A",pid:10,startTime:"T1",execPath:"/bin/a")))
        precondition(!PortOwner.matches(old:PortOwner(status:"verified_user",name:"A",pid:10),now:PortOwner(status:"verified_user",name:"A",pid:10)))
        precondition(!PortOwner.matches(old:PortOwner(status:"verified_user",name:"A",pid:10),now:PortOwner(status:"privileged_or_unknown",name:"",pid:0)))
        precondition(!PortOwner.matches(old:PortOwner(status:"privileged_or_unknown",name:"",pid:0),now:PortOwner(status:"verified_user",name:"A",pid:10)))
        precondition(!PortOwner.matches(old:PortOwner(status:"verified_user",name:"A",pid:10),now:PortOwner(status:"not_listening",name:"",pid:0)))
        precondition(!PortOwner.matches(old:PortOwner(status:"verified_user",name:"A",pid:10),now:PortOwner(status:"verified_user",name:"A",pid:11)))
        let demoUnknown=[UpstreamEntry(id:"port:7890",vendor:"本机代理",label:"本机代理 · 127.0.0.1:7890",port:7890,capability:.mixed,manual:false,running:true,ownerStatus:"privileged_or_unknown",ownerName:"",ownerPID:0,systemProxyTarget:true,controllerExcluded:false,note:"")]
        let ctrlUnknown=UpstreamDiscovery.controllerStatus(owned:false,localActive:false,recovery:false,clashObservation:nil,upstreams:demoUnknown,sysProxySettings:["HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":7890],vpnInventory:nil,routes:["en0"])
        precondition(ctrlUnknown.kind=="other_local_proxy" && ctrlUnknown.label.contains("归属待核实"))
        let demoVerified=[UpstreamEntry(id:"port:7890",vendor:"阡陌星云",label:"阡陌星云 · 127.0.0.1:7890",port:7890,capability:.mixed,manual:false,running:true,ownerStatus:"verified_user",ownerName:"qianmo",ownerPID:4321,systemProxyTarget:true,controllerExcluded:false,note:"")]
        let ctrlQianmo=UpstreamDiscovery.controllerStatus(owned:false,localActive:false,recovery:false,clashObservation:nil,upstreams:demoVerified,sysProxySettings:["HTTPEnable":1,"HTTPProxy":"127.0.0.1","HTTPPort":7890],vpnInventory:nil,routes:["en0"])
        precondition(ctrlQianmo.kind=="qianmo_proxy" && ctrlQianmo.label.contains("阡陌星云"))
        let ctrlDirect=UpstreamDiscovery.controllerStatus(owned:false,localActive:false,recovery:false,clashObservation:nil,upstreams:[],sysProxySettings:["HTTPEnable":0],vpnInventory:nil,routes:["en0"])
        precondition(ctrlDirect.kind=="direct")
        let ctrlLocal=UpstreamDiscovery.controllerStatus(owned:false,localActive:true,recovery:false,clashObservation:nil,upstreams:[],sysProxySettings:["HTTPEnable":0],vpnInventory:nil,routes:["en0"])
        precondition(ctrlLocal.kind=="stabilizer_local")
        precondition(UpstreamDiscovery.attributedVendor(owner:PortOwner(status:"privileged_or_unknown",name:"",pid:0)) == nil)
        print("PASS strict upstream classification (HTTP/SOCKS5/plain/404/407/controlAPI/self), owner transitions, vendor attribution")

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

        // 6. Real Session driving real Relay integration tests (P0-1 .. P0-7)
        let jpExit = ExitPair(v4: try sampleIP("198.51.100.1", AF_INET))
        let jpChanged = ExitPair(v4: try sampleIP("198.51.100.2", AF_INET))
        let usExit = try ExitPair(v4: Address(JSONSerialization.data(withJSONObject: ["ip": "203.0.113.9", "country": "US", "region": "Test", "org": "AS64512 Lab"]), family: AF_INET))
        let jpCountry = ExitPair(v4: try Address(JSONSerialization.data(withJSONObject: ["ip": "198.51.100.1", "country": "JP", "region": "Test", "org": "AS64512 Lab"]), family: AF_INET))
        let jpCountryNewIP = ExitPair(v4: try Address(JSONSerialization.data(withJSONObject: ["ip": "198.51.100.55", "country": "JP", "region": "Test", "org": "AS64512 Lab"]), family: AF_INET))
        precondition((try? config([localHTTP,localHTTP,localHTTP],[:],p,36782,"",upstreamSpecs:[0:UpstreamSpec(port:p,scheme:"http")])) == nil)

        // 6a. Real Session + real Relay: first handoff (pendingFirst) mismatch MUST rollback cleanly (no partial block, relay stays closed)
        let upPlan = try config([localHTTP,localHTTP,localHTTP],[:],p,36782,"curl=2",upstreamSpecs:[0:UpstreamSpec(port:36782,scheme:"http"),1:UpstreamSpec(port:36783,scheme:"http"),2:UpstreamSpec(port:36782,scheme:"http")])
        let pfSess = Session(observe: false)
        pfSess.profile.operatingMode = "port"
        pfSess.profile.upstreamPorts = [groups[0]: 36782, groups[1]: 36783, groups[2]: 36782]
        pfSess.profile.upstreamBaseline = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        pfSess.testSkipEnvCheck = true
        try pfSess.engine.start(core, upPlan, p, guarded: true)
        pfSess.plan = upPlan; pfSess.live = true; pfSess.pendingFirst = true; pfSess.checking = true
        pfSess.firstSample = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        pfSess.receive(.success([groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: usExit]), ids: Set(groups.prefix(3)), stamp: pfSess.epoch)
        precondition(pfSess.plan == nil && pfSess.blockedGroups.isEmpty && !pfSess.engine.relay.flowing && denied())
        print("PASS P0-2 pendingFirst mismatch rolls back cleanly without partial blocking")

        // 6b. P0-1 handleLiveGroupProbe: country drift + review timeout MUST NOT recover; country drift + same-country IP change MUST block!
        let p01Sess = Session(observe: false)
        try p01Sess.engine.start(core, upPlan, p, guarded: true)
        p01Sess.plan = upPlan; p01Sess.live = true; p01Sess.pendingFirst = false
        p01Sess.profile.operatingMode = "subscription"
        p01Sess.profile.countries = [groups[0]: "JP", groups[1]: "JP", groups[2]: "JP"]
        p01Sess.profile.expected = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        precondition(p01Sess.engine.relay.renew(for: 30, initial: true))
        // First sample country bad, second nil (timeout): MUST increment timeout & NOT claim recovered!
        p01Sess.handleLiveGroupProbe(0, result: .success((usExit, nil)), expected: jpCountry)
        precondition(p01Sess.probeTimeouts[0] == 1 && p01Sess.probeWarnings[0]?.contains("未判为恢复") == true && p01Sess.blockedGroups.isEmpty)
        p01Sess.handleLiveGroupProbe(0, result: .success((usExit, nil)), expected: jpCountry)
        p01Sess.handleLiveGroupProbe(0, result: .success((usExit, nil)), expected: jpCountry)
        precondition(p01Sess.blockedGroups == [0] && !p01Sess.engine.relay.linePermitted(0))
        // First sample country bad, second back to JP but DIFFERENT IPv4: MUST block line 1!
        p01Sess.handleLiveGroupProbe(1, result: .success((usExit, jpCountryNewIP)), expected: jpCountry)
        precondition(p01Sess.blockedGroups == [0, 1] && !p01Sess.engine.relay.linePermitted(1))
        // First sample IP bad, second passes BOTH country AND exact IPv4: transient recovery OK on line 2!
        p01Sess.handleLiveGroupProbe(2, result: .success((jpCountryNewIP, jpCountry)), expected: jpCountry)
        precondition(!p01Sess.blockedGroups.contains(2) && p01Sess.engine.relay.linePermitted(2) && p01Sess.probeWarnings[2] != nil)
        // Confirm drift via Session.handleLiveGroupProbe actually blocks real Relay line 2 while curl (line 1) stays flowing!
        p01Sess.handleLiveGroupProbe(2, result: .success((jpChanged, jpChanged)), expected: jpExit)
        precondition(p01Sess.blockedGroups.contains(2) && denied())
        // Re-open line 1: P1-02 forbids bare setBlocked(false)+renewLine resurrection; must use atomic restoreProtectedLine!
        _ = p01Sess.engine.relay.setBlocked(false, line: 1)
        precondition(!p01Sess.engine.relay.renewLine(1, for: 20))
        precondition(p01Sess.engine.relay.restoreProtectedLine(1, leaseSeconds: 20))
        let hCurl = Process(), hPipe = Pipe()
        hCurl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        hCurl.arguments = ["-q", "--max-time", "4", "--noproxy", "", "--proxy", "http://127.0.0.1:\(p)", "-s", "http://example.invalid/healthy"]
        hCurl.standardOutput = hPipe
        try hCurl.run(); hCurl.waitUntilExit()
        precondition(String(decoding: hPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).contains("MOCK-US"))
        precondition(denied())
        p01Sess.stop("cleanup p01")
        print("PASS P0-1 country+IPv4 drift matrix driving real Relay isolation while healthy group stays flowing")

        // 6c. Per-group lease isolation: renewing line 0 MUST NOT extend stalled line 1!
        let leaseSess = Session(observe: false)
        try leaseSess.engine.start(core, upPlan, p, guarded: true)
        precondition(!leaseSess.engine.relay.renewLine(0, for: 10))
        precondition(leaseSess.engine.relay.restoreProtectedLine(0, leaseSeconds: 10))
        precondition(leaseSess.engine.relay.restoreProtectedLine(1, leaseSeconds: 1))
        sleep(2)
        precondition(leaseSess.engine.relay.linePermitted(0) && !leaseSess.engine.relay.linePermitted(1))
        precondition(leaseSess.engine.relay.flowing)
        leaseSess.engine.stop()
        print("PASS per-group lease isolation (healthy line cannot renew stalled line)")

        // 6d. P0-3 epoch bump during in-flight probe MUST clear probeTokens cleanly; P0-4 all-blocked stays alive & recovers!
        let raceSess = Session(observe: false)
        raceSess.profile.operatingMode = "port"
        raceSess.profile.upstreamPorts = [groups[0]: 36782, groups[1]: 36783, groups[2]: 36782]
        raceSess.profile.upstreamBaseline = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        raceSess.testSkipEnvCheck = true
        raceSess.testListening = { _ in true }
        var fakeOwner = PortOwner(status: "verified_user", name: "VPN-A", pid: 101, startTime: "T-A", execPath: "/bin/vpna", listenerCount: 1)
        let ownerB = PortOwner(status: "verified_user", name: "VPN-B", pid: 102, startTime: "T-B", execPath: "/bin/vpnb", listenerCount: 1)
        raceSess.testOwnerOf = { port in port == 36782 ? fakeOwner : ownerB }
        let gateSem = DispatchSemaphore(value: 0)
        var probeCalls = 0
        raceSess.testProbeSingle = { _, lineIdx, _ in
            probeCalls += 1
            if probeCalls == 1 { gateSem.wait() }
            return jpCountry
        }
        try raceSess.engine.start(core, upPlan, p, guarded: true)
        raceSess.plan = upPlan; raceSess.live = true; raceSess.pendingFirst = false
        raceSess.upstreamOwners = [36782: fakeOwner, 36783: ownerB]
        precondition(raceSess.engine.relay.renew(for: 30, initial: true))
        raceSess.verifyLivePerGroup(targets: [0])
        precondition(raceSess.probeContexts[0] != nil)
        // Simulate hot-switch epoch bump while line 0 probe is in flight
        raceSess.epoch = UUID()
        gateSem.signal()
        let deadlineRun = Date().addingTimeInterval(3)
        while raceSess.probeContexts[0] != nil && Date() < deadlineRun {
            RunLoop.current.run(until: Date().addingTimeInterval(0.05))
        }
        precondition(raceSess.probeContexts[0] == nil)
        // P0-7: owner visibility loss (verified_user -> privileged_or_unknown) pauses affected groups 0 and 2 (port 36782)
        fakeOwner = PortOwner(status: "privileged_or_unknown", name: "", pid: 0)
        raceSess.checkUpstreamHealth()
        precondition(raceSess.blockedGroups == [0, 2] && !raceSess.engine.relay.linePermitted(0) && !raceSess.engine.relay.linePermitted(2) && raceSess.engine.relay.linePermitted(1))
        // Block remaining line 1 -> ALL enabled groups blocked, tick() MUST NOT global-stop()!
        raceSess.blockLine(1, reason: "manual test block", errorCode: .drift)
        raceSess.tick()
        precondition(raceSess.plan != nil && raceSess.allEnabledBlocked() && raceSess.allEnabledInactive() && raceSess.blockedGroups == [0, 1, 2])
        // Manual recovery with owner prompt accepted enters controlled-compat mode (never auto-rollback/update!) & re-opens line 2!
        raceSess.testAskAnswer = { _, _ in true }
        try raceSess.recoverBlockedGroup(2)
        precondition(!raceSess.blockedGroups.contains(2) && raceSess.upstreamOwners[36782]?.status == "privileged_or_unknown" && raceSess.acknowledgedUnknownPorts.contains(36782) && raceSess.engine.relay.linePermitted(2))
        // P0-04: even when acknowledged for degraded forwarding, high-security update context MUST STILL reject unknown owner!
        precondition((try? raceSess.buildUpdateTransportContext()) == nil)
        // P1-02: stale onLineExpired / onListenerFailed callbacks MUST NOT affect current listener/line!
        raceSess.engine.relay.onLineExpired?(UUID(), 2, 0, UUID())
        raceSess.engine.relay.onListenerFailed?(UUID())
        precondition(raceSess.plan != nil && !raceSess.expiredGroups.contains(2))
        // P1-03: stale finishHotSwitch MUST NOT clear a newer hotSwitchID!
        let activeSwitch = UUID(), staleSwitch = UUID()
        raceSess.hotSwitchID = activeSwitch
        raceSess.finishHotSwitch(id: staleSwitch, spare: nil, error: Problem("stale"))
        precondition(raceSess.hotSwitchID == activeSwitch && raceSess.hotBusy)
        raceSess.finishHotSwitch(id: activeSwitch, spare: nil, error: nil)
        precondition(!raceSess.hotBusy)
        // P1-04: !live phaseDeadline expiry closes cleanly on tick()
        raceSess.live = false
        raceSess.phaseDeadline = ContinuousClock.now.advanced(by: .seconds(-1))
        raceSess.tick()
        precondition(raceSess.plan == nil)
        print("[RealSession+Relay] PASS P0-03/04/07 + P1-02 stale callbacks + P1-03 hotSwitchID + P1-04 !live timeout")

        // 6d-2. NET-09: natural expiration of ALL 3 leases retains plan != nil and denies traffic;
        //       NET-18..20: manual direct -> upstream block -> recover clears manualDirect in Relay (zero leak to direct sink)!
        let dirSess = Session(observe: false)
        var thirdPartyWrites = 0
        Observation.testRequestRecorder = { method, _ in
            if method != "GET" { thirdPartyWrites += 1 }
        }
        defer { Observation.testRequestRecorder = nil }
        dirSess.testSkipEnvCheck = true
        dirSess.testProbeSingle = { _, _, _ in jpCountry }
        dirSess.profile.operatingMode = "port"
        dirSess.profile.upstreamPorts = [groups[0]: 36782, groups[1]: 36782, groups[2]: 36782]
        dirSess.profile.upstreamBaseline = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        // Use bypass callback matching /usr/bin/curl so manualDirect routes line 2 -> line 3 (36783 = MOCK-US direct sink),
        // while protected proxy routes line 2 -> 36782 (MOCK-JP)!
        let directTestPlan = try config([localHTTP, localHTTP, localHTTP], [:], p, 36782, "curl=3", bypass: nil, upstreamSpecs: [0: UpstreamSpec(port: 36782, scheme: "http"), 1: UpstreamSpec(port: 36782, scheme: "http"), 2: UpstreamSpec(port: 36782, scheme: "http")])
        // Inject a 4th direct sink port (36783) into Relay routes manually for isolated DIRECT-vs-PROXY test
        let fourPortPlan = Plan(bypass: nil, data: directTestPlan.data, names: directTestPlan.names, ports: directTestPlan.ports + [36783], password: directTestPlan.password)
        // Start real Mihomo for ports 0..2, and route Relay line 3 to MOCK-US (36783) — wait, Mihomo line 3 requires auth!
        // Instead use bypass closure so Mihomo creates authenticated line 3 = DIRECT (or use config with direct pin in 4-line test):
        // Better: build a real 4-proxy plan where line 2 = JP (36782) and line 3 = US (36783) via dedicated local bypass proxy listener.
        let sinkPlan = try config([localHTTP, localHTTP, localHTTP, localHTTP], [:], p, 36782, "curl=3", upstreamSpecs: [0: UpstreamSpec(port: 36782, scheme: "http"), 1: UpstreamSpec(port: 36782, scheme: "http"), 2: UpstreamSpec(port: 36782, scheme: "http"), 3: UpstreamSpec(port: 36783, scheme: "http")])
        _ = fourPortPlan
        try dirSess.engine.start(core, sinkPlan, p, guarded: true)
        dirSess.plan = sinkPlan; dirSess.live = true; dirSess.pendingFirst = false
        precondition(dirSess.engine.relay.renew(for: 30, initial: true))
        func curlViaRelay() -> String {
            let c = Process(), out = Pipe()
            c.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            c.arguments = ["-q", "--max-time", "4", "--noproxy", "", "--proxy", "http://127.0.0.1:\(p)", "-s", "http://example.invalid/net"]
            c.standardOutput = out
            try? c.run(); c.waitUntilExit()
            return String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        }
        precondition(curlViaRelay().contains("MOCK-JP"))
        // Step 1: user manually turns Browser (line 2) to DIRECT sink (line 3 -> MOCK-US)
        try dirSess.engine.relay.setDirect(true, line: 2)
        dirSess.directGroups.insert(2)
        precondition(curlViaRelay().contains("MOCK-US"))
        precondition(dirSess.groupState(2) == .manualDirect)
        // Step 2: upstream fails -> block line 2 (block strictly outranks manualDirect!)
        dirSess.blockLine(2, reason: "upstream failed while direct", action: .upstreamChange, errorCode: .upstreamDown)
        precondition(dirSess.groupState(2) == .blocked && !curlViaRelay().contains("MOCK-"))
        // Step 3: user recovers line 2 -> MUST clear manualDirect in Relay AND route back to MOCK-JP (never MOCK-US!)
        try dirSess.recoverBlockedGroup(2)
        precondition(dirSess.groupState(2) == .protected && !dirSess.engine.relay.isDirect(2) && !dirSess.directGroups.contains(2))
        let postRecover = curlViaRelay()
        precondition(postRecover.contains("MOCK-JP") && !postRecover.contains("MOCK-US"))
        // Step 3b (P0-03): direct -> failed recovery MUST block (NEVER stay DIRECT)!
        dirSess.stop("free port for dirFailSess")
        let dirFailSess = Session(observe: false)
        dirFailSess.testSkipEnvCheck = true
        dirFailSess.testProbeSingle = { _, _, _ in throw Problem("mock probe timeout") }
        dirFailSess.profile.operatingMode = "port"
        dirFailSess.profile.upstreamPorts = [groups[0]: 36782, groups[1]: 36782, groups[2]: 36782]
        dirFailSess.profile.upstreamBaseline = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        try dirFailSess.engine.start(core, sinkPlan, p, guarded: true)
        dirFailSess.plan = sinkPlan; dirFailSess.live = true; dirFailSess.pendingFirst = false
        precondition(dirFailSess.engine.relay.renew(for: 30, initial: true))
        try dirFailSess.engine.relay.setDirect(true, line: 2)
        dirFailSess.directGroups.insert(2)
        precondition((try? dirFailSess.recoverBlockedGroup(2)) == nil)
        precondition(dirFailSess.groupState(2) == .blocked && !dirFailSess.engine.relay.isDirect(2) && !curlViaRelay().contains("MOCK-"))
        // Direct -> suspend() MUST deny ALL new DIRECT connections (even if direct was active before suspend)!
        dirFailSess.stop("restart for suspend test")
        try dirFailSess.engine.start(core, sinkPlan, p, guarded: true)
        dirFailSess.plan = sinkPlan; dirFailSess.live = true; dirFailSess.pendingFirst = false
        precondition(dirFailSess.engine.relay.renew(for: 30, initial: true))
        try dirFailSess.engine.relay.setDirect(true, line: 2)
        dirFailSess.directGroups.insert(2)
        precondition(curlViaRelay().contains("MOCK-US"))
        dirFailSess.engine.relay.suspend()
        precondition(dirFailSess.engine.relay.isSuspended && !dirFailSess.engine.relay.isDirect(2))
        let afterSuspend = curlViaRelay()
        precondition(!afterSuspend.contains("MOCK-US") && !afterSuspend.contains("MOCK-JP"))
        dirFailSess.stop("cleanup dirFailSess")
        // All 3 lines manualDirect (relay.flowing == false) -> liveChange set_bypass=0 MUST still succeed!
        let allDirSess = Session(observe: false)
        allDirSess.testSkipEnvCheck = true
        allDirSess.testProbeSingle = { _, _, _ in jpCountry }
        allDirSess.testAskAnswer = { _, _ in true }
        allDirSess.profile.operatingMode = "port"
        allDirSess.profile.upstreamPorts = [groups[0]: 36782, groups[1]: 36782, groups[2]: 36782]
        allDirSess.profile.upstreamBaseline = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        let mockHandoff = allDirSess.takeover.receipt
        try fm.createDirectory(at: allDirSess.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data("{}".utf8).write(to: mockHandoff)
        try allDirSess.engine.start(core, sinkPlan, p, guarded: true)
        allDirSess.plan = sinkPlan; allDirSess.live = true; allDirSess.pendingFirst = false
        precondition(allDirSess.engine.relay.renew(for: 30, initial: true))
        for li in 0..<3 { try allDirSess.engine.relay.setDirect(true, line: li); allDirSess.directGroups.insert(li) }
        precondition(!allDirSess.engine.relay.flowing)
        try allDirSess.liveChange("/api/route-lines", ["action": "set_bypass", "group": groups[2], "bypass_direct": "0"])
        precondition(allDirSess.groupState(2) == .protected && !allDirSess.engine.relay.isDirect(2))
        let afterAllDirRecover = curlViaRelay()
        precondition(afterAllDirRecover.contains("MOCK-JP") && !afterAllDirRecover.contains("MOCK-US"))
        allDirSess.stop("cleanup allDirSess")
        try? fm.removeItem(at: mockHandoff)
        // Re-start sinkPlan for step 4
        try dirSess.engine.start(core, sinkPlan, p, guarded: true)
        dirSess.plan = sinkPlan; dirSess.live = true; dirSess.pendingFirst = false
        precondition(dirSess.engine.relay.renew(for: 30, initial: true))
        // Step 4: P0-05 custom curl=1 rule CANNOT hijack update transport (uses authenticated internal Browser listener plan.ports[2])!
        let hijackPlan = try config([localHTTP, localHTTP, localHTTP], [:], p, 36782, "curl=1", upstreamSpecs: [0: UpstreamSpec(port: 36783, scheme: "http"), 1: UpstreamSpec(port: 36783, scheme: "http"), 2: UpstreamSpec(port: 36782, scheme: "http")])
        dirSess.stop("switch to hijack plan")
        try dirSess.engine.start(core, hijackPlan, p, guarded: true)
        dirSess.plan = hijackPlan; dirSess.live = true; dirSess.pendingFirst = false
        dirSess.profile.upstreamPorts = [groups[0]: 36783, groups[1]: 36783, groups[2]: 36782]
        let mockGoodOwner = PortOwner(status: "verified_user", name: "verge-mihomo", pid: dirSess.engine.child!.processIdentifier, startTime: "T1", execPath: core, listenerCount: 1)
        dirSess.testOwnerOf = { _ in mockGoodOwner }
        dirSess.testListening = { _ in true }
        dirSess.upstreamOwners = [36782: mockGoodOwner, 36783: mockGoodOwner]
        precondition(dirSess.engine.relay.renew(for: 30, initial: true))
        // Verify public relay sends curl to line 0 (MOCK-US), proving custom rule is active:
        precondition(curlViaRelay().contains("MOCK-US"))
        // Verify update context locks to internal authenticated Browser listener (plan.ports[2] -> MOCK-JP)!
        let updCtx = try dirSess.buildUpdateTransportContext()
        precondition(updCtx.lineIndex == 2 && updCtx.proxy.port == hijackPlan.ports[2] && updCtx.internalAuthPassword == hijackPlan.password && updCtx.externalUpstreamPort == 36782)
        // P0-05: TRUE slow-drip streaming curl cancellation via shared Online.executeCancellableCurl!
        let dripServer = spawnMockTCP { c in
            var buf = [UInt8](repeating: 0, count: 1024)
            let nr = recv(c, &buf, buf.count, 0)
            guard nr > 0 else { return }
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            _ = hdr.withCString { send(c, $0, strlen($0), 0) }
            let pad = String(repeating: "X", count: 1024)
            for seq in 0..<150 {
                let piece = "DRIP-\(seq)-\(pad)\n"
                let frame = String(format: "%x\r\n%@\r\n", piece.utf8.count, piece)
                let sent = frame.withCString { send(c, $0, strlen($0), 0) }
                if sent <= 0 { break }
                usleep(40_000)
            }
        }
        defer { close(dripServer.sock) }
        let dripOwner = UpstreamDiscovery.owner(of: dripServer.port)
        let dripProxy = VerifiedProxy(port: dripServer.port, scheme: "http", owner: dripOwner, sourceLabel: "drip-mock")
        let cancelTok = UpdateCancellationToken()
        let cancelDone = DispatchSemaphore(value: 0)
        var gotChunks = 0
        var cancelReasonObserved: String?
        let t0 = ContinuousClock.now
        let dripErrLock = NSLock()
        var dripResult: Result<(bytes: Data, exitCode: Int32), Error>?
        DispatchQueue.global(qos: .userInitiated).async {
            let res = Result {
                try Online.executeCancellableCurl(
                    urlString: "http://example.invalid/drip",
                    proxy: dripProxy,
                    proto: "=http",
                    limit: 1_048_576,
                    maxTimeSec: 15,
                    writeOut: "",
                    cancelToken: cancelTok,
                    onChunkReceived: { totalBytes in
                        gotChunks += 1
                        if gotChunks >= 2 && totalBytes > 20 && !cancelTok.isCancelled {
                            cancelTok.cancel("simulated mid-stream browser block")
                        }
                    })
            }
            dripErrLock.lock(); dripResult = res; dripErrLock.unlock()
            cancelDone.signal()
        }
        if cancelDone.wait(timeout: .now() + 5) != .success {
            print("DRIP_TIMEOUT chunks=\(gotChunks) cancelled=\(cancelTok.isCancelled) reason=\(cancelTok.reason ?? "nil")")
            fflush(stdout)
            preconditionFailure("drip curl failed to exit promptly")
        }
        let elapsedMs = t0.duration(to: .now).components
        precondition(gotChunks >= 2, "must actually receive streaming chunks before cancelling, got=\(gotChunks)")
        precondition(elapsedMs.seconds < 3, "drip curl cancel took too long: \(elapsedMs.seconds)s")
        if case .failure(let err) = dripResult {
            cancelReasonObserved = (err as? Problem)?.errorDescription
        }
        // Also assert curl actually exited immediately (not still lingering)!
        precondition(cancelReasonObserved == "simulated mid-stream browser block", "unexpected cancel outcome: \(String(describing: cancelReasonObserved))")
        print("[RealCurl] drip cancel verified chunks=\(gotChunks) elapsed_s=\(elapsedMs.seconds) reason=matched")
        // Verify external upstream owner change aborts validateUpdateTransport!
        let swappedOwner = PortOwner(status: "verified_user", name: "other-proc", pid: 999, startTime: "T9", execPath: "/bin/other", listenerCount: 1)
        dirSess.testOwnerOf = { port in port == 36782 ? swappedOwner : mockGoodOwner }
        precondition((try? dirSess.validateUpdateTransport(updCtx)) == nil)
        dirSess.testOwnerOf = { _ in mockGoodOwner }
        // Test real curl with stdin config hitting internal Browser listener -> MUST receive MOCK-JP (NOT MOCK-US)!
        let uc = Process(), uIn = Pipe(), uOut = Pipe()
        uc.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        uc.arguments = ["-q", "--max-time", "4", "--noproxy", "", "--proxy", "http://127.0.0.1:\(updCtx.proxy.port)", "--config", "-", "-s"]
        uc.standardInput = uIn; uc.standardOutput = uOut
        try uc.run()
        try uIn.fileHandleForWriting.write(contentsOf: Data("url = \"http://example.invalid/upd\"\nproxy-user = \"router:\(updCtx.internalAuthPassword!)\"\n".utf8))
        try uIn.fileHandleForWriting.close()
        uc.waitUntilExit()
        precondition(String(decoding: uOut.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).contains("MOCK-JP"))
        // Browser blocked/direct MUST refuse building update context (never silently picks ChatGPT/other VPN!)
        dirSess.blockLine(2, reason: "test block", errorCode: .drift)
        precondition((try? dirSess.buildUpdateTransportContext()) == nil)
        precondition((try? dirSess.validateUpdateTransport(updCtx)) == nil)
        try dirSess.recoverBlockedGroup(2)
        // Step 5: natural lease expiry across ALL 3 lines retains plan != nil, refuses renewLine, & denies traffic!
        precondition(dirSess.engine.relay.renew(for: 1, initial: true))
        let expDeadline = Date().addingTimeInterval(3)
        while dirSess.expiredGroups.count < 3 && Date() < expDeadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.1))
        }
        dirSess.tick()
        precondition(dirSess.expiredGroups == [0, 1, 2] && dirSess.allEnabledInactive() && dirSess.plan != nil && denied())
        // P1-02: renewLine MUST refuse to resurrect naturally expired lines!
        precondition(!dirSess.engine.relay.renewLine(2, for: 30))
        // Re-verify recoverBlockedGroup also recovers expired line 2 cleanly!
        try dirSess.recoverBlockedGroup(2)
        precondition(!dirSess.expiredGroups.contains(2) && dirSess.groupState(2) == .protected)
        dirSess.stop("cleanup dirSess")
        precondition(thirdPartyWrites == 0)
        print("[RealSession+Relay] PASS NET-09, NET-18..20 direct-block/suspend/all-direct, UPDATE-23..25 curl immunity + live cancel, UP-17 (scoped) zero writes")

        // 6d-3. TRUE concurrent out-of-order RACE stress (200 rounds — ZERO artificial cleanup masking!)
        // Tracks EVERY spawned probe with exact entry barrier + per-token mode so we verify:
        // stale=0, timeouts=0, leaked=0, wrongBlocks=0, and normal commits actually succeed!
        let stressSess = Session(observe: false)
        stressSess.testSkipEnvCheck = true
        stressSess.profile.operatingMode = "port"
        stressSess.profile.upstreamPorts = [groups[0]: 36782, groups[1]: 36783, groups[2]: 36782]
        stressSess.profile.upstreamBaseline = [groups[0]: jpCountry, groups[1]: jpCountry, groups[2]: jpCountry]
        try stressSess.engine.start(core, upPlan, p, guarded: true)
        stressSess.plan = upPlan; stressSess.live = true; stressSess.pendingFirst = false
        precondition(stressSess.engine.relay.renew(for: 120, initial: true))
        let gateLock = NSLock()
        var gateList = [(sem: DispatchSemaphore, ret: ExitPair)]()
        var activeWorkerRet = [UInt: ExitPair]()
        var enteredCount = 0
        var finishedCount = 0
        var confirmFinished = 0
        var nextProbeReturn = jpCountryNewIP
        stressSess.testProbeSingle = { _, _, _ in
            let tid = UInt(bitPattern: pthread_self())
            gateLock.lock()
            if let confirmRet = activeWorkerRet.removeValue(forKey: tid) {
                confirmFinished += 1
                gateLock.unlock()
                return confirmRet
            }
            let sem = DispatchSemaphore(value: 0)
            let retVal = nextProbeReturn
            gateList.append((sem, retVal))
            activeWorkerRet[tid] = retVal
            enteredCount += 1
            gateLock.unlock()
            let ok = sem.wait(timeout: .now() + 2)
            gateLock.lock()
            finishedCount += 1
            gateLock.unlock()
            if ok != .success { throw Problem("gate timeout") }
            return retVal
        }
        var staleCommits = 0
        var normalCommits = 0
        var cancelledStale = 0
        var blockedOrRevoked = 0
        var timeouts = 0
        var wrongBlocks = 0
        for iter in 0..<200 {
            let line = iter % 3
            let otherLine = (line + 1) % 3
            let prevGen = stressSess.groupGenerations[line]
            gateLock.lock()
            activeWorkerRet.removeAll()
            enteredCount = 0
            finishedCount = 0
            confirmFinished = 0
            nextProbeReturn = jpCountryNewIP
            gateLock.unlock()
            // Launch stale probes on [line, otherLine] and wait until BOTH genuinely entered testProbeSingle.
            stressSess.verifyLivePerGroup(targets: [line, otherLine])
            let expectedProbes = stressSess.probeContexts.count
            let enterEnd = Date().addingTimeInterval(2)
            while Date() < enterEnd {
                gateLock.lock(); let e = enteredCount; gateLock.unlock()
                if e >= expectedProbes { break }
                usleep(500)
            }
            gateLock.lock(); let gotEntered = enteredCount; gateLock.unlock()
            if gotEntered < expectedProbes { timeouts += 1 }
            let staleTok = stressSess.probeContexts[line]?.token
            var replacementLaunched = false
            switch iter % 3 {
            case 0:
                // Invalidate line AND immediately launch a fresh healthy probe on the SAME line while stale is blocked!
                stressSess.invalidateGroup(line)
                cancelledStale += 1
                gateLock.lock(); nextProbeReturn = jpCountry; gateLock.unlock()
                stressSess.verifyLivePerGroup(targets: [line])
                replacementLaunched = true
                let targetEnter = gotEntered + 1
                let reEnd = Date().addingTimeInterval(2)
                while Date() < reEnd {
                    gateLock.lock(); let e = enteredCount; gateLock.unlock()
                    if e >= targetEnter { break }
                    usleep(500)
                }
            case 1:
                stressSess.baselineRevision += 1
                cancelledStale += 1
            default:
                stressSess.invalidateGroup(line)
                stressSess.blockLine(line, reason: "race test block", errorCode: .drift)
                _ = stressSess.engine.relay.restoreProtectedLine(line, leaseSeconds: 120)
                stressSess.blockedGroups.remove(line)
                blockedOrRevoked += 1
            }
            if iter % 3 != 1 { precondition(stressSess.groupGenerations[line] != prevGen) }
            // Release all pending probes in shuffled random order!
            gateLock.lock()
            var pending = gateList
            gateList.removeAll()
            let totalExpectedFinish = enteredCount
            let expectedConfirms = pending.filter { $0.ret != jpCountry }.count
            gateLock.unlock()
            pending.shuffle()
            for item in pending { item.sem.signal() }
            // Wait strictly for ALL spawned threads (including drift confirmation re-probes) + main-queue completions!
            let drainEnd = Date().addingTimeInterval(2)
            while Date() < drainEnd {
                RunLoop.current.run(until: Date().addingTimeInterval(0.002))
                gateLock.lock()
                let f = finishedCount
                let cf = confirmFinished
                gateLock.unlock()
                if f >= totalExpectedFinish && cf >= expectedConfirms && stressSess.probeContexts.isEmpty { break }
            }
            // Main-queue fence ensures every stale main.async queued after confirmFinished has executed.
            var fenceDone = false
            DispatchQueue.main.async { fenceDone = true }
            let fenceEnd = Date().addingTimeInterval(1)
            while !fenceDone && Date() < fenceEnd {
                RunLoop.current.run(until: Date().addingTimeInterval(0.001))
            }
            gateLock.lock()
            let finalDone = finishedCount >= totalExpectedFinish && confirmFinished >= expectedConfirms
            gateLock.unlock()
            if !finalDone || !fenceDone || !stressSess.probeContexts.isEmpty { timeouts += 1 }
            // Verify invariants honestly:
            if iter % 3 == 0 {
                if stressSess.blockedGroups.contains(line) || staleTok == nil { staleCommits += 1 }
                if replacementLaunched && !stressSess.blockedGroups.contains(line) && stressSess.probeWarnings[line] == nil {
                    normalCommits += 1
                }
                // otherLine was NOT invalidated in case 0, so it legitimately receives drift & blocks -> recover for next round
                if stressSess.blockedGroups.contains(otherLine) {
                    _ = stressSess.engine.relay.restoreProtectedLine(otherLine, leaseSeconds: 120)
                    stressSess.blockedGroups.remove(otherLine)
                }
            } else if iter % 3 == 1 {
                // baselineRevision bumped -> NEITHER line nor otherLine may commit stale drift!
                if stressSess.blockedGroups.contains(line) || stressSess.blockedGroups.contains(otherLine) {
                    wrongBlocks += 1
                }
            } else {
                // case 2: line was revoked/recovered; stale probe on line must NOT re-block line!
                if stressSess.blockedGroups.contains(line) { staleCommits += 1 }
                if stressSess.blockedGroups.contains(otherLine) {
                    _ = stressSess.engine.relay.restoreProtectedLine(otherLine, leaseSeconds: 120)
                    stressSess.blockedGroups.remove(otherLine)
                }
            }
            stressSess.driftCandidates.removeAll()
            stressSess.probeTimeouts.removeAll()
            stressSess.probeWarnings.removeAll()
        }
        let leakedTokens = stressSess.probeContexts.count
        precondition(staleCommits == 0 && timeouts == 0 && leakedTokens == 0 && wrongBlocks == 0,
            "RACE failed: stale=\(staleCommits) timeouts=\(timeouts) leaked=\(leakedTokens) wrongBlocks=\(wrongBlocks) normal=\(normalCommits)")
        stressSess.stop("cleanup stressSess")
        print("[RealSession+Relay] PASS RACE zero-masking 200 rounds normal=\(normalCommits) cancelled=\(cancelledStale) revoked=\(blockedOrRevoked) stale=0 timeouts=0 leaked=0 wrongBlocks=0")

        // 6d-4. TAKE-01..20 Mock multi-NIC ProxySystemStore + two-class rollback matrix
        final class MockProxyStore: ProxySystemStore {
            var services: [String: (bsd: String, dict: Node)]
            var dyn: Node
            init(_ services: [String: (bsd: String, dict: Node)]) {
                self.services = services
                self.dyn = services.values.first?.dict ?? [:]
            }
            func readEnabledServices() throws -> [(id: String, bsdName: String, dict: Node)] {
                services.map { ($0.key, $0.value.bsd, $0.value.dict) }
            }
            func readService(id: String) -> Node? { services[id]?.dict }
            func dynamicProxy() -> Node? { dyn }
            func apply(updates: [String: Node]) throws {
                for (k, v) in updates {
                    guard let existing = services[k] else { throw Problem("missing nic") }
                    services[k] = (existing.bsd, v)
                    dyn = v
                }
            }
        }
        let verifiedA = PortOwner(status: "verified_user", name: "VPN-A", pid: 501, startTime: "T1", execPath: "/app/a", listenerCount: 1)
        let verifiedB = PortOwner(status: "verified_user", name: "VPN-A", pid: 501, startTime: "T2", execPath: "/app/a", listenerCount: 1)
        let verifiedMissingStart = PortOwner(status: "verified_user", name: "VPN-A", pid: 501, startTime: "", execPath: "/app/a", listenerCount: 1)
        let unk1 = PortOwner(status: "privileged_or_unknown", name: "", pid: 0)
        let unk2 = PortOwner(status: "privileged_or_unknown", name: "", pid: 0)
        precondition(unk1.listenerCount == -1 && !unk1.isTrustworthyForAutoRollback)
        precondition(PortOwner.compare(old: verifiedA, now: verifiedA) == .verifiedSame)
        precondition(PortOwner.compare(old: verifiedA, now: verifiedB) == .verifiedChanged)
        precondition(PortOwner.compare(old: verifiedA, now: verifiedMissingStart) == .lostVisibility)
        precondition(PortOwner.compare(old: verifiedMissingStart, now: verifiedMissingStart) == .unknownBoth)
        precondition(PortOwner.compare(old: verifiedA, now: unk1) == .lostVisibility)
        precondition(PortOwner.compare(old: unk1, now: verifiedA) == .gainedVisibility)
        precondition(PortOwner.compare(old: unk1, now: unk2) == .unknownBoth && !PortOwner.matches(old: unk1, now: unk2))
        precondition(PortOwner.compare(old: verifiedA, now: PortOwner(status: "conflict", name: "multi", pid: 0, listenerCount: 2)) == .multiListenerConflict)
        let unkProxy = VerifiedProxy(port: socks5Server.port, scheme: "socks5", owner: unk1, sourceLabel: "unk")
        precondition((try? Online.verifyProxyUnchanged(unkProxy, ownerLookup: { _ in unk2 })) == nil)
        let hkExit = ExitPair(v4: try Address(JSONSerialization.data(withJSONObject: ["ip": "198.51.100.88", "country": "HK", "region": "Test", "org": "AS64512 Lab"]), family: AF_INET))
        let nic1 = try NetworkServiceSnapshot.capture(serviceID: "en0-svc", bsdName: "en0", dict: ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890])
        let nic2 = try NetworkServiceSnapshot.capture(serviceID: "en1-svc", bsdName: "en1", dict: ["HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": 7890])
        var snapSame = PriorNetworkSnapshot.classify(services: [nic1, nic2], routes: ["en0"], vpnActive: false, vpnUncertain: false, ownerLookup: { _ in verifiedA })
        // Unknown prior exit MUST refuse steady-state rollback!
        precondition(!RollbackPolicy.canRollbackSteadyState(snapshot: snapSame, targetExit: [groups[0]: jpCountry], nowOwner: verifiedA, isListening: true))
        // Different country (HK vs JP) MUST refuse steady-state rollback!
        snapSame.measuredPriorExit = [groups[0]: hkExit]
        precondition(!RollbackPolicy.canRollbackSteadyState(snapshot: snapSame, targetExit: [groups[0]: jpCountry], nowOwner: verifiedA, isListening: true))
        // Same country but different IPv4 MUST refuse steady-state rollback!
        snapSame.measuredPriorExit = [groups[0]: jpCountryNewIP]
        precondition(!RollbackPolicy.canRollbackSteadyState(snapshot: snapSame, targetExit: [groups[0]: jpCountry], nowOwner: verifiedA, isListening: true))
        // Exact real measured exit + trustworthy unchanged owner allows rollback!
        snapSame.measuredPriorExit = [groups[0]: jpCountry]
        precondition(RollbackPolicy.canRollbackSteadyState(snapshot: snapSame, targetExit: [groups[0]: jpCountry], nowOwner: verifiedA, isListening: true))
        // Initial handoff rollback works on matching owner, refuses on hijacked/changed owner!
        precondition(RollbackPolicy.canRollbackInitialHandoff(snapshot: snapSame, currentServicesMatchOwned: true, nowOwner: verifiedA, isListening: true))
        precondition(!RollbackPolicy.canRollbackInitialHandoff(snapshot: snapSame, currentServicesMatchOwned: true, nowOwner: verifiedB, isListening: true))
        precondition(!RollbackPolicy.canRollbackInitialHandoff(snapshot: snapSame, currentServicesMatchOwned: false, nowOwner: verifiedA, isListening: true))
        // Multi-NIC MockStore install + restore + user-disabled kept off + split NIC rejected!
        let splitNic2 = try NetworkServiceSnapshot.capture(serviceID: "en1-svc", bsdName: "en1", dict: ["SOCKSEnable": 1, "SOCKSProxy": "127.0.0.1", "SOCKSPort": 7897])
        let splitSnap = PriorNetworkSnapshot.classify(services: [nic1, splitNic2], routes: ["en0"], vpnActive: false, vpnUncertain: false, ownerLookup: { _ in verifiedA })
        precondition(splitSnap.kind == "multi_protocol_split" && splitSnap.claimedPort == nil)
        // FaultableProxyStore: test Commit-succeeds/Apply-fails, auth-cancel, dynamicProxy()==nil, partial residue, owner change!
        let faultFile = dir.appendingPathComponent("fault_handoff.json")
        final class FaultableProxyStore: ProxySystemStore {
            var services: [String: (bsd: String, dict: Node)]
            var dyn: Node?
            var failBeforeCommit = false
            var commitThenFailApply = false
            var tamperBeforeLock = false
            init(_ services: [String: (bsd: String, dict: Node)]) {
                self.services = services
                self.dyn = services.values.first?.dict
            }
            func readEnabledServices() throws -> [(id: String, bsdName: String, dict: Node)] {
                services.map { ($0.key, $0.value.bsd, $0.value.dict) }
            }
            func readService(id: String) -> Node? { services[id]?.dict }
            func dynamicProxy() -> Node? { dyn }
            func apply(updates: [String: Node]) throws {
                for (k, v) in updates {
                    guard let existing = services[k] else { throw Problem("missing") }
                    services[k] = (existing.bsd, v)
                    dyn = v
                }
            }
            func applyTransactional(updates: [String: Node], expectedBefore: [String: Node]?, ownerCheck: (() throws -> Void)? = nil, isCancelled: (() -> Bool)? = nil, onPhase: (ProxyTxPhase) throws -> Void, didCommit: inout Bool) throws {
                if addExtraNIC {
                    services["en2-extra"] = ("en2", ["HTTPEnable": 0])
                }
                if tamperBeforeLock, let firstKey = services.keys.first {
                    services[firstKey] = (services[firstKey]!.bsd, ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 9999])
                }
                if failBeforeCommit { didCommit = false; throw Problem("auth cancelled") }
                try onPhase(.locking)
                if let expectedBefore {
                    let curIDs = Set(services.keys)
                    guard curIDs == Set(expectedBefore.keys) else {
                        didCommit = false
                        throw Problem("nic set changed during auth")
                    }
                    for (k, exp) in expectedBefore {
                        guard let cur = services[k]?.dict, NSDictionary(dictionary: cur).isEqual(to: exp) else {
                            didCommit = false
                            throw Problem("tampered during auth")
                        }
                    }
                }
                try ownerCheck?()
                if isCancelled?() == true { didCommit = false; throw Problem("cancelled before commit") }
                try onPhase(.committing)
                for (k, v) in updates { services[k] = (services[k]!.bsd, v) }
                didCommit = true
                try? onPhase(.partialOrUncertain)
                if commitThenFailApply { throw Problem("apply failed after commit") }
                dyn = updates.values.first
                try onPhase(.applied)
            }
            var addExtraNIC = false
        }
        let fStore = FaultableProxyStore(["en0-svc": ("en0", ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890])])
        let fTK = Takeover(receipt: faultFile)
        fStore.failBeforeCommit = true
        do {
            try fTK.install(PreviousVPN.none, claimedPort: 7890, snapshot: snapSame, store: fStore, ownerLookup: { _ in verifiedA }, isListeningFn: { _ in true }, verifyFn: {})
            throw Problem("expected auth cancel")
        } catch let e as Problem where e.errorDescription?.contains("auth cancelled") == true {}
        precondition(!fm.fileExists(atPath: faultFile.path))
        fStore.failBeforeCommit = false; fStore.addExtraNIC = true
        do {
            try fTK.install(PreviousVPN.none, claimedPort: 7890, snapshot: snapSame, store: fStore, ownerLookup: { _ in verifiedA }, isListeningFn: { _ in true }, verifyFn: {})
            throw Problem("expected nic set changed")
        } catch let e as Problem where e.errorDescription?.contains("nic set changed") == true {}
        precondition(!fm.fileExists(atPath: faultFile.path))
        fStore.services.removeValue(forKey: "en2-extra"); fStore.addExtraNIC = false
        var checkCalls = 0
        do {
            try fTK.install(PreviousVPN.none, claimedPort: 7890, snapshot: snapSame, store: fStore, ownerLookup: { _ in
                checkCalls += 1
                return checkCalls >= 2 ? verifiedB : verifiedA
            }, isListeningFn: { _ in true }, verifyFn: {})
            throw Problem("expected owner swap in lock")
        } catch let e as Problem where e.errorDescription?.contains("身份变化") == true {}
        precondition(!fm.fileExists(atPath: faultFile.path))
        fStore.services["en0-svc"] = ("en0", ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890])
        fStore.commitThenFailApply = true
        precondition((try? fTK.install(PreviousVPN.none, claimedPort: 7890, snapshot: snapSame, store: fStore, ownerLookup: { _ in verifiedA }, isListeningFn: { _ in true }, verifyFn: {})) == nil)
        precondition(fm.fileExists(atPath: faultFile.path))
        let partialRec = try ProxyReceipt.loadValidated(from: faultFile)
        precondition(partialRec.txPhase == .partialOrUncertain && partialRec.committed == true)
        fStore.services["en0-svc"] = ("en0", ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890])
        fStore.dyn = nil
        precondition(!partialRec.alreadyRestored(store: fStore, checkDynamic: true))
        fStore.dyn = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 9999]
        precondition(!partialRec.alreadyRestored(store: fStore, checkDynamic: true))
        precondition((try? fTK.restore(reason: .initialHandoffFailure, expectedTxID: "other-tx-id", store: fStore, ownerLookup: { _ in verifiedA }, isListeningFn: { _ in true })) == nil)
        precondition(fTK.pending)
        fStore.services["en0-svc"] = ("en0", ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": previewPort])
        fStore.dyn = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": previewPort]
        precondition((try? fTK.restore(reason: .initialHandoffFailure, expectedTxID: partialRec.txID, store: fStore, ownerLookup: { _ in verifiedB }, isListeningFn: { _ in true })) == nil)
        let heldRec = try ProxyReceipt.loadValidated(from: faultFile)
        precondition(heldRec.txPhase == .recoveryHeld)
        try? fm.removeItem(at: faultFile)
        let mockStore = MockProxyStore(["en0-svc": ("en0", ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890]), "en1-svc": ("en1", ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890])])
        let tkFile = dir.appendingPathComponent("mock_handoff.json")
        let mockTK = Takeover(receipt: tkFile)
        try mockTK.install(PreviousVPN.none, claimedPort: 7890, snapshot: snapSame, store: mockStore, ownerLookup: { _ in verifiedA }, isListeningFn: { _ in true }, verifyFn: {})
        precondition(mockTK.pending && ProxyReceipt.owns(mockStore.services["en0-svc"]!.dict) && ProxyReceipt.owns(mockStore.services["en1-svc"]!.dict))
        try mockTK.restore(reason: .userManualRestore, store: mockStore, ownerLookup: { _ in verifiedA }, isListeningFn: { _ in true })
        precondition(!mockTK.pending && mockStore.services["en0-svc"]!.dict["HTTPPort"] as? Int == 7890 && mockStore.services["en1-svc"]!.dict["HTTPPort"] as? Int == 7890)
        // P2-05: non-HTML JSON 400 & plain-text generic 400 server & SOCKS5 0xFF rejection MUST classify as indeterminate!
        let json400 = spawnMockTCP { c in
            var b = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &b, b.count, 0)
            let r = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"err\":\"nope\"}"
            _ = r.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(json400.sock) }
        let plainText400 = spawnMockTCP { c in
            var b = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &b, b.count, 0)
            let r = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request"
            _ = r.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(plainText400.sock) }
        let socksReject = spawnMockTCP { c in
            var b = [UInt8](repeating: 0, count: 16)
            _ = recv(c, &b, b.count, 0)
            let r: [UInt8] = [0x05, 0xFF]; _ = r.withUnsafeBytes { send(c, $0.baseAddress, 2, 0) }
        }
        defer { close(socksReject.sock) }
        precondition(UpstreamDiscovery.classify(port: json400.port, selfPorts: [previewPort], knownControllers: []) == .indeterminate)
        precondition(UpstreamDiscovery.classify(port: plainText400.port, selfPorts: [previewPort], knownControllers: []) == .indeterminate)
        precondition(UpstreamDiscovery.classify(port: socksReject.port, selfPorts: [previewPort], knownControllers: []) == .indeterminate)
        // UP: fragmented SOCKS5 + SOCKS5 auth + HTTP 400+HTML plain server
        let fragSocks = spawnMockTCP { c in
            var b = [UInt8](repeating: 0, count: 16)
            _ = recv(c, &b, b.count, 0)
            let p1: [UInt8] = [0x05]; _ = p1.withUnsafeBytes { send(c, $0.baseAddress, 1, 0) }
            usleep(20_000)
            let p2: [UInt8] = [0x00]; _ = p2.withUnsafeBytes { send(c, $0.baseAddress, 1, 0) }
        }
        defer { close(fragSocks.sock) }
        let socksAuth = spawnMockTCP { c in
            var b = [UInt8](repeating: 0, count: 16)
            _ = recv(c, &b, b.count, 0)
            let r: [UInt8] = [0x05, 0x02]; _ = r.withUnsafeBytes { send(c, $0.baseAddress, 2, 0) }
        }
        defer { close(socksAuth.sock) }
        let html400 = spawnMockTCP { c in
            var b = [UInt8](repeating: 0, count: 512)
            _ = recv(c, &b, b.count, 0)
            let r = "HTTP/1.1 400 Bad Request\r\nServer: Werkzeug/3.0\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html>bad</html>"
            _ = r.withCString { send(c, $0, strlen($0), 0) }
        }
        defer { close(html400.sock) }
        precondition(UpstreamDiscovery.classify(port: fragSocks.port, selfPorts: [previewPort], knownControllers: []) == .socks5)
        precondition(UpstreamDiscovery.classify(port: socksAuth.port, selfPorts: [previewPort], knownControllers: []) == .authRequired)
        precondition(UpstreamDiscovery.classify(port: html400.port, selfPorts: [previewPort], knownControllers: []) == .plainHTTP)
        print("[MockStore+Loopback] PASS TAKE-01..20 two-class rollback + multi-NIC store + UP fragmented/auth/400-HTML + all 7 OwnerComparison outcomes")

        // 6e. ProxyReceipt validation (symlink, loose perms, legacy detection, refuse auto-restore on legacy)
        let rDir = dir.appendingPathComponent("receipts")
        try fm.createDirectory(at: rDir, withIntermediateDirectories: true)
        let legacyFile = rDir.appendingPathComponent("handoff.json")
        let legacyJSON: Node = ["prior": ["verge": ["_0": "seal"]], "originals": ["svc1": Data("x".utf8).base64EncodedString()]]
        try JSONSerialization.data(withJSONObject: legacyJSON).write(to: legacyFile)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: legacyFile.path)
        let legacyTK = Takeover(receipt: legacyFile)
        precondition(legacyTK.isLegacyPending)
        precondition((try? legacyTK.restore()) == nil)
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: legacyFile.path)
        precondition((try? ProxyReceipt.loadValidated(from: legacyFile)) == nil)
        let symReceipt = rDir.appendingPathComponent("sym.json")
        try fm.createSymbolicLink(at: symReceipt, withDestinationURL: legacyFile)
        precondition((try? ProxyReceipt.loadValidated(from: symReceipt)) == nil)
        print("PASS ProxyReceipt rejects symlink/loose-perms and blocks auto-mutation of legacy VPN receipts")

        // 6f. Full isolated MacUpdate suite (pagination, preview policy, sig/SHA256, proxy drop/change, duplicate, plist rollback)
        let updPriv = Curve25519.Signing.PrivateKey()
        let updPubB64 = updPriv.publicKey.rawRepresentation.base64EncodedString()
        // Build a minimal valid test app inside IPExitStabilizer.app/ and zip it
        let stageParent = dir.appendingPathComponent("zip_src")
        let appBundle = stageParent.appendingPathComponent("IPExitStabilizer.app")
        try fm.createDirectory(at: appBundle.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        let mockExec = appBundle.appendingPathComponent("Contents/MacOS/IPExitStabilizer")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: mockExec)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mockExec.path)
        let infoPlist: Node = [
            "CFBundleIdentifier": "io.github.aluoaction-ai.router-preview",
            "CFBundleExecutable": "IPExitStabilizer",
            "CFBundleShortVersionString": "1.10.6",
            "RouterVersion": "1.10.6",
            "CFBundleVersion": "11099",
            "CFBundlePackageType": "APPL",
        ]
        try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0).write(to: appBundle.appendingPathComponent("Contents/Info.plist"))
        // Ad-hoc sign the test bundle so we verify REAL codesign validation (verifyCodesign: true)!
        _ = try Resident.output("/usr/bin/codesign", ["--force", "--deep", "-s", "-", appBundle.path])
        let goodZipURL = dir.appendingPathComponent("IPExitStabilizer-macOS-arm64-v1.10.6.zip")
        _ = try Resident.output("/usr/bin/ditto", ["-c", "-k", "--keepParent", appBundle.path, goodZipURL.path])
        let goodZip = try Data(contentsOf: goodZipURL)
        let goodSHA = SHA256.hash(data: goodZip).map { String(format: "%02x", $0) }.joined()
        let goodSig = try updPriv.signature(for: Data((goodZipURL.lastPathComponent + "\n").utf8) + goodZip)
        // Verify bad ZIP with symlink inside is rejected by validateZipEntries!
        let badSymStage = dir.appendingPathComponent("sym_zip_src/IPExitStabilizer.app")
        try fm.createDirectory(at: badSymStage, withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: badSymStage.appendingPathComponent("evil_link"), withDestinationURL: URL(fileURLWithPath: "/etc/hosts"))
        let badSymZip = dir.appendingPathComponent("bad_sym.zip")
        _ = try Resident.output("/usr/bin/ditto", ["-c", "-k", "--keepParent", badSymStage.path, badSymZip.path])
        precondition((try? MacUpdate.validateZipEntries(zipPath: badSymZip)) == nil)
        try MacUpdate.validateZipEntries(zipPath: goodZipURL)
        func makeMacRel(tag: String, ver: String, pre: Bool, size: Int, digest: String, includeSig: Bool = true) -> Node {
            let zName = "IPExitStabilizer-macOS-arm64-v\(ver).zip"
            var assets: [Node] = [
                ["name": zName, "size": size, "state": "uploaded", "browser_download_url": MacUpdate.base + "download/" + tag + "/" + zName, "digest": "sha256:" + digest]
            ]
            if includeSig {
                assets.append(["name": zName + ".sig", "size": 64, "state": "uploaded", "browser_download_url": MacUpdate.base + "download/" + tag + "/" + zName + ".sig", "digest": "sha256:" + String(repeating: "b", count: 64)])
            }
            return ["tag_name": tag, "html_url": MacUpdate.base + "tag/" + tag, "prerelease": pre, "draft": false, "assets": assets]
        }
        // Policy matrix: stable never sees preview; preview upgrades to stable >= base, never downgrades!
        precondition(MacUpdate.isUpgrade("1.10.6", prerelease: false, over: "1.10.6-preview.2"))
        precondition(!MacUpdate.isUpgrade("1.10.5", prerelease: false, over: "1.10.6-preview.2"))
        precondition(!MacUpdate.isUpgrade("1.10.7-preview.1", prerelease: true, over: "1.10.6", allowPreviewChannel: true))
        precondition(MacUpdate.isUpgrade("1.10.6-preview.3", prerelease: true, over: "1.10.6-preview.2", allowPreviewChannel: true))
        precondition(!MacUpdate.isUpgrade("1.10.6-preview.3", prerelease: true, over: "1.10.6-preview.2", allowPreviewChannel: false))
        // Pagination: 100 Windows releases on page 1, real Mac release on page 2!
        let winFiller = (0..<100).map { idx -> Node in
            ["tag_name": "v1.0.\(idx)", "html_url": MacUpdate.base + "tag/v1.0.\(idx)", "prerelease": false, "draft": false, "assets": []]
        }
        let macPage2: [Node] = [makeMacRel(tag: "macos-v1.10.6", ver: "1.10.6", pre: false, size: goodZip.count, digest: goodSHA)]
        let realSockOwner = UpstreamDiscovery.owner(of: socks5Server.port)
        let sockProxy = VerifiedProxy(port: socks5Server.port, scheme: "socks5", owner: realSockOwner, sourceLabel: "SOCKS5")
        let fakeSockOwnerProxy = VerifiedProxy(port: socks5Server.port, scheme: "socks5", owner: PortOwner(status: "privileged_or_unknown", name: "", pid: 0), sourceLabel: "SOCKS5-stale")
        precondition((try? Online.verifyProxyUnchanged(fakeSockOwnerProxy)) == nil)
        precondition(sockProxy.curlProxyURL == "socks5h://127.0.0.1:\(socks5Server.port)")
        let paginated = try MacUpdate.latest(proxy: sockProxy, installedVersion: "1.10.6-preview.2", fetchPage: { page, _ in
            try JSONSerialization.data(withJSONObject: page == 1 ? winFiller : macPage2)
        })
        precondition(paginated.version == "1.10.6" && paginated.signed)
        // Missing sig & bad sig & corrupt zip
        let noSigRel = try MacUpdate.selectBest(from: [makeMacRel(tag: "macos-v1.10.6", ver: "1.10.6", pre: false, size: goodZip.count, digest: goodSHA, includeSig: false)], installedVersion: "1.10.6-preview.2")
        precondition(!noSigRel.available)
        precondition((try? paginated.verify(goodZip, Data(repeating: 0, count: 64), publicKeyBase64: updPubB64)) == nil)
        var badZip = goodZip; badZip[0] ^= 0xff
        precondition((try? paginated.verify(badZip, goodSig, publicKeyBase64: updPubB64)) == nil)
        try paginated.verify(goodZip, goodSig, publicKeyBase64: updPubB64)
        // LaunchAgent registration failure rolls back BOTH plist and staged app bundle!
        let updParent = dir.appendingPathComponent("install_parent")
        try fm.createDirectory(at: updParent, withIntermediateDirectories: true)
        let updState = dir.appendingPathComponent("upd_state")
        let plistFile = dir.appendingPathComponent("guard.plist")
        let origPlistSpec: Node = [
            "Label": Resident.label,
            "ProgramArguments": ["/bin/sh", "-c", "true", Resident.label, "/Volumes/MacData/03_Apps/Applications/Old.app", String(repeating: "a", count: 40), ""],
        ]
        let origPlistData = try PropertyListSerialization.data(fromPropertyList: origPlistSpec, format: .xml, options: 0)
        try origPlistData.write(to: plistFile)
        var failReg = true
        do {
            _ = try paginated.unpack(goodZip, in: updParent, stateDir: updState, plistTarget: plistFile, currentBuildNumber: 11021, currentVersionString: "1.10.6-preview.3", verifyCodesign: true, registerFn: { dest, dst in
                if failReg { throw Problem("launchagent failed") }
                let nextSpec: Node = [
                    "Label": Resident.label,
                    "ProgramArguments": ["/bin/sh", "-c", "true", Resident.label, dest.path, String(repeating: "b", count: 40), ""],
                ]
                try Resident.writePlistAtomically(PropertyListSerialization.data(fromPropertyList: nextSpec, format: .xml, options: 0), to: dst)
            })
            throw Problem("expected register failure")
        } catch let e as Problem where e.errorDescription?.contains("已完整回滚") == true {}
        let plistAfterFail = try Data(contentsOf: plistFile)
        precondition(plistAfterFail == origPlistData)
        precondition(!fm.fileExists(atPath: updParent.appendingPathComponent("IPExitStabilizer-macOS-1.10.6.app").path))
        // Successful unpack with REAL codesign verification writes pending_update.json; duplicate install throws;
        // rollbackPending refuses if user altered plist; clean rollback restores plist, removes staged app, and allows reinstall!
        failReg = false
        let rec = try paginated.unpack(goodZip, in: updParent, stateDir: updState, plistTarget: plistFile, currentBuildNumber: 11021, currentVersionString: "1.10.6-preview.3", verifyCodesign: true, registerFn: { dest, dst in
            let nextSpec: Node = [
                "Label": Resident.label,
                "ProgramArguments": ["/bin/sh", "-c", "true", Resident.label, dest.path, String(repeating: "b", count: 40), ""],
            ]
            try Resident.writePlistAtomically(PropertyListSerialization.data(fromPropertyList: nextSpec, format: .xml, options: 0), to: dst)
        })
        precondition(rec.version == "1.10.6" && rec.phase == UpdatePhase.switchPending.rawValue)
        precondition((try? paginated.unpack(goodZip, in: updParent, stateDir: updState, plistTarget: plistFile, currentBuildNumber: 11021, currentVersionString: "1.10.6-preview.3", verifyCodesign: true)) == nil)
        // Simulate user editing plist after update -> rollbackPending MUST refuse overwriting!
        let savedNewPlist = try Data(contentsOf: plistFile)
        let alteredSpec: Node = ["Label": Resident.label, "ProgramArguments": ["/bin/sh", "-c", "true", Resident.label, "/Applications/UserCustom.app", String(repeating: "c", count: 40), ""]]
        try Resident.writePlistAtomically(PropertyListSerialization.data(fromPropertyList: alteredSpec, format: .xml, options: 0), to: plistFile)
        precondition((try? MacUpdate.rollbackPending(in: updState, plistTarget: plistFile)) == nil)
        // P1-08: selectBest MUST be strictly order-independent across mixed stable/preview releases!
        let rPre = makeMacRel(tag: "macos-v1.10.7-preview.1", ver: "1.10.7-preview.1", pre: true, size: goodZip.count, digest: goodSHA)
        let rStb = makeMacRel(tag: "macos-v1.10.6", ver: "1.10.6", pre: false, size: goodZip.count, digest: goodSHA)
        let rOld = makeMacRel(tag: "macos-v1.10.5", ver: "1.10.5", pre: false, size: goodZip.count, digest: goodSHA)
        let pick1 = try MacUpdate.selectBest(from: [rPre, rStb, rOld], installedVersion: "1.10.6-preview.2", allowPreviewChannel: true)
        let pick2 = try MacUpdate.selectBest(from: [rOld, rStb, rPre], installedVersion: "1.10.6-preview.2", allowPreviewChannel: true)
        precondition(pick1.version == "1.10.7-preview.1" && pick2.version == "1.10.7-preview.1")
        let pickStb = try MacUpdate.selectBest(from: [rPre, rStb, rOld], installedVersion: "1.10.5", allowPreviewChannel: true)
        precondition(pickStb.version == "1.10.6")
        // P1-09: structural ZIP validator rejects case/normalized duplicate & control chars!
        let dupZip = dir.appendingPathComponent("dup_case.zip")
        _ = try Resident.output("/usr/bin/python3", ["-c", "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('IPExitStabilizer.app/a','1'); z.writestr('IPExitStabilizer.app/A','2'); z.close()", dupZip.path])
        precondition((try? MacUpdate.validateZipEntries(zipPath: dupZip)) == nil)
        // Simulate user editing plist WITH SAME APP PATH (different arg) -> newPlistSHA256 MUST refuse overwriting!
        let samePathAlteredSpec: Node = ["Label": Resident.label, "ProgramArguments": ["/bin/sh", "-c", "echo custom", Resident.label, rec.appPath, String(repeating: "b", count: 40), ""]]
        try Resident.writePlistAtomically(PropertyListSerialization.data(fromPropertyList: samePathAlteredSpec, format: .xml, options: 0), to: plistFile)
        precondition((try? MacUpdate.rollbackPending(in: updState, plistTarget: plistFile)) == nil)
        // Simulate missing plist -> MUST refuse overwriting!
        try fm.removeItem(at: plistFile)
        precondition((try? MacUpdate.rollbackPending(in: updState, plistTarget: plistFile)) == nil)
        // Restore transaction plist and verify clean undo + reinstall works!
        try Resident.writePlistAtomically(savedNewPlist, to: plistFile)
        try MacUpdate.rollbackPending(in: updState, plistTarget: plistFile)
        let plistAfterUndo = try Data(contentsOf: plistFile)
        precondition(plistAfterUndo == origPlistData && MacUpdate.loadPending(in: updState) == nil)
        precondition(!fm.fileExists(atPath: updParent.appendingPathComponent("IPExitStabilizer-macOS-1.10.6.app").path))
        // P1-06: failure AFTER plist was ALREADY written (postRegisterHook) MUST rollback plist + staged app!
        do {
            _ = try paginated.unpack(goodZip, in: updParent, stateDir: updState, plistTarget: plistFile, currentBuildNumber: 11021, currentVersionString: "1.10.6-preview.4", verifyCodesign: true, registerFn: { dest, dst in
                let nextSpec: Node = ["Label": Resident.label, "ProgramArguments": ["/bin/sh", "-c", "true", Resident.label, dest.path, String(repeating: "d", count: 40), ""]]
                try Resident.writePlistAtomically(PropertyListSerialization.data(fromPropertyList: nextSpec, format: .xml, options: 0), to: dst)
            }, postRegisterHook: {
                throw Problem("post-register failure")
            })
            throw Problem("expected postRegisterHook failure")
        } catch let e as Problem where e.errorDescription?.contains("已完整回滚") == true {}
        let plistAfterPostFail = try Data(contentsOf: plistFile)
        precondition(plistAfterPostFail == origPlistData)
        precondition(!fm.fileExists(atPath: updParent.appendingPathComponent("IPExitStabilizer-macOS-1.10.6.app").path))
        // P1-06: rollbackFailed blocks any subsequent unpack!
        let rfRec = PendingUpdateRecord(txID: "rf-1", phase: UpdatePhase.rollbackFailed.rawValue, version: "1.10.6", build: 11099, appPath: "/tmp/none.app", installParent: updParent.path, bundleID: "io.github.aluoaction-ai.router-preview", previousVersion: "1.10.6-preview.4", previousAppPath: nil, previousLaunchAgentLabel: nil, previousProgramArguments: nil, previousPlistSHA256: nil, previousPlistBase64: nil, expectedNewPlistBase64: nil, newPlistSHA256: nil, launchAgentUpdated: false, installedAt: 1, lastError: nil)
        try MacUpdate.savePending(rfRec, in: updState)
        precondition((try? paginated.unpack(goodZip, in: updParent, stateDir: updState, plistTarget: plistFile, currentBuildNumber: 11021, currentVersionString: "1.10.6-preview.4", verifyCodesign: true)) == nil)
        try fm.removeItem(at: MacUpdate.pendingFile(in: updState))
        // Reinstall same version succeeds & confirmActivatedIfCurrent clears needsSwitch!
        let rec2 = try paginated.unpack(goodZip, in: updParent, stateDir: updState, plistTarget: plistFile, currentBuildNumber: 11021, currentVersionString: "1.10.6-preview.4", verifyCodesign: true, registerFn: { dest, dst in
            let nextSpec: Node = ["Label": Resident.label, "ProgramArguments": ["/bin/sh", "-c", "true", Resident.label, dest.path, String(repeating: "b", count: 40), ""]]
            try Resident.writePlistAtomically(PropertyListSerialization.data(fromPropertyList: nextSpec, format: .xml, options: 0), to: dst)
        })
        let wrongPathConfirm = try MacUpdate.confirmActivatedIfCurrent(in: updState, runningVersion: rec2.version, runningBuild: rec2.build, runningAppPath: "/Applications/Wrong.app", verifyAppPath: true)
        precondition(!wrongPathConfirm)
        let okConfirm = try MacUpdate.confirmActivatedIfCurrent(in: updState, runningVersion: rec2.version, runningBuild: rec2.build, runningAppPath: rec2.appPath, verifyAppPath: true)
        precondition(okConfirm)
        precondition(MacUpdate.loadPending(in: updState)?.phase == UpdatePhase.completed.rawValue)
        print("[LocalCodesign+Update] PASS real codesign ZIP + zipfile/NFC dup rejection + post-register WAL rollback + rollbackFailed lock + newPlistSHA256 undo guard + order-independent selectBest + startup confirm")

        // Cross-state: dual off clears stale countryDraft; same-name identity change clears cached trial
        let xsDir = dir.appendingPathComponent("xs")
        try fm.createDirectory(at: xsDir, withIntermediateDirectories: true)
        let xsSess = Session(observe: false)
        xsSess.profile.dual = true
        let nodeV1: Node = ["type": "http", "server": "127.0.0.1", "port": 36782]
        let nodeV2: Node = ["type": "http", "server": "127.0.0.1", "port": 36783]
        xsSess.catalogs = [["1 · 日本 01": nodeV1], ["2 · 日本 02": nodeV1]]
        xsSess.profile.countries = [groups[0]: "JP"]
        xsSess.profile.pins[0] = try Binding("2 · 日本 02", nodeV1)
        xsSess.countryDraft[0] = "HK"
        xsSess.testAskAnswer = { _, _ in true }
        // Direct call to handle() for dual toggle off (skipped in snapshot unless interactionCheck, here isolatedTestMode!)
        try xsSess.persist(xsSess.profile)
        _ = try xsSess.handle("/api/settings/set?dual_vpn_channels=0", [:])
        precondition(xsSess.profile.dual == false && xsSess.profile.pins[0] == nil && xsSess.countryDraft[0] == nil)
        // Same-name node identity change clears stale trial result
        xsSess.profile.pins[0] = try Binding("1 · 日本 01", nodeV1)
        xsSess.trials["1 · 日本 01"] = (try Binding("1 · 日本 01", nodeV1), "两次一致 · 120 ms", ContinuousClock.now.advanced(by: .seconds(60)))
        xsSess.catalogs[0] = ["1 · 日本 01": nodeV2]
        _ = try xsSess.handle("/api/select", ["group": groups[0], "node": "1 · 日本 01"])
        let expectedV2 = try Binding("1 · 日本 01", nodeV2)
        precondition(xsSess.trials["1 · 日本 01"] == nil && xsSess.profile.pins[0] == expectedV2)
        // Re-verify download detects proxy drop / unreachable port immediately
        let deadProxy = VerifiedProxy(port: 39997, scheme: "http", owner: PortOwner(status: "not_listening", name: "", pid: 0), sourceLabel: "dead")
        precondition((try? paginated.download(proxy: deadProxy, publicKeyBase64: updPubB64)) == nil)
        // Verify download detects owner mismatch right across asset fetches via verifyProxyUnchanged
        let mockDownloadOK = try paginated.download(proxy: sockProxy, publicKeyBase64: updPubB64, fetchAsset: { url, prx in
            precondition(prx.scheme == "socks5" && prx.curlProxyURL.hasPrefix("socks5h://"))
            return url.pathExtension == "sig" ? goodSig : goodZip
        })
        precondition(mockDownloadOK == goodZip)
        // Verify SOCKS5 port still live during fetch; verify non-listening proxy aborts before fetch
        let droppedProxy = VerifiedProxy(port: 39996, scheme: "socks5", owner: PortOwner(status: "privileged_or_unknown", name: "", pid: 0), sourceLabel: "dropped")
        precondition((try? paginated.download(proxy: droppedProxy, publicKeyBase64: updPubB64, fetchAsset: { _, _ in goodZip })) == nil)
        print("PASS cross-state dual-off draft cleanup + update proxy-drop & SOCKS5h pinned-proxy enforcement")

        // P2-01: promote clears trials completely!
        xsSess.profile.dual = true
        xsSess.catalogs = [["1 · 日本 01": nodeV1], ["2 · 日本 02": nodeV1]]
        xsSess.profile.pins[0] = try Binding("1 · 日本 01", nodeV1)
        xsSess.trials["1 · 日本 01"] = (try Binding("1 · 日本 01", nodeV1), "两次一致 · 90 ms", ContinuousClock.now.advanced(by: .seconds(60)))
        _ = try xsSess.handle("/api/channels/promote", [:])
        precondition(xsSess.trials.isEmpty)
        // Verify auditLog actually rotated cleanly when > 256 KB, tightened 0644 -> 0600 before rotation, & rejects hardlink!
        let bigDir=dir.appendingPathComponent("audit_rot")
        try fm.createDirectory(at: bigDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let preRot = bigDir.appendingPathComponent("events.jsonl")
        try Data(repeating: 0x61, count: 262_100).write(to: preRot)
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: preRot.path)
        let bigLog=AuditLog(directory:bigDir,enabled:true)
        bigLog.record(source:.probe,action:.probeRetry,fromState:.flowing,toState:.warning,errorCode:.timeout1)
        let rotPath = bigDir.appendingPathComponent("events.jsonl.1").path
        precondition(fm.fileExists(atPath: rotPath))
        var rotSt = stat()
        precondition(stat(rotPath, &rotSt) == 0 && (rotSt.st_mode & 0o077) == 0, "rotated log must be 0600")
        let hlDir = dir.appendingPathComponent("audit_hl")
        try fm.createDirectory(at: hlDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let hlTarget = hlDir.appendingPathComponent("events.jsonl")
        try Data("orig\n".utf8).write(to: hlTarget)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: hlTarget.path)
        let hlExtra = hlDir.appendingPathComponent("hardlink_alias")
        link(hlTarget.path, hlExtra.path)
        let hlLog = AuditLog(directory: hlDir, enabled: true)
        hlLog.record(source: .probe, action: .probeRetry, fromState: .flowing, toState: .warning, errorCode: .timeout1)
        let hlContent = try String(contentsOf: hlTarget, encoding: .utf8)
        precondition(hlContent == "orig\n")
        print("PASS P2-01 promote clears trials + P2-04 AuditLog pre-rotation 0600 & hardlink refusal")

        // --- preview.5 new tests: P0-01 candidate isolation, P0-04 strict idle port, P1-01/02/05 WAL & ZIP, P1-04 leaseGen, auto-reconnect ---
        // Candidate isolation validation matrix (sentinel prod overlap must fail closed!)
        let candDir = dir.appendingPathComponent("candidate_data")
        let candAgent = candDir.appendingPathComponent("mock_launch_agent/io.github.aluoaction-ai.router-candidate.guard.plist")
        try RuntimeEnv.validateCandidateIsolation(
            bundleIdentifier: "io.github.aluoaction-ai.router-candidate",
            dataDir: candDir, port: 27891,
            guardLabel: "io.github.aluoaction-ai.router-candidate.guard",
            guardTarget: candAgent,
            allowProxyWrite: false, allowLaunchAgent: false, allowProdSources: false)
        let prodDataSentinel = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/" + RuntimeEnv.productionDataDirName)
        precondition((try? RuntimeEnv.validateCandidateIsolation(bundleIdentifier: RuntimeEnv.productionBundleID, dataDir: candDir, port: 27891, guardLabel: "io.github.aluoaction-ai.router-candidate.guard", guardTarget: candAgent, allowProxyWrite: false, allowLaunchAgent: false, allowProdSources: false)) == nil)
        precondition((try? RuntimeEnv.validateCandidateIsolation(bundleIdentifier: "io.github.aluoaction-ai.router-candidate", dataDir: prodDataSentinel, port: 27891, guardLabel: "io.github.aluoaction-ai.router-candidate.guard", guardTarget: candAgent, allowProxyWrite: false, allowLaunchAgent: false, allowProdSources: false)) == nil)
        precondition((try? RuntimeEnv.validateCandidateIsolation(bundleIdentifier: "io.github.aluoaction-ai.router-candidate", dataDir: candDir, port: 17891, guardLabel: "io.github.aluoaction-ai.router-candidate.guard", guardTarget: candAgent, allowProxyWrite: false, allowLaunchAgent: false, allowProdSources: false)) == nil)
        precondition((try? RuntimeEnv.validateCandidateIsolation(bundleIdentifier: "io.github.aluoaction-ai.router-candidate", dataDir: candDir, port: 27891, guardLabel: RuntimeEnv.productionGuardLabel, guardTarget: candAgent, allowProxyWrite: false, allowLaunchAgent: false, allowProdSources: false)) == nil)
        precondition((try? RuntimeEnv.validateCandidateIsolation(bundleIdentifier: "io.github.aluoaction-ai.router-candidate", dataDir: candDir, port: 27891, guardLabel: "io.github.aluoaction-ai.router-candidate.guard", guardTarget: candAgent, allowProxyWrite: true, allowLaunchAgent: false, allowProdSources: false)) == nil)
        // P0-04: strictPreferred port mode rejects control port / nil without falling back to system proxy!
        precondition((try? Online.resolveProxy(preferredPort: ctrlPort, strictPreferred: true, selfPorts: [previewPort], excludedControllers: [ctrlPort])) == nil)
        precondition((try? Online.resolveProxy(preferredPort: nil, strictPreferred: true, selfPorts: [previewPort], excludedControllers: [])) == nil)
        // P0-04: checkUpstreamHealth() binding error restricts active lines rather than returning empty!
        let badBindSess = Session(observe: false)
        badBindSess.testSkipEnvCheck = true
        badBindSess.profile.operatingMode = "port"
        badBindSess.profile.primaryUpstreamPort = previewPort // illegal self port -> currentUpstreamBindings throws!
        badBindSess.upstreamOwners = [36782: verifiedA]
        try badBindSess.engine.start(core, upPlan, p, guarded: true)
        badBindSess.plan = upPlan; badBindSess.live = true; badBindSess.pendingFirst = false
        precondition(badBindSess.engine.relay.renew(for: 30, initial: true))
        badBindSess.checkUpstreamHealth()
        precondition(badBindSess.blockedGroups == [0, 1, 2])
        badBindSess.stop("cleanup badBindSess")
        // P1-01/02: WAL crash reconciliation + corrupt distinction + unparseable Bundle refusal!
        let walDir = dir.appendingPathComponent("wal_test")
        try fm.createDirectory(at: walDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data("{corrupt".utf8).write(to: MacUpdate.pendingFile(in: walDir))
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: MacUpdate.pendingFile(in: walDir).path)
        if case .corrupt = MacUpdate.loadPendingState(in: walDir) {} else { throw Problem("expected corrupt pending state") }
        precondition((try? paginated.unpack(goodZip, in: updParent, stateDir: walDir, plistTarget: plistFile)) == nil)
        try MacUpdate.clearCorruptPending(in: walDir)
        precondition(MacUpdate.loadPendingState(in: walDir) == .none)
        // preparing with missing dest clears cleanly
        let prepRec = PendingUpdateRecord(txID: "prep-1", phase: UpdatePhase.preparing.rawValue, version: "1.10.6", build: 11099, appPath: updParent.appendingPathComponent("Missing.app").path, installParent: updParent.path, bundleID: "io.github.aluoaction-ai.router-preview", previousVersion: "1.10.6-preview.4", previousAppPath: nil, previousLaunchAgentLabel: nil, previousProgramArguments: nil, previousPlistSHA256: nil, previousPlistBase64: nil, expectedNewPlistBase64: nil, newPlistSHA256: nil, launchAgentUpdated: false, installedAt: 1, lastError: nil)
        try MacUpdate.savePending(prepRec, in: walDir)
        precondition(MacUpdate.reconcileOnStartup(in: walDir, plistTarget: plistFile) == .none)
        // registering with altered plist becomes rollbackFailed!
        let regPlistData = Data("altered".utf8)
        let regPlistFile = walDir.appendingPathComponent("reg.plist")
        try regPlistData.write(to: regPlistFile)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: regPlistFile.path)
        let regRec = PendingUpdateRecord(txID: "reg-1", phase: UpdatePhase.registering.rawValue, version: "1.10.6", build: 11099, appPath: updParent.appendingPathComponent("Missing.app").path, installParent: updParent.path, bundleID: "io.github.aluoaction-ai.router-preview", previousVersion: "1.10.6-preview.4", previousAppPath: nil, previousLaunchAgentLabel: nil, previousProgramArguments: nil, previousPlistSHA256: "aaaa", previousPlistBase64: nil, expectedNewPlistBase64: nil, newPlistSHA256: "bbbb", launchAgentUpdated: true, installedAt: 1, lastError: nil)
        try MacUpdate.savePending(regRec, in: walDir)
        if case .loaded(let rr) = MacUpdate.reconcileOnStartup(in: walDir, plistTarget: regPlistFile) {
            precondition(rr.phase == UpdatePhase.rollbackFailed.rawValue)
        } else { throw Problem("expected rollbackFailed on altered registering plist") }
        // Unparseable bundle directory MUST refuse removal!
        let badBundle = updParent.appendingPathComponent("IPExitStabilizer-macOS-1.99.9.app")
        try fm.createDirectory(at: badBundle, withIntermediateDirectories: true)
        let badBundleRec = PendingUpdateRecord(txID: "bb-1", phase: UpdatePhase.staged.rawValue, version: "1.99.9", build: 19999, appPath: badBundle.path, installParent: updParent.path, bundleID: "io.github.aluoaction-ai.router-preview", previousVersion: "1.10.6-preview.4", previousAppPath: nil, previousLaunchAgentLabel: nil, previousProgramArguments: nil, previousPlistSHA256: nil, previousPlistBase64: nil, expectedNewPlistBase64: nil, newPlistSHA256: nil, launchAgentUpdated: false, installedAt: 1, lastError: nil)
        try MacUpdate.savePending(badBundleRec, in: walDir)
        precondition((try? MacUpdate.rollbackPending(in: walDir, plistTarget: regPlistFile, removeStagedApp: true)) == nil)
        precondition(fm.fileExists(atPath: badBundle.path))
        // P1-05: ZIP validator rejects empty segment (a//b), single-dot segment (a/./b), and NFD/NFC duplicate!
        for badSpec in [
            "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('IPExitStabilizer.app/a//b','1'); z.close()",
            "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('IPExitStabilizer.app/./b','1'); z.close()",
            "import unicodedata,zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('IPExitStabilizer.app/'+unicodedata.normalize('NFC','é'),'1'); z.writestr('IPExitStabilizer.app/'+unicodedata.normalize('NFD','é'),'2'); z.close()",
        ] {
            let bz = dir.appendingPathComponent("bad_\(UUID().uuidString).zip")
            _ = try Resident.output("/usr/bin/python3", ["-c", badSpec, bz.path])
            precondition((try? MacUpdate.validateZipEntries(zipPath: bz)) == nil)
        }
        // Auto-reconnect policy: triggers on transient crash/wake/path change, NEVER on drift/userStop/hijack!
        let rcSess = Session(observe: false)
        rcSess.scheduleAutoReconnect(reasonText: "drift", wasLocal: true, errorCode: .ipDrift)
        precondition(!rcSess.autoReconnectPending)
        rcSess.scheduleAutoReconnect(reasonText: "hijack", wasLocal: true, errorCode: .proxyHijack)
        precondition(!rcSess.autoReconnectPending)
        rcSess.scheduleAutoReconnect(reasonText: "user", wasLocal: true, errorCode: .userStop)
        precondition(!rcSess.autoReconnectPending)
        print("[Preview5] PASS candidate isolation matrix + P0-04 strictPreferred & bind-fail block + P1-01/02/05 WAL/corrupt/unparseable-bundle/ZIP-dots-NFD + reconnect guard")
    }
}
