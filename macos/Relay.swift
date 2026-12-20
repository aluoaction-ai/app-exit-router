import Foundation
import Network

// Serialize lifecycle changes, limit buffering to a single chunk per direction.
final class Relay {
    private let queue=DispatchQueue(label:"local.proxy.relay")
    private let lookup=DispatchQueue(label:"local.proxy.owner")
    private var server:NWListener?
    private var clients=[UUID:[NWConnection]]()
    private var active=false
    private var routes=[Int:(port:Int, secret:String)]()
    private var lines=[UUID:Int]()
    private var manualDirect = Set<Int>()
    private var blockedLines = Set<Int>()
    func setBlocked(_ value:Bool, line:Int) -> Int {
        queue.sync {
            guard (0..<3).contains(line) else { return 0 }
            if value {
                blockedLines.insert(line)
                return dropLine(line)
            } else {
                blockedLines.remove(line)
                return 0
            }
        }
    }
    func blockedSnapshot() -> Set<Int> { queue.sync { blockedLines } }
    func setDirect(_ value:Bool, line:Int) throws {
        try queue.sync {
            guard permitted, !blockedLines.contains(line), (0..<3).contains(line), routes[3] != nil, routes[line] != nil
            else { throw Problem("本机入口不可用或本组已阻断") }
            if value { manualDirect.insert(line) } else { manualDirect.remove(line) }
            _ = dropLine(line)
        }
    }
    private func dropLine(_ line:Int) -> Int {
        let old = lines.compactMap { $0.value == line ? $0.key : nil }
        for id in old { finish(id) }
        return old.count
    }
    func clear(line:Int) -> Int { queue.sync { dropLine(line) } }
    // Resolve queued clients only after the transaction. An error leaves old clients intact.
    func replace(line:Int, with plan:Plan, commit:() throws -> Void) throws {
        try queue.sync {
            guard permitted, (0..<3).contains(line), plan.ports.indices.contains(line),
                  routes[line] != nil else { throw Problem("入口已关闭，未切换") }
            try commit()
            routes[line]=(plan.ports[line], plan.password)
            _ = dropLine(line)
        }
    }
    // Only a fresh, confirmed verification can open a protected relay.
    private var deadline: ContinuousClock.Instant?
    private var generation = UUID()
    private var permitted: Bool { active && (deadline.map { ContinuousClock.now < $0 } ?? true) }
    var flowing: Bool { queue.sync { permitted } }
    var count: Int { queue.sync { clients.count } }
    private func closeGate() {
        deadline = .now
        for id in Array(clients.keys) { finish(id) }
    }
    func suspend() { queue.sync { closeGate() } }
    func renew(for seconds: Int, initial: Bool) -> Bool {
        queue.sync {
            guard active, seconds > 0, initial || permitted else { closeGate(); return false }
            deadline = ContinuousClock.now.advanced(by: .seconds(seconds))
            let stamp = UUID()
            generation = stamp
            queue.asyncAfter(deadline: .now() + .seconds(seconds)) { [weak self] in
                guard let self, self.generation == stamp else { return }
                self.closeGate()
            }
            return true
        }
    }
    var ready:Bool {queue.sync{active}}
    func start(_ port:Int,_ names:[String:Int],_ targets:[Int],_ password:String, guarded:Bool=false,bypass:LocalBypass?=nil) throws {
        let params=NWParameters.tcp
        params.allowLocalEndpointReuse=true
        params.requiredLocalEndpoint = .hostPort(host:"127.0.0.1",port:NWEndpoint.Port(rawValue:UInt16(port))!)
        let listener=try NWListener(using:params)
        let done=DispatchSemaphore(value:0)
        queue.sync {
            server=listener
            routes=Dictionary(uniqueKeysWithValues:targets.enumerated().map { ($0.offset,($0.element,password)) })
            generation=UUID()
            deadline=guarded ? .now : nil
        }
        listener.stateUpdateHandler={ [weak self, weak listener] state in
            guard self?.server === listener else { return }
            switch state {
            case .ready:self?.active=true;done.signal()
            case .failed,.cancelled:self?.active=false;done.signal()
            default:break
            }
        }
        listener.newConnectionHandler={ [weak self, weak listener] client in
            guard let self=self, self.server === listener, self.permitted,self.clients.count<256,
                  case .hostPort(_,let remote)=client.endpoint else {client.cancel();return}
            let id=UUID()
            self.clients[id]=[client]
            self.queue.asyncAfter(deadline:.now()+12){[weak self] in
                if self?.started.contains(id)==false {self?.finish(id)}
            }
            self.lookup.async { [weak self] in
                var path=[CChar](repeating:0,count:4096)
                let pid=ownerPath(Int32(remote.rawValue),Int32(port),&path,4096)
                let ok=pid>0
                let line=resolvedLine(String(cString:path),pid,names,bypass)
                self?.queue.async { [weak self] in
                    guard let self=self,self.clients[id] != nil else {return}
                    guard self.permitted,ok,!self.blockedLines.contains(line),let route=self.routes[self.manualDirect.contains(line) ? 3 : line] else {self.finish(id);return}
                    self.lines[id]=line
                    let target=route.port
                    let dest=NWConnection(host:"127.0.0.1",port:NWEndpoint.Port(rawValue:UInt16(target))!,using:.tcp)
                    self.clients[id]=[client,dest]
                    for c in [client,dest] {
                        c.stateUpdateHandler={ [weak self] state in
                            switch state {
                            case .failed,.waiting,.cancelled:self?.finish(id)
                            default:break
                            }
                        }
                        c.start(queue:self.queue)
                    }
                    self.handshake(id,client,dest,route.secret)
                }
            }
        }
        listener.start(queue:queue)
        guard done.wait(timeout:.now()+3) == .success,ready else {stop();throw Problem("无法绑定本机入口。")}
    }
    private var started=Set<UUID>(), ended=Set<UUID>()
    func begin(_ id:UUID,_ a:NWConnection,_ b:NWConnection,http:Bool=false,complete:Bool=false){
        guard permitted, clients[id] != nil else {finish(id);return}
        started.insert(id)
        if complete { ended.insert(id); queue.asyncAfter(deadline:.now()+60){[weak self] in self?.finish(id)} }
        else {pump(id,a,b,http)}
        pump(id,b,a)
    }
    func finish(_ id:UUID){ lines.removeValue(forKey:id);started.remove(id);ended.remove(id); clients.removeValue(forKey:id)?.forEach{$0.cancel()} }
    private func pump(_ id:UUID,_ a:NWConnection,_ b:NWConnection,_ http:Bool=false){
        a.receive(minimumIncompleteLength:1,maximumLength:65536){ [weak self] data,_,end,error in
            guard let self=self,self.clients[id] != nil else {return}
            guard self.permitted,error==nil,end || data?.isEmpty==false else {self.finish(id);return}
            if let line=self.lines[id], self.blockedLines.contains(line) {self.finish(id);return}
            if end && http {
                // HTTP requests already carry framing. Let the core finish the response.
                self.ended.insert(id)
                if let data=data,!data.isEmpty {b.send(content:data,completion:.contentProcessed{_ in})}
                self.queue.asyncAfter(deadline:.now()+60){[weak self] in self?.finish(id)}
                return
            }
            b.send(content:data,contentContext:end ? .finalMessage:.defaultMessage,isComplete:true,completion:.contentProcessed{ [weak self] err in
                guard let self=self,self.clients[id] != nil else {return}
                if err != nil {self.finish(id)}
                else if end {
                    if !self.ended.insert(id).inserted {self.finish(id)}
                    else {self.queue.asyncAfter(deadline:.now()+60){[weak self] in self?.finish(id)}}
                } else {self.pump(id,a,b,http)}
            })
        }
    }
    func stop(){queue.sync {
        generation=UUID();server?.cancel();server=nil;active=false;routes.removeAll();manualDirect.removeAll();blockedLines.removeAll()
        for id in Array(clients.keys){finish(id)}
    }}
}

// Explicit helper > explicit parent > built-in process > built-in parent.
// The slash prefix is reserved because process names never contain a slash.
func routeIndex(_ executable:String,_ names:[String:Int])->Int {
    let name=URL(fileURLWithPath:executable).lastPathComponent.lowercased()
    let owner=executable.components(separatedBy:".app/Contents/Frameworks/").first ?? ""
    let bundle=URL(fileURLWithPath:owner).lastPathComponent.lowercased()
    if owner != executable && name.hasPrefix(bundle+" helper") {
        if let explicit=names["/"+name] ?? names["/"+bundle] {return explicit}
        return names[name] ?? names[bundle] ?? names["/"] ?? 3
    }
    return names[name] ?? names["/"] ?? 3
}

// Explicit rules and browser/AI identities always outrank local exceptions.
func resolvedLine(_ path:String,_ pid:Int32,_ names:[String:Int],_ bypass:LocalBypass?)->Int {
    let normal=routeIndex(path,names)
    guard pid>0,normal==2,names["/"]==2,let bypass else {return normal}
    let uri=URL(fileURLWithPath:path)
    let leaf=uri.lastPathComponent.lowercased()
    guard names[leaf]==nil else {return normal}
    if let root=path.range(of:".app/Contents/") {
        let owner=URL(fileURLWithPath:String(path[..<root.lowerBound])).lastPathComponent.lowercased()
        if let explicit=names["/"+owner] {return explicit}
        if let known=names[owner] {return known}
    }
    return bypass(path,pid) ? 3 : normal
}
