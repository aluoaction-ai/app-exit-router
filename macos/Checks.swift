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
        let core=CommandLine.arguments[1], dir=fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:false)
        defer {try? fm.removeItem(at:dir)}
        let file=dir.appendingPathComponent("mock.yaml")
        let sample="proxies:\n  - {name: JP, type: http, server: 127.0.0.1, port: 36782}\n  - {name: US, type: http, server: 127.0.0.1, port: 36783}\n"
        try sample.write(to:file,atomically:true,encoding:.utf8)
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
        let engine=Engine()
        defer { engine.stop() }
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
    }
}
