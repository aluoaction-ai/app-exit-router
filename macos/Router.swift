import Foundation
import Darwin

struct Problem: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}
typealias Node = [String:Any]
let groups = ["GPT-Direct","Gemini-Direct","Browser-JP-Direct","General-Proxy"]
let labels = ["ChatGPT 与 Codex","Gemini 与 Antigravity","浏览器","其他应用"]
let blocked = "拒绝连接"
let direct = "直接连接"
let localHTTP = "本机 HTTP"
let localSOCKS = "本机 SOCKS5"
let special = [blocked,direct,localHTTP,localSOCKS]
let appNames = [
    ["ChatGPT","Codex","codex","Codex Helper","Codex Helper (Renderer)","ChatGPT Helper"],
    ["Gemini","Antigravity","Antigravity Helper","Antigravity Helper (Renderer)","language_server_macos_arm"],
    ["Google Chrome","Google Chrome Helper","Google Chrome Helper (Renderer)","Safari","com.apple.WebKit.Networking","firefox","Firefox","Microsoft Edge","Microsoft Edge Helper","Quark","Quark Helper","quark","夸克","夸克浏览器","QuarkBrowser","QuarkBrowser Helper"]
]
let fm = FileManager.default
let standardCore = "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"

func readNodes(_ url: URL, strict:Bool=false) throws -> [String:Node] {
    let attrs = try fm.attributesOfItem(atPath:url.path)
    guard (attrs[.size] as? NSNumber)?.intValue ?? Int.max <= 8_388_608 else { throw Problem("文件超过 8 MB") }
    return try parseNodes(Data(contentsOf:url),strict:strict)
}
func parseNodes(_ source:Data,strict:Bool) throws -> [String:Node] {
    guard source.count<=8388608 else {throw Problem("文件超过 8 MB")}
    var data=source
    if (try? JSONSerialization.jsonObject(with:data)) == nil {
        guard fm.isExecutableFile(atPath:"/usr/bin/ruby") else { throw Problem("此系统未提供 Ruby，请用 Clash JSON。") }
        let task = Process(), input = Pipe(), output = Pipe()
        let writeGroup = DispatchGroup()
        defer {
            writeGroup.wait()
            try? input.fileHandleForReading.close()
            try? input.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
            try? output.fileHandleForWriting.close()
        }
        task.executableURL = URL(fileURLWithPath:"/usr/bin/ruby")
        task.environment = ["PATH":"/usr/bin:/bin","LANG":"en_US.UTF-8"]
        task.arguments = ["--disable-gems","-ryaml","-rjson","-e","x=YAML.safe_load(STDIN.read); puts JSON.generate({'proxies'=>x.fetch('proxies')})"]
        task.standardInput = input; task.standardOutput = output; task.standardError = FileHandle.nullDevice
        try task.run()
        try? input.fileHandleForReading.close()
        try? output.fileHandleForWriting.close()
        let payload = data
        writeGroup.enter()
        DispatchQueue.global().async {
            defer { writeGroup.leave() }
            try? input.fileHandleForWriting.write(contentsOf:payload)
            try? input.fileHandleForWriting.close()
        }
        data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else { throw Problem("无法安全读取 YAML，请检查 proxies，或改用 Clash JSON。") }
    }
    guard let root = try JSONSerialization.jsonObject(with:data) as? Node, let nodes = root["proxies"] as? [Node] else {throw Problem("文件缺少 proxies 列表")}
    var result = [String:Node]()
    let types = ["http","socks5","ss","ssr","vmess","vless","trojan","hysteria","hysteria2","tuic","anytls","snell"]
    for node in nodes {
        guard let name = node["name"] as? String, !name.isEmpty,
              let t = node["type"] as? String, types.contains(t), node["server"] is String, node["port"] != nil else { continue }
        guard result[name] == nil, !special.contains(name), !name.contains("\n"), !name.contains("\r") else {throw Problem("节点名称重复或与保留选项冲突")}
        if strict && ["dialer-proxy","interface-name","routing-mark","ip-version","provider","client-key","client-cert","ca","ca-str"].contains(where:{node[$0] != nil}) {
            throw Problem("订阅包含需要特殊路由或证书的节点，拒绝静默改写")
        }
        var safe = node
        if !strict { for key in ["dialer-proxy","interface-name","routing-mark","ip-version","provider","smux","client-key","client-cert","ca","ca-str"] {safe.removeValue(forKey:key)} }
        result[name] = safe
    }
    guard !result.isEmpty else {throw Problem("没有支持的独立节点，请选择含 proxies 的本地文件。")}
    return result
}

typealias LocalBypass = (String,Int32)->Bool
struct UpstreamSpec: Equatable {
    let port: Int
    let scheme: String // "http" | "socks5"
}
struct Plan {let bypass:LocalBypass?;let data:Data;let names:[String:Int];let ports:[Int];let password:String}
func config(_ pins:[String], _ nodes:[String:Node], _ port:Int, _ upstream:Int, _ extra:String, bypass:LocalBypass?=nil, upstreamSpecs:[Int:UpstreamSpec]=[:]) throws -> Plan {
    guard pins.count == 3 || (pins.count == 4 && bypass == nil), (1024...65535).contains(port), (1...65535).contains(upstream), port != upstream else { throw Problem("请检查端口，入口与上游不能相同。") }
    var proxies = [Node](), lines = [Node](), rules = ["IP-CIDR6,::/0,REJECT,no-resolve"]
    for (i,pin) in pins.enumerated() {
        var target = "REJECT"
        if pin == direct { target = "DIRECT" }
        else if pin != blocked {
            var n: Node
            if let spec = upstreamSpecs[i] {
                guard (1024...65535).contains(spec.port), spec.port != port, ["http","socks5"].contains(spec.scheme) else {
                    throw Problem("上游代理端口无效或指向当前入口，已阻止循环。")
                }
                n = ["type":spec.scheme,"server":"127.0.0.1","port":spec.port]
            } else if pin == localHTTP || pin == localSOCKS {
                n = ["type":pin == localHTTP ? "http":"socks5","server":"127.0.0.1","port":upstream]
            } else {
                guard let picked = nodes[pin] else { throw Problem("固定节点缺失，已阻止启动。请重新导入原文件并核对线路。") }
                n = picked
            }
            if let host = n["server"] as? String, ["127.0.0.1","localhost","::1"].contains(host.lowercased()), "\(n["port"] ?? "")" == String(port) {throw Problem("节点指向当前入口，已阻止循环。")}
            guard let host = n["server"] as? String, !host.contains(":") else {
                throw Problem("仅接受 IPv4 节点或域名")
            }
            n["ip-version"] = "ipv4"
            target = "Pin-\(i)"
            n["name"] = target
            proxies.append(n)
        }
        lines.append(["name":groups[i],"type":"select","proxies":[target]])
    }
    var names=[String:Int]()
    if pins.count==3 {names["/"]=2}
    for (i,list) in appNames.enumerated() {for name in list {names[name.lowercased()]=i}}
    for line in extra.split(separator:"\n") {
        let p = line.split(separator:"=",omittingEmptySubsequences:false).map { $0.trimmingCharacters(in:.whitespaces) }
        guard p.count == 2, !p[0].isEmpty, !p[0].contains("/"),
              let i = Int(p[1]), (1...pins.count).contains(i) else {throw Problem("自定义规则每行写 进程名=组号，例如 Firefox=3")}
        names[p[0].lowercased()]=i-1
        names["/"+p[0].lowercased()]=i-1
    }
    let occupied = Set(proxies.compactMap{Int(String(describing:$0["port"] ?? ""))}+[port,upstream])
    var ports=[Int](), listeners=[Node]()
    for i in 0..<(pins.count + (bypass == nil ? 0 : 1)) {
        guard let free=(0..<50).map({_ in Int.random(in:20000...48000)}).first(where:{!occupied.contains($0) && !ports.contains($0) && !listening($0)}) else {throw Problem("内部端口不足")}
        ports.append(free)
        listeners.append(["name":"line-\(i)","type":"mixed","listen":"127.0.0.1","port":free])
        // The last authenticated listener is reachable only for explicitly approved local applications.
        let target = i < pins.count ? groups[i] : "DIRECT"
        rules.append("IN-PORT,\(free),\(target)")
    }
    rules.append("MATCH,REJECT")
    let password=UUID().uuidString
    let dnsConfig: Node = [
        "enable": true,
        "ipv6": false,
        "enhanced-mode": "redir-host",
        "use-hosts": true,
        "use-system-hosts": true,
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "nameserver": ["223.5.5.5", "119.29.29.29", "https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"],
        "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29", "https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"]
    ]
    let settings:Node = ["ipv6":false,"dns":dnsConfig,"authentication":["router:"+password],"listeners":listeners,"allow-lan":false,"bind-address":"127.0.0.1","mode":"rule","log-level":"warning","find-process-mode":"off","profile":["store-selected":false],"proxies":proxies,"proxy-groups":lines,"rules":rules]
    return Plan(bypass:bypass,data:try JSONSerialization.data(withJSONObject:settings,options:[.sortedKeys,.withoutEscapingSlashes]),names:names,ports:ports,password:password)
}

func listening(_ port:Int) -> Bool {
    let fd = socket(AF_INET,SOCK_STREAM,0)
    guard fd >= 0 else {return false}
    defer {close(fd)}
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET); a.sin_port = UInt16(port).bigEndian
    a.sin_addr.s_addr = inet_addr("127.0.0.1")
    return withUnsafePointer(to:&a) { $0.withMemoryRebound(to:sockaddr.self,capacity:1) {connect(fd,$0,socklen_t(MemoryLayout<sockaddr_in>.size)) == 0} }
}

final class Engine {
    let relay=Relay()
    var child:Process?
    private var sentinel:Pipe?
    // EOF without a normal shutdown means the GUI exited unexpectedly.
    private func watch(_ p:Process,_ file:URL) throws {
        let pipe=Pipe(), observer=Process()
        observer.executableURL=URL(fileURLWithPath:"/bin/sh")
        observer.arguments=["-c",#"""
        if ! IFS= read -r normal; then
          case "$(/bin/ps -p "$1" -o command=)" in
            *" -f $2") /bin/kill -TERM "$1" ;;
          esac
        fi
        """#,"watch-core",String(p.processIdentifier),file.path]
        observer.standardInput=pipe
        observer.standardOutput=FileHandle.nullDevice;observer.standardError=FileHandle.nullDevice
        try observer.run()
        try? pipe.fileHandleForReading.close()
        sentinel=pipe
    }
    var folder:URL?
    func stop(){
        relay.stop()
        if let p = child, p.isRunning {
            p.terminate()
            for _ in 0..<30 where p.isRunning {usleep(50_000)}
            if p.isRunning {kill(p.processIdentifier,SIGKILL)}
            p.waitUntilExit()
        }
        try? sentinel?.fileHandleForWriting.close()
        sentinel=nil
        child = nil
        if let dir = folder {try? fm.removeItem(at:dir)}
        folder = nil
    }
    func start(_ core:String, _ plan:Plan, _ port:Int, guarded:Bool=false, internalOnly:Bool=false) throws {
        guard child == nil, internalOnly || !listening(port) else {throw Problem("端口已占用，请先停止或更换入口端口。")}
        guard fm.isExecutableFile(atPath:core) else {throw Problem("请先选择可信的 Mihomo 可执行文件。")}
        let dir = fm.temporaryDirectory.appendingPathComponent("router-"+UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        folder = dir
        do {
            let file = dir.appendingPathComponent("runtime.json")
            try plan.data.write(to:file,options:.withoutOverwriting)
            func run(_ test:Bool) throws -> Process {
                let p = Process()
                p.executableURL = URL(fileURLWithPath:core)
                p.arguments = (test ? ["-t"]:[]) + ["-d",dir.path,"-f",file.path]
                p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
                p.standardInput = FileHandle.nullDevice
                p.currentDirectoryURL = dir
                try p.run()
                return p
            }
            let check = try run(true)
            for _ in 0..<250 where check.isRunning {usleep(20_000)}
            if check.isRunning {check.terminate(); throw Problem("内核验证超时。")}
            guard check.terminationStatus == 0 else {throw Problem("Mihomo 配置验证失败，请检查节点或内核版本。")}
            let p = try run(false)
            child = p
            try watch(p,file)
            for _ in 0..<250 {
                if !p.isRunning {break}
                if plan.ports.allSatisfy({listening($0) && owns($0,p.processIdentifier)}) {
                    try fm.removeItem(at:file)
                    if internalOnly { return }
                    try relay.start(port,plan.names,plan.ports,plan.password,guarded:guarded,bypass:plan.bypass)
                    return
                }
                usleep(20_000)
            }
            throw Problem("内核未成功监听，请检查端口和内核权限。")
        } catch {stop(); throw error}
    }
    deinit {stop()}
}
func owns(_ port:Int,_ pid:Int32)->Bool {
    let fast = pidOwnsListeningPort(pid, Int32(port))
    if fast >= 0 { return fast != 0 }
    let p = Process()
    p.executableURL = URL(fileURLWithPath:"/usr/sbin/lsof")
    p.arguments = ["-nP","-a","-p",String(pid),"-iTCP:\(port)","-sTCP:LISTEN"]
    p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
    do {try p.run();p.waitUntilExit();return p.terminationStatus == 0} catch {return false}
}
