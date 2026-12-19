import Darwin
import Foundation

enum Resident {
  static let label = "io.github.aluoaction-ai.router-preview.guard"
  static let target = fm.homeDirectoryForCurrentUser.appendingPathComponent(
    "Library/LaunchAgents/" + label + ".plist")
  static let managed = CommandLine.arguments.contains("--supervised")
  static var registered: Bool {
    guard let data = try? Data(contentsOf: target),
      let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Node
    else { return false }
    return info["Label"] as? String == label
  }
  static func output(_ path: String, _ args: [String]) throws -> String {
    let p = Process()
    let pipe = Pipe()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    p.standardOutput = pipe
    p.standardError = pipe
    try p.run()
    let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    guard p.terminationStatus == 0 else { throw Problem("本机校验未通过") }
    return text
  }
  // launchd starts this job as the current user. Never run from a substituted external volume.
  static let launcher = #"""
    set -eu
    if [ -n "$3" ]; then
      uuid=$(/usr/sbin/diskutil info -plist /Volumes/MacData | /usr/bin/plutil -extract VolumeUUID raw -)
      [ "$uuid" = "$3" ] || exit 75
    fi
    /usr/bin/codesign --verify --deep --strict -R="cdhash H\"$2\"" "$1"
    exec "$1/Contents/MacOS/IPExitStabilizer" --background --supervised
    """#
  static let mounted = "/Volumes/MacData/03_Apps/yingyong"
  static let legacy = "/Volumes/MacData/03_mac_ruanjian/yingyong"
  static func installDirectory(_ parent: URL) throws -> URL {
    let resolved = parent.resolvingSymlinksInPath()
    guard ["/Applications", mounted, legacy].contains(parent.path),
      resolved.path == parent.path || (parent.path == legacy && resolved.path == mounted)
    else { throw Problem("请从受信任的安装目录运行") }
    return resolved
  }
  static func register(_ candidate: URL) throws {
    let parent = try installDirectory(candidate.deletingLastPathComponent())
    let app = parent.appendingPathComponent(candidate.lastPathComponent)
    let external = parent.path != "/Applications"
    guard app.resolvingSymlinksInPath().path == app.path,
      !fm.fileExists(atPath: target.path) || registered
    else { throw Problem("请从受信任的安装目录启用登录守护") }
    var uuid = ""
    if external {
      let volume = try output("/usr/sbin/diskutil", ["info", "-plist", "/Volumes/MacData"])
      guard
        let info = try PropertyListSerialization.propertyList(from: Data(volume.utf8), format: nil)
          as? Node,
        let raw = info["VolumeUUID"] as? String, let id = UUID(uuidString: raw),
        info["MountPoint"] as? String == "/Volumes/MacData"
      else { throw Problem("卷身份不符") }
      uuid = id.uuidString
    }
    let info = try output("/usr/bin/codesign", ["-dv", "--verbose=4", app.path])
    guard let line = info.split(separator: "\n").first(where: { $0.hasPrefix("CDHash=") }) else {
      throw Problem("缺少签名摘要")
    }
    let hash = String(line.dropFirst(7))
    guard hash.range(of: "^[a-f0-9]{40}$", options: .regularExpression) != nil else {
      throw Problem("无效签名摘要")
    }
    _ = try output(
      "/usr/bin/codesign",
      ["--verify", "--deep", "--strict", "-R=cdhash H\"" + hash + "\"", app.path])
    let spec: Node = [
      "Label": label, "ProgramArguments": ["/bin/sh", "-c", launcher, label, app.path, hash, uuid],
      "RunAtLoad": true, "KeepAlive": ["SuccessfulExit": false], "ThrottleInterval": 20,
      "LimitLoadToSessionType": "Aqua",
      "ProcessType": "Interactive", "StandardErrorPath": "/dev/null",
      "StandardOutPath": "/dev/null",
    ]
    let data = try PropertyListSerialization.data(fromPropertyList: spec, format: .xml, options: 0)
    try fm.createDirectory(
      at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
    try data.write(to: target, options: .atomic)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
  }
  static func disable() throws {
    guard registered else { return }
    try fm.removeItem(at: target)
  }
}

// PID 0 and EPERM mean "unknown", never "dead". No signals are sent to the peer.
final class CoreWatch {
  private let queue = DispatchQueue(label: "router.core-watch", qos: .userInitiated)
  private let timer: DispatchSourceTimer
  private var pid: pid_t = 0
  private var cycles = 0
  var onExit: (() -> Void)?
  init() {
    timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now(), repeating: .milliseconds(250), leeway: .milliseconds(30))
    timer.setEventHandler { [weak self] in self?.check() }
    timer.resume()
  }
  deinit { timer.cancel() }
  static func gone(_ pid: pid_t) -> Bool { pid > 1 && kill(pid, 0) != 0 && errno == ESRCH }
  private func check() {
    if Self.gone(pid) {
      pid = 0
      DispatchQueue.main.async { [weak self] in self?.onExit?() }
    }
    if cycles % 20 == 0 {
      let next = routerControlPID()
      if next > 1 { pid = next }
    }
    cycles &+= 1
  }
  var watching: Bool { queue.sync { pid > 1 } }
}
