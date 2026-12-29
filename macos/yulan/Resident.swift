import AppKit
import Darwin
import Foundation

enum Resident {
  static var label: String { RuntimeEnv.launchAgentLabel }
  static var target: URL { RuntimeEnv.launchAgentTarget }
  static let managed = CommandLine.arguments.contains("--supervised")
  static var registered: Bool {
    guard let data = try? Data(contentsOf: target),
      let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Node
    else { return false }
    return info["Label"] as? String == label
  }
  static func output(_ path: String, _ args: [String]) throws -> String {
    try autoreleasepool {
      let p = Process()
      let pipe = Pipe()
      defer {
        try? pipe.fileHandleForReading.close()
        try? pipe.fileHandleForWriting.close()
      }
      p.executableURL = URL(fileURLWithPath: path)
      p.arguments = args
      p.standardOutput = pipe
      p.standardError = pipe
      try p.run()
      try? pipe.fileHandleForWriting.close()
      let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
      p.waitUntilExit()
      guard p.terminationStatus == 0 else { throw Problem("本机校验未通过") }
      return text
    }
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
  static let mounted = "/Volumes/MacData/03_Apps/Applications"
  static func installDirectory(_ parent: URL) throws -> URL {
    let resolved = parent.resolvingSymlinksInPath()
    if RuntimeEnv.isCandidate {
      let candParent = RuntimeEnv.candidateInstallParent.resolvingSymlinksInPath()
      guard resolved.path == candParent.path, !RuntimeEnv.isProductionPath(resolved) else {
        throw Problem("候选模式仅允许使用专属隔离安装目录")
      }
      return resolved
    }
    guard ["/Applications", mounted].contains(parent.path),
      resolved.path == parent.path
    else { throw Problem("请从受信任的安装目录运行") }
    return resolved
  }
  static func register(_ candidate: URL) throws {
    try register(candidate, to: target)
  }
  enum PlistDiskStatus {
    case absent
    case readable(data: Data, appPath: String?)
    case unreadableOrUnsafe(String)
  }
  static func plistStatus(at destination: URL = target) -> PlistDiskStatus {
    var lst = stat()
    if lstat(destination.path, &lst) != 0 {
      return errno == ENOENT ? .absent : .unreadableOrUnsafe("无法读取守护配置属性")
    }
    guard (lst.st_mode & S_IFMT) == S_IFREG, lst.st_uid == getuid(), lst.st_nlink == 1 else {
      return .unreadableOrUnsafe("守护配置不是安全的普通文件或存在链接")
    }
    guard let data = readRegisteredData(at: destination) else {
      return .unreadableOrUnsafe("守护配置无法安全读取")
    }
    let appPath: String? = {
      guard let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Node,
        info["Label"] as? String == label,
        let args = info["ProgramArguments"] as? [String], args.count >= 5
      else { return nil }
      return args[4]
    }()
    return .readable(data: data, appPath: appPath)
  }
  static func cdHash(of app: URL) -> String? {
    guard let info = try? output("/usr/bin/codesign", ["-dv", "--verbose=4", app.path]),
      let line = info.split(separator: "\n").first(where: { $0.hasPrefix("CDHash=") })
    else { return nil }
    let hash = String(line.dropFirst(7))
    guard hash.range(of: "^[a-f0-9]{40}$", options: .regularExpression) != nil else { return nil }
    return hash
  }
  static func writePlistAtomically(_ data: Data, to destination: URL = target) throws {
    if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(destination) {
      throw Problem("候选隔离模式禁止写入生产 LaunchAgent")
    }
    let dir = destination.deletingLastPathComponent()
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    let tmp = dir.appendingPathComponent(".\(label).\(UUID().uuidString).tmp")
    defer { try? fm.removeItem(at: tmp) }
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Problem("无法写入登录守护配置") }
    var ok = true
    data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { ok = false; return }
      var offset = 0
      while offset < raw.count {
        let n = write(fd, base.advanced(by: offset), raw.count - offset)
        if n <= 0 { ok = false; break }
        offset += n
      }
    }
    if ok { ok = (fchmod(fd, 0o600) == 0 && fsync(fd) == 0) }
    close(fd)
    guard ok else { throw Problem("登录守护配置写入不完整") }
    if rename(tmp.path, destination.path) != 0 {
      throw Problem("无法更新登录守护配置")
    }
    // B04: sync parent directory so atomic rename is durable before post-write verification.
    let dfd = open(dir.path, O_RDONLY | O_DIRECTORY)
    guard dfd >= 0 else { throw Problem("登录守护目录无法同步") }
    let synced = (fsync(dfd) == 0)
    close(dfd)
    guard synced else { throw Problem("登录守护目录同步失败") }
  }
  static func readRegisteredData(at destination: URL = target) -> Data? {
    let fd = open(destination.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0,
      (st.st_mode & S_IFMT) == S_IFREG,
      st.st_uid == getuid(),
      st.st_size > 0 && st.st_size <= 262_144
    else { return nil }
    var data = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while data.count <= 262_144 {
      let n = read(fd, &buf, buf.count)
      if n < 0 { return nil }
      if n == 0 { break }
      data.append(contentsOf: buf.prefix(n))
    }
    return data
  }
  static func registeredAppPath(at destination: URL = target) -> String? {
    guard let data = readRegisteredData(at: destination),
      let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Node,
      info["Label"] as? String == label,
      let args = info["ProgramArguments"] as? [String], args.count >= 5
    else { return nil }
    return args[4]
  }
  static func buildPlistData(for candidate: URL) throws -> (appPath: String, data: Data) {
    let parent = try installDirectory(candidate.deletingLastPathComponent())
    let app = parent.appendingPathComponent(candidate.lastPathComponent)
    let external = parent.path != "/Applications"
    guard app.resolvingSymlinksInPath().path == app.path else {
      throw Problem("请从受信任的安装目录启用登录守护")
    }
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
    return (app.path, data)
  }
  static func register(_ candidate: URL, to destination: URL) throws {
    if RuntimeEnv.isCandidate && (!RuntimeEnv.allowLaunchAgentMutation || RuntimeEnv.isProductionPath(destination)) {
      throw Problem("候选隔离模式禁止注册或修改登录守护")
    }
    guard !fm.fileExists(atPath: destination.path) || (readRegisteredData(at: destination)).flatMap({
      try? PropertyListSerialization.propertyList(from: $0, format: nil) as? Node
    })?["Label"] as? String == label
    else { throw Problem("目标登录守护归属不符，拒绝覆盖") }
    let built = try buildPlistData(for: candidate)
    try writePlistAtomically(built.data, to: destination)
    guard registeredAppPath(at: destination) == built.appPath else {
      throw Problem("登录守护写后校验失败")
    }
    syncLaunchAgent(enabled: true, at: destination)
  }
  static func disable() throws {
    if RuntimeEnv.isCandidate || !RuntimeEnv.allowLaunchAgentMutation {
      throw Problem("候选隔离模式禁止修改登录守护")
    }
    syncLaunchAgent(enabled: false, at: target)
    guard registered else { return }
    try fm.removeItem(at: target)
  }
  private static func runQuietLaunchctl(_ args: [String]) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    p.arguments = args
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do {
      try p.run()
      p.waitUntilExit()
      return p.terminationStatus
    } catch {
      return -1
    }
  }
  static func syncLaunchAgent(enabled: Bool, at destination: URL) {
    guard !RuntimeEnv.isCandidate, RuntimeEnv.allowLaunchAgentMutation,
      !snapshot, !isolatedTestMode,
      destination.standardizedFileURL == target.standardizedFileURL
    else { return }
    let domain = "gui/\(getuid())"
    let svc = "\(domain)/\(label)"
    if enabled {
      _ = runQuietLaunchctl(["enable", svc])
      if !managed {
        _ = runQuietLaunchctl(["bootout", svc])
        if runQuietLaunchctl(["bootstrap", domain, destination.path]) != 0 {
          _ = runQuietLaunchctl(["load", "-w", destination.path])
        }
      }
    } else {
      _ = runQuietLaunchctl(["disable", svc])
      if !managed {
        if runQuietLaunchctl(["bootout", svc]) != 0 {
          _ = runQuietLaunchctl(["unload", "-w", destination.path])
        }
      }
    }
  }
  static let desktopShortcutNames = ["IP 出口稳定器", "IP出口稳定器"]
  private static func isManagedAppShortcutName(_ baseName: String) -> Bool {
    guard baseName.hasSuffix(".app") else { return false }
    return baseName.hasPrefix("IPExitStabilizer") || baseName.hasPrefix("RouterPreview")
  }
  /// Atomically updates existing Desktop macOS Alias / symlink shortcuts ("IP 出口稳定器" or "IP出口稳定器")
  /// so Finder Desktop launchers always follow the active or newly updated app version.
  /// Never modifies regular user files, unrelated aliases, or candidate/test environments.
  @discardableResult
  static func syncDesktopShortcut(
    to targetApp: URL,
    desktopDir: URL? = nil,
    allowIsolatedParent: Bool = false
  ) -> Bool {
    if desktopDir == nil {
      guard !RuntimeEnv.isCandidate, !snapshot, !isolatedTestMode else { return false }
    } else if RuntimeEnv.isCandidate && RuntimeEnv.isProductionPath(desktopDir!) {
      return false
    }
    let resolvedTarget = targetApp.resolvingSymlinksInPath()
    var tst = stat()
    guard lstat(resolvedTarget.path, &tst) == 0,
      (tst.st_mode & S_IFMT) == S_IFDIR,
      isManagedAppShortcutName(resolvedTarget.lastPathComponent),
      fm.isExecutableFile(atPath: resolvedTarget.appendingPathComponent("Contents/MacOS/IPExitStabilizer").path)
    else { return false }
    if !allowIsolatedParent {
      guard (try? installDirectory(resolvedTarget.deletingLastPathComponent())) != nil else { return false }
    }
    let desktop = desktopDir ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Desktop")
    guard fm.fileExists(atPath: desktop.path) else { return false }
    var syncedAny = false
    for name in desktopShortcutNames {
      let shortcut = desktop.appendingPathComponent(name)
      var st = stat()
      guard lstat(shortcut.path, &st) == 0 else { continue }
      let modeType = st.st_mode & S_IFMT
      let isSymlink = (modeType == S_IFLNK)
      var isAlias = false
      if modeType == S_IFREG {
        let vals = try? shortcut.resourceValues(forKeys: [.isAliasFileKey, .isSymbolicLinkKey])
        isAlias = (vals?.isAliasFile == true) && (vals?.isSymbolicLink != true)
      }
      // Strictly refuse to overwrite regular user files or directories.
      guard isAlias || isSymlink else { continue }
      // Check existing target: only update if it points to our app family OR is a broken alias/symlink.
      var existingTarget: URL?
      if isAlias {
        existingTarget = try? URL(resolvingAliasFileAt: shortcut, options: .withoutUI).resolvingSymlinksInPath()
      } else if isSymlink {
        let dest = shortcut.resolvingSymlinksInPath()
        if fm.fileExists(atPath: dest.path) { existingTarget = dest }
      }
      if let cur = existingTarget {
        guard isManagedAppShortcutName(cur.lastPathComponent) else { continue }
        if cur.path == resolvedTarget.path {
          syncedAny = true
          continue
        }
      }
      guard let bookmark = try? resolvedTarget.bookmarkData(
        options: .suitableForBookmarkFile,
        includingResourceValuesForKeys: nil,
        relativeTo: nil)
      else { continue }
      let tmp = desktop.appendingPathComponent(".\(name).\(UUID().uuidString).tmp")
      defer { try? fm.removeItem(at: tmp) }
      do {
        try URL.writeBookmarkData(bookmark, to: tmp)
        // Evict Finder's in-memory DesktopServices TNode alias cache before renaming at the same filename.
        _ = unlink(shortcut.path)
        if desktopDir == nil {
          NSWorkspace.shared.noteFileSystemChanged(desktop.path)
          usleep(450_000)
        }
        if Darwin.rename(tmp.path, shortcut.path) == 0 {
          if desktopDir == nil {
            NSWorkspace.shared.noteFileSystemChanged(shortcut.path)
          }
          syncedAny = true
        }
      } catch {
        continue
      }
    }
    return syncedAny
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
    // B01: Candidate builds MUST NEVER probe the production Clash unix socket.
    if RuntimeEnv.isCandidate { return }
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
