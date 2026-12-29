import Foundation
import Network

// Serialize lifecycle changes, limit buffering to a single chunk per direction.
// Per-line route versions ensure in-flight handshakes and expired leases never leak bytes.
// Only count payload beyond a successful proxy handshake. A local CONNECT 200
// or SOCKS success can precede a failed TLS handshake on the remote node.
final class ReplyEvidence {
    enum Kind { case connect, socks, http }
    private let kind: Kind
    private var prefix = Data()
    private var accepted: Bool?
    init(_ kind: Kind) { self.kind = kind }
    func received(_ bytes: Data) -> Bool {
        guard !bytes.isEmpty else { return false }
        if let accepted { return accepted }
        let cap = 16384
        let total = prefix.count + bytes.count
        prefix.append(bytes.prefix(cap - prefix.count))
        let length: Int
        if kind == .socks {
            guard prefix.count >= 5 else { return false }
            guard prefix.starts(with: [5,0,0]) else { accepted = false; return false }
            switch prefix[3] {
            case 1: length = 10
            case 3: length = 7 + Int(prefix[4])
            case 4: length = 22
            default: accepted = false; return false
            }
        } else {
            guard let end = prefix.range(of: Data([13,10,13,10])) else {
                if prefix.count == cap { accepted = false; prefix = Data() }
                return false
            }
            let line = String(decoding: prefix.prefix(while: { $0 != 13 }), as: UTF8.self).split(separator: " ")
            guard line.count >= 2, line[0].hasPrefix("HTTP/"), let code = Int(line[1]),
                  (200..<300).contains(code) else { accepted = false; prefix = Data(); return false }
            length = end.upperBound
        }
        guard total >= length else { return false }
        accepted = true
        prefix = Data()
        return total > length
    }
}

final class Relay {
    private let queueKey = DispatchSpecificKey<Bool>()
    private let queue = DispatchQueue(label: "local.proxy.relay")
    init() { queue.setSpecific(key: queueKey, value: true) }
    private let lookup = DispatchQueue(label: "local.proxy.owner")
    private var server: NWListener?
    private var clients = [UUID: [NWConnection]]()
    private var active = false
    private var globallySuspended = false
    private var listenerID = UUID()
    private var routes = [Int: (port: Int, secret: String)]()
    private var lines = [UUID: Int]()
    private var clientVersions = [UUID: UInt64]()
    // Only bytes received from the pinned upstream count as recent traffic.
    private var lastReply = [Int: ContinuousClock.Instant]()
    func hasRecentReply(_ line: Int) -> Bool {
        queue.sync { lastReply[line].map { ContinuousClock.now < $0.advanced(by: .seconds(30)) } ?? false }
    }
    private var manualDirect = Set<Int>()
    private var blockedLines = Set<Int>()
    // A system-proxy change invalidates the path, not the selected node.
    // Keep the original deadline ticking while fresh probes run on the private listeners.
    private var awaitingProof = Set<Int>()
    func holdForProof(_ indices: Set<Int>) {
        queue.sync {
            guard active, !globallySuspended else { return }
            awaitingProof.formUnion(indices)
            for id in Array(clients.keys) where lines[id].map(indices.contains) ?? true { finish(id) }
        }
    }
    func needsProof(_ line: Int) -> Bool { queue.sync { awaitingProof.contains(line) } }
    var hasPendingProof: Bool { queue.sync { !awaitingProof.isEmpty } }

    private var lineDeadlines = [Int: ContinuousClock.Instant]()
    private var lineGenerations = [Int: UUID]()
    private var lastExpiredGen = [Int: UUID]()
    private var lineRouteVersions = [Int: UInt64]()
    private var perLineMode = false
    private var deadline: ContinuousClock.Instant?
    private var generation = UUID()
    private var started = Set<UUID>(), ended = Set<UUID>()

    // Callbacks carry exact identity/generation tuples so stale events can never pollute a new line or listener.
    var onLineExpired: ((UUID, Int, UInt64, UUID) -> Void)?
    var onListenerFailed: ((UUID) -> Void)?
    var onSuspend: (() -> Void)?

    var currentListenerID: UUID { queue.sync { listenerID } }
    var isSuspended: Bool { queue.sync { globallySuspended } }

    func lineLeaseGeneration(_ line: Int) -> UUID? {
        queue.sync { lineGenerations[line] }
    }

    func isLastExpiredLease(_ line: Int, gen: UUID) -> Bool {
        queue.sync { lineGenerations[line] == nil && lastExpiredGen[line] == gen }
    }

    func lineRemainingSeconds(_ line: Int) -> Int {
        queue.sync {
            guard active, !globallySuspended, !blockedLines.contains(line), !manualDirect.contains(line) else { return 0 }
            guard let dl = lineDeadlines[line] else { return perLineMode ? 0 : (deadline.map { max(0, Int(ContinuousClock.now.duration(to: $0).components.seconds)) } ?? 0) }
            let rem = ContinuousClock.now.duration(to: dl).components.seconds
            return Int(max(0, rem))
        }
    }

    private func bumpVersionLocked(_ line: Int) {
        lastReply[line] = nil
        lineRouteVersions[line] = (lineRouteVersions[line] ?? 0) &+ 1
    }

    func lineRouteVersion(_ line: Int) -> UInt64 {
        queue.sync { lineRouteVersions[line] ?? 0 }
    }

    func isDirect(_ line: Int) -> Bool {
        queue.sync { manualDirect.contains(line) }
    }

    func isBlocked(_ line: Int) -> Bool {
        queue.sync { blockedLines.contains(line) }
    }

    func isExpired(_ line: Int) -> Bool {
        queue.sync {
            guard active, !globallySuspended, perLineMode, (0..<3).contains(line), !manualDirect.contains(line) else { return false }
            guard let dl = lineDeadlines[line] else { return true }
            return ContinuousClock.now >= dl
        }
    }

    func expiredLines(_ enabledIndices: [Int]) -> Set<Int> {
        queue.sync {
            guard active, !globallySuspended, perLineMode else { return [] }
            var out = Set<Int>()
            let now = ContinuousClock.now
            for line in enabledIndices where (0..<3).contains(line) {
                if blockedLines.contains(line) || manualDirect.contains(line) { continue }
                if let dl = lineDeadlines[line] {
                    if now >= dl { out.insert(line) }
                } else {
                    out.insert(line)
                }
            }
            return out
        }
    }

    func blockedSnapshot() -> Set<Int> { queue.sync { blockedLines } }
    func directSnapshot() -> Set<Int> { queue.sync { manualDirect } }

    func setBlocked(_ value: Bool, line: Int) -> Int {
        queue.sync {
            guard (0..<3).contains(line) else { return 0 }
            if value {
                awaitingProof.remove(line)
                blockedLines.insert(line)
                manualDirect.remove(line)
                lineDeadlines.removeValue(forKey: line)
                lineGenerations.removeValue(forKey: line)
                lastExpiredGen.removeValue(forKey: line)
                bumpVersionLocked(line)
                return dropLine(line)
            } else {
                blockedLines.remove(line)
                bumpVersionLocked(line)
                return 0
            }
        }
    }

    // Atomically recover a line to its protected proxy route:
    // clears manualDirect AND blockedLines, bumps route version, drops old connections,
    // and installs a fresh monotonic lease in one queue-serialized transaction.
    // Never bypasses globallySuspended.
    @discardableResult
    func restoreProtectedLine(_ line: Int, leaseSeconds: Int) -> Bool {
        queue.sync {
            guard active, !globallySuspended, (0..<3).contains(line), routes[line] != nil, leaseSeconds > 0 else { return false }
            perLineMode = true
            manualDirect.remove(line)
            blockedLines.remove(line)
            bumpVersionLocked(line)
            _ = dropLine(line)
            scheduleLineLeaseLocked(line, seconds: leaseSeconds)
            return true
        }
    }

    private func scheduleLineLeaseLocked(_ line: Int, seconds: Int) {
        awaitingProof.remove(line)
        let next = ContinuousClock.now.advanced(by: .seconds(seconds))
        lineDeadlines[line] = next
        if let existing = deadline {
            if next > existing { deadline = next }
        } else {
            deadline = next
        }
        let stamp = UUID()
        lineGenerations[line] = stamp
        lastExpiredGen.removeValue(forKey: line)
        let myListener = listenerID
        let myRouteVersion = lineRouteVersions[line] ?? 0
        queue.asyncAfter(deadline: .now() + .seconds(seconds)) { [weak self] in
            guard let self, self.listenerID == myListener, self.lineGenerations[line] == stamp else { return }
            self.lineDeadlines.removeValue(forKey: line)
            self.lineGenerations.removeValue(forKey: line)
            self.awaitingProof.remove(line)
            self.lastExpiredGen[line] = stamp
            self.bumpVersionLocked(line)
            _ = self.dropLine(line)
            let cb = self.onLineExpired
            if !self.lineDeadlines.values.contains(where: { ContinuousClock.now < $0 }) {
                self.deadline = .now
            }
            if let cb {
                DispatchQueue.main.async { cb(myListener, line, myRouteVersion, stamp) }
            }
        }
    }

    // Only renews an ALREADY active, non-expired, non-suspended lease.
    // Naturally expired lines require explicit restoreProtectedLine() after re-verification.
    func renewLine(_ line: Int, for seconds: Int, expectedLeaseGen: UUID? = nil) -> Bool {
        queue.sync {
            guard active, !globallySuspended, (0..<3).contains(line), routes[line] != nil,
                  !blockedLines.contains(line), !manualDirect.contains(line), seconds > 0
            else { return false }
            if perLineMode {
                guard let dl = lineDeadlines[line], ContinuousClock.now < dl else { return false }
            }
            if let expectedLeaseGen, lineGenerations[line] != expectedLeaseGen { return false }
            perLineMode = true
            scheduleLineLeaseLocked(line, seconds: seconds)
            return true
        }
    }

    func linePermitted(_ line: Int) -> Bool {
        queue.sync { lineAllowedLocked(line) }
    }

    private func lineAllowedLocked(_ line: Int) -> Bool {
        guard active, !globallySuspended, !blockedLines.contains(line), !awaitingProof.contains(line) else { return false }
        if manualDirect.contains(line) {
            return routes[3] != nil
        }
        if perLineMode {
            guard let dl = lineDeadlines[line] else { return line >= 3 && permitted }
            return ContinuousClock.now < dl
        }
        return permitted
    }

    func handshakeAllowedOnQueue(_ id: UUID, listenerID: UUID, line: Int, routeVersion: UInt64) -> Bool {
        func check() -> Bool {
            guard active, !globallySuspended, self.listenerID == listenerID,
                  clients[id] != nil, clientVersions[id] == routeVersion,
                  lineRouteVersions[line] == routeVersion, lineAllowedLocked(line)
            else { return false }
            return true
        }
        return DispatchQueue.getSpecific(key: queueKey) == true ? check() : queue.sync(execute: check)
    }

    func setDirect(_ value: Bool, line: Int) throws {
        try queue.sync {
            guard active, !globallySuspended, (0..<3).contains(line), routes[3] != nil, routes[line] != nil else {
                throw Problem("本机入口不可用")
            }
            guard !blockedLines.contains(line) else {
                throw Problem("本组已因异常阻断，无法切换为直连或未复核放行")
            }
            if value {
                manualDirect.insert(line)
                lineDeadlines.removeValue(forKey: line)
                lineGenerations.removeValue(forKey: line)
                lastExpiredGen.removeValue(forKey: line)
            } else {
                // Re-enabling protected proxy from manualDirect ALWAYS requires restoreProtectedLine after re-probe.
                throw Problem("请通过复核流程恢复固定代理")
            }
            bumpVersionLocked(line)
            _ = dropLine(line)
        }
    }

    private func dropLine(_ line: Int) -> Int {
        let old = lines.compactMap { $0.value == line ? $0.key : nil }
        for id in old { finish(id) }
        return old.count
    }

    // Clear stalled connections ONLY — never changes node, lease, direct, block, or other lines.
    func clear(line: Int) -> Int { queue.sync { dropLine(line) } }

    // A boot replacement must not open the gate before both startup checks finish.
    func stageBeforeFirstLease(line: Int, with plan: Plan, commit: () throws -> Void) throws {
        try queue.sync {
            guard active, perLineMode, !globallySuspended, lineDeadlines.isEmpty, !permitted,
                  routes[line] != nil, plan.ports.indices.contains(line),
                  manualDirect.isEmpty, blockedLines.isEmpty, awaitingProof.isEmpty
            else { throw Problem("启动状态已改变") }
            try commit()
            routes[line] = (plan.ports[line], plan.password)
            bumpVersionLocked(line)
        }
    }

    // Resolve queued clients only after the transaction. An error leaves old clients intact.
    func replace(line: Int, with plan: Plan, allowReverified: Bool = false, commit: () throws -> Void) throws {
        try queue.sync {
            guard active, !globallySuspended, perLineMode, (0..<3).contains(line),
                  plan.ports.indices.contains(line), routes[line] != nil,
                  !blockedLines.contains(line), !manualDirect.contains(line),
                  allowReverified || (!awaitingProof.contains(line) && lineDeadlines[line].map { ContinuousClock.now < $0 } == true)
            else { throw Problem("原线路已暂停或过期，未切换") }
            // Commit the verified route and lease in the same queue turn.
            // Other lines retain their connections, generations and deadlines.
            try commit()
            routes[line] = (plan.ports[line], plan.password)
            bumpVersionLocked(line)
            _ = dropLine(line)
            scheduleLineLeaseLocked(line, seconds: 90)
        }
    }

    private var permitted: Bool { active && !globallySuspended && (deadline.map { ContinuousClock.now < $0 } ?? true) }

    var flowing: Bool {
        queue.sync {
            guard active, !globallySuspended else { return false }
            if perLineMode {
                let now = ContinuousClock.now
                return lineDeadlines.contains {
                    !awaitingProof.contains($0.key) && !blockedLines.contains($0.key) && !manualDirect.contains($0.key) && now < $0.value
                }
            }
            return permitted
        }
    }

    var count: Int { queue.sync { clients.count } }

    // Global suspend strictly outranks manualDirect, domestic exceptions, and all protected leases.
    private func closeGate() {
        globallySuspended = true
        awaitingProof.removeAll()
        deadline = .now
        perLineMode = true
        manualDirect.removeAll()
        lineDeadlines.removeAll()
        lineGenerations.removeAll()
        lastExpiredGen.removeAll()
        for line in 0..<3 { bumpVersionLocked(line) }
        for id in Array(clients.keys) { finish(id) }
    }

    func suspend() {
        let cb = queue.sync { () -> (() -> Void)? in
            closeGate()
            return onSuspend
        }
        cb?()
    }

    func renew(for seconds: Int, initial: Bool, withholding: Set<Int> = []) -> Bool {
        queue.sync {
            guard active, seconds > 0, initial || (!globallySuspended && permitted) else { closeGate(); return false }
            let next = ContinuousClock.now.advanced(by: .seconds(seconds))
            deadline = next
            if initial {
                globallySuspended = false
                perLineMode = true
                lineDeadlines.removeAll()
                lineGenerations.removeAll()
                lastExpiredGen.removeAll()
                for line in 0..<3 where routes[line] != nil && !withholding.contains(line) && !blockedLines.contains(line) && !manualDirect.contains(line) {
                    scheduleLineLeaseLocked(line, seconds: seconds)
                }
            }
            let stamp = UUID()
            generation = stamp
            let myListener = listenerID
            queue.asyncAfter(deadline: .now() + .seconds(seconds)) { [weak self] in
                guard let self, self.listenerID == myListener, self.generation == stamp else { return }
                let now = ContinuousClock.now
                if !self.lineDeadlines.values.contains(where: { now < $0 }) {
                    self.deadline = .now
                }
            }
            return true
        }
    }

    var ready: Bool { queue.sync { active } }

    #if OFFLINE_GUARD_TESTS
    // In-memory lease fixture. No listener, child process or connections.
    func prepareOfflineLines() {
        queue.sync {
            active = true
            for i in 0..<3 { routes[i] = (0, "") }
        }
    }
    #endif
    func start(_ port: Int, _ names: [String: Int], _ targets: [Int], _ password: String, guarded: Bool = false, bypass: LocalBypass? = nil) throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(port))!)
        let listener = try NWListener(using: params)
        let done = DispatchSemaphore(value: 0)
        let myListener = UUID()
        queue.sync {
            lastReply.removeAll()
            listenerID = myListener
            globallySuspended = false
            server = listener
            routes = Dictionary(uniqueKeysWithValues: targets.enumerated().map { ($0.offset, ($0.element, password)) })
            generation = UUID()
            perLineMode = guarded
            lineDeadlines.removeAll()
            lineGenerations.removeAll()
            manualDirect.removeAll()
            blockedLines.removeAll()
            awaitingProof.removeAll()
            lineRouteVersions = [0: 1, 1: 1, 2: 1, 3: 1]
            deadline = guarded ? .now : nil
        }
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            guard let self, self.server === listener, self.listenerID == myListener else { return }
            switch state {
            case .ready:
                self.active = true
                done.signal()
            case .failed:
                let wasActive = self.active
                self.active = false
                done.signal()
                if wasActive, let cb = self.onListenerFailed {
                    DispatchQueue.main.async { cb(myListener) }
                }
            case .cancelled:
                self.active = false
                done.signal()
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self, weak listener] client in
            guard let self, self.server === listener, self.listenerID == myListener,
                  self.active, !self.globallySuspended,
                  self.permitted || !self.manualDirect.isEmpty,
                  self.clients.count < 256,
                  case .hostPort(_, let remote) = client.endpoint else {
                client.cancel()
                return
            }
            let id = UUID()
            self.clients[id] = [client]
            self.queue.asyncAfter(deadline: .now() + 12) { [weak self] in
                if self?.started.contains(id) == false { self?.finish(id) }
            }
            self.lookup.async { [weak self] in
                var path = [CChar](repeating: 0, count: 4096)
                let pid = ownerPath(Int32(remote.rawValue), Int32(port), &path, 4096)
                let ok = pid > 0
                let line = resolvedLine(String(cString: path), pid, names, bypass)
                self?.queue.async { [weak self] in
                    guard let self, self.listenerID == myListener, self.clients[id] != nil else { return }
                    guard ok, !self.globallySuspended, self.lineAllowedLocked(line),
                          let route = self.routes[self.manualDirect.contains(line) ? 3 : line]
                    else { self.finish(id); return }
                    let rVer = self.lineRouteVersions[line] ?? 0
                    self.lines[id] = line
                    self.clientVersions[id] = rVer
                    let target = route.port
                    let dest = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(target))!, using: .tcp)
                    self.clients[id] = [client, dest]
                    for c in [client, dest] {
                        c.stateUpdateHandler = { [weak self] state in
                            switch state {
                            case .failed, .waiting, .cancelled: self?.finish(id)
                            default: break
                            }
                        }
                        c.start(queue: self.queue)
                    }
                    self.handshake(id, client, dest, route.secret, listenerID: myListener, line: line, routeVersion: rVer)
                }
            }
        }
        listener.start(queue: queue)
        guard done.wait(timeout: .now() + 3) == .success, ready else {
            stop()
            throw Problem("无法绑定本机入口。")
        }
    }

    func begin(_ id: UUID, _ a: NWConnection, _ b: NWConnection, http: Bool = false, complete: Bool = false, socks: Bool = false) {
        guard clients[id] != nil, let line = lines[id], let ver = clientVersions[id],
              active, lineRouteVersions[line] == ver, lineAllowedLocked(line)
        else { finish(id); return }
        started.insert(id)
        if complete {
            ended.insert(id)
            queue.asyncAfter(deadline: .now() + 60) { [weak self] in self?.finish(id) }
        } else {
            pump(id, a, b, http)
        }
        pump(id, b, a, reply: ReplyEvidence(socks ? .socks : (http ? .http : .connect)))
    }

    func finish(_ id: UUID) {
        lines.removeValue(forKey: id)
        clientVersions.removeValue(forKey: id)
        started.remove(id)
        ended.remove(id)
        clients.removeValue(forKey: id)?.forEach { $0.cancel() }
    }

    private func pump(_ id: UUID, _ a: NWConnection, _ b: NWConnection, _ http: Bool = false, reply: ReplyEvidence? = nil) {
        a.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, end, error in
            guard let self, self.clients[id] != nil else { return }
            guard error == nil, end || data?.isEmpty == false,
                  let line = self.lines[id], let ver = self.clientVersions[id],
                  self.active, self.lineRouteVersions[line] == ver, self.lineAllowedLocked(line)
            else { self.finish(id); return }
            if let data, reply?.received(data) == true { self.lastReply[line] = .now }
            if end && http {
                if let data = data, !data.isEmpty {
                    b.send(content: data, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] err in
                        guard let self, self.clients[id] != nil else { return }
                        if err != nil || !self.ended.insert(id).inserted { self.finish(id) }
                        else { self.queue.asyncAfter(deadline: .now() + 60) { [weak self] in self?.finish(id) } }
                    })
                } else if !self.ended.insert(id).inserted {
                    self.finish(id)
                } else {
                    self.queue.asyncAfter(deadline: .now() + 60) { [weak self] in self?.finish(id) }
                }
                return
            }
            b.send(content: data, contentContext: end ? .finalMessage : .defaultMessage, isComplete: true, completion: .contentProcessed { [weak self] err in
                guard let self, self.clients[id] != nil else { return }
                if err != nil { self.finish(id) }
                else if end {
                    if !self.ended.insert(id).inserted { self.finish(id) }
                    else { self.queue.asyncAfter(deadline: .now() + 60) { [weak self] in self?.finish(id) } }
                } else { self.pump(id, a, b, http, reply: reply) }
            })
        }
    }

    func stop() {
        let cb = queue.sync { () -> (() -> Void)? in
            listenerID = UUID()
            globallySuspended = true
            generation = UUID()
            perLineMode = false
            lineGenerations.removeAll()
            lineDeadlines.removeAll()
            lineRouteVersions.removeAll()
            lastExpiredGen.removeAll()
            server?.cancel()
            server = nil
            active = false
            routes.removeAll()
            manualDirect.removeAll()
            blockedLines.removeAll()
            awaitingProof.removeAll()
            for id in Array(clients.keys) { finish(id) }
            return onSuspend
        }
        cb?()
    }
}

// Explicit helper > explicit parent > built-in process > built-in parent.
// The slash prefix is reserved because process names never contain a slash.
func routeIndex(_ executable: String, _ names: [String: Int]) -> Int {
    let name = URL(fileURLWithPath: executable).lastPathComponent.lowercased()
    let owner = executable.components(separatedBy: ".app/Contents/Frameworks/").first ?? ""
    let bundle = URL(fileURLWithPath: owner).lastPathComponent.lowercased()
    if owner != executable && name.hasPrefix(bundle + " helper") {
        if let explicit = names["/" + name] ?? names["/" + bundle] { return explicit }
        return names[name] ?? names[bundle] ?? names["/"] ?? 3
    }
    return names[name] ?? names["/"] ?? 3
}

// Explicit rules and browser/AI identities always outrank local exceptions.
func resolvedLine(_ path: String, _ pid: Int32, _ names: [String: Int], _ bypass: LocalBypass?) -> Int {
    let normal = routeIndex(path, names)
    guard pid > 0, normal == 2, names["/"] == 2, let bypass else { return normal }
    let uri = URL(fileURLWithPath: path)
    let leaf = uri.lastPathComponent.lowercased()
    guard names[leaf] == nil else { return normal }
    if let root = path.range(of: ".app/Contents/") {
        let owner = URL(fileURLWithPath: String(path[..<root.lowerBound])).lastPathComponent.lowercased()
        if let explicit = names["/" + owner] { return explicit }
        if let known = names[owner] { return known }
    }
    return bypass(path, pid) ? 3 : normal
}
