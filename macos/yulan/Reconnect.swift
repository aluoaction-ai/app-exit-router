import CryptoKit
import Foundation

// B03: Independent, verifiable fixed-route auto-reconnect state machine.
// - Freezes original routing intent (subscription IDs, exact node identities, countries, expected IPv4 baseline,
//   upstream ports/schemes/owners, original takeover txID, and drift-blocked lines).
// - Reconnects ONLY to the EXACT original fixed node / upstream with 3s -> 8s -> 20s backoff (max 3 attempts).
// - NEVER switches country, NEVER switches node, NEVER switches VPN, NEVER falls back direct,
//   NEVER runs after manual stop, confirmed exit drift, proxy hijack, config mutation, or in candidate mode.

enum ReconnectTrigger: String, Codable, Equatable {
  case coreCrash = "core_crash"
  case listenerFailed = "listener_failed"
  case sleepWake = "sleep_wake"
  case pathChange = "path_change"
  case upstreamDown = "upstream_down"

  var label: String {
    switch self {
    case .coreCrash: return "独立内核异常退出"
    case .listenerFailed: return "本机监听异常退出"
    case .sleepWake: return "系统睡眠唤醒"
    case .pathChange: return "网络路径变化"
    case .upstreamDown: return "原上游端口断开"
    }
  }
}

enum ReconnectPhase: String, Codable, Equatable {
  case idle = "idle"
  case sleeping = "sleeping"
  case waitingRetry = "waiting_retry"
  case attempting = "attempting"
  case exhausted = "exhausted"
  case suppressed = "suppressed"
}

struct FrozenRouteIntent: Equatable {
  let operatingMode: String               // "subscription" | "port"
  let wasOwnedTakeover: Bool
  let takeoverTxID: String?
  let sourceIDs: [String]
  let pins: [Binding?]                    // indices 0..<3
  let countries: [String: String]
  let expectedBaseline: [String: ExitPair]
  let upstreamBindings: [Int: UpstreamSpec]
  let upstreamOwners: [Int: PortOwner]
  let baselineRevision: Int
  let profileFingerprint: String
  let driftBlockedLines: Set<Int>
  let manualDirectLines: Set<Int>

  static func fingerprint(for profile: Profile, sourceIDs: [String]) -> String {
    var payload = [String]()
    payload.append("mode=" + (profile.operatingMode ?? "subscription"))
    payload.append("dual=" + String(profile.dual == true))
    payload.append("primary=" + String(profile.primaryUpstreamPort ?? 0))
    payload.append("src=" + sourceIDs.joined(separator: ","))
    for i in 0..<3 {
      let id = groups[i]
      payload.append("cc[\(i)]=" + (profile.countries?[id] ?? ""))
      payload.append("pin[\(i)]=" + (profile.pins[i]?.name ?? "") + ":" + (profile.pins[i]?.identity ?? ""))
      payload.append("up[\(i)]=" + String(profile.upstreamPorts?[id] ?? 0))
    }
    let joined = payload.joined(separator: "|")
    return SHA256.hash(data: Data(joined.utf8)).map { String(format: "%02x", $0) }.joined()
  }
}

protocol ReconnectClock: AnyObject {
  var now: Date { get }
  func schedule(after seconds: TimeInterval, _ block: @escaping () -> Void) -> () -> Void
}

final class LiveReconnectClock: ReconnectClock {
  var now: Date { Date() }
  func schedule(after seconds: TimeInterval, _ block: @escaping () -> Void) -> () -> Void {
    let item = DispatchWorkItem(block: block)
    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(Int(max(0, seconds) * 1000)), execute: item)
    return { item.cancel() }
  }
}

struct UpstreamWaitJob {
  let port: Int
  var lines: Set<Int>
  let oldOwner: PortOwner
  let intentFingerprint: String
  let expectedBaseline: [String: ExitPair]
  var attempt: Int
  var cancelTimer: (() -> Void)?
}

final class ReconnectController {
  static let backoffSchedule: [TimeInterval] = [3, 8, 20]
  static let maxAttempts = 3

  var clock: ReconnectClock
  private(set) var phase: ReconnectPhase = .idle
  private(set) var frozenIntent: FrozenRouteIntent?
  private(set) var trigger: ReconnectTrigger?
  private(set) var attempt: Int = 0
  private(set) var nextRetryAt: Date?
  private(set) var statusText: String = ""
  private(set) var lastError: String = ""
  private(set) var driftSuppressed: Bool = false
  private(set) var driftSuppressedLines = Set<Int>()
  private(set) var historyDelays = [TimeInterval]()
  private(set) var totalAttemptsRun = 0
  private var cancelScheduledWork: (() -> Void)?
  private var cancelPathDebounce: (() -> Void)?
  private var upstreamJobs = [Int: UpstreamWaitJob]()

  init(clock: ReconnectClock = LiveReconnectClock()) {
    self.clock = clock
  }

  var isPending: Bool {
    phase == .waitingRetry || phase == .attempting || !upstreamJobs.isEmpty
  }

  var isExhausted: Bool {
    phase == .exhausted
  }

  var canManualRetry: Bool {
    (phase == .exhausted || phase == .waitingRetry) && frozenIntent != nil && !driftSuppressed
  }

  func captureIntent(
    operatingMode: String,
    wasOwnedTakeover: Bool,
    takeoverTxID: String?,
    sourceIDs: [String],
    profile: Profile,
    upstreamBindings: [Int: UpstreamSpec],
    upstreamOwners: [Int: PortOwner],
    baselineRevision: Int,
    driftBlockedLines: Set<Int>,
    manualDirectLines: Set<Int>
  ) -> FrozenRouteIntent {
    let baseline = operatingMode == "port"
      ? (profile.upstreamBaseline ?? [:])
      : profile.independent.expected
    let intent = FrozenRouteIntent(
      operatingMode: operatingMode,
      wasOwnedTakeover: wasOwnedTakeover,
      takeoverTxID: takeoverTxID,
      sourceIDs: sourceIDs,
      pins: Array(profile.pins.prefix(3)),
      countries: profile.countries ?? [:],
      expectedBaseline: baseline,
      upstreamBindings: upstreamBindings,
      upstreamOwners: upstreamOwners,
      baselineRevision: baselineRevision,
      profileFingerprint: FrozenRouteIntent.fingerprint(for: profile, sourceIDs: sourceIDs),
      driftBlockedLines: driftBlockedLines.union(driftSuppressedLines),
      manualDirectLines: manualDirectLines)
    frozenIntent = intent
    return intent
  }

  func clearDriftLatch() {
    driftSuppressed = false
    driftSuppressedLines.removeAll()
  }

  func cancelAll(clearIntent: Bool = true, newPhase: ReconnectPhase = .idle, message: String = "") {
    cancelScheduledWork?()
    cancelScheduledWork = nil
    cancelPathDebounce?()
    cancelPathDebounce = nil
    for port in Array(upstreamJobs.keys) {
      upstreamJobs[port]?.cancelTimer?()
    }
    upstreamJobs.removeAll()
    attempt = 0
    nextRetryAt = nil
    trigger = nil
    if clearIntent { frozenIntent = nil }
    phase = newPhase
    statusText = message
    if newPhase == .idle { lastError = "" }
  }

  func noteUserStop() {
    cancelAll(clearIntent: true, newPhase: .idle, message: "")
  }

  func noteConfigChanged(currentFingerprint: String) {
    if let intent = frozenIntent, intent.profileFingerprint != currentFingerprint {
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "配置已修改，已取消原线路自动重连")
    }
    for (port, job) in upstreamJobs where job.intentFingerprint != currentFingerprint {
      job.cancelTimer?()
      upstreamJobs.removeValue(forKey: port)
    }
  }

  func noteDriftOrHijack(reason: String, lineIndex: Int? = nil, global: Bool = false) {
    if let lineIndex {
      driftSuppressedLines.insert(lineIndex)
    }
    if global {
      driftSuppressed = true
      cancelAll(clearIntent: true, newPhase: .suppressed, message: reason)
    } else if let lineIndex {
      // Cancel any upstream wait job covering this drift-blocked line.
      for (port, var job) in upstreamJobs where job.lines.contains(lineIndex) {
        job.lines.remove(lineIndex)
        if job.lines.isEmpty {
          job.cancelTimer?()
          upstreamJobs.removeValue(forKey: port)
        } else {
          upstreamJobs[port] = job
        }
      }
    }
  }

  // Called on willSleep BEFORE stop() clears plan! Preserves frozenIntent for didWake!
  func enterSleep(intent: FrozenRouteIntent?) {
    guard !RuntimeEnv.isCandidate, !driftSuppressed, let intent else { return }
    cancelScheduledWork?()
    cancelScheduledWork = nil
    cancelPathDebounce?()
    cancelPathDebounce = nil
    frozenIntent = intent
    trigger = .sleepWake
    attempt = 0
    nextRetryAt = nil
    phase = .sleeping
    statusText = "系统即将睡眠，唤醒后将自动恢复原固定线路"
  }

  // Called on didWake: resumes from `.sleeping` using preserved frozenIntent!
  func handleWake(
    isCandidate: Bool = RuntimeEnv.isCandidate,
    currentFingerprint: String,
    executeAttempt: @escaping (FrozenRouteIntent, Int) -> Void
  ) {
    guard !isCandidate, !driftSuppressed else { return }
    guard phase == .sleeping, let intent = frozenIntent else { return }
    guard intent.profileFingerprint == currentFingerprint else {
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "睡眠期间配置已修改，未自动重连")
      return
    }
    scheduleNextAttempt(intent: intent, trigger: .sleepWake, reason: "系统唤醒", executeAttempt: executeAttempt)
  }

  // Debounce brief network jitter (e.g. Wi-Fi micro-flap) before triggering pathChange stop/reconnect.
  func schedulePathChangeDebounce(delaySeconds: TimeInterval = 1.5, action: @escaping () -> Void) {
    cancelPathDebounce?()
    cancelPathDebounce = clock.schedule(after: delaySeconds) { [weak self] in
      self?.cancelPathDebounce = nil
      action()
    }
  }

  func triggerReconnect(
    intent: FrozenRouteIntent,
    trigger: ReconnectTrigger,
    reason: String,
    isCandidate: Bool = RuntimeEnv.isCandidate,
    currentFingerprint: String,
    executeAttempt: @escaping (FrozenRouteIntent, Int) -> Void
  ) {
    guard !isCandidate else { return }
    guard !driftSuppressed else {
      phase = .suppressed
      statusText = "存在已确认漂移或代理抢占，已禁止自动重连"
      return
    }
    guard intent.profileFingerprint == currentFingerprint else {
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "配置已变更，已取消自动重连")
      return
    }
    // Never auto-reconnect if ALL enabled lines were drift-blocked.
    let enabledCount = intent.operatingMode == "port"
      ? intent.upstreamBindings.count
      : intent.pins.compactMap { $0 }.count
    if enabledCount > 0 && intent.driftBlockedLines.count >= enabledCount {
      driftSuppressed = true
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "全部线路处于漂移阻断状态，禁止自动重连")
      return
    }
    frozenIntent = intent
    self.trigger = trigger
    scheduleNextAttempt(intent: intent, trigger: trigger, reason: reason, executeAttempt: executeAttempt)
  }

  private func scheduleNextAttempt(
    intent: FrozenRouteIntent,
    trigger: ReconnectTrigger,
    reason: String,
    executeAttempt: @escaping (FrozenRouteIntent, Int) -> Void
  ) {
    cancelScheduledWork?()
    cancelScheduledWork = nil
    if attempt >= Self.maxAttempts && intent.operatingMode != "subscription" {
      phase = .exhausted
      nextRetryAt = nil
      lastError = reason
      statusText = "自动重连失败（已尝试 \(Self.maxAttempts)/\(Self.maxAttempts) 次：\(reason)），请检查原节点后点击「重试原线路」"
      return
    }
    let nextAttempt = attempt + 1
    let delay = nextAttempt > Self.maxAttempts ? 60 : Self.backoffSchedule[nextAttempt - 1]
    attempt = nextAttempt
    historyDelays.append(delay)
    if historyDelays.count > 64 { historyDelays.removeFirst() }
    phase = .waitingRetry
    nextRetryAt = clock.now.addingTimeInterval(delay)
    statusText = "正在自动重连原固定线路（\(trigger.label) · 第 \(nextAttempt) 次，\(Int(delay)) 秒后尝试）"
    cancelScheduledWork = clock.schedule(after: delay) { [weak self] in
      guard let self, self.phase == .waitingRetry, let currentIntent = self.frozenIntent,
        currentIntent.profileFingerprint == intent.profileFingerprint,
        !self.driftSuppressed
      else { return }
      self.cancelScheduledWork = nil
      self.nextRetryAt = nil
      self.phase = .attempting
      self.totalAttemptsRun += 1
      self.statusText = "正在重新核验并恢复原固定线路（第 \(nextAttempt) 次）…"
      executeAttempt(currentIntent, nextAttempt)
    }
  }

  func onAttemptSucceeded() {
    cancelScheduledWork?()
    cancelScheduledWork = nil
    attempt = 0
    nextRetryAt = nil
    trigger = nil
    phase = .idle
    statusText = ""
    lastError = ""
  }

  func onAttemptFailed(
    error: String,
    fatalNoRetry: Bool,
    isCandidate: Bool = RuntimeEnv.isCandidate,
    currentFingerprint: String,
    executeAttempt: @escaping (FrozenRouteIntent, Int) -> Void
  ) {
    guard phase == .attempting || phase == .waitingRetry else { return }
    lastError = error
    if fatalNoRetry {
      driftSuppressed = true
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "恢复核验未通过（\(error)），已停止自动重连")
      return
    }
    guard !isCandidate, !driftSuppressed, let intent = frozenIntent,
      intent.profileFingerprint == currentFingerprint
    else {
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "状态已变化，停止自动重连")
      return
    }
    let trig = trigger ?? .coreCrash
    scheduleNextAttempt(intent: intent, trigger: trig, reason: error, executeAttempt: executeAttempt)
  }

  func retryNow(
    isCandidate: Bool = RuntimeEnv.isCandidate,
    currentFingerprint: String,
    executeAttempt: @escaping (FrozenRouteIntent, Int) -> Void
  ) throws {
    guard !isCandidate else { throw Problem("候选隔离模式不运行自动重连") }
    guard !driftSuppressed else { throw Problem("存在确认漂移或外部抢占，请先核实出口后再手动启动") }
    guard let intent = frozenIntent else { throw Problem("没有可重试的原固定线路记录") }
    guard intent.profileFingerprint == currentFingerprint else {
      cancelAll(clearIntent: true, newPhase: .suppressed, message: "配置已修改，请手动启动新配置")
      throw Problem("配置已修改，请直接点击「接管代理」启动")
    }
    cancelScheduledWork?()
    cancelScheduledWork = nil
    attempt = 1
    phase = .attempting
    totalAttemptsRun += 1
    statusText = "正在手动重试原固定线路…"
    executeAttempt(intent, 1)
  }

  // Per-group upstream-down recovery (port mode): waits for the EXACT original port & owner to reappear
  // without touching other healthy groups!
  func scheduleUpstreamPortWait(
    port: Int,
    lines: Set<Int>,
    oldOwner: PortOwner,
    intentFingerprint: String,
    expectedBaseline: [String: ExitPair],
    isCandidate: Bool = RuntimeEnv.isCandidate,
    onCheckPort: @escaping (Int, Set<Int>, PortOwner, Int) -> UpstreamRetryOutcome
  ) {
    guard !isCandidate, !driftSuppressed, !lines.isEmpty else { return }
    let allowedLines = lines.subtracting(driftSuppressedLines)
    guard !allowedLines.isEmpty else { return }
    if var existing = upstreamJobs[port] {
      existing.cancelTimer?()
      existing = UpstreamWaitJob(
        port: port, lines: existing.lines.union(allowedLines), oldOwner: oldOwner,
        intentFingerprint: intentFingerprint, expectedBaseline: expectedBaseline,
        attempt: existing.attempt, cancelTimer: nil)
      upstreamJobs[port] = existing
    } else {
      upstreamJobs[port] = UpstreamWaitJob(
        port: port, lines: allowedLines, oldOwner: oldOwner,
        intentFingerprint: intentFingerprint, expectedBaseline: expectedBaseline,
        attempt: 0, cancelTimer: nil)
    }
    advanceUpstreamJob(port: port, onCheckPort: onCheckPort)
  }

  enum UpstreamRetryOutcome: Equatable {
    case recovered
    case stillDown(String)
    case fatalAbort(String) // Different process took port, multi-listener conflict, drift, config changed!
  }

  private func advanceUpstreamJob(
    port: Int,
    onCheckPort: @escaping (Int, Set<Int>, PortOwner, Int) -> UpstreamRetryOutcome
  ) {
    guard var job = upstreamJobs[port] else { return }
    if job.attempt >= Self.maxAttempts {
      upstreamJobs.removeValue(forKey: port)
      phase = .exhausted
      lastError = "原上游端口 :\(port) 经 \(Self.maxAttempts) 次重试仍未恢复"
      statusText = "原上游端口 :\(port) 恢复失败（已尝试 \(Self.maxAttempts)/\(Self.maxAttempts) 次），请检查原客户端后点击「恢复本组」"
      return
    }
    let nextAttempt = job.attempt + 1
    let delay = Self.backoffSchedule[min(nextAttempt - 1, Self.backoffSchedule.count - 1)]
    job.attempt = nextAttempt
    historyDelays.append(delay)
    statusText = "等待原上游端口 :\(port) 恢复（第 \(nextAttempt)/\(Self.maxAttempts) 次，\(Int(delay)) 秒后复查）"
    job.cancelTimer = clock.schedule(after: delay) { [weak self] in
      guard let self, let liveJob = self.upstreamJobs[port] else { return }
      self.totalAttemptsRun += 1
      let outcome = onCheckPort(port, liveJob.lines, liveJob.oldOwner, nextAttempt)
      switch outcome {
      case .recovered:
        self.upstreamJobs.removeValue(forKey: port)
        if self.upstreamJobs.isEmpty && self.phase != .attempting && self.phase != .waitingRetry {
          self.phase = .idle
          self.statusText = ""
          self.lastError = ""
        }
      case .fatalAbort(let why):
        self.upstreamJobs.removeValue(forKey: port)
        self.phase = .suppressed
        self.lastError = why
        self.statusText = why
      case .stillDown(let why):
        self.lastError = why
        self.advanceUpstreamJob(port: port, onCheckPort: onCheckPort)
      }
    }
    upstreamJobs[port] = job
  }
}
