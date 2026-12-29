import Foundation

// Full GitHub background auto-update coordinator (Section 3):
// - Default enabled, ~60s startup stability delay, then every 6 hours, plus wake-time reassessment.
// - Modes: notify_only | auto_download | auto_install (default).
// - Single-flight mutex, silent offline deferral, GitHub rate-limit exponential backoff, download retry.
// - Strictly shares the exact same verified UpdateTransportContext as manual GUI & CLI update checks.

enum AutoUpdateMode: String, Codable, Equatable {
  case notifyOnly = "notify_only"
  case autoDownload = "auto_download"
  case autoInstall = "auto_install"

  var display: String {
    switch self {
    case .notifyOnly: return "仅通知"
    case .autoDownload: return "自动下载，手动安装"
    case .autoInstall: return "自动下载并安装（下次重启自动切换）"
    }
  }
}

protocol UpdateSchedulerClock: AnyObject {
  var now: Date { get }
  func schedule(after seconds: TimeInterval, _ block: @escaping () -> Void) -> () -> Void
}

final class LiveUpdateClock: UpdateSchedulerClock {
  var now: Date { Date() }
  func schedule(after seconds: TimeInterval, _ block: @escaping () -> Void) -> () -> Void {
    let item = DispatchWorkItem(block: block)
    let ms = Int(min(max(0, seconds), 86_400) * 1000)
    DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(ms), execute: item)
    return { item.cancel() }
  }
}

struct AutoUpdateSnapshot: Equatable {
  let enabled: Bool
  let mode: AutoUpdateMode
  let phase: UpdatePhase
  let inFlight: Bool
  let lastCheckAt: Int
  let lastCheckResult: String
  let lastCheckVersion: String
  let skippedVersion: String
  let downloadedVersion: String
  let rateLimitUntil: Int
  let notificationText: String
}

final class AutoUpdateCoordinator {
  static let defaultStartupDelay: TimeInterval = 60
  static let defaultInterval: TimeInterval = 6 * 3600
  static let wakeGraceDelay: TimeInterval = 30
  static let downloadRetryDelays: [TimeInterval] = [15, 60]

  var clock: UpdateSchedulerClock
  var startupDelay: TimeInterval
  var checkInterval: TimeInterval

  private(set) var inFlight = false
  private var deferredChecks = 0
  private(set) var phase: UpdatePhase = .idle
  private(set) var offered: MacUpdate?
  private(set) var offeredContext: UpdateTransportContext?
  private(set) var downloadedVersion: String?
  private(set) var downloadedArchivePath: URL?
  private(set) var notificationText: String = ""
  private(set) var rateLimitBackoffLevel = 0
  private(set) var rateLimitUntil: Date?
  private(set) var checkCount = 0
  private(set) var downloadRetryCount = 0
  private var requestSeq: UInt64 = 0
  private var cancelPeriodicTimer: (() -> Void)?
  private var cancelRetryTimer: (() -> Void)?

  // Injectable runners so isolated tests verify the REAL coordinator end-to-end without real GitHub calls.
  var resolveContext: (() throws -> UpdateTransportContext)?
  var validateContext: ((UpdateTransportContext) throws -> Void)?
  var fetchLatest: ((UpdateTransportContext, UpdateCancellationToken, Bool) throws -> MacUpdate)?
  var downloadArchive: ((MacUpdate, UpdateTransportContext, UpdateCancellationToken) throws -> Data)?
  var unpackArchive: ((MacUpdate, Data, UpdateTransportContext, UpdateCancellationToken) throws -> PendingUpdateRecord)?
  var isCandidateMode: () -> Bool = { RuntimeEnv.isCandidate }
  var getEnabled: () -> Bool = { true }
  var getMode: () -> AutoUpdateMode = { .autoInstall }
  var getSkippedVersion: () -> String? = { nil }
  var getLastCheckAt: () -> Int? = { nil }
  var getInstalledVersion: () -> String = { MacUpdate.current }
  var getStateDir: () -> URL = { RuntimeEnv.dataDirectoryURL }
  var onPersistCheckStatus: ((Int, String, String?) -> Void)?
  var onPendingRecordUpdated: ((PendingUpdateRecord) -> Void)?
  var onPhaseChanged: ((UpdatePhase, String) -> Void)?
  var onRegisterCancelToken: ((UpdateCancellationToken?) -> Void)?

  init(
    clock: UpdateSchedulerClock = LiveUpdateClock(),
    startupDelay: TimeInterval = defaultStartupDelay,
    checkInterval: TimeInterval = defaultInterval
  ) {
    self.clock = clock
    self.startupDelay = startupDelay
    self.checkInterval = checkInterval
  }

  func start() {
    cancelTimers()
    guard getEnabled(), !isCandidateMode() else { return }
    scheduleNextCheck(after: startupDelay)
  }

  func stop() {
    cancelTimers()
    requestSeq &+= 1
  }

  func cancelTimers() {
    cancelPeriodicTimer?()
    cancelPeriodicTimer = nil
    cancelRetryTimer?()
    cancelRetryTimer = nil
  }

  func applySettingsChanged() {
    if !getEnabled() {
      cancelTimers()
      return
    }
    if cancelPeriodicTimer == nil && !inFlight && !isCandidateMode() {
      scheduleNextCheck(after: checkInterval)
    }
  }

  func handleWake() {
    guard getEnabled(), !isCandidateMode(), !inFlight else { return }
    cancelPeriodicTimer?()
    cancelPeriodicTimer = nil
    if let rl = rateLimitUntil, clock.now < rl {
      let rem = max(Self.wakeGraceDelay, rl.timeIntervalSince(clock.now))
      scheduleNextCheck(after: rem)
      return
    }
    if let lastEpoch = getLastCheckAt(), lastEpoch > 0 {
      let elapsed = clock.now.timeIntervalSince1970 - TimeInterval(lastEpoch)
      if elapsed >= checkInterval {
        scheduleNextCheck(after: Self.wakeGraceDelay)
      } else {
        scheduleNextCheck(after: max(Self.wakeGraceDelay, checkInterval - elapsed))
      }
    } else {
      scheduleNextCheck(after: Self.wakeGraceDelay)
    }
  }

  private func scheduleNextCheck(after delay: TimeInterval) {
    cancelPeriodicTimer?()
    guard getEnabled(), !isCandidateMode() else { return }
    cancelPeriodicTimer = clock.schedule(after: max(0, delay)) { [weak self] in
      guard let self else { return }
      self.cancelPeriodicTimer = nil
      self.triggerCheck(manual: false)
    }
  }

  func clearNotification() {
    notificationText = ""
  }

  func triggerCheck(
    manual: Bool,
    completion: ((Result<(update: MacUpdate, available: Bool, ctx: UpdateTransportContext), Error>) -> Void)? = nil
  ) {
    // Single-flight guard: avoid overlapping checks or downloads.
    if inFlight {
      completion?(.failure(Problem("已有更新检查或下载任务正在进行")))
      return
    }
    if !manual {
      guard getEnabled(), !isCandidateMode() else { return }
      if let rl = rateLimitUntil, clock.now < rl {
        scheduleNextCheck(after: max(60, rl.timeIntervalSince(clock.now)))
        return
      }
      // If a pending update already blocks new installs, do not stack background downloads.
      switch MacUpdate.loadPendingState(in: getStateDir()) {
      case .loaded(let rec) where rec.blocksNewInstall:
        scheduleNextCheck(after: checkInterval)
        return
      case .corrupt:
        scheduleNextCheck(after: checkInterval)
        return
      default:
        break
      }
    }
    guard let resolveContext else {
      completion?(.failure(Problem("更新传输上下文未配置")))
      return
    }
    let ctx: UpdateTransportContext
    do {
      ctx = try resolveContext()
    } catch {
      let msg = (error as? Problem)?.errorDescription ?? "暂无可用代理，稍后重试"
      if !manual {
        // Silent deferral when offline or no authorized proxy — never spam popups!
        let ts = Int(clock.now.timeIntervalSince1970)
        // A switch at startup is temporary. Do not hide the actual cause
        // or postpone the first useful check for the entire six-hour period.
        let waits: [TimeInterval] = [30, 120, 600]
        let delay = deferredChecks < waits.count ? min(waits[deferredChecks], checkInterval) : checkInterval
        deferredChecks = min(deferredChecks + 1, waits.count)
        onPersistCheckStatus?(ts, "已延迟检查（" + String(Int(delay)) + " 秒后重试）· " + msg, nil)
        scheduleNextCheck(after: delay)
        return
      }
      onPhaseChanged?(.failed, msg)
      completion?(.failure(error))
      return
    }

    deferredChecks = 0
    inFlight = true
    checkCount += 1
    requestSeq &+= 1
    let mySeq = requestSeq
    phase = .checking
    onPhaseChanged?(.checking, "正在检查 GitHub macOS 正式版更新…")
    let cancelToken = UpdateCancellationToken()
    onRegisterCancelToken?(cancelToken)
    let installedVer = getInstalledVersion()
    let allowPreview = installedVer.contains("-preview.")

    let work = { [weak self] in
      guard let self else { return }
      let checkRes = Result { () throws -> MacUpdate in
        if let fetchLatest = self.fetchLatest {
          return try fetchLatest(ctx, cancelToken, allowPreview)
        }
        return try MacUpdate.latest(
          proxy: ctx.proxy,
          internalAuthPassword: ctx.internalAuthPassword,
          installedVersion: installedVer,
          allowPreviewChannel: allowPreview,
          preflightCheck: {
            try self.validateContext?(ctx)
          },
          cancelToken: cancelToken)
      }
      let finishOnMain = { [weak self] in
        guard let self else { return }
        self.onRegisterCancelToken?(nil)
        guard self.requestSeq == mySeq else {
          completion?(.failure(Problem("更新任务已被新请求取代")))
          return
        }
        let ts = Int(self.clock.now.timeIntervalSince1970)
        switch checkRes {
        case .failure(let error):
          self.inFlight = false
          let msg = (error as? Problem)?.errorDescription ?? "检查更新失败"
          let isRateLimit = msg.contains("限流") || msg.contains("403") || msg.contains("429")
          if isRateLimit {
            self.rateLimitBackoffLevel = min(self.rateLimitBackoffLevel + 1, 4)
            let backoffSec = TimeInterval([1800, 3600, 7200, 21600][self.rateLimitBackoffLevel - 1])
            self.rateLimitUntil = self.clock.now.addingTimeInterval(backoffSec)
            self.onPersistCheckStatus?(ts, "GitHub 限流，将在 \(Int(backoffSec / 60)) 分钟后自动重试", nil)
            if !manual { self.scheduleNextCheck(after: backoffSec) }
          } else {
            self.onPersistCheckStatus?(ts, manual ? "检查失败：\(msg)" : "后台检查暂未连通，已保留当前版本", nil)
            if !manual { self.scheduleNextCheck(after: self.checkInterval) }
          }
          self.phase = manual ? .failed : .idle
          self.onPhaseChanged?(self.phase, msg)
          completion?(.failure(error))
        case .success(let found):
          self.rateLimitBackoffLevel = 0
          self.rateLimitUntil = nil
          let isAvail = found.isAvailable(installedVersion: installedVer, allowPreviewChannel: allowPreview)
          let skipped = self.getSkippedVersion()
          let isSkipped = !manual && isAvail && skipped == found.version
          self.offered = isAvail ? found : nil
          self.offeredContext = isAvail ? ctx : nil
          if !isAvail {
            self.inFlight = false
            self.phase = .idle
            let text = found.signed ? "已是最新版本（v\(installedVer)）" : "发现 v\(found.version) 但缺少正式签名，已忽略"
            self.onPersistCheckStatus?(ts, text, found.version)
            self.onPhaseChanged?(.idle, text)
            if !manual { self.scheduleNextCheck(after: self.checkInterval) }
            completion?(.success((found, false, ctx)))
            return
          }
          if isSkipped {
            self.inFlight = false
            self.phase = .idle
            self.onPersistCheckStatus?(ts, "已跳过 v\(found.version)", found.version)
            self.onPhaseChanged?(.idle, "已跳过 v\(found.version)")
            self.scheduleNextCheck(after: self.checkInterval)
            completion?(.success((found, false, ctx)))
            return
          }
          self.phase = .available
          self.onPersistCheckStatus?(ts, "发现新版 v\(found.version)", found.version)
          self.onPhaseChanged?(.available, "发现可用新版本 v\(found.version)")
          if manual {
            self.inFlight = false
            completion?(.success((found, true, ctx)))
            return
          }
          // Automatic mode action: notify_only / auto_download / auto_install
          let mode = self.getMode()
          if mode == .notifyOnly {
            self.inFlight = false
            self.notificationText = "发现新版本 v\(found.version)，可点击「检查更新」下载安装"
            self.onPhaseChanged?(.available, self.notificationText)
            self.scheduleNextCheck(after: self.checkInterval)
            completion?(.success((found, true, ctx)))
            return
          }
          // Proceed directly into background silent download (and parallel staging if autoInstall)!
          self.downloadRetryCount = 0
          self.executeBackgroundDownload(
            update: found, ctx: ctx, mode: mode, seq: mySeq, completion: completion)
        }
      }
      if isolatedTestMode {
        finishOnMain()
      } else {
        DispatchQueue.main.async(execute: finishOnMain)
      }
    }

    if isolatedTestMode {
      work()
    } else {
      DispatchQueue.global(qos: .utility).async(execute: work)
    }
  }

  private func executeBackgroundDownload(
    update: MacUpdate,
    ctx: UpdateTransportContext,
    mode: AutoUpdateMode,
    seq: UInt64,
    completion: ((Result<(update: MacUpdate, available: Bool, ctx: UpdateTransportContext), Error>) -> Void)?
  ) {
    phase = .downloading
    onPhaseChanged?(.downloading, "正在后台静默下载并校验 v\(update.version)…")
    let cancelToken = UpdateCancellationToken()
    onRegisterCancelToken?(cancelToken)
    let stateDir = getStateDir()

    let work = { [weak self] in
      guard let self else { return }
      let outcome = Result { () throws -> (cacheURL: URL?, pending: PendingUpdateRecord?) in
        try self.validateContext?(ctx)
        let archive: Data
        if let dl = self.downloadArchive {
          archive = try dl(update, ctx, cancelToken)
        } else {
          archive = try update.download(
            proxy: ctx.proxy,
            internalAuthPassword: ctx.internalAuthPassword,
            preflightCheck: { try self.validateContext?(ctx) },
            cancelToken: cancelToken)
        }
        try self.validateContext?(ctx)
        if mode == .autoDownload {
          let cached = try update.saveVerifiedArchiveToCache(archive, in: stateDir)
          return (cached, nil)
        }
        let rec: PendingUpdateRecord
        if let unpackFn = self.unpackArchive {
          rec = try unpackFn(update, archive, ctx, cancelToken)
        } else {
          let parent = try Resident.installDirectory(Bundle.main.bundleURL.deletingLastPathComponent())
          rec = try update.unpack(
            archive, in: parent, stateDir: stateDir,
            preflightCheck: { try self.validateContext?(ctx) },
            cancelToken: cancelToken)
        }
        return (nil, rec)
      }
      let finishOnMain = { [weak self] in
        guard let self else { return }
        self.onRegisterCancelToken?(nil)
        guard self.requestSeq == seq else { return }
        self.inFlight = false
        let ts = Int(self.clock.now.timeIntervalSince1970)
        switch outcome {
        case .success(let res):
          self.downloadRetryCount = 0
          if let pending = res.pending {
            self.phase = pending.launchAgentUpdated ? .switchPending : .staged
            self.notificationText = "新版 v\(pending.version) 已并行安装完成，下次重启自动切换（或点击「立即更新并重启」）"
            self.onPendingRecordUpdated?(pending)
            self.onPersistCheckStatus?(ts, "已自动安装 v\(pending.version)，待重启切换", pending.version)
            self.onPhaseChanged?(self.phase, self.notificationText)
          } else if let cacheURL = res.cacheURL {
            self.downloadedVersion = update.version
            self.downloadedArchivePath = cacheURL
            self.phase = .available
            self.notificationText = "新版 v\(update.version) 已静默下载并校验完成，可随时手动安装"
            self.onPersistCheckStatus?(ts, "已自动下载 v\(update.version)，待手动安装", update.version)
            self.onPhaseChanged?(.available, self.notificationText)
          }
          self.scheduleNextCheck(after: self.checkInterval)
          completion?(.success((update, true, ctx)))
        case .failure(let error):
          let msg = (error as? Problem)?.errorDescription ?? "后台下载失败"
          let nonRetryable = msg.contains("签名") || msg.contains("摘要") || msg.contains("结构")
            || msg.contains("包标识") || msg.contains("arm64") || msg.contains("回滚未完成")
          if !nonRetryable && self.downloadRetryCount < Self.downloadRetryDelays.count {
            let delay = Self.downloadRetryDelays[self.downloadRetryCount]
            self.downloadRetryCount += 1
            self.phase = .available
            self.onPersistCheckStatus?(ts, "下载失败将自动重试（第 \(self.downloadRetryCount) 次）：\(msg)", update.version)
            self.cancelRetryTimer?()
            self.cancelRetryTimer = self.clock.schedule(after: delay) { [weak self] in
              guard let self, !self.inFlight, self.getEnabled() else { return }
              self.cancelRetryTimer = nil
              self.triggerCheck(manual: false)
            }
          } else {
            self.phase = msg.contains("回滚未完成") ? .rollbackFailed : .failed
            self.onPersistCheckStatus?(ts, "自动更新未完成（当前版本继续运行）：\(msg)", update.version)
            self.onPhaseChanged?(self.phase, msg)
            self.scheduleNextCheck(after: self.checkInterval)
          }
          completion?(.failure(error))
        }
      }
      if isolatedTestMode {
        finishOnMain()
      } else {
        DispatchQueue.main.async(execute: finishOnMain)
      }
    }

    if isolatedTestMode {
      work()
    } else {
      DispatchQueue.global(qos: .utility).async(execute: work)
    }
  }

  // Spawns a detached shell helper that waits for the current PID to terminate, then launches the verified new .app.
  static func spawnDetachedHandoffLauncher(waitForPID pid: pid_t, newAppURL: URL, extraArgs: [String] = []) throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/sh")
    let execPath = newAppURL.appendingPathComponent("Contents/MacOS/IPExitStabilizer").path
    let argFlag = extraArgs.contains("--background") ? "--background" : ""
    let script = #"""
      oldpid="$1"
      app="$2"
      bin="$3"
      flag="$4"
      i=0
      while [ "$i" -lt 100 ]; do
        if ! /bin/kill -0 "$oldpid" 2>/dev/null; then break; fi
        /bin/sleep 0.1
        i=$((i + 1))
      done
      if [ -n "$flag" ]; then
        /usr/bin/open -n "$app" --args "$flag" --activated-from-update || "$bin" "$flag" --activated-from-update >/dev/null 2>&1 &
      else
        /usr/bin/open -n "$app" --args --activated-from-update || "$bin" --activated-from-update >/dev/null 2>&1 &
      fi
      """#
    p.arguments = ["-c", script, "update-handoff", String(pid), newAppURL.path, execPath, argFlag]
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    try p.run()
  }
}
