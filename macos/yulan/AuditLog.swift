import Darwin
import Foundation

// Bounded, rotating, strictly allowlisted audit trail.
// Every field is a closed enum or bounded integer/boolean; free-form strings cannot be recorded.
enum AuditSource: String {
  case uiButton = "ui_button"
  case menu = "menu"
  case quit = "quit"
  case tick = "tick"
  case startup = "startup"
  case systemEvent = "system_event"
  case probe = "probe"
  case update = "update"
  case `internal` = "internal"
}

enum AuditAction: String {
  case startRequest = "start_request"
  case startOK = "start_ok"
  case startFail = "start_fail"
  case stop = "stop"
  case rollback = "rollback"
  case release = "release"
  case lineFailover = "line_failover"
  case fallbackSkipped = "fallback_skipped"
  case manualSwitch = "manual_switch"
  case groupBlock = "group_block"
  case groupRecover = "group_recover"
  case probeTimeout = "probe_timeout"
  case probeRetry = "probe_retry"
  case ipDrift = "ip_drift"
  case countryDrift = "country_drift"
  case pathChange = "path_change"
  case sleepWake = "sleep_wake"
  case proxyHijack = "proxy_hijack"
  case coreExit = "core_exit"
  case upstreamChange = "upstream_change"
  case manualDirect = "manual_direct"
  case presetSave = "preset_save"
  case presetDraft = "preset_draft"
  case sourceSwitch = "source_switch"
  case dualToggle = "dual_toggle"
  case promote = "promote"
  case modeSwitch = "mode_switch"
  case thirdPartyWriteBlocked = "third_party_write_blocked"
  case legacyRestorePrompt = "legacy_restore_prompt"
  case updateCheck = "update_check"
  case updateInstall = "update_install"
  case updateRollback = "update_rollback"
  case updateActivated = "update_activated"
  case updateAutoCheck = "update_auto_check"
  case updateAutoDownload = "update_auto_download"
  case reconnectScheduled = "reconnect_scheduled"
  case reconnectSucceeded = "reconnect_succeeded"
  case reconnectExhausted = "reconnect_exhausted"
  case leaseExpired = "lease_expired"
}

enum AuditState: String {
  case idle = "idle"
  case starting = "starting"
  case startingLocal = "starting_local"
  case startingOwned = "starting_owned"
  case owned = "owned"
  case ownedDegraded = "owned_degraded"
  case localActive = "local_active"
  case localDegraded = "local_degraded"
  case externalTun = "external_tun"
  case externalAlert = "external_alert"
  case recovery = "recovery"
  case flowing = "flowing"
  case warning = "warning"
  case blocked = "blocked"
  case expired = "expired"
  case proxied = "proxied"
  case direct = "direct"
  case draft = "draft"
  case cancelled = "cancelled"
  case portMode = "port"
  case subscriptionMode = "subscription"
  case pendingSwitch = "pending_switch"
  case completed = "completed"
  case rollbackFailed = "rollback_failed"
}

enum AuditErrorCode: String {
  case none = "none"
  case stopped = "stopped"
  case userStop = "user_stop"
  case userCancel = "user_cancel"
  case appQuit = "app_quit"
  case startFailed = "start_failed"
  case installFailed = "install_failed"
  case restoreFailed = "restore_failed"
  case legacyReceiptHeld = "legacy_receipt_held"
  case pathChange = "path_change"
  case sleepWake = "sleep_wake"
  case proxyHijack = "proxy_hijack"
  case coreOrLeaseLost = "core_or_lease_lost"
  case probeFailed = "probe_failed"
  case incompleteProbe = "incomplete_probe"
  case timeout1 = "timeout_1"
  case timeout2 = "timeout_2"
  case timeoutLimit = "timeout_limit"
  case drift = "drift"
  case ipDrift = "ip_drift"
  case countryDrift = "country_drift"
  case driftTimeout = "drift_timeout"
  case handoffDrift = "handoff_drift"
  case baselineMismatch = "baseline_mismatch"
  case countryMismatch = "country_mismatch"
  case persistFailed = "persist_failed"
  case leaseExpired = "lease_expired"
  case upstreamDown = "upstream_down"
  case upstreamReplaced = "upstream_replaced"
  case upstreamOwnerUnknown = "upstream_owner_unknown"
  case upstreamConflict = "upstream_conflict"
  case readonlyAlert = "readonly_alert"
  case thirdPartyBlocked = "third_party_blocked"
  case updateProxyMissing = "update_proxy_missing"
  case updateProxyChanged = "update_proxy_changed"
  case updateVerifyFailed = "update_verify_failed"
  case updateInstallFailed = "update_install_failed"
  case updateDaemonRollback = "update_daemon_rollback"
  case updateRollbackFailed = "update_rollback_failed"
  case rollbackUnsafeRefused = "rollback_unsafe_refused"
  case unknown = "unknown"
}

final class AuditLog {
  private let queue = DispatchQueue(label: "router.audit-log")
  private let dir: URL
  private let maxBytes = 262_144
  private var seq = 0
  private let enabled: Bool
  private var recent = [[String: Any]]()

  init(directory: URL, enabled: Bool) {
    self.dir = directory
    self.enabled = enabled
  }

  private var file: URL { dir.appendingPathComponent("events.jsonl") }
  private var rotated: URL { dir.appendingPathComponent("events.jsonl.1") }

  func record(
    source: AuditSource,
    action: AuditAction,
    fromState: AuditState,
    toState: AuditState,
    rollbackEligible: Bool = false,
    errorCode: AuditErrorCode = .none,
    triggerCode: AuditErrorCode? = nil,
    sampleAgeSec: Int? = nil,
    sameBaseline: Bool? = nil,
    lineIndex: Int? = nil,
    port: Int? = nil
  ) {
    let ts = ISO8601DateFormatter().string(from: Date())
    queue.sync {
      seq += 1
      var entry: [String: Any] = [
        "ts": ts,
        "seq": seq,
        "source": source.rawValue,
        "action": action.rawValue,
        "from_state": fromState.rawValue,
        "to_state": toState.rawValue,
        "rollback_eligible": rollbackEligible,
        "error_code": errorCode.rawValue,
      ]
      if let triggerCode { entry["trigger_code"] = triggerCode.rawValue }
      if let sampleAgeSec { entry["sample_age_sec"] = max(0, sampleAgeSec) }
      if let sameBaseline { entry["same_baseline"] = sameBaseline }
      if let lineIndex, (0..<3).contains(lineIndex) { entry["line_index"] = lineIndex }
      if let port, (1...65535).contains(port) { entry["port"] = port }
      recent.insert(entry, at: 0)
      if recent.count > 60 { recent.removeLast(recent.count - 60) }
      guard enabled, let data = try? JSONSerialization.data(withJSONObject: entry, options: [.sortedKeys]) else {
        return
      }
      var line = data
      line.append(0x0A)
      writeLineLocked(line)
    }
  }

  func snapshot(limit: Int = 40) -> [[String: Any]] {
    queue.sync { Array(recent.prefix(max(1, min(limit, 60)))) }
  }

  private func writeLineLocked(_ line: Data) {
    // Use dir_fd + O_DIRECTORY | O_NOFOLLOW traversal, verify 0700/0600, UID, st_nlink == 1, and fchmod return.
    // Normalize macOS system root aliases (/var -> /private/var, /tmp -> /private/tmp) only;
    // every user/app path component is strictly traversed with O_DIRECTORY | O_NOFOLLOW.
    let rawPath = dir.path
    guard rawPath.hasPrefix("/") else { return }
    let path: String
    if rawPath.hasPrefix("/var/") {
      path = "/private" + rawPath
    } else if rawPath.hasPrefix("/tmp/") {
      path = "/private" + rawPath
    } else {
      path = rawPath
    }
    let dFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW
    var dfd = open("/", dFlags)
    guard dfd >= 0 else { return }
    defer { close(dfd) }
    let components = URL(fileURLWithPath: path).pathComponents.filter { $0 != "/" && $0 != "." }
    if components.contains("..") { return }
    for (idx, comp) in components.enumerated() {
      var nxt = openat(dfd, comp, dFlags)
      if nxt < 0 && idx == components.count - 1 && errno == ENOENT {
        if mkdirat(dfd, comp, 0o700) == 0 {
          nxt = openat(dfd, comp, dFlags)
        }
      }
      if nxt < 0 { return }
      close(dfd)
      dfd = nxt
    }
    var dst = stat()
    guard fstat(dfd, &dst) == 0,
      (dst.st_mode & S_IFMT) == S_IFDIR,
      dst.st_uid == getuid()
    else { return }
    if (dst.st_mode & 0o077) != 0 {
      guard fchmod(dfd, 0o700) == 0 else { return }
    }
    var fst = stat()
    if fstatat(dfd, "events.jsonl", &fst, AT_SYMLINK_NOFOLLOW) == 0 {
      guard (fst.st_mode & S_IFMT) == S_IFREG, fst.st_uid == getuid(), fst.st_nlink == 1 else { return }
      // Ensure existing log file is strictly 0600 BEFORE rotation (P2-04).
      let chkFd = openat(dfd, "events.jsonl", O_RDONLY | O_NOFOLLOW)
      guard chkFd >= 0 else { return }
      var cst = stat()
      let chkOK = fstat(chkFd, &cst) == 0
        && (cst.st_mode & S_IFMT) == S_IFREG
        && cst.st_uid == getuid()
        && cst.st_nlink == 1
        && fchmod(chkFd, 0o600) == 0
      close(chkFd)
      guard chkOK else { return }
      if Int(cst.st_size) + line.count > maxBytes {
        var rst = stat()
        if fstatat(dfd, "events.jsonl.1", &rst, AT_SYMLINK_NOFOLLOW) == 0 {
          guard (rst.st_mode & S_IFMT) == S_IFREG, rst.st_uid == getuid(), rst.st_nlink == 1 else { return }
          guard unlinkat(dfd, "events.jsonl.1", 0) == 0 else { return }
        }
        guard renameat(dfd, "events.jsonl", dfd, "events.jsonl.1") == 0 else { return }
        _ = fsync(dfd)
      }
    }
    let fd = openat(dfd, "events.jsonl", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { return }
    defer { close(fd) }
    var openSt = stat()
    guard fstat(fd, &openSt) == 0,
      (openSt.st_mode & S_IFMT) == S_IFREG,
      openSt.st_uid == getuid(),
      openSt.st_nlink == 1,
      fchmod(fd, 0o600) == 0
    else { return }
    line.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { return }
      var written = 0
      while written < raw.count {
        let n = write(fd, base.advanced(by: written), raw.count - written)
        if n <= 0 { break }
        written += n
      }
    }
  }
}
