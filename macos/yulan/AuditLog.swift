import Foundation

// Bounded, rotating, strictly redacted audit trail.
// Never records IPs, URLs, domains, node names, credentials, file paths, or config bodies.
enum AuditSource: String {
  case uiButton = "ui_button"
  case menu = "menu"
  case quit = "quit"
  case tick = "tick"
  case startup = "startup"
  case systemEvent = "system_event"
  case probe = "probe"
  case `internal` = "internal"
}

enum AuditAction: String {
  case startRequest = "start_request"
  case startOK = "start_ok"
  case startFail = "start_fail"
  case stop = "stop"
  case rollback = "rollback"
  case release = "release"
  case groupBlock = "group_block"
  case groupRecover = "group_recover"
  case probeTimeout = "probe_timeout"
  case probeRetry = "probe_retry"
  case ipDrift = "ip_drift"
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
    fromState: String,
    toState: String,
    rollbackEligible: Bool = false,
    errorCode: String = "none",
    sampleAgeSec: Int? = nil,
    sameBaseline: Bool? = nil,
    lineIndex: Int? = nil,
    port: Int? = nil
  ) {
    let safeError = sanitizeToken(errorCode)
    let safeFrom = sanitizeToken(fromState)
    let safeTo = sanitizeToken(toState)
    let ts = ISO8601DateFormatter().string(from: Date())
    queue.sync {
      seq += 1
      var entry: [String: Any] = [
        "ts": ts,
        "seq": seq,
        "source": source.rawValue,
        "action": action.rawValue,
        "from_state": safeFrom,
        "to_state": safeTo,
        "rollback_eligible": rollbackEligible,
        "error_code": safeError,
      ]
      if let sampleAgeSec { entry["sample_age_sec"] = max(0, sampleAgeSec) }
      if let sameBaseline { entry["same_baseline"] = sameBaseline }
      if let lineIndex { entry["line_index"] = lineIndex }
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

  private func sanitizeToken(_ raw: String) -> String {
    let allowed = raw.unicodeScalars.filter {
      ($0.value >= 97 && $0.value <= 122)
        || ($0.value >= 65 && $0.value <= 90)
        || ($0.value >= 48 && $0.value <= 57)
        || $0 == "_" || $0 == "-"
    }
    let text = String(String.UnicodeScalarView(allowed)).prefix(40)
    return text.isEmpty ? "unknown" : String(text)
  }

  private func writeLineLocked(_ line: Data) {
    do {
      try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      if let attrs = try? fm.attributesOfItem(atPath: file.path),
        let size = (attrs[.size] as? NSNumber)?.intValue,
        size + line.count > maxBytes
      {
        try? fm.removeItem(at: rotated)
        try? fm.moveItem(at: file, to: rotated)
      }
      if !fm.fileExists(atPath: file.path) {
        try line.write(to: file, options: .atomic)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        return
      }
      let handle = try FileHandle(forWritingTo: file)
      defer { try? handle.close() }
      try handle.seekToEnd()
      try handle.write(contentsOf: line)
    } catch {
      // Audit logging must never disrupt fail-closed proxy operations.
    }
  }
}
