import CryptoKit
import Darwin
import Foundation
import Security

// Secure macOS Keychain + local multi-subscription vault.
// - HTTPS subscription URLs and credentials are stored ONLY in macOS Keychain (never plaintext JSON/logs/argv).
// - Candidate & isolated test runs use an isolated in-memory secret store so production Keychain is never touched.
// - Refresh failure ALWAYS preserves the last valid cached node snapshot.
// - Never mutates or deletes any third-party VPN configuration file.

enum KeychainHealth: Equatable {
  case ok
  case pendingAuth(String)
  case unavailable(String)

  var code: String {
    switch self {
    case .ok: return "ok"
    case .pendingAuth: return "pending_auth"
    case .unavailable: return "unavailable"
    }
  }
}

protocol SecretStore: AnyObject {
  func save(account: String, secret: String) throws
  func read(account: String) throws -> String?
  func delete(account: String) throws
  func probeAccess() -> KeychainHealth
}

final class MemorySecretStore: SecretStore {
  private let lock = NSLock()
  private var items = [String: String]()
  var simulatedHealth: KeychainHealth = .ok

  func save(account: String, secret: String) throws {
    lock.lock(); defer { lock.unlock() }
    if case .pendingAuth(let msg) = simulatedHealth { throw Problem("钥匙串待授权：\(msg)") }
    if case .unavailable(let msg) = simulatedHealth { throw Problem("钥匙串不可用：\(msg)") }
    items[account] = secret
  }

  func read(account: String) throws -> String? {
    lock.lock(); defer { lock.unlock() }
    if case .pendingAuth(let msg) = simulatedHealth { throw Problem("钥匙串待授权：\(msg)") }
    if case .unavailable(let msg) = simulatedHealth { throw Problem("钥匙串不可用：\(msg)") }
    return items[account]
  }

  func delete(account: String) throws {
    lock.lock(); defer { lock.unlock() }
    items.removeValue(forKey: account)
  }

  func probeAccess() -> KeychainHealth {
    lock.lock(); defer { lock.unlock() }
    return simulatedHealth
  }
}

final class MacKeychainStore: SecretStore {
  let service: String
  init(service: String = RuntimeEnv.bundleID + ".subscriptions") {
    self.service = service
  }

  func save(account: String, secret: String) throws {
    guard !account.isEmpty, let data = secret.data(using: .utf8) else {
      throw Problem("凭据参数无效")
    }
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let attrs: [String: Any] = [
      kSecValueData as String: data,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    let updateStatus = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
    if updateStatus == errSecSuccess { return }
    if updateStatus == errSecItemNotFound {
      var addQuery = query
      addQuery[kSecValueData as String] = data
      addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
      guard addStatus == errSecSuccess else {
        if addStatus == errSecInteractionNotAllowed || addStatus == errSecAuthFailed {
          throw Problem("钥匙串需要授权才能保存订阅地址（代码 \(addStatus)）")
        }
        throw Problem("无法写入 macOS 钥匙串（代码 \(addStatus)）")
      }
      return
    }
    if updateStatus == errSecInteractionNotAllowed || updateStatus == errSecAuthFailed {
      throw Problem("钥匙串需要授权才能更新订阅地址（代码 \(updateStatus)）")
    }
    throw Problem("更新 macOS 钥匙串失败（代码 \(updateStatus)）")
  }

  func read(account: String) throws -> String? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    if status == errSecInteractionNotAllowed || status == errSecAuthFailed {
      throw Problem("钥匙串待授权，请解锁或允许访问后再刷新在线订阅")
    }
    guard status == errSecSuccess, let data = item as? Data,
      let text = String(data: data, encoding: .utf8)
    else {
      throw Problem("无法读取 macOS 钥匙串中的订阅地址（代码 \(status)）")
    }
    return text
  }

  func delete(account: String) throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw Problem("删除钥匙串条目失败（代码 \(status)）")
    }
  }

  func probeAccess() -> KeychainHealth {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: "__probe_health_sentinel__",
      kSecReturnAttributes as String: false,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess || status == errSecItemNotFound { return .ok }
    if status == errSecInteractionNotAllowed || status == errSecAuthFailed {
      return .pendingAuth("钥匙串待授权（代码 \(status)）")
    }
    return .unavailable("钥匙串访问受限（代码 \(status)）")
  }
}

struct SavedSubscriptionMeta: Codable, Equatable {
  let id: String
  var title: String
  var vendor: String
  let kind: String          // "https_online" | "local_file" | "saved_copy"
  var localFilePath: String? // Never stores HTTPS URL or credentials!
  var maskedHint: String    // Safe redacted display hint (e.g. "https://host/***")
  let createdAt: Int
  var updatedAt: Int
  var nodeCount: Int
  var isDefaultPrimary: Bool
  var lastRefreshError: String?
  var quotaText: String
  var expireText: String
  var quotaExhausted: Bool
}

struct SavedSubscriptionRecord {
  var meta: SavedSubscriptionMeta
  var nodes: [String: Node]

  func asSubscription(fallbackDir: URL) -> Subscription {
    let url = meta.localFilePath.map { URL(fileURLWithPath: $0) }
      ?? fallbackDir.appendingPathComponent("subs/\(meta.id).nodes.json")
    return Subscription(
      idOverride: meta.id,
      file: url,
      vendor: meta.vendor,
      title: meta.title,
      active: meta.isDefaultPrimary,
      nodes: nodes,
      quotaText: meta.quotaText,
      expireText: meta.expireText,
      quotaExhausted: meta.quotaExhausted,
      isSavedVault: true,
      kind: meta.kind,
      maskedHint: meta.maskedHint,
      lastRefreshError: meta.lastRefreshError ?? "")
  }
}

final class SubscriptionVault {
  let directory: URL
  let secretStore: SecretStore

  init(directory: URL, secretStore: SecretStore? = nil) {
    self.directory = directory
    if let secretStore {
      self.secretStore = secretStore
    } else if RuntimeEnv.isCandidate || isolatedTestMode || snapshot {
      self.secretStore = MemorySecretStore()
    } else {
      self.secretStore = MacKeychainStore()
    }
  }

  var indexFile: URL { directory.appendingPathComponent("subscriptions.json") }
  var subsDir: URL { directory.appendingPathComponent("subs") }

  func nodesFile(for id: String) -> URL {
    subsDir.appendingPathComponent("\(id).nodes.json")
  }

  static func maskHTTPS(_ url: URL) -> String {
    let host = url.host ?? "https"
    return "https://\(host)/***"
  }

  static func sanitizeTitle(_ raw: String, fallback: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      .replacingOccurrences(of: "\n", with: " ")
      .replacingOccurrences(of: "\r", with: " ")
    let limited = String(trimmed.prefix(48))
    return limited.isEmpty ? fallback : limited
  }

  static func writeStrict0600(_ data: Data, to dest: URL, in dir: URL) throws {
    try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let tmp = dir.appendingPathComponent(".\(dest.lastPathComponent).\(UUID().uuidString).tmp")
    defer { try? fm.removeItem(at: tmp) }
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Problem("无法安全创建订阅缓存文件") }
    var ok = true
    data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { ok = false; return }
      var off = 0
      while off < raw.count {
        let n = write(fd, base.advanced(by: off), raw.count - off)
        if n <= 0 { ok = false; break }
        off += n
      }
    }
    if ok { ok = (fchmod(fd, 0o600) == 0 && fsync(fd) == 0) }
    close(fd)
    guard ok, Darwin.rename(tmp.path, dest.path) == 0 else { throw Problem("订阅数据落盘失败") }
    let dfd = open(dir.path, O_RDONLY | O_DIRECTORY)
    if dfd >= 0 { _ = fsync(dfd); close(dfd) }
  }

  static func readStrict0600(from url: URL, maxBytes: Int = 8_388_608) throws -> Data? {
    var lst = stat()
    if lstat(url.path, &lst) != 0 {
      if errno == ENOENT { return nil }
      throw Problem("无法读取订阅文件属性")
    }
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { throw Problem("订阅文件不可安全打开或为符号链接") }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0,
      (st.st_mode & S_IFMT) == S_IFREG,
      st.st_uid == getuid(),
      st.st_nlink == 1,
      (st.st_mode & 0o077) == 0,
      st.st_size >= 0 && st.st_size <= maxBytes
    else { throw Problem("订阅文件类型、链接或权限异常") }
    var out = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while out.count <= maxBytes {
      let n = read(fd, &buf, buf.count)
      if n < 0 { throw Problem("读取订阅文件中断") }
      if n == 0 { break }
      out.append(contentsOf: buf.prefix(n))
    }
    return out
  }

  func loadIndex() throws -> [SavedSubscriptionMeta] {
    guard let data = try Self.readStrict0600(from: indexFile, maxBytes: 524_288) else {
      return []
    }
    return try JSONDecoder().decode([SavedSubscriptionMeta].self, from: data)
  }

  func saveIndex(_ list: [SavedSubscriptionMeta]) throws {
    let data = try JSONEncoder().encode(list)
    try Self.writeStrict0600(data, to: indexFile, in: directory)
  }

  func loadAll() -> (records: [SavedSubscriptionRecord], error: String?) {
    do {
      let metas = try loadIndex()
      var records = [SavedSubscriptionRecord]()
      for meta in metas {
        guard meta.id.range(of: "^[A-Za-z0-9_-]{8,64}$", options: .regularExpression) != nil else {
          continue
        }
        var loadedNodes: [String: Node] = [:]
        if let raw = try? Self.readStrict0600(from: nodesFile(for: meta.id)),
          let dict = try? JSONSerialization.jsonObject(with: raw) as? [String: Node]
        {
          loadedNodes = Subscription.usable(dict)
        }
        if loadedNodes.isEmpty, meta.kind == "local_file", let p = meta.localFilePath {
          if let parsed = try? readNodes(URL(fileURLWithPath: p), strict: true) {
            loadedNodes = Subscription.usable(parsed)
          }
        }
        records.append(SavedSubscriptionRecord(meta: meta, nodes: loadedNodes))
      }
      return (records, nil)
    } catch {
      return ([], (error as? Problem)?.errorDescription ?? "订阅库索引损坏")
    }
  }

  private func saveNodesCache(_ nodes: [String: Node], id: String) throws {
    let data = try JSONSerialization.data(withJSONObject: nodes, options: [.sortedKeys])
    try Self.writeStrict0600(data, to: nodesFile(for: id), in: subsDir)
  }

  func addOnlineHTTPS(
    title: String,
    vendor: String = "HTTPS 在线订阅",
    url: URL,
    importedNodes: [String: Node],
    makeDefaultPrimary: Bool = false
  ) throws -> SavedSubscriptionRecord {
    let checked = try Online.validate(url.absoluteString)
    let usable = Subscription.usable(importedNodes)
    guard !usable.isEmpty else { throw Problem("订阅中没有合规的 IPv4 节点") }
    let id = "sub_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    try secretStore.save(account: id, secret: checked.absoluteString)
    do {
      try saveNodesCache(usable, id: id)
      var list = try loadIndex()
      if makeDefaultPrimary || list.isEmpty {
        for idx in list.indices { list[idx].isDefaultPrimary = false }
      }
      let now = Int(Date().timeIntervalSince1970)
      let meta = SavedSubscriptionMeta(
        id: id,
        title: Self.sanitizeTitle(title, fallback: checked.host ?? "在线订阅"),
        vendor: Self.sanitizeTitle(vendor, fallback: "HTTPS 在线订阅"),
        kind: "https_online",
        localFilePath: nil,
        maskedHint: Self.maskHTTPS(checked),
        createdAt: now,
        updatedAt: now,
        nodeCount: usable.count,
        isDefaultPrimary: makeDefaultPrimary || list.isEmpty,
        lastRefreshError: nil,
        quotaText: "",
        expireText: "",
        quotaExhausted: false)
      list.append(meta)
      try saveIndex(list)
      return SavedSubscriptionRecord(meta: meta, nodes: usable)
    } catch {
      try? secretStore.delete(account: id)
      try? fm.removeItem(at: nodesFile(for: id))
      throw error
    }
  }

  func addLocalFile(
    title: String,
    vendor: String = "本地订阅",
    fileURL: URL,
    importedNodes: [String: Node],
    makeDefaultPrimary: Bool = false
  ) throws -> SavedSubscriptionRecord {
    let usable = Subscription.usable(importedNodes)
    guard !usable.isEmpty else { throw Problem("文件中没有合规的 IPv4 节点") }
    let id = "sub_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    try saveNodesCache(usable, id: id)
    var list = try loadIndex()
    if makeDefaultPrimary || list.isEmpty {
      for idx in list.indices { list[idx].isDefaultPrimary = false }
    }
    let now = Int(Date().timeIntervalSince1970)
    let meta = SavedSubscriptionMeta(
      id: id,
      title: Self.sanitizeTitle(title, fallback: fileURL.deletingPathExtension().lastPathComponent),
      vendor: Self.sanitizeTitle(vendor, fallback: "本地订阅"),
      kind: "local_file",
      localFilePath: fileURL.path,
      maskedHint: fileURL.lastPathComponent,
      createdAt: now,
      updatedAt: now,
      nodeCount: usable.count,
      isDefaultPrimary: makeDefaultPrimary || list.isEmpty,
      lastRefreshError: nil,
      quotaText: "",
      expireText: "",
      quotaExhausted: false)
    list.append(meta)
    try saveIndex(list)
    return SavedSubscriptionRecord(meta: meta, nodes: usable)
  }

  func rename(id: String, newTitle: String) throws -> SavedSubscriptionMeta {
    var list = try loadIndex()
    guard let idx = list.firstIndex(where: { $0.id == id }) else {
      throw Problem("找不到该已保存订阅")
    }
    list[idx].title = Self.sanitizeTitle(newTitle, fallback: list[idx].title)
    list[idx].updatedAt = Int(Date().timeIntervalSince1970)
    try saveIndex(list)
    return list[idx]
  }

  func setDefaultPrimary(id: String) throws -> SavedSubscriptionMeta {
    var list = try loadIndex()
    guard let idx = list.firstIndex(where: { $0.id == id }) else {
      throw Problem("找不到该已保存订阅")
    }
    for i in list.indices { list[i].isDefaultPrimary = (i == idx) }
    try saveIndex(list)
    return list[idx]
  }

  func remove(id: String) throws {
    var list = try loadIndex()
    guard let idx = list.firstIndex(where: { $0.id == id }) else {
      throw Problem("找不到该已保存订阅")
    }
    let removed = list.remove(at: idx)
    if removed.isDefaultPrimary && !list.isEmpty {
      list[0].isDefaultPrimary = true
    }
    try saveIndex(list)
    if removed.kind == "https_online" {
      try? secretStore.delete(account: id)
    }
    // NEVER delete third-party localFilePath; ONLY delete our own cached snapshot!
    try? fm.removeItem(at: nodesFile(for: id))
  }

  func readOnlineURL(id: String) throws -> URL {
    guard let raw = try secretStore.read(account: id), !raw.isEmpty else {
      throw Problem("钥匙串中未找到该在线订阅地址，请重新导入")
    }
    return try Online.validate(raw)
  }

  // Refresh success atomically replaces cached nodes; failure records error and PRESERVES previous valid nodes!
  func recordRefreshSuccess(id: String, importedNodes: [String: Node]) throws -> SavedSubscriptionRecord {
    let usable = Subscription.usable(importedNodes)
    guard !usable.isEmpty else {
      try? recordRefreshFailure(id: id, message: "刷新结果无合规节点，已保留上一份有效配置")
      throw Problem("刷新结果没有合规节点，已保留上一份有效配置")
    }
    var list = try loadIndex()
    guard let idx = list.firstIndex(where: { $0.id == id }) else {
      throw Problem("找不到该已保存订阅")
    }
    try saveNodesCache(usable, id: id)
    list[idx].nodeCount = usable.count
    list[idx].updatedAt = Int(Date().timeIntervalSince1970)
    list[idx].lastRefreshError = nil
    try saveIndex(list)
    return SavedSubscriptionRecord(meta: list[idx], nodes: usable)
  }

  func recordRefreshFailure(id: String, message: String) throws {
    var list = try loadIndex()
    guard let idx = list.firstIndex(where: { $0.id == id }) else { return }
    // Sanitize error so no URLs/credentials ever persist.
    let safe = String(message.replacingOccurrences(of: #"https?://\S+"#, with: "[URL已脱敏]", options: .regularExpression).prefix(120))
    list[idx].lastRefreshError = safe
    try saveIndex(list)
  }
}
