import Foundation
import CryptoKit

// Opt-in integration test. The official archive remains in memory and is never executed.
@main struct UpdateCheck {
  static func main() {
    do {
      let candidate = try MacUpdate.latest()
      let data = try Online.fetch(Online.validate(candidate.url), asset: true)
      let digest = SHA256.hash(data: data).map {String(format: "%02x", $0)}.joined()
      guard data.count == candidate.size, "sha256:" + digest == candidate.digest else {
        throw Problem("GitHub 资产摘要不一致")
      }
      if candidate.signed {
        let signature = try Online.fetch(Online.validate(candidate.url + ".sig"), asset: true)
        try candidate.verify(data, signature)
      }
      print("PASS macOS arm64", candidate.version, "size and SHA256 verified, signature present", candidate.signed)
    } catch {
      print((error as? Problem)?.errorDescription ?? "无法校验 Mac 安装包")
      exit(1)
    }
  }
}
