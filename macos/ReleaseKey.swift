import CryptoKit
import Darwin
// Maintainer CLI only. Never package the private key or pass it on the command line.
import Foundation

let keyURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
  "Library/Application Support/chukou_baohu/mac_signing/mac-update-v1.key")
let attrs = try FileManager.default.attributesOfItem(atPath: keyURL.path)
guard CommandLine.arguments.count == 2, attrs[.type] as? FileAttributeType == .typeRegular,
  attrs[.ownerAccountID] as? Int == Int(getuid()), attrs[.posixPermissions] as? Int == 384
else { exit(2) }
let file = URL(fileURLWithPath: CommandLine.arguments[1])
let signer = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(contentsOf: keyURL))
guard
  signer.publicKey.rawRepresentation.base64EncodedString()
    == "hbU/nqsQt1ghmec/PS8TCjHYcnefOJvXUAXGTfSiIUQ="
else { exit(3) }
let content = try Data(contentsOf: file)
let message = Data((file.lastPathComponent + "\n").utf8) + content
let sig = try signer.signature(for: message)
guard signer.publicKey.isValidSignature(sig, for: message) else { exit(4) }
try sig.write(to: file.appendingPathExtension("sig"), options: .withoutOverwriting)
print("Signed", file.lastPathComponent)
