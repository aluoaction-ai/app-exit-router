#!/bin/bash
# Ed25519 正式发布签名工具（维护者显式授权后执行；绝不输出私钥内容）
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ $# -lt 1 ]]; then
  echo "用法:"
  echo "  正式签名: $0 <IPExitStabilizer-macOS-arm64-vX.Y.Z.zip>"
  echo "  隔离自检: $0 --self-test-ephemeral <zip_path>"
  exit 2
fi

if [[ "$1" == "--self-test-ephemeral" ]]; then
  ZIP_PATH="${2:-}"
  [[ -f "$ZIP_PATH" ]] || { echo "FAIL: ZIP 不存在"; exit 2; }
  swift - "$ZIP_PATH" <<'SWIFT'
import CryptoKit
import Foundation
let zipURL = URL(fileURLWithPath: CommandLine.arguments[1])
let data = try Data(contentsOf: zipURL)
let priv = Curve25519.Signing.PrivateKey()
let msg = Data((zipURL.lastPathComponent + "\n").utf8) + data
let sig = try priv.signature(for: msg)
guard sig.count == 64, priv.publicKey.isValidSignature(sig, for: msg) else { exit(1) }
var tampered = data; tampered[0] ^= 0xff
guard !priv.publicKey.isValidSignature(sig, for: Data((zipURL.lastPathComponent + "\n").utf8) + tampered) else { exit(2) }
print("PASS ephemeral Ed25519 sign+verify self-test (production private key untouched)")
SWIFT
  exit 0
fi

ZIP_PATH="$1"
[[ -f "$ZIP_PATH" ]] || { echo "FAIL: 文件不存在: $ZIP_PATH"; exit 2; }
KEY_PATH="$HOME/Library/Application Support/chukou_baohu/mac_signing/mac-update-v1.key"
[[ -f "$KEY_PATH" ]] || { echo "FAIL: 未找到正式私钥文件（权限须 0600）: $KEY_PATH"; exit 3; }

echo "使用 ReleaseKey.swift 生成 Ed25519 独立签名（不会读取或输出私钥内容）..."
mkdir -p "$ROOT/out"
swiftc -O -target arm64-apple-macos13.0 "$ROOT/ReleaseKey.swift" -o "$ROOT/out/release-signer"
"$ROOT/out/release-signer" "$ZIP_PATH"
"$ROOT/scripts/verify_package.sh" "$ZIP_PATH" --require-sig
