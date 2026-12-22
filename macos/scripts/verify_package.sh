#!/bin/bash
# 发布包完整性、ZIP 结构、架构、codesign、SHA-256 及可选 Ed25519 签名校验脚本
set -eu

if [[ $# -lt 1 ]]; then
  echo "用法: $0 <zip_path> [--expected-version X.Y.Z] [--expected-build N] [--expected-mode release|candidate] [--require-sig]"
  exit 2
fi

ZIP_PATH="$1"
shift
EXP_VER=""
EXP_BUILD=""
EXP_MODE=""
REQUIRE_SIG=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --expected-version) EXP_VER="$2"; shift 2 ;;
    --expected-build) EXP_BUILD="$2"; shift 2 ;;
    --expected-mode) EXP_MODE="$2"; shift 2 ;;
    --require-sig) REQUIRE_SIG=1; shift ;;
    *) echo "未知参数: $1"; exit 2 ;;
  esac
done

[[ -f "$ZIP_PATH" ]] || { echo "FAIL: ZIP 不存在: $ZIP_PATH"; exit 1; }
SHA_PATH="${ZIP_PATH}.sha256"
SIG_PATH="${ZIP_PATH}.sig"

# 1. SHA-256 check
ACTUAL_SHA="$(shasum -a 256 "$ZIP_PATH" | awk '{print $1}')"
if [[ -f "$SHA_PATH" ]]; then
  (cd "$(dirname "$ZIP_PATH")" && shasum -a 256 -c "$(basename "$SHA_PATH")")
else
  echo "WARN: 缺少 .sha256 文件，实际 SHA-256 = $ACTUAL_SHA"
fi

# 2. Structural ZIP safety check (same rules as MacUpdate.validateZipEntries)
/usr/bin/python3 - "$ZIP_PATH" <<'PY'
import stat, sys, unicodedata, zipfile
zp = sys.argv[1]
with zipfile.ZipFile(zp, "r") as zf:
    infos = zf.infolist()
    assert 0 < len(infos) < 200, f"bad entry count: {len(infos)}"
    seen = set()
    total = 0
    for info in infos:
        name = info.filename
        assert not (info.flag_bits & 1), f"encrypted: {name}"
        assert name.startswith("IPExitStabilizer.app/"), f"bad prefix: {name}"
        assert not name.startswith("/") and "\\" not in name, f"bad slash: {name}"
        stripped = name.rstrip("/")
        parts = stripped.split("/")
        assert all(p not in ("", ".", "..") for p in parts), f"bad segment: {name}"
        assert not any(p.startswith("._") for p in parts), "AppleDouble metadata breaks updater manifest"
        mode = info.external_attr >> 16
        ft = stat.S_IFMT(mode)
        assert ft in (0, stat.S_IFREG, stat.S_IFDIR), f"symlink/special: {name}"
        norm = unicodedata.normalize("NFC", stripped).casefold()
        assert norm not in seen, f"duplicate: {name}"
        seen.add(norm)
        total += info.file_size
    assert total <= 120 * 1024 * 1024, f"too large: {total}"
    print(f"PASS ZIP structure: entries={len(infos)} uncompressed_bytes={total}")
PY

# 3. Extract into isolated temp dir & verify Info.plist, arm64, codesign
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
/usr/bin/ditto -x -k "$ZIP_PATH" "$TMP_DIR"
APP="$TMP_DIR/IPExitStabilizer.app"
[[ -d "$APP" ]] || { echo "FAIL: 解压缺少 IPExitStabilizer.app"; exit 1; }
plutil -lint "$APP/Contents/Info.plist"
EXEC="$APP/Contents/MacOS/IPExitStabilizer"
ARCHS="$(lipo -archs "$EXEC")"
[[ "$ARCHS" == *arm64* ]] || { echo "FAIL: 非 arm64 架构 ($ARCHS)"; exit 1; }
codesign --verify --deep --strict "$APP"

VER="$(plutil -extract RouterVersion raw "$APP/Contents/Info.plist")"
BUILD="$(plutil -extract CFBundleVersion raw "$APP/Contents/Info.plist")"
MODE="$(plutil -extract RouterBuildMode raw "$APP/Contents/Info.plist")"
BID="$(plutil -extract CFBundleIdentifier raw "$APP/Contents/Info.plist")"
PORT="$(plutil -extract RouterListenPort raw "$APP/Contents/Info.plist")"

if [[ -n "$EXP_VER" && "$VER" != "$EXP_VER" ]]; then echo "FAIL: 版本不符 ($VER != $EXP_VER)"; exit 1; fi
if [[ -n "$EXP_BUILD" && "$BUILD" != "$EXP_BUILD" ]]; then echo "FAIL: 构建号不符 ($BUILD != $EXP_BUILD)"; exit 1; fi
if [[ -n "$EXP_MODE" && "$MODE" != "$EXP_MODE" ]]; then echo "FAIL: 模式不符 ($MODE != $EXP_MODE)"; exit 1; fi

# 4. Optional / required Ed25519 signature check against pinned official public key
if [[ -f "$SIG_PATH" ]]; then
  swift - "$ZIP_PATH" "$SIG_PATH" <<'SWIFT'
import CryptoKit
import Foundation
let zipURL = URL(fileURLWithPath: CommandLine.arguments[1])
let sigURL = URL(fileURLWithPath: CommandLine.arguments[2])
let pubB64 = "hbU/nqsQt1ghmec/PS8TCjHYcnefOJvXUAXGTfSiIUQ="
let pub = try Curve25519.Signing.PublicKey(rawRepresentation: Data(base64Encoded: pubB64)!)
let data = try Data(contentsOf: zipURL)
let sig = try Data(contentsOf: sigURL)
let msg = Data((zipURL.lastPathComponent + "\n").utf8) + data
guard sig.count == 64, pub.isValidSignature(sig, for: msg) else {
  fputs("FAIL: Ed25519 签名校验失败\n", stderr); exit(1)
}
print("PASS Ed25519 signature verified against official public key")
SWIFT
elif [[ "$REQUIRE_SIG" -eq 1 ]]; then
  echo "FAIL: 缺少正式 Ed25519 签名文件: $SIG_PATH"
  exit 1
else
  echo "INFO: 未提供 .sig 文件（待正式签名授权后生成）"
fi

echo "PASS verify_package: file=$(basename "$ZIP_PATH") version=$VER build=$BUILD mode=$MODE bundle=$BID port=$PORT arch=$ARCHS sha256=$ACTUAL_SHA"
