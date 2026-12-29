#!/bin/bash
# GitHub Release 发布脚本（默认严格 DRY-RUN，绝不自动对外推送或发布！）
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="aluoaction-ai/app-exit-router"
VERSION="${1:-1.10.16}"
TAG="macos-v${VERSION}"
ZIP_PATH="$ROOT/out/IPExitStabilizer-macOS-arm64-v${VERSION}.zip"
SHA_PATH="${ZIP_PATH}.sha256"
SIG_PATH="${ZIP_PATH}.sig"
EXECUTE=0
CONFIRM=0

shift || true
while [[ $# -gt 0 ]]; do
  case "$1" in
    --execute) EXECUTE=1; shift ;;
    --confirm-publish) CONFIRM=1; shift ;;
    *) echo "未知参数: $1"; exit 2 ;;
  esac
done

echo "=== GitHub Release 预检 ($REPO · $TAG) ==="
[[ -f "$ZIP_PATH" ]] || { echo "FAIL: 缺少正式包: $ZIP_PATH"; exit 1; }
[[ -f "$SHA_PATH" ]] || { echo "FAIL: 缺少摘要文件: $SHA_PATH"; exit 1; }

if [[ "$EXECUTE" -eq 0 || "$CONFIRM" -eq 0 ]]; then
  "$ROOT/scripts/verify_package.sh" "$ZIP_PATH" --expected-version "$VERSION" --expected-mode release
  echo ""
  echo "[DRY-RUN] 未执行任何 Git 推送或 GitHub Release 发布。"
  echo "若已完成正式签名并确认发布，请人工依次执行："
  echo "  1) $ROOT/scripts/sign_release.sh \"$ZIP_PATH\""
  echo "  2) $0 $VERSION --execute --confirm-publish"
  exit 0
fi

# Formal publish requires verified signature + gh CLI
"$ROOT/scripts/verify_package.sh" "$ZIP_PATH" --expected-version "$VERSION" --expected-mode release --require-sig
command -v gh >/dev/null 2>&1 || { echo "FAIL: 未安装 gh CLI"; exit 1; }
NOTES_FILE="$ROOT/docs/CHANGELOG_${VERSION//./}.md"
if [[ "$VERSION" =~ ^1\.10\.([0-9]+)$ ]]; then
  printf -v NOTES_FILE '%s/docs/CHANGELOG_11%02d.md' "$ROOT" "$((10#${BASH_REMATCH[1]}))"
fi
[[ -f "$NOTES_FILE" ]] || { echo "FAIL: 缺少对应版本的发布说明"; exit 1; }
gh release create "$TAG" "$ZIP_PATH" "$SIG_PATH" "$SHA_PATH" \
  --repo "$REPO" \
  --title "IP出口稳定器 macOS arm64 v${VERSION}" \
  --notes-file "$NOTES_FILE" \
  --verify-tag --latest=false
echo "已发布 $REPO $TAG"
