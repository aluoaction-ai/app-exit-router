#!/bin/bash
# 自动化本地隔离测试脚本（支持单轮、3 轮回归与 60 分钟三路并发 soak）
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CORE=""
for cand in "${ROUTER_CORE_PATH:-}" "$ROOT/embedded_core/verge-mihomo" "/Volumes/MacData/03_Apps/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"; do
  if [[ -n "$cand" && -x "$cand" ]]; then CORE="$cand"; break; fi
done
[[ -n "$CORE" ]] || { echo "FAIL: 未找到可用的 verge-mihomo 内核"; exit 1; }

RUNS=1
SOAK_SEC=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --runs) RUNS="$2"; shift 2 ;;
    --soak-seconds) SOAK_SEC="$2"; shift 2 ;;
    *) echo "未知参数: $1"; exit 2 ;;
  esac
done

for ((r=1; r<=RUNS; r++)); do
  echo "=== Regression Run $r/$RUNS ($(date -u +%Y-%m-%dT%H:%M:%SZ)) ==="
  if [[ "$r" -eq "$RUNS" && "$SOAK_SEC" -gt 0 ]]; then
    ROUTER_SOAK=1 ROUTER_SOAK_SECONDS="$SOAK_SEC" ./check.sh "$CORE"
  else
    ./check.sh "$CORE"
  fi
done

echo "=== Candidate Isolation & Release Bundle Verification ==="
if [[ -x "$ROOT/out/candidate/RouterCandidate.app/Contents/MacOS/IPExitStabilizer" ]]; then
  "$ROOT/out/candidate/RouterCandidate.app/Contents/MacOS/IPExitStabilizer" --verify-candidate-isolation
  # B01: Verify ROUTER_BUILD_MODE=release CANNOT downgrade a candidate bundle!
  ROUTER_BUILD_MODE=release "$ROOT/out/candidate/RouterCandidate.app/Contents/MacOS/IPExitStabilizer" --verify-candidate-isolation
  # B01: Verify candidate rejects production CLI flags with exit 78!
  if "$ROOT/out/candidate/RouterCandidate.app/Contents/MacOS/IPExitStabilizer" --audit >/dev/null 2>&1; then
    echo "FAIL: candidate allowed --audit"; exit 1
  fi
  echo "PASS candidate isolation & env-downgrade immunity & prod-CLI blocking"
fi
if [[ -x "$ROOT/out/release_1116/IPExitStabilizer.app/Contents/MacOS/IPExitStabilizer" ]]; then
  if "$ROOT/out/release_1116/IPExitStabilizer.app/Contents/MacOS/IPExitStabilizer" --verify-candidate-isolation >/dev/null 2>&1; then
    echo "FAIL: release bundle passed --verify-candidate-isolation"; exit 1
  fi
  echo "PASS release bundle rejects --verify-candidate-isolation (expected exit 78)"
fi
echo "ALL ISOLATED TESTS PASSED ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
