#!/bin/bash
# IP出口稳定器 macOS arm64 正式版与候选隔离包构建脚本（仅本地构建，绝不自动推送或发布）
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== 1. 构建正式版 1.10.10 (Build 11032) ==="
rm -f "$ROOT/out/IPExitStabilizer-macOS-arm64-v1.10.10.zip.sig"
./preview.sh

echo "=== 2. 构建候选隔离验证包 1.10.10-candidate (Build 11032) ==="
./preview.sh --candidate

echo "=== 3. 校验正式包与候选包完整性 ==="
./scripts/verify_package.sh "$ROOT/out/IPExitStabilizer-macOS-arm64-v1.10.10.zip" --expected-version 1.10.10 --expected-build 11032 --expected-mode release
./scripts/verify_package.sh "$ROOT/out/candidate/IPExitStabilizer-macOS-arm64-v1.10.10-candidate.zip" --expected-version 1.10.10 --expected-build 11032 --expected-mode candidate

echo "=== 构建完成（未推送、未发布、未签名生产私钥） ==="
