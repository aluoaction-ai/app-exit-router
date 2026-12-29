#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
target="$PWD/out/guard_1115"
mkdir -p "$target"
sources=()
for file in yulan/*.swift; do
  [[ "$file" == yulan/main.swift ]] || sources+=("$file")
done
swiftc -swift-version 5 -target arm64-apple-macos13.0 -module-cache-path "$target/Modules" \
  -D OFFLINE_GUARD_TESTS -import-objc-header Owner.h Relay.swift Handshake.swift Router.swift \
  "${sources[@]}" GuardChecks.swift -o "$target/GuardChecks"
TMPDIR="$target" ROUTER_TEST_PORT=36792 "$target/GuardChecks" --isolated-tests
