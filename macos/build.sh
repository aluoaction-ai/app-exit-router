#!/bin/bash
set -eu
cd "$(dirname "$0")"
export MACOSX_DEPLOYMENT_TARGET=13.0
app="out/IPExitStabilizer.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" out/router.iconset
swiftc -import-objc-header Owner.h Relay.swift Handshake.swift -swift-version 5 -O -target arm64-apple-macos13.0 Router.swift main.swift -o "$app/Contents/MacOS/IPExitStabilizer"
icon=../assets/app.png
[ -f "$icon" ] || icon=app.png
for i in 16 32 128 256 512; do
  sips -z "$i" "$i" "$icon" --out "out/router.iconset/icon_${i}x${i}.png" >/dev/null
  sips -z "$((2*i))" "$((2*i))" "$icon" --out "out/router.iconset/icon_${i}x${i}@2x.png" >/dev/null
done
iconutil -c icns out/router.iconset -o "$app/Contents/Resources/router.icns"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.aluoaction-ai.ip-exit-router</string>
<key>CFBundleName</key><string>IP出口稳定器</string>
<key>CFBundleExecutable</key><string>IPExitStabilizer</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>router</string>
<key>CFBundleShortVersionString</key><string>1.9.0</string>
<key>CFBundleVersion</key><string>190</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
codesign --force -s - "$app"
codesign --verify --strict "$app"
ditto -c -k --keepParent "$app" out/IPExitStabilizer-macOS-arm64-v1.9.0.zip
shasum -a 256 out/*.zip
