#!/bin/bash
set -eu
cd "$(dirname "$0")"
export MACOSX_DEPLOYMENT_TARGET=13.0
version="1.10.6-preview.4"
short="1.10.6"
build=11022
app="out/RouterPreview16.app"
bundle_id="${MAC_BUNDLE_ID:-io.github.aluoaction-ai.router-preview}"
if [[ -n "${MAC_RELEASE_VERSION:-}" ]]; then
  [[ "$MAC_RELEASE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "${MAC_BUILD:-}" =~ ^[0-9]+$ && "$MAC_BUILD" -gt 11022 ]] || exit 2
  version="$MAC_RELEASE_VERSION"
  short="$version"
  build="$MAC_BUILD"
  app="out/mac_release/$build/IPExitStabilizer.app"
  [[ ! -e "$app" ]] || exit 3
fi
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" out/router.iconset
swiftc -import-objc-header Owner.h Relay.swift Handshake.swift -swift-version 5 -O -target arm64-apple-macos13.0 Router.swift yulan/*.swift -o "$app/Contents/MacOS/IPExitStabilizer"
icon=../assets/app.png
[ -f "$icon" ] || icon=app.png
for i in 16 32 128 256 512; do
  sips -z "$i" "$i" "$icon" --out "out/router.iconset/icon_${i}x${i}.png" >/dev/null
  sips -z "$((2*i))" "$((2*i))" "$icon" --out "out/router.iconset/icon_${i}x${i}@2x.png" >/dev/null
done
iconutil -c icns out/router.iconset -o "$app/Contents/Resources/router.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$bundle_id</string>
<key>CFBundleName</key><string>IP出口稳定器</string>
<key>CFBundleExecutable</key><string>IPExitStabilizer</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>router</string>
<key>CFBundleShortVersionString</key><string>$short</string>
<key>RouterVersion</key><string>$version</string>
<key>CFBundleVersion</key><string>$build</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
resources="$app/Contents/Resources"
mkdir -p "$resources/probes"
clang -Wall -Werror -arch arm64 -O2 yulan/probe.c -lcurl -o out/routeprobe
codesign --force -s - out/routeprobe
for probe in Codex Gemini Quark ExitProbeOther; do
  cp out/routeprobe "$resources/probes/$probe"
done
cp yulan/adapter.js "$resources/"
/usr/bin/ruby --disable-gems -rbase64 -e '
  page = File.read("../src/ui/index.html")
  raise "review changed shared UI" unless page.include?("\nrefresh();\nloadProcesses(false);")
  policy = "default-src %qnone%q; img-src data:; script-src %qunsafe-inline%q; style-src %qunsafe-inline%q; connect-src %qnone%q; base-uri %qnone%q; form-action %qnone%q".gsub("%q",39.chr)
  page.sub!("<head>",%Q{<head><meta http-equiv="Content-Security-Policy" content="#{policy}">})
  page.gsub!(/<link rel="icon".*?>/,"")
  page.sub!("/icon.png","data:image/png;base64,"+Base64.strict_encode64(File.binread("../assets/app.png")))
  page.sub!("\nrefresh();\nloadProcesses(false);","\ninstallMacAdapter();\nrefresh();\nloadProcesses(false);")
  page.gsub!("并热重载生效","，下次启动生效")
  page.gsub!("已保存并生效","已保存，下次启动生效")
  page.gsub!("正在保存并热重载规则","正在保存规则")
  page.gsub!("正在热重载分软件规则","正在保存分软件规则")
  File.write(ARGV.first,page)
' "$resources/index.html"
plutil -lint "$app/Contents/Info.plist"
codesign --force -s - "$app"
codesign --verify --strict "$app"
rm -rf out/stage_zip
mkdir -p out/stage_zip
ditto "$app" "out/stage_zip/IPExitStabilizer.app"
rm -f "out/IPExitStabilizer-macOS-arm64-v$version.zip"
ditto -c -k --keepParent "out/stage_zip/IPExitStabilizer.app" "out/IPExitStabilizer-macOS-arm64-v$version.zip"
rm -rf out/stage_zip
shasum -a 256 "out/IPExitStabilizer-macOS-arm64-v$version.zip"
