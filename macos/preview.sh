#!/bin/bash
set -eu
cd "$(dirname "$0")"
export MACOSX_DEPLOYMENT_TARGET=13.0
version="1.10.10"
short="1.10.10"
build=11032
build_mode="release"
app="out/release_1110/IPExitStabilizer.app"
app_name="IP出口稳定器"
bundle_id="${MAC_BUNDLE_ID:-io.github.aluoaction-ai.router-preview}"
cand_data_dir=""
cand_port="17891"
guard_label="io.github.aluoaction-ai.router-preview.guard"
allow_proxy_write="true"
allow_launch_agent="true"
allow_prod_sources="true"
zip_name="IPExitStabilizer-macOS-arm64-v$version.zip"

if [[ "${1:-}" == "--candidate" ]]; then
  build_mode="candidate"
  app="out/candidate/RouterCandidate.app"
  app_name="IP出口稳定器（候选隔离）"
  bundle_id="${MAC_BUNDLE_ID:-io.github.aluoaction-ai.router-candidate}"
  cand_data_dir="${MAC_CANDIDATE_DATA_DIR_NAME:-io.github.aluoaction-ai.router-candidate}"
  cand_port="${MAC_CANDIDATE_PORT:-27891}"
  guard_label="io.github.aluoaction-ai.router-candidate.guard"
  allow_proxy_write="false"
  allow_launch_agent="false"
  allow_prod_sources="false"
  zip_name="IPExitStabilizer-macOS-arm64-v$version-candidate.zip"
  # Fail closed if candidate parameters collide with production
  [[ "$bundle_id" != "io.github.aluoaction-ai.router-preview" && "$bundle_id" == *candidate* ]] || { echo "Invalid candidate bundle ID"; exit 2; }
  [[ "$cand_data_dir" != "io.github.aluoaction-ai.router-preview" && "$cand_data_dir" == *candidate* ]] || { echo "Invalid candidate data dir"; exit 2; }
  [[ "$cand_port" =~ ^[0-9]+$ && "$cand_port" -ge 1024 && "$cand_port" -le 65535 && "$cand_port" -ne 17891 && "$cand_port" -ne 7890 && "$cand_port" -ne 7897 ]] || { echo "Invalid candidate port"; exit 2; }
elif [[ -n "${MAC_RELEASE_VERSION:-}" ]]; then
  [[ "$MAC_RELEASE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "${MAC_BUILD:-}" =~ ^[0-9]+$ && "$MAC_BUILD" -ge 11024 ]] || exit 2
  build_mode="release"
  version="$MAC_RELEASE_VERSION"
  short="$version"
  build="$MAC_BUILD"
  app="out/mac_release/$build/IPExitStabilizer.app"
  zip_name="IPExitStabilizer-macOS-arm64-v$version.zip"
  [[ ! -e "$app" ]] || exit 3
fi

rm -rf "$app"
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
<key>CFBundleName</key><string>$app_name</string>
<key>CFBundleDisplayName</key><string>$app_name</string>
<key>CFBundleExecutable</key><string>IPExitStabilizer</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>router</string>
<key>CFBundleShortVersionString</key><string>$short</string>
<key>RouterVersion</key><string>$version</string>
<key>RouterBuildMode</key><string>$build_mode</string>
<key>RouterListenPort</key><integer>$cand_port</integer>
<key>RouterGuardLabel</key><string>$guard_label</string>
<key>RouterAllowSystemProxyWrite</key><$allow_proxy_write/>
<key>RouterAllowLaunchAgent</key><$allow_launch_agent/>
<key>RouterAllowProductionSources</key><$allow_prod_sources/>
$(if [[ "$build_mode" == "candidate" ]]; then echo "<key>RouterCandidateDataDirName</key><string>$cand_data_dir</string>"; fi)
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
if [[ "$build_mode" == release ]]; then cp scripts/exclusive_takeover.sh "$resources/"; fi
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
codesign --force --deep -s - "$app"
codesign --verify --deep --strict "$app"
rm -rf out/stage_zip
mkdir -p out/stage_zip
if [[ "$build_mode" == "candidate" ]]; then
  zip_out="out/candidate/$zip_name"
  mkdir -p out/candidate
  ditto "$app" "out/stage_zip/IPExitStabilizer.app"
  rm -f "$zip_out" "$zip_out.sha256"
  ditto -c -k --norsrc --noextattr --keepParent "out/stage_zip/IPExitStabilizer.app" "$zip_out"
  rm -rf out/stage_zip
  (cd "$(dirname "$zip_out")" && shasum -a 256 "$(basename "$zip_out")" > "$(basename "$zip_out").sha256")
  cat "$zip_out.sha256"
else
  zip_out="out/$zip_name"
  ditto "$app" "out/stage_zip/IPExitStabilizer.app"
  rm -f "$zip_out" "$zip_out.sha256"
  ditto -c -k --norsrc --noextattr --keepParent "out/stage_zip/IPExitStabilizer.app" "$zip_out"
  rm -rf out/stage_zip
  (cd "$(dirname "$zip_out")" && shasum -a 256 "$(basename "$zip_out")" > "$(basename "$zip_out").sha256")
  cat "$zip_out.sha256"
fi
