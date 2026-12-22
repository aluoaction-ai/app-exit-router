#!/bin/bash
# The app calls --stop only after its closed relay has passed the fixed-node probes.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
verge=io.github.clash-verge-rev.clash-verge-rev.service
qian=com.qianmoltd.qianmo.Helper
case "${1:---inspect}" in
  --inspect)
    ps -axo pid,ppid,user,comm | awk '/\/(QianmoCore|verge-mihomo|clash-verge-service|com.qianmoltd.qianmo.Helper|IPExitStabilizer)$/'
    scutil --proxy | grep -E '(HTTP|HTTPS|SOCKS)(Port|Enable) ' || :
    exit 0 ;;
  --start)
    app="/Volumes/MacData/03_Apps/Applications/IPExitStabilizer-macOS-1.10.9.app"
    [[ -d "$app" ]] || app="/Applications/IPExitStabilizer-macOS-1.10.9.app"
    codesign --verify --deep --strict "$app"
    if pgrep -x IPExitStabilizer >/dev/null; then
      echo '稳定器已运行，请在窗口点击「停止其他代理并接管」。' >&2; exit 2
    fi
    open "$app" --args --exclusive-once
    for i in {1..180}; do
      if scutil --proxy | awk '/(HTTP|HTTPS|SOCKS)Enable : 1$/{e++} /(HTTP|HTTPS|SOCKS)Port : 17891$/{p++} /(HTTP|HTTPS|SOCKS)Proxy : 127\.0\.0\.1$/{h++} END{exit !(e==3 && p==3 && h==3)}'; then
        health="$HOME/Library/Application Support/io.github.aluoaction-ai.router-preview/health.json"
        if [[ -f "$health" ]] && [[ "$(plutil -extract owned raw "$health")" == true ]] &&
          [[ "$(plutil -extract independentVerified raw "$health")" == true ]] &&
          [[ "$(plutil -extract version raw "$health")" == 1.10.9 ]] &&
          [[ "$(plutil -extract heartbeat raw "$health")" -ge $(($(date +%s)-20)) ]]; then
          echo '三项系统代理及稳定器健康检查通过'; exit 0
        fi
      fi
      sleep 1
    done
    echo '未确认接管，请查看稳定器提示。' >&2; exit 1 ;;
  --stop|--restore) ;;
  *) exit 64 ;;
esac
# Only fixed launchd labels are accepted. Never pass application paths, PIDs or node data to a root shell.
[[ $# == 2 && "$2" =~ ^(v|q|vq)$ ]] || exit 64
labels=""
[[ "$2" != *v* ]] || labels="$verge"
[[ "$2" != *q* ]] || labels="$labels $qian"
if [[ "$1" == --stop ]]; then
  action='
  undo=""
  trap '\''for job in $undo; do /bin/launchctl bootstrap system "/Library/LaunchDaemons/$job.plist" || :; done'\'' EXIT
  for job in $labels; do
    if /bin/launchctl print "system/$job" >/dev/null 2>&1; then
      parent=$(/bin/launchctl print "system/$job" | /usr/bin/awk "/^[[:space:]]*pid = [0-9]+$/ {print \$3;exit}")
      children=""
      case "$parent" in
        ""|*[!0-9]*) ;;
        *) children=$(/usr/bin/pgrep -P "$parent" -U 0 || :) ;;
      esac
      /bin/launchctl bootout "system/$job"
      undo="$job $undo"
      for pid in $children; do
        path=$(/bin/ps -p "$pid" -o comm= || :)
        case "$job:$path" in
          "com.qianmoltd.qianmo.Helper:/Applications/阡陌星云.app/Contents/MacOS/QianmoCore"|\
          "io.github.clash-verge-rev.clash-verge-rev.service:/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"|\
          "io.github.clash-verge-rev.clash-verge-rev.service:/Volumes/MacData/03_Apps/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
            [ "$(/bin/ps -p "$pid" -o uid= | /usr/bin/tr -d " ")" != 0 ] || /bin/kill -TERM "$pid" 2>/dev/null || : ;;
        esac
      done
    fi
  done
  trap - EXIT'
else
  action='
  for job in $labels; do
    /bin/launchctl print "system/$job" >/dev/null 2>&1 || /bin/launchctl bootstrap system "/Library/LaunchDaemons/$job.plist"
  done'
fi
/usr/bin/osascript - "set -eu; labels='$labels'; $action" <<'APPLESCRIPT'
on run argv
  do shell script (item 1 of argv) with administrator privileges
end run
APPLESCRIPT
