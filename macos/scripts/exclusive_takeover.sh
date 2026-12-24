#!/bin/bash
# The app calls --stop only after its closed relay has passed the fixed-node probes.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8
verge=io.github.clash-verge-rev.clash-verge-rev.service
qian=com.qianmoltd.qianmo.Helper
case "${1:---inspect}" in
  --inspect)
    ps -axo pid,ppid,user,comm | awk '/\/(QianmoCore|verge-mihomo|clash-verge-service|com.qianmoltd.qianmo.Helper|IPExitStabilizer)$/'
    scutil --proxy | grep -E '(HTTP|HTTPS|SOCKS)(Port|Enable) ' || :
    exit 0 ;;
  --start)
    app="/Volumes/MacData/03_Apps/Applications/IPExitStabilizer-macOS-1.10.10.app"
    [[ -d "$app" ]] || app="/Applications/IPExitStabilizer-macOS-1.10.10.app"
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
          [[ "$(plutil -extract version raw "$health")" == 1.10.10 ]] &&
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
  export LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8
  undo=""
  trap '\''for job in $undo; do /bin/launchctl enable "system/$job" || :; /bin/launchctl bootstrap system "/Library/LaunchDaemons/$job.plist" || :; done'\'' EXIT
  match_root_pid() {
    local job="$1" pid="$2" path uid
    case "$pid" in ""|*[!0-9]*) return 1 ;; esac
    uid=$(/bin/ps -p "$pid" -o uid= 2>/dev/null | /usr/bin/tr -d " " || :)
    [ "$uid" = 0 ] || return 1
    path=$(LC_ALL=en_US.UTF-8 /bin/ps -p "$pid" -o comm= 2>/dev/null || :)
    case "$job:$path" in
      "com.qianmoltd.qianmo.Helper:/Applications/阡陌星云.app/Contents/MacOS/QianmoCore"|\
      "io.github.clash-verge-rev.clash-verge-rev.service:/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"|\
      "io.github.clash-verge-rev.clash-verge-rev.service:/Volumes/MacData/03_Apps/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
        return 0 ;;
    esac
    return 1
  }
  stop_pids=""
  for job in $labels; do
    children=""
    if /bin/launchctl print "system/$job" >/dev/null 2>&1; then
      parent=$(/bin/launchctl print "system/$job" | /usr/bin/awk "/^[[:space:]]*pid = [0-9]+$/ {print \$3;exit}" || :)
      case "$parent" in
        ""|*[!0-9]*) ;;
        *) children=$(/usr/bin/pgrep -P "$parent" -U 0 || :) ;;
      esac
      /bin/launchctl bootout "system/$job" || :
      undo="$job $undo"
    fi
    /bin/launchctl disable "system/$job" || :
    extra=""
    case "$job" in
      com.qianmoltd.qianmo.Helper) extra=$(/usr/bin/pgrep -U 0 -x QianmoCore || :) ;;
      io.github.clash-verge-rev.clash-verge-rev.service) extra=$(/usr/bin/pgrep -U 0 -x verge-mihomo || :) ;;
    esac
    for pid in $children $extra; do
      if match_root_pid "$job" "$pid"; then
        /bin/kill -TERM "$pid" 2>/dev/null || :
        stop_pids="$stop_pids $job:$pid"
      fi
    done
  done
  if [ -n "$stop_pids" ]; then
    i=0
    while [ "$i" -lt 30 ]; do
      alive=0
      for item in $stop_pids; do
        pid=${item#*:}
        if /bin/kill -0 "$pid" 2>/dev/null; then
          alive=1
          break
        fi
      done
      [ "$alive" = 0 ] && break
      /bin/sleep 0.1
      i=$((i + 1))
    done
    for item in $stop_pids; do
      job=${item%%:*}
      pid=${item#*:}
      if /bin/kill -0 "$pid" 2>/dev/null && match_root_pid "$job" "$pid"; then
        /bin/kill -KILL "$pid" 2>/dev/null || :
      fi
    done
  fi
  /usr/sbin/networksetup -listallnetworkservices | /usr/bin/tail -n +2 | while IFS= read -r svc; do
    case "$svc" in ""|\**) continue ;; esac
    dns=$(/usr/sbin/networksetup -getdnsservers "$svc" 2>/dev/null || :)
    case "$dns" in
      ""|*"There aren"*) continue ;;
    esac
    stale=1
    has_ip=0
    for line in $dns; do
      has_ip=1
      case "$line" in
        198.18.0.1|198.18.0.2) ;;
        *) stale=0; break ;;
      esac
    done
    if [ "$has_ip" = 1 ] && [ "$stale" = 1 ]; then
      /usr/sbin/networksetup -setdnsservers "$svc" Empty || :
    fi
  done
  /usr/bin/dscacheutil -flushcache || :
  /usr/bin/killall -HUP mDNSResponder 2>/dev/null || :
  trap - EXIT'
else
  action='
  export LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8
  for job in $labels; do
    /bin/launchctl enable "system/$job" || :
    /bin/launchctl print "system/$job" >/dev/null 2>&1 || /bin/launchctl bootstrap system "/Library/LaunchDaemons/$job.plist"
  done'
fi
/usr/bin/osascript - "set -eu; labels='$labels'; $action" <<'APPLESCRIPT'
on run argv
  do shell script (item 1 of argv) with administrator privileges
end run
APPLESCRIPT
