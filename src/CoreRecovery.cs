using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace AppExitRouter
{
    internal static class GuardClock
    {
        private static readonly Stopwatch Clock = Stopwatch.StartNew();
        public static long Now { get { return Clock.ElapsedMilliseconds; } }
    }

    internal sealed class RepairThrottle
    {
        readonly Queue<long> writes = new Queue<long>();
        long after;
        int consecutive;
        public bool Allow(long ms)
        {
            while (writes.Count > 0 && ms - writes.Peek() >= 30000) writes.Dequeue();
            return ms >= after && writes.Count < 5;
        }
        public void Record(long ms, bool success)
        {
            writes.Enqueue(ms);
            consecutive = success ? 0 : Math.Min(6, consecutive + 1);
            after = ms + (success ? 220 : Math.Min(30000, 500 << consecutive));
        }
        public void Reset() { after = 0; consecutive = 0; writes.Clear(); }
    }

    public partial class ProxyGuard
    {
        internal volatile bool AutoProtect;
        internal volatile string RepairProblem = "";
        internal Func<bool> HealthyListener;
        internal Action Restored;

        internal static bool LocalTarget(int enabled, string server, string pac)
        {
            if (!String.IsNullOrWhiteSpace(pac)) return false;
            if (enabled == 0) return true;
            var targets = (server ?? "").Split(new[]{';'},StringSplitOptions.RemoveEmptyEntries);
            if (targets.Length == 0) return false;
            foreach (string target in targets)
            {
                var pair = target.Trim().ToLowerInvariant().Split('=');
                if (pair.Length > 2 || (pair.Length == 2 && !new[]{"http","https","socks","ftp"}.Contains(pair[0]))) return false;
                string[] parts = pair.Last().Trim().Split(':');
                int port;
                if (parts.Length != 2 || (parts[0] != "127.0.0.1" && parts[0] != "localhost") ||
                    !Int32.TryParse(parts[1],out port) || port < 1024 || port > 65535) return false;
            }
            return true;
        }
        internal bool ManualTargetAllowed() { return SafeAutomaticTarget(); }
        private bool SafeAutomaticTarget()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RegSubKey, false))
                {
                    if (key == null) return false;
                    if (LocalTarget(Convert.ToInt32(key.GetValue("ProxyEnable",0)),
                        key.GetValue("ProxyServer") as string, key.GetValue("AutoConfigURL") as string)) return true;
                }
                RepairProblem = "发现 PAC 或非本机代理，请先核对网络设置";
            }
            catch { RepairProblem = "无法读取系统代理"; }
            return false;
        }
    }

    internal sealed class CoreFailureWindow
    {
        private int failures, attempts;
        private long retryAt, lastFault = -1;
        public bool NeedRestart(long now, bool missing, bool checkHang)
        {
            if (lastFault >= 0 && now - lastFault > 15000) failures = 0;
            lastFault = now;
            ++failures;
            return now >= retryAt && (missing || (checkHang && failures >= 3));
        }
        public void Started(long now)
        {
            retryAt = now + Math.Min(60000, 2000 << Math.Min(5, attempts));
            attempts = Math.Min(5, attempts + 1);
            failures = 0;
        }
        public void Healthy(long now)
        {
            failures = 0;
            if (now - lastFault > 60000) { attempts = 0; retryAt = 0; }
        }
    }

    public partial class ProxyEngine
    {
        internal Action<string> GuardNotice;
        private volatile bool _healthy;
        private volatile bool _closing;
        private volatile bool _repairPending;
        private volatile string _guardProblem = "";
        private volatile string _phase = "正在核验";
        private volatile string _tunToRestore = "";
        private readonly CoreFailureWindow _faults = new CoreFailureWindow();
        private long _lastNotice = -60000;
        private int _bgProbe;
        private int _maintenanceBusy;
        private volatile bool _notifyEnabled;
        private bool _sawConflict;
        private static bool NetworkReady()
        {
            try
            {
                return NetworkInterface.GetAllNetworkInterfaces().Any(n => n.OperationalStatus == OperationalStatus.Up &&
                    n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.NetworkInterfaceType != NetworkInterfaceType.Tunnel &&
                    n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork));
            }
            catch { return false; }
        }
        internal bool MaintenanceAllowed
        {
            get { return _running && !_closing && _healthy && !_repairPending && _guard.Ready && !_guard.Paused &&
                (AppMeta.Trial || ProxyGuard.IsSystemProxyLocked()) && _networkAvailable && ProxyGuard.OwnsCore(); }
        }

        private void Notice(string message)
        {
            Logger.Info(message);
            var callback = GuardNotice;
            long now = GuardClock.Now, last = Interlocked.Read(ref _lastNotice);
            if (!_notifyEnabled || _closing || callback == null || now - last < 15000 ||
                Interlocked.CompareExchange(ref _lastNotice, now, last) != last) return;
            try { callback(message); } catch (InvalidOperationException) { }
        }

        private static bool Handshake(int port, byte[] request, byte[] expected)
        {
            // A local protocol response, independent of DNS and the provider's availability.
            try
            {
                using (var c = new TcpClient())
                {
                    var connect = c.BeginConnect("127.0.0.1", port, null, null);
                    using (var wait = connect.AsyncWaitHandle)
                    {
                        if (!wait.WaitOne(500)) return false;
                        c.EndConnect(connect);
                    }
                    c.SendTimeout = c.ReceiveTimeout = 700;
                    using (var stream = c.GetStream())
                    {
                        stream.Write(request, 0, request.Length);
                        foreach (byte b in expected) if (stream.ReadByte() != b) return false;
                        return true;
                    }
                }
            }
            catch { return false; }
        }
        private bool CheckLocalCore()
        {
            try
            {
                int id = ProxyGuard.OwnerPid();
                if (id == 0 || _closing) return false;
                var info = Json.DeserializeObject(MihomoApi("/version","GET",null,1100)) as Dictionary<string,object>;
                return info != null && info.ContainsKey("version") &&
                    Handshake(AppMeta.ProxyPort,new byte[]{5,1,0},new byte[]{5,0}) &&
                    Handshake(AppMeta.ProxyPort,Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
                        Encoding.ASCII.GetBytes("HTTP/1.")) && id == ProxyGuard.OwnerPid();
            }
            catch { return false; }
        }
        // Capture a handle only after controller authentication and ownership of both ports.
        private bool TrackRunningCore()
        {
            int pid = ProxyGuard.OwnerPid();
            if (pid <= 0 || !CheckLocalCore()) return false;
            lock (_procLock)
            {
                if (_mihomoProc != null && !_mihomoProc.HasExited) return _mihomoProc.Id == pid;
                try
                {
                    var p = Process.GetProcessById(pid);
                    if (p.HasExited || pid != ProxyGuard.OwnerPid() ||
                        !String.Equals(p.MainModule.FileName, Path.Combine(AppMeta.BaseDir,"mihomo.exe"),StringComparison.OrdinalIgnoreCase))
                    { p.Dispose(); return false; }
                    _mihomoProc = p;
                    return true;
                }
                catch { return false; }
            }
        }
        private void QueueRecheck()
        {
            if (_closing || Interlocked.CompareExchange(ref _bgProbe,1,0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ => {
                try { if (!_closing) RunReadOnlyProbe(); }
                catch { }
                finally { Interlocked.Exchange(ref _bgProbe,0); }
            });
        }
        private void OnProxyRestored()
        {
            // Called from the registry watcher. Do not take the config lock while in the registry lock.
            Notice("系统代理已恢复，正在复核各组线路");
            QueueRecheck();
        }
        internal void StopMonitoring()
        {
            _closing = true;
            _running = false;
            _healthy = false;
            _guard.AutoProtect = false;
            ResetLineMaintenance();
        }

        private bool VerifySelections()
        {
            foreach (var line in _routerCfg.route_lines)
            {
                // The effective selector can intentionally be DIRECT, a dedicated exit or
                // REJECT when a saved node vanished. Never let a blocked group take down others.
                List<string> planned;
                string expected = "DIRECT";
                if (!line.bypass_direct)
                {
                    if (!_groupPools.TryGetValue(line.id, out planned) || planned.Count == 0) return false;
                    expected = planned[0];
                }
                string actual; List<string> options;
                ReadGroupInfo(line.id, out actual, out options, true);
                if (actual != expected || !options.Contains(expected)) return false;
            }
            return true;
        }
        private void RebuildOwnedCore(bool manual)
        {
            lock (_cfgLock)
            {
                if (_closing || _guard.Paused || !_running || (!_guard.Ready && !_repairPending && _tunMode != "unknown"))
                    throw new InvalidOperationException("当前为暂停状态或配置尚未就绪");
                if (String.IsNullOrEmpty(_baseYaml)) throw new InvalidOperationException("缺少已验证的配置");
                if (!manual && !StateStore.LoadSettings().core_restart) return;
                if (!manual && !_repairPending && CheckLocalCore()) return;
                if (ProxyGuard.OwnsCore() && _mihomoProc == null && !TrackRunningCore())
                    throw new InvalidOperationException("无法确认内核进程归属");
                if (_tunMode == "antigravity" || _tunMode == "global") _tunToRestore = _tunMode;
                _phase = "正在恢复核心";
                _healthy = false;
                _repairPending = true;
                _guard.Ready = false;
                ResetLineMaintenance();
                if (_tunMode != "off" && CheckLocalCore()) SetTunMode("off");
                StopMihomo();
                if (_closing || _guard.Paused || !_running) return;
                if (ProxyGuard.IsPortOpen(AppMeta.ProxyPort,150) || ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort,150))
                    throw new InvalidOperationException("代理端口或控制端口被占用，已保留原配置");
                if (!File.Exists(AppMeta.ConfigPath) || File.ReadAllText(AppMeta.ConfigPath) != _baseYaml) SafeFile.WriteAllTextAtomic(AppMeta.ConfigPath, _baseYaml);
                StartMihomo();
                if (!WaitForPort(AppMeta.ProxyPort,5500) || !WaitForPort(AppMeta.MihomoApiPort,2500) ||
                    !CheckLocalCore()) throw new InvalidOperationException("核心未通过启动核验，将重试");
                ApplySavedNodeSelections();
                if (!VerifySelections())
                {
                    StopMihomo();
                    throw new InvalidOperationException("固定节点未恢复，已停止转发");
                }
                if (_closing || _guard.Paused || !_running) return;
                _guard.Ready = true;
                _healthy = true;
                _repairPending = false;
                _guardProblem = "";
                if (!String.IsNullOrEmpty(_tunToRestore))
                {
                    string want = _tunToRestore;
                    _tunToRestore = "";
                    string issue = SetTunMode(want);
                    if (issue.Length != 0) _guardProblem = "核心已恢复，TUN 需复核：" + issue;
                }
                _guard.EnforceSystemProxy(true, "核心恢复");
                _phase = "运行正常";
                Interlocked.Increment(ref _mihomoRestarts);
                Notice("代理核心已重建，原固定节点已核对");
                QueueRecheck();
            }
        }

        private volatile bool _networkAvailable;
        private void QueueMaintenance(bool autoClear)
        {
            if (Interlocked.CompareExchange(ref _maintenanceBusy,1,0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ => {
                try { if (_running && !_closing) MaintenanceTick(autoClear); }
                catch (Exception ex) { Logger.Info("线路维护未完成：" + ex.GetType().Name); }
                finally { Interlocked.Exchange(ref _maintenanceBusy,0); }
            });
        }

        private long _nextStartup;
        private void WatchRecovery()
        {
            var settings = StateStore.LoadSettings();
            _notifyEnabled = settings.guard_notify;
            _guard.AutoProtect = settings.anti_hijack;
            if (_closing || _guard.Paused || !_running)
            {
                _phase = "已暂停";
                _healthy = false;
                return;
            }
            if (!_guard.Ready && !_repairPending)
            {
                _healthy = false;
                _phase = "等待可用配置";
                if (_retryStartup && GuardClock.Now >= _nextStartup)
                {
                    lock (_cfgLock)
                    {
                        _nextStartup = GuardClock.Now + 15000;
                        if (!_closing && _running && !_guard.Paused && !_guard.Ready && settings.core_restart &&
                            !ProxyGuard.IsPortOpen(AppMeta.ProxyPort) && !ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort))
                            _retryStartup = ChangeConfig(() => "", true).Length != 0;
                    }
                }
                return;
            }
            _networkAvailable = NetworkReady();
            int revision = _revision;
            int owner = ProxyGuard.OwnerPid();
            bool ok = owner != 0 && CheckLocalCore();
            if (_closing || _guard.Paused || revision != _revision || (!_guard.Ready && !_repairPending)) return;
            long now = GuardClock.Now;
            if (ok && !_repairPending)
            {
                _faults.Healthy(now);
                if (!_healthy) QueueRecheck();
                _healthy = true;
                _phase = !_networkAvailable ? "等待网络恢复" : "运行正常";
                if (!_guardProblem.StartsWith("核心已恢复，TUN")) _guardProblem = "";
                _sawConflict = false;
                _guard.EnforceSystemProxy(true, "定期校验");
                if (!_closing && !_guard.Paused) QueueMaintenance(settings.auto_clear_stalls);
                return;
            }
            if (_healthy) ResetLineMaintenance();
            _healthy = false;
            bool tracked;
            lock (_procLock) tracked = _mihomoProc != null && !_mihomoProc.HasExited;
            bool busy = owner == 0 && !tracked &&
                (ProxyGuard.IsPortOpen(AppMeta.ProxyPort,200) || ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort,200));
            if (busy)
            {
                _phase = "端口冲突";
                _guardProblem = "检测到其他进程占用端口，等待释放，未结束其他进程";
                if (!_sawConflict) Notice(_guardProblem);
                _sawConflict = true;
                return;
            }
            bool missing = !tracked && owner == 0;
            _phase = missing ? "核心离线" : "正在复核核心";
            _guardProblem = missing ? "本机代理核心已退出" : "控制接口或代理握手未通过";
            if (!settings.core_restart || !_faults.NeedRestart(now,missing,settings.check_hang)) return;
            lock (_cfgLock)
            {
                if (revision != _revision || _closing || _guard.Paused || !_running) return;
                if (!_repairPending && CheckLocalCore()) return;
                _faults.Started(GuardClock.Now);
                try { RebuildOwnedCore(false); }
                catch (Exception ex)
                {
                    _phase = "等待重试";
                    _guardProblem = ex is InvalidOperationException ? ex.Message : "内核启动失败，请检查端口与配置";
                    Notice(_guardProblem);
                }
            }
        }

        private bool _retryStartup;
        internal Dictionary<string,object> GuardStatus(UserSettings s)
        {
            var report = MaintenanceSummary();
            var cfg = RouterCfg;
            bool live = _healthy && _guard.Ready && ProxyGuard.OwnsCore();
            bool proxy = AppMeta.Trial ? live : ProxyGuard.IsSystemProxyLocked();
            report["trial"] = AppMeta.Trial;
            report["enabled"] = s.anti_hijack;
            report["core_restart"] = s.core_restart;
            report["check_hang"] = s.check_hang;
            report["auto_clear_stalls"] = s.auto_clear_stalls;
            report["notify"] = s.guard_notify;
            report["core_ok"] = live;
            report["proxy_ok"] = proxy;
            report["can_repair"] = !AppMeta.Trial && !_guard.Paused && live && !_closing;
            report["restores"] = _guard.HijacksBlocked;
            report["restarts"] = MihomoRestarts;
            report["phase"] = _guard.Paused ? "已暂停" : _phase;
            report["last_problem"] = !String.IsNullOrEmpty(_guardProblem) ? _guardProblem :
                (!_guard.Paused && !AppMeta.Trial && !proxy && _guard.RepairProblem == "" ? "系统代理与稳定器不一致" : _guard.RepairProblem);
            report["proxy_port"] = AppMeta.ProxyPort;
            report["api_port"] = AppMeta.MihomoApiPort;
            report["timeout_switch"] = cfg.route_lines.ToDictionary(x=>x.id, x=>x.timeout_switch, StringComparer.OrdinalIgnoreCase);
            return report;
        }
        internal string SetGuardSetting(string key, string value, string group)
        {
            if (value != "0" && value != "1") return "设置值无效";
            bool on = value == "1";
            lock (_cfgLock)
            {
                if (_closing) return "应用正在退出";
                if (key == "timeout_switch")
                {
                    var next = Copy(_routerCfg);
                    var line = next.route_lines.FirstOrDefault(l => l.id == group);
                    if (line == null) return "找不到线路";
                    if (on && GetMaintenanceLine(line, Interlocked.Read(ref _maintenanceEpoch)) == null)
                        return "此线路无法确认订阅或国家，未开启换线";
                    ResetLineMaintenance();
                    line.timeout_switch = on;
                    StateStore.SaveRouterConfig(next);
                    _routerCfg = next;
                    _revision++;
                    return "";
                }
                var s = StateStore.LoadSettings();
                switch (key)
                {
                    case "enabled": s.anti_hijack = on; break;
                    case "core_restart": s.core_restart = on; break;
                    case "check_hang": s.check_hang = on; break;
                    case "auto_clear_stalls": s.auto_clear_stalls = on; break;
                    case "notify": s.guard_notify = on; break;
                    default: return "未知保护设置";
                }
                StateStore.SaveSettings(s);
                _guard.AutoProtect = s.anti_hijack;
                _notifyEnabled = s.guard_notify;
                if (key == "auto_clear_stalls") ResetLineMaintenance();
                return "";
            }
        }

        internal string GuardAction(string action, out string message)
        {
            message = "";
            if (_closing || !_running) return "请等核心初始化完成";
            if (action == "check")
            {
                bool ok = CheckLocalCore();
                message = !ok ? "控制接口或代理握手未通过" :
                    (AppMeta.Trial ? "独立核心与 HTTP、SOCKS 握手正常，未改系统代理" :
                    (ProxyGuard.IsSystemProxyLocked() ? "核心、双端口和 Windows 代理正常" : "本机核心正常，系统代理未接管"));
                return ok ? "" : message;
            }
            if (_guard.Paused) return "已暂停，请先恢复代理";
            switch (action)
            {
                case "reclaim":
                    if (AppMeta.Trial) return "试用版不接管系统代理";
                    if (!_guard.Ready || !CheckLocalCore()) return "请先检查本机核心";
                    if (!_guard.ManualTargetAllowed()) return _guard.RepairProblem;
                    _guard.EnforceSystemProxy(true, "");
                    if (!ProxyGuard.IsSystemProxyLocked()) return "代理尚未恢复，请核对 Windows 设置";
                    QueueRecheck();
                    message = "已确认系统代理，正在复核线路";
                    return "";
                case "restart":
                    try { RestartMihomo(); }
                    catch (InvalidOperationException e) { return e.Message; }
                    message = "核心已重建，原节点已核对";
                    return "";
                case "clear":
                    if (!MaintenanceAllowed) return "当前网络未就绪";
                    message = "已清理 " + ClearIdleNow() + " 条空闲连接";
                    return "";
                case "probe":
                    if (!CheckLocalCore()) return "当前核心未就绪";
                    QueueRecheck(); message = "正在检测各组固定节点"; return "";
                default: return "未知操作";
            }
        }
    }
}
