using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

namespace AppExitRouter
{
    /// <summary>
    /// Sub-50ms event-driven Windows System Proxy Guard using Win32 RegNotifyChangeKeyValue.
    /// Locks HKCU Internet Settings to 127.0.0.1:7891 only while unpaused and local proxy port is alive.
    /// </summary>
    public partial class ProxyGuard
    {
        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_REFRESH = 37;
        private const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        private const int INTERNET_PER_CONN_FLAGS = 1;
        private const int INTERNET_PER_CONN_PROXY_SERVER = 2;
        private const int INTERNET_PER_CONN_PROXY_BYPASS = 3;
        private const int INTERNET_PER_CONN_AUTOCONFIG_URL = 4;
        private const int PROXY_TYPE_DIRECT = 0x00000001;
        private const int PROXY_TYPE_PROXY = 0x00000002;
        private const uint REG_NOTIFY_CHANGE_LAST_SET = 0x00000004;
        private static readonly IntPtr HKEY_CURRENT_USER = new IntPtr(unchecked((int)0x80000001));
        private const int KEY_NOTIFY = 0x0010;
        private const string RegSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string ProxyBypass =
            "*zhihu.com;*zhimg.com;*jd.com;100ime-iat-api.xfyun.cn;*360buyimg.com;" +
            "localhost;*.local;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;" +
            "172.2*;172.30.*;172.31.*;192.168.*;<local>";

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyExW(IntPtr hKey, string lpSubKey, uint ulOptions, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll")]
        private static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool bWatchSubtree, uint dwNotifyFilter, IntPtr hEvent, bool fAsynchronous);

        [DllImport("advapi32.dll")]
        private static extern int RegCloseKey(IntPtr hKey);

        [StructLayout(LayoutKind.Explicit)]
        private struct INTERNET_PER_CONN_OPTION_UNION
        {
            [FieldOffset(0)] public int dwValue;
            [FieldOffset(0)] public IntPtr pszValue;
            [FieldOffset(0)] public System.Runtime.InteropServices.ComTypes.FILETIME ftValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INTERNET_PER_CONN_OPTIONW
        {
            public int dwOption;
            public INTERNET_PER_CONN_OPTION_UNION Value;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct INTERNET_PER_CONN_OPTION_LISTW
        {
            public int dwSize;
            public IntPtr pszConnection;
            public int dwOptionCount;
            public int dwOptionError;
            public IntPtr pOptions;
        }

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool InternetSetOptionW(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        internal static bool ValidateWinInetStructLayout()
        {
            if (IntPtr.Size == 8)
                return Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTIONW)) == 16 &&
                       Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LISTW)) == 32;
            return Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTIONW)) == 12 &&
                   Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LISTW)) == 20;
        }

        /// <summary>
        /// Applies LAN proxy settings via official WinINet INTERNET_OPTION_PER_CONNECTION_OPTION so Windows
        /// atomically updates BOTH HKCU Internet Settings AND Connections\DefaultConnectionSettings (including
        /// sequence counter), ensuring Chromium/Electron/Edge/ChatGPT NetworkService reloads immediately.
        /// </summary>
        private static bool ApplyWinInetPerConnectionProxy(bool enable, string proxyAddr, string bypassList)
        {
            var allocated = new List<IntPtr>();
            IntPtr optionsPtr = IntPtr.Zero;
            IntPtr listPtr = IntPtr.Zero;
            try
            {
                INTERNET_PER_CONN_OPTIONW[] opts;
                if (enable)
                {
                    IntPtr pServer = Marshal.StringToHGlobalUni(proxyAddr ?? "");
                    allocated.Add(pServer);
                    IntPtr pBypass = Marshal.StringToHGlobalUni(bypassList ?? "");
                    allocated.Add(pBypass);
                    IntPtr pPac = Marshal.StringToHGlobalUni("");
                    allocated.Add(pPac);
                    opts = new INTERNET_PER_CONN_OPTIONW[4];
                    opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
                    opts[0].Value.dwValue = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY;
                    opts[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
                    opts[1].Value.pszValue = pServer;
                    opts[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
                    opts[2].Value.pszValue = pBypass;
                    opts[3].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
                    opts[3].Value.pszValue = pPac;
                }
                else
                {
                    opts = new INTERNET_PER_CONN_OPTIONW[1];
                    opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
                    opts[0].Value.dwValue = PROXY_TYPE_DIRECT;
                }

                int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTIONW));
                optionsPtr = Marshal.AllocHGlobal(optSize * opts.Length);
                for (int i = 0; i < opts.Length; i++)
                {
                    Marshal.StructureToPtr(opts[i], new IntPtr(optionsPtr.ToInt64() + i * optSize), false);
                }

                var list = new INTERNET_PER_CONN_OPTION_LISTW
                {
                    dwSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LISTW)),
                    pszConnection = IntPtr.Zero,
                    dwOptionCount = opts.Length,
                    dwOptionError = 0,
                    pOptions = optionsPtr
                };
                listPtr = Marshal.AllocHGlobal(list.dwSize);
                Marshal.StructureToPtr(list, listPtr, false);

                return InternetSetOptionW(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, listPtr, list.dwSize);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (listPtr != IntPtr.Zero) Marshal.FreeHGlobal(listPtr);
                if (optionsPtr != IntPtr.Zero) Marshal.FreeHGlobal(optionsPtr);
                foreach (var p in allocated)
                {
                    if (p != IntPtr.Zero) Marshal.FreeHGlobal(p);
                }
            }
        }

        private volatile bool _running = false;
        private volatile bool _paused = false;
        private volatile bool _cnGameDirect = true;
        private int _hijacksBlocked = 0;
        private string _lastHijack = "";
        private Thread _watchThread;

        public volatile bool Ready;
        private readonly object _registryLock = new object();

        public ProxyGuard()
        {
            var settings = StateStore.LoadSettings();
            _cnGameDirect = settings.cn_game_direct;
            AutoProtect = settings.anti_hijack;
        }

        private static List<string> BuildManagedProxyOverrideItems()
        {
            var list = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in BuiltinGameDirectCatalog.Domains)
            {
                string entry = "*." + d;
                if (seen.Add(entry)) list.Add(entry);
            }
            if (seen.Add("yjwujian.cn")) list.Add("yjwujian.cn");
            if (seen.Add("wegame.com")) list.Add("wegame.com");
            return list;
        }

        internal static string MergeProxyOverride(string currentOverride, bool enableGameDirect, out bool changed)
        {
            string rawNormalized = (currentOverride ?? "").Trim();
            string source = string.IsNullOrWhiteSpace(currentOverride) ? ProxyBypass : currentOverride;
            var managedList = BuildManagedProxyOverrideItems();
            var managedSet = new HashSet<string>(managedList, StringComparer.OrdinalIgnoreCase);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var result = new List<string>();
            int curLen = 0;

            foreach (var part in source.Split(';'))
            {
                string item = (part ?? "").Trim();
                if (string.IsNullOrEmpty(item)) continue;
                if (item.Equals("<local>", StringComparison.OrdinalIgnoreCase)) continue;
                if (!enableGameDirect && managedSet.Contains(item)) continue;
                if (seen.Add(item))
                {
                    result.Add(item);
                    curLen += (result.Count == 1 ? item.Length : item.Length + 1);
                }
            }

            if (enableGameDirect)
            {
                const int maxOverrideLen = 1800;
                const int localReserve = 8; // ";<local>"
                foreach (var m in managedList)
                {
                    if (seen.Contains(m)) continue;
                    int addLen = (result.Count == 0 ? m.Length : m.Length + 1);
                    if (curLen + addLen + localReserve > maxOverrideLen) break;
                    seen.Add(m);
                    result.Add(m);
                    curLen += addLen;
                }
            }

            result.Add("<local>");
            string merged = string.Join(";", result.ToArray());
            changed = !string.Equals(merged, rawNormalized, StringComparison.Ordinal);
            return merged;
        }

        internal static string MergeNoProxy(string currentNoProxy, bool enableGameDirect, out bool changed)
        {
            string rawNormalized = (currentNoProxy ?? "").Trim();
            var managedList = new List<string>();
            var managedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in BuiltinGameDirectCatalog.Domains)
            {
                string entry = "." + d;
                if (managedSet.Add(entry)) managedList.Add(entry);
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var result = new List<string>();
            if (!string.IsNullOrWhiteSpace(currentNoProxy))
            {
                foreach (var part in currentNoProxy.Split(','))
                {
                    string item = (part ?? "").Trim();
                    if (string.IsNullOrEmpty(item)) continue;
                    if (!enableGameDirect && managedSet.Contains(item)) continue;
                    if (seen.Add(item)) result.Add(item);
                }
            }

            if (enableGameDirect)
            {
                foreach (var m in managedList)
                {
                    if (seen.Add(m)) result.Add(m);
                }
            }

            string merged = string.Join(",", result.ToArray());
            changed = !string.Equals(merged, rawNormalized, StringComparison.Ordinal);
            return merged;
        }

        public void SyncUserNoProxyIfNeeded()
        {
            if (AppMeta.Trial) return;
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey("Environment", true))
                {
                    if (k == null) return;
                    string httpProxy = k.GetValue("HTTP_PROXY") as string ?? "";
                    string httpsProxy = k.GetValue("HTTPS_PROXY") as string ?? "";
                    string needle = "127.0.0.1:" + AppMeta.ProxyPort;
                    bool usesUs = (!string.IsNullOrEmpty(httpProxy) && httpProxy.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                                  (!string.IsNullOrEmpty(httpsProxy) && httpsProxy.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0);
                    if (!usesUs) return;

                    string curNoProxy = k.GetValue("NO_PROXY") as string ?? "";
                    bool changed;
                    string merged = MergeNoProxy(curNoProxy, _cnGameDirect, out changed);
                    if (!changed) return;

                    RegistryValueKind kind = RegistryValueKind.String;
                    try
                    {
                        if (k.GetValue("NO_PROXY") != null)
                        {
                            var existingKind = k.GetValueKind("NO_PROXY");
                            if (existingKind == RegistryValueKind.String || existingKind == RegistryValueKind.ExpandString)
                                kind = existingKind;
                        }
                    }
                    catch { kind = RegistryValueKind.String; }

                    k.SetValue("NO_PROXY", merged, kind);
                    UIntPtr msgResult;
                    SendMessageTimeoutW(new IntPtr(0xffff), 0x001A, UIntPtr.Zero, "Environment", 0x0002, 1000, out msgResult);
                    Logger.Info("已同步用户环境变量 NO_PROXY（国服游戏直连保护=" + (_cnGameDirect ? "开启" : "关闭") + "）");
                }
            }
            catch (Exception ex)
            {
                Logger.Info("SyncUserNoProxyIfNeeded 异常: " + ex.Message);
            }
        }

        public void SetCnGameDirect(bool enabled)
        {
            _cnGameDirect = enabled;
            SyncUserNoProxyIfNeeded();
            if (_running && !_paused)
            {
                EnforceSystemProxy(true, "直连规则复核");
            }
        }

        [DllImport("iphlpapi.dll")]
        static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sorted, int family, int kind, int reserved);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int flags, System.Text.StringBuilder exeName, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        private static string TryGetProcessImagePath(int pid)
        {
            IntPtr h = OpenProcess(0x1000u, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if (h != IntPtr.Zero)
            {
                try
                {
                    var sb = new System.Text.StringBuilder(1024);
                    int cap = sb.Capacity;
                    if (QueryFullProcessImageNameW(h, 0, sb, ref cap))
                        return sb.ToString();
                }
                finally { CloseHandle(h); }
            }
            using (var process = System.Diagnostics.Process.GetProcessById(pid))
                return process.MainModule.FileName;
        }

        // IPv4 TCP_TABLE_OWNER_PID_LISTENER. Both listeners must belong to our bundled core.
        public static bool OwnsCore() { return OwnerPid() > 0; }
        internal static int OwnerPid() { return ListenerOwner(AppMeta.ProxyPort, AppMeta.MihomoApiPort); }
        internal static int ListenerOwner(int proxyPort, int apiPort)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 3, 0);
            if (size < 4) return 0;
            IntPtr table = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(table, ref size, false, 2, 3, 0) != 0) return 0;
                int proxy = 0, api = 0;
                for (int i = 0; i < Marshal.ReadInt32(table); ++i)
                {
                    int offset = 4 + i * 24;
                    if (Marshal.ReadInt32(table, offset + 4) != 0x0100007f) continue;
                    int port = (Marshal.ReadByte(table, offset + 8) << 8) | Marshal.ReadByte(table, offset + 9);
                    if (port == proxyPort) proxy = Marshal.ReadInt32(table, offset + 20);
                    if (port == apiPort) api = Marshal.ReadInt32(table, offset + 20);
                }
                if (proxy <= 0 || proxy != api) return 0;
                return string.Equals(TryGetProcessImagePath(proxy), ProxyEngine.FindMihomoExecutable(), StringComparison.OrdinalIgnoreCase) ? proxy : 0;
            }
            catch { return 0; }
            finally { Marshal.FreeHGlobal(table); }
        }

        public bool Paused { get { return _paused; } }
        public int HijacksBlocked { get { return _hijacksBlocked; } }
        public string LastHijack { get { return _lastHijack; } }

        public void InitializeFromSystem()
        {
            if (_running) throw new InvalidOperationException();
            _paused = !IsSystemProxyLocked();
        }

        public void SetPausedInitial()
        {
            if (_running) throw new InvalidOperationException();
            _paused = true;
        }

        public void Start()
        {
            if (_running) return;
            if (!ValidateWinInetStructLayout()) throw new InvalidOperationException("WinINet 结构布局错误");
            SyncUserNoProxyIfNeeded();
            _running = true;
            if (AppMeta.Trial) return;
            _watchThread = new Thread(WatchLoop) { IsBackground = true, Name = "ProxyGuardWatch" };
            _watchThread.Start();
        }

        public void Stop(bool disableProxy)
        {
            _running = false;
            if (disableProxy)
            {
                EnforceSystemProxy(false, "");
            }
        }

        public void SetPaused(bool paused)
        {
            lock (_registryLock)
            {
                _paused = paused;
                EnforceSystemProxy(!paused, "");
            }
            Logger.Info(paused ? "用户已暂停代理守护（切换为直连模式）" : "用户已恢复固定代理守护");
        }

        public static bool IsPortOpen(int port, int timeoutMs = 300)
        {
            try
            {
                using (var c = new TcpClient())
                {
                    var ar = c.BeginConnect("127.0.0.1", port, null, null);
                    bool ok = ar.AsyncWaitHandle.WaitOne(timeoutMs);
                    if (ok && c.Connected) { c.EndConnect(ar); return true; }
                    return false;
                }
            }
            catch { return false; }
        }

        [DllImport("wininet.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool InternetQueryOptionW(IntPtr handle, int option, ref INTERNET_PER_CONN_OPTION_LISTW list, ref int size);

        [DllImport("kernel32.dll")]
        static extern IntPtr GlobalFree(IntPtr memory);

        internal static bool MatchesLan(int flags, string server)
        {
            const int automatic = 4 | 8;
            return (flags & (PROXY_TYPE_PROXY | automatic)) == PROXY_TYPE_PROXY &&
                string.Equals(server, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase);
        }

        // Verify LAN options independently of the flat registry values.
        private static bool LanMatches()
        {
            int stride = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTIONW));
            int size = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LISTW));
            IntPtr options = Marshal.AllocHGlobal(2 * stride);
            IntPtr server = IntPtr.Zero;
            try
            {
                var list = new INTERNET_PER_CONN_OPTION_LISTW { dwSize = size, dwOptionCount = 2, pOptions = options };
                var second = IntPtr.Add(options, stride);
                Marshal.StructureToPtr(new INTERNET_PER_CONN_OPTIONW { dwOption = INTERNET_PER_CONN_FLAGS }, options, false);
                Marshal.StructureToPtr(new INTERNET_PER_CONN_OPTIONW { dwOption = INTERNET_PER_CONN_PROXY_SERVER }, second, false);
                if (!InternetQueryOptionW(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref size)) return false;
                var flags = (INTERNET_PER_CONN_OPTIONW)Marshal.PtrToStructure(options, typeof(INTERNET_PER_CONN_OPTIONW));
                server = ((INTERNET_PER_CONN_OPTIONW)Marshal.PtrToStructure(second, typeof(INTERNET_PER_CONN_OPTIONW))).Value.pszValue;
                return MatchesLan(flags.Value.dwValue, Marshal.PtrToStringUni(server));
            }
            finally
            {
                if (server != IntPtr.Zero) GlobalFree(server);
                Marshal.FreeHGlobal(options);
            }
        }

        private readonly RepairThrottle _repair = new RepairThrottle();
        public static bool IsSystemProxyLocked()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(RegSubKey, false))
                {
                    if (k == null) return false;
                    object en = k.GetValue("ProxyEnable");
                    object srv = k.GetValue("ProxyServer");
                    object pac = k.GetValue("AutoConfigURL");
                    return (en is int && (int)en == 1) &&
                           string.Equals(srv as string, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase) &&
                           string.IsNullOrEmpty(pac as string) && LanMatches();
                }
            }
            catch { return false; }
        }

        private bool NeedsOverrideSync()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(RegSubKey, false))
                {
                    if (k == null) return false;
                    string curOverride = k.GetValue("ProxyOverride") as string ?? "";
                    bool overrideChanged;
                    MergeProxyOverride(curOverride, _cnGameDirect, out overrideChanged);
                    return overrideChanged;
                }
            }
            catch { return false; }
        }

        public bool EnforceSystemProxy(bool enable, string reasonPrefix)
        {
            lock (_registryLock)
            {
                if (enable && (!_running || _paused || !Ready || !OwnsCore() || !IsPortOpen(AppMeta.ProxyPort))) return false;
                if (AppMeta.Trial) return false;
                bool automatic = enable && !string.IsNullOrEmpty(reasonPrefix);
                if (automatic && !AutoProtect) return false;
                bool locked = enable && IsSystemProxyLocked();
                bool needOverrideSync = enable && NeedsOverrideSync();
                if (!enable) { _repair.Reset(); return WriteProxy(false, reasonPrefix); }
                if (locked && !needOverrideSync) { RepairProblem = ""; return false; }
                if (automatic && !_repair.Allow(GuardClock.Now)) return false;
                if (!SafeAutomaticTarget()) return false;
                if (!locked && (HealthyListener == null || !HealthyListener()))
                {
                    RepairProblem = "等待本机核心握手恢复";
                    return false;
                }
                if (_paused || !_running || !Ready || !OwnsCore() || (automatic && !AutoProtect)) return false;
                if (!SafeAutomaticTarget()) return false;
                bool wrote = WriteProxy(true, locked ? "" : reasonPrefix);
                bool verified = IsSystemProxyLocked();
                if (automatic) _repair.Record(GuardClock.Now, verified);
                RepairProblem = verified ? "" : "Windows 尚未确认代理，等待重试";
                return wrote && verified;
            }
        }

        private bool WriteProxy(bool enable, string reasonPrefix)
        {
            bool changed = false;
            var reasons = new List<string>();
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(RegSubKey, true))
                {
                    if (k == null) return false;
                    int curEnable = (k.GetValue("ProxyEnable") is int) ? (int)k.GetValue("ProxyEnable") : 0;
                    string curServer = k.GetValue("ProxyServer") as string ?? "";
                    string curPac = k.GetValue("AutoConfigURL") as string ?? "";
                    string curOverride = k.GetValue("ProxyOverride") as string ?? "";

                    bool overrideChanged;
                    string effectiveOverride = MergeProxyOverride(curOverride, _cnGameDirect, out overrideChanged);
                    if (enable)
                    {
                        if (curEnable != 1)
                        {
                            changed = true;
                            reasons.Add("ProxyEnable " + curEnable + "->1");
                        }
                        if (!string.Equals(curServer, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase))
                        {
                            changed = true;
                            reasons.Add("恢复本地代理地址");
                        }
                        if (!string.IsNullOrEmpty(curPac))
                        {
                            changed = true;
                            reasons.Add("清除异常PAC");
                        }
                        if (string.IsNullOrWhiteSpace(curOverride))
                        {
                            changed = true;
                            reasons.Add("恢复ProxyOverride");
                        }
                        if (overrideChanged)
                        {
                            changed = true;
                            reasons.Add("同步国服游戏代理绕过列表");
                        }
                        if (!changed && !LanMatches())
                        {
                            changed = true;
                            reasons.Add("同步 Windows LAN 代理");
                        }
                        if (changed)
                        {
                            if (!_running || _paused || !Ready || !OwnsCore()) return false;
                            if ((!string.IsNullOrEmpty(reasonPrefix) && !AutoProtect) || !LocalTarget(curEnable, curServer, curPac) || !SafeAutomaticTarget()) return false;
                            if (!ApplyWinInetPerConnectionProxy(true, AppMeta.ProxyAddr, effectiveOverride))
                            {
                                Logger.Info("WinINet 设置失败，稍后重试");
                                return false;
                            }
                        }
                    }
                    else
                    {
                        if (curEnable != 0 && string.Equals(curServer, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(curPac))
                        {
                            if (!ApplyWinInetPerConnectionProxy(false, "", ""))
                            {
                                Logger.Info("WinINet 释放失败，尝试关闭本程序的代理标记");
                                k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                            }
                            changed = true;
                            reasons.Add("ProxyEnable->0");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Info("EnforceSystemProxy 异常: " + ex.Message);
                return false;
            }

            if (changed)
            {
                try
                {
                    InternetSetOptionW(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                    InternetSetOptionW(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
                }
                catch { }

                string detail = string.Join("; ", reasons.ToArray());
                if (enable && !string.IsNullOrEmpty(reasonPrefix) && IsSystemProxyLocked())
                {
                    Interlocked.Increment(ref _hijacksBlocked);
                    _lastHijack = DateTime.Now.ToString("HH:mm:ss") + " (" + detail + ")";
                    Logger.Info("[" + reasonPrefix + "] 已恢复并核实系统代理: " + detail);
                    if (Restored != null) Restored();
                }
                else
                {
                    Logger.Info("系统代理已更新: " + detail);
                }
            }
            return changed;
        }

        private void WatchLoop()
        {
            IntPtr hKey;
            int rc = RegOpenKeyExW(HKEY_CURRENT_USER, RegSubKey, 0, KEY_NOTIFY, out hKey);
            if (rc != 0)
            {
                Logger.Info("RegOpenKeyExW 失败(" + rc + ")，降级为 1.5s 轮询守卫");
                while (_running)
                {
                    if (!_paused && IsPortOpen(AppMeta.ProxyPort))
                        EnforceSystemProxy(true, "轮询守卫");
                    Thread.Sleep(1500);
                }
                return;
            }

            Logger.Info("实时注册表守卫已启动 (<50ms 瞬时防断网)");
            try
            {
                while (_running)
                {
                    int res = RegNotifyChangeKeyValue(hKey, true, REG_NOTIFY_CHANGE_LAST_SET, IntPtr.Zero, false);
                    if (!_running) break;
                    if (res == 0 && !_paused)
                    {
                        Thread.Sleep(30);
                        if (IsPortOpen(AppMeta.ProxyPort))
                            EnforceSystemProxy(true, "实时守卫");
                    }
                    else
                    {
                        Thread.Sleep(500);
                    }
                }
            }
            finally
            {
                RegCloseKey(hKey);
            }
        }
    }
}
