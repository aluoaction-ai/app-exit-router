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
    public class ProxyGuard
    {
        private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const int INTERNET_OPTION_REFRESH = 37;
        private const uint REG_NOTIFY_CHANGE_LAST_SET = 0x00000004;
        private static readonly UIntPtr HKEY_CURRENT_USER = new UIntPtr(0x80000001u);
        private const int KEY_NOTIFY = 0x0010;
        private const string RegSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string ProxyBypass =
            "*zhihu.com;*zhimg.com;*jd.com;100ime-iat-api.xfyun.cn;*360buyimg.com;" +
            "localhost;*.local;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;" +
            "172.2*;172.30.*;172.31.*;192.168.*;<local>";

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyExW(UIntPtr hKey, string lpSubKey, uint ulOptions, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll")]
        private static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool bWatchSubtree, uint dwNotifyFilter, IntPtr hEvent, bool fAsynchronous);

        [DllImport("advapi32.dll")]
        private static extern int RegCloseKey(IntPtr hKey);

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOptionW(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        private volatile bool _running = false;
        private volatile bool _paused = false;
        private int _hijacksBlocked = 0;
        private string _lastHijack = "";
        private Thread _watchThread;

        public volatile bool Ready;
        private readonly object _registryLock = new object();

        [DllImport("iphlpapi.dll")]
        static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sorted, int family, int kind, int reserved);

        // IPv4 TCP_TABLE_OWNER_PID_LISTENER. Both listeners must belong to our bundled core.
        public static bool OwnsCore()
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 3, 0);
            if (size < 4) return false;
            IntPtr table = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(table, ref size, false, 2, 3, 0) != 0) return false;
                int proxy = 0, api = 0;
                for (int i = 0; i < Marshal.ReadInt32(table); ++i)
                {
                    int offset = 4 + i * 24;
                    if (Marshal.ReadInt32(table, offset + 4) != 0x0100007f) continue;
                    int port = (Marshal.ReadByte(table, offset + 8) << 8) | Marshal.ReadByte(table, offset + 9);
                    if (port == AppMeta.ProxyPort) proxy = Marshal.ReadInt32(table, offset + 20);
                    if (port == AppMeta.MihomoApiPort) api = Marshal.ReadInt32(table, offset + 20);
                }
                if (proxy <= 0 || proxy != api) return false;
                using (var process = System.Diagnostics.Process.GetProcessById(proxy))
                    return string.Equals(process.MainModule.FileName, ProxyEngine.FindMihomoExecutable(), StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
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

        public void Start()
        {
            if (_running) return;
            _running = true;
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
            _paused = paused;
            EnforceSystemProxy(!paused, "");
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
                           string.IsNullOrEmpty(pac as string);
                }
            }
            catch { return false; }
        }

        public bool EnforceSystemProxy(bool enable, string reasonPrefix)
        {
            lock (_registryLock)
            {
                if (enable && (!_running || _paused || !Ready || !OwnsCore() || !IsPortOpen(AppMeta.ProxyPort))) return false;
                if (enable && IsSystemProxyLocked()) return false;
                return WriteProxy(enable, reasonPrefix);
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

                    if (enable)
                    {
                        if (curEnable != 1)
                        {
                            k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                            changed = true;
                            reasons.Add("ProxyEnable " + curEnable + "->1");
                        }
                        if (!string.Equals(curServer, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase))
                        {
                            k.SetValue("ProxyServer", AppMeta.ProxyAddr, RegistryValueKind.String);
                            changed = true;
                            reasons.Add("ProxyServer '" + curServer + "'->'" + AppMeta.ProxyAddr + "'");
                        }
                        if (!string.IsNullOrEmpty(curPac))
                        {
                            k.DeleteValue("AutoConfigURL", false);
                            changed = true;
                            reasons.Add("清除异常PAC");
                        }
                        if (string.IsNullOrWhiteSpace(curOverride))
                        {
                            k.SetValue("ProxyOverride", ProxyBypass, RegistryValueKind.String);
                            changed = true;
                            reasons.Add("恢复ProxyOverride");
                        }
                    }
                    else
                    {
                        if (curEnable != 0 && string.Equals(curServer, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(curPac))
                        {
                            k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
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
                if (enable && !string.IsNullOrEmpty(reasonPrefix))
                {
                    Interlocked.Increment(ref _hijacksBlocked);
                    _lastHijack = DateTime.Now.ToString("HH:mm:ss") + " (" + detail + ")";
                    Logger.Info("[" + reasonPrefix + "] 瞬时拦截并恢复系统代理: " + detail);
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
                    int res = RegNotifyChangeKeyValue(hKey, false, REG_NOTIFY_CHANGE_LAST_SET, IntPtr.Zero, false);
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
