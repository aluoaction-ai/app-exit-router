using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace AppExitRouter
{
    // A manual tray action only. Never mount HKU, touch the system settings, or terminate an application.
    internal static class CodexRepair
    {
        internal const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegLoadAppKeyW(string path, out SafeRegistryHandle result, int access, int options, int reserved);

        internal static RegistryKey OpenPrivate(string path)
        {
            SafeRegistryHandle handle;
            int err = RegLoadAppKeyW(path, out handle, 0x2001f, 1, 0);
            if (err != 0) throw new IOException("无法独占打开应用配置，错误码 " + err);
            return RegistryKey.FromHandle(handle);
        }

        internal static bool ClearDisabledOverride(RegistryKey root)
        {
            using (var k = root.OpenSubKey(KeyPath, true))
            {
                if (k == null || !object.Equals(k.GetValue("ProxyEnable"), 0) ||
                    !string.IsNullOrEmpty(Convert.ToString(k.GetValue("AutoConfigURL")))) return false;
                string server = Convert.ToString(k.GetValue("ProxyServer"));
                if (server.Length > 0 && server != AppMeta.ProxyAddr) return false;
                k.DeleteValue("ProxyEnable", true);
                k.Flush();
                if (k.GetValue("ProxyEnable") != null) throw new IOException("未能核实应用代理设置");
                return true;
            }
        }

        static bool Busy()
        {
            var apps = Process.GetProcessesByName("ChatGPT");
            foreach (var p in apps) p.Dispose();
            return apps.Length != 0;
        }

        internal static string Run()
        {
            string saved = "";
            try
            {
                if (Busy()) return "请先保存工作并完全退出 ChatGPT 桌面版，再从托盘重试。";
                if (!ProxyGuard.OwnsCore() || !ProxyGuard.IsSystemProxyLocked())
                    return "请先确认稳定器已接管系统代理。";
                var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                var dir = Path.Combine(local, @"Packages\OpenAI.Codex_2p2nqsd0c76g0\SystemAppData\Helium");
                var file = Path.Combine(dir, "User.dat");
                if (!File.Exists(file)) return "未找到此用户的 ChatGPT 桌面版配置。";
                string backup = Path.Combine(local, "IPExitStabilizer", "CodexBackup", DateTime.Now.ToString("yyyyMMdd-HHmmss-fff"));
                Directory.CreateDirectory(backup);
                using (var source = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
                using (var dest = File.Open(Path.Combine(backup,"User.dat"),FileMode.CreateNew,FileAccess.Write,FileShare.None))
                {
                    source.CopyTo(dest);
                    dest.Flush(true);
                    if (source.Length != dest.Length) throw new IOException("备份校验失败");
                    foreach (var log in new[] {"User.dat.LOG1", "User.dat.LOG2"})
                        if (File.Exists(Path.Combine(dir,log))) File.Copy(Path.Combine(dir,log),Path.Combine(backup,log));
                }
                saved = "\r\n本地备份：" + backup;
                if (Busy() || !File.Exists(file)) return "应用状态已改变，已取消。" + saved;
                using (var root = OpenPrivate(file))
                {
                    if (!ClearDisabledOverride(root)) return "未发现符合条件的禁用项，未更改。其他代理或 PAC 设置已保留。" + saved;
                }
                return "已移除应用内单独禁用代理的设置。请重新打开 ChatGPT 验证账号和用量栏。" + saved;
            }
            catch (Exception ex) { return "修复未完成，请勿删除应用数据。\r\n" + ex.Message + saved; }
        }
    }
}
