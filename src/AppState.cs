using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace AppExitRouter
{
    public static class AppMeta
    {
        public const string AppName = "IP出口稳定器";
        public const string RepoSlug = "aluoaction-ai/app-exit-router";
        public const string Version = "1.0.0";
        public const string AppUserModelId = "AppExitRouter.IPExitStabilizer.v1";
        public const string ProxyHost = "127.0.0.1";
        public const int ProxyPort = 7891;
        public const int MihomoApiPort = 19091;
        public const int UiPort = 19092;
        public static string ProxyAddr { get { return ProxyHost + ":" + ProxyPort; } }
        public static string BaseDir { get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'); } }
        public static string DataDir { get { return Path.Combine(BaseDir, "data"); } }
        public static string UiDir { get { return Path.Combine(BaseDir, "ui"); } }
        public static string ConfigPath { get { return Path.Combine(BaseDir, "config.yaml"); } }
        public static string SettingsPath { get { return Path.Combine(BaseDir, "settings.json"); } }
        public static string RulesPath { get { return Path.Combine(BaseDir, "rules.json"); } }
        public static string LogPath { get { return Path.Combine(BaseDir, "daemon.log"); } }
        public static string IconPath { get { return Path.Combine(BaseDir, "app.ico"); } }
        public static string PngPath { get { return Path.Combine(BaseDir, "app.png"); } }
    }

    public static class Logger
    {
        private static readonly object _lock = new object();

        public static void Info(string msg)
        {
            string line = "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + msg;
            lock (_lock)
            {
                try
                {
                    File.AppendAllText(AppMeta.LogPath, line + Environment.NewLine, Encoding.UTF8);
                    var fi = new FileInfo(AppMeta.LogPath);
                    if (fi.Exists && fi.Length > 100 * 1024)
                    {
                        var lines = File.ReadAllLines(AppMeta.LogPath, Encoding.UTF8);
                        if (lines.Length > 300)
                        {
                            var keep = new string[250];
                            Array.Copy(lines, lines.Length - 250, keep, 0, 250);
                            File.WriteAllLines(AppMeta.LogPath, keep, Encoding.UTF8);
                        }
                    }
                }
                catch { }
            }
        }

        public static string ReadTail(int count)
        {
            lock (_lock)
            {
                try
                {
                    if (!File.Exists(AppMeta.LogPath)) return "";
                    var lines = File.ReadAllLines(AppMeta.LogPath, Encoding.UTF8);
                    int start = Math.Max(0, lines.Length - count);
                    return string.Join("\n", lines, start, lines.Length - start);
                }
                catch { return ""; }
            }
        }
    }

    public class UserSettings
    {
        public bool minimize_to_tray = true;
        public bool auto_start = true;
    }

    public class AppRouteRule
    {
        public string process = "";
        public string target = "Browser-JP-Direct";
        public string note = "";
    }

    public class RouterConfig
    {
        public string source_type = "";        // discovered | local_file | subscription_url | local_port
        public string source_label = "";
        public string source_path = "";
        public string subscription_url = "";
        public int upstream_port = 0;
        public Dictionary<string, string> selected_nodes = new Dictionary<string, string>();
        public List<AppRouteRule> app_rules = new List<AppRouteRule>();
    }

    public static class StateStore
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        private static readonly object _lock = new object();

        public static UserSettings LoadSettings()
        {
            var s = new UserSettings();
            lock (_lock)
            {
                try
                {
                    if (File.Exists(AppMeta.SettingsPath))
                    {
                        var loaded = Json.Deserialize<UserSettings>(File.ReadAllText(AppMeta.SettingsPath, Encoding.UTF8));
                        if (loaded != null) s = loaded;
                    }
                }
                catch { }

                try
                {
                    using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false))
                    {
                        if (k != null)
                        {
                            s.auto_start = (k.GetValue("IPExitStabilizer") != null);
                        }
                    }
                }
                catch { }
            }
            return s;
        }

        public static UserSettings SaveSettings(UserSettings s)
        {
            lock (_lock)
            {
                try
                {
                    File.WriteAllText(AppMeta.SettingsPath, Json.Serialize(s), Encoding.UTF8);
                    ApplyAutoStart(s.auto_start);
                    Logger.Info("设置已保存: 最小化到托盘=" + s.minimize_to_tray + ", 开机自启动=" + s.auto_start);
                }
                catch (Exception ex)
                {
                    Logger.Info("SaveSettings 失败: " + ex.Message);
                }
            }
            return s;
        }

        public static void ApplyAutoStart(bool enable)
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (k == null) return;
                    if (enable)
                    {
                        string exe = Path.Combine(AppMeta.BaseDir, "IPExitStabilizer.exe");
                        k.SetValue("IPExitStabilizer", "\"" + exe + "\" --tray", RegistryValueKind.String);
                    }
                    else
                    {
                        k.DeleteValue("IPExitStabilizer", false);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Info("ApplyAutoStart 失败: " + ex.Message);
            }
        }

        public static void SyncUserEnvProxy()
        {
            try
            {
                string proxyUrl = "http://" + AppMeta.ProxyAddr;
                string noProxy = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local,.zhihu.com,.zhimg.com,.jd.com,.360buyimg.com,100ime-iat-api.xfyun.cn";
                using (var k = Registry.CurrentUser.OpenSubKey("Environment", true))
                {
                    if (k == null) return;
                    k.SetValue("HTTP_PROXY", proxyUrl, RegistryValueKind.String);
                    k.SetValue("HTTPS_PROXY", proxyUrl, RegistryValueKind.String);
                    k.SetValue("NODE_USE_ENV_PROXY", "1", RegistryValueKind.String);
                    k.SetValue("NO_PROXY", noProxy, RegistryValueKind.String);
                    k.DeleteValue("ALL_PROXY", false);
                }
            }
            catch { }
        }

        public static List<AppRouteRule> DefaultAppRules()
        {
            return new List<AppRouteRule>
            {
                new AppRouteRule { process = "ChatGPT.exe", target = "GPT-Direct", note = "ChatGPT 桌面版" },
                new AppRouteRule { process = "codex.exe", target = "GPT-Direct", note = "OpenAI Codex" },
                new AppRouteRule { process = "Gemini.exe", target = "Gemini-Direct", note = "Gemini 桌面版" },
                new AppRouteRule { process = "Antigravity.exe", target = "Gemini-Direct", note = "Antigravity IDE" },
                new AppRouteRule { process = "chrome.exe", target = "Browser-JP-Direct", note = "Google Chrome" },
                new AppRouteRule { process = "msedge.exe", target = "Browser-JP-Direct", note = "Microsoft Edge" },
                new AppRouteRule { process = "firefox.exe", target = "Browser-JP-Direct", note = "Firefox 浏览器" },
                new AppRouteRule { process = "SogouExplorer.exe", target = "Browser-JP-Direct", note = "搜狗浏览器" }
            };
        }

        public static RouterConfig LoadRouterConfig()
        {
            lock (_lock)
            {
                try
                {
                    if (File.Exists(AppMeta.RulesPath))
                    {
                        var cfg = Json.Deserialize<RouterConfig>(File.ReadAllText(AppMeta.RulesPath, Encoding.UTF8));
                        if (cfg != null)
                        {
                            if (cfg.selected_nodes == null) cfg.selected_nodes = new Dictionary<string, string>();
                            if (cfg.app_rules == null || cfg.app_rules.Count == 0) cfg.app_rules = DefaultAppRules();
                            return cfg;
                        }
                    }
                }
                catch { }
                return new RouterConfig { app_rules = DefaultAppRules() };
            }
        }

        public static void SaveRouterConfig(RouterConfig cfg)
        {
            lock (_lock)
            {
                try
                {
                    File.WriteAllText(AppMeta.RulesPath, Json.Serialize(cfg), Encoding.UTF8);
                }
                catch (Exception ex)
                {
                    Logger.Info("SaveRouterConfig 失败: " + ex.Message);
                }
            }
        }
    }
}
