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
        public const string Version = "1.10.0";
#if LIVE_TRIAL
        public static readonly bool Trial = true;
        public const string InstanceSuffix = "_LiveTrial1100";
        public const string AppUserModelId = "AppExitRouter.IPExitStabilizer.LiveTrial1100";
        public const int ProxyPort = 27891;
        public const int MihomoApiPort = 29091;
        public const int UiPort = 29092;
#else
        public static readonly bool Trial = false;
        public const string InstanceSuffix = "";
        public const string AppUserModelId = "AppExitRouter.IPExitStabilizer.v1";
        public const int ProxyPort = 7891;
        public const int MihomoApiPort = 19091;
        public const int UiPort = 19092;
#endif
        public const string ProxyHost = "127.0.0.1";
        public static string ProxyAddr { get { return ProxyHost + ":" + ProxyPort; } }
        public static string BaseDir { get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'); } }
        public static string DataDir { get { return Path.Combine(BaseDir, "data"); } }
        public static string SubsDir { get { return Path.Combine(DataDir, "subs"); } }
        public static string UiDir { get { return Path.Combine(BaseDir, "ui"); } }
        public static string ConfigPath { get { return Path.Combine(BaseDir, "config.yaml"); } }
        public static string ConfigBackupPath { get { return Path.Combine(BaseDir, "config.yaml.lastgood"); } }
        public static string SettingsPath { get { return Path.Combine(BaseDir, "settings.json"); } }
        public static string RulesPath { get { return Path.Combine(BaseDir, "rules.json"); } }
        public static string LogPath { get { return Path.Combine(BaseDir, "daemon.log"); } }
        public static string IconPath { get { return Path.Combine(BaseDir, "app.ico"); } }
        public static string PngPath { get { return Path.Combine(BaseDir, "app.png"); } }
    }

    public static class SafeFile
    {
        /// <summary>
        /// Writes UTF-8 (no BOM) content atomically via a temporary file to prevent truncated/corrupted configs on crash or power loss.
        /// </summary>
        public static void WriteAllTextAtomic(string path, string content)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = path + ".tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
            try
            {
                File.WriteAllText(tmp, content ?? "", new UTF8Encoding(false));
                if (File.Exists(path))
                {
                    File.Replace(tmp, path, null, true);
                }
                else
                {
                    File.Move(tmp, path);
                }
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                throw;
            }
        }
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
                    if (fi.Exists && fi.Length > 120 * 1024)
                    {
                        var lines = File.ReadAllLines(AppMeta.LogPath, Encoding.UTF8);
                        if (lines.Length > 350)
                        {
                            var keep = new string[280];
                            Array.Copy(lines, lines.Length - 280, keep, 0, 280);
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
        public bool anti_hijack = true;
        public bool core_restart = true;
        public bool check_hang = true;
        public bool auto_clear_stalls = true;
        public bool guard_notify = true;
        public bool minimize_to_tray = true;
        public bool auto_start = true;
        public string theme = "light"; // light | dark
        public bool dual_vpn_channels = false; // Expand Step 01 into VPN Channel 1 (primary) + VPN Channel 2 (secondary)
        public bool cn_game_direct = true; // Built-in China mainland games & anti-cheat pure network-layer direct protection
    }

    public static class BuiltinGameDirectCatalog
    {
        public static readonly string[] Domains = new[]
        {
            "yjwujian.cn", "narakathegame.com", "netease.com", "163.com", "126.net", "127.net", "easebar.com", "netease.im",
            "qq.com", "wegame.com.cn", "wegame.com", "wegamex.com.hk", "werepository.com.hk",
            "gtimg.cn", "gtimg.com", "qpic.cn", "qlogo.cn", "cdn-go.cn", "gtgres.com",
            "tencent.com", "myqcloud.com", "qcloud.com", "tcdnos.com", "tenpay.com",
            "gcloudsdk.com", "gcloudcs.com", "gcloudsvcs.com", "anticheatexpert.com", "weisurvey.com"
        };

        public static readonly string[] ExtraMihomoDomains = new[]
        {
            "wechat.com", "tencent-cloud.net", "xycdn.com", "yfcloud.com", "yunfancdn.com", "onethingpcs.com"
        };

        public static readonly string[] Processes = new[]
        {
            // Naraka: Bladepoint + NEAC anti-cheat
            "NarakaBladepoint.exe", "NeacClient.exe", "LootHoarder.exe", "LauncherGame.exe", "StartGame.exe",
            "yjwj_patcher.exe", "yjwj_updater.exe", "webview_support_browser.exe", "CCMini.exe",
            // WeGame platform & download/login components
            "wegame.exe", "wegame_env.exe", "wegameservice.exe", "wegame_streaming_service.exe", "WeGameOverlayHost.exe",
            "tgp_daemon.exe", "tgp_launcher.exe", "tgp_minibrowser.exe", "rail.exe", "WGAgent.exe",
            "tcls_core.exe", "TASLogin.exe", "TinyDL.exe", "TinyDL64.exe", "TenioDL.exe",
            "CrossProxy.exe", "web_pay.exe", "QtsUpdater.exe",
            // Delta Force (WeGame CN)
            "DeltaForceClient.exe", "DeltaForceClient-Win64-Shipping.exe", "BHDClient.exe", "BHDClient-Win64-Shipping.exe",
            "MSDKWebLauncher.exe", "MSDKWebViewRender.exe", "df_helper_main.exe",
            // CrossFire (WeGame CN)
            "crossfire.exe", "crossfire_x64.exe", "launchcrossfire.exe", "GameLoader.exe", "QRLauncher.exe",
            "QQLogin.exe", "ntcls_core.exe", "ntcls_daemon.exe", "ntcls_launcher.exe", "TCLSHost.exe", "Tencentdl.exe",
            // Tencent ACE / SGuard / TenProtect anti-cheat
            "ACE-Service64.exe", "ACE-Tray.exe", "ACE-Helper.exe", "ACE-Setup64.exe",
            "SGuard64.exe", "SGuard32.exe", "SGuardSvc64.exe", "SGuardSvc32.exe",
            "SGuardUpdate64.exe", "SGuardUpdate32.exe",
            "TenSafe.exe", "TP3Helper.exe", "TPHelper.exe", "TPSvc.exe", "TGuard.exe", "TGuardSvc.exe"
        };
    }

    public class SavedSubscription
    {
        public string id = "";           // e.g. "sub-20261213-xxxx"
        public string channel_id = "custom"; // "custom" or custom channel key
        public string channel_name = "自定义订阅通道";
        public string name = "";         // User-given subscription name
        public string type = "subscription_url"; // subscription_url | local_file | local_port
        public string url = "";          // Remote Clash YAML subscription URL (stored locally only)
        public string local_path = "";   // Local YAML file or cached subscription file
        public int port = 0;
        public string updated_at = "";
        public long upload = 0;
        public long download = 0;
        public long total = 0;
        public long expire = 0;          // Unix timestamp seconds
    }

    public class RouteLineRule
    {
        public bool timeout_switch;
        public string exit_id = "";
        public string id = "";          // Mihomo select group name: GPT-Direct / Gemini-Direct / Browser-JP-Direct / Custom-...
        public string name = "";        // User-facing title
        public string description = ""; // Short description
        public string country = "JP";   // Locked country code (JP, US, SG, TW, KR, UK, DE, ...) or ANY
        public string icon = "custom";  // gpt | gemini | browser | custom
        public bool builtin = false;    // Built-in core lines cannot be deleted, but their country/name/node are fully editable
        public bool bypass_direct = false; // True = manually disconnected from VPN (routes DIRECT via local ISP, preserving country & pinned node)
        public string probe_url = "";   // Read-only probe URL
    }

    public class DirectWebsiteRule
    {
        public string domain = "";
        public string note = "";
    }

    public class AppRouteRule
    {
        public string process = "";
        public string target = "Browser-JP-Direct";
        public string note = "";
    }

    public class RouterConfig
    {
        public string maintenance_general_node = "";
        public string active_channel = "";     // Active VPN channel id (e.g. clash_verge | qianmo | custom | local_port)
        public string active_channel_name = ""; // Display name of active VPN channel
        public string active_source_id = "";   // Active sub-subscription id (e.g. file:... | sub:... | port:...)
        public string source_type = "";        // local_file | subscription_url | local_port
        public string source_label = "";       // Display name of active sub-subscription
        public string source_path = "";        // Local YAML path (or cached remote YAML)
        public string subscription_url = "";   // Active remote URL if subscription_url
        public int upstream_port = 0;
        // Optional VPN Channel 2 (active when UserSettings.dual_vpn_channels == true)
        public string secondary_channel = "";
        public string secondary_channel_name = "";
        public string secondary_source_id = "";
        public string secondary_source_type = ""; // local_file | subscription_url | blueberry_dir
        public string secondary_source_label = "";
        public string secondary_source_path = "";
        public string secondary_sub_url = "";
        public Dictionary<string, string> selected_nodes = new Dictionary<string, string>();
        // Per-subscription memory of fixed nodes: source_id -> (group_id -> node_name)
        public Dictionary<string, Dictionary<string, string>> source_selected_nodes = new Dictionary<string, Dictionary<string, string>>();
        public List<SavedSubscription> saved_sources = new List<SavedSubscription>();
        public List<string> hidden_sources = new List<string>();
        public List<string> hidden_channels = new List<string>();
        public List<RouteLineRule> route_lines = new List<RouteLineRule>();
        public bool quark_defaults_v190;
        public List<AppRouteRule> app_rules = new List<AppRouteRule>();
        public List<DirectWebsiteRule> direct_websites = new List<DirectWebsiteRule>();
    }

    public static class StateStore
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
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

                if (string.IsNullOrEmpty(s.theme) || (s.theme != "light" && s.theme != "dark"))
                    s.theme = "light";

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

        public static UserSettings SaveSettings(UserSettings s, bool updateStartup = false)
        {
            lock (_lock)
            {
                try
                {
                    if (string.IsNullOrEmpty(s.theme) || (s.theme != "light" && s.theme != "dark"))
                        s.theme = "light";
                    SafeFile.WriteAllTextAtomic(AppMeta.SettingsPath, Json.Serialize(s));
                    if (updateStartup) ApplyAutoStart(s.auto_start);
                    Logger.Info("设置已保存: 最小化到托盘=" + s.minimize_to_tray + ", 开机自启动=" + s.auto_start + ", 外观=" + s.theme);
                }
                catch (Exception ex)
                {
                    Logger.Info("SaveSettings 失败: " + ex.Message);
                    throw;
                }
            }
            return s;
        }

        public static void ApplyAutoStart(bool enable)
        {
            if (AppMeta.Trial) return;
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                {
                    if (k == null) throw new IOException("无法打开登录启动项");
                    if (enable)
                    {
                        string exe = Path.Combine(AppMeta.BaseDir, "IPExitStabilizer.exe");
                        k.SetValue("IPExitStabilizer", "\"" + exe + "\" --tray", RegistryValueKind.String);
                    }
                    else
                    {
                        k.DeleteValue("IPExitStabilizer", false);
                    }
                    if ((k.GetValue("IPExitStabilizer") != null) != enable)
                        throw new IOException("登录启动项未生效");
                }
            }
            catch (Exception ex)
            {
                Logger.Info("ApplyAutoStart 失败: " + ex.Message);
                throw new IOException("开机自启动未保存，请检查 Windows 启动设置", ex);
            }
        }

        public static List<RouteLineRule> DefaultRouteLines()
        {
            return new List<RouteLineRule>
            {
                new RouteLineRule
                {
                    id = "GPT-Direct",
                    name = "ChatGPT / Codex",
                    description = "ChatGPT 桌面应用、Codex 与 Claude 专用出口",
                    country = "US",
                    icon = "gpt",
                    builtin = true,
                    probe_url = "https://chatgpt.com/cdn-cgi/trace"
                },
                new RouteLineRule
                {
                    id = "Gemini-Direct",
                    name = "Gemini / Antigravity",
                    description = "Gemini 桌面版、Antigravity IDE 与 Google AI 专用出口",
                    country = "JP",
                    icon = "gemini",
                    builtin = true,
                    probe_url = "https://www.gstatic.com/generate_204"
                },
                new RouteLineRule
                {
                    id = "Browser-JP-Direct",
                    name = "浏览器组",
                    description = "Chrome / Edge / Firefox 海外流量出口，国内网站自动直连",
                    country = "JP",
                    icon = "browser",
                    builtin = true,
                    probe_url = "https://www.google.com/generate_204"
                }
            };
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
                new AppRouteRule { process = "quark.exe", target = "Browser-JP-Direct", note = "夸克浏览器" },
                new AppRouteRule { process = "msedge.exe", target = "Browser-JP-Direct", note = "Microsoft Edge" },
                new AppRouteRule { process = "firefox.exe", target = "Browser-JP-Direct", note = "Firefox 浏览器" },
                new AppRouteRule { process = "SogouExplorer.exe", target = "Browser-JP-Direct", note = "搜狗浏览器" }
            };
        }

        public static void EnsureBuiltinRouteLines(RouterConfig cfg)
        {
            if (cfg.route_lines == null) cfg.route_lines = new List<RouteLineRule>();
            var defaults = DefaultRouteLines();
            var byId = new Dictionary<string, RouteLineRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var l in cfg.route_lines)
            {
                if (l != null && !string.IsNullOrWhiteSpace(l.id))
                    byId[l.id] = l;
            }
            for (int i = 0; i < defaults.Count; i++)
            {
                var def = defaults[i];
                RouteLineRule existing;
                if (!byId.TryGetValue(def.id, out existing))
                {
                    cfg.route_lines.Insert(Math.Min(i, cfg.route_lines.Count), def);
                }
                else
                {
                    existing.builtin = true;
                    if (string.IsNullOrWhiteSpace(existing.name)) existing.name = def.name;
                    if (string.IsNullOrWhiteSpace(existing.icon)) existing.icon = def.icon;
                    if (string.IsNullOrWhiteSpace(existing.probe_url)) existing.probe_url = def.probe_url;
                    if (string.IsNullOrWhiteSpace(existing.country)) existing.country = def.country;
                }
            }
        }

        internal static void ApplyBrowserUpgrade(RouterConfig cfg)
        {
            if (cfg.quark_defaults_v190) return;
            cfg.quark_defaults_v190 = true;
            if (!cfg.route_lines.Exists(l => l != null && l.id == "Browser-JP-Direct") ||
                !cfg.app_rules.Exists(r => r != null && r.target == "Browser-JP-Direct") ||
                cfg.app_rules.Exists(r => r != null && string.Equals(r.process, "quark.exe", StringComparison.OrdinalIgnoreCase))) return;
            cfg.app_rules.Add(DefaultAppRules().Find(r => r.process == "quark.exe"));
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
                            if (cfg.source_selected_nodes == null) cfg.source_selected_nodes = new Dictionary<string, Dictionary<string, string>>();
                            if (cfg.saved_sources == null) cfg.saved_sources = new List<SavedSubscription>();
                            if (cfg.hidden_sources == null) cfg.hidden_sources = new List<string>();
                            if (cfg.hidden_channels == null) cfg.hidden_channels = new List<string>();
                            if (cfg.app_rules == null) cfg.app_rules = DefaultAppRules();
                            if (cfg.route_lines == null) cfg.route_lines = new List<RouteLineRule>();
                            if (cfg.direct_websites == null) cfg.direct_websites = new List<DirectWebsiteRule>();
                            if (cfg.secondary_channel == null) cfg.secondary_channel = "";
                            if (cfg.secondary_channel_name == null) cfg.secondary_channel_name = "";
                            if (cfg.secondary_source_id == null) cfg.secondary_source_id = "";
                            if (cfg.secondary_source_type == null) cfg.secondary_source_type = "";
                            if (cfg.secondary_source_label == null) cfg.secondary_source_label = "";
                            if (cfg.secondary_source_path == null) cfg.secondary_source_path = "";
                            if (cfg.secondary_sub_url == null) cfg.secondary_sub_url = "";
                            // Backfill active_source_id for v1.0/v1.1 configs
                            if (string.IsNullOrEmpty(cfg.active_source_id) && !string.IsNullOrEmpty(cfg.source_type))
                            {
                                if (cfg.source_type == "local_file" && !string.IsNullOrEmpty(cfg.source_path))
                                    cfg.active_source_id = "file:" + cfg.source_path;
                                else if (cfg.source_type == "local_port" && cfg.upstream_port > 0)
                                    cfg.active_source_id = "port:" + cfg.upstream_port;
                                else if (cfg.source_type == "subscription_url" && !string.IsNullOrEmpty(cfg.source_path))
                                    cfg.active_source_id = "file:" + cfg.source_path;
                            }
                            ApplyBrowserUpgrade(cfg);
                            return cfg;
                        }
                    }
                }
                catch { }
                return new RouterConfig
                {
                    quark_defaults_v190 = true,
                    route_lines = DefaultRouteLines(),
                    app_rules = DefaultAppRules()
                };
            }
        }

        public static void SaveRouterConfig(RouterConfig cfg)
        {
            lock (_lock)
            {
                try
                {
                    SafeFile.WriteAllTextAtomic(AppMeta.RulesPath, Json.Serialize(cfg));
                }
                catch (Exception ex)
                {
                    Logger.Info("SaveRouterConfig 失败: " + ex.Message);
                    throw;
                }
            }
        }
    }
}
