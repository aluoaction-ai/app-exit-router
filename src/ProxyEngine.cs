using System;
using YamlDotNet.RepresentationModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace AppExitRouter
{
    public class CountryCountDto
    {
        public string code = "";
        public string name = "";
        public int count = 0;
    }

    public class VpnSubSourceDto
    {
        public List<ExitOption> exits = new List<ExitOption>();
        public string id = "";
        public string channel_id = "";
        public string channel_name = "";
        public string name = "";
        public string label = "";
        public string type = "";   // local_file | subscription_url | local_port
        public string path = "";
        public int port = 0;
        public bool has_url = false;
        public int node_count = 0;
        public List<CountryCountDto> countries_preview = new List<CountryCountDto>();
        public List<string> quota_hints = new List<string>();
        public long quota_used_bytes = 0;
        public long quota_total_bytes = 0;
        public int quota_percent = -1; // -1 = unknown
        public string quota_text = "";
        public string expire_text = "";
        public bool quota_exhausted = false;
        public string updated_at = "";
        public bool running = false;
        public bool active = false;
        public bool removable = false;
        public bool disk_deletable = false;
        public bool refreshable = false;
        public int priority = 100;
    }

    public class VpnChannelDto
    {
        public string id = "";
        public string name = "";
        public string kind = ""; // client | custom | port
        public bool running = false;
        public bool active = false;
        public bool removable = false;
        public int healthy_count = 0;
        public int total_count = 0;
        public List<VpnSubSourceDto> sources = new List<VpnSubSourceDto>();
    }

    public class ParsedNode
    {
        public string Name;
        public string RawYamlBlock; // Already indented under proxies: with 2 spaces
        public string CountryCode = "OTHER";
        public string CountryName = "其他地区";
        public string Tier = "std"; // core | edge | std
        public bool AiRisk = false;
        internal string MaintenanceCountry;
        internal RouteNodeOrigin MaintenanceOrigin;
    }

    public class ParsedYamlInfo
    {
        public List<ParsedNode> Nodes = new List<ParsedNode>();
        public List<string> QuotaHints = new List<string>();
        public bool QuotaExhausted = false;
    }

    public class NodeMetaDto
    {
        public string name = "";
        public string country = "OTHER";
        public string country_name = "其他地区";
        public string tier = "std";
        public bool ai_risk = false;
        public bool? probe_ok = null;
        public int? probe_ms = null;
    }

    public class CountryGroupDto
    {
        public string code = "";
        public string name = "";
        public int count = 0;
        public bool ai_risk = false;
        public List<NodeMetaDto> nodes = new List<NodeMetaDto>();
    }

    public class RouteLineStatusDto
    {
        public string id = "";
        public string name = "";
        public string description = "";
        public string country = "JP";
        public string country_name = "日本";
        public bool ai_risk = false;
        public bool country_fallback = false;
        public string icon = "custom";
        public bool builtin = false;
        public bool bypass_direct = false;
        public string node = "未配置";
        public string node_tier = "std";
        public string node_country = "";
        public List<string> options = new List<string>();
        public List<NodeMetaDto> options_meta = new List<NodeMetaDto>();
        public int same_country_count = 0;
        public int? ms = null;
        public bool? ok = null;
        public string suggested_node = "";
        public int? suggested_ms = null;
        public int alive_options_count = -1;
        public List<string> bound_apps = new List<string>();
    }

    public class ProbeSnapshot
    {
        public string gpt_node = "未配置";
        public List<string> gpt_options = new List<string>();
        public int? gpt_ms = null;
        public bool? gpt_ok = null;

        public string gemini_node = "未配置";
        public List<string> gemini_options = new List<string>();
        public int? gemini_ms = null;
        public bool? gemini_ok = null;

        public string browser_node = "未配置";
        public List<string> browser_options = new List<string>();
        public int? browser_ms = null;
        public bool? browser_ok = null;

        public List<RouteLineStatusDto> route_lines = new List<RouteLineStatusDto>();
        public List<CountryGroupDto> countries = new List<CountryGroupDto>();
        public List<NodeMetaDto> all_nodes_meta = new List<NodeMetaDto>();
        public List<string> all_nodes = new List<string>();
        public List<string> active_quota_hints = new List<string>();
        public List<string> blocked_app_rules = new List<string>();
        public bool active_quota_exhausted = false;
        public bool all_lines_down = false;
        public string source_warning = "";
        public int secondary_node_count = 0;
        public string secondary_warning = "";
        public string last_probe = "";
    }

    public class CountrySpec
    {
        public string Code;
        public string Name;
        public Regex Pattern;
        public bool AiRisk;
        public int Order;
    }

    public static class CountryCatalog
    {
        public static readonly List<CountrySpec> Specs = new List<CountrySpec>
        {
            new CountrySpec { Code = "JP", Name = "日本", Order = 1, AiRisk = false, Pattern = new Regex(@"日本|\bJP\b|Japan|Tokyo|Osaka|东京|大阪", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "US", Name = "美国", Order = 2, AiRisk = false, Pattern = new Regex(@"美国|美國|\bUS\b|USA|United\s*States|Los\s*Angeles|San\s*Jose|Seattle|Silicon|New\s*York|Dallas|Chicago|洛杉矶|圣何塞|西雅图|纽约", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "SG", Name = "新加坡", Order = 3, AiRisk = false, Pattern = new Regex(@"新加坡|狮城|\bSG\b|Singapore", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "TW", Name = "台湾", Order = 4, AiRisk = false, Pattern = new Regex(@"台湾|台灣|台北|\bTW\b|Taiwan|Taipei", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "KR", Name = "韩国", Order = 5, AiRisk = false, Pattern = new Regex(@"韩国|韓國|首尔|\bKR\b|Korea|Seoul", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "UK", Name = "英国", Order = 6, AiRisk = false, Pattern = new Regex(@"英国|英國|伦敦|\bUK\b|\bGB\b|United\s*Kingdom|Britain|London", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "DE", Name = "德国", Order = 7, AiRisk = false, Pattern = new Regex(@"德国|德國|法兰克福|\bDE\b|Germany|Frankfurt", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "FR", Name = "法国", Order = 8, AiRisk = false, Pattern = new Regex(@"法国|法國|巴黎|\bFR\b|France|Paris", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "NL", Name = "荷兰", Order = 9, AiRisk = false, Pattern = new Regex(@"荷兰|荷蘭|阿姆斯特丹|\bNL\b|Netherlands|Amsterdam", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "CA", Name = "加拿大", Order = 10, AiRisk = false, Pattern = new Regex(@"加拿大|\bCA\b|Canada|Toronto|Vancouver", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "AU", Name = "澳大利亚", Order = 11, AiRisk = false, Pattern = new Regex(@"澳大利亚|澳洲|\bAU\b|Australia|Sydney|Melbourne", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "NZ", Name = "新西兰", Order = 12, AiRisk = false, Pattern = new Regex(@"新西兰|紐西蘭|\bNZ\b|New\s*Zealand|Auckland", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "MY", Name = "马来西亚", Order = 13, AiRisk = false, Pattern = new Regex(@"马来西亚|馬來西亞|\bMY\b|Malaysia", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "TH", Name = "泰国", Order = 14, AiRisk = false, Pattern = new Regex(@"泰国|泰國|\bTH\b|Thailand|Bangkok", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "VN", Name = "越南", Order = 15, AiRisk = false, Pattern = new Regex(@"越南|\bVN\b|Vietnam", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "PH", Name = "菲律宾", Order = 16, AiRisk = false, Pattern = new Regex(@"菲律宾|菲律賓|\bPH\b|Philippines", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "ID", Name = "印度尼西亚", Order = 17, AiRisk = false, Pattern = new Regex(@"印度尼西亚|印尼|\bID\b|Indonesia|Jakarta", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "IN", Name = "印度", Order = 18, AiRisk = false, Pattern = new Regex(@"印度(?!尼西亚)|\bIN\b|India|Mumbai", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "AE", Name = "阿联酋", Order = 19, AiRisk = false, Pattern = new Regex(@"阿联酋|迪拜|\bAE\b|UAE|Dubai", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "TR", Name = "土耳其", Order = 20, AiRisk = false, Pattern = new Regex(@"土耳其|\bTR\b|Turkey|Istanbul", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "EG", Name = "埃及", Order = 21, AiRisk = false, Pattern = new Regex(@"埃及|\bEG\b|Egypt", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "MX", Name = "墨西哥", Order = 22, AiRisk = false, Pattern = new Regex(@"墨西哥|\bMX\b|Mexico", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "BR", Name = "巴西", Order = 23, AiRisk = false, Pattern = new Regex(@"巴西|\bBR\b|Brazil", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "CL", Name = "智利", Order = 24, AiRisk = false, Pattern = new Regex(@"智利|\bCL\b|Chile", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "AR", Name = "阿根廷", Order = 25, AiRisk = false, Pattern = new Regex(@"阿根廷|\bAR\b|Argentina", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "PK", Name = "巴基斯坦", Order = 26, AiRisk = false, Pattern = new Regex(@"巴基斯坦|\bPK\b|Pakistan", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "ZA", Name = "南非", Order = 27, AiRisk = false, Pattern = new Regex(@"南非|\bZA\b|South\s*Africa", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "HK", Name = "香港", Order = 90, AiRisk = true, Pattern = new Regex(@"香港|\bHK\b|Hong\s*Kong", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "MO", Name = "澳门", Order = 91, AiRisk = true, Pattern = new Regex(@"澳门|澳門|\bMO\b|Macau", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "RU", Name = "俄罗斯", Order = 92, AiRisk = true, Pattern = new Regex(@"俄罗斯|俄羅斯|\bRU\b|Russia|Moscow", RegexOptions.IgnoreCase | RegexOptions.Compiled) },
            new CountrySpec { Code = "CN", Name = "中国/回国", Order = 93, AiRisk = true, Pattern = new Regex(@"中国|回国|\bCN\b", RegexOptions.IgnoreCase | RegexOptions.Compiled) }
        };

        public static CountrySpec Detect(string nodeName)
        {
            if (!string.IsNullOrEmpty(nodeName))
            {
                foreach (var s in Specs)
                {
                    if (s.Pattern.IsMatch(nodeName)) return s;
                }
            }
            return new CountrySpec { Code = "OTHER", Name = "其他地区", Order = 99, AiRisk = false };
        }

        public static string GetName(string code)
        {
            if (string.IsNullOrEmpty(code) || code.Equals("ANY", StringComparison.OrdinalIgnoreCase))
                return "不限国家";
            foreach (var s in Specs)
            {
                if (s.Code.Equals(code, StringComparison.OrdinalIgnoreCase)) return s.Name;
            }
            return "其他地区";
        }

        public static bool IsAiRisk(string code)
        {
            if (string.IsNullOrEmpty(code)) return false;
            foreach (var s in Specs)
            {
                if (s.Code.Equals(code, StringComparison.OrdinalIgnoreCase)) return s.AiRisk;
            }
            return false;
        }

        public static int GetOrder(string code)
        {
            if (string.IsNullOrEmpty(code)) return 999;
            foreach (var s in Specs)
            {
                if (s.Code.Equals(code, StringComparison.OrdinalIgnoreCase)) return s.Order;
            }
            return 99;
        }
    }

    internal class ClashVergeProfileMeta
    {
        public string Name = "";
        public string File = "";
        public bool HasUrl = false;
        public long Upload = 0;
        public long Download = 0;
        public long Total = 0;
        public long Expire = 0;
        public long Updated = 0;
    }

    /// <summary>
    /// Multi-VPN channel & sub-subscription discovery, quota diagnostics, strictly country-locked pure-select
    /// Mihomo config builder with rollback safety, zero-disruption hot reload, and read-only connectivity probes.
    /// </summary>
    public partial class ProxyEngine
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
        private readonly object _procLock = new object();
        private readonly object _probeLock = new object();
        private readonly object _cfgLock = new object();
        private Process _mihomoProc;
        private readonly ProxyGuard _guard;
        private RouterConfig _routerCfg;
        private ProbeSnapshot _probe = new ProbeSnapshot();
        private Dictionary<string, ParsedNode> _nodeMap = new Dictionary<string, ParsedNode>(StringComparer.Ordinal);
        private HashSet<string> _browserOnlyNodes = new HashSet<string>(StringComparer.Ordinal);
        private Dictionary<string, bool> _groupFallbackMap = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private Dictionary<string, List<string>> _groupPools = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Tuple<bool, int?, DateTime>> _nodeDelayCache = new Dictionary<string, Tuple<bool, int?, DateTime>>(StringComparer.Ordinal);
        private readonly Dictionary<string, DateTime> _autoOptionScanAt = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private int _optionsProbeBusy = 0;
        private volatile bool _running = false;
        private Thread _watchdogThread;
        private Thread _probeThread;
        private int _mihomoRestarts = 0;

        private int _revision;
        private readonly string _controllerSecret = Guid.NewGuid().ToString("N");
        internal object ConfigLock { get { return _cfgLock; } }
        private static T Copy<T>(T value)
        {
            var serializer = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            return serializer.Deserialize<T>(serializer.Serialize(value));
        }
        public RouterConfig RouterCfg { get { lock (_cfgLock) return Copy(_routerCfg); } }
        public int MihomoRestarts { get { return _mihomoRestarts; } }

        static ProxyEngine()
        {
            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls12; }
            catch { }
        }

        public ProxyEngine(ProxyGuard guard)
        {
            _guard = guard;
            _guard.HealthyListener = CheckLocalCore;
            _guard.Restored = OnProxyRestored;
            _notifyEnabled = StateStore.LoadSettings().guard_notify;
            _routerCfg = StateStore.LoadRouterConfig();
            if (File.Exists(AppMeta.ConfigPath))
            {
                var line = File.ReadLines(AppMeta.ConfigPath).Take(32).FirstOrDefault(x => Regex.IsMatch(x, "^secret: [a-f0-9]{32}$"));
                if (line != null) _controllerSecret = line.Substring(8);
            }
        }

        public ProbeSnapshot GetProbeSnapshot()
        {
            lock (_probeLock)
            {
                return new ProbeSnapshot
                {
                    gpt_node = _probe.gpt_node,
                    gpt_options = new List<string>(_probe.gpt_options),
                    gpt_ms = _probe.gpt_ms,
                    gpt_ok = _probe.gpt_ok,
                    gemini_node = _probe.gemini_node,
                    gemini_options = new List<string>(_probe.gemini_options),
                    gemini_ms = _probe.gemini_ms,
                    gemini_ok = _probe.gemini_ok,
                    browser_node = _probe.browser_node,
                    browser_options = new List<string>(_probe.browser_options),
                    browser_ms = _probe.browser_ms,
                    browser_ok = _probe.browser_ok,
                    route_lines = new List<RouteLineStatusDto>(_probe.route_lines),
                    countries = new List<CountryGroupDto>(_probe.countries),
                    all_nodes_meta = new List<NodeMetaDto>(_probe.all_nodes_meta),
                    all_nodes = new List<string>(_probe.all_nodes),
                    active_quota_hints = new List<string>(_probe.active_quota_hints),
                    blocked_app_rules = new List<string>(_probe.blocked_app_rules),
                    active_quota_exhausted = _probe.active_quota_exhausted,
                    all_lines_down = _probe.all_lines_down,
                    source_warning = _probe.source_warning,
                    secondary_node_count = _probe.secondary_node_count,
                    secondary_warning = _probe.secondary_warning,
                    last_probe = _probe.last_probe
                };
            }
        }

        public List<AppRouteRule> GetAppRulesCopy()
        {
            lock (_cfgLock)
            {
                return Copy(_routerCfg.app_rules);
            }
        }

        public static string FindMihomoExecutable()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string[] candidates = new[]
            {
                Path.Combine(AppMeta.BaseDir, "mihomo.exe"),
                Path.Combine(AppMeta.BaseDir, "verge-mihomo.exe"),
                Path.Combine(pf, @"Clash Verge\verge-mihomo.exe")
            };
            foreach (var c in candidates)
            {
                if (File.Exists(c)) return c;
            }
            return null;
        }

        private static bool IsProcessRunning(params string[] names)
        {
            var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    try { running.Add(p.ProcessName); } catch { }
                }
            }
            catch { }
            foreach (var n in names)
                if (running.Contains(n)) return true;
            return false;
        }

        private static string FormatBytes(long bytes)
        {
            if (bytes <= 0) return "0 B";
            double b = bytes;
            string[] units = new[] { "B", "KB", "MB", "GB", "TB" };
            int idx = 0;
            while (b >= 1024 && idx < units.Length - 1) { b /= 1024.0; idx++; }
            return b.ToString(idx >= 3 ? "0.00" : "0.0", CultureInfo.InvariantCulture) + " " + units[idx];
        }

        private static string FormatUnixDate(long unixSec)
        {
            if (unixSec <= 0) return "";
            try
            {
                var dt = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(unixSec).ToLocalTime();
                return dt.ToString("yyyy-MM-dd");
            }
            catch { return ""; }
        }

        private static void PopulateQuotaFields(VpnSubSourceDto dto, long upload, long download, long total, long expire)
        {
            long used = (long)Math.Min((decimal)long.MaxValue, (decimal)Math.Max(0, upload) + Math.Max(0, download));
            dto.quota_used_bytes = used;
            dto.quota_total_bytes = total;
            if (total > 0)
            {
                long rem = Math.Max(0, total - used);
                dto.quota_percent = (int)Math.Min(100, Math.Max(0, Math.Round(used * 100.0 / total)));
                dto.quota_text = "剩余 " + FormatBytes(rem) + " / 共 " + FormatBytes(total);
                if (used >= total) dto.quota_exhausted = true;
            }
            if (expire > 0)
            {
                dto.expire_text = FormatUnixDate(expire);
                long nowSec = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
                if (expire < nowSec) dto.quota_exhausted = true;
            }
        }

        private static Dictionary<string, ClashVergeProfileMeta> ParseClashVergeProfilesIndex(string indexPath)
        {
            var map = new Dictionary<string, ClashVergeProfileMeta>(StringComparer.OrdinalIgnoreCase);
            if (!File.Exists(indexPath)) return map;
            try
            {
                foreach (var item in ReadList(File.ReadAllText(indexPath), "items").OfType<YamlMappingNode>())
                {
                    var extra = Field(item, "extra") as YamlMappingNode;
                    var file = Value(item, "file");
                    if (file.Length == 0) continue;
                    map[file] = new ClashVergeProfileMeta {
                        File = file, Name = Value(item, "name"), HasUrl = Value(item, "url").Length > 0,
                        Updated = Number(item, "updated"), Upload = Number(extra, "upload"),
                        Download = Number(extra, "download"), Total = Number(extra, "total"), Expire = Number(extra, "expire")
                    };
                }
            }
            catch { }
            return map;
        }

        private static string TryReadQianmoCurrentProfileId(string qianmoDir)
        {
            try
            {
                string sp = Path.Combine(qianmoDir, "shared_preferences.json");
                if (!File.Exists(sp)) return "";
                string txt = File.ReadAllText(sp, Encoding.UTF8);
                var m = Regex.Match(txt, @"currentProfileId\\""\s*:\s*(\d+)");
                if (!m.Success) m = Regex.Match(txt, @"""currentProfileId""\s*:\s*(\d+)");
                if (m.Success) return m.Groups[1].Value;
            }
            catch { }
            return "";
        }

        private static List<CountryCountDto> BuildCountryPreview(List<ParsedNode> nodes)
        {
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var n in nodes)
            {
                if (n.AiRisk) continue;
                int c;
                counts.TryGetValue(n.CountryCode, out c);
                counts[n.CountryCode] = c + 1;
            }
            if (counts.Count == 0)
            {
                foreach (var n in nodes)
                {
                    int c;
                    counts.TryGetValue(n.CountryCode, out c);
                    counts[n.CountryCode] = c + 1;
                }
            }
            return counts
                .OrderBy(kv => CountryCatalog.GetOrder(kv.Key))
                .ThenByDescending(kv => kv.Value)
                .Take(12)
                .Select(kv => new CountryCountDto { code = kv.Key, name = CountryCatalog.GetName(kv.Key), count = kv.Value })
                .ToList();
        }

        /// <summary>
        /// Discovers all local VPN channels and their sub-subscriptions, plus user-saved custom subscriptions and local proxy ports.
        /// Includes quota/expiry diagnostics (even for traffic-exhausted profiles!) so users immediately see why an airport failed.
        /// </summary>
        public List<VpnChannelDto> DiscoverChannels()
        {
            return DiscoverChannels(false);
        }

        internal static bool InUseByChannel(RouterConfig cfg, string id, string path)
        {
            return (!String.IsNullOrEmpty(id) && (String.Equals(cfg.active_source_id,id,StringComparison.OrdinalIgnoreCase) ||
                        String.Equals(cfg.secondary_source_id,id,StringComparison.OrdinalIgnoreCase))) ||
                   (!String.IsNullOrEmpty(path) && (String.Equals(cfg.source_path,path,StringComparison.OrdinalIgnoreCase) ||
                        String.Equals(cfg.secondary_source_path,path,StringComparison.OrdinalIgnoreCase)));
        }

        public List<VpnChannelDto> DiscoverChannels(bool includeHidden)
        {
            var channels = new List<VpnChannelDto>();
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            string activeSourceId;
            string activeSourcePath;
            string activeChannelId;
            RouterConfig protectedSources;
            List<SavedSubscription> savedCopy;
            HashSet<string> hiddenSources;
            HashSet<string> hiddenChannels;
            HashSet<string> boundExits;
            lock (_cfgLock)
            {
                activeSourceId = _routerCfg.active_source_id ?? "";
                activeSourcePath = _routerCfg.source_path ?? "";
                activeChannelId = _routerCfg.active_channel ?? "";
                protectedSources = new RouterConfig { active_source_id = activeSourceId, source_path = activeSourcePath,
                    secondary_source_id = _routerCfg.secondary_source_id, secondary_source_path = _routerCfg.secondary_source_path };
                savedCopy = Copy(_routerCfg.saved_sources);
                hiddenSources = new HashSet<string>(_routerCfg.hidden_sources ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
                hiddenChannels = new HashSet<string>(_routerCfg.hidden_channels ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
                boundExits = CollectBoundExits(_routerCfg);
            }

            Func<VpnSubSourceDto, bool> isActiveDto = dto =>
            {
                if (!string.IsNullOrEmpty(activeSourceId) && dto.id.Equals(activeSourceId, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (string.IsNullOrEmpty(activeSourceId) && dto.type == "local_file" && !string.IsNullOrEmpty(activeSourcePath) &&
                    dto.path.Equals(activeSourcePath, StringComparison.OrdinalIgnoreCase))
                    return true;
                return false;
            };

            var clientSpecs = new[]
            {
                new { Id = "clash_verge", Client = "Clash Verge Rev", BaseDir = Path.Combine(appData, @"io.github.clash-verge-rev.clash-verge-rev"), Dir = Path.Combine(appData, @"io.github.clash-verge-rev.clash-verge-rev\profiles"), Procs = new[] { "clash-verge", "verge-mihomo" }, Prio = 10 },
                new { Id = "qianmo", Client = "阡陌星云", BaseDir = Path.Combine(appData, @"com.qianmo\qianmo"), Dir = Path.Combine(appData, @"com.qianmo\qianmo\profiles"), Procs = new[] { "Qianmo", "QianmoCore" }, Prio = 20 },
                new { Id = "flclash", Client = "FlClash", BaseDir = Path.Combine(appData, @"com.follow.clash"), Dir = Path.Combine(appData, @"com.follow.clash\profiles"), Procs = new[] { "FlClash", "FlClashCore" }, Prio = 30 },
                new { Id = "mihomo_party", Client = "Mihomo Party", BaseDir = Path.Combine(appData, @"mihomo-party"), Dir = Path.Combine(appData, @"mihomo-party\profiles"), Procs = new[] { "mihomo-party", "mihomo" }, Prio = 40 },
                new { Id = "cfw", Client = "Clash for Windows", BaseDir = Path.Combine(appData, @"clash_win"), Dir = Path.Combine(appData, @"clash_win\profiles"), Procs = new[] { "Clash for Windows", "clash-win64" }, Prio = 50 },
                new { Id = "clashmi", Client = "ClashMi", BaseDir = Path.Combine(appData, @"clashmi\clashmi"), Dir = Path.Combine(appData, @"clashmi\clashmi"), Procs = new[] { "clashmi" }, Prio = 60 }
            };

            foreach (var spec in clientSpecs)
            {
                if (!Directory.Exists(spec.Dir)) continue;
                bool isRunning = IsProcessRunning(spec.Procs);
                string[] files;
                try { files = Directory.GetFiles(spec.Dir, "*.yaml"); }
                catch { continue; }

                Dictionary<string, ClashVergeProfileMeta> cvMeta = null;
                if (spec.Id == "clash_verge")
                    cvMeta = ParseClashVergeProfilesIndex(Path.Combine(spec.BaseDir, "profiles.yaml"));

                string qianmoCurrentId = (spec.Id == "qianmo") ? TryReadQianmoCurrentProfileId(spec.BaseDir) : "";

                var subList = new List<VpnSubSourceDto>();
                foreach (var f in files)
                {
                    string fn = Path.GetFileName(f);
                    if (fn.Equals("Merge.yaml", StringComparison.OrdinalIgnoreCase) ||
                        fn.Equals("list.yml", StringComparison.OrdinalIgnoreCase) ||
                        fn.Equals("profiles.yaml", StringComparison.OrdinalIgnoreCase) ||
                        fn.StartsWith("backup", StringComparison.OrdinalIgnoreCase))
                        continue;

                    try
                    {
                        var fi = new FileInfo(f);
                        if (fi.Length > MaxYamlBytes) continue;
                        string text = File.ReadAllText(f, Encoding.UTF8);


                        var parsed = ExtractNodesAndHintsFromYaml(text);
                        // Keep profiles that have EITHER valid nodes OR quota/exhausted hints (so exhausted airports are clearly visible!)
                        if (parsed.Nodes.Count == 0 && parsed.QuotaHints.Count == 0) continue;

                        string displayName = Path.GetFileNameWithoutExtension(fn);
                        ClashVergeProfileMeta cm = null;
                        if (cvMeta != null && cvMeta.TryGetValue(fn, out cm) && !string.IsNullOrEmpty(cm.Name))
                            displayName = cm.Name;
                        else if (spec.Id == "qianmo" && !string.IsNullOrEmpty(qianmoCurrentId) && displayName == qianmoCurrentId)
                            displayName = displayName + " (当前)";

                        var dto = new VpnSubSourceDto
                        {
                            id = "file:" + f,
                            channel_id = spec.Id,
                            channel_name = spec.Client,
                            name = displayName,
                            label = spec.Client + " · " + displayName,
                            type = "local_file",
                            path = f,
                            has_url = (cm != null && cm.HasUrl),
                            node_count = parsed.Nodes.Count,
                            countries_preview = BuildCountryPreview(parsed.Nodes),
                            quota_hints = parsed.QuotaHints,
                            quota_exhausted = parsed.QuotaExhausted || parsed.Nodes.Count == 0,
                            updated_at = fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm"),
                            running = isRunning,
                            priority = spec.Prio + (isRunning ? -15 : 0) + (parsed.Nodes.Count == 0 ? 500 : -Math.Min(20, parsed.Nodes.Count / 5))
                        };

                        if (cm != null)
                            PopulateQuotaFields(dto, cm.Upload, cm.Download, cm.Total, cm.Expire);

                        AddOptions(dto,parsed);
                        dto.active = isActiveDto(dto);
                        subList.Add(dto);
                    }
                    catch { }
                }

                if (subList.Count > 0)
                {
                    subList.Sort((a, b) =>
                    {
                        int c = a.quota_exhausted.CompareTo(b.quota_exhausted);
                        if (c != 0) return c;
                        c = b.node_count.CompareTo(a.node_count);
                        return c != 0 ? c : string.Compare(a.name, b.name, StringComparison.OrdinalIgnoreCase);
                    });

                    channels.Add(new VpnChannelDto
                    {
                        id = spec.Id,
                        name = spec.Client,
                        kind = "client",
                        running = isRunning,
                        active = subList.Any(s => s.active) || activeChannelId.Equals(spec.Id, StringComparison.OrdinalIgnoreCase),
                        healthy_count = subList.Count(s => s.node_count > 0 && !s.quota_exhausted),
                        total_count = subList.Count,
                        sources = subList
                    });
                }
            }

            // Group user-saved custom subscriptions by their channel_id (default "custom")
            var customByChannel = new Dictionary<string, VpnChannelDto>(StringComparer.OrdinalIgnoreCase);
            foreach (var sub in savedCopy)
            {
                string cid = string.IsNullOrWhiteSpace(sub.channel_id) ? "custom" : sub.channel_id.Trim();
                string cname = string.IsNullOrWhiteSpace(sub.channel_name) ? "我的自定义订阅" : sub.channel_name.Trim();
                VpnChannelDto ch;
                if (!customByChannel.TryGetValue(cid, out ch))
                {
                    ch = new VpnChannelDto { id = cid, name = cname, kind = "custom", running = false };
                    customByChannel[cid] = ch;
                }

                var parsed = new ParsedYamlInfo();
                if (!string.IsNullOrEmpty(sub.local_path) && File.Exists(sub.local_path))
                {
                    try { parsed = ExtractNodesAndHintsFromYaml(File.ReadAllText(sub.local_path, Encoding.UTF8)); }
                    catch { }
                }

                var dto = new VpnSubSourceDto
                {
                    id = sub.id,
                    channel_id = cid,
                    channel_name = cname,
                    name = string.IsNullOrWhiteSpace(sub.name) ? "未命名订阅" : sub.name,
                    label = cname + " · " + (string.IsNullOrWhiteSpace(sub.name) ? "未命名订阅" : sub.name),
                    type = sub.type,
                    path = sub.local_path,
                    port = sub.port,
                    has_url = !string.IsNullOrEmpty(sub.url),
                    node_count = (sub.type == "local_port") ? 1 : parsed.Nodes.Count,
                    countries_preview = BuildCountryPreview(parsed.Nodes),
                    quota_hints = parsed.QuotaHints,
                    quota_exhausted = (sub.type != "local_port") && (parsed.QuotaExhausted || parsed.Nodes.Count == 0),
                    updated_at = sub.updated_at,
                    removable = true,
                    refreshable = (sub.type == "subscription_url" && !string.IsNullOrEmpty(sub.url)),
                    priority = 80
                };
                PopulateQuotaFields(dto, sub.upload, sub.download, sub.total, sub.expire);
                dto.active = isActiveDto(dto);
                AddOptions(dto,parsed);
                ch.sources.Add(dto);
            }

            // Always include the default "custom" channel in the parent UI so users can easily manage/add subscriptions
            if (!customByChannel.ContainsKey("custom"))
            {
                customByChannel["custom"] = new VpnChannelDto
                {
                    id = "custom",
                    name = "我的自定义订阅",
                    kind = "custom",
                    running = false,
                    sources = new List<VpnSubSourceDto>()
                };
            }
            foreach (var ch in customByChannel.Values)
            {
                ch.total_count = ch.sources.Count;
                ch.healthy_count = ch.sources.Count(s => s.node_count > 0 && !s.quota_exhausted);
                ch.active = ch.sources.Any(s => s.active) || activeChannelId.Equals(ch.id, StringComparison.OrdinalIgnoreCase);
                channels.Add(ch);
            }

            // Local active proxy ports channel (e.g., Clash Verge 7897, Qianmo 7890, blueberryVPN / v2rayN 10808)
            var portSpecs = new[]
            {
                new { Port = 7897, Hint = "Clash Verge 默认端口" },
                new { Port = 7890, Hint = "阡陌星云 / Clash 默认端口" },
                new { Port = 10808, Hint = "蓝莓加速 / v2rayN 端口" },
                new { Port = 10809, Hint = "v2rayN HTTP 端口" },
                new { Port = 7896, Hint = "本地代理端口" },
                new { Port = 2080, Hint = "Nekoray / Sing-box 端口" }
            };
            var portSources = new List<VpnSubSourceDto>();
            foreach (var ps in portSpecs)
            {
                if (ps.Port == AppMeta.ProxyPort || (ps.Port == 10808 && File.Exists(BerryExe))) continue;
                if (ProxyGuard.IsPortOpen(ps.Port, 120))
                {
                    var dto = new VpnSubSourceDto
                    {
                        id = "port:" + ps.Port,
                        channel_id = "local_port",
                        channel_name = "本地代理端口接管",
                        name = "127.0.0.1:" + ps.Port + " (" + ps.Hint + ")",
                        label = "本地端口 · 127.0.0.1:" + ps.Port,
                        type = "local_port",
                        port = ps.Port,
                        node_count = 1,
                        running = true,
                        quota_exhausted = false,
                        priority = 200
                    };
                    dto.active = isActiveDto(dto);
                    if (ps.Port == 7897 || ps.Port == 7890)
                    {
                        string name = ps.Port == 7897 ? "Clash Verge" : "本地代理";
                        dto.exits.Add(new ExitOption { id = "Exit-Local-" + ps.Port,
                            name=name + " · " + ps.Port, country="", node = new ParsedNode {
                                Name = "Local", RawYamlBlock = "  - {name: Local, type: http, server: 127.0.0.1, port: "+ps.Port+"}" } });
                    }
                    portSources.Add(dto);
                }
            }
            if (portSources.Count > 0)
            {
                channels.Add(new VpnChannelDto
                {
                    id = "local_port",
                    name = "本地代理端口接管",
                    kind = "port",
                    running = true,
                    active = portSources.Any(s => s.active),
                    healthy_count = portSources.Count,
                    total_count = portSources.Count,
                    sources = portSources
                });
            }

            var berry = BerryChannel(isActiveDto, activeChannelId);
            if (berry != null) channels.Add(berry);

            // Apply hidden filters (never hiding active or route-bound sources/channels) & compute removable flags
            Func<VpnSubSourceDto, bool> isBound = s => s != null && (InUseByChannel(protectedSources,s.id,s.path) ||
                (s.exits != null && s.exits.Any(e => boundExits.Contains(e.id))));
            var savedIds = new HashSet<string>(savedCopy.Select(x => x.id), StringComparer.OrdinalIgnoreCase);
            var visibleChannels = new List<VpnChannelDto>();
            foreach (var ch in channels)
            {
                if (!includeHidden)
                {
                    ch.sources = ch.sources.Where(s => s.active || isBound(s) || !hiddenSources.Contains(s.id)).ToList();
                }
                foreach (var s in ch.sources)
                {
                    s.removable = !s.active && !isBound(s);
                    bool isSavedItem = savedIds.Contains(s.id);
                    s.disk_deletable = s.removable && (s.type == "local_file" || s.type == "subscription_url") &&
                        IsSafeDeletableProfileFile(s.path, isSavedItem, activeSourcePath);
                }
                ch.total_count = ch.sources.Count;
                ch.healthy_count = ch.sources.Count(s => s.node_count > 0 && !s.quota_exhausted);
                bool hasProtected = ch.sources.Any(s => s.active || isBound(s));
                ch.active = ch.sources.Any(s => s.active) || activeChannelId.Equals(ch.id, StringComparison.OrdinalIgnoreCase);
                ch.removable = !ch.active && !hasProtected && !ch.id.Equals("custom", StringComparison.OrdinalIgnoreCase);

                if (!includeHidden && !ch.id.Equals("custom", StringComparison.OrdinalIgnoreCase) && !ch.active && !hasProtected)
                {
                    if (hiddenChannels.Contains(ch.id) || ch.sources.Count == 0)
                        continue;
                }
                visibleChannels.Add(ch);
            }
            channels = visibleChannels;

            // Sort channels: active/healthy running clients first, then other clients, then custom, then port
            channels.Sort((a, b) =>
            {
                int ra = (a.kind == "client" ? 0 : (a.kind == "custom" ? 20 : 30)) + (a.healthy_count > 0 ? 0 : 10) + (a.running ? -3 : 0) + (a.active ? -2 : 0);
                int rb = (b.kind == "client" ? 0 : (b.kind == "custom" ? 20 : 30)) + (b.healthy_count > 0 ? 0 : 10) + (b.running ? -3 : 0) + (b.active ? -2 : 0);
                int c = ra.CompareTo(rb);
                return c != 0 ? c : string.Compare(a.name, b.name, StringComparison.OrdinalIgnoreCase);
            });

            return channels;
        }

        private static string[] GetKnownVpnProfileDirs()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return new[]
            {
                Path.Combine(appData, @"io.github.clash-verge-rev.clash-verge-rev\profiles"),
                Path.Combine(appData, @"com.qianmo\qianmo\profiles"),
                Path.Combine(appData, @"com.follow.clash\profiles"),
                Path.Combine(appData, @"mihomo-party\profiles"),
                Path.Combine(appData, @"clash_win\profiles"),
                Path.Combine(appData, @"clashmi\clashmi"),
                AppMeta.SubsDir
            };
        }

        private static bool IsSafeDeletableProfileFile(string filePath, bool allowCustomLocalPath, string activeSourcePath)
        {
            if (string.IsNullOrWhiteSpace(filePath)) return false;
            try
            {
                string full = Path.GetFullPath(filePath);
                if (!File.Exists(full)) return false;
                var attrs = File.GetAttributes(full);
                if ((attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) return false;
                string ext = Path.GetExtension(full);
                if (!string.Equals(ext, ".yaml", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(ext, ".yml", StringComparison.OrdinalIgnoreCase))
                    return false;
                string fn = Path.GetFileName(full);
                if (fn.Equals("Merge.yaml", StringComparison.OrdinalIgnoreCase) ||
                    fn.Equals("profiles.yaml", StringComparison.OrdinalIgnoreCase) ||
                    fn.Equals("list.yml", StringComparison.OrdinalIgnoreCase) ||
                    fn.Equals("config.yaml", StringComparison.OrdinalIgnoreCase) ||
                    fn.StartsWith("backup", StringComparison.OrdinalIgnoreCase))
                    return false;
                if (string.Equals(full, Path.GetFullPath(AppMeta.ConfigPath), StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(full, Path.GetFullPath(AppMeta.ConfigBackupPath), StringComparison.OrdinalIgnoreCase))
                    return false;
                if (!string.IsNullOrEmpty(activeSourcePath) &&
                    string.Equals(full, Path.GetFullPath(activeSourcePath), StringComparison.OrdinalIgnoreCase))
                    return false;
                if (allowCustomLocalPath) return true;
                foreach (var dir in GetKnownVpnProfileDirs())
                {
                    if (string.IsNullOrWhiteSpace(dir)) continue;
                    string normDir = Path.GetFullPath(dir).TrimEnd('\\') + "\\";
                    if (full.StartsWith(normDir, StringComparison.OrdinalIgnoreCase)) return true;
                }
                return false;
            }
            catch { return false; }
        }

        private static bool TryDeleteProfileDiskFile(string filePath, bool allowCustomLocalPath, string activeSourcePath, out long freedBytes)
        {
            freedBytes = 0;
            if (AppMeta.Trial || !IsSafeDeletableProfileFile(filePath, allowCustomLocalPath, activeSourcePath)) return false;
            try
            {
                string full = Path.GetFullPath(filePath);
                long size = new FileInfo(full).Length;
                File.Delete(full);
                freedBytes = size;
                return true;
            }
            catch (Exception ex)
            {
                Logger.Info("删除磁盘配置文件失败（已保留并隐藏）: " + filePath + " -> " + ex.Message);
                return false;
            }
        }

        private static HashSet<string> CollectBoundExits(RouterConfig cfg)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (cfg == null) return set;
            if (cfg.route_lines != null)
            {
                foreach (var l in cfg.route_lines)
                    if (l != null && !string.IsNullOrWhiteSpace(l.exit_id)) set.Add(l.exit_id.Trim());
            }
            if (cfg.app_rules != null)
            {
                foreach (var r in cfg.app_rules)
                    if (r != null && !string.IsNullOrWhiteSpace(r.target)) set.Add(r.target.Trim());
            }
            return set;
        }

        public int GetHiddenCount()
        {
            lock (_cfgLock)
            {
                int sc = _routerCfg.hidden_sources != null ? _routerCfg.hidden_sources.Count : 0;
                int cc = _routerCfg.hidden_channels != null ? _routerCfg.hidden_channels.Count : 0;
                return sc + cc;
            }
        }

        private static readonly Regex JunkNodeRe = new Regex(
            @"剩余|到期|官网|套餐|流量|重置|过期|通知|群组|WiFi|免认证|订阅|更新|Traffic|Expire|用完|倍率|带x的节点|按倍数|节点说明|客服|账号|账户|邮箱|微信|购买|续费|充值|请前往|防失联|失联|公告|教程|联系",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex QuotaHintRe = new Regex(
            @"剩余|到期|套餐|流量|用完|过期|重置|Traffic|Expire|GB|TB|MB|已失效|欠费|停用",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex ExhaustedHintRe = new Regex(
            @"已用完|流量不足|已过期|已到期|欠费|停用|已失效|剩余流量\s*[:：]?\s*0(\.0+)?\s*(GB|MB|KB|B)?$|exhausted|expired",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex CoreRe = new Regex(
            @"3X|核心|专线|IPLC|IEPL|原生|家宽|精品|高级|高带宽|低延迟|三网精品|三网优化|BGP|x2|x3|x4|x5",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex EdgeRe = new Regex(
            @"1X|边缘|免费|公益|倍率0\.|x0\.|ipv6",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static string DetectTier(string name)
        {
            if (string.IsNullOrEmpty(name)) return "std";
            if (CoreRe.IsMatch(name) && !EdgeRe.IsMatch(name)) return "core";
            if (EdgeRe.IsMatch(name)) return "edge";
            return "std";
        }

        public static List<ParsedNode> ExtractNodesFromYaml(string yamlText)
        {
            return ExtractNodesAndHintsFromYaml(yamlText).Nodes;
        }

        const int MaxYamlBytes = 8 * 1024 * 1024;

        static YamlNode Field(YamlMappingNode obj, string key)
        {
            YamlNode found;
            return obj != null && obj.Children.TryGetValue(new YamlScalarNode(key), out found) ? found : null;
        }

        static string Value(YamlMappingNode obj, string key)
        {
            var scalar = Field(obj, key) as YamlScalarNode;
            return scalar == null ? "" : (scalar.Value ?? "").Trim();
        }

        static long Number(YamlMappingNode obj, string key)
        {
            long n;
            return long.TryParse(Value(obj, key), out n) ? Math.Max(0, n) : 0;
        }

        static IEnumerable<YamlNode> ReadList(string yaml, string key)
        {
            if (string.IsNullOrWhiteSpace(yaml) || yaml.Length > MaxYamlBytes) return new YamlNode[0];
            var parser = new YamlDotNet.Core.Parser(new StringReader(yaml));
            int depth = 0, events = 0;
            while (parser.MoveNext())
            {
                depth += parser.Current.NestingIncrease;
                if (depth > 48 || ++events > 400000) throw new InvalidDataException();
            }
            var stream = new YamlStream();
            stream.Load(new StringReader(yaml));
            if (stream.Documents.Count != 1) return new YamlNode[0];
            var list = Field(stream.Documents[0].RootNode as YamlMappingNode, key) as YamlSequenceNode;
            if (list == null) return new YamlNode[0];
            return list.Children;
        }

        // Emit only the selected mapping as flow YAML. Limit expansion of aliases.
        static void EmitNode(YamlNode node, StringBuilder output, int depth)
        {
            if (depth > 32 || output.Length > MaxYamlBytes) throw new InvalidDataException();
            var scalar = node as YamlScalarNode;
            if (scalar != null)
            {
                string v = scalar.Value ?? "";
                if (scalar.Style == YamlDotNet.Core.ScalarStyle.Plain &&
                    Regex.IsMatch(v, @"^(?:true|false|null|[0-9]+)$")) output.Append(v);
                else output.Append(YamlQuote(v));
                return;
            }
            var map = node as YamlMappingNode;
            bool comma = false;
            if (map != null)
            {
                output.Append('{');
                foreach (var pair in map.Children)
                {
                    if (comma) output.Append(", ");
                    comma = true;
                    output.Append(YamlQuote(((YamlScalarNode)pair.Key).Value)).Append(": ");
                    EmitNode(pair.Value, output, depth + 1);
                }
                output.Append('}');
            }
            else
            {
                output.Append('[');
                foreach (var child in ((YamlSequenceNode)node).Children)
                {
                    if (comma) output.Append(", ");
                    comma = true;
                    EmitNode(child, output, depth + 1);
                }
                output.Append(']');
            }
        }

        public static ParsedYamlInfo ExtractNodesAndHintsFromYaml(string yamlText)
        {
            var info = new ParsedYamlInfo();
            var seen = new Dictionary<string, ParsedNode>(StringComparer.Ordinal);
            int size = 0;
            try
            {
                foreach (var item in ReadList(yamlText, "proxies").OfType<YamlMappingNode>())
                {
                    string name = Value(item, "name"), server = Value(item, "server");
                    if (name.Length == 0 || name.Any(char.IsControl)) continue;
                    if (JunkNodeRe.IsMatch(name) || ExhaustedHintRe.IsMatch(name))
                    {
                        if ((QuotaHintRe.IsMatch(name) || ExhaustedHintRe.IsMatch(name)) && !info.QuotaHints.Contains(name))
                        {
                            info.QuotaHints.Add(name);
                            if (ExhaustedHintRe.IsMatch(name)) info.QuotaExhausted = true;
                        }
                        continue;
                    }
                    if (server.Length == 0 || Value(item, "type").Length == 0 ||
                        (server == "127.0.0.1" && (Number(item, "port") == AppMeta.ProxyPort || Number(item, "port") == AppMeta.MihomoApiPort || Number(item, "port") == AppMeta.UiPort)) ||
                        Regex.IsMatch(server, @"^(?:0\.0\.0\.0|example\.com|::)$", RegexOptions.IgnoreCase)) continue;
                    ParsedNode duplicate;
                    if (seen.TryGetValue(name, out duplicate))
                    {
                        duplicate.MaintenanceCountry = null;
                        continue;
                    }
                    var block = new StringBuilder("  - ");
                    EmitNode(item, block, 0);
                    size += block.Length;
                    if (size > MaxYamlBytes) throw new InvalidDataException();
                    var spec = CountryCatalog.Detect(name);
                    var node = new ParsedNode { Name = name, RawYamlBlock = block.ToString(),
                        CountryCode = spec.Code, CountryName = spec.Name, AiRisk = spec.AiRisk, Tier = DetectTier(name) };
                    if (Field(item, "dialer-proxy") == null)
                        node.MaintenanceCountry = RouteNodeOrigin.DetectCountry(name, server, Value(item, "type"));
                    seen.Add(name, node);
                    info.Nodes.Add(node);
                }
            }
            catch (Exception) { return new ParsedYamlInfo(); }
            return info;
        }

        private static int NodeSortRank(ParsedNode n)
        {
            int tierRank = n.Tier == "core" ? 0 : (n.Tier == "std" ? 1 : 2);
            int numRank = n.Name.Contains("02") ? 1 : (n.Name.Contains("01") ? 2 : (n.Name.Contains("03") ? 3 : 9));
            return tierRank * 100 + numRank;
        }

        private static List<ParsedNode> SortNodesWithinCountry(List<ParsedNode> list)
        {
            var copy = new List<ParsedNode>(list);
            copy.Sort((a, b) =>
            {
                int c = NodeSortRank(a).CompareTo(NodeSortRank(b));
                return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.Ordinal);
            });
            return copy;
        }

        private static string YamlQuote(string s)
        {
            return Json.Serialize(s ?? "").Replace("\u0085", "\\u0085").Replace("\u2028", "\\u2028").Replace("\u2029", "\\u2029");
        }

        private void SyncLiveSelectionsBeforeMigration()
        {
            if (!ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort, 200)) return;
            var groupIds = new List<string> { "GPT-Direct", "Gemini-Direct", "Browser-JP-Direct" };
            foreach (var rl in _routerCfg.route_lines)
            {
                if (!string.IsNullOrWhiteSpace(rl.id) && !groupIds.Contains(rl.id))
                    groupIds.Add(rl.id);
            }
            foreach (var gid in groupIds)
            {
                string now;
                List<string> opts;
                ReadGroupInfo(gid, out now, out opts);
                if (now != "REJECT" && !string.IsNullOrEmpty(now) && now != "未连接" && now != "未配置")
                {
                    if (!_routerCfg.selected_nodes.ContainsKey(gid) || string.IsNullOrEmpty(_routerCfg.selected_nodes[gid]))
                    {
                        _routerCfg.selected_nodes[gid] = now;
                    }
                }
            }
        }

        private void EnsureRouteLinesMigrated()
        {
            bool wasEmpty = (_routerCfg.route_lines == null || _routerCfg.route_lines.Count == 0);
            StateStore.EnsureBuiltinRouteLines(_routerCfg);

            if (wasEmpty)
            {
                foreach (var rl in _routerCfg.route_lines)
                {
                    string saved;
                    if (_routerCfg.selected_nodes.TryGetValue(rl.id, out saved) && !string.IsNullOrEmpty(saved))
                    {
                        var spec = CountryCatalog.Detect(saved);
                        if (spec.Code != "OTHER")
                            rl.country = spec.Code;
                    }
                }
                StateStore.SaveRouterConfig(_routerCfg);
            }
        }

        private void BackfillActiveChannelMeta()
        {
            if (!string.IsNullOrEmpty(_routerCfg.active_channel) && !string.IsNullOrEmpty(_routerCfg.active_channel_name))
                return;
            string sp = (_routerCfg.source_path ?? "").ToLowerInvariant();
            if (_routerCfg.source_type == "local_port")
            {
                _routerCfg.active_channel = "local_port";
                _routerCfg.active_channel_name = "本地代理端口接管";
            }
            else if (_routerCfg.source_type == "blueberry_dir" || sp.Contains("blueberryvpn"))
            {
                _routerCfg.active_channel = "blueberry";
                _routerCfg.active_channel_name = "蓝莓加速";
            }
            else if (sp.Contains("clash-verge"))
            {
                _routerCfg.active_channel = "clash_verge";
                _routerCfg.active_channel_name = "Clash Verge Rev";
            }
            else if (sp.Contains("qianmo"))
            {
                _routerCfg.active_channel = "qianmo";
                _routerCfg.active_channel_name = "阡陌星云";
            }
            else if (sp.Contains("com.follow.clash"))
            {
                _routerCfg.active_channel = "flclash";
                _routerCfg.active_channel_name = "FlClash";
            }
            else if (sp.Contains("mihomo-party"))
            {
                _routerCfg.active_channel = "mihomo_party";
                _routerCfg.active_channel_name = "Mihomo Party";
            }
            else if (!string.IsNullOrEmpty(_routerCfg.source_type))
            {
                _routerCfg.active_channel = "custom";
                _routerCfg.active_channel_name = "我的自定义订阅";
            }
        }

        // Hand over the UI only. Query live groups, never PUT a config or start a second core.
        public bool AttachRunningCore()
        {
            lock (_cfgLock)
            {
                if (!ProxyGuard.OwnsCore()) return false;
                var cfg = Copy(_routerCfg);
                string ignored;
                if (!RebuildConfigYaml(out ignored, true)) return false;
                _routerCfg = cfg;
                foreach (var line in GetProbeSnapshot().route_lines)
                {
                    string current;
                    List<string> options;
                    ReadGroupInfo(line.id, out current, out options);
                    if (current != line.node || options.Count != line.options.Count ||
                        !new HashSet<string>(options, StringComparer.Ordinal).SetEquals(line.options))
                    {
                        Logger.Info("运行中线路与已保存配置不匹配，未更改内核");
                        return false;
                    }
                }
                if (!TrackRunningCore()) return false;
                _baseYaml = File.ReadAllText(AppMeta.ConfigPath);
                if (DeviceUp()) _tunMode = "unknown";
                _guard.Ready = true;
                Logger.Info("管理界面已连接原有内核，未重载线路或改写代理配置");
                return true;
            }
        }

        public bool InitializeAndStart(bool attachOnly = false)
        {
            if (attachOnly)
            {
                if (!AttachRunningCore())
                {
                    lock (_probeLock) _probe.source_warning = "无法核对现有线路。已保留运行中的代理和设置。";
                    return false;
                }
            }
            else InitializeConfiguration();
            _running = true;
            _watchdogThread = new Thread(WatchdogLoop) { IsBackground = true, Name = "MihomoWatchdog" };
            _watchdogThread.Start();
            _probeThread = new Thread(ProbeLoop) { IsBackground = true, Name = "ReadOnlyProbe" };
            _probeThread.Start();
            return true;
        }

        private void InitializeConfiguration()
        {
            Directory.CreateDirectory(AppMeta.DataDir);
            Directory.CreateDirectory(AppMeta.SubsDir);
            CopyGeoDataIfMissing();

            lock (_cfgLock)
            {
                bool mihomoAlreadyAlive = ProxyGuard.OwnsCore();
                if (mihomoAlreadyAlive)
                {
                    Logger.Info("检测到本机 Mihomo 代理已在运行 (端口 " + AppMeta.ProxyPort + ")，采用零断网无缝接管模式。");
                    if (!TrackRunningCore()) return;
                    SyncLiveSelectionsBeforeMigration();
                }

                EnsureRouteLinesMigrated();
                BackfillActiveChannelMeta();

                bool needDiscover = string.IsNullOrEmpty(_routerCfg.source_type);
                if (needDiscover)
                {
                    var channels = DiscoverChannels();
                    var best = channels.SelectMany(c => c.sources)
                        .Where(s => s.node_count > 0 && !s.quota_exhausted && s.type != "browser_only")
                        .OrderBy(s => s.priority)
                        .FirstOrDefault();

                    if (best != null)
                    {
                        Logger.Info("自动发现可用 VPN 通道与订阅: " + best.label + " (" + best.node_count + " 节点)");
                        _routerCfg.active_channel = best.channel_id;
                        _routerCfg.active_channel_name = best.channel_name;
                        _routerCfg.active_source_id = best.id;
                        _routerCfg.source_type = best.type;
                        _routerCfg.source_label = best.label;
                        _routerCfg.source_path = best.path;
                        _routerCfg.upstream_port = best.port;
                    }
                    else
                    {
                        Logger.Info("未自动发现可用 VPN 订阅，等待用户在界面「VPN 通道与多订阅」选择或导入。");
                    }
                }

                if (!string.IsNullOrEmpty(_routerCfg.source_type))
                {
                    string error = ChangeConfig(() => "", true);
                    _retryStartup = error.Length != 0 && !mihomoAlreadyAlive;
                    if (error.Length != 0) Logger.Info(error);
                }
            }

        }

        private void CopyGeoDataIfMissing()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string[] searchDirs = new[]
            {
                AppMeta.BaseDir,
                Path.Combine(appData, @"io.github.clash-verge-rev.clash-verge-rev"),
                Path.Combine(appData, @"com.qianmo\qianmo")
            };
            string[] geoFiles = new[] { "geoip.dat", "geosite.dat", "Country.mmdb", "ASN.mmdb" };
            foreach (var gf in geoFiles)
            {
                string dst = Path.Combine(AppMeta.DataDir, gf);
                if (File.Exists(dst)) continue;
                foreach (var sd in searchDirs)
                {
                    string src = Path.Combine(sd, gf);
                    if (File.Exists(src))
                    {
                        try { File.Copy(src, dst, false); break; }
                        catch { }
                    }
                }
            }
        }

        private static bool ParseSubscriptionUserInfo(string header, out long upload, out long download, out long total, out long expire)
        {
            upload = 0; download = 0; total = 0; expire = 0;
            if (string.IsNullOrWhiteSpace(header)) return false;
            bool any = false;
            foreach (string part in header.Split(';'))
            {
                var kv = part.Trim().Split('=');
                if (kv.Length != 2) continue;
                long v;
                if (!long.TryParse(kv[1].Trim(), out v)) continue;
                string k = kv[0].Trim().ToLowerInvariant();
                if (k == "upload") { upload = v; any = true; }
                else if (k == "download") { download = v; any = true; }
                else if (k == "total") { total = v; any = true; }
                else if (k == "expire") { expire = v; any = true; }
            }
            return any;
        }

        private static bool Exhausted(long ul, long dl, long total, long expire)
        {
            var dto = new VpnSubSourceDto();
            PopulateQuotaFields(dto, ul, dl, total, expire);
            return dto.quota_exhausted;
        }

        private static string DownloadSubscriptionYaml(string url, out string rawYaml, out long upload, out long download, out long total, out long expire)
        {
            rawYaml = null;
            upload = 0; download = 0; total = 0; expire = 0;
            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
                return "请输入有效的 http/https 订阅链接";

            var clock = Stopwatch.StartNew();
            // Try direct first, then local 7891 proxy, then active system proxy if any
            var proxyCandidates = new List<WebProxy> { null };
            if (ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 120))
                proxyCandidates.Add(new WebProxy("http://" + AppMeta.ProxyAddr));
            foreach (int p in new[] { 7897, 7890, 10808 })
            {
                if (ProxyGuard.IsPortOpen(p, 100))
                    proxyCandidates.Add(new WebProxy("http://127.0.0.1:" + p));
            }

            foreach (var px in proxyCandidates)
            {
                try
                {
                    int left = 15000 - (int)clock.ElapsedMilliseconds;
                    if (left < 1) break;
                    var req = (HttpWebRequest)WebRequest.Create(uri);
                    req.Proxy = px;
                    req.Timeout = req.ReadWriteTimeout = Math.Min(6000, left);
                    req.UserAgent = "clash-verge/v2.5.10";
                    using (var timer = new Timer(_ => req.Abort(), null, left, Timeout.Infinite))
                    using (var response = (HttpWebResponse)req.GetResponse())
                    using (var input = response.GetResponseStream())
                    using (var buffer = new MemoryStream())
                    {
                        byte[] chunk = new byte[16384];
                        int count;
                        while ((count = input.Read(chunk, 0, chunk.Length)) > 0)
                        {
                            if (buffer.Length + count > MaxYamlBytes) return "订阅文件超过 8 MB";
                            buffer.Write(chunk, 0, count);
                        }
                        rawYaml = Encoding.UTF8.GetString(buffer.ToArray()).TrimStart('\uFEFF');
                        ParseSubscriptionUserInfo(response.Headers["Subscription-Userinfo"], out upload, out download, out total, out expire);
                        return Exhausted(upload, download, total, expire) ? "订阅已过期或流量已用尽，未覆盖缓存" : "";
                    }
                }
                catch (WebException ex) { if (ex.Response != null) ex.Response.Dispose(); }
                catch (IOException) { }
            }
            return "订阅下载超时或请求失败，未覆盖缓存";
        }

        /// <summary>
        /// Saves a new custom subscription (URL or local YAML) into the multi-VPN library and optionally activates it.
        /// </summary>
        public string AddSavedSubscription(string channelName, string name, string type, string pathOrUrl, bool activateNow, out SavedSubscription created)
        {
            created = null;
            string cleanChannel = string.IsNullOrWhiteSpace(channelName) ? "我的自定义订阅" : channelName.Trim();
            string cid = (cleanChannel == "我的自定义订阅" || cleanChannel == "自定义订阅通道")
                ? "custom"
                : ("custom-" + Math.Abs(cleanChannel.GetHashCode()).ToString("x"));

            string subId = "sub-" + DateTime.Now.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N");
            string localPath = "";
            string url = "";
            long ul = 0, dl = 0, tot = 0, exp = 0;

            if (type == "subscription_url")
            {
                string raw;
                string err = DownloadSubscriptionYaml(pathOrUrl, out raw, out ul, out dl, out tot, out exp);
                if (!string.IsNullOrEmpty(err)) return err;
                var parsed = ExtractNodesAndHintsFromYaml(raw);
                if (parsed.Nodes.Count == 0 || parsed.QuotaExhausted)
                {
                    string hint = parsed.QuotaHints.Count > 0 ? ("（" + string.Join(" / ", parsed.QuotaHints.ToArray()) + "）") : "";
                    return "该订阅当前没有可用节点" + hint;
                }
                Directory.CreateDirectory(AppMeta.SubsDir);
                localPath = Path.Combine(AppMeta.SubsDir, subId + ".yaml");
                SafeFile.WriteAllTextAtomic(localPath, raw);
                url = pathOrUrl.Trim();
            }
            else if (type == "local_file")
            {
                if (string.IsNullOrWhiteSpace(pathOrUrl) || !File.Exists(pathOrUrl.Trim()))
                    return "找不到指定的本地 YAML 文件: " + pathOrUrl;
                localPath = pathOrUrl.Trim();
                var parsed = ExtractNodesAndHintsFromYaml(File.ReadAllText(localPath, Encoding.UTF8));
                if (parsed.Nodes.Count == 0 || parsed.QuotaExhausted)
                {
                    string hint = parsed.QuotaHints.Count > 0 ? ("（" + string.Join(" / ", parsed.QuotaHints.ToArray()) + "）") : "";
                    return "该 YAML 文件中没有可用代理节点" + hint;
                }
            }
            else
            {
                return "不支持的订阅类型";
            }

            string cleanName = string.IsNullOrWhiteSpace(name)
                ? (type == "local_file" ? Path.GetFileNameWithoutExtension(localPath) : ("自定义订阅 " + DateTime.Now.ToString("MM-dd HH:mm")))
                : name.Trim();

            created = new SavedSubscription
            {
                id = subId,
                channel_id = cid,
                channel_name = cleanChannel,
                name = cleanName,
                type = type,
                url = url,
                local_path = localPath,
                updated_at = DateTime.Now.ToString("yyyy-MM-dd HH:mm"),
                upload = ul,
                download = dl,
                total = tot,
                expire = exp
            };

            lock (_cfgLock)
            {
                var next = Copy(_routerCfg);
                string createdId = created.id;
                string createdChannelId = created.channel_id;
                next.saved_sources.Insert(0, created);
                if (next.hidden_sources != null) next.hidden_sources.RemoveAll(x => string.Equals(x, createdId, StringComparison.OrdinalIgnoreCase));
                if (next.hidden_channels != null) next.hidden_channels.RemoveAll(x => string.Equals(x, createdChannelId, StringComparison.OrdinalIgnoreCase));
                StateStore.SaveRouterConfig(next);
                _routerCfg = next;
            }
            Logger.Info("已保存新订阅到多订阅库: [" + cleanChannel + " · " + cleanName + "]");

            if (activateNow)
            {
                string result = SwitchSource(created.id, created.channel_id, created.channel_name, created.type, created.local_path, 0, created.channel_name + " · " + created.name, created.url);
                return result == "" ? "" : "订阅已保存，启用失败。" + result;
            }
            return "";
        }

        public string RefreshSavedSubscription(string subId)
        {
            SavedSubscription target = null;
            bool isActive = false;
            lock (_cfgLock)
            {
                target = _routerCfg.saved_sources.FirstOrDefault(s => s.id.Equals(subId, StringComparison.OrdinalIgnoreCase));
            }
            if (target == null) return "未找到指定的已保存订阅";
            if (string.IsNullOrEmpty(target.url)) return "该订阅未绑定远程链接，无法在线刷新";

            string raw;
            long ul, dl, tot, exp;
            string err = DownloadSubscriptionYaml(target.url, out raw, out ul, out dl, out tot, out exp);
            if (!string.IsNullOrEmpty(err)) return err;

            var parsed = ExtractNodesAndHintsFromYaml(raw);
            if (parsed.Nodes.Count == 0 || parsed.QuotaExhausted)
                return "远端订阅无可用节点或已耗尽，已保留本地缓存";

            lock (_cfgLock)
            {
                string requestedUrl = target.url;
                target = _routerCfg.saved_sources.FirstOrDefault(x => x.id == subId && x.url == requestedUrl);
                if (target == null) return "订阅已变更，请重新刷新";
                isActive = _routerCfg.active_source_id == subId;
                string path = Path.Combine(AppMeta.SubsDir, target.id + ".yaml");
                string old = File.Exists(path) ? File.ReadAllText(path) : null;
                var previous = Copy(_routerCfg);
                SafeFile.WriteAllTextAtomic(path, raw);
                try
                {
                    target.local_path = path;
                    target.updated_at = DateTime.Now.ToString("yyyy-MM-dd HH:mm");
                    if (tot > 0) { target.upload = ul; target.download = dl; target.total = tot; }
                    if (exp > 0) target.expire = exp;
                    if (isActive)
                    {
                        _routerCfg.source_path = path;
                        err = ChangeConfig(() => "", false);
                    }
                    else StateStore.SaveRouterConfig(_routerCfg);
                    return err;
                }
                catch { err = "保存失败"; throw; }
                finally
                {
                    if (!string.IsNullOrEmpty(err))
                    {
                        _routerCfg = previous;
                        if (old == null) File.Delete(path);
                        else SafeFile.WriteAllTextAtomic(path, old);
                    }
                }
            }
        }

        public string DeleteSavedSubscription(string subId)
        {
            int deletedFiles;
            long freedBytes;
            return DeleteSavedSubscription(subId, false, out deletedFiles, out freedBytes);
        }

        public string DeleteSavedSubscription(string subId, bool deleteLocalDiskFile, out int deletedFiles, out long freedBytes)
        {
            deletedFiles = 0;
            freedBytes = 0;
            if (string.IsNullOrWhiteSpace(subId)) return "缺少订阅 ID";
            var allChannels = DiscoverChannels(true);
            var matchedDto = allChannels.SelectMany(c => c.sources).FirstOrDefault(s => s.id.Equals(subId, StringComparison.OrdinalIgnoreCase));
            string fileToClean = "";
            bool isAppCacheFile = false;
            string activePath = "";
            lock (_cfgLock)
            {
                if (InUseByChannel(_routerCfg,subId,matchedDto == null ? null : matchedDto.path))
                    return "不能删除当前正在使用中的订阅，请先切换到其他订阅";
                activePath = _routerCfg.source_path ?? "";
                var bound = CollectBoundExits(_routerCfg);
                if (matchedDto != null && matchedDto.exits != null && matchedDto.exits.Any(e => bound.Contains(e.id)))
                    return "该订阅正被分流规则或独立出口引用，请先调整对应规则后再删除";
                var sub = _routerCfg.saved_sources.FirstOrDefault(s => s.id.Equals(subId, StringComparison.OrdinalIgnoreCase));
                if (sub == null) return "未找到指定的自定义订阅";
                if (sub.type == "subscription_url" && !string.IsNullOrEmpty(sub.local_path) && string.Equals(sub.local_path, Path.Combine(AppMeta.SubsDir, sub.id + ".yaml"), StringComparison.OrdinalIgnoreCase))
                {
                    fileToClean = sub.local_path;
                    isAppCacheFile = true;
                }
                else if (deleteLocalDiskFile && sub.type == "local_file" && !string.IsNullOrEmpty(sub.local_path))
                {
                    fileToClean = sub.local_path;
                }
                var next = Copy(_routerCfg);
                next.saved_sources.RemoveAll(x => x.id == sub.id);
                next.source_selected_nodes.Remove(sub.id);
                StateStore.SaveRouterConfig(next);
                _routerCfg = next;
            }
            if (!string.IsNullOrEmpty(fileToClean))
            {
                long bytes;
                if (TryDeleteProfileDiskFile(fileToClean, !isAppCacheFile, activePath, out bytes))
                {
                    deletedFiles++;
                    freedBytes += bytes;
                }
            }
            Logger.Info("已删除自定义订阅: " + subId + (deletedFiles > 0 ? ("（同步删除磁盘文件，释放 " + freedBytes + " 字节）") : ""));
            return "";
        }

        /// <summary>
        /// Deletes a custom saved subscription OR removes an auto-discovered old/unavailable profile source.
        /// When deleteDiskFile is false (default), third-party VPN files on disk are NEVER deleted (only hidden in rules.json).
        /// When deleteDiskFile is true, verified .yaml profile files are deleted from disk to free space.
        /// </summary>
        public string RemoveSource(string sourceId)
        {
            int deletedFiles;
            long freedBytes;
            return RemoveSource(sourceId, false, out deletedFiles, out freedBytes);
        }

        public string RemoveSource(string sourceId, bool deleteDiskFile, out int deletedFiles, out long freedBytes)
        {
            deletedFiles = 0;
            freedBytes = 0;
            if (string.IsNullOrWhiteSpace(sourceId)) return "缺少订阅 ID";
            bool isSaved;
            lock (_cfgLock)
            {
                isSaved = _routerCfg.saved_sources.Any(s => s.id.Equals(sourceId, StringComparison.OrdinalIgnoreCase));
            }
            if (isSaved) return DeleteSavedSubscription(sourceId, deleteDiskFile, out deletedFiles, out freedBytes);

            var allChannels = DiscoverChannels(true);
            var matchedDto = allChannels.SelectMany(c => c.sources).FirstOrDefault(s => s.id.Equals(sourceId, StringComparison.OrdinalIgnoreCase));
            string diskPathCandidate = "";
            string activePath = "";
            lock (_cfgLock)
            {
                string activeId = _routerCfg.active_source_id ?? "";
                activePath = _routerCfg.source_path ?? "";
                if (InUseByChannel(_routerCfg,sourceId,matchedDto == null ? null : matchedDto.path) ||
                    (string.IsNullOrEmpty(activeId) && !string.IsNullOrEmpty(activePath) && sourceId.Equals("file:" + activePath, StringComparison.OrdinalIgnoreCase)))
                    return "不能删除当前正在使用中的订阅，请先切换到其他订阅";
                var bound = CollectBoundExits(_routerCfg);
                if (matchedDto != null && matchedDto.exits != null && matchedDto.exits.Any(e => bound.Contains(e.id)))
                    return "该订阅正被分流规则或独立出口引用，请先调整对应规则后再删除";
                if (deleteDiskFile && matchedDto != null && matchedDto.type == "local_file" && !string.IsNullOrEmpty(matchedDto.path))
                    diskPathCandidate = matchedDto.path;
                else if (deleteDiskFile && sourceId.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
                    diskPathCandidate = sourceId.Substring(5);
            }

            bool deletedOnDisk = false;
            if (!string.IsNullOrEmpty(diskPathCandidate))
            {
                long bytes;
                if (TryDeleteProfileDiskFile(diskPathCandidate, false, activePath, out bytes))
                {
                    deletedOnDisk = true;
                    deletedFiles = 1;
                    freedBytes = bytes;
                }
            }

            lock (_cfgLock)
            {
                var next = Copy(_routerCfg);
                if (next.hidden_sources == null) next.hidden_sources = new List<string>();
                if (InUseByChannel(_routerCfg,sourceId,matchedDto == null ? null : matchedDto.path)) return "此订阅已在使用，不能移除";
                if (deletedOnDisk)
                {
                    next.hidden_sources.RemoveAll(x => x.Equals(sourceId, StringComparison.OrdinalIgnoreCase));
                }
                else if (!next.hidden_sources.Any(x => x.Equals(sourceId, StringComparison.OrdinalIgnoreCase)))
                {
                    next.hidden_sources.Add(sourceId);
                }
                next.source_selected_nodes.Remove(sourceId);
                StateStore.SaveRouterConfig(next);
                _routerCfg = next;
            }
            Logger.Info("已从多通道管理移除旧订阅: " + sourceId + (deletedOnDisk ? ("（已删除磁盘配置，释放 " + freedBytes + " 字节）") : "（仅隐藏）"));
            return "";
        }

        /// <summary>
        /// Removes an unused/unavailable VPN channel (deletes saved sources for custom channels,
        /// or hides discovered client/port channels persistently in rules.json; optionally deletes verified .yaml profile files).
        /// </summary>
        public string RemoveChannel(string channelId)
        {
            int deletedFiles;
            long freedBytes;
            return RemoveChannel(channelId, false, out deletedFiles, out freedBytes);
        }

        public string RemoveChannel(string channelId, bool deleteDiskFiles, out int deletedFiles, out long freedBytes)
        {
            deletedFiles = 0;
            freedBytes = 0;
            if (string.IsNullOrWhiteSpace(channelId)) return "缺少通道 ID";
            if (channelId.Equals("custom", StringComparison.OrdinalIgnoreCase))
                return "默认「我的自定义订阅」分组不能直接移除，可单独删除或清理其中的订阅";

            var allChannels = DiscoverChannels(true);
            var ch = allChannels.FirstOrDefault(c => c.id.Equals(channelId, StringComparison.OrdinalIgnoreCase));
            var diskCandidates = new List<KeyValuePair<string, bool>>(); // path -> allowCustomLocalPath
            string activePath = "";
            bool isCustomChannel = false;
            lock (_cfgLock)
            {
                string activeCh = _routerCfg.active_channel ?? "";
                activePath = _routerCfg.source_path ?? "";
                if (activeCh.Equals(channelId, StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(_routerCfg.secondary_channel,channelId,StringComparison.OrdinalIgnoreCase) ||
                    (ch != null && ch.sources.Any(s => InUseByChannel(_routerCfg,s.id,s.path))))
                    return "不能删除当前正在使用中的 VPN 通道，请先切换到其他可用通道";

                var bound = CollectBoundExits(_routerCfg);
                if (ch != null && ch.sources.Any(s => s.exits != null && s.exits.Any(e => bound.Contains(e.id))))
                    return "该通道下有订阅正被分流规则或独立出口引用，请先调整对应规则后再删除";

                var next = Copy(_routerCfg);
                var matchedSaved = next.saved_sources.Where(s =>
                    (string.IsNullOrWhiteSpace(s.channel_id) ? "custom" : s.channel_id.Trim()).Equals(channelId, StringComparison.OrdinalIgnoreCase)).ToList();

                if (matchedSaved.Count > 0)
                {
                    isCustomChannel = true;
                    foreach (var sub in matchedSaved)
                    {
                        if (sub.type == "subscription_url" && !string.IsNullOrEmpty(sub.local_path) &&
                            string.Equals(sub.local_path, Path.Combine(AppMeta.SubsDir, sub.id + ".yaml"), StringComparison.OrdinalIgnoreCase))
                            diskCandidates.Add(new KeyValuePair<string, bool>(sub.local_path, false));
                        else if (deleteDiskFiles && sub.type == "local_file" && !string.IsNullOrEmpty(sub.local_path))
                            diskCandidates.Add(new KeyValuePair<string, bool>(sub.local_path, true));
                        next.source_selected_nodes.Remove(sub.id);
                    }
                    next.saved_sources.RemoveAll(s =>
                        (string.IsNullOrWhiteSpace(s.channel_id) ? "custom" : s.channel_id.Trim()).Equals(channelId, StringComparison.OrdinalIgnoreCase));
                }
                else
                {
                    if (deleteDiskFiles && ch != null)
                    {
                        foreach (var s in ch.sources)
                        {
                            if (s.type == "local_file" && !string.IsNullOrEmpty(s.path))
                                diskCandidates.Add(new KeyValuePair<string, bool>(s.path, false));
                        }
                    }
                    if (next.hidden_channels == null) next.hidden_channels = new List<string>();
                    if (!next.hidden_channels.Any(x => x.Equals(channelId, StringComparison.OrdinalIgnoreCase)))
                        next.hidden_channels.Add(channelId);
                    if (ch != null)
                    {
                        foreach (var s in ch.sources) next.source_selected_nodes.Remove(s.id);
                    }
                }
                StateStore.SaveRouterConfig(next);
                _routerCfg = next;
            }
            int expectedDiskCount = diskCandidates.Count;
            foreach (var item in diskCandidates)
            {
                long bytes;
                if (TryDeleteProfileDiskFile(item.Key, item.Value, activePath, out bytes))
                {
                    deletedFiles++;
                    freedBytes += bytes;
                }
            }
            // If all profile files of a discovered client channel were deleted on disk, no need to keep channel in hidden_channels
            if (!isCustomChannel && deleteDiskFiles && ch != null && ch.kind == "client" && expectedDiskCount > 0 && deletedFiles == expectedDiskCount)
            {
                lock (_cfgLock)
                {
                    var next = Copy(_routerCfg);
                    if (next.hidden_channels != null)
                        next.hidden_channels.RemoveAll(x => x.Equals(channelId, StringComparison.OrdinalIgnoreCase));
                    StateStore.SaveRouterConfig(next);
                    _routerCfg = next;
                }
            }
            Logger.Info("已从多通道管理移除旧通道: " + channelId + (deletedFiles > 0 ? ("（同步删除 " + deletedFiles + " 个磁盘配置，释放 " + freedBytes + " 字节）") : ""));
            return "";
        }

        /// <summary>
        /// Bulk-removes all unavailable / traffic-exhausted non-active subscriptions (in a specific channel or across all channels).
        /// Optionally deletes verified .yaml profile files on disk when deleteDiskFiles is true.
        /// </summary>
        public string CleanupUnavailableSources(string channelId, out int removedCount)
        {
            int deletedFiles;
            long freedBytes;
            return CleanupUnavailableSources(channelId, false, out removedCount, out deletedFiles, out freedBytes);
        }

        public string CleanupUnavailableSources(string channelId, bool deleteDiskFiles, out int removedCount, out int deletedFiles, out long freedBytes)
        {
            removedCount = 0;
            deletedFiles = 0;
            freedBytes = 0;
            var visible = DiscoverChannels(false);
            var targets = new List<VpnSubSourceDto>();
            foreach (var ch in visible)
            {
                if (!string.IsNullOrWhiteSpace(channelId) && !ch.id.Equals(channelId, StringComparison.OrdinalIgnoreCase))
                    continue;
                foreach (var s in ch.sources)
                {
                    if ((s.quota_exhausted || s.node_count == 0) && !s.active && s.removable)
                        targets.Add(s);
                }
            }
            if (targets.Count == 0) return "";

            string activePath = "";
            var deletedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var savedCacheToClean = new List<string>();
            var customLocalToClean = new List<string>();
            var discoveredDiskToClean = new List<KeyValuePair<string, string>>(); // sourceId -> path

            lock (_cfgLock)
            {
                var bound = CollectBoundExits(_routerCfg);
                activePath = _routerCfg.source_path ?? "";
                foreach (var t in targets)
                {
                    if (InUseByChannel(_routerCfg,t.id,t.path)) continue;
                    if (t.exits != null && t.exits.Any(e => bound.Contains(e.id))) continue;
                    var saved = _routerCfg.saved_sources.FirstOrDefault(x => x.id.Equals(t.id, StringComparison.OrdinalIgnoreCase));
                    if (saved != null)
                    {
                        if (saved.type == "subscription_url" && !string.IsNullOrEmpty(saved.local_path) &&
                            string.Equals(saved.local_path, Path.Combine(AppMeta.SubsDir, saved.id + ".yaml"), StringComparison.OrdinalIgnoreCase))
                            savedCacheToClean.Add(saved.local_path);
                        else if (deleteDiskFiles && saved.type == "local_file" && !string.IsNullOrEmpty(saved.local_path))
                            customLocalToClean.Add(saved.local_path);
                    }
                    else if (deleteDiskFiles && t.type == "local_file" && !string.IsNullOrEmpty(t.path))
                    {
                        discoveredDiskToClean.Add(new KeyValuePair<string, string>(t.id, t.path));
                    }
                }
            }

            foreach (var f in savedCacheToClean)
            {
                long bytes;
                if (TryDeleteProfileDiskFile(f, false, activePath, out bytes)) { deletedFiles++; freedBytes += bytes; }
            }
            foreach (var f in customLocalToClean)
            {
                long bytes;
                if (TryDeleteProfileDiskFile(f, true, activePath, out bytes)) { deletedFiles++; freedBytes += bytes; }
            }
            foreach (var kv in discoveredDiskToClean)
            {
                long bytes;
                if (TryDeleteProfileDiskFile(kv.Value, false, activePath, out bytes))
                {
                    deletedIds.Add(kv.Key);
                    deletedFiles++;
                    freedBytes += bytes;
                }
            }

            lock (_cfgLock)
            {
                var bound = CollectBoundExits(_routerCfg);
                var next = Copy(_routerCfg);
                if (next.hidden_sources == null) next.hidden_sources = new List<string>();

                foreach (var t in targets)
                {
                    if (InUseByChannel(_routerCfg,t.id,t.path)) continue;
                    if (t.exits != null && t.exits.Any(e => bound.Contains(e.id))) continue;

                    var saved = next.saved_sources.FirstOrDefault(x => x.id.Equals(t.id, StringComparison.OrdinalIgnoreCase));
                    if (saved != null)
                    {
                        next.saved_sources.RemoveAll(x => x.id == saved.id);
                    }
                    else if (deletedIds.Contains(t.id))
                    {
                        next.hidden_sources.RemoveAll(x => x.Equals(t.id, StringComparison.OrdinalIgnoreCase));
                    }
                    else
                    {
                        if (!next.hidden_sources.Any(x => x.Equals(t.id, StringComparison.OrdinalIgnoreCase)))
                            next.hidden_sources.Add(t.id);
                    }
                    next.source_selected_nodes.Remove(t.id);
                    removedCount++;
                }

                if (removedCount > 0)
                {
                    StateStore.SaveRouterConfig(next);
                    _routerCfg = next;
                }
            }
            if (removedCount > 0)
                Logger.Info("已一键清理不可用旧订阅: " + removedCount + " 项" +
                    (deletedFiles > 0 ? ("，同时删除 " + deletedFiles + " 个磁盘文件释放 " + freedBytes + " 字节") : "") +
                    (string.IsNullOrWhiteSpace(channelId) ? "" : "（通道 " + channelId + "）"));
            return "";
        }

        public string RestoreHiddenChannelsAndSources(out int restoredCount)
        {
            restoredCount = 0;
            lock (_cfgLock)
            {
                int sc = _routerCfg.hidden_sources != null ? _routerCfg.hidden_sources.Count : 0;
                int cc = _routerCfg.hidden_channels != null ? _routerCfg.hidden_channels.Count : 0;
                restoredCount = sc + cc;
                if (restoredCount == 0) return "";
                var next = Copy(_routerCfg);
                next.hidden_sources = new List<string>();
                next.hidden_channels = new List<string>();
                StateStore.SaveRouterConfig(next);
                _routerCfg = next;
            }
            Logger.Info("已恢复显示之前隐藏的旧通道/订阅: " + restoredCount + " 项");
            return "";
        }

        /// <summary>
        /// Switches active VPN channel / sub-subscription while STRICTLY preserving all locked countries,
        /// per-app rules, and remembering per-subscription fixed nodes independently!
        /// </summary>
        public string SwitchSource(string sourceId, string channelId, string channelName, string type, string pathOrUrl, int port, string label, string subUrl = "")
        {
            return ChangeConfig(() => SwitchCandidate(sourceId, channelId, channelName, type, pathOrUrl, port, label, subUrl), false);
        }

        private string SwitchCandidate(string sourceId, string channelId, string channelName, string type, string pathOrUrl, int port, string label, string subUrl)
        {
            // Pre-validate candidate BEFORE mutating active state so switching to an exhausted airport NEVER breaks current network!
            if (type == "local_file" || type == "subscription_url")
            {
                if (type == "subscription_url" && !_routerCfg.saved_sources.Any(x => x.id == sourceId && x.local_path == pathOrUrl))
                    return "订阅不存在，请刷新列表";
                if (string.IsNullOrWhiteSpace(pathOrUrl) || !File.Exists(pathOrUrl))
                    return "找不到订阅配置文件: " + pathOrUrl;
                var parsed = ExtractNodesAndHintsFromYaml(File.ReadAllText(pathOrUrl, Encoding.UTF8));
                if (parsed.Nodes.Count == 0 || parsed.QuotaExhausted)
                {
                    string hint = parsed.QuotaHints.Count > 0 ? ("（检测到机场提示：" + string.Join(" / ", parsed.QuotaHints.ToArray()) + "）") : "";
                    return "该订阅当前不可用或流量已耗尽" + hint + "，已保持原网络不变，请选择其他可用订阅。";
                }
            }
            else if (type == "blueberry_dir")
            {
                if (string.IsNullOrWhiteSpace(pathOrUrl) || !Directory.Exists(pathOrUrl))
                    return "找不到蓝莓加速配置目录: " + pathOrUrl;
                var parsed = ExtractBlueberryNodesFromDir(pathOrUrl);
                if (parsed.Nodes.Count == 0 || parsed.QuotaExhausted)
                    return "蓝莓加速目录中未解析到可用节点，请先在蓝莓加速客户端更新订阅。";
            }
            else if (type == "local_port")
            {
                if (port <= 0 || port > 65535 || port == AppMeta.ProxyPort)
                    return "无效的上游代理端口";
                if (!ProxyGuard.IsPortOpen(port, 250))
                    return "本地代理端口 127.0.0.1:" + port + " 当前未监听，请先启动对应客户端";
            }
            else
            {
                return "不支持的来源类型: " + type;
            }

            lock (_cfgLock)
            {
                // Save current subscription's fixed node selections into per-source memory before switching
                if (!string.IsNullOrEmpty(_routerCfg.active_source_id) && _routerCfg.selected_nodes.Count > 0)
                {
                    _routerCfg.source_selected_nodes[_routerCfg.active_source_id] =
                        new Dictionary<string, string>(_routerCfg.selected_nodes);
                }

                string newId = !string.IsNullOrEmpty(sourceId)
                    ? sourceId
                    : (type == "local_port" ? ("port:" + port) : ("file:" + pathOrUrl));

                _routerCfg.active_channel = string.IsNullOrWhiteSpace(channelId) ? "custom" : channelId;
                _routerCfg.active_channel_name = string.IsNullOrWhiteSpace(channelName) ? "自定义订阅通道" : channelName;
                _routerCfg.active_source_id = newId;
                _routerCfg.source_type = type;
                _independent = "";
                _routerCfg.source_path = (type == "local_port") ? "" : pathOrUrl;
                _routerCfg.subscription_url = subUrl ?? "";
                _routerCfg.upstream_port = (type == "local_port") ? port : 0;
                _routerCfg.source_label = string.IsNullOrWhiteSpace(label) ? newId : label;
                if (!string.IsNullOrEmpty(_routerCfg.secondary_source_id) &&
                    _routerCfg.secondary_source_id.Equals(newId, StringComparison.OrdinalIgnoreCase))
                {
                    _routerCfg.secondary_source_id = "";
                    _routerCfg.secondary_channel = "";
                    _routerCfg.secondary_channel_name = "";
                    _routerCfg.secondary_source_type = "";
                    _routerCfg.secondary_source_path = "";
                    _routerCfg.secondary_source_label = "";
                    _routerCfg.secondary_sub_url = "";
                }

                // Restore previously remembered fixed nodes for THIS specific subscription (if any),
                // filtering out dual-channel / Blueberry / stale junk entries that are inactive in current mode.
                bool dualOn = StateStore.LoadSettings().dual_vpn_channels;
                bool hasSecondary = dualOn && !string.IsNullOrEmpty(_routerCfg.secondary_source_id);
                Dictionary<string, string> remembered;
                if (_routerCfg.source_selected_nodes.TryGetValue(newId, out remembered) && remembered != null)
                {
                    var cleaned = new Dictionary<string, string>();
                    foreach (var kv in remembered)
                    {
                        string v = kv.Value ?? "";
                        if (string.IsNullOrWhiteSpace(v)) continue;
                        if (JunkNodeRe.IsMatch(v) || ExhaustedHintRe.IsMatch(v)) continue;
                        if (!hasSecondary && v.StartsWith("[通道2] ", StringComparison.Ordinal)) continue;
                        if (!dualOn && type != "blueberry_dir" && v.StartsWith("蓝莓 · ", StringComparison.Ordinal)) continue;
                        cleaned[kv.Key] = v;
                    }
                    _routerCfg.selected_nodes = cleaned;
                }
                else
                {
                    // New source: choose only inside each locked country.
                    _routerCfg.selected_nodes = new Dictionary<string, string>();
                }
                ClearNodeDelayCache();
            }
            return "";
        }

        // Legacy wrapper kept for backward compatibility with POST /api/import
        public string ImportSource(string type, string pathOrUrl, int port, string label)
        {
            if (type == "subscription_url")
            {
                SavedSubscription created;
                return AddSavedSubscription("我的自定义订阅", label, "subscription_url", pathOrUrl, true, out created);
            }
            if (type == "local_file")
            {
                return SwitchSource("file:" + pathOrUrl, "", "", "local_file", pathOrUrl, 0, label);
            }
            if (type == "blueberry_dir")
            {
                return SwitchSource("blueberry:" + pathOrUrl, "blueberry", "蓝莓加速", "blueberry_dir", pathOrUrl, 0, label);
            }
            if (type == "local_port")
            {
                return SwitchSource("port:" + port, "local_port", "本地代理端口接管", "local_port", "", port, label);
            }
            return "不支持的导入类型";
        }

        // Single writer. Build in memory before touching the running core or persisted rules.
        private string ChangeConfig(Func<string> edit, bool startup)
        {
            ResetLineMaintenance();
            lock (_cfgLock)
            {
                var previous = Copy(_routerCfg);
                var probe = GetProbeSnapshot();
                var nodeMap = _nodeMap;
                var browserOnlyNodes = _browserOnlyNodes;
                var fallback = _groupFallbackMap;
                var pools = _groupPools;
                var ready = _guard.Ready;
                string previousDefault = _independent;
                bool success = false, savedYaml = false, applied = false, cold = false;
                string prior = null;
                try
                {
                    string err = edit();
                    if (!string.IsNullOrEmpty(err)) return err;
                    if (MaintenanceSourceChanged(previous, _routerCfg)) _routerCfg.maintenance_general_node = "";
                    if (!startup && NeedsBerry() && !previous.route_lines.Any(l=>l.exit_id==Berry) && !previous.app_rules.Any(a=>a.target==Berry))
                    {
                        string test = CheckBerry();
                        if (test.Length>0) return test + "。原出口未变。";
                    }
                    string yaml;
                    if (!RebuildConfigYaml(out yaml))
                        return "订阅不可用，未应用更改";
                    prior = File.Exists(AppMeta.ConfigPath) ? File.ReadAllText(AppMeta.ConfigPath) : null;
                    cold = !ProxyGuard.OwnsCore();
                    if (cold && (ProxyGuard.IsPortOpen(AppMeta.ProxyPort) || ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort)))
                        return "代理或控制端口已被其他程序占用，未接管";
                    _guard.Ready = false;
                    if (prior != null && (ready || !cold)) SafeFile.WriteAllTextAtomic(AppMeta.ConfigBackupPath, prior);
                    if (!cold)
                    {
                        applied = true;
                        if (!ApplyRuntime(yaml, _tunMode)) return "内核未接受新配置，未保存更改";
                    }
                    SafeFile.WriteAllTextAtomic(AppMeta.ConfigPath, yaml);
                    savedYaml = true;
                    if (cold)
                    {
                        StartMihomo();
                        applied = true;
                        if (!WaitForPort(AppMeta.ProxyPort, 8000) || !WaitForPort(AppMeta.MihomoApiPort, 2500) || !ProxyGuard.OwnsCore())
                            return "内核未能启动，已取消更改";
                    }
                    StateStore.SaveRouterConfig(_routerCfg);
                    _baseYaml = yaml;
                    success = true;
                    if (!NeedsBerry()) StopBerry();
                    _revision++;
                    _guard.Ready = true;
                    _guard.EnforceSystemProxy(true, cold ? "" : "配置复核");
                    ThreadPool.QueueUserWorkItem(_ => { try { RunReadOnlyProbe(); } catch { } });
                    return "";
                }
                catch (Exception ex)
                {
                    Logger.Info("应用配置失败: " + ex.GetType().Name);
                    return "无法应用配置，请检查内核、磁盘权限或订阅内容";
                }
                finally
                {
                    if (!success)
                    {
                        _routerCfg = previous;
                        _independent = previousDefault;
                        if (!NeedsBerry()) StopBerry();
                        _nodeMap = nodeMap;
                        _browserOnlyNodes = browserOnlyNodes;
                        _groupFallbackMap = fallback;
                        _groupPools = pools;
                        lock (_probeLock)
                        {
                            if (!startup || string.IsNullOrEmpty(_probe.source_warning)) _probe = probe;
                            if (startup && string.IsNullOrEmpty(_probe.source_warning))
                                _probe.source_warning = "当前配置无法启用，请检查端口和订阅。";
                        }
                        if (applied && cold) StopMihomo();
                        if (applied && !cold && !ApplyRuntime(_baseYaml ?? prior, _tunMode))
                        {
                            ready = false;
                            if (_tunMode != "off") _tunMode = "unknown";
                            lock (_probeLock) _probe.source_warning = "回滚未能确认，请检查内核后重新应用原订阅。";
                        }
                        if (savedYaml)
                        {
                            if (prior == null) File.Delete(AppMeta.ConfigPath);
                            else SafeFile.WriteAllTextAtomic(AppMeta.ConfigPath, prior);
                        }
                        _guard.Ready = ready;
                    }
                }
            }
        }

        internal static void AppendGlobalDnsFallback(StringBuilder sb, bool hasGeoIp)
        {
            sb.AppendLine("  fallback:");
            sb.AppendLine("    - tls://1.1.1.1");
            sb.AppendLine("    - tls://8.8.4.4");
            sb.AppendLine("    - https://dns.google/dns-query");
            sb.AppendLine("  fallback-filter:");
            sb.AppendLine("    geoip: " + (hasGeoIp ? "true" : "false"));
            sb.AppendLine("    geoip-code: CN");
            sb.AppendLine("    ipcidr:");
            sb.AppendLine("      - 240.0.0.0/4");
            sb.AppendLine("      - 0.0.0.0/32");
            sb.AppendLine("    domain:");
            sb.AppendLine("      - \"+.openai.com\"");
            sb.AppendLine("      - \"+.openai.org\"");
            sb.AppendLine("      - \"+.chatgpt.com\"");
            sb.AppendLine("      - \"+.chatgpt.site\"");
            sb.AppendLine("      - \"+.chatgpt-team.site\"");
            sb.AppendLine("      - \"+.oaistatic.com\"");
            sb.AppendLine("      - \"+.oaiusercontent.com\"");
            sb.AppendLine("      - \"+.google.com\"");
            sb.AppendLine("      - \"+.googleapis.com\"");
            sb.AppendLine("      - \"+.gstatic.com\"");
            sb.AppendLine("      - \"+.anthropic.com\"");
            sb.AppendLine("      - \"+.claude.ai\"");
        }

        private bool RebuildConfigYaml(out string generatedYaml, bool attaching = false)
        {
            generatedYaml = "";
            var parsed = new ParsedYamlInfo();
            lock (_cfgLock)
            {
                StateStore.EnsureBuiltinRouteLines(_routerCfg);
                BackfillActiveChannelMeta();

                if (_routerCfg.source_type == "local_port" && _routerCfg.upstream_port > 0)
                {
                    string nm = "本地上游代理(127.0.0.1:" + _routerCfg.upstream_port + ")";
                    ParsedNode embedded = null;
                    bool offline = !ProxyGuard.IsPortOpen(_routerCfg.upstream_port);
                    if (_routerCfg.upstream_port == 7897 && (offline || _independent.Length>0))
                    {
                        embedded = VergeSelection();
                        if (embedded != null && _independent.Length>0 && embedded.Name != _independent) return false;
                    }
                    if (embedded == null && (offline || _independent.Length>0))
                    {
                        lock (_probeLock) _probe.source_warning = "上游端口未就绪，未找到唯一已选节点，请在通道中选择可用订阅。";
                        return false;
                    }
                    _independent = embedded == null ? "" : embedded.Name;
                    parsed.Nodes.Add(new ParsedNode
                    {
                        Name = nm,
                        RawYamlBlock = embedded != null ? RenameNode(embedded, nm, TransportInterface()) : "  - { name: '" + nm + "', type: http, server: 127.0.0.1, port: " + _routerCfg.upstream_port + " }",
                        CountryCode = "OTHER",
                        CountryName = "本地上游",
                        Tier = "core",
                        AiRisk = false
                    });
                }
                else if (_routerCfg.source_type == "blueberry_dir" && !string.IsNullOrEmpty(_routerCfg.source_path) && Directory.Exists(_routerCfg.source_path))
                {
                    _independent = "";
                    parsed = ExtractBlueberryNodesFromDir(_routerCfg.source_path);
                }
                else if (!string.IsNullOrEmpty(_routerCfg.source_path) && File.Exists(_routerCfg.source_path))
                {
                    _independent = "";
                    string rawYaml = File.ReadAllText(_routerCfg.source_path, Encoding.UTF8);
                    parsed = ExtractNodesAndHintsFromYaml(rawYaml);
                }

                var active = _routerCfg.saved_sources.FirstOrDefault(x => x.id == _routerCfg.active_source_id);
                if (active != null && Exhausted(active.upload, active.download, active.total, active.expire))
                    parsed.QuotaExhausted = true;
                if (_routerCfg.active_channel == "clash_verge" && File.Exists(_routerCfg.source_path))
                {
                    var file = new FileInfo(_routerCfg.source_path);
                    ClashVergeProfileMeta meta;
                    if (file.Directory.Parent != null && ParseClashVergeProfilesIndex(Path.Combine(file.Directory.Parent.FullName, "profiles.yaml")).TryGetValue(file.Name, out meta)
                        && Exhausted(meta.Upload, meta.Download, meta.Total, meta.Expire)) parsed.QuotaExhausted = true;
                }
                if (parsed.Nodes.Any(n => n.Name.StartsWith("Exit-",StringComparison.Ordinal) || n.Name == "REJECT" || n.Name == "DIRECT" || n.Name == "General-Proxy" ||
                    _routerCfg.route_lines.Any(l => l.id == n.Name)))
                    throw new InvalidDataException("节点名与内置规则冲突");
                var nodes = parsed.Nodes;
                if (nodes.Count == 0 || parsed.QuotaExhausted)
                {
                    string hintMsg = parsed.QuotaHints.Count > 0
                        ? ("（机场提示：" + string.Join(" / ", parsed.QuotaHints.ToArray()) + "）")
                        : "（未解析到有效代理节点）";
                    string warn = "当前订阅「" + (_routerCfg.source_label ?? "未命名") + "」不可用" + hintMsg + "；已保持系统原代理不变，请在上方「VPN 通道与多订阅」切换至其他可用订阅。";
                    var emptyLines = _routerCfg.route_lines.Select(line => new RouteLineStatusDto
                    {
                        id = line.id,
                        name = line.name,
                        description = line.description,
                        country = line.country,
                        country_name = CountryCatalog.GetName(line.country),
                        ai_risk = CountryCatalog.IsAiRisk(line.country),
                        country_fallback = false,
                        icon = line.icon,
                        builtin = line.builtin,
                        node = "当前订阅无可用节点",
                        node_tier = "std",
                        node_country = line.country,
                        options = new List<string>(),
                        options_meta = new List<NodeMetaDto>(),
                        same_country_count = 0,
                        ok = false,
                        ms = null,
                        bound_apps = _routerCfg.app_rules
                            .Where(r => r.target.Equals(line.id, StringComparison.OrdinalIgnoreCase))
                            .Select(r => r.process)
                            .ToList()
                    }).ToList();

                    lock (_probeLock)
                    {
                        _probe.active_quota_hints = parsed.QuotaHints;
                        _probe.active_quota_exhausted = true;
                        _probe.source_warning = warn;
                        _probe.all_nodes = new List<string>();
                        _probe.all_nodes_meta = new List<NodeMetaDto>();
                        _probe.countries = new List<CountryGroupDto>();
                        _probe.route_lines = emptyLines;
                    }
                    Logger.Info("RebuildConfigYaml: " + warn);
                    return false;
                }

                var byCountry = new Dictionary<string, List<ParsedNode>>(StringComparer.OrdinalIgnoreCase);
                var newNodeMap = new Dictionary<string, ParsedNode>(StringComparer.Ordinal);
                var newBrowserOnly = new HashSet<string>(StringComparer.Ordinal);
                var primaryOrigin = RouteNodeOrigin.ForConfig(_routerCfg, false);
                foreach (var n in nodes)
                {
                    n.MaintenanceOrigin = primaryOrigin;
                    newNodeMap[n.Name] = n;
                    List<ParsedNode> bucket;
                    if (!byCountry.TryGetValue(n.CountryCode, out bucket))
                    {
                        bucket = new List<ParsedNode>();
                        byCountry[n.CountryCode] = bucket;
                    }
                    bucket.Add(n);
                }

                // Optional VPN Channel 2 (active when UserSettings.dual_vpn_channels == true)
                var secondaryNodes = new List<ParsedNode>();
                var secondaryByCountry = new Dictionary<string, List<ParsedNode>>(StringComparer.OrdinalIgnoreCase);
                int secNodeCount = 0;
                string secWarning = "";
                bool dualEnabled = StateStore.LoadSettings().dual_vpn_channels;
                bool secIsBlueberry = false;
                if (dualEnabled && _routerCfg.source_type != "local_port" &&
                    !string.IsNullOrWhiteSpace(_routerCfg.secondary_source_id) &&
                    !_routerCfg.secondary_source_id.Equals(_routerCfg.active_source_id, StringComparison.OrdinalIgnoreCase))
                {
                    var secParsed = new ParsedYamlInfo();
                    try
                    {
                        if (_routerCfg.secondary_source_type == "blueberry_dir" && !string.IsNullOrEmpty(_routerCfg.secondary_source_path) && Directory.Exists(_routerCfg.secondary_source_path))
                        {
                            secParsed = ExtractBlueberryNodesFromDir(_routerCfg.secondary_source_path);
                            secIsBlueberry = true;
                        }
                        else if ((_routerCfg.secondary_source_type == "local_file" || _routerCfg.secondary_source_type == "subscription_url") &&
                            !string.IsNullOrEmpty(_routerCfg.secondary_source_path) && File.Exists(_routerCfg.secondary_source_path))
                        {
                            secParsed = ExtractNodesAndHintsFromYaml(File.ReadAllText(_routerCfg.secondary_source_path, Encoding.UTF8));
                        }
                    }
                    catch { }

                    if (secParsed.Nodes.Count == 0 || secParsed.QuotaExhausted)
                    {
                        secWarning = "VPN 通道 2 当前不可用或流量已耗尽（通道 1 正常运行不受影响）";
                    }
                    else
                    {
                        var secondaryOrigin = RouteNodeOrigin.ForConfig(_routerCfg, true);
                        foreach (var sn in secParsed.Nodes)
                        {
                            string baseName = secIsBlueberry ? ("蓝莓 · " + sn.Name) : ("[通道2] " + sn.Name);
                            string uniq = baseName;
                            int idx = 2;
                            while (newNodeMap.ContainsKey(uniq)) uniq = baseName + " #" + (idx++);
                            var copyNode = new ParsedNode
                            {
                                Name = uniq,
                                RawYamlBlock = sn.RawYamlBlock,
                                CountryCode = sn.CountryCode,
                                CountryName = sn.CountryName,
                                Tier = sn.Tier,
                                AiRisk = sn.AiRisk,
                                MaintenanceCountry = sn.MaintenanceCountry,
                                MaintenanceOrigin = secondaryOrigin
                            };
                            secondaryNodes.Add(copyNode);
                            newNodeMap[uniq] = copyNode;
                            if (secIsBlueberry)
                            {
                                newBrowserOnly.Add(uniq);
                            }
                            else
                            {
                                List<ParsedNode> sbkt;
                                if (!secondaryByCountry.TryGetValue(copyNode.CountryCode, out sbkt))
                                {
                                    sbkt = new List<ParsedNode>();
                                    secondaryByCountry[copyNode.CountryCode] = sbkt;
                                }
                                sbkt.Add(copyNode);
                            }
                        }
                        secNodeCount = secondaryNodes.Count;
                    }
                }

                // Merge local Blueberry VPN same-country VLESS+REALITY nodes into Browser-JP-Direct ONLY when Dual-Channel mode is enabled
                // (never in single-channel mode unless Channel 1 itself is blueberry_dir, and never into desktop AI groups or General-Proxy!)
                var browserBerryNodes = new List<ParsedNode>();
                if (dualEnabled && _routerCfg.source_type != "local_port" && _routerCfg.source_type != "blueberry_dir" && !secIsBlueberry)
                {
                    try
                    {
                        string berryDir = FindBlueberryGuiConfigsDir();
                        if (!string.IsNullOrEmpty(berryDir) && Directory.Exists(berryDir))
                        {
                            var bp = ExtractBlueberryNodesFromDir(berryDir);
                            if (bp != null && bp.Nodes.Count > 0 && !bp.QuotaExhausted)
                            {
                                foreach (var bn in bp.Nodes)
                                {
                                    string bBase = "蓝莓 · " + bn.Name;
                                    string bUniq = bBase;
                                    int idx = 2;
                                    while (newNodeMap.ContainsKey(bUniq)) bUniq = bBase + " #" + (idx++);
                                    var bCopy = new ParsedNode
                                    {
                                        Name = bUniq,
                                        RawYamlBlock = bn.RawYamlBlock,
                                        CountryCode = bn.CountryCode,
                                        CountryName = bn.CountryName,
                                        Tier = bn.Tier,
                                        AiRisk = bn.AiRisk
                                    };
                                    browserBerryNodes.Add(bCopy);
                                    newNodeMap[bUniq] = bCopy;
                                    newBrowserOnly.Add(bUniq);
                                }
                            }
                        }
                    }
                    catch { }
                }
                else if (secIsBlueberry)
                {
                    browserBerryNodes.AddRange(secondaryNodes);
                }

                // Merge non-browser-only Channel 2 nodes AFTER Channel 1 nodes per country so Channel 1 remains default priority
                var mergedByCountry = new Dictionary<string, List<ParsedNode>>(StringComparer.OrdinalIgnoreCase);
                var allCountryKeys = new HashSet<string>(byCountry.Keys, StringComparer.OrdinalIgnoreCase);
                allCountryKeys.UnionWith(secondaryByCountry.Keys);
                var countryDtos = new List<CountryGroupDto>();
                var allMeta = new List<NodeMetaDto>();
                var orderedCodes = allCountryKeys.OrderBy(c => CountryCatalog.GetOrder(c)).ThenBy(c => c, StringComparer.Ordinal).ToList();
                foreach (var code in orderedCodes)
                {
                    var combined = new List<ParsedNode>();
                    List<ParsedNode> pList;
                    if (byCountry.TryGetValue(code, out pList)) combined.AddRange(SortNodesWithinCountry(pList));
                    List<ParsedNode> sList;
                    if (secondaryByCountry.TryGetValue(code, out sList)) combined.AddRange(SortNodesWithinCountry(sList));
                    mergedByCountry[code] = combined;
                    var metas = combined.Select(n => new NodeMetaDto
                    {
                        name = n.Name,
                        country = n.CountryCode,
                        country_name = n.CountryName,
                        tier = n.Tier,
                        ai_risk = n.AiRisk
                    }).ToList();
                    allMeta.AddRange(metas);
                    countryDtos.Add(new CountryGroupDto
                    {
                        code = code,
                        name = CountryCatalog.GetName(code),
                        count = combined.Count,
                        ai_risk = CountryCatalog.IsAiRisk(code),
                        nodes = metas
                    });
                }

                var cleanAll = new List<ParsedNode>();
                cleanAll.AddRange(SortNodesWithinCountry(nodes.Where(n => !n.AiRisk).ToList()));
                cleanAll.AddRange(SortNodesWithinCountry(secondaryNodes.Where(n => !newBrowserOnly.Contains(n.Name) && !n.AiRisk).ToList()));

                var fallbackMap = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                var groupPools = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

                foreach (var line in _routerCfg.route_lines)
                {
                    List<ParsedNode> matched;
                    bool isFallback = false;

                    if (string.IsNullOrEmpty(line.country) || line.country.Equals("ANY", StringComparison.OrdinalIgnoreCase))
                    {
                        matched = new List<ParsedNode>(cleanAll);
                    }
                    else if (mergedByCountry.TryGetValue(line.country, out matched) && matched.Count > 0)
                    {
                        matched = new List<ParsedNode>(matched);
                    }
                    else
                    {
                        matched = _routerCfg.source_type == "local_port" ? new List<ParsedNode>(cleanAll) : new List<ParsedNode>();
                        isFallback = true;
                    }

                    // For Browser-JP-Direct ONLY, append same-country Blueberry VLESS+REALITY nodes!
                    if (line.id.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase) && browserBerryNodes.Count > 0)
                    {
                        var berryMatched = (string.IsNullOrEmpty(line.country) || line.country.Equals("ANY", StringComparison.OrdinalIgnoreCase))
                            ? SortNodesWithinCountry(browserBerryNodes.Where(n => !n.AiRisk).ToList())
                            : SortNodesWithinCountry(browserBerryNodes.Where(n => n.CountryCode.Equals(line.country, StringComparison.OrdinalIgnoreCase)).ToList());
                        if (berryMatched.Count > 0)
                        {
                            matched.AddRange(berryMatched);
                            if (isFallback && matched.Count > 0) isFallback = false;
                        }
                    }

                    fallbackMap[line.id] = isFallback;
                    var poolNames = matched.Select(n => n.Name).ToList();

                    string saved;
                    if (_routerCfg.selected_nodes.TryGetValue(line.id, out saved) && !string.IsNullOrEmpty(saved) && poolNames.Contains(saved))
                    {
                        var reordered = new List<string> { saved };
                        reordered.AddRange(poolNames.Where(x => x != saved));
                        poolNames = reordered;
                    }
                    else if (poolNames.Count == 0 || (!string.IsNullOrEmpty(saved) && _routerCfg.source_type != "local_port"))
                    {
                        // A disappeared fixed endpoint must never silently select another IP.
                        poolNames.Insert(0, "REJECT");
                        fallbackMap[line.id] = true;
                    }
                    else if (poolNames.Count > 0)
                    {
                        _routerCfg.selected_nodes[line.id] = poolNames[0];
                    }

                    groupPools[line.id] = poolNames;
                }

                List<string> generalPool;
                List<string> browserPool;
                if (groupPools.TryGetValue("Browser-JP-Direct", out browserPool) && browserPool.Count > 0)
                {
                    generalPool = browserPool.Where(x => !newBrowserOnly.Contains(x)).ToList();
                    if (generalPool.Count == 0) generalPool = cleanAll.Select(n => n.Name).ToList();
                }
                else
                {
                    generalPool = cleanAll.Select(n => n.Name).ToList();
                }
                string generalPinned = _routerCfg.maintenance_general_node;
                if (!string.IsNullOrEmpty(generalPinned) && generalPool.Remove(generalPinned))
                    generalPool.Insert(0, generalPinned);
                else
                    _routerCfg.maintenance_general_node = "";

                var blocks = new List<string>();
                var available = new HashSet<string>();
                if (BuildExits(groupPools,blocks,newNodeMap,available,attaching) != "") return false;
                bool hasGeoSite = File.Exists(Path.Combine(AppMeta.DataDir, "geosite.dat"));
                bool hasGeoIp = File.Exists(Path.Combine(AppMeta.DataDir, "geoip.dat")) || File.Exists(Path.Combine(AppMeta.DataDir, "Country.mmdb"));

                var sb = new StringBuilder();
                sb.AppendLine("# Auto-generated by IP出口稳定器 v" + AppMeta.Version + " (app-exit-router)");
                sb.AppendLine("# Country-locked fixed-IP policy: select groups; no core-driven fallback");
                sb.AppendLine("mixed-port: " + AppMeta.ProxyPort);
                sb.AppendLine("allow-lan: false");
                sb.AppendLine("bind-address: \"127.0.0.1\"");
                sb.AppendLine("mode: rule");
                sb.AppendLine("log-level: warning");
                sb.AppendLine("ipv6: false");
                sb.AppendLine("tcp-concurrent: true");
                sb.AppendLine("unified-delay: true");
                sb.AppendLine("keep-alive-interval: 15");
                sb.AppendLine("keep-alive-idle: 60");
                sb.AppendLine("find-process-mode: always");
                if (hasGeoSite) sb.AppendLine("geodata-mode: true");
                sb.AppendLine("external-controller: \"127.0.0.1:" + AppMeta.MihomoApiPort + "\"");
                sb.AppendLine();
                sb.AppendLine("secret: " + _controllerSecret);
                sb.AppendLine("profile:");
                sb.AppendLine("  store-selected: false");
                sb.AppendLine("  store-fake-ip: false");
                sb.AppendLine();
                sb.AppendLine("dns:");
                sb.AppendLine("  enable: true");
                sb.AppendLine("  ipv6: false");
                sb.AppendLine("  enhanced-mode: redir-host");
                sb.AppendLine("  use-hosts: true");
                sb.AppendLine("  use-system-hosts: true");
                sb.AppendLine("  default-nameserver:");
                sb.AppendLine("    - 223.5.5.5");
                sb.AppendLine("    - 119.29.29.29");
                sb.AppendLine("  nameserver:");
                sb.AppendLine("    - https://doh.pub/dns-query");
                sb.AppendLine("    - https://dns.alidns.com/dns-query");
                sb.AppendLine("  proxy-server-nameserver:");
                sb.AppendLine("    - https://doh.pub/dns-query");
                sb.AppendLine("    - https://dns.alidns.com/dns-query");
                sb.AppendLine();
                sb.AppendLine("proxies:");
                string transport = _routerCfg.source_type == "local_port" ? null : TransportInterface();
                foreach (var n in nodes)
                    sb.AppendLine(transport == null ? n.RawYamlBlock : RenameNode(n, n.Name, transport));
                foreach (var sn in secondaryNodes)
                    sb.AppendLine(RenameNode(sn, sn.Name, transport));
                if (!secIsBlueberry)
                {
                    foreach (var bn in browserBerryNodes)
                        sb.AppendLine(RenameNode(bn, bn.Name, transport));
                }
                foreach (var block in blocks) sb.AppendLine(block);

                sb.AppendLine();
                sb.AppendLine("proxy-groups:");
                Action<string, List<string>> writeGroup = (gName, items) =>
                {
                    sb.AppendLine("  - name: " + YamlQuote(gName));
                    sb.AppendLine("    type: select");
                    sb.AppendLine("    proxies:");
                    foreach (var it in items)
                        sb.AppendLine("      - " + YamlQuote(it));
                };

                foreach (var line in _routerCfg.route_lines)
                {
                    if (line.bypass_direct)
                    {
                        writeGroup(line.id, new List<string> { "DIRECT" });
                        continue;
                    }
                    List<string> pool;
                    if (groupPools.TryGetValue(line.id, out pool) && pool.Count > 0)
                        writeGroup(line.id, pool);
                }
                writeGroup("General-Proxy", generalPool);

                sb.AppendLine();
                sb.AppendLine("rules:");
                sb.AppendLine("  # 1. Local & Private -> DIRECT");
                sb.AppendLine("  - \"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\"");
                sb.AppendLine("  - \"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\"");
                sb.AppendLine("  - \"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\"");
                sb.AppendLine("  - \"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\"");
                sb.AppendLine("  - \"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,local,DIRECT\"");
                if (_routerCfg.direct_websites != null && _routerCfg.direct_websites.Count > 0)
                {
                    sb.AppendLine("  # 1.5 User Direct Website Whitelist -> DIRECT (overrides all app & VPN rules)");
                    var emittedDirect = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var dw in _routerCfg.direct_websites)
                    {
                        if (dw == null || string.IsNullOrWhiteSpace(dw.domain)) continue;
                        bool isCidr;
                        string norm;
                        if (NormalizeDirectWebsite(dw.domain, out isCidr, out norm) && emittedDirect.Add(norm))
                        {
                            string ruleLine = isCidr
                                ? ("IP-CIDR," + norm + ",DIRECT,no-resolve")
                                : ("DOMAIN-SUFFIX," + norm + ",DIRECT");
                            sb.AppendLine("  - " + YamlQuote(ruleLine));
                        }
                    }
                }
                sb.AppendLine("  # 2. Domestic China domains -> DIRECT");
                if (hasGeoSite)
                {
                    sb.AppendLine("  - \"GEOSITE,private,DIRECT\"");
                    sb.AppendLine("  - \"GEOSITE,cn,DIRECT\"");
                }
                sb.AppendLine("  - \"DOMAIN-SUFFIX,cn,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,baidu.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,qq.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,weixin.qq.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,taobao.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,jd.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,zhihu.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,bilibili.com,DIRECT\"");
                sb.AppendLine("  - \"DOMAIN-SUFFIX,douyin.com,DIRECT\"");

                bool cnGameDirect = StateStore.LoadSettings().cn_game_direct;
                if (cnGameDirect)
                {
                    var emittedSection2Domains = new HashSet<string>(
                        new[] { "cn", "baidu.com", "qq.com", "weixin.qq.com", "taobao.com", "jd.com", "zhihu.com", "bilibili.com", "douyin.com" },
                        StringComparer.OrdinalIgnoreCase);
                    sb.AppendLine("  # 2.2 Built-in CN Games & Anti-Cheat domains -> DIRECT");
                    foreach (var d in BuiltinGameDirectCatalog.Domains)
                    {
                        if (emittedSection2Domains.Add(d))
                            sb.AppendLine("  - " + YamlQuote("DOMAIN-SUFFIX," + d + ",DIRECT"));
                    }
                    foreach (var d in BuiltinGameDirectCatalog.ExtraMihomoDomains)
                    {
                        if (emittedSection2Domains.Add(d))
                            sb.AppendLine("  - " + YamlQuote("DOMAIN-SUFFIX," + d + ",DIRECT"));
                    }

                    var userAppProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (_routerCfg.app_rules != null)
                    {
                        foreach (var rule in _routerCfg.app_rules)
                        {
                            if (rule == null || string.IsNullOrWhiteSpace(rule.process)) continue;
                            string up = rule.process.Trim();
                            if (!up.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) up += ".exe";
                            userAppProcs.Add(up);
                        }
                    }
                    sb.AppendLine("  # 2.5 Built-in CN Games & Anti-Cheat processes -> DIRECT (pure routing, zero injection)");
                    foreach (var gp in BuiltinGameDirectCatalog.Processes)
                    {
                        if (!userAppProcs.Contains(gp))
                            sb.AppendLine("  - " + YamlQuote("PROCESS-NAME," + gp + ",DIRECT"));
                    }
                }

                sb.AppendLine("  # 3. Per-App Custom Routing Rules (PROCESS-NAME)");
                var validTargets = new HashSet<string>(new[] { "General-Proxy", "DIRECT", "REJECT" });
                foreach (var line in _routerCfg.route_lines) validTargets.Add(line.id);
                foreach (var n in nodes) validTargets.Add(n.Name);
                validTargets.UnionWith(available);
                bool berryGroup = _routerCfg.route_lines.Any(l => l.id == BrowserGroup && !l.bypass_direct && l.exit_id == Berry);

                var blockedApps = new List<string>();
                foreach (var rule in _routerCfg.app_rules)
                {
                    if (string.IsNullOrWhiteSpace(rule.process) || string.IsNullOrWhiteSpace(rule.target)) continue;
                    string proc = rule.process.Trim();
                    if (!proc.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) proc += ".exe";
                    if (proc.Contains(",") || proc.Any(char.IsControl) || rule.target.Contains(",") || rule.target.Any(char.IsControl))
                        throw new InvalidDataException("无效的软件规则");
                    // Local-port mode has exactly one upstream. Keep legacy routes on it when their named node is absent.
                    string tgt = validTargets.Contains(rule.target) ? rule.target :
                        (_routerCfg.source_type == "local_port" ? "General-Proxy" : "REJECT");
                    if (rule.target.StartsWith("Exit-",StringComparison.Ordinal) && !available.Contains(rule.target)) tgt="REJECT";
                    if (!Browser(proc) && (tgt == Berry || (berryGroup && tgt == BrowserGroup) || newBrowserOnly.Contains(tgt))) tgt="General-Proxy";
                    if (tgt == "REJECT" && !rule.target.Equals("REJECT", StringComparison.OrdinalIgnoreCase))
                        blockedApps.Add(proc);
                    sb.AppendLine("  - " + YamlQuote("PROCESS-NAME," + proc + "," + tgt));
                }

                sb.AppendLine("  # 4. OpenAI / ChatGPT / Codex / Claude domains -> GPT-Direct");
                foreach (var d in new[] { "openai.com", "openai.org", "chatgpt.com", "chatgpt.site", "chatgpt-team.site", "oaistatic.com", "oaiusercontent.com", "ai.com", "auth0.com", "arkoselabs.com", "featuregates.org", "statsigapi.net", "intercom.io", "anthropic.com", "claude.ai" })
                    sb.AppendLine("  - \"DOMAIN-SUFFIX," + d + ",GPT-Direct\"");

                sb.AppendLine("  # 5. Gemini / Google AI / Google domains -> Gemini-Direct");
                foreach (var d in new[] { "gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "makersuite.google.com", "deepmind.com", "deepmind.google", "ai.dev", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "ggpht.com", "google.com", "youtube.com", "googlevideo.com", "ytimg.com" })
                    sb.AppendLine("  - \"DOMAIN-SUFFIX," + d + ",Gemini-Direct\"");

                sb.AppendLine("  # 6. Fallback CN IP -> DIRECT, everything else -> General-Proxy");
                if (hasGeoIp) sb.AppendLine("  - \"GEOIP,CN,DIRECT\"");
                sb.AppendLine("  - \"MATCH,General-Proxy\"");

                generatedYaml = sb.ToString();

                _nodeMap = newNodeMap;
                _browserOnlyNodes = newBrowserOnly;
                _groupFallbackMap = fallbackMap;
                _groupPools = groupPools.ToDictionary(kv => kv.Key, kv => new List<string>(kv.Value), StringComparer.OrdinalIgnoreCase);

                var initialLines = new List<RouteLineStatusDto>();
                foreach (var line in _routerCfg.route_lines)
                {
                    List<string> pool;
                    if (!groupPools.TryGetValue(line.id, out pool)) pool = new List<string>();
                    string curNode = pool.Count > 0 ? pool[0] : "未配置";
                    ParsedNode curMeta;
                    bool hasCurMeta = newNodeMap.TryGetValue(curNode, out curMeta);
                    bool fb = false;
                    fallbackMap.TryGetValue(line.id, out fb);
                    var optMetas = pool.Select(o =>
                    {
                        ParsedNode m;
                        if (newNodeMap.TryGetValue(o, out m))
                            return new NodeMetaDto { name = m.Name, country = m.CountryCode, country_name = m.CountryName, tier = m.Tier, ai_risk = m.AiRisk };
                        var sp = CountryCatalog.Detect(o);
                        return new NodeMetaDto { name = o, country = sp.Code, country_name = sp.Name, tier = DetectTier(o), ai_risk = sp.AiRisk };
                    }).ToList();
                    var bound = _routerCfg.app_rules
                        .Where(r => r.target.Equals(line.id, StringComparison.OrdinalIgnoreCase))
                        .Select(r => r.process)
                        .ToList();

                    bool? prevOk = null;
                    int? prevMs = null;
                    lock (_probeLock)
                    {
                        var oldLine = _probe.route_lines.FirstOrDefault(x => x.id.Equals(line.id, StringComparison.OrdinalIgnoreCase));
                        if (oldLine != null && oldLine.node == curNode)
                        {
                            prevOk = oldLine.ok;
                            prevMs = oldLine.ms;
                        }
                        if (!prevOk.HasValue && !string.IsNullOrEmpty(curNode))
                        {
                            Tuple<bool, int?, DateTime> cached;
                            if (_nodeDelayCache.TryGetValue(curNode, out cached) && cached.Item3 >= DateTime.UtcNow.AddSeconds(-180))
                            {
                                prevOk = cached.Item1;
                                prevMs = cached.Item2;
                            }
                        }
                    }

                    var lineDto = new RouteLineStatusDto
                    {
                        id = line.id,
                        name = line.name,
                        description = line.description,
                        country = line.country,
                        country_name = CountryCatalog.GetName(line.country),
                        ai_risk = CountryCatalog.IsAiRisk(line.country),
                        country_fallback = fb,
                        icon = line.icon,
                        builtin = line.builtin,
                        bypass_direct = line.bypass_direct,
                        node = curNode,
                        node_tier = hasCurMeta ? curMeta.Tier : DetectTier(curNode),
                        node_country = hasCurMeta ? curMeta.CountryCode : CountryCatalog.Detect(curNode).Code,
                        options = pool,
                        options_meta = optMetas,
                        same_country_count = pool.Count,
                        ok = line.bypass_direct ? (bool?)true : prevOk,
                        ms = line.bypass_direct ? (int?)null : prevMs,
                        bound_apps = bound
                    };
                    lock (_probeLock) ApplyCachedDelaysToLineLocked(lineDto);
                    initialLines.Add(lineDto);
                }

                lock (_probeLock)
                {
                    _probe.all_lines_down = false;
                    _probe.all_nodes = allMeta.Select(m => m.name).ToList();
                    _probe.all_nodes_meta = allMeta;
                    _probe.countries = countryDtos;
                    _probe.route_lines = initialLines;
                    _probe.active_quota_hints = parsed.QuotaHints;
                    _probe.blocked_app_rules = blockedApps;
                    _probe.active_quota_exhausted = parsed.QuotaExhausted;
                    _probe.source_warning = parsed.QuotaExhausted
                        ? ("当前订阅存在流量/到期提醒：" + string.Join(" / ", parsed.QuotaHints.ToArray()))
                        : "";
                    _probe.secondary_node_count = secNodeCount;
                    _probe.secondary_warning = secWarning;
                }

                // Keep per-subscription memory synced
                if (!string.IsNullOrEmpty(_routerCfg.active_source_id))
                {
                    _routerCfg.source_selected_nodes[_routerCfg.active_source_id] =
                        new Dictionary<string, string>(_routerCfg.selected_nodes);
                }

                Logger.Info("已生成内存中的线路配置 (" + nodes.Count + " 节点, " + countryDtos.Count + " 国家/地区, " + _routerCfg.route_lines.Count + " 条专线, " + _routerCfg.app_rules.Count + " 条分软件规则)");
                return true;
            }
        }

        public bool HotReloadMihomo(string yamlText)
        {
            if (string.IsNullOrEmpty(yamlText)) return false;
            ResetLineMaintenance();
            if (!ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort, 200)) return false;
            try
            {
                MihomoApi("/configs?force=false", "PUT", new { payload = yamlText }, 5000);
                Logger.Info("已热重载 Mihomo 规则与策略组");
                return true;
            }
            catch (Exception ex)
            {
                Logger.Info("热重载 Mihomo 失败: " + ex.Message);
                return false;
            }
        }

        public void StartMihomo()
        {
            lock (_procLock)
            {
                if (_mihomoProc != null && !_mihomoProc.HasExited) return;
                if (_closing || ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 150) || ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort, 150)) return;
                string exe = FindMihomoExecutable();
                if (exe == null)
                {
                    Logger.Info("错误: 未找到 mihomo.exe 内核文件");
                    return;
                }
                if (!File.Exists(AppMeta.ConfigPath)) return;

                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = "-d \"" + AppMeta.DataDir + "\" -f \"" + AppMeta.ConfigPath + "\"",
                    WorkingDirectory = AppMeta.BaseDir,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                if (_mihomoProc != null) _mihomoProc.Dispose();
                _mihomoProc = Process.Start(psi);
                _tunMode = "off";
                Logger.Info("Mihomo 内核已启动 (PID=" + _mihomoProc.Id + ", 端口=" + AppMeta.ProxyPort + ")");
            }
        }

        public void StopMihomo()
        {
            lock (_procLock)
            {
                // Never enumerate or terminate unrelated VPN cores. This handle is either
                // our own child or an authenticated, explicitly attached same-path process.
                var owned = _mihomoProc;
                if (owned == null) return;
                try
                {
                    if (!owned.HasExited) { owned.Kill(); owned.WaitForExit(2500); }
                    if (owned.HasExited) { _mihomoProc = null; owned.Dispose(); }
                }
                catch (InvalidOperationException) { _mihomoProc = null; }
                catch (System.ComponentModel.Win32Exception) { Logger.Info("本机核心尚未退出"); }
            }
        }

        public void RestartMihomo() { RebuildOwnedCore(true); }

        public void Shutdown()
        {
            StopMonitoring();
            lock (_cfgLock) { _guard.Ready = false; SetTunMode("off"); StopMihomo(); StopBerry(); }
        }

        private static bool WaitForPort(int port, int maxMs)
        {
            int waited = 0;
            while (waited < maxMs)
            {
                if (ProxyGuard.IsPortOpen(port, 200)) return true;
                Thread.Sleep(200);
                waited += 200;
            }
            return false;
        }

        private string MihomoApi(string path, string method = "GET", object body = null, int timeoutMs = 4000)
        {
            if (!ProxyGuard.OwnsCore()) throw new InvalidOperationException("代理内核未就绪");
            var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + AppMeta.MihomoApiPort + path);
            req.Headers[HttpRequestHeader.Authorization] = "Bearer " + _controllerSecret;
            req.Method = method;
            req.AllowAutoRedirect = false;
            req.ReadWriteTimeout = timeoutMs;
            req.Timeout = timeoutMs;
            req.Proxy = null;
            if (body != null)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(Json.Serialize(body));
                req.ContentType = "application/json; charset=utf-8";
                req.ContentLength = bytes.Length;
                using (var s = req.GetRequestStream()) s.Write(bytes, 0, bytes.Length);
            }
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        public void ApplySavedNodeSelections()
        {
            Dictionary<string, string> copy;
            string generalBrowserNode = "";
            lock (_cfgLock)
            {
                copy = new Dictionary<string, string>(_routerCfg.selected_nodes);
                copy.TryGetValue("Browser-JP-Direct", out generalBrowserNode);
                if (!string.IsNullOrEmpty(_routerCfg.maintenance_general_node))
                {
                    generalBrowserNode = _routerCfg.maintenance_general_node;
                    copy.Remove("General-Proxy");
                }
                foreach (var line in _routerCfg.route_lines.Where(l => !string.IsNullOrEmpty(l.exit_id) || l.bypass_direct))
                    copy.Remove(line.id);
            }
            foreach (var kv in copy)
            {
                if (string.IsNullOrEmpty(kv.Value)) continue;
                try
                {
                    MihomoApi("/proxies/" + Uri.EscapeDataString(kv.Key), "PUT", new { name = kv.Value }, 2500);
                }
                catch { }
            }
            if (!string.IsNullOrEmpty(generalBrowserNode) && !_browserOnlyNodes.Contains(generalBrowserNode))
            {
                try { MihomoApi("/proxies/General-Proxy", "PUT", new { name = generalBrowserNode }, 2500); }
                catch { }
            }
        }

        public string SelectNode(string group, string node)
        {
            string error = ChangeConfig(() =>
            {
                var line = _routerCfg.route_lines.FirstOrDefault(r => r.id == group);
                ParsedNode meta;
                if (line != null && line.bypass_direct) return "该套组当前已断开代理（直连本机网络），请先点击「接上代理」";
                if (line != null && !string.IsNullOrEmpty(line.exit_id)) return "请先恢复默认通道";
                if (line == null || string.IsNullOrEmpty(node) || !_nodeMap.TryGetValue(node, out meta))
                    return "未知专线或节点";
                if (_browserOnlyNodes.Contains(node) && !group.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase))
                    return "蓝莓节点仅允许浏览器组使用";
                if (_routerCfg.source_type == "local_port") return "请在上游客户端选择节点";
                if (line.country == "ANY" ? meta.AiRisk : meta.CountryCode != line.country)
                    return "仅允许切换同国家节点";
                if (line.id.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase))
                    _routerCfg.maintenance_general_node = "";
                _routerCfg.selected_nodes[group] = node;
                return "";
            }, false);
            if (error == "") CloseConnectionsByKey(group);
            return error;
        }

        public string UpdateRouteLine(string id, string name, string description, string country, string selectedNode)
        {
            string err = ChangeConfig(() => UpdateRouteLineCandidate(id, name, description, country, selectedNode), false);
            if (err == "") CloseConnectionsByKey(id);
            return err;
        }

        private string UpdateRouteLineCandidate(string id, string name, string description, string country, string selectedNode)
        {
            if (string.IsNullOrWhiteSpace(id)) return "缺少专线 ID";
            string targetId = id.Trim();

            string cleanCountry = string.IsNullOrWhiteSpace(country) ? "JP" : country.Trim().ToUpperInvariant();
            if (selectedNode != null && selectedNode.StartsWith("Exit-",StringComparison.Ordinal))
            {
                var exit = DiscoverChannels().SelectMany(c=>c.sources).SelectMany(x=>x.exits).FirstOrDefault(x=>x.id==selectedNode);
                if (exit == null || exit.id == Berry || (cleanCountry == "ANY" && exit.ai_risk) || string.IsNullOrEmpty(exit.country) ||
                    (cleanCountry != "ANY" && exit.country != cleanCountry)) return "请指定同国可用节点";
            }
            else
            {
            if (_routerCfg.source_type == "local_port") return "请在多通道节点中选择固定出口";
            bool allowBrowserOnly = targetId.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase);
            if (cleanCountry != "ANY" && !_nodeMap.Values.Any(n => n.CountryCode == cleanCountry && (allowBrowserOnly || !_browserOnlyNodes.Contains(n.Name))))
                return "该国家没有可用节点";
            if (!string.IsNullOrWhiteSpace(selectedNode) && !allowBrowserOnly && _browserOnlyNodes.Contains(selectedNode))
                return "蓝莓节点仅允许浏览器组使用";
            if (!string.IsNullOrWhiteSpace(selectedNode) && (!_nodeMap.ContainsKey(selectedNode) ||
                (cleanCountry != "ANY" && _nodeMap[selectedNode].CountryCode != cleanCountry))) return "所选节点不属于目标国家";
            }
            bool countryChanged = false;

            lock (_cfgLock)
            {
                var line = _routerCfg.route_lines.FirstOrDefault(r => r.id.Equals(targetId, StringComparison.OrdinalIgnoreCase));
                if (line == null) return "未找到指定的专线: " + targetId;

                countryChanged = !string.Equals(line.country, cleanCountry, StringComparison.OrdinalIgnoreCase);
                if (line.id.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase) &&
                    (countryChanged || !string.IsNullOrWhiteSpace(selectedNode)))
                    _routerCfg.maintenance_general_node = "";
                if (!string.IsNullOrWhiteSpace(name)) line.name = name.Trim();
                if (description != null) line.description = description.Trim();
                line.country = cleanCountry;
                line.exit_id = selectedNode != null && selectedNode.StartsWith("Exit-",StringComparison.Ordinal) ? selectedNode : "";
                if (line.exit_id.Length>0) return "";

                if (!string.IsNullOrWhiteSpace(selectedNode))
                    _routerCfg.selected_nodes[line.id] = selectedNode.Trim();
                else if (countryChanged)
                    _routerCfg.selected_nodes.Remove(line.id);

                if (line.id.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase) &&
                    _routerCfg.selected_nodes.ContainsKey(line.id) &&
                    !_browserOnlyNodes.Contains(_routerCfg.selected_nodes[line.id]))
                    _routerCfg.selected_nodes["General-Proxy"] = _routerCfg.selected_nodes[line.id];

                Logger.Info("已更新定死规则 [" + line.name + " / " + line.id + "] -> 锁死国家: " + CountryCatalog.GetName(line.country) +
                    (string.IsNullOrWhiteSpace(selectedNode) ? "" : (", 节点: " + selectedNode)));
            }

            return "";
        }

        public string AddRouteLine(string name, string description, string country, string selectedNode, out RouteLineRule created)
        {
            RouteLineRule item = null;
            string err = ChangeConfig(() => AddRouteLineCandidate(name, description, country, selectedNode, out item), false);
            created = err == "" ? item : null;
            return err;
        }

        private string AddRouteLineCandidate(string name, string description, string country, string selectedNode, out RouteLineRule created)
        {
            created = null;
            if (string.IsNullOrWhiteSpace(name)) return "请输入专线名称";
            string cleanName = name.Trim();

            string cleanCountry = string.IsNullOrWhiteSpace(country) ? "JP" : country.Trim().ToUpperInvariant();
            if (selectedNode != null && selectedNode.StartsWith("Exit-",StringComparison.Ordinal))
            {
                var exit = DiscoverChannels().SelectMany(c=>c.sources).SelectMany(x=>x.exits).FirstOrDefault(x=>x.id==selectedNode);
                if (exit == null || exit.id == Berry || (cleanCountry == "ANY" && exit.ai_risk) || string.IsNullOrEmpty(exit.country) ||
                    (cleanCountry != "ANY" && exit.country != cleanCountry)) return "请指定同国可用节点";
            }
            else
            {
            if (_routerCfg.source_type == "local_port") return "请在多通道节点中选择固定出口";
            if (cleanCountry != "ANY" && !_nodeMap.Values.Any(n => n.CountryCode == cleanCountry && !_browserOnlyNodes.Contains(n.Name)))
                return "该国家没有可用节点";
            if (!string.IsNullOrWhiteSpace(selectedNode) && _browserOnlyNodes.Contains(selectedNode))
                return "蓝莓节点仅允许浏览器组使用";
            if (!string.IsNullOrWhiteSpace(selectedNode) && (!_nodeMap.ContainsKey(selectedNode) ||
                (cleanCountry != "ANY" && _nodeMap[selectedNode].CountryCode != cleanCountry))) return "所选节点不属于目标国家";
            }

            string newId = "Custom-" + DateTime.Now.ToString("HHmmss") + "-" + (Math.Abs(cleanName.GetHashCode()) % 1000);
            lock (_cfgLock)
            {
                while (_routerCfg.route_lines.Any(r => r.id.Equals(newId, StringComparison.OrdinalIgnoreCase)))
                    newId += "x";

                created = new RouteLineRule
                {
                    id = newId,
                    name = cleanName,
                    description = string.IsNullOrWhiteSpace(description) ? ("自定义固定 " + CountryCatalog.GetName(cleanCountry) + " 出口专线") : description.Trim(),
                    country = cleanCountry,
                    icon = "custom",
                    builtin = false,
                    probe_url = "https://www.gstatic.com/generate_204"
                };
                _routerCfg.route_lines.Add(created);
                if (selectedNode != null && selectedNode.StartsWith("Exit-",StringComparison.Ordinal)) created.exit_id = selectedNode;
                else if (!string.IsNullOrWhiteSpace(selectedNode)) _routerCfg.selected_nodes[created.id] = selectedNode.Trim();
                Logger.Info("新增自定义专线 [" + created.name + " / " + created.id + "] -> 锁死国家: " + CountryCatalog.GetName(created.country));
            }

            return "";
        }

        public string DeleteRouteLine(string id)
        {
            string err = ChangeConfig(() => DeleteRouteLineCandidate(id), false);
            return err;
        }

        private string DeleteRouteLineCandidate(string id)
        {
            if (string.IsNullOrWhiteSpace(id)) return "缺少专线 ID";
            lock (_cfgLock)
            {
                var line = _routerCfg.route_lines.FirstOrDefault(r => r.id.Equals(id, StringComparison.OrdinalIgnoreCase));
                if (line == null) return "未找到专线";
                if (line.builtin) return "内置主力专线不可删除，但可以随时修改其锁定国家与节点";

                _routerCfg.route_lines.Remove(line);
                _routerCfg.selected_nodes.Remove(line.id);
                foreach (var ar in _routerCfg.app_rules)
                {
                    if (ar.target.Equals(line.id, StringComparison.OrdinalIgnoreCase))
                        ar.target = "Browser-JP-Direct";
                }
                Logger.Info("已删除自定义专线 [" + line.name + " / " + line.id + "]");
            }

            return "";
        }

        public string SetRouteLineBypass(string id, bool bypassDirect)
        {
            if (string.IsNullOrWhiteSpace(id)) return "缺少专线 ID";
            string targetId = id.Trim();
            string resolvedId = targetId;
            string err = ChangeConfig(() =>
            {
                var line = _routerCfg.route_lines.FirstOrDefault(r => r.id.Equals(targetId, StringComparison.OrdinalIgnoreCase));
                if (line == null) return "未找到指定的流量套组: " + targetId;
                resolvedId = line.id;
                line.bypass_direct = bypassDirect;
                Logger.Info("套组代理状态变更 [" + line.name + " / " + line.id + "] -> " + (bypassDirect ? "已断开代理（直连本机原网络）" : "已重新接上出口稳定器通道"));
                return "";
            }, false);
            if (err == "")
            {
                CloseConnectionsByGroupExact(resolvedId);
                ThreadPool.QueueUserWorkItem(_ => { try { RunReadOnlyProbe(); } catch { } });
            }
            return err;
        }

        public static bool NormalizeDirectWebsite(string rawInput, out bool isCidr, out string normalized)
        {
            isCidr = false;
            normalized = "";
            if (string.IsNullOrWhiteSpace(rawInput)) return false;
            string rawTrim = rawInput.Trim();
            foreach (char c in rawTrim) if (char.IsControl(c)) return false;
            if (rawTrim.IndexOfAny(new[] { ' ', '\t', ',', ';', '"', '\'' }) >= 0) return false;

            // Check IPv4 CIDR first (e.g. 198.51.100.0/24) when rawInput has no URL scheme
            if (rawTrim.IndexOf("://", StringComparison.Ordinal) < 0 && rawTrim.IndexOf('/') > 0)
            {
                var parts = rawTrim.Split('/');
                IPAddress ipAddr;
                int prefix;
                if (parts.Length == 2 && IPAddress.TryParse(parts[0], out ipAddr) &&
                    ipAddr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    int.TryParse(parts[1], out prefix) && prefix >= 0 && prefix <= 32)
                {
                    isCidr = true;
                    normalized = ipAddr.ToString() + "/" + prefix;
                    return true;
                }
            }

            string s = rawTrim;
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0) s = s.Substring(schemeIdx + 3);
            int slashIdx = s.IndexOfAny(new[] { '/', '?', '#' });
            if (slashIdx >= 0) s = s.Substring(0, slashIdx);
            int atIdx = s.LastIndexOf('@');
            if (atIdx >= 0) s = s.Substring(atIdx + 1);
            if (s.IndexOf('#') >= 0) return false;

            // Strip optional :port (IPv4 or hostname)
            int colonIdx = s.LastIndexOf(':');
            if (colonIdx > 0 && s.IndexOf(':') == colonIdx)
            {
                int portNum;
                if (int.TryParse(s.Substring(colonIdx + 1), out portNum) && portNum > 0 && portNum <= 65535)
                    s = s.Substring(0, colonIdx);
            }

            while (s.StartsWith("*.", StringComparison.Ordinal)) s = s.Substring(2);
            s = s.Trim('.');
            if (string.IsNullOrEmpty(s) || s.Length > 253) return false;

            // Plain IPv4 -> /32 CIDR
            IPAddress plainIp;
            if (IPAddress.TryParse(s, out plainIp))
            {
                if (plainIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
                isCidr = true;
                normalized = plainIp.ToString() + "/32";
                return true;
            }

            // Domain name (supports IDN punycode)
            try
            {
                var idn = new IdnMapping();
                s = idn.GetAscii(s).ToLowerInvariant();
            }
            catch { return false; }

            if (s.Length > 253 || !s.Contains(".")) return false;
            if (!Regex.IsMatch(s, @"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"))
                return false;

            // Smartly strip leading "www." so pasting https://www.site.com covers site.com & all subdomains (*.site.com),
            // while never stripping if remainder is a bare multi-part public suffix (e.g. www.com.cn).
            if (s.StartsWith("www.", StringComparison.Ordinal) && s.Length > 4)
            {
                string rest = s.Substring(4);
                var barePublicSuffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
                    "co.uk", "org.uk", "co.jp", "ne.jp", "or.jp", "com.hk", "com.tw", "com.au", "co.kr"
                };
                if (rest.Contains(".") && !barePublicSuffixes.Contains(rest))
                    s = rest;
            }

            normalized = s;
            return true;
        }

        public string SetSecondarySource(string sourceId, string channelId, string channelName, string type, string pathOrUrl, string label, string subUrl = "")
        {
            if (string.IsNullOrWhiteSpace(sourceId)) return "缺少通道 2 订阅 ID";
            if (type == "local_port") return "VPN 通道 2 暂不支持本地端口串接，请选择具体 VPN 订阅或蓝莓加速";
            return ChangeConfig(() =>
            {
                if (_routerCfg.source_type == "local_port")
                    return "请先在 VPN 通道 1 选择具体 VPN 订阅，再配置 VPN 通道 2";
                if (sourceId.Equals(_routerCfg.active_source_id, StringComparison.OrdinalIgnoreCase))
                    return "VPN 通道 2 不能与通道 1 选择同一个订阅，请选择另一个订阅";

                if (type == "blueberry_dir")
                {
                    if (string.IsNullOrWhiteSpace(pathOrUrl) || !Directory.Exists(pathOrUrl))
                        return "未找到蓝莓加速配置目录";
                    var bp = ExtractBlueberryNodesFromDir(pathOrUrl);
                    if (bp.Nodes.Count == 0) return "蓝莓加速目录中未解析到可用节点";
                }
                else if (type == "local_file" || type == "subscription_url")
                {
                    if (string.IsNullOrWhiteSpace(pathOrUrl) || !File.Exists(pathOrUrl))
                        return "找不到通道 2 订阅文件: " + pathOrUrl;
                    var parsed = ExtractNodesAndHintsFromYaml(File.ReadAllText(pathOrUrl, Encoding.UTF8));
                    if (parsed.Nodes.Count == 0 || parsed.QuotaExhausted)
                        return "所选通道 2 订阅当前不可用或流量已耗尽，请选择其他可用订阅";
                }
                else return "不支持的通道 2 类型: " + type;

                _routerCfg.secondary_source_id = sourceId;
                _routerCfg.secondary_channel = channelId ?? "";
                _routerCfg.secondary_channel_name = channelName ?? "";
                _routerCfg.secondary_source_type = type;
                _routerCfg.secondary_source_path = pathOrUrl ?? "";
                _routerCfg.secondary_source_label = label ?? "";
                _routerCfg.secondary_sub_url = subUrl ?? "";
                Logger.Info("已配置 VPN 通道 2: [" + label + "]");
                return "";
            }, false);
        }

        public string ClearSecondarySource()
        {
            return ChangeConfig(() =>
            {
                _routerCfg.secondary_source_id = "";
                _routerCfg.secondary_channel = "";
                _routerCfg.secondary_channel_name = "";
                _routerCfg.secondary_source_type = "";
                _routerCfg.secondary_source_path = "";
                _routerCfg.secondary_source_label = "";
                _routerCfg.secondary_sub_url = "";
                // Clean any [通道2] node bindings so lines gracefully fall back to Channel 1
                var secKeys = _routerCfg.selected_nodes
                    .Where(kv => kv.Value != null && kv.Value.StartsWith("[通道2] ", StringComparison.Ordinal))
                    .Select(kv => kv.Key).ToList();
                foreach (var k in secKeys) _routerCfg.selected_nodes.Remove(k);
                ClearNodeDelayCache();
                Logger.Info("已清空 VPN 通道 2");
                return "";
            }, false);
        }

        public string PromoteSecondaryToPrimary()
        {
            return ChangeConfig(() =>
            {
                if (string.IsNullOrWhiteSpace(_routerCfg.secondary_source_id) || string.IsNullOrWhiteSpace(_routerCfg.secondary_source_type))
                    return "尚未配置 VPN 通道 2";
                // Verify Channel 2 is healthy before promoting
                if (_routerCfg.secondary_source_type == "blueberry_dir")
                {
                    if (!Directory.Exists(_routerCfg.secondary_source_path) || ExtractBlueberryNodesFromDir(_routerCfg.secondary_source_path).Nodes.Count == 0)
                        return "VPN 通道 2（蓝莓加速）当前不可用，无法升为主力";
                }
                else
                {
                    if (!File.Exists(_routerCfg.secondary_source_path)) return "找不到通道 2 配置文件";
                    var sp = ExtractNodesAndHintsFromYaml(File.ReadAllText(_routerCfg.secondary_source_path, Encoding.UTF8));
                    if (sp.Nodes.Count == 0 || sp.QuotaExhausted) return "VPN 通道 2 当前不可用或流量已耗尽，无法升为主力";
                }

                // Check if old Channel 1 is still healthy (swap if healthy, otherwise clear secondary)
                bool oldHealthy = false;
                if (_routerCfg.source_type == "blueberry_dir" && Directory.Exists(_routerCfg.source_path))
                    oldHealthy = ExtractBlueberryNodesFromDir(_routerCfg.source_path).Nodes.Count > 0;
                else if ((_routerCfg.source_type == "local_file" || _routerCfg.source_type == "subscription_url") && File.Exists(_routerCfg.source_path))
                {
                    var op = ExtractNodesAndHintsFromYaml(File.ReadAllText(_routerCfg.source_path, Encoding.UTF8));
                    oldHealthy = op.Nodes.Count > 0 && !op.QuotaExhausted;
                }

                string oldId = _routerCfg.active_source_id, oldCh = _routerCfg.active_channel, oldChName = _routerCfg.active_channel_name;
                string oldType = _routerCfg.source_type, oldPath = _routerCfg.source_path, oldLabel = _routerCfg.source_label, oldUrl = _routerCfg.subscription_url;

                _routerCfg.active_source_id = _routerCfg.secondary_source_id;
                _routerCfg.active_channel = _routerCfg.secondary_channel;
                _routerCfg.active_channel_name = _routerCfg.secondary_channel_name;
                _routerCfg.source_type = _routerCfg.secondary_source_type;
                _routerCfg.source_path = _routerCfg.secondary_source_path;
                _routerCfg.source_label = _routerCfg.secondary_source_label;
                _routerCfg.subscription_url = _routerCfg.secondary_sub_url;
                _routerCfg.upstream_port = 0;

                if (oldHealthy)
                {
                    _routerCfg.secondary_source_id = oldId;
                    _routerCfg.secondary_channel = oldCh;
                    _routerCfg.secondary_channel_name = oldChName;
                    _routerCfg.secondary_source_type = oldType;
                    _routerCfg.secondary_source_path = oldPath;
                    _routerCfg.secondary_source_label = oldLabel;
                    _routerCfg.secondary_sub_url = oldUrl;
                }
                else
                {
                    _routerCfg.secondary_source_id = "";
                    _routerCfg.secondary_channel = "";
                    _routerCfg.secondary_channel_name = "";
                    _routerCfg.secondary_source_type = "";
                    _routerCfg.secondary_source_path = "";
                    _routerCfg.secondary_source_label = "";
                    _routerCfg.secondary_sub_url = "";
                }

                // Seamlessly remap any "[通道2] <node>" selection -> "<node>" (and "蓝莓 · <node>" if promoted to blueberry_dir),
                // and drop old Channel 1 node names so new primary picks matching locked country cleanly
                bool promotedIsBerry = (_routerCfg.source_type == "blueberry_dir");
                bool dualStillOn = StateStore.LoadSettings().dual_vpn_channels;
                var remapped = new Dictionary<string, string>();
                foreach (var kv in _routerCfg.selected_nodes)
                {
                    if (string.IsNullOrEmpty(kv.Value)) continue;
                    if (kv.Value.StartsWith("[通道2] ", StringComparison.Ordinal))
                        remapped[kv.Key] = kv.Value.Substring("[通道2] ".Length);
                    else if (kv.Value.StartsWith("蓝莓 · ", StringComparison.Ordinal))
                    {
                        if (promotedIsBerry) remapped[kv.Key] = kv.Value.Substring("蓝莓 · ".Length);
                        else if (dualStillOn && kv.Key.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase)) remapped[kv.Key] = kv.Value;
                    }
                }
                _routerCfg.selected_nodes = remapped;
                ClearNodeDelayCache();
                Logger.Info("已将 VPN 通道 2 无缝切为主力通道 1: [" + _routerCfg.source_label + "]");
                return "";
            }, false);
        }

        public string SetDualChannelEnabled(bool enable)
        {
            if (string.IsNullOrEmpty(_routerCfg.source_type)) return "";
            return ChangeConfig(() =>
            {
                if (!enable)
                {
                    bool primaryIsBerry = (_routerCfg.source_type == "blueberry_dir");
                    var secKeys = _routerCfg.selected_nodes
                        .Where(kv => kv.Value != null && (
                            kv.Value.StartsWith("[通道2] ", StringComparison.Ordinal) ||
                            (!primaryIsBerry && kv.Value.StartsWith("蓝莓 · ", StringComparison.Ordinal))))
                        .Select(kv => kv.Key).ToList();
                    foreach (var k in secKeys) _routerCfg.selected_nodes.Remove(k);
                }
                ClearNodeDelayCache();
                Logger.Info("VPN 双通道模式已" + (enable ? "开启" : "关闭"));
                return "";
            }, false);
        }

        public string SetCnGameDirectEnabled(bool enable)
        {
            _guard.SetCnGameDirect(enable);
            if (string.IsNullOrEmpty(_routerCfg.source_type)) return "";
            return ChangeConfig(() =>
            {
                Logger.Info("国服游戏与反作弊直连保护已" + (enable ? "开启" : "关闭"));
                return "";
            }, false);
        }

        /// <summary>
        /// Rescans all local VPN client folders for newly added subscriptions AND reloads active subscription(s)
        /// (plus refreshes remote subscription_url if applicable) so new nodes appear immediately without jumping pinned IPs.
        /// </summary>
        public string RefreshChannelsAndReload(out int channelCount, out int sourceCount, out int nodeCount, out int secondaryNodeCount)
        {
            channelCount = 0; sourceCount = 0; nodeCount = 0; secondaryNodeCount = 0;
            string activeId, activeType, secId, secType;
            lock (_cfgLock)
            {
                activeId = _routerCfg.active_source_id ?? "";
                activeType = _routerCfg.source_type ?? "";
                secId = _routerCfg.secondary_source_id ?? "";
                secType = _routerCfg.secondary_source_type ?? "";
            }
            if (activeType == "subscription_url" && !string.IsNullOrEmpty(activeId))
            {
                try { RefreshSavedSubscription(activeId); } catch { }
            }
            if (StateStore.LoadSettings().dual_vpn_channels && secType == "subscription_url" && !string.IsNullOrEmpty(secId))
            {
                try { RefreshSavedSubscription(secId); } catch { }
            }

            var channels = DiscoverChannels(false);
            channelCount = channels.Count;
            sourceCount = channels.Sum(c => c.sources != null ? c.sources.Count : 0);

            string err = "";
            if (!string.IsNullOrEmpty(activeType))
            {
                err = ChangeConfig(() => "", false);
            }
            var snap = GetProbeSnapshot();
            nodeCount = snap.all_nodes != null ? snap.all_nodes.Count : 0;
            secondaryNodeCount = snap.secondary_node_count;
            Logger.Info("已刷新本机 VPN 通道与节点：发现 " + channelCount + " 个通道 / " + sourceCount + " 个订阅，当前加载 " + nodeCount + " 个可用节点");
            return err;
        }

        public List<DirectWebsiteRule> GetDirectWebsitesCopy()
        {
            lock (_cfgLock)
            {
                return Copy(_routerCfg.direct_websites ?? new List<DirectWebsiteRule>());
            }
        }

        public string AddDirectWebsite(string rawInput, string note, out DirectWebsiteRule added)
        {
            added = null;
            bool isCidr;
            string norm;
            if (!NormalizeDirectWebsite(rawInput, out isCidr, out norm))
                return "请输入有效的网站域名、网址或 IPv4/CIDR（如 example.com 或 https://pan.baidu.com）";

            string cleanNote = (note ?? "").Trim();
            if (cleanNote.Length > 80) cleanNote = cleanNote.Substring(0, 80);
            DirectWebsiteRule created = null;
            string err = ChangeConfig(() =>
            {
                if (_routerCfg.direct_websites == null) _routerCfg.direct_websites = new List<DirectWebsiteRule>();
                var existing = _routerCfg.direct_websites.FirstOrDefault(x => x != null && x.domain.Equals(norm, StringComparison.OrdinalIgnoreCase));
                if (existing != null)
                {
                    if (!string.IsNullOrEmpty(cleanNote)) existing.note = cleanNote;
                    created = existing;
                }
                else
                {
                    created = new DirectWebsiteRule { domain = norm, note = cleanNote };
                    _routerCfg.direct_websites.Insert(0, created);
                }
                Logger.Info("已加入网站直连白名单: " + norm + " -> DIRECT");
                return "";
            }, false);
            if (err == "")
            {
                added = created;
                CloseConnectionsByDomain(norm);
            }
            return err;
        }

        public string RemoveDirectWebsite(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return "缺少白名单域名";
            string target = domain.Trim();
            string removedDomain = target;
            string err = ChangeConfig(() =>
            {
                if (_routerCfg.direct_websites == null) return "白名单为空";
                var existing = _routerCfg.direct_websites.FirstOrDefault(x => x != null && x.domain.Equals(target, StringComparison.OrdinalIgnoreCase));
                if (existing == null) return "未找到该白名单网站: " + target;
                removedDomain = existing.domain;
                _routerCfg.direct_websites.Remove(existing);
                Logger.Info("已从网站直连白名单移除: " + removedDomain);
                return "";
            }, false);
            if (err == "") CloseConnectionsByDomain(removedDomain);
            return err;
        }

        public string ClearDirectWebsites()
        {
            var oldDomains = GetDirectWebsitesCopy().Select(x => x.domain).ToList();
            string err = ChangeConfig(() =>
            {
                _routerCfg.direct_websites = new List<DirectWebsiteRule>();
                Logger.Info("已清空网站直连白名单");
                return "";
            }, false);
            if (err == "")
            {
                foreach (var d in oldDomains) CloseConnectionsByDomain(d);
            }
            return err;
        }

        public int CloseConnectionsByGroupExact(string groupId)
        {
            if (string.IsNullOrWhiteSpace(groupId)) return 0;
            try
            {
                string raw = MihomoApi("/connections", "GET", null, 3000);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null || !obj.ContainsKey("connections") || !(obj["connections"] is object[])) return 0;
                int closed = 0;
                foreach (object item in (object[])obj["connections"])
                {
                    var c = item as Dictionary<string, object>;
                    if (c == null) continue;
                    string id = c.ContainsKey("id") ? Convert.ToString(c["id"]) : "";
                    bool hit = false;
                    if (c.ContainsKey("chains") && c["chains"] is object[])
                    {
                        foreach (object ch in (object[])c["chains"])
                        {
                            if (Convert.ToString(ch).Equals(groupId, StringComparison.OrdinalIgnoreCase))
                            {
                                hit = true;
                                break;
                            }
                        }
                    }
                    if (hit && !string.IsNullOrEmpty(id))
                    {
                        try { MihomoApi("/connections/" + id, "DELETE", null, 1500); closed++; }
                        catch { }
                    }
                }
                return closed;
            }
            catch { return 0; }
        }

        public int CloseConnectionsByDomain(string domainOrCidr)
        {
            if (string.IsNullOrWhiteSpace(domainOrCidr)) return 0;
            try
            {
                string raw = MihomoApi("/connections", "GET", null, 3000);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null || !obj.ContainsKey("connections") || !(obj["connections"] is object[])) return 0;
                string needle = domainOrCidr.Trim().ToLowerInvariant();
                string ipOnly = needle.Contains("/") ? needle.Split('/')[0] : "";
                int closed = 0;
                foreach (object item in (object[])obj["connections"])
                {
                    var c = item as Dictionary<string, object>;
                    if (c == null) continue;
                    string id = c.ContainsKey("id") ? Convert.ToString(c["id"]) : "";
                    var meta = c.ContainsKey("metadata") ? c["metadata"] as Dictionary<string, object> : null;
                    if (meta == null || string.IsNullOrEmpty(id)) continue;
                    string host = meta.ContainsKey("host") ? Convert.ToString(meta["host"]).Trim().ToLowerInvariant() : "";
                    string destIp = meta.ContainsKey("destinationIP") ? Convert.ToString(meta["destinationIP"]).Trim().ToLowerInvariant() : "";
                    bool hit = false;
                    if (!string.IsNullOrEmpty(ipOnly))
                    {
                        if (destIp == ipOnly || host == ipOnly) hit = true;
                    }
                    else if (!string.IsNullOrEmpty(host))
                    {
                        if (host == needle || host.EndsWith("." + needle, StringComparison.Ordinal)) hit = true;
                    }
                    if (hit)
                    {
                        try { MihomoApi("/connections/" + id, "DELETE", null, 1500); closed++; }
                        catch { }
                    }
                }
                return closed;
            }
            catch { return 0; }
        }

        public int CloseConnectionsByKey(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return 0;
            try
            {
                string groupId = key;
                if (key.Equals("gpt", StringComparison.OrdinalIgnoreCase)) groupId = "GPT-Direct";
                else if (key.Equals("gemini", StringComparison.OrdinalIgnoreCase)) groupId = "Gemini-Direct";
                else if (key.Equals("browser", StringComparison.OrdinalIgnoreCase)) groupId = "Browser-JP-Direct";

                // Match only the actual chain, never guess from process/domain.
                string raw = MihomoApi("/connections", "GET", null, 3000);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null || !obj.ContainsKey("connections") || !(obj["connections"] is object[])) return 0;

                int closed = 0;
                foreach (object item in (object[])obj["connections"])
                {
                    var c = item as Dictionary<string, object>;
                    if (c == null) continue;
                    string id = c.ContainsKey("id") ? Convert.ToString(c["id"]) : "";

                    bool hit = false;
                    if (c.ContainsKey("chains") && c["chains"] is object[])
                    {
                        foreach (object ch in (object[])c["chains"])
                        {
                            string chStr = Convert.ToString(ch);
                            if (chStr.Equals(groupId, StringComparison.OrdinalIgnoreCase) ||
                                (groupId.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase) && chStr.Equals("General-Proxy", StringComparison.OrdinalIgnoreCase)))
                            {
                                hit = true;
                                break;
                            }
                        }
                    }

                    if (hit && !string.IsNullOrEmpty(id))
                    {
                        try { MihomoApi("/connections/" + id, "DELETE", null, 1500); closed++; }
                        catch { }
                    }
                }
                if (closed > 0) Logger.Info("已清理 " + closed + " 条卡顿旧连接 (" + groupId + ", 固定IP未变更)");
                return closed;
            }
            catch { return 0; }
        }

        public List<Dictionary<string, string>> GetRecentConnections()
        {
            var outList = new List<Dictionary<string, string>>();
            if (!ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort, 120)) return outList;
            try
            {
                string raw = MihomoApi("/connections", "GET", null, 2000);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                SampleTraffic(obj);
                if (obj == null || !obj.ContainsKey("connections") || !(obj["connections"] is object[])) return outList;

                var arr = (object[])obj["connections"];
                int start = Math.Max(0, arr.Length - 40);
                for (int i = arr.Length - 1; i >= start; i--)
                {
                    var c = arr[i] as Dictionary<string, object>;
                    if (c == null) continue;
                    var meta = c.ContainsKey("metadata") ? c["metadata"] as Dictionary<string, object> : null;
                    string host = meta != null && meta.ContainsKey("host") ? Convert.ToString(meta["host"]) : "";
                    if (string.IsNullOrEmpty(host) && meta != null && meta.ContainsKey("destinationIP"))
                        host = Convert.ToString(meta["destinationIP"]);
                    string port = meta != null && meta.ContainsKey("destinationPort") ? Convert.ToString(meta["destinationPort"]) : "";
                    string proc = meta != null && meta.ContainsKey("process") ? Convert.ToString(meta["process"]) : "-";

                    string chain = "-";
                    if (c.ContainsKey("chains") && c["chains"] is object[])
                    {
                        var ch = ((object[])c["chains"]).Select(x => Convert.ToString(x)).Reverse().ToArray();
                        chain = string.Join(" → ", ch);
                    }
                    outList.Add(new Dictionary<string, string>
                    {
                        { "proc", string.IsNullOrEmpty(proc) ? "-" : proc },
                        { "host", string.IsNullOrEmpty(port) ? host : (host + ":" + port) },
                        { "chain", chain }
                    });
                }
            }
            catch { }
            return outList;
        }

        private void ReadGroupInfo(string group, out string now, out List<string> opts, bool requireSelector = false)
        {
            now = "未连接";
            opts = new List<string>();
            try
            {
                string raw = MihomoApi("/proxies/" + Uri.EscapeDataString(group), "GET", null, 2500);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null || (requireSelector && ReadText(obj, "type") != "Selector")) return;
                if (obj.ContainsKey("now")) now = Convert.ToString(obj["now"]);
                if (obj.ContainsKey("all") && obj["all"] is object[])
                {
                    foreach (object o in (object[])obj["all"])
                        opts.Add(Convert.ToString(o));
                }
            }
            catch { }
        }

        private void ClearNodeDelayCache()
        {
            lock (_probeLock)
            {
                _nodeDelayCache.Clear();
                _autoOptionScanAt.Clear();
            }
        }

        private void ApplyCachedDelaysToLineLocked(RouteLineStatusDto dto)
        {
            if (dto == null || dto.options_meta == null) return;
            DateTime cutoff = DateTime.UtcNow.AddSeconds(-180);
            int probed = 0;
            int alive = 0;
            string bestNode = "";
            int? bestMs = null;

            foreach (var m in dto.options_meta)
            {
                if (m == null || string.IsNullOrEmpty(m.name) || m.name == "REJECT") continue;
                Tuple<bool, int?, DateTime> entry;
                if (_nodeDelayCache.TryGetValue(m.name, out entry) && entry.Item3 >= cutoff)
                {
                    m.probe_ok = entry.Item1;
                    m.probe_ms = entry.Item2;
                    probed++;
                    if (entry.Item1 && entry.Item2.HasValue)
                    {
                        alive++;
                        if (!m.name.Equals(dto.node, StringComparison.Ordinal))
                        {
                            if (!bestMs.HasValue || entry.Item2.Value < bestMs.Value)
                            {
                                bestMs = entry.Item2.Value;
                                bestNode = m.name;
                            }
                        }
                    }
                }
                else
                {
                    m.probe_ok = null;
                    m.probe_ms = null;
                }
            }

            dto.alive_options_count = probed > 0 ? alive : -1;
            dto.suggested_node = bestNode;
            dto.suggested_ms = bestMs;
        }

        private Tuple<bool, int?> ProbeNodeDelay(string nodeName, string testUrl, int timeoutMs = 5000)
        {
            if (nodeName == "REJECT" || string.IsNullOrEmpty(nodeName) || nodeName == "未连接" || nodeName == "未配置")
                return Tuple.Create(false, (int?)null);
            Tuple<bool, int?> result = Tuple.Create(false, (int?)null);
            try
            {
                string q = "url=" + Uri.EscapeDataString(testUrl) + "&timeout=" + timeoutMs;
                string raw = MihomoApi("/proxies/" + Uri.EscapeDataString(nodeName) + "/delay?" + q, "GET", null, timeoutMs + 1500);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj != null && obj.ContainsKey("delay"))
                {
                    int d = Convert.ToInt32(obj["delay"]);
                    if (d > 0) result = Tuple.Create(true, (int?)d);
                }
            }
            catch { }
            lock (_probeLock)
            {
                _nodeDelayCache[nodeName] = Tuple.Create(result.Item1, result.Item2, DateTime.UtcNow);
            }
            return result;
        }

        /// <summary>
        /// Strictly read-only parallel speed probe for all same-country candidate nodes of a line (or all lines).
        /// NEVER changes any selected node or IP! Works even when system proxy is paused so users can verify nodes before enabling proxy.
        /// </summary>
        public Dictionary<string, object> ProbeSameCountryOptions(string groupId = "")
        {
            var empty = new Dictionary<string, object>
            {
                { "ok", false },
                { "error", "代理内核未运行" },
                { "probed", 0 },
                { "alive", 0 },
                { "results", new Dictionary<string, object>() }
            };
            if (!ProxyGuard.OwnsCore() || !ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort, 250)) return empty;

            List<RouteLineRule> linesCopy;
            Dictionary<string, List<string>> poolsCopy;
            int revision;
            lock (_cfgLock)
            {
                revision = _revision;
                linesCopy = Copy(_routerCfg.route_lines);
                poolsCopy = _groupPools.ToDictionary(kv => kv.Key, kv => new List<string>(kv.Value), StringComparer.OrdinalIgnoreCase);
            }

            var targetLines = string.IsNullOrWhiteSpace(groupId)
                ? linesCopy.Where(l => !l.bypass_direct).ToList()
                : linesCopy.Where(l => l.id.Equals(groupId.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();

            var toProbe = new List<Tuple<string, string>>(); // (nodeName, probeUrl)
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var line in targetLines)
            {
                List<string> opts;
                if (!poolsCopy.TryGetValue(line.id, out opts) || opts == null) continue;
                string url = string.IsNullOrWhiteSpace(line.probe_url) ? "https://www.gstatic.com/generate_204" : line.probe_url;
                foreach (var opt in opts)
                {
                    if (string.IsNullOrWhiteSpace(opt) || opt == "REJECT" || opt == "DIRECT") continue;
                    if (seen.Add(opt))
                    {
                        toProbe.Add(Tuple.Create(opt, url));
                        if (toProbe.Count >= 48) break;
                    }
                }
                if (toProbe.Count >= 48) break;
            }

            var results = new Dictionary<string, object>(StringComparer.Ordinal);
            int aliveTotal = 0;
            if (toProbe.Count > 0)
            {
                var resLock = new object();
                using (var sem = new Semaphore(6, 6))
                using (var done = new CountdownEvent(toProbe.Count))
                {
                    foreach (var item in toProbe)
                    {
                        var captured = item;
                        ThreadPool.QueueUserWorkItem(_ =>
                        {
                            sem.WaitOne();
                            try
                            {
                                var r = ProbeNodeDelay(captured.Item1, captured.Item2, 3500);
                                lock (resLock)
                                {
                                    if (r.Item1) aliveTotal++;
                                    results[captured.Item1] = new Dictionary<string, object>
                                    {
                                        { "ok", r.Item1 },
                                        { "ms", r.Item2 }
                                    };
                                }
                            }
                            catch { }
                            finally
                            {
                                try { sem.Release(); } catch { }
                                done.Signal();
                            }
                        });
                    }
                    done.Wait(TimeSpan.FromSeconds(18));
                }
            }

            lock (_cfgLock)
            lock (_probeLock)
            {
                if (_revision == revision && _probe.route_lines != null)
                {
                    DateTime nowUtc = DateTime.UtcNow;
                    foreach (var line in targetLines) _autoOptionScanAt[line.id] = nowUtc;
                    int okLines = 0;
                    foreach (var dto in _probe.route_lines)
                    {
                        ApplyCachedDelaysToLineLocked(dto);
                        Tuple<bool, int?, DateTime> cur;
                        if (!dto.bypass_direct && _nodeDelayCache.TryGetValue(dto.node ?? "", out cur))
                        {
                            dto.ok = cur.Item1;
                            dto.ms = cur.Item2;
                        }
                        if (!dto.bypass_direct && dto.ok == true && dto.node != "REJECT") okLines++;
                    }
                    _probe.all_lines_down = (_probe.route_lines.Any(l => !l.bypass_direct && l.node != "REJECT") && okLines == 0);
                    _probe.last_probe = DateTime.Now.ToString("HH:mm:ss");
                }
            }

            return new Dictionary<string, object>
            {
                { "ok", true },
                { "probed", toProbe.Count },
                { "alive", aliveTotal },
                { "results", results }
            };
        }

        /// <summary>
        /// Strictly read-only connectivity probe. NEVER changes any selected node or IP!
        /// Surfaces clear airport-down diagnostic if ALL lines time out, and performs read-only same-country discovery when a pinned node times out.
        /// </summary>
        public void RunReadOnlyProbe(bool allowWhenPaused = false)
        {
            if (!_guard.Ready || (!allowWhenPaused && _guard.Paused) || !ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 200)) return;

            int revision;
            List<RouteLineRule> linesCopy;
            List<AppRouteRule> rulesCopy;
            Dictionary<string, string> selectedCopy;
            Dictionary<string, List<string>> poolsCopy;
            lock (_cfgLock)
            {
                StateStore.EnsureBuiltinRouteLines(_routerCfg);
                revision = _revision;
                linesCopy = Copy(_routerCfg.route_lines);
                rulesCopy = Copy(_routerCfg.app_rules);
                selectedCopy = new Dictionary<string, string>(_routerCfg.selected_nodes, StringComparer.OrdinalIgnoreCase);
                poolsCopy = _groupPools.ToDictionary(kv => kv.Key, kv => new List<string>(kv.Value), StringComparer.OrdinalIgnoreCase);
            }

            var lineDtos = new List<RouteLineStatusDto>();
            var probedCache = new Dictionary<string, Tuple<bool, int?>>(StringComparer.Ordinal);
            var timedOutGroupsToScan = new List<string>();
            int okCount = 0;

            foreach (var line in linesCopy)
            {
                string now;
                List<string> opts;
                Tuple<bool, int?> res;
                if (line.bypass_direct)
                {
                    if (!poolsCopy.TryGetValue(line.id, out opts)) opts = new List<string>();
                    string remembered;
                    if (!selectedCopy.TryGetValue(line.id, out remembered) || string.IsNullOrEmpty(remembered))
                        remembered = opts.Count > 0 ? opts[0] : "未配置";
                    now = remembered;
                    res = Tuple.Create(true, (int?)null);
                }
                else
                {
                    ReadGroupInfo(line.id, out now, out opts);

                    string probeUrl = string.IsNullOrWhiteSpace(line.probe_url) ? "https://www.gstatic.com/generate_204" : line.probe_url;
                    string cacheKey = now + "|" + probeUrl;
                    if (!probedCache.TryGetValue(cacheKey, out res))
                    {
                        res = ProbeNodeDelay(now, probeUrl);
                        probedCache[cacheKey] = res;
                    }
                    if (res.Item1) okCount++;
                    else if (now != "REJECT" && opts.Count > 1) timedOutGroupsToScan.Add(line.id);
                }

                ParsedNode nowMeta;
                bool hasNowMeta = _nodeMap.TryGetValue(now, out nowMeta);
                var optMetas = opts.Select(o =>
                {
                    ParsedNode m;
                    if (_nodeMap.TryGetValue(o, out m))
                        return new NodeMetaDto { name = m.Name, country = m.CountryCode, country_name = m.CountryName, tier = m.Tier, ai_risk = m.AiRisk };
                    var sp = CountryCatalog.Detect(o);
                    return new NodeMetaDto { name = o, country = sp.Code, country_name = sp.Name, tier = DetectTier(o), ai_risk = sp.AiRisk };
                }).ToList();

                bool isFallback = false;
                _groupFallbackMap.TryGetValue(line.id, out isFallback);

                var bound = rulesCopy
                    .Where(r => r.target.Equals(line.id, StringComparison.OrdinalIgnoreCase))
                    .Select(r => r.process)
                    .ToList();

                lineDtos.Add(new RouteLineStatusDto
                {
                    id = line.id,
                    name = line.name,
                    description = line.description,
                    country = line.country,
                    country_name = CountryCatalog.GetName(line.country),
                    ai_risk = CountryCatalog.IsAiRisk(line.country),
                    country_fallback = isFallback,
                    icon = line.icon,
                    builtin = line.builtin,
                    bypass_direct = line.bypass_direct,
                    node = now,
                    node_tier = hasNowMeta ? nowMeta.Tier : DetectTier(now),
                    node_country = hasNowMeta ? nowMeta.CountryCode : CountryCatalog.Detect(now).Code,
                    options = opts,
                    options_meta = optMetas,
                    same_country_count = opts.Count,
                    ok = res.Item1,
                    ms = res.Item2,
                    bound_apps = bound
                });
            }

            bool needAsyncOptionScan = false;
            lock (_cfgLock)
            lock (_probeLock)
            {
                if (_revision != revision) return;
                DateTime nowUtc = DateTime.UtcNow;
                foreach (var dto in lineDtos) ApplyCachedDelaysToLineLocked(dto);
                foreach (var gid in timedOutGroupsToScan)
                {
                    DateTime lastAt;
                    if (!_autoOptionScanAt.TryGetValue(gid, out lastAt) || (nowUtc - lastAt).TotalSeconds >= 60)
                    {
                        needAsyncOptionScan = true;
                        _autoOptionScanAt[gid] = nowUtc;
                    }
                }
                _probe.route_lines = lineDtos;
                _probe.all_lines_down = (lineDtos.Any(l => !l.bypass_direct && l.node != "REJECT") && okCount == 0);
                _probe.last_probe = DateTime.Now.ToString("HH:mm:ss");

                var g = lineDtos.FirstOrDefault(x => x.id.Equals("GPT-Direct", StringComparison.OrdinalIgnoreCase));
                if (g != null) { _probe.gpt_node = g.node; _probe.gpt_options = g.options; _probe.gpt_ok = g.ok; _probe.gpt_ms = g.ms; }

                var m = lineDtos.FirstOrDefault(x => x.id.Equals("Gemini-Direct", StringComparison.OrdinalIgnoreCase));
                if (m != null) { _probe.gemini_node = m.node; _probe.gemini_options = m.options; _probe.gemini_ok = m.ok; _probe.gemini_ms = m.ms; }

                var b = lineDtos.FirstOrDefault(x => x.id.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase));
                if (b != null) { _probe.browser_node = b.node; _probe.browser_options = b.options; _probe.browser_ok = b.ok; _probe.browser_ms = b.ms; }
            }

            if (needAsyncOptionScan && Interlocked.CompareExchange(ref _optionsProbeBusy, 1, 0) == 0)
            {
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { ProbeSameCountryOptions(""); }
                    catch { }
                    finally { Interlocked.Exchange(ref _optionsProbeBusy, 0); }
                });
            }
        }

        public string SetProxyEnabled(bool enable)
        {
            ResetLineMaintenance();
            lock (_cfgLock)
            {
                if (!enable)
                {
                    string issue = SetTunMode("off");
                    if (issue.Length != 0) return issue;
                    _guard.SetPaused(true);
                    return ProxyGuard.IsSystemProxyLocked() ? "尚未释放系统代理，请检查 Windows 代理设置" : "";
                }
                _guard.SetPaused(false);
                if (!ProxyGuard.OwnsCore() || !_guard.Ready)
                {
                    if (string.IsNullOrEmpty(_routerCfg.source_type))
                    {
                        _guard.SetPaused(true);
                        return "尚未选择可用 VPN 通道与订阅，请先在第 01 步选择订阅";
                    }
                    string err = ChangeConfig(() => "", false);
                    if (!string.IsNullOrEmpty(err))
                    {
                        _guard.SetPaused(true);
                        return err;
                    }
                }
                else
                {
                    _guard.EnforceSystemProxy(true, "");
                    ThreadPool.QueueUserWorkItem(_ => { try { RunReadOnlyProbe(); } catch { } });
                }
                return ProxyGuard.IsSystemProxyLocked() ? "" : "内核已连接，Windows 代理尚未同步，请检查系统设置";
            }
        }

        private static string SuggestLineForProcess(string proc)
        {
            string p = (proc ?? "").Trim().ToLowerInvariant();
            if (p.Contains("chatgpt") || p.Contains("codex") || p.Contains("claude")) return "GPT-Direct";
            if (p.Contains("gemini") || p.Contains("antigravity")) return "Gemini-Direct";
            if (Browser(proc)) return "Browser-JP-Direct";
            return "Browser-JP-Direct";
        }

        public string RepairBlockedAppRules()
        {
            return ChangeConfig(() =>
            {
                var validTargets = new HashSet<string>(new[] { "General-Proxy", "DIRECT", "REJECT" });
                foreach (var line in _routerCfg.route_lines) validTargets.Add(line.id);
                foreach (var k in _nodeMap.Keys) validTargets.Add(k);
                var exits = new HashSet<string>(DiscoverChannels().SelectMany(c => c.sources).SelectMany(s => s.exits).Select(x => x.id));
                validTargets.UnionWith(exits);

                foreach (var rule in _routerCfg.app_rules)
                {
                    if (string.IsNullOrWhiteSpace(rule.process)) continue;
                    bool invalid = string.IsNullOrWhiteSpace(rule.target) || !validTargets.Contains(rule.target) ||
                        rule.target.StartsWith("Exit-", StringComparison.Ordinal);
                    if (invalid)
                        rule.target = SuggestLineForProcess(rule.process);
                }
                Logger.Info("已一键修复失效的应用分流规则，改绑至国家锁定出口线路");
                return "";
            }, false);
        }

        public string UpdateAppRules(List<AppRouteRule> rules)
        {
            return ChangeConfig(() => {
                if (rules.Any(r=>(r.target == Berry || (r.target == BrowserGroup && _routerCfg.route_lines.Any(l=>l.id==BrowserGroup && l.exit_id==Berry))) && !Browser(r.process))) return "蓝莓加速仅允许浏览器进程";
                var updated = rules.Where(r=>r.target.StartsWith("Exit-",StringComparison.Ordinal) &&
                    !_routerCfg.app_rules.Any(old=>old.process == r.process && old.target == r.target)).ToList();
                if (updated.Any())
                {
                    var exits=DiscoverChannels().SelectMany(c=>c.sources).SelectMany(x=>x.exits).Select(x=>x.id).ToList();
                    if (updated.Any(r=>!exits.Contains(r.target))) return "所选通道不可用，未更改规则";
                }
                _routerCfg.app_rules = rules;
                return "";
            }, false);
        }

        private void WatchdogLoop()
        {
            while (_running)
            {
                try
                {
                    try { MonitorTun(); } catch { }
                    if (!_guard.Ready && !_guard.Paused && !_repairPending)
                    {
                        lock (_cfgLock)
                        {
                            if (_running && !_guard.Ready && _routerCfg.source_type == "local_port" &&
                                _probe.source_warning.StartsWith("上游端口") && ProxyGuard.IsPortOpen(_routerCfg.upstream_port))
                                ChangeConfig(() => "", true);
                        }
                    }
                    if (_guard.Ready && !_guard.Paused && _running)
                    {
                        lock (_cfgLock)
                            if (_running && NeedsBerry() && (_berry==null || _berry.HasExited)) StartBerry();
                    }
                    WatchRecovery();
                }
                catch (Exception ex) { _guardProblem = "守护检查未完成：" + ex.GetType().Name; }
                Thread.Sleep(2000);
            }
        }

        private void ProbeLoop()
        {
            Thread.Sleep(500);
            while (_running)
            {
                try { RunReadOnlyProbe(); }
                catch { }
                for (int i = 0; i < 30 && _running; i++) Thread.Sleep(1000);
            }
        }
    }
}
