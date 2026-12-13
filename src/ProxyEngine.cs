using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace AppExitRouter
{
    public class DiscoveredSource
    {
        public string id = "";
        public string client = "";
        public string label = "";
        public string type = "";   // local_file | local_port
        public string path = "";
        public int port = 0;
        public int node_count = 0;
        public bool running = false;
        public int priority = 100;
    }

    public class ParsedNode
    {
        public string Name;
        public string RawYamlBlock; // Already indented under proxies: with 2 spaces
        public string CountryCode = "OTHER";
        public string CountryName = "其他地区";
        public string Tier = "std"; // core | edge | std
        public bool AiRisk = false;
    }

    public class NodeMetaDto
    {
        public string name = "";
        public string country = "OTHER";
        public string country_name = "其他地区";
        public string tier = "std";
        public bool ai_risk = false;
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
        public string node = "未配置";
        public string node_tier = "std";
        public string node_country = "";
        public List<string> options = new List<string>();
        public List<NodeMetaDto> options_meta = new List<NodeMetaDto>();
        public int same_country_count = 0;
        public int? ms = null;
        public bool? ok = null;
        public List<string> bound_apps = new List<string>();
    }

    public class ProbeSnapshot
    {
        // Legacy fields preserved for backward compatibility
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

        // Dynamic v1.1+ structures
        public List<RouteLineStatusDto> route_lines = new List<RouteLineStatusDto>();
        public List<CountryGroupDto> countries = new List<CountryGroupDto>();
        public List<NodeMetaDto> all_nodes_meta = new List<NodeMetaDto>();
        public List<string> all_nodes = new List<string>();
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

    /// <summary>
    /// Discovers local VPN clients/profiles, generates strictly country-locked fixed-IP (pure select) Mihomo config,
    /// manages/hot-reloads Mihomo without disrupting active connections, and performs strictly read-only probes.
    /// </summary>
    public class ProxyEngine
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        private readonly object _procLock = new object();
        private readonly object _probeLock = new object();
        private readonly object _cfgLock = new object();
        private Process _mihomoProc;
        private readonly ProxyGuard _guard;
        private RouterConfig _routerCfg;
        private ProbeSnapshot _probe = new ProbeSnapshot();
        private Dictionary<string, ParsedNode> _nodeMap = new Dictionary<string, ParsedNode>(StringComparer.Ordinal);
        private Dictionary<string, bool> _groupFallbackMap = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private volatile bool _running = false;
        private Thread _watchdogThread;
        private Thread _probeThread;
        private int _mihomoRestarts = 0;

        public RouterConfig RouterCfg { get { return _routerCfg; } }
        public int MihomoRestarts { get { return _mihomoRestarts; } }

        public ProxyEngine(ProxyGuard guard)
        {
            _guard = guard;
            _routerCfg = StateStore.LoadRouterConfig();
        }

        public ProbeSnapshot GetProbeSnapshot()
        {
            lock (_probeLock)
            {
                return _probe;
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

        public static List<DiscoveredSource> DiscoverSources()
        {
            var list = new List<DiscoveredSource>();
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            var clientSpecs = new[]
            {
                new { Client = "阡陌星云", Dir = Path.Combine(appData, @"com.qianmo\qianmo\profiles"), Procs = new[] { "Qianmo", "QianmoCore" }, Prio = 10 },
                new { Client = "Clash Verge Rev", Dir = Path.Combine(appData, @"io.github.clash-verge-rev.clash-verge-rev\profiles"), Procs = new[] { "clash-verge", "verge-mihomo" }, Prio = 20 },
                new { Client = "FlClash", Dir = Path.Combine(appData, @"com.follow.clash\profiles"), Procs = new[] { "FlClash", "FlClashCore" }, Prio = 30 },
                new { Client = "Mihomo Party", Dir = Path.Combine(appData, @"mihomo-party\profiles"), Procs = new[] { "mihomo-party", "mihomo" }, Prio = 40 },
                new { Client = "Clash for Windows", Dir = Path.Combine(appData, @"clash_win\profiles"), Procs = new[] { "Clash for Windows", "clash-win64" }, Prio = 50 }
            };

            foreach (var spec in clientSpecs)
            {
                if (!Directory.Exists(spec.Dir)) continue;
                bool isRunning = IsProcessRunning(spec.Procs);
                string[] files;
                try { files = Directory.GetFiles(spec.Dir, "*.yaml"); }
                catch { continue; }

                foreach (var f in files)
                {
                    string fn = Path.GetFileName(f);
                    if (fn.Equals("Merge.yaml", StringComparison.OrdinalIgnoreCase) ||
                        fn.Equals("list.yml", StringComparison.OrdinalIgnoreCase) ||
                        fn.StartsWith("backup", StringComparison.OrdinalIgnoreCase))
                        continue;

                    try
                    {
                        var fi = new FileInfo(f);
                        if (fi.Length < 400) continue;
                        string text = File.ReadAllText(f, Encoding.UTF8);
                        if (!text.Contains("proxies:")) continue;
                        var nodes = ExtractNodesFromYaml(text);
                        if (nodes.Count == 0) continue;

                        int prio = spec.Prio + (isRunning ? -15 : 0) - Math.Min(10, nodes.Count / 10);
                        list.Add(new DiscoveredSource
                        {
                            id = "file:" + f,
                            client = spec.Client,
                            label = spec.Client + (isRunning ? " (运行中)" : "") + " - " + fn + " (" + nodes.Count + " 节点)",
                            type = "local_file",
                            path = f,
                            node_count = nodes.Count,
                            running = isRunning,
                            priority = prio
                        });
                    }
                    catch { }
                }
            }

            int[] commonPorts = new[] { 7890, 7897, 10808, 10809, 7896 };
            foreach (int p in commonPorts)
            {
                if (p == AppMeta.ProxyPort) continue;
                if (ProxyGuard.IsPortOpen(p, 150))
                {
                    list.Add(new DiscoveredSource
                    {
                        id = "port:" + p,
                        client = "本地运行中 VPN",
                        label = "本地代理端口 127.0.0.1:" + p + " (直接接管)",
                        type = "local_port",
                        port = p,
                        node_count = 1,
                        running = true,
                        priority = 200
                    });
                }
            }

            list.Sort((a, b) => a.priority.CompareTo(b.priority));
            return list;
        }

        private static readonly Regex JunkNodeRe = new Regex(
            @"剩余|到期|官网|套餐|流量|重置|过期|通知|群组|WiFi|免认证|订阅|更新|Traffic|Expire",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex CoreRe = new Regex(@"3X|核心|专线|IPLC|IEPL|原生|家宽|精品|高级", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex EdgeRe = new Regex(@"1X|边缘|免费|公益|倍率0\.", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static string DetectTier(string name)
        {
            if (string.IsNullOrEmpty(name)) return "std";
            if (CoreRe.IsMatch(name) && !EdgeRe.IsMatch(name)) return "core";
            if (EdgeRe.IsMatch(name)) return "edge";
            return "std";
        }

        public static List<ParsedNode> ExtractNodesFromYaml(string yamlText)
        {
            var result = new List<ParsedNode>();
            var seenNames = new HashSet<string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(yamlText)) return result;

            var lines = yamlText.Replace("\r\n", "\n").Split('\n');
            int startIdx = -1;
            for (int i = 0; i < lines.Length; i++)
            {
                if (Regex.IsMatch(lines[i], @"^\s*proxies\s*:\s*$"))
                {
                    startIdx = i + 1;
                    break;
                }
            }
            if (startIdx < 0) return result;

            var blockLines = new List<string>();
            Action flushBlock = () =>
            {
                if (blockLines.Count == 0) return;
                string joined = string.Join("\n", blockLines.ToArray());
                var mName = Regex.Match(joined, @"name\s*:\s*['""]?([^,'""\n\}]+)['""]?");
                if (mName.Success)
                {
                    string name = mName.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(name) && !JunkNodeRe.IsMatch(name) && !seenNames.Contains(name))
                    {
                        seenNames.Add(name);
                        int baseIndent = 0;
                        foreach (char ch in blockLines[0]) { if (ch == ' ') baseIndent++; else break; }
                        var sb = new StringBuilder();
                        foreach (var bl in blockLines)
                        {
                            string stripped = bl.Length >= baseIndent ? bl.Substring(baseIndent) : bl.TrimStart();
                            sb.Append("  ").Append(stripped).Append("\n");
                        }
                        var spec = CountryCatalog.Detect(name);
                        result.Add(new ParsedNode
                        {
                            Name = name,
                            RawYamlBlock = sb.ToString().TrimEnd('\n'),
                            CountryCode = spec.Code,
                            CountryName = spec.Name,
                            AiRisk = spec.AiRisk,
                            Tier = DetectTier(name)
                        });
                    }
                }
                blockLines.Clear();
            };

            for (int i = startIdx; i < lines.Length; i++)
            {
                string line = lines[i];
                if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith("#")) continue;
                if (!line.StartsWith(" ") && !line.StartsWith("\t") && !line.StartsWith("-") && line.Contains(":"))
                    break;

                string trimmed = line.TrimStart();
                if (trimmed.StartsWith("- "))
                {
                    flushBlock();
                    blockLines.Add(line);
                }
                else if (blockLines.Count > 0)
                {
                    blockLines.Add(line);
                }
            }
            flushBlock();
            return result;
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
            return "\"" + (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        /// <summary>
        /// If Mihomo is already running (e.g. seamless upgrade without dropping Antigravity's network),
        /// read live selected nodes before migrating route_lines so active fixed IPs & countries are 100% preserved.
        /// </summary>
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
                if (!string.IsNullOrEmpty(now) && now != "未连接" && now != "未配置")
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
                // Infer locked country from existing selected_nodes so upgrading never forces a country change!
                foreach (var rl in _routerCfg.route_lines)
                {
                    string saved;
                    if (_routerCfg.selected_nodes.TryGetValue(rl.id, out saved) && !string.IsNullOrEmpty(saved))
                    {
                        var spec = CountryCatalog.Detect(saved);
                        if (spec.Code != "OTHER")
                        {
                            rl.country = spec.Code;
                        }
                    }
                }
                StateStore.SaveRouterConfig(_routerCfg);
            }
        }

        public bool InitializeAndStart()
        {
            Directory.CreateDirectory(AppMeta.DataDir);
            CopyGeoDataIfMissing();

            bool mihomoAlreadyAlive = ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 200);
            if (mihomoAlreadyAlive)
            {
                Logger.Info("检测到本机 Mihomo 代理已在运行 (端口 " + AppMeta.ProxyPort + ")，采用零断网无缝接管模式。");
                SyncLiveSelectionsBeforeMigration();
            }

            EnsureRouteLinesMigrated();

            bool needDiscover = string.IsNullOrEmpty(_routerCfg.source_type) ||
                                (_routerCfg.source_type == "local_file" && !File.Exists(_routerCfg.source_path));
            if (needDiscover)
            {
                var discovered = DiscoverSources();
                if (discovered.Count > 0)
                {
                    var best = discovered[0];
                    Logger.Info("自动发现本地 VPN 来源: " + best.label);
                    if (best.type == "local_file")
                    {
                        _routerCfg.source_type = "local_file";
                        _routerCfg.source_label = best.label;
                        _routerCfg.source_path = best.path;
                        StateStore.SaveRouterConfig(_routerCfg);
                    }
                    else if (best.type == "local_port")
                    {
                        _routerCfg.source_type = "local_port";
                        _routerCfg.source_label = best.label;
                        _routerCfg.upstream_port = best.port;
                        StateStore.SaveRouterConfig(_routerCfg);
                    }
                }
                else
                {
                    Logger.Info("未自动发现本地 VPN 配置，等待用户在界面导入订阅或选择本地 YAML。");
                }
            }

            if (!string.IsNullOrEmpty(_routerCfg.source_type))
            {
                string yamlText;
                if (RebuildConfigYaml(out yamlText))
                {
                    if (mihomoAlreadyAlive)
                    {
                        // Hot-reload strictly in-place without killing mihomo.exe or dropping active connections!
                        if (HotReloadMihomo(yamlText))
                        {
                            ApplySavedNodeSelections();
                        }
                    }
                    else
                    {
                        StartMihomo();
                        WaitForPort(AppMeta.ProxyPort, 8000);
                        ApplySavedNodeSelections();
                    }
                    _guard.EnforceSystemProxy(true, "");
                    StateStore.SyncUserEnvProxy();
                }
            }

            _running = true;
            _watchdogThread = new Thread(WatchdogLoop) { IsBackground = true, Name = "MihomoWatchdog" };
            _watchdogThread.Start();
            _probeThread = new Thread(ProbeLoop) { IsBackground = true, Name = "ReadOnlyProbe" };
            _probeThread.Start();
            return true;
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

        public string ImportSource(string type, string pathOrUrl, int port, string label)
        {
            lock (_cfgLock)
            {
                if (type == "subscription_url")
                {
                    if (string.IsNullOrWhiteSpace(pathOrUrl) || !pathOrUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                        return "请输入有效的 http/https 订阅链接";
                    string cacheFile = Path.Combine(AppMeta.DataDir, "imported_sub.yaml");
                    string raw = null;
                    Exception lastErr = null;
                    foreach (bool useProxy in new[] { false, true })
                    {
                        try
                        {
                            using (var wc = new WebClient { Encoding = Encoding.UTF8 })
                            {
                                wc.Headers.Add("User-Agent", "clash-verge/v2.5.10");
                                wc.Proxy = (useProxy && ProxyGuard.IsPortOpen(AppMeta.ProxyPort))
                                    ? new WebProxy("http://" + AppMeta.ProxyAddr) : null;
                                raw = wc.DownloadString(pathOrUrl.Trim());
                                if (!string.IsNullOrEmpty(raw) && raw.Contains("proxies:")) break;
                            }
                        }
                        catch (Exception ex) { lastErr = ex; }
                    }
                    if (string.IsNullOrEmpty(raw) || !raw.Contains("proxies:"))
                        return "下载订阅失败或不是有效的 Clash YAML 格式: " + (lastErr != null ? lastErr.Message : "未找到 proxies");
                    File.WriteAllText(cacheFile, raw, Encoding.UTF8);
                    _routerCfg.source_type = "subscription_url";
                    _routerCfg.subscription_url = pathOrUrl.Trim();
                    _routerCfg.source_path = cacheFile;
                    _routerCfg.source_label = string.IsNullOrEmpty(label) ? "自定义订阅链接" : label;
                }
                else if (type == "local_file")
                {
                    if (!File.Exists(pathOrUrl)) return "找不到指定的配置文件: " + pathOrUrl;
                    string text = File.ReadAllText(pathOrUrl, Encoding.UTF8);
                    if (ExtractNodesFromYaml(text).Count == 0) return "该 YAML 文件中没有解析到有效代理节点";
                    _routerCfg.source_type = "local_file";
                    _routerCfg.source_path = pathOrUrl;
                    _routerCfg.source_label = string.IsNullOrEmpty(label) ? Path.GetFileName(pathOrUrl) : label;
                }
                else if (type == "local_port")
                {
                    if (port <= 0 || port > 65535) return "无效端口号";
                    _routerCfg.source_type = "local_port";
                    _routerCfg.upstream_port = port;
                    _routerCfg.source_label = string.IsNullOrEmpty(label) ? ("本地代理 127.0.0.1:" + port) : label;
                }
                else
                {
                    return "不支持的导入类型";
                }

                _routerCfg.selected_nodes.Clear();
                StateStore.SaveRouterConfig(_routerCfg);
            }

            string yamlText;
            if (!RebuildConfigYaml(out yamlText)) return "生成 Mihomo 配置失败";
            ApplyConfigHotOrRestart(yamlText);
            return "";
        }

        public bool RebuildConfigYaml()
        {
            string dummy;
            return RebuildConfigYaml(out dummy);
        }

        public bool RebuildConfigYaml(out string generatedYaml)
        {
            generatedYaml = "";
            var nodes = new List<ParsedNode>();
            lock (_cfgLock)
            {
                StateStore.EnsureBuiltinRouteLines(_routerCfg);

                if (_routerCfg.source_type == "local_port" && _routerCfg.upstream_port > 0)
                {
                    string nm = "本地上游代理(127.0.0.1:" + _routerCfg.upstream_port + ")";
                    nodes.Add(new ParsedNode
                    {
                        Name = nm,
                        RawYamlBlock = "  - { name: '" + nm + "', type: http, server: 127.0.0.1, port: " + _routerCfg.upstream_port + " }",
                        CountryCode = "OTHER",
                        CountryName = "本地上游",
                        Tier = "core",
                        AiRisk = false
                    });
                }
                else if (!string.IsNullOrEmpty(_routerCfg.source_path) && File.Exists(_routerCfg.source_path))
                {
                    string rawYaml = File.ReadAllText(_routerCfg.source_path, Encoding.UTF8);
                    nodes = ExtractNodesFromYaml(rawYaml);
                }

                if (nodes.Count == 0)
                {
                    Logger.Info("RebuildConfigYaml: 没有可用节点");
                    return false;
                }

                // Group all parsed nodes by CountryCode and sort cleanly inside each country
                var byCountry = new Dictionary<string, List<ParsedNode>>(StringComparer.OrdinalIgnoreCase);
                var newNodeMap = new Dictionary<string, ParsedNode>(StringComparer.Ordinal);
                foreach (var n in nodes)
                {
                    newNodeMap[n.Name] = n;
                    List<ParsedNode> bucket;
                    if (!byCountry.TryGetValue(n.CountryCode, out bucket))
                    {
                        bucket = new List<ParsedNode>();
                        byCountry[n.CountryCode] = bucket;
                    }
                    bucket.Add(n);
                }

                var countryDtos = new List<CountryGroupDto>();
                var allMeta = new List<NodeMetaDto>();
                var orderedCodes = byCountry.Keys.OrderBy(c => CountryCatalog.GetOrder(c)).ThenBy(c => c, StringComparer.Ordinal).ToList();
                foreach (var code in orderedCodes)
                {
                    var sorted = SortNodesWithinCountry(byCountry[code]);
                    byCountry[code] = sorted;
                    var metas = sorted.Select(n => new NodeMetaDto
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
                        count = sorted.Count,
                        ai_risk = CountryCatalog.IsAiRisk(code),
                        nodes = metas
                    });
                }

                var cleanAll = nodes.Where(n => !n.AiRisk).ToList();
                if (cleanAll.Count == 0) cleanAll = nodes;
                cleanAll = SortNodesWithinCountry(cleanAll);

                var fallbackMap = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                var groupPools = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

                foreach (var line in _routerCfg.route_lines)
                {
                    List<ParsedNode> matched;
                    bool isFallback = false;

                    if (string.IsNullOrEmpty(line.country) || line.country.Equals("ANY", StringComparison.OrdinalIgnoreCase))
                    {
                        matched = cleanAll;
                    }
                    else if (byCountry.TryGetValue(line.country, out matched) && matched.Count > 0)
                    {
                        // Strictly same-country nodes ONLY!
                    }
                    else
                    {
                        matched = cleanAll;
                        isFallback = true;
                    }

                    fallbackMap[line.id] = isFallback;
                    var poolNames = matched.Select(n => n.Name).ToList();

                    // Pin user's saved node at index 0 ONLY if it exists inside this locked country pool
                    string saved;
                    if (_routerCfg.selected_nodes.TryGetValue(line.id, out saved) && !string.IsNullOrEmpty(saved) && poolNames.Contains(saved))
                    {
                        var reordered = new List<string> { saved };
                        reordered.AddRange(poolNames.Where(x => x != saved));
                        poolNames = reordered;
                    }
                    else if (poolNames.Count > 0)
                    {
                        _routerCfg.selected_nodes[line.id] = poolNames[0];
                    }

                    groupPools[line.id] = poolNames;
                }

                // General-Proxy follows Browser-JP-Direct's locked country & node
                List<string> generalPool;
                if (groupPools.TryGetValue("Browser-JP-Direct", out generalPool) && generalPool.Count > 0)
                {
                    generalPool = new List<string>(generalPool);
                }
                else
                {
                    generalPool = cleanAll.Select(n => n.Name).ToList();
                }

                bool hasGeoSite = File.Exists(Path.Combine(AppMeta.DataDir, "geosite.dat"));
                bool hasGeoIp = File.Exists(Path.Combine(AppMeta.DataDir, "geoip.dat")) || File.Exists(Path.Combine(AppMeta.DataDir, "Country.mmdb"));

                var sb = new StringBuilder();
                sb.AppendLine("# Auto-generated by IP出口稳定器 (app-exit-router)");
                sb.AppendLine("# STRICT COUNTRY-LOCKED FIXED-IP POLICY: Pure select groups ONLY (zero auto IP hopping)");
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
                sb.AppendLine("      - \"+.chatgpt.com\"");
                sb.AppendLine("      - \"+.oaistatic.com\"");
                sb.AppendLine("      - \"+.oaiusercontent.com\"");
                sb.AppendLine("      - \"+.google.com\"");
                sb.AppendLine("      - \"+.googleapis.com\"");
                sb.AppendLine("      - \"+.gstatic.com\"");
                sb.AppendLine("      - \"+.anthropic.com\"");
                sb.AppendLine("      - \"+.claude.ai\"");
                sb.AppendLine();
                sb.AppendLine("proxies:");
                foreach (var n in nodes)
                    sb.AppendLine(n.RawYamlBlock);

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

                sb.AppendLine("  # 3. Per-App Custom Routing Rules (PROCESS-NAME)");
                var validTargets = new HashSet<string>(new[] { "General-Proxy", "DIRECT", "REJECT" });
                foreach (var line in _routerCfg.route_lines) validTargets.Add(line.id);
                foreach (var n in nodes) validTargets.Add(n.Name);

                foreach (var rule in _routerCfg.app_rules)
                {
                    if (string.IsNullOrWhiteSpace(rule.process) || string.IsNullOrWhiteSpace(rule.target)) continue;
                    string proc = rule.process.Trim();
                    if (!proc.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) proc += ".exe";
                    string tgt = validTargets.Contains(rule.target) ? rule.target : "General-Proxy";
                    sb.AppendLine("  - " + YamlQuote("PROCESS-NAME," + proc + "," + tgt));
                }

                sb.AppendLine("  # 4. OpenAI / ChatGPT / Codex / Claude domains -> GPT-Direct");
                foreach (var d in new[] { "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "ai.com", "auth0.com", "arkoselabs.com", "featuregates.org", "statsigapi.net", "intercom.io", "anthropic.com", "claude.ai" })
                    sb.AppendLine("  - \"DOMAIN-SUFFIX," + d + ",GPT-Direct\"");

                sb.AppendLine("  # 5. Gemini / Google AI / Google domains -> Gemini-Direct");
                foreach (var d in new[] { "gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "makersuite.google.com", "deepmind.com", "deepmind.google", "ai.dev", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "ggpht.com", "google.com", "youtube.com", "googlevideo.com", "ytimg.com" })
                    sb.AppendLine("  - \"DOMAIN-SUFFIX," + d + ",Gemini-Direct\"");

                sb.AppendLine("  # 6. Fallback CN IP -> DIRECT, everything else -> General-Proxy");
                if (hasGeoIp) sb.AppendLine("  - \"GEOIP,CN,DIRECT\"");
                sb.AppendLine("  - \"MATCH,General-Proxy\"");

                generatedYaml = sb.ToString();
                File.WriteAllText(AppMeta.ConfigPath, generatedYaml, new UTF8Encoding(false));

                _nodeMap = newNodeMap;
                _groupFallbackMap = fallbackMap;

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

                    // Preserve existing probe ok/ms if node didn't change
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
                    }

                    initialLines.Add(new RouteLineStatusDto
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
                        node = curNode,
                        node_tier = hasCurMeta ? curMeta.Tier : DetectTier(curNode),
                        node_country = hasCurMeta ? curMeta.CountryCode : CountryCatalog.Detect(curNode).Code,
                        options = pool,
                        options_meta = optMetas,
                        same_country_count = pool.Count,
                        ok = prevOk,
                        ms = prevMs,
                        bound_apps = bound
                    });
                }

                lock (_probeLock)
                {
                    _probe.all_nodes = allMeta.Select(m => m.name).ToList();
                    _probe.all_nodes_meta = allMeta;
                    _probe.countries = countryDtos;
                    _probe.route_lines = initialLines;
                }
                Logger.Info("已生成国家锁死固定IP配置 config.yaml (" + nodes.Count + " 节点, " + countryDtos.Count + " 国家/地区, " + _routerCfg.route_lines.Count + " 条专线, " + _routerCfg.app_rules.Count + " 条分软件规则)");
                return true;
            }
        }

        /// <summary>
        /// Hot-reloads config.yaml in Mihomo via PUT /configs?force=false with UTF-8 payload,
        /// preserving the running mihomo.exe process and active TCP/TLS connections (zero disruption!).
        /// </summary>
        public bool HotReloadMihomo(string yamlText)
        {
            if (string.IsNullOrEmpty(yamlText)) return false;
            if (!ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort, 200)) return false;
            try
            {
                MihomoApi("/configs?force=false", "PUT", new { payload = yamlText }, 5000);
                Logger.Info("已热重载 Mihomo 规则与策略组（零断网，未中断现有连接）");
                return true;
            }
            catch (Exception ex)
            {
                Logger.Info("热重载 Mihomo 失败: " + ex.Message);
                return false;
            }
        }

        private void ApplyConfigHotOrRestart(string yamlText)
        {
            if (ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 200) && HotReloadMihomo(yamlText))
            {
                ApplySavedNodeSelections();
                if (!_guard.Paused) _guard.EnforceSystemProxy(true, "");
                RunReadOnlyProbe();
            }
            else
            {
                RestartMihomo();
            }
        }

        public void StartMihomo()
        {
            lock (_procLock)
            {
                if (_mihomoProc != null && !_mihomoProc.HasExited) return;
                if (ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 150)) return;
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
                _mihomoProc = Process.Start(psi);
                Logger.Info("Mihomo 内核已启动 (PID=" + _mihomoProc.Id + ", 端口=" + AppMeta.ProxyPort + ")");
            }
        }

        public void StopMihomo()
        {
            lock (_procLock)
            {
                if (_mihomoProc != null)
                {
                    try
                    {
                        if (!_mihomoProc.HasExited)
                        {
                            _mihomoProc.Kill();
                            _mihomoProc.WaitForExit(2000);
                        }
                    }
                    catch { }
                    _mihomoProc = null;
                }
                else
                {
                    // Also stop adopted mihomo.exe inside AppMeta.BaseDir only when explicitly shutting down
                    try
                    {
                        foreach (var p in Process.GetProcessesByName("mihomo"))
                        {
                            try
                            {
                                string path = p.MainModule != null ? p.MainModule.FileName : "";
                                if (path.StartsWith(AppMeta.BaseDir, StringComparison.OrdinalIgnoreCase))
                                {
                                    p.Kill();
                                    p.WaitForExit(2000);
                                }
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
        }

        public void RestartMihomo()
        {
            StopMihomo();
            Thread.Sleep(350);
            StartMihomo();
            WaitForPort(AppMeta.ProxyPort, 6000);
            ApplySavedNodeSelections();
            if (!_guard.Paused) _guard.EnforceSystemProxy(true, "");
            RunReadOnlyProbe();
        }

        public void Shutdown()
        {
            _running = false;
            StopMihomo();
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
            var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + AppMeta.MihomoApiPort + path);
            req.Method = method;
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
            lock (_cfgLock)
            {
                copy = new Dictionary<string, string>(_routerCfg.selected_nodes);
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
            string browserNode;
            if (copy.TryGetValue("Browser-JP-Direct", out browserNode) && !string.IsNullOrEmpty(browserNode))
            {
                try { MihomoApi("/proxies/General-Proxy", "PUT", new { name = browserNode }, 2500); }
                catch { }
            }
        }

        /// <summary>
        /// Middle-layer action: manually switch to ANOTHER node within the SAME locked country.
        /// Rejects any cross-country selection to guarantee strict country IP lock!
        /// </summary>
        public string SelectNode(string group, string node)
        {
            if (string.IsNullOrWhiteSpace(group) || string.IsNullOrWhiteSpace(node))
                return "参数不完整";

            RouteLineRule line = null;
            bool isFallback = false;
            lock (_cfgLock)
            {
                line = _routerCfg.route_lines.FirstOrDefault(r => r.id.Equals(group, StringComparison.OrdinalIgnoreCase));
                _groupFallbackMap.TryGetValue(group, out isFallback);
            }

            if (line != null && !isFallback && !string.IsNullOrEmpty(line.country) && !line.country.Equals("ANY", StringComparison.OrdinalIgnoreCase))
            {
                ParsedNode meta;
                string nodeCountry = _nodeMap.TryGetValue(node, out meta) ? meta.CountryCode : CountryCatalog.Detect(node).Code;
                if (!nodeCountry.Equals(line.country, StringComparison.OrdinalIgnoreCase))
                {
                    return "该专线已锁死国家为【" + CountryCatalog.GetName(line.country) + "】，仅允许切换同国家线路；如需更改出口国家请到下方「定死规则」修改。";
                }
            }

            try
            {
                MihomoApi("/proxies/" + Uri.EscapeDataString(group), "PUT", new { name = node }, 3000);
                lock (_cfgLock)
                {
                    _routerCfg.selected_nodes[group] = node;
                    if (group.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase))
                    {
                        try { MihomoApi("/proxies/General-Proxy", "PUT", new { name = node }, 2500); } catch { }
                        _routerCfg.selected_nodes["General-Proxy"] = node;
                    }
                    StateStore.SaveRouterConfig(_routerCfg);
                }
                CloseConnectionsByKey(group);
                Logger.Info("用户手动切换同国固定节点 [" + group + "] -> " + node);
                RunReadOnlyProbe();
                return "";
            }
            catch (Exception ex)
            {
                Logger.Info("SelectNode 失败: " + ex.Message);
                return "切换节点失败: " + ex.Message;
            }
        }

        /// <summary>
        /// Bottom-layer action: update a route line's locked country, display name, description, and default fixed node.
        /// Hot-reloads Mihomo without disrupting other lines or Antigravity's network!
        /// </summary>
        public string UpdateRouteLine(string id, string name, string description, string country, string selectedNode)
        {
            if (string.IsNullOrWhiteSpace(id)) return "缺少专线 ID";
            string targetId = id.Trim();
            string cleanCountry = string.IsNullOrWhiteSpace(country) ? "JP" : country.Trim().ToUpperInvariant();
            bool countryChanged = false;

            lock (_cfgLock)
            {
                var line = _routerCfg.route_lines.FirstOrDefault(r => r.id.Equals(targetId, StringComparison.OrdinalIgnoreCase));
                if (line == null) return "未找到指定的专线: " + targetId;

                countryChanged = !string.Equals(line.country, cleanCountry, StringComparison.OrdinalIgnoreCase);
                if (!string.IsNullOrWhiteSpace(name)) line.name = name.Trim();
                if (description != null) line.description = description.Trim();
                line.country = cleanCountry;

                if (!string.IsNullOrWhiteSpace(selectedNode))
                {
                    _routerCfg.selected_nodes[line.id] = selectedNode.Trim();
                }
                else if (countryChanged)
                {
                    // Let RebuildConfigYaml pick the best Core/3X node in the newly locked country
                    _routerCfg.selected_nodes.Remove(line.id);
                }

                if (line.id.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase) && _routerCfg.selected_nodes.ContainsKey(line.id))
                {
                    _routerCfg.selected_nodes["General-Proxy"] = _routerCfg.selected_nodes[line.id];
                }

                StateStore.SaveRouterConfig(_routerCfg);
                Logger.Info("已更新定死规则 [" + line.name + " / " + line.id + "] -> 锁死国家: " + CountryCatalog.GetName(line.country) +
                    (string.IsNullOrWhiteSpace(selectedNode) ? "" : (", 节点: " + selectedNode)));
            }

            string yamlText;
            if (!RebuildConfigYaml(out yamlText)) return "重建配置失败";
            ApplyConfigHotOrRestart(yamlText);
            // Only clear connections of THIS modified line so other lines (e.g. Antigravity) are completely untouched!
            if (countryChanged || !string.IsNullOrWhiteSpace(selectedNode))
            {
                CloseConnectionsByKey(targetId);
            }
            return "";
        }

        public string AddRouteLine(string name, string description, string country, string selectedNode, out RouteLineRule created)
        {
            created = null;
            if (string.IsNullOrWhiteSpace(name)) return "请输入专线名称";
            string cleanName = name.Trim();
            string cleanCountry = string.IsNullOrWhiteSpace(country) ? "JP" : country.Trim().ToUpperInvariant();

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
                if (!string.IsNullOrWhiteSpace(selectedNode))
                    _routerCfg.selected_nodes[created.id] = selectedNode.Trim();
                StateStore.SaveRouterConfig(_routerCfg);
                Logger.Info("新增自定义专线 [" + created.name + " / " + created.id + "] -> 锁死国家: " + CountryCatalog.GetName(created.country));
            }

            string yamlText;
            if (!RebuildConfigYaml(out yamlText)) return "重建配置失败";
            ApplyConfigHotOrRestart(yamlText);
            return "";
        }

        public string DeleteRouteLine(string id)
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
                StateStore.SaveRouterConfig(_routerCfg);
                Logger.Info("已删除自定义专线 [" + line.name + " / " + line.id + "]");
            }

            string yamlText;
            if (RebuildConfigYaml(out yamlText))
                ApplyConfigHotOrRestart(yamlText);
            return "";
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

                // Collect all processes bound to this route line
                var boundProcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                lock (_cfgLock)
                {
                    foreach (var ar in _routerCfg.app_rules)
                    {
                        if (ar.target.Equals(groupId, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(ar.process))
                            boundProcs.Add(ar.process.Trim());
                    }
                }

                string raw = MihomoApi("/connections", "GET", null, 3000);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null || !obj.ContainsKey("connections") || !(obj["connections"] is object[])) return 0;

                int closed = 0;
                foreach (object item in (object[])obj["connections"])
                {
                    var c = item as Dictionary<string, object>;
                    if (c == null) continue;
                    var meta = c.ContainsKey("metadata") ? c["metadata"] as Dictionary<string, object> : null;
                    string host = (meta != null && meta.ContainsKey("host") ? Convert.ToString(meta["host"]) : "").ToLowerInvariant();
                    string proc = (meta != null && meta.ContainsKey("process") ? Convert.ToString(meta["process"]) : "").ToLowerInvariant();
                    string id = c.ContainsKey("id") ? Convert.ToString(c["id"]) : "";

                    bool hit = false;
                    // Primary match: exact Mihomo proxy-group chain match (works for built-in & custom lines!)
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

                    // Secondary match: bound process rules
                    if (!hit && !string.IsNullOrEmpty(proc) && boundProcs.Contains(proc))
                        hit = true;

                    // Fallback domain matching for built-in groups
                    if (!hit)
                    {
                        if (groupId.Equals("GPT-Direct", StringComparison.OrdinalIgnoreCase))
                            hit = host.Contains("openai.com") || host.Contains("chatgpt.com") || host.Contains("oaistatic.com") || proc == "chatgpt.exe" || proc == "codex.exe";
                        else if (groupId.Equals("Gemini-Direct", StringComparison.OrdinalIgnoreCase))
                            hit = host.Contains("google.com") || host.Contains("googleapis.com") || host.Contains("gstatic.com") || proc == "gemini.exe" || proc == "antigravity.exe";
                        else if (groupId.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase))
                            hit = proc == "chrome.exe" || proc == "msedge.exe" || proc == "firefox.exe" || proc == "sogouexplorer.exe";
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
            try
            {
                string raw = MihomoApi("/connections", "GET", null, 2000);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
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

        private void ReadGroupInfo(string group, out string now, out List<string> opts)
        {
            now = "未连接";
            opts = new List<string>();
            try
            {
                string raw = MihomoApi("/proxies/" + Uri.EscapeDataString(group), "GET", null, 2500);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null) return;
                if (obj.ContainsKey("now")) now = Convert.ToString(obj["now"]);
                if (obj.ContainsKey("all") && obj["all"] is object[])
                {
                    foreach (object o in (object[])obj["all"])
                        opts.Add(Convert.ToString(o));
                }
            }
            catch { }
        }

        private Tuple<bool, int?> ProbeNodeDelay(string nodeName, string testUrl)
        {
            if (string.IsNullOrEmpty(nodeName) || nodeName == "未连接" || nodeName == "未配置")
                return Tuple.Create(false, (int?)null);
            try
            {
                string q = "url=" + Uri.EscapeDataString(testUrl) + "&timeout=5000";
                string raw = MihomoApi("/proxies/" + Uri.EscapeDataString(nodeName) + "/delay?" + q, "GET", null, 6500);
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj != null && obj.ContainsKey("delay"))
                {
                    int d = Convert.ToInt32(obj["delay"]);
                    if (d > 0) return Tuple.Create(true, (int?)d);
                }
            }
            catch { }
            return Tuple.Create(false, (int?)null);
        }

        /// <summary>
        /// Strictly read-only connectivity probe. NEVER changes any selected node or IP!
        /// </summary>
        public void RunReadOnlyProbe()
        {
            if (_guard.Paused || !ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 200)) return;

            List<RouteLineRule> linesCopy;
            List<AppRouteRule> rulesCopy;
            lock (_cfgLock)
            {
                StateStore.EnsureBuiltinRouteLines(_routerCfg);
                linesCopy = new List<RouteLineRule>(_routerCfg.route_lines);
                rulesCopy = new List<AppRouteRule>(_routerCfg.app_rules);
            }

            var lineDtos = new List<RouteLineStatusDto>();
            var probedCache = new Dictionary<string, Tuple<bool, int?>>(StringComparer.Ordinal);

            foreach (var line in linesCopy)
            {
                string now;
                List<string> opts;
                ReadGroupInfo(line.id, out now, out opts);

                string probeUrl = string.IsNullOrWhiteSpace(line.probe_url) ? "https://www.gstatic.com/generate_204" : line.probe_url;
                string cacheKey = now + "|" + probeUrl;
                Tuple<bool, int?> res;
                if (!probedCache.TryGetValue(cacheKey, out res))
                {
                    res = ProbeNodeDelay(now, probeUrl);
                    probedCache[cacheKey] = res;
                }

                ParsedNode nowMeta;
                bool hasNowMeta = _nodeMap.TryGetValue(now, out nowMeta);
                var optMetas = opts.Select(o =>
                {
                    ParsedNode m;
                    if (_nodeMap.TryGetValue(o, out m))
                    {
                        return new NodeMetaDto { name = m.Name, country = m.CountryCode, country_name = m.CountryName, tier = m.Tier, ai_risk = m.AiRisk };
                    }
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

            lock (_probeLock)
            {
                _probe.route_lines = lineDtos;
                _probe.last_probe = DateTime.Now.ToString("HH:mm:ss");

                var g = lineDtos.FirstOrDefault(x => x.id.Equals("GPT-Direct", StringComparison.OrdinalIgnoreCase));
                if (g != null) { _probe.gpt_node = g.node; _probe.gpt_options = g.options; _probe.gpt_ok = g.ok; _probe.gpt_ms = g.ms; }

                var m = lineDtos.FirstOrDefault(x => x.id.Equals("Gemini-Direct", StringComparison.OrdinalIgnoreCase));
                if (m != null) { _probe.gemini_node = m.node; _probe.gemini_options = m.options; _probe.gemini_ok = m.ok; _probe.gemini_ms = m.ms; }

                var b = lineDtos.FirstOrDefault(x => x.id.Equals("Browser-JP-Direct", StringComparison.OrdinalIgnoreCase));
                if (b != null) { _probe.browser_node = b.node; _probe.browser_options = b.options; _probe.browser_ok = b.ok; _probe.browser_ms = b.ms; }
            }
        }

        public void UpdateAppRules(List<AppRouteRule> rules)
        {
            lock (_cfgLock)
            {
                _routerCfg.app_rules = rules ?? new List<AppRouteRule>();
                StateStore.SaveRouterConfig(_routerCfg);
            }
            string yamlText;
            if (RebuildConfigYaml(out yamlText))
            {
                ApplyConfigHotOrRestart(yamlText);
            }
        }

        private void WatchdogLoop()
        {
            while (_running)
            {
                try
                {
                    if (!_guard.Paused && File.Exists(AppMeta.ConfigPath))
                    {
                        if (!ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 500))
                        {
                            // Double-check after 1s to avoid false alarms right after sleep/wake
                            Thread.Sleep(1000);
                            if (!_running || _guard.Paused || ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 500))
                                continue;
                            Logger.Info("检测到 7891 端口离线，自动重启 Mihomo（保持固定节点不变）...");
                            StartMihomo();
                            if (WaitForPort(AppMeta.ProxyPort, 5000))
                            {
                                Interlocked.Increment(ref _mihomoRestarts);
                                ApplySavedNodeSelections();
                                _guard.EnforceSystemProxy(true, "自愈守卫");
                            }
                        }
                        else
                        {
                            _guard.EnforceSystemProxy(true, "定期校验");
                        }
                    }
                }
                catch { }
                Thread.Sleep(2500);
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
