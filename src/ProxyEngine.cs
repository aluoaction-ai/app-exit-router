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

        public List<string> all_nodes = new List<string>();
        public string last_probe = "";
    }

    /// <summary>
    /// Discovers local VPN clients/profiles, generates strictly fixed-IP (pure select) Mihomo config,
    /// manages the Mihomo process, and performs strictly read-only connectivity probes.
    /// </summary>
    public class ProxyEngine
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        private readonly object _procLock = new object();
        private readonly object _probeLock = new object();
        private Process _mihomoProc;
        private readonly ProxyGuard _guard;
        private RouterConfig _routerCfg;
        private ProbeSnapshot _probe = new ProbeSnapshot();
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

                        // Prefer currently-running client profiles and profiles with more nodes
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

            // Fallback: detect active local proxy ports from other VPNs (v2rayN, etc.)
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

        private static readonly Regex BlockedAiRegionRe = new Regex(
            @"香港|HK|Hong\s*Kong|澳门|澳門|MO|Macau|俄罗斯|俄羅斯|RU|Russia|中国|CN|回国",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex UsRe = new Regex(@"美国|美國|\bUS\b|United\s*States|Los\s*Angeles|San\s*Jose|Seattle|Silicon", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex JpRe = new Regex(@"日本|\bJP\b|Japan|Tokyo|Osaka", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex CoreRe = new Regex(@"3X|核心|专线|IPLC|IEPL|原生|家宽|精品|高级", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex EdgeRe = new Regex(@"1X|边缘|免费|公益|倍率0\.", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static List<ParsedNode> ExtractNodesFromYaml(string yamlText)
        {
            var result = new List<ParsedNode>();
            var seenNames = new HashSet<string>(StringComparer.Ordinal);
            if (string.IsNullOrEmpty(yamlText)) return result;

            // Locate proxies: section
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
                        // Normalize indentation to 2 spaces under proxies:
                        int baseIndent = 0;
                        foreach (char ch in blockLines[0]) { if (ch == ' ') baseIndent++; else break; }
                        var sb = new StringBuilder();
                        foreach (var bl in blockLines)
                        {
                            string stripped = bl.Length >= baseIndent ? bl.Substring(baseIndent) : bl.TrimStart();
                            sb.Append("  ").Append(stripped).Append("\n");
                        }
                        result.Add(new ParsedNode { Name = name, RawYamlBlock = sb.ToString().TrimEnd('\n') });
                    }
                }
                blockLines.Clear();
            };

            for (int i = startIdx; i < lines.Length; i++)
            {
                string line = lines[i];
                if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith("#")) continue;
                // Top-level key ends proxies: section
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

        private static List<string> PickRegionNodes(List<ParsedNode> all, Regex regionRe, bool preferCoreOnly)
        {
            var matched = all.Where(n => regionRe.IsMatch(n.Name) && !BlockedAiRegionRe.IsMatch(n.Name)).ToList();
            if (preferCoreOnly)
            {
                var core = matched.Where(n => CoreRe.IsMatch(n.Name) && !EdgeRe.IsMatch(n.Name)).ToList();
                if (core.Count > 0) matched = core;
            }
            // Prefer 02 -> 01 -> 03 ordering for stability, then alphabetical
            matched.Sort((a, b) =>
            {
                int ra = a.Name.Contains("02") ? 1 : (a.Name.Contains("01") ? 2 : (a.Name.Contains("03") ? 3 : 9));
                int rb = b.Name.Contains("02") ? 1 : (b.Name.Contains("01") ? 2 : (b.Name.Contains("03") ? 3 : 9));
                int c = ra.CompareTo(rb);
                return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.Ordinal);
            });
            return matched.Select(n => n.Name).ToList();
        }

        private static string YamlQuote(string s)
        {
            return "\"" + (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        public bool InitializeAndStart()
        {
            Directory.CreateDirectory(AppMeta.DataDir);
            CopyGeoDataIfMissing();

            // Auto-discover if no source configured yet or configured source file vanished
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
                if (RebuildConfigYaml())
                {
                    StartMihomo();
                    WaitForPort(AppMeta.ProxyPort, 8000);
                    ApplySavedNodeSelections();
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

            // Clear old selections if switching to a completely new source
            _routerCfg.selected_nodes.Clear();
            StateStore.SaveRouterConfig(_routerCfg);
            if (!RebuildConfigYaml()) return "生成 Mihomo 配置失败";
            RestartMihomo();
            return "";
        }

        public bool RebuildConfigYaml()
        {
            var nodes = new List<ParsedNode>();
            if (_routerCfg.source_type == "local_port" && _routerCfg.upstream_port > 0)
            {
                string nm = "本地上游代理(127.0.0.1:" + _routerCfg.upstream_port + ")";
                nodes.Add(new ParsedNode
                {
                    Name = nm,
                    RawYamlBlock = "  - { name: '" + nm + "', type: http, server: 127.0.0.1, port: " + _routerCfg.upstream_port + " }"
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

            // Build clean curated node pools (strictly type: select -> ZERO auto IP switching!)
            var usNodes = PickRegionNodes(nodes, UsRe, true);
            var jpNodes = PickRegionNodes(nodes, JpRe, true);
            var cleanAll = nodes.Where(n => !BlockedAiRegionRe.IsMatch(n.Name)).Select(n => n.Name).ToList();
            if (cleanAll.Count == 0) cleanAll = nodes.Select(n => n.Name).ToList();

            var gptPool = usNodes.Count > 0 ? usNodes : cleanAll;
            var jpPool = jpNodes.Count > 0 ? jpNodes : cleanAll;

            // Also include remaining clean nodes at bottom of select lists so user can manually choose if needed
            var gptFull = gptPool.Concat(cleanAll.Where(x => !gptPool.Contains(x))).Take(25).ToList();
            var jpFull = jpPool.Concat(cleanAll.Where(x => !jpPool.Contains(x))).Take(25).ToList();

            // Put user's saved fixed selection at index 0 so Mihomo boots directly on that exact fixed IP!
            Func<string, List<string>, List<string>> pinFirst = (groupKey, pool) =>
            {
                string saved;
                if (_routerCfg.selected_nodes.TryGetValue(groupKey, out saved) && !string.IsNullOrEmpty(saved) && pool.Contains(saved))
                {
                    var reordered = new List<string> { saved };
                    reordered.AddRange(pool.Where(x => x != saved));
                    return reordered;
                }
                return pool;
            };

            gptFull = pinFirst("GPT-Direct", gptFull);
            var geminiFull = pinFirst("Gemini-Direct", jpFull);
            var browserFull = pinFirst("Browser-JP-Direct", jpFull);
            var generalFull = pinFirst("General-Proxy", browserFull);

            // Only emit proxies referenced in pools or custom app rules to keep config lean
            var neededNames = new HashSet<string>(gptFull.Concat(geminiFull).Concat(browserFull).Concat(generalFull));
            foreach (var r in _routerCfg.app_rules)
            {
                if (!string.IsNullOrEmpty(r.target)) neededNames.Add(r.target);
            }
            var emitNodes = nodes.Where(n => neededNames.Contains(n.Name)).ToList();
            if (emitNodes.Count == 0) emitNodes = nodes;

            bool hasGeoSite = File.Exists(Path.Combine(AppMeta.DataDir, "geosite.dat"));
            bool hasGeoIp = File.Exists(Path.Combine(AppMeta.DataDir, "geoip.dat")) || File.Exists(Path.Combine(AppMeta.DataDir, "Country.mmdb"));

            var sb = new StringBuilder();
            sb.AppendLine("# Auto-generated by IP出口稳定器 (app-exit-router)");
            sb.AppendLine("# STRICT FIXED-IP POLICY: Pure select groups ONLY (zero auto IP hopping)");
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
            foreach (var n in emitNodes)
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
            writeGroup("GPT-Direct", gptFull);
            writeGroup("Gemini-Direct", geminiFull);
            writeGroup("Browser-JP-Direct", browserFull);
            writeGroup("General-Proxy", generalFull);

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
            var validTargets = new HashSet<string>(new[] { "GPT-Direct", "Gemini-Direct", "Browser-JP-Direct", "General-Proxy", "DIRECT", "REJECT" });
            foreach (var n in emitNodes) validTargets.Add(n.Name);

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

            File.WriteAllText(AppMeta.ConfigPath, sb.ToString(), new UTF8Encoding(false));

            lock (_probeLock)
            {
                _probe.all_nodes = emitNodes.Select(n => n.Name).ToList();
            }
            Logger.Info("已生成固定IP配置 config.yaml (" + emitNodes.Count + " 节点, " + _routerCfg.app_rules.Count + " 条分软件规则)");
            return true;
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
                req.ContentType = "application/json";
                req.ContentLength = bytes.Length;
                using (var s = req.GetRequestStream()) s.Write(bytes, 0, bytes.Length);
            }
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        public void ApplySavedNodeSelections()
        {
            foreach (var kv in _routerCfg.selected_nodes)
            {
                if (string.IsNullOrEmpty(kv.Value)) continue;
                try
                {
                    MihomoApi("/proxies/" + Uri.EscapeDataString(kv.Key), "PUT", new { name = kv.Value }, 2500);
                }
                catch { }
            }
        }

        public bool SelectNode(string group, string node)
        {
            try
            {
                MihomoApi("/proxies/" + Uri.EscapeDataString(group), "PUT", new { name = node }, 3000);
                _routerCfg.selected_nodes[group] = node;
                if (group == "Browser-JP-Direct")
                {
                    try { MihomoApi("/proxies/General-Proxy", "PUT", new { name = node }, 2500); } catch { }
                    _routerCfg.selected_nodes["General-Proxy"] = node;
                    CloseConnectionsByKey("browser");
                }
                else if (group == "GPT-Direct")
                {
                    CloseConnectionsByKey("gpt");
                }
                else if (group == "Gemini-Direct")
                {
                    CloseConnectionsByKey("gemini");
                }
                StateStore.SaveRouterConfig(_routerCfg);
                Logger.Info("用户手动固定节点 [" + group + "] -> " + node);
                RunReadOnlyProbe();
                return true;
            }
            catch (Exception ex)
            {
                Logger.Info("SelectNode 失败: " + ex.Message);
                return false;
            }
        }

        public int CloseConnectionsByKey(string key)
        {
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
                    var meta = c.ContainsKey("metadata") ? c["metadata"] as Dictionary<string, object> : null;
                    string host = (meta != null && meta.ContainsKey("host") ? Convert.ToString(meta["host"]) : "").ToLowerInvariant();
                    string proc = (meta != null && meta.ContainsKey("process") ? Convert.ToString(meta["process"]) : "").ToLowerInvariant();
                    string id = c.ContainsKey("id") ? Convert.ToString(c["id"]) : "";

                    bool hit = false;
                    if (key == "gpt")
                        hit = host.Contains("openai.com") || host.Contains("chatgpt.com") || host.Contains("oaistatic.com") || proc == "chatgpt.exe" || proc == "codex.exe";
                    else if (key == "gemini")
                        hit = host.Contains("google.com") || host.Contains("googleapis.com") || host.Contains("gstatic.com") || proc == "gemini.exe" || proc == "antigravity.exe";
                    else if (key == "browser")
                        hit = proc == "chrome.exe" || proc == "msedge.exe" || proc == "firefox.exe" || proc == "sogouexplorer.exe";

                    if (hit && !string.IsNullOrEmpty(id))
                    {
                        try { MihomoApi("/connections/" + id, "DELETE", null, 1500); closed++; }
                        catch { }
                    }
                }
                if (closed > 0) Logger.Info("已清理 " + closed + " 条卡顿旧连接 (" + key + ", 固定IP未变更)");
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
                int start = Math.Max(0, arr.Length - 35);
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

        private Tuple<bool, int?> ProbeUrlViaProxy(string url, int timeoutMs = 6000)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.UserAgent = "AppExitRouter/" + AppMeta.Version;
                req.Proxy = new WebProxy("http://" + AppMeta.ProxyAddr);
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    int code = (int)resp.StatusCode;
                    return Tuple.Create(code >= 200 && code < 400, (int?)sw.ElapsedMilliseconds);
                }
            }
            catch (WebException wex)
            {
                var r = wex.Response as HttpWebResponse;
                if (r != null)
                {
                    int code = (int)r.StatusCode;
                    return Tuple.Create(code == 200 || code == 204 || code == 301 || code == 302 || code == 403 || code == 404 || code == 421, (int?)sw.ElapsedMilliseconds);
                }
                return Tuple.Create(false, (int?)null);
            }
            catch
            {
                return Tuple.Create(false, (int?)null);
            }
        }

        private Tuple<bool, int?> ProbeNodeDelay(string nodeName, string testUrl)
        {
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

            string gNow, mNow, bNow;
            List<string> gOpts, mOpts, bOpts;
            ReadGroupInfo("GPT-Direct", out gNow, out gOpts);
            ReadGroupInfo("Gemini-Direct", out mNow, out mOpts);
            ReadGroupInfo("Browser-JP-Direct", out bNow, out bOpts);

            var gRes = ProbeUrlViaProxy("https://chatgpt.com/cdn-cgi/trace");
            var mRes = ProbeUrlViaProxy("https://www.gstatic.com/generate_204");
            var bRes = (bNow == mNow) ? mRes : ProbeNodeDelay(bNow, "https://www.google.com/generate_204");

            lock (_probeLock)
            {
                _probe.gpt_node = gNow; _probe.gpt_options = gOpts; _probe.gpt_ok = gRes.Item1; _probe.gpt_ms = gRes.Item2;
                _probe.gemini_node = mNow; _probe.gemini_options = mOpts; _probe.gemini_ok = mRes.Item1; _probe.gemini_ms = mRes.Item2;
                _probe.browser_node = bNow; _probe.browser_options = bOpts; _probe.browser_ok = bRes.Item1; _probe.browser_ms = bRes.Item2;
                _probe.last_probe = DateTime.Now.ToString("HH:mm:ss");
            }
        }

        public void UpdateAppRules(List<AppRouteRule> rules)
        {
            _routerCfg.app_rules = rules ?? new List<AppRouteRule>();
            StateStore.SaveRouterConfig(_routerCfg);
            if (RebuildConfigYaml())
            {
                RestartMihomo();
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
                        if (!ProxyGuard.IsPortOpen(AppMeta.ProxyPort, 250))
                        {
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
            Thread.Sleep(2000);
            while (_running)
            {
                try { RunReadOnlyProbe(); }
                catch { }
                for (int i = 0; i < 30 && _running; i++) Thread.Sleep(1000);
            }
        }
    }
}
