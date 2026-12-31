using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using YamlDotNet.RepresentationModel;

namespace AppExitRouter
{
    public class ExitOption
    {
        public string id, name, country;
        public bool ai_risk;
        [ScriptIgnore] public ParsedNode node;
    }

    public partial class ProxyEngine
    {
        const string BrowserGroup = "Browser-JP-Direct";
        const string Berry = "Exit-Blueberry";
        const int BerryPort =
#if LIVE_TRIAL
            27883;
#else
            17883;
#endif
        const string BerryRoot = @"F:\blueberryVPN";
        static readonly string BerryExe = Path.Combine(BerryRoot, @"bin\blueberrycore\blueberrycore.exe");
        static readonly string BerryConfig = Path.Combine(BerryRoot, @"binConfigs\config.json");
        readonly object _berryLock = new object();
        Process _berry;
        volatile string _berryState = "待检测";
        string _independent = "";
        public string Independent { get { return _independent; } }
        public string BerryState { get { return _berryState; } }

        static bool Browser(string process)
        {
            return new[] { "chrome.exe","quark.exe","msedge.exe","firefox.exe","sogouexplorer.exe","brave.exe",
                "opera.exe","vivaldi.exe","360se.exe","360chrome.exe","arc.exe","zen.exe","qqbrowser.exe",
                "chromium.exe","waterfox.exe","floorp.exe","browser.exe" }.Contains(process,StringComparer.OrdinalIgnoreCase);
        }

        static string Key(string text)
        {
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(text)),0,12).Replace("-","");
        }

        static void AddOptions(VpnSubSourceDto sub, ParsedYamlInfo parsed)
        {
            if (sub.quota_exhausted) return;
            foreach (var n in parsed.Nodes)
                sub.exits.Add(new ExitOption { id = "Exit-" + Key(sub.id + "\n" + n.Name),
                    name = n.Name, country = n.CountryCode, ai_risk=n.AiRisk, node = n });
        }

        // Only the proxy's upstream socket is bound. Never modify an adapter, route or system proxy.
        static string TransportInterface()
        {
            try
            {
                var up = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(i => i.OperationalStatus == OperationalStatus.Up).ToList();
                if (!up.Any(i => i.Description.Equals("Meta Tunnel", StringComparison.OrdinalIgnoreCase))) return null;
                return up.Where(i => i.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                    i.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
                    .Where(i => !i.Description.Contains("Meta Tunnel") && !i.Description.Contains("Hyper-V") &&
                        !i.Description.Contains("VMware") && !i.Description.Contains("VirtualBox") &&
                        !i.Description.Contains("Tailscale") && !i.Description.Contains("Wintun"))
                    .Where(i => i.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork))
                    .OrderBy(i => i.NetworkInterfaceType == NetworkInterfaceType.Ethernet ? 0 : 1)
                    .Select(i => i.Name).FirstOrDefault();
            }
            catch { return null; }
        }

        static string RenameNode(ParsedNode node, string name, string transport)
        {
            var item = (YamlMappingNode)ReadList("proxies:\n" + node.RawYamlBlock, "proxies").Single();
            item.Children[new YamlScalarNode("name")] = new YamlScalarNode(name);
            IPAddress ip;
            string server = Value(item,"server");
            if (transport != null && Field(item,"interface-name") == null && Field(item,"dialer-proxy") == null &&
                !server.Equals("localhost",StringComparison.OrdinalIgnoreCase) &&
                !(IPAddress.TryParse(server,out ip) && IPAddress.IsLoopback(ip)))
                item.Children[new YamlScalarNode("interface-name")] = new YamlScalarNode(transport);
            var output = new StringBuilder("  - ");
            EmitNode(item, output, 0);
            return output.ToString();
        }

        // Use only the exact persisted selection. Ignore TUN, controllers and the provider's rules.
        internal static ParsedNode VergeSelection()
        {
            try
            {
                string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "io.github.clash-verge-rev.clash-verge-rev");
                string index = Path.Combine(home, "profiles.yaml");
                if (new FileInfo(index).Length > MaxYamlBytes) return null;
                var data = new YamlStream();
                data.Load(new StringReader(File.ReadAllText(index)));
                var root = data.Documents[0].RootNode as YamlMappingNode;
                string id = Value(root, "current");
                if (id.Length == 0) return null;
                var profile = ((YamlSequenceNode)Field(root, "items")).Children.OfType<YamlMappingNode>()
                    .Single(x => Value(x, "uid") == id);
                var file = Value(profile,"file");
                if (Path.GetFileName(file) != file || !file.EndsWith(".yaml")) return null;
                var extra = Field(profile,"extra") as YamlMappingNode;
                if (Exhausted(Number(extra,"upload"),Number(extra,"download"),Number(extra,"total"),Number(extra,"expire"))) return null;
                var selected = ((YamlSequenceNode)Field(profile,"selected")).Children.OfType<YamlMappingNode>()
                    .Select(x => Value(x,"now")).Distinct().ToList();
                var profilePath = Path.Combine(home,"profiles",file);
                if (new FileInfo(profilePath).Length > MaxYamlBytes) return null;
                var parsed = ExtractNodesAndHintsFromYaml(File.ReadAllText(profilePath));
                if (parsed.QuotaExhausted) return null;
                return parsed.Nodes.Single(n => selected.Contains(n.Name));
            }
            catch { return null; }
        }

        static string FindBlueberryGuiConfigsDir()
        {
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string[] candidates = new[]
            {
                @"F:\blueberryVPN\guiConfigs",
                @"E:\blueberryVPN\guiConfigs",
                @"D:\blueberryVPN\guiConfigs",
                @"C:\blueberryVPN\guiConfigs",
                Path.Combine(localApp, @"blueberryVPN\guiConfigs"),
                Path.Combine(appData, @"blueberryVPN\guiConfigs")
            };
            foreach (var dir in candidates)
            {
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    if (Directory.GetFiles(dir, "*.json").Any(f => !Path.GetFileName(f).Equals("guiNConfig.json", StringComparison.OrdinalIgnoreCase)))
                        return dir;
                }
                catch { }
            }
            return null;
        }

        static string DictStr(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return "";
            return Convert.ToString(v).Trim();
        }

        static int DictInt(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return 0;
            try { return Convert.ToInt32(v); } catch { return 0; }
        }

        static bool DictBool(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return false;
            try { return Convert.ToBoolean(v); } catch { return false; }
        }

        static Dictionary<string, object> DictObj(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v)) return null;
            return v as Dictionary<string, object>;
        }

        static YamlScalarNode PlainScalar(string value)
        {
            return new YamlScalarNode(value) { Style = YamlDotNet.Core.ScalarStyle.Plain };
        }

        static YamlScalarNode QuotedScalar(string value)
        {
            return new YamlScalarNode(value ?? "") { Style = YamlDotNet.Core.ScalarStyle.DoubleQuoted };
        }

        static void AppendSingboxTransport(YamlMappingNode map, Dictionary<string, object> ob)
        {
            var tr = DictObj(ob, "transport");
            string net = tr != null ? DictStr(tr, "type").ToLowerInvariant() : "tcp";
            if (string.IsNullOrEmpty(net)) net = "tcp";
            map.Children[new YamlScalarNode("network")] = QuotedScalar(net);
            if (net == "ws" && tr != null)
            {
                var ws = new YamlMappingNode();
                string wsPath = DictStr(tr, "path");
                if (wsPath.Length > 0) ws.Children[new YamlScalarNode("path")] = QuotedScalar(wsPath);
                var hdrs = DictObj(tr, "headers");
                if (hdrs != null && hdrs.Count > 0)
                {
                    var hm = new YamlMappingNode();
                    foreach (var kv in hdrs)
                    {
                        if (kv.Value != null)
                            hm.Children[new YamlScalarNode(kv.Key)] = QuotedScalar(Convert.ToString(kv.Value));
                    }
                    ws.Children[new YamlScalarNode("headers")] = hm;
                }
                if (ws.Children.Count > 0) map.Children[new YamlScalarNode("ws-opts")] = ws;
            }
            else if (net == "grpc" && tr != null)
            {
                string svc = DictStr(tr, "service_name");
                if (svc.Length > 0)
                {
                    var gm = new YamlMappingNode();
                    gm.Children[new YamlScalarNode("grpc-service-name")] = QuotedScalar(svc);
                    map.Children[new YamlScalarNode("grpc-opts")] = gm;
                }
            }
        }

        static YamlMappingNode ConvertSingboxOutboundToMihomo(Dictionary<string, object> ob, out string name)
        {
            name = DictStr(ob, "tag");
            string type = DictStr(ob, "type").ToLowerInvariant();
            string server = DictStr(ob, "server");
            int port = DictInt(ob, "server_port");
            if (name.Length == 0 || name.Any(char.IsControl)) return null;
            if (server.Length == 0 || port <= 0 || port > 65535) return null;
            if ((server == "127.0.0.1" && (port == AppMeta.ProxyPort || port == AppMeta.MihomoApiPort || port == AppMeta.UiPort)) ||
                System.Text.RegularExpressions.Regex.IsMatch(server, @"^(?:0\.0\.0\.0|example\.com|::)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                return null;
            if (name.StartsWith("Exit-", StringComparison.Ordinal) || name == "REJECT" || name == "DIRECT" || name == "General-Proxy")
                return null;

            var map = new YamlMappingNode();
            if (type == "vless")
            {
                string uuid = DictStr(ob, "uuid");
                if (uuid.Length == 0) return null;
                map.Children[new YamlScalarNode("name")] = QuotedScalar(name);
                map.Children[new YamlScalarNode("type")] = QuotedScalar("vless");
                map.Children[new YamlScalarNode("server")] = QuotedScalar(server);
                map.Children[new YamlScalarNode("port")] = PlainScalar(port.ToString());
                map.Children[new YamlScalarNode("uuid")] = QuotedScalar(uuid);
                map.Children[new YamlScalarNode("udp")] = PlainScalar("true");
                AppendSingboxTransport(map, ob);
                string flow = DictStr(ob, "flow");
                if (flow.Length > 0) map.Children[new YamlScalarNode("flow")] = QuotedScalar(flow);
                var tls = DictObj(ob, "tls");
                if (tls != null && DictBool(tls, "enabled"))
                {
                    map.Children[new YamlScalarNode("tls")] = PlainScalar("true");
                    map.Children[new YamlScalarNode("skip-cert-verify")] = PlainScalar("false");
                    string sni = DictStr(tls, "server_name");
                    if (sni.Length > 0) map.Children[new YamlScalarNode("servername")] = QuotedScalar(sni);
                    var utls = DictObj(tls, "utls");
                    if (utls != null && DictBool(utls, "enabled"))
                    {
                        string fp = DictStr(utls, "fingerprint");
                        if (fp.Length > 0) map.Children[new YamlScalarNode("client-fingerprint")] = QuotedScalar(fp);
                    }
                    var reality = DictObj(tls, "reality");
                    if (reality != null && DictBool(reality, "enabled"))
                    {
                        var ro = new YamlMappingNode();
                        string pk = DictStr(reality, "public_key");
                        string sid = DictStr(reality, "short_id");
                        if (pk.Length > 0) ro.Children[new YamlScalarNode("public-key")] = QuotedScalar(pk);
                        ro.Children[new YamlScalarNode("short-id")] = QuotedScalar(sid);
                        map.Children[new YamlScalarNode("reality-opts")] = ro;
                    }
                }
                return map;
            }
            if (type == "trojan")
            {
                string pwd = DictStr(ob, "password");
                if (pwd.Length == 0) return null;
                map.Children[new YamlScalarNode("name")] = QuotedScalar(name);
                map.Children[new YamlScalarNode("type")] = QuotedScalar("trojan");
                map.Children[new YamlScalarNode("server")] = QuotedScalar(server);
                map.Children[new YamlScalarNode("port")] = PlainScalar(port.ToString());
                map.Children[new YamlScalarNode("password")] = QuotedScalar(pwd);
                map.Children[new YamlScalarNode("udp")] = PlainScalar("true");
                map.Children[new YamlScalarNode("skip-cert-verify")] = PlainScalar("false");
                AppendSingboxTransport(map, ob);
                var tls = DictObj(ob, "tls");
                if (tls != null)
                {
                    string sni = DictStr(tls, "server_name");
                    if (sni.Length > 0) map.Children[new YamlScalarNode("sni")] = QuotedScalar(sni);
                    var utls = DictObj(tls, "utls");
                    if (utls != null && DictBool(utls, "enabled"))
                    {
                        string fp = DictStr(utls, "fingerprint");
                        if (fp.Length > 0) map.Children[new YamlScalarNode("client-fingerprint")] = QuotedScalar(fp);
                    }
                }
                return map;
            }
            if (type == "vmess")
            {
                string uuid = DictStr(ob, "uuid");
                if (uuid.Length == 0) return null;
                string cipher = DictStr(ob, "security");
                if (cipher.Length == 0) cipher = "auto";
                map.Children[new YamlScalarNode("name")] = QuotedScalar(name);
                map.Children[new YamlScalarNode("type")] = QuotedScalar("vmess");
                map.Children[new YamlScalarNode("server")] = QuotedScalar(server);
                map.Children[new YamlScalarNode("port")] = PlainScalar(port.ToString());
                map.Children[new YamlScalarNode("uuid")] = QuotedScalar(uuid);
                map.Children[new YamlScalarNode("alterId")] = PlainScalar(Math.Max(0, DictInt(ob, "alter_id")).ToString());
                map.Children[new YamlScalarNode("cipher")] = QuotedScalar(cipher);
                map.Children[new YamlScalarNode("udp")] = PlainScalar("true");
                AppendSingboxTransport(map, ob);
                var tls = DictObj(ob, "tls");
                if (tls != null && DictBool(tls, "enabled"))
                {
                    map.Children[new YamlScalarNode("tls")] = PlainScalar("true");
                    map.Children[new YamlScalarNode("skip-cert-verify")] = PlainScalar("false");
                    string sni = DictStr(tls, "server_name");
                    if (sni.Length > 0) map.Children[new YamlScalarNode("servername")] = QuotedScalar(sni);
                }
                return map;
            }
            if (type == "shadowsocks")
            {
                string method = DictStr(ob, "method");
                string pwd = DictStr(ob, "password");
                if (method.Length == 0 || pwd.Length == 0) return null;
                map.Children[new YamlScalarNode("name")] = QuotedScalar(name);
                map.Children[new YamlScalarNode("type")] = QuotedScalar("ss");
                map.Children[new YamlScalarNode("server")] = QuotedScalar(server);
                map.Children[new YamlScalarNode("port")] = PlainScalar(port.ToString());
                map.Children[new YamlScalarNode("cipher")] = QuotedScalar(method);
                map.Children[new YamlScalarNode("password")] = QuotedScalar(pwd);
                map.Children[new YamlScalarNode("udp")] = PlainScalar("true");
                return map;
            }
            if (type == "hysteria2")
            {
                string pwd = DictStr(ob, "password");
                if (pwd.Length == 0) return null;
                map.Children[new YamlScalarNode("name")] = QuotedScalar(name);
                map.Children[new YamlScalarNode("type")] = QuotedScalar("hysteria2");
                map.Children[new YamlScalarNode("server")] = QuotedScalar(server);
                map.Children[new YamlScalarNode("port")] = PlainScalar(port.ToString());
                map.Children[new YamlScalarNode("password")] = QuotedScalar(pwd);
                map.Children[new YamlScalarNode("skip-cert-verify")] = PlainScalar("false");
                var tls = DictObj(ob, "tls");
                if (tls != null)
                {
                    string sni = DictStr(tls, "server_name");
                    if (sni.Length > 0) map.Children[new YamlScalarNode("sni")] = QuotedScalar(sni);
                }
                return map;
            }
            return null;
        }

        public static ParsedYamlInfo ExtractBlueberryNodesFromDir(string dir)
        {
            var info = new ParsedYamlInfo();
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return info;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            string[] files;
            try { files = Directory.GetFiles(dir, "*.json").OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray(); }
            catch { return info; }

            foreach (var f in files)
            {
                string fn = Path.GetFileName(f);
                if (fn.Equals("guiNConfig.json", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    var fi = new FileInfo(f);
                    if (fi.Length == 0 || fi.Length > 512 * 1024) continue;
                    var root = Json.DeserializeObject(File.ReadAllText(f, Encoding.UTF8)) as Dictionary<string, object>;
                    if (root == null) continue;

                    var outbounds = new List<Dictionary<string, object>>();
                    if (root.ContainsKey("outbounds") && root["outbounds"] is object[])
                    {
                        foreach (var item in (object[])root["outbounds"])
                        {
                            var d = item as Dictionary<string, object>;
                            if (d != null) outbounds.Add(d);
                        }
                    }
                    else
                    {
                        outbounds.Add(root);
                    }

                    foreach (var ob in outbounds)
                    {
                        string rawTag = DictStr(ob, "tag");
                        if (rawTag.Length > 0 && (JunkNodeRe.IsMatch(rawTag) || ExhaustedHintRe.IsMatch(rawTag)))
                        {
                            if ((QuotaHintRe.IsMatch(rawTag) || ExhaustedHintRe.IsMatch(rawTag)) && !info.QuotaHints.Contains(rawTag))
                            {
                                info.QuotaHints.Add(rawTag);
                                if (ExhaustedHintRe.IsMatch(rawTag)) info.QuotaExhausted = true;
                            }
                            continue;
                        }
                        string name;
                        var mihomoMap = ConvertSingboxOutboundToMihomo(ob, out name);
                        if (mihomoMap == null || !seen.Add(name)) continue;
                        var block = new StringBuilder("  - ");
                        EmitNode(mihomoMap, block, 0);
                        var spec = CountryCatalog.Detect(name);
                        info.Nodes.Add(new ParsedNode
                        {
                            Name = name,
                            RawYamlBlock = block.ToString(),
                            CountryCode = spec.Code,
                            CountryName = spec.Name,
                            AiRisk = spec.AiRisk,
                            Tier = DetectTier(name)
                        });
                    }
                }
                catch { }
            }

            info.Nodes.Sort((a, b) =>
            {
                int c = CountryCatalog.GetOrder(a.CountryCode).CompareTo(CountryCatalog.GetOrder(b.CountryCode));
                if (c != 0) return c;
                c = NodeSortRank(a).CompareTo(NodeSortRank(b));
                return c != 0 ? c : string.Compare(a.Name, b.Name, StringComparison.Ordinal);
            });
            return info;
        }

        static VpnChannelDto BerryChannel(Func<VpnSubSourceDto, bool> isActiveDto, string activeChannelId)
        {
            string guiDir = FindBlueberryGuiConfigsDir();
            bool isRunning = IsProcessRunning("blueberryVPN", "blueberrycore");
            if (!string.IsNullOrEmpty(guiDir))
            {
                var parsed = ExtractBlueberryNodesFromDir(guiDir);
                if (parsed.Nodes.Count > 0)
                {
                    string updated = "";
                    try
                    {
                        var latest = Directory.GetFiles(guiDir, "*.json")
                            .Where(f => !Path.GetFileName(f).Equals("guiNConfig.json", StringComparison.OrdinalIgnoreCase))
                            .Select(f => File.GetLastWriteTime(f))
                            .DefaultIfEmpty(DateTime.MinValue)
                            .Max();
                        if (latest != DateTime.MinValue) updated = latest.ToString("yyyy-MM-dd HH:mm");
                    }
                    catch { }

                    var sub = new VpnSubSourceDto
                    {
                        id = "blueberry:" + guiDir,
                        channel_id = "blueberry",
                        channel_name = "蓝莓加速",
                        name = "蓝莓加速 · 全部节点",
                        label = "蓝莓加速 · 全部节点",
                        type = "blueberry_dir",
                        path = guiDir,
                        node_count = parsed.Nodes.Count,
                        countries_preview = BuildCountryPreview(parsed.Nodes),
                        quota_hints = parsed.QuotaHints,
                        quota_exhausted = parsed.QuotaExhausted,
                        updated_at = updated,
                        running = isRunning,
                        priority = 25 + (isRunning ? -10 : 0)
                    };
                    AddOptions(sub, parsed);
                    sub.active = isActiveDto(sub);
                    return new VpnChannelDto
                    {
                        id = "blueberry",
                        name = "蓝莓加速",
                        kind = "client",
                        running = isRunning,
                        active = sub.active || activeChannelId.Equals("blueberry", StringComparison.OrdinalIgnoreCase),
                        healthy_count = sub.quota_exhausted ? 0 : 1,
                        total_count = 1,
                        sources = new List<VpnSubSourceDto> { sub }
                    };
                }
            }

            if (!File.Exists(BerryExe) || !File.Exists(BerryConfig)) return null;
            var fallbackSub = new VpnSubSourceDto { id=Berry, channel_id="blueberry", channel_name="蓝莓加速",
                name="蓝莓加速 · 浏览器专用", type="browser_only", node_count=1, priority=999 };
            fallbackSub.exits.Add(new ExitOption {id=Berry,name="蓝莓加速",country=""});
            return new VpnChannelDto {id="blueberry",name="蓝莓加速",kind="browser_only",
                total_count=1, sources=new List<VpnSubSourceDto>{fallbackSub}};
        }

        string BerryPassword { get { return Key("local-berry-" + _controllerSecret); } }

        bool StartBerry()
        {
            lock (_berryLock)
            {
                if (_berry != null && !_berry.HasExited) return true;
                try
                {
                    if (!File.Exists(BerryConfig) || !File.Exists(BerryExe)) return false;
                    if (ProxyGuard.IsPortOpen(BerryPort, 120)) return false;
                    using (var hash = SHA256.Create())
                    using (var file = File.OpenRead(BerryExe))
                        if (BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "") !=
                            "5E60B6A768E0EE269E272501735ED98AC86A33FF3807D8A800EB8AFEC505B9D1")
                        { _berryState = "蓝莓内核版本已变化，请重新核对"; return false; }
                    var raw = Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(BerryConfig));
                    var outbound = ((System.Collections.IEnumerable)raw["outbounds"]).Cast<Dictionary<string, object>>()
                        .Single(x => (string)x["tag"]=="proxy" && (string)x["type"]=="vless");
                    var tls = (Dictionary<string,object>)outbound["tls"];
                    if (!tls.ContainsKey("reality") || !Convert.ToBoolean(tls["enabled"])) return false;
                    tls["insecure"]=false;
                    string transport = TransportInterface();
                    if (transport != null) outbound["bind_interface"] = transport;
                    // Never load the original TUN, auto-route, DNS or system proxy directives.
                    var config = new {
                        log = new { disabled=true },
                        inbounds = new[]{ new { type="mixed",listen="127.0.0.1",listen_port=BerryPort,
                            users=new[]{new {username="local",password=BerryPassword}} } },
                        outbounds=new[]{outbound}, route=new {final="proxy"}
                    };
                    var psi = new ProcessStartInfo(BerryExe,"run -c stdin") {
                        UseShellExecute=false, CreateNoWindow=true, RedirectStandardInput=true,
                        RedirectStandardError=true, RedirectStandardOutput=true, WorkingDirectory=AppMeta.BaseDir
                    };
                    _berry = Process.Start(psi);
                    _berry.BeginErrorReadLine();
                    _berry.BeginOutputReadLine();
                    byte[] bytes = Encoding.UTF8.GetBytes(Json.Serialize(config));
                    using (var input = _berry.StandardInput.BaseStream) input.Write(bytes,0,bytes.Length);
                    if (WaitForPort(BerryPort,3000) && !_berry.HasExited) return true;
                }
                catch { }
                StopBerry();
                return false;
            }
        }

        void StopBerry()
        {
            lock (_berryLock)
            {
                if (_berry == null) return;
                try { if (!_berry.HasExited) { _berry.Kill(); _berry.WaitForExit(2000); } } catch { }
                _berry.Dispose();
                _berry = null;
            }
        }

        bool NeedsBerry()
        {
            return _routerCfg.route_lines.Any(l => l.exit_id == Berry) || _routerCfg.app_rules.Any(a => a.target == Berry);
        }

        public string CheckBerry()
        {
            lock (_cfgLock)
            {
                _berryState = "正在检测";
                if (!StartBerry())
                {
                    if (_berryState == "正在检测") _berryState = "内核未能启动或专用端口被占用";
                    return _berryState;
                }
                try
                {
                    var req = (HttpWebRequest)WebRequest.Create("https://www.gstatic.com/generate_204");
                    req.Proxy = new WebProxy("http://127.0.0.1:"+BerryPort) { Credentials=new NetworkCredential("local",BerryPassword) };
                    req.KeepAlive=false;
                    req.AllowAutoRedirect=false;
                    req.ReadWriteTimeout=req.Timeout=6500;
                    using (var res = (HttpWebResponse)req.GetResponse())
                        if ((int)res.StatusCode == 204) { _berryState="网页检测通过"; return ""; }
                }
                catch { }
                finally { if (!NeedsBerry()) StopBerry(); }
                _berryState="网页检测失败，请更新蓝莓线路后重试";
                return _berryState;
            }
        }

        public string SetLineExit(string id, string choice)
        {
            lock (_cfgLock)
            {
                var line = _routerCfg.route_lines.FirstOrDefault(x => x.id == id);
                if (line == null) return "没有找到这条线路";
                if (!string.IsNullOrEmpty(choice))
                {
                    if (choice == Berry && id != BrowserGroup) return "蓝莓加速仅用于浏览器组";
                    var option = DiscoverChannels().SelectMany(x=>x.sources).SelectMany(x=>x.exits).FirstOrDefault(x=>x.id==choice);
                    if (option == null) return "通道不可用，请刷新后重试";
                    if (line.country == "ANY" && option.ai_risk) return "请先明确指定该地区";
                    if (!string.IsNullOrEmpty(option.country) && line.country != "ANY" && option.country != line.country)
                        return "请选择同国家节点，或先在线路设置中更改国家";
                }
                return ChangeConfig(() => { line.exit_id = choice ?? ""; return ""; }, false);
            }
        }

        // General-Proxy is constructed first. A browser override must never alter the catch-all.
        string BuildExits(Dictionary<string,List<string>> pools, List<string> blocks,
            Dictionary<string,ParsedNode> nodes, HashSet<string> available, bool attaching)
        {
            var wanted = new HashSet<string>(_routerCfg.route_lines.Select(l=>l.exit_id).Where(x=>!string.IsNullOrEmpty(x)));
            foreach (var rule in _routerCfg.app_rules)
                if (rule.target.StartsWith("Exit-",StringComparison.Ordinal)) wanted.Add(rule.target);
            if (wanted.Count == 0) return "";
            var options = DiscoverChannels().SelectMany(c=>c.sources).SelectMany(s=>s.exits).ToList();
            var transport = TransportInterface();
            foreach (string key in wanted)
            {
                var option = options.FirstOrDefault(o=>o.id==key);
                if (option == null || nodes.ContainsKey(key)) continue;
                if (key == Berry)
                {
                    if (!attaching && !StartBerry()) continue;
                    blocks.Add("  - {name: "+Berry+", type: http, server: 127.0.0.1, port: " + BerryPort +
                        ", username: local, password: " + YamlQuote(BerryPassword) + "}");
                }
                else if (option.node != null) blocks.Add(RenameNode(option.node,key,transport));
                else continue;
                available.Add(key);
                nodes[key] = new ParsedNode { Name=key,CountryCode=option.country ?? "OTHER",Tier="std" };
            }
            foreach (var line in _routerCfg.route_lines.Where(x=>!string.IsNullOrEmpty(x.exit_id)))
            {
                if (line.exit_id == Berry && line.id != BrowserGroup) return "蓝莓加速只允许浏览器组使用";
                ParsedNode n;
                bool valid = available.Contains(line.exit_id) && nodes.TryGetValue(line.exit_id,out n)
                    && (string.IsNullOrEmpty(n.CountryCode) || line.country == "ANY" || line.country == n.CountryCode);
                pools[line.id] = new List<string>{valid ? line.exit_id : "REJECT"};
            }
            return "";
        }

        readonly object _statsLock = new object();
        long _rx, _tx;
        DateTime _sample;
        double _down, _up;
        void SampleTraffic(Dictionary<string,object> data)
        {
            if (data == null || !data.ContainsKey("downloadTotal") || !data.ContainsKey("uploadTotal")) return;
            lock (_statsLock)
            {
                var now=DateTime.UtcNow;
                long rx=Convert.ToInt64(data["downloadTotal"]), tx=Convert.ToInt64(data["uploadTotal"]);
                double elapsed=(now-_sample).TotalSeconds;
                if (_sample != default(DateTime) && elapsed<0.7) return;
                _down=(_sample == default(DateTime) ? 0 : Math.Max(0,rx-_rx)/elapsed);
                _up=(_sample == default(DateTime) ? 0 : Math.Max(0,tx-_tx)/elapsed);
                _sample=now; _rx=rx; _tx=tx;
            }
        }
        public object Traffic()
        {
            lock (_statsLock) return new {down=(long)_down,up=(long)_up,valid=(DateTime.UtcNow-_sample).TotalSeconds<10};
        }
    }
}
