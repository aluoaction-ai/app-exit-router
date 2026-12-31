using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using YamlDotNet.RepresentationModel;

namespace AppExitRouter
{
    public partial class ProxyEngine
    {
        const string TunDevice = "IPExitTun";
        string _baseYaml;
        volatile string _tunMode = "off";
        public string TunMode { get { return _tunMode; } }
        public static bool IsAdmin
        {
            get
            {
                using (var identity = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        internal static bool IsTunnel(string name, string description, NetworkInterfaceType type)
        {
            return type == NetworkInterfaceType.Tunnel || type == NetworkInterfaceType.Ppp ||
                Regex.IsMatch(name + " " + description,
                    @"wintun|wireguard|tailscale|zerotier|openvpn|tap-windows|tun(nel)?\b|vpn\b|clash|mihomo|sing-box",
                    RegexOptions.IgnoreCase);
        }

        static bool DeviceUp()
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(i =>
                i.OperationalStatus == OperationalStatus.Up && i.Name.Equals(TunDevice, StringComparison.OrdinalIgnoreCase));
        }

        static string Conflict(bool allowOwn)
        {
            foreach (var i in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (i.OperationalStatus != OperationalStatus.Up) continue;
                if (allowOwn && i.Name.Equals(TunDevice, StringComparison.OrdinalIgnoreCase)) continue;
                if (IsTunnel(i.Name, i.Description, i.NetworkInterfaceType)) return i.Name;
            }
            return "";
        }

        // The on-disk config always stays TUN-free. Only the authenticated PUT payload gets this overlay.
        internal static string WithTun(string yaml, string mode)
        {
            if (mode == "off") return yaml;
            if (mode != "antigravity" && mode != "global") throw new ArgumentException("未知 TUN 模式");
            bool scoped = mode == "antigravity";
            int at = yaml.IndexOf("\nrules:", StringComparison.Ordinal);
            if (at < 0) throw new ArgumentException("缺少规则");
            var rules = ReadList(yaml.Substring(at + 1), "rules").Cast<YamlScalarNode>().Select(x => x.Value).ToList();
            if (rules.Count == 0) throw new ArgumentException("没有可用规则");
            const string prefix = "PROCESS-NAME,Antigravity.exe,";
            string app = rules.FirstOrDefault(x => x.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
            string target = app == null ? "Gemini-Direct" : app.Substring(prefix.Length);
            if (scoped && (target == "REJECT" || target == "DIRECT" || target.Length == 0))
                throw new InvalidOperationException("请先将 Antigravity 的软件规则设为可用专线");
            if (scoped)
            {
                var group = ReadList(yaml, "proxy-groups").OfType<YamlMappingNode>()
                    .FirstOrDefault(g => Value(g, "name") == target);
                if (group != null)
                {
                    var choices = Field(group,"proxies") as YamlSequenceNode;
                    if (choices == null || !choices.Children.Any() || choices.Children.First().ToString() == "REJECT")
                        throw new InvalidOperationException("Antigravity 专线缺少固定节点，请先手动选择");
                }
            }
            var sb = new StringBuilder(yaml.Substring(0, at + 1));
            if (!scoped && !yaml.Contains("\n  fallback:"))
            {
                int proxies = yaml.IndexOf("\nproxies:", StringComparison.Ordinal);
                if (proxies < 0) throw new ArgumentException("缺少节点");
                var fallback = new StringBuilder();
                AppendGlobalDnsFallback(fallback, rules.Contains("GEOIP,CN,DIRECT"));
                sb.Insert(proxies + 1, fallback.ToString());
            }
            sb.AppendLine("tun:");
            sb.AppendLine("  enable: true");
            sb.AppendLine("  device: " + TunDevice);
            sb.AppendLine("  stack: mixed");
            sb.AppendLine("  auto-route: true");
            sb.AppendLine("  auto-detect-interface: true");
            sb.AppendLine("  strict-route: false");
            sb.AppendLine("  route-exclude-address: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16]");
            sb.AppendLine("  dns-mode: " + (scoped ? "disabled" : "hijack"));
            sb.AppendLine(scoped ? "  dns-hijack: []" : "  dns-hijack: ['any:53', 'tcp://any:53']");
            if (!scoped)
            {
                sb.AppendLine("sniffer:");
                sb.AppendLine("  enable: true");
                sb.AppendLine("  parse-pure-ip: true");
                sb.AppendLine("  override-destination: true");
                sb.AppendLine("  sniff:");
                sb.AppendLine("    TLS: {ports: [443, 8443]}");
                sb.AppendLine("    HTTP: {ports: [80, 8080]}");
                sb.AppendLine("    QUIC: {ports: [443]}");
            }
            sb.AppendLine("rules:");
            Action<string> add = r => sb.AppendLine("  - " + YamlQuote(r));
            // Restrict only TUN ingress. HTTP/SOCKS clients retain their existing rules.
            const string helper = @"PROCESS-PATH-REGEX,(?i).*\\Antigravity\\resources\\bin\\(language_server(_windows_x64)?|agy-desktop-helper)\.exe$";
            int first = rules.TakeWhile(r => r.StartsWith("IP-CIDR,") || r == "DOMAIN-SUFFIX,local,DIRECT").Count();
            foreach (string rule in rules.Take(first)) add(rule);
            if (scoped)
            {
                add("AND,((IN-TYPE,TUN),(PROCESS-NAME,Antigravity.exe))," + target);
                add("AND,((IN-TYPE,TUN),(" + helper + "))," + target);
                add("IN-TYPE,TUN,DIRECT");
            }
            else
            {
                add("AND,((IN-TYPE,TUN),(" + helper + "))," + target);
            }
            bool inherit = true;
            foreach (string rule in rules.Skip(first))
            {
                // Helpers that already use the system proxy follow explicit app rules first.
                if (inherit && rule.StartsWith("DOMAIN-SUFFIX,openai.com,"))
                {
                    add(helper + "," + target);
                    inherit = false;
                }
                add(rule);
            }
            return sb.ToString();
        }

        bool TunConfirmed(bool expected)
        {
            for (int n = 0; n < 12; ++n)
            {
                var status = Json.Deserialize<Dictionary<string, object>>(MihomoApi("/configs", "GET", null, 1500));
                object value;
                if (status.TryGetValue("tun", out value))
                {
                    var tun = value as Dictionary<string, object>;
                    if (tun != null && tun.ContainsKey("enable") && Convert.ToBoolean(tun["enable"]) == expected &&
                        (!expected || (tun.ContainsKey("device") && Convert.ToString(tun["device"]) == TunDevice)) &&
                        DeviceUp() == expected) return true;
                }
                Thread.Sleep(150);
            }
            return false;
        }

        bool ApplyRuntime(string yaml, string mode)
        {
            try
            {
                if (!HotReloadMihomo(WithTun(yaml, mode))) return false;
                return mode == "off" && _tunMode == "off" || TunConfirmed(mode != "off");
            }
            catch (Exception ex) { Logger.Info("验证 TUN 失败: " + ex.GetType().Name); return false; }
        }

        void MonitorTun()
        {
            if (_tunMode == "off") return;
            lock (_cfgLock)
            {
                if (_tunMode == "off" || _tunMode == "unknown" || !ProxyGuard.OwnsCore()) return;
                if (!DeviceUp() || Conflict(true) != "")
                {
                    string result = SetTunMode("off");
                    Logger.Info(result == "" ? "网卡失效或检测到其他隧道，已关闭本程序的 TUN" : result);
                }
            }
        }

        public string SetTunMode(string mode)
        {
            if (AppMeta.Trial && mode != "off") return "试用版不改变系统网卡";
            lock (_cfgLock)
            {
                if (mode != "off" && mode != "antigravity" && mode != "global") return "未知 TUN 模式";
                if (mode == "off" && _tunMode == "off") return "";
                if (string.IsNullOrEmpty(_baseYaml) || !ProxyGuard.OwnsCore()) return "请先连接本机代理内核";
                if (mode != "off")
                {
                    if (_guard.Paused || !_guard.Ready) return "请先打开代理并确认专线可用";
                    if (!IsAdmin) return "请彻底退出稳定器，再右键以管理员身份运行";
                    if (_tunMode == "unknown") return "请先关闭并确认 TUN 已释放";
                    try
                    {
                        string conflict = Conflict(_tunMode != "off");
                        if (conflict != "") return "请先关闭其他隧道网卡：" + conflict;
                        WithTun(_baseYaml, mode);
                    }
                    catch (InvalidOperationException ex) { return ex.Message; }
                    catch { return "无法确认网卡或规则，未启用 TUN"; }
                }
                string previous = _tunMode;
                _tunMode = "unknown";
                if (ApplyRuntime(_baseYaml, mode))
                {
                    _tunMode = mode;
                    Logger.Info("TUN 模式: " + mode);
                    return "";
                }
                string restore = mode == "off" ? "off" : previous;
                if (ApplyRuntime(_baseYaml, restore))
                {
                    _tunMode = restore;
                    return mode == "off" ? "" : "未能确认 TUN 网卡，已恢复原模式。请检查内核权限与驱动";
                }
                return "无法确认 TUN 状态，请重启内置代理内核或彻底退出稳定器";
            }
        }
    }
}
