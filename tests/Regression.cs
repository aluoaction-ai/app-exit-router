using System;
using System.IO;
using System.Linq;
using System.Net;
using AppExitRouter;
class Regression
{
    static void Check(bool ok, string name)
    {
        if (!ok) throw new Exception(name);
        Console.WriteLine("PASS " + name);
    }
    static string Node(string name)
    {
        return "  - {name: '" + name + "', server: 127.0.0.1, type: http, port: 1}\n";
    }
    static bool Active(string name)
    {
        return GroupNow("GPT-Direct", name);
    }
    static bool GroupNow(string group, string name)
    {
        using (var wc = new WebClient { Proxy = null, Encoding = System.Text.Encoding.UTF8 })
        {
            wc.Headers[HttpRequestHeader.Authorization] = "Bearer " + File.ReadLines(AppMeta.ConfigPath).First(x => x.StartsWith("secret: ")).Substring(8);
            return wc.DownloadString("http://127.0.0.1:" + AppMeta.MihomoApiPort + "/proxies/" + Uri.EscapeDataString(group)).Contains("\"now\":\"" + name + "\"");
        }
    }
    sealed class MockUpstreamProxy : IDisposable
    {
        readonly System.Net.Sockets.TcpListener _listener;
        readonly string _tag;
        readonly object _lock = new object();
        readonly System.Collections.Generic.List<string> _hosts = new System.Collections.Generic.List<string>();
        volatile bool _stop;
        public int Port { get { return ((IPEndPoint)_listener.LocalEndpoint).Port; } }
        public MockUpstreamProxy(string tag)
        {
            _tag = tag;
            _listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            var t = new System.Threading.Thread(Loop) { IsBackground = true };
            t.Start();
        }
        public void ClearHosts() { lock (_lock) { _hosts.Clear(); } }
        public bool SawHost(string needle)
        {
            lock (_lock)
            {
                return _hosts.Any(h => h.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0);
            }
        }
        void Loop()
        {
            while (!_stop)
            {
                try
                {
                    var cli = _listener.AcceptTcpClient();
                    System.Threading.ThreadPool.QueueUserWorkItem(_ => Handle(cli));
                }
                catch { if (_stop) break; }
            }
        }
        void Handle(System.Net.Sockets.TcpClient cli)
        {
            using (cli)
            {
                try
                {
                    cli.ReceiveTimeout = 2500;
                    cli.SendTimeout = 2500;
                    var st = cli.GetStream();
                    byte[] buf = new byte[4096];
                    int n = st.Read(buf, 0, buf.Length);
                    if (n <= 0) return;
                    string first = System.Text.Encoding.ASCII.GetString(buf, 0, n);
                    string line1 = first.Split('\n')[0].Trim();
                    lock (_lock) { _hosts.Add(line1); }
                    if (first.StartsWith("CONNECT ", StringComparison.OrdinalIgnoreCase))
                    {
                        byte[] est = System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                        st.Write(est, 0, est.Length);
                        st.Flush();
                        int n2 = st.Read(buf, 0, buf.Length);
                        if (n2 <= 0) return;
                    }
                    string body = "VIA_VPN:" + _tag;
                    byte[] resp = System.Text.Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: " + body.Length + "\r\n\r\n" + body);
                    st.Write(resp, 0, resp.Length);
                    st.Flush();
                }
                catch { }
            }
        }
        public void Dispose() { _stop = true; try { _listener.Stop(); } catch { } }
    }
    static string ProxyHttpGet(string url)
    {
        try
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Proxy = new WebProxy("http://127.0.0.1:" + AppMeta.ProxyPort);
            req.Timeout = 4000;
            req.ReadWriteTimeout = 4000;
            req.KeepAlive = false;
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(resp.GetResponseStream(), System.Text.Encoding.UTF8))
                return sr.ReadToEnd();
        }
        catch (WebException ex)
        {
            if (ex.Response != null)
            {
                try { ex.Response.Close(); } catch { }
            }
            return "ERR:" + ex.Status;
        }
        catch (Exception ex) { return "ERR:" + ex.GetType().Name; }
    }
    static string ApiPost(string path, string jsonBody)
    {
        using (var wc = new WebClient { Proxy = null, Encoding = System.Text.Encoding.UTF8 })
        {
            wc.Headers["X-Requested-With"] = "IPExitStabilizer";
            wc.Headers[HttpRequestHeader.ContentType] = "application/json; charset=utf-8";
            return wc.UploadString("http://127.0.0.1:" + AppMeta.UiPort + path, "POST", jsonBody);
        }
    }
    static string ApiGet(string path)
    {
        using (var wc = new WebClient { Proxy = null, Encoding = System.Text.Encoding.UTF8 })
        {
            return wc.DownloadString("http://127.0.0.1:" + AppMeta.UiPort + path);
        }
    }
    static void ValidateTun(string yaml, string mode)
    {
        var payload = ProxyEngine.WithTun(yaml,mode);
        Check(payload.Contains("device: IPExitTun") && payload.Contains("auto-route: true") &&
            !payload.Contains("type: url-test") && !payload.Contains("type: fallback") &&
            payload.Contains("PROCESS-PATH-REGEX") && payload.Contains("language_server"),mode+" TUN config");
        if (mode == "antigravity")
        {
            int boundary = payload.IndexOf("IN-TYPE,TUN,DIRECT");
            int route = payload.IndexOf("AND,((IN-TYPE,TUN),(PROCESS-NAME,Antigravity.exe)),Gemini-Direct");
            Check(route > 0 && boundary > route && boundary < payload.IndexOf("PROCESS-NAME,ChatGPT.exe,")
                && boundary < payload.IndexOf("DOMAIN-SUFFIX,google.com,") && payload.Contains("dns-mode: disabled"),
                "TUN allowlist precedes HTTP/SOCKS rules");
        }
        else Check(!payload.Contains("IN-TYPE,TUN,DIRECT") && payload.Contains("dns-mode: hijack")
            && payload.Contains("fallback-filter:") && payload.Contains("MATCH,General-Proxy"), "global rules");
        string path = Path.Combine(AppMeta.BaseDir,"check-"+mode+".yaml");
        File.WriteAllText(path,payload);
        var psi = new System.Diagnostics.ProcessStartInfo(ProxyEngine.FindMihomoExecutable(),
            "-t -d \""+ AppMeta.DataDir +"\" -f \""+ path +"\"") { UseShellExecute=false, CreateNoWindow=true };
        using (var p = System.Diagnostics.Process.Start(psi))
        {
            if (!p.WaitForExit(20000)) { p.Kill(); throw new Exception("config timeout"); }
            Check(p.ExitCode == 0,mode+" mihomo -t");
        }
    }
    static int Main()
    {
        if (AppMeta.ProxyPort == 7891 || AppMeta.UiPort == 19092 || AppMeta.MihomoApiPort == 19091 ||
            File.Exists(AppMeta.RulesPath) || ProxyGuard.IsPortOpen(AppMeta.ProxyPort) ||
            ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort) || ProxyGuard.IsPortOpen(AppMeta.UiPort)) return 2;
        if (RouteMaintenanceTests.Main() != 0) return 3;
        Check(StateStore.DefaultAppRules().Count(r => r.process == "quark.exe" && r.target == "Browser-JP-Direct") == 1, "Quark default browser line");
        var prior = new RouterConfig {route_lines=StateStore.DefaultRouteLines(),app_rules=StateStore.DefaultAppRules()};
        prior.app_rules.RemoveAll(r=>r.process=="quark.exe");
        StateStore.ApplyBrowserUpgrade(prior);
        Check(prior.app_rules.Count(r=>r.process=="quark.exe")==1,"upgrade existing browser group");
        prior.app_rules.RemoveAll(r=>r.process=="quark.exe");
        StateStore.ApplyBrowserUpgrade(prior);
        Check(!prior.app_rules.Any(r=>r.process=="quark.exe"),"preserve later deletion");
        prior.quark_defaults_v190=false;
        prior.app_rules.Add(new AppRouteRule {process="QUARK.EXE",target="DIRECT"});
        StateStore.ApplyBrowserUpgrade(prior);
        Check(prior.app_rules.Single(r=>r.process.ToLowerInvariant()=="quark.exe").target=="DIRECT","preserve custom Quark");
        var classify = typeof(ProxyEngine).GetMethod("Browser",System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Check((bool)classify.Invoke(null,new object[]{"QuArK.EXE"}) && !(bool)classify.Invoke(null,new object[]{"QuarkCloudDrive.exe"}), "classify Quark browser only");
        var guard = new ProxyGuard(); // never start the registry watcher
        var engine = new ProxyEngine(guard);
        try
        {
            var p = ProxyEngine.ExtractNodesAndHintsFromYaml("proxies: # top\n- name: 'JP, A: 1'\n  type: http\n  server: 127.0.0.1\n  port: 1\n  alpn:\n    - h2\n    - http/1.1\nproxy-groups:\n- name: ignore\n");
            Check(p.Nodes.Count == 1 && p.Nodes[0].Name == "JP, A: 1" && p.Nodes[0].RawYamlBlock.Contains("http/1.1"), "nested list, punctuation");
            Check(ProxyEngine.ExtractNodesFromYaml("{\"proxies\":[{\"name\":\"US 1\",\"server\":\"127.0.0.1\",\"port\":1,\"type\":\"http\"}]}").Count == 1, "flow JSON");
            var hive = Path.Combine(AppMeta.BaseDir,"test-private.dat");
            using (var root = CodexRepair.OpenPrivate(hive))
            {
                using (var key = root.CreateSubKey(CodexRepair.KeyPath))
                {
                    key.SetValue("ProxyEnable",0);
                    key.SetValue("ProxyServer","127.0.0.1:9999");
                    Check(!CodexRepair.ClearDisabledOverride(root),"preserve other app proxy");
                    key.SetValue("ProxyServer",AppMeta.ProxyAddr);
                    key.SetValue("AutoConfigURL","https://example.invalid/");
                    Check(!CodexRepair.ClearDisabledOverride(root),"preserve PAC");
                    key.DeleteValue("AutoConfigURL");
                    key.SetValue("ProxyOverride","keep");
                    Check(CodexRepair.ClearDisabledOverride(root) && key.GetValue("ProxyEnable")==null &&
                        (string)key.GetValue("ProxyOverride")=="keep" && (string)key.GetValue("ProxyServer")==AppMeta.ProxyAddr &&
                        !CodexRepair.ClearDisabledOverride(root),"private hive repair only once");
                }
            }
            // Offline offreg.dll repair tests (including Windows 11 MSIX Helium v1.6 flags=0x2 differencing hive)
            var offDir = Path.Combine(AppMeta.BaseDir, "codex-offline-test");
            Directory.CreateDirectory(offDir);
            var offHive = Path.Combine(offDir, "User.dat");
            using (var root = CodexRepair.OpenPrivate(offHive))
            {
                using (var key = root.CreateSubKey(CodexRepair.KeyPath))
                {
                    key.SetValue("ProxyEnable", 0);
                    key.SetValue("ProxyServer", "127.0.0.1:9999");
                    key.SetValue("ProxyOverride", "keep");
                }
            }
            var bk1 = Path.Combine(AppMeta.BaseDir, "codex-bk1"); Directory.CreateDirectory(bk1);
            Check(!CodexRepair.ClearDisabledOverrideFile(offHive, bk1, false), "offline preserve other app proxy");
            using (var root = CodexRepair.OpenPrivate(offHive))
            using (var key = root.OpenSubKey(CodexRepair.KeyPath, true))
            {
                key.SetValue("ProxyServer", AppMeta.ProxyAddr);
                key.SetValue("AutoConfigURL", "https://example.invalid/");
            }
            var bk2 = Path.Combine(AppMeta.BaseDir, "codex-bk2"); Directory.CreateDirectory(bk2);
            Check(!CodexRepair.ClearDisabledOverrideFile(offHive, bk2, false), "offline preserve PAC");
            using (var root = CodexRepair.OpenPrivate(offHive))
            using (var key = root.OpenSubKey(CodexRepair.KeyPath, true))
            {
                key.DeleteValue("AutoConfigURL");
            }
            // Convert test hive header into a Windows 11 MSIX Helium differencing hive (ver=1.6, flags=0x2)
            byte[] hb = File.ReadAllBytes(offHive);
            Buffer.BlockCopy(BitConverter.GetBytes(6u), 0, hb, 24, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(2u), 0, hb, 0x90, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(CodexRepair.ComputeHeaderChecksum(hb)), 0, hb, 0x1FC, 4);
            File.WriteAllBytes(offHive, hb);
            var bk3 = Path.Combine(AppMeta.BaseDir, "codex-bk3"); Directory.CreateDirectory(bk3);
            Check(CodexRepair.ClearDisabledOverrideFile(offHive, bk3, false), "offline helium v1.6 differencing hive repair");
            var postHdr = CodexRepair.ValidateCleanHiveHeader(offHive);
            Check(postHdr.MajorVersion == 1 && postHdr.MinorVersion == 6 && postHdr.Flags == 2u, "helium v1.6 flags=0x2 preserved");
            var bk4 = Path.Combine(AppMeta.BaseDir, "codex-bk4"); Directory.CreateDirectory(bk4);
            Check(!CodexRepair.ClearDisabledOverrideFile(offHive, bk4, false), "offline helium repair idempotent");
            // Dirty hive (seq1 != seq2) must be rejected safely
            var dirtyHive = Path.Combine(offDir, "Dirty.dat");
            byte[] db = File.ReadAllBytes(offHive);
            uint s1 = BitConverter.ToUInt32(db, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(s1 + 1u), 0, db, 8, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(CodexRepair.ComputeHeaderChecksum(db)), 0, db, 0x1FC, 4);
            File.WriteAllBytes(dirtyHive, db);
            bool dirtyRejected = false;
            var bk5 = Path.Combine(AppMeta.BaseDir, "codex-bk5"); Directory.CreateDirectory(bk5);
            try { CodexRepair.ClearDisabledOverrideFile(dirtyHive, bk5, false); }
            catch (IOException) { dirtyRejected = true; }
            Check(dirtyRejected, "offline rejects dirty uncommitted hive");
            // Newer LOG1 must be rejected safely
            var logTestDir = Path.Combine(AppMeta.BaseDir, "codex-log-test");
            Directory.CreateDirectory(logTestDir);
            var logTestHive = Path.Combine(logTestDir, "User.dat");
            File.Copy(offHive, logTestHive);
            byte[] fakeLog = new byte[512];
            fakeLog[0] = (byte)'r'; fakeLog[1] = (byte)'e'; fakeLog[2] = (byte)'g'; fakeLog[3] = (byte)'f';
            Buffer.BlockCopy(BitConverter.GetBytes(postHdr.Seq1 + 2u), 0, fakeLog, 4, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(postHdr.Seq1 + 2u), 0, fakeLog, 8, 4);
            File.WriteAllBytes(Path.Combine(logTestDir, "User.dat.LOG1"), fakeLog);
            bool newerLogRejected = false;
            var bk6 = Path.Combine(AppMeta.BaseDir, "codex-bk6"); Directory.CreateDirectory(bk6);
            try { CodexRepair.ClearDisabledOverrideFile(logTestHive, bk6, false); }
            catch (IOException) { newerLogRejected = true; }
            Check(newerLogRejected, "offline rejects newer uncommitted LOG1");
            Check(ProxyGuard.ValidateWinInetStructLayout(), "WinINet per-connection struct layout");
            Check(ProxyEngine.ExtractNodesAndHintsFromYaml("proxies:\n"+Node("套餐流量已用完")+Node("US 1")).QuotaExhausted, "mixed exhausted");
            var berryDir = Path.Combine(AppMeta.BaseDir, "berry-fixture");
            Directory.CreateDirectory(berryDir);
            File.WriteAllText(Path.Combine(berryDir, "guiNConfig.json"), "{\"tag\":\"ignore\"}");
            string dummyPubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            File.WriteAllText(Path.Combine(berryDir, "jp1.json"),
                "{\"type\":\"vless\",\"tag\":\"日本(高带宽)\",\"server\":\"198.51.100.10\",\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"flow\":\"xtls-rprx-vision\",\"tls\":{\"enabled\":true,\"insecure\":true,\"server_name\":\"example.org\",\"utls\":{\"enabled\":true,\"fingerprint\":\"firefox\"},\"reality\":{\"enabled\":true,\"public_key\":\"" + dummyPubKey + "\",\"short_id\":\"12345678\"}}}");
            File.WriteAllText(Path.Combine(berryDir, "us1.json"),
                "{\"type\":\"vless\",\"tag\":\"美国(高带宽)\",\"server\":\"198.51.100.11\",\"server_port\":8443,\"uuid\":\"11111111-2222-3333-4444-555555555556\",\"flow\":\"xtls-rprx-vision\",\"tls\":{\"enabled\":true,\"insecure\":true,\"server_name\":\"example.org\",\"utls\":{\"enabled\":true,\"fingerprint\":\"firefox\"},\"reality\":{\"enabled\":true,\"public_key\":\"" + dummyPubKey + "\",\"short_id\":\"deadbeef\"}}}");
            File.WriteAllText(Path.Combine(berryDir, "pk1.json"),
                "{\"type\":\"vless\",\"tag\":\"巴基斯坦\",\"server\":\"198.51.100.12\",\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555557\",\"flow\":\"xtls-rprx-vision\",\"tls\":{\"enabled\":true,\"server_name\":\"example.org\",\"reality\":{\"enabled\":true,\"public_key\":\"" + dummyPubKey + "\",\"short_id\":\"01\"}}}");
            File.WriteAllText(Path.Combine(berryDir, "za1.json"),
                "{\"type\":\"vless\",\"tag\":\"南非\",\"server\":\"198.51.100.13\",\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555558\",\"flow\":\"xtls-rprx-vision\",\"tls\":{\"enabled\":true,\"server_name\":\"example.org\",\"reality\":{\"enabled\":true,\"public_key\":\"" + dummyPubKey + "\",\"short_id\":\"02\"}}}");
            File.WriteAllText(Path.Combine(berryDir, "hk1.json"),
                "{\"type\":\"vless\",\"tag\":\"香港\",\"server\":\"198.51.100.14\",\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555559\",\"flow\":\"xtls-rprx-vision\",\"tls\":{\"enabled\":true,\"server_name\":\"example.org\",\"reality\":{\"enabled\":true,\"public_key\":\"" + dummyPubKey + "\",\"short_id\":\"03\"}}}");
            var bp = ProxyEngine.ExtractBlueberryNodesFromDir(berryDir);
            Check(bp.Nodes.Count == 5 &&
                bp.Nodes.Any(n => n.Name == "日本(高带宽)" && n.CountryCode == "JP" && n.Tier == "core" && n.RawYamlBlock.Contains("\"short-id\": \"12345678\"")) &&
                bp.Nodes.Any(n => n.Name == "巴基斯坦" && n.CountryCode == "PK") &&
                bp.Nodes.Any(n => n.Name == "南非" && n.CountryCode == "ZA") &&
                bp.Nodes.Any(n => n.Name == "香港" && n.CountryCode == "HK" && n.AiRisk), "blueberry multi-node VLESS+REALITY parse");
            foreach (var mode in new[]{"light","dark"})
            {
                StateStore.SaveSettings(new UserSettings {theme=mode});
                Check(StateStore.LoadSettings().theme==mode,mode);
            }
            var path = Path.Combine(AppMeta.BaseDir, "sample.yaml");
            string yaml = "proxies:\n"+Node("US A")+Node("US B")+Node("JP 1");
            File.WriteAllText(path,yaml);
            string err = engine.ImportSource("local_file",path,0,"fixture");
            Check(err == "", "core starts "+err);
            Check(ProxyGuard.OwnsCore(), "owned listeners");
            var plain = File.ReadAllText(AppMeta.ConfigPath);
            Check(ProxyGuard.MatchesLan(3, AppMeta.ProxyAddr) && !ProxyGuard.MatchesLan(1, AppMeta.ProxyAddr) &&
                !ProxyGuard.MatchesLan(7, AppMeta.ProxyAddr) && !ProxyGuard.MatchesLan(3, "127.0.0.1:7897"), "WinINet LAN drift");
            Check(!plain.Contains("\ntun:") && !plain.Contains("  fallback:") && plain.Contains("chatgpt-team.site") &&
                plain.Contains("openai.org") && plain.Contains("chatgpt.site"),"default no TUN or remote fallback");
            Check(engine.TunMode == "off" && engine.SetTunMode("unsafe") != "" && engine.SetTunMode("off") == "" &&
                ProxyEngine.WithTun(plain,"off") == plain, "safe TUN defaults");
            var netType = System.Net.NetworkInformation.NetworkInterfaceType.Ethernet;
            Check(ProxyEngine.IsTunnel("Meta","Meta Tunnel",netType) && ProxyEngine.IsTunnel("client","Wintun",netType) &&
                !ProxyEngine.IsTunnel("Ethernet","Intel",netType), "TUN conflict detection");
            Check(plain.Contains("PROCESS-NAME,quark.exe,Browser-JP-Direct"),"Quark emitted browser rule");
            ValidateTun(plain,"antigravity");
            ValidateTun(plain,"global");
            string custom = plain.Replace("PROCESS-NAME,Antigravity.exe,Gemini-Direct","PROCESS-NAME,Antigravity.exe,GPT-Direct");
            Check(ProxyEngine.WithTun(custom,"antigravity").Contains("(PROCESS-NAME,Antigravity.exe)),GPT-Direct"),"custom Antigravity target");
            bool refused = false;
            try { ProxyEngine.WithTun(plain.Replace("Antigravity.exe,Gemini-Direct","Antigravity.exe,REJECT"),"antigravity"); }
            catch (InvalidOperationException) { refused = true; }
            Check(refused && File.ReadAllText(AppMeta.ConfigPath)==plain,"blocked rule respected, config unchanged");
            bool blockedGroup = false;
            try { ProxyEngine.WithTun(plain.Replace("      - \"JP 1\"", "      - \"REJECT\""), "antigravity"); }
            catch (InvalidOperationException) { blockedGroup = true; }
            Check(blockedGroup, "TUN refuses unavailable fixed group");
            Check(engine.SelectNode("GPT-Direct","JP 1") != "", "cross-country refused");
            Check(engine.SelectNode("GPT-Direct","US B") == "" && Active("US B"), "live manual change");
            var oldRules = File.ReadAllText(AppMeta.RulesPath);
            var oldConfig = File.ReadAllText(AppMeta.ConfigPath);
            var bad = path+".bad";
            File.WriteAllText(bad,yaml.Replace("type: http","type: invalid-fixture"));
            Check(engine.ImportSource("local_file",bad,0,"invalid") != "" && oldRules == File.ReadAllText(AppMeta.RulesPath)
                && oldConfig == File.ReadAllText(AppMeta.ConfigPath) && engine.RouterCfg.source_path == path &&
                Active("US B"), "failed reload rollback");
            File.WriteAllText(path,"proxies:\n"+Node("JP 1"));
            Check(engine.ImportSource("local_file",path,0,"fixture") == "" && Active("REJECT"), "missing country blocked");
            File.WriteAllText(path,"proxies:\n"+Node("US A")+Node("JP 1"));
            Check(engine.ImportSource("local_file",path,0,"fixture") == "" && Active("REJECT"), "missing pinned endpoint blocked");
            Check(engine.SelectNode("GPT-Direct","US A") == "" && Active("US A"), "manual recovery");
            var rules = engine.GetAppRulesCopy();
            rules[0].note = "edited";
            Check(engine.GetAppRulesCopy()[0].note != "edited", "isolated rule snapshot");
            var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                rules[0].target = "absent";
                Check(engine.UpdateAppRules(rules) == "" && File.ReadAllText(AppMeta.ConfigPath).Contains("PROCESS-NAME,ChatGPT.exe,REJECT")
                    && engine.GetProbeSnapshot().blocked_app_rules.Contains("ChatGPT.exe"), "missing node blocked on subscription");
                Check(engine.RepairBlockedAppRules() == "" && File.ReadAllText(AppMeta.ConfigPath).Contains("PROCESS-NAME,ChatGPT.exe,GPT-Direct")
                    && engine.GetProbeSnapshot().blocked_app_rules.Count == 0, "repair blocked app rules");
                rules[0].target = "absent";
                Check(engine.UpdateAppRules(rules) == "", "restore absent rule for local-port check");
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                Check(engine.ImportSource("local_port","",port,"fixture") == "" && File.ReadAllText(AppMeta.ConfigPath).Contains("PROCESS-NAME,ChatGPT.exe,General-Proxy"), "existing local-port route preserved");
                SavedSubscription added;
                Check(engine.AddSavedSubscription("Demo","Demo","local_file",path,false,out added)=="", "register second channel");
                var exits=engine.DiscoverChannels().SelectMany(c=>c.sources).First(x=>x.id==added.id).exits;
                var jp=exits.First(x=>x.country=="JP");
                var us=exits.First(x=>x.country=="US");
                Check(engine.SetLineExit("GPT-Direct","Exit-Blueberry")!="","deny Blueberry desktop group");
                rules[0].target="Exit-Blueberry";
                Check(engine.UpdateAppRules(rules)!="","deny Blueberry desktop app");
                Check(engine.SetLineExit("GPT-Direct",jp.id)!="","respect per-line country");
                string change=engine.SetLineExit("Browser-JP-Direct",jp.id);
                Check(change=="","browser independent route "+change);
                string config=File.ReadAllText(AppMeta.ConfigPath);
                Check(config.Contains(jp.id) && !config.Substring(config.IndexOf("  - name: \"General-Proxy\"")).Contains(jp.id),"default unaffected by browser");
                rules[0].target=us.id;
                Check(engine.UpdateAppRules(rules)=="" && File.ReadAllText(AppMeta.ConfigPath).Contains("PROCESS-NAME,ChatGPT.exe,"+us.id),"independent app on local port");
                // Cannot delete a source or channel bound by an active app rule
                Check(engine.RemoveSource(added.id) != "", "refuse removing route-bound source");
                Check(engine.RemoveChannel(added.channel_id) != "", "refuse removing route-bound channel");
                // Rebind rule back to default group, then test deleting & bulk-cleaning unavailable subscriptions/channels
                rules[0].target = "GPT-Direct";
                Check(engine.UpdateAppRules(rules) == "", "unbind app rule before channel removal");
                var deadPath = Path.Combine(AppMeta.BaseDir, "dead-sub.yaml");
                File.WriteAllText(deadPath, "proxies:\n" + Node("US A"));
                SavedSubscription deadSub;
                Check(engine.AddSavedSubscription("LegacyVPN", "旧到期订阅", "local_file", deadPath, false, out deadSub) == "", "add subscription before expiry");
                File.WriteAllText(deadPath, "proxies:\n" + Node("您当前套餐的流量已用完"));
                Check(engine.DiscoverChannels().Any(c => c.id == deadSub.channel_id && c.sources.Any(s => s.id == deadSub.id && s.quota_exhausted && s.removable)), "expired subscription flagged removable");
                int cleaned;
                Check(engine.CleanupUnavailableSources(deadSub.channel_id, out cleaned) == "" && cleaned == 1 &&
                    !engine.DiscoverChannels().Any(c => c.id == deadSub.channel_id) && File.Exists(deadPath), "bulk cleanup unchecked preserves disk yaml");
                // Checked (deleteDiskFiles=true) deletes verified .yaml file on disk and frees bytes
                var deadPath2 = Path.Combine(AppMeta.BaseDir, "dead-sub-delete-disk.yaml");
                File.WriteAllText(deadPath2, "proxies:\n" + Node("US A"));
                SavedSubscription deadSub2;
                Check(engine.AddSavedSubscription("LegacyVPN2", "旧到期可删磁盘", "local_file", deadPath2, false, out deadSub2) == "", "add second sub for disk deletion");
                File.WriteAllText(deadPath2, "proxies:\n" + Node("您当前套餐的流量已用完"));
                int cleaned2, delFiles2; long freed2;
                Check(engine.CleanupUnavailableSources(deadSub2.channel_id, true, out cleaned2, out delFiles2, out freed2) == "" &&
                    cleaned2 == 1 && delFiles2 == 1 && freed2 > 0 && !File.Exists(deadPath2), "bulk cleanup checked deletes disk yaml");
                // Safety check: non-VPN arbitrary file cannot be deleted via deleteDiskFile=true
                var nonVpnFile = Path.Combine(AppMeta.BaseDir, "do-not-delete.txt");
                File.WriteAllText(nonVpnFile, "keep");
                int delArb; long freedArb;
                Check(engine.RemoveSource("file:" + nonVpnFile, true, out delArb, out freedArb) == "" &&
                    delArb == 0 && File.Exists(nonVpnFile), "arbitrary non-yaml file protected from disk deletion");
                int dummyRestored;
                engine.RestoreHiddenChannelsAndSources(out dummyRestored);
                Check(engine.RemoveChannel("custom") != "", "refuse removing default custom channel");
                Check(engine.RemoveChannel(added.channel_id) != "", "still refuse channel bound by Browser-JP-Direct line exit");
                Check(engine.SetLineExit("Browser-JP-Direct", "") == "", "unbind browser line exit before channel removal");
                Check(engine.RemoveChannel(added.channel_id) == "" && !engine.DiscoverChannels().Any(c => c.id == added.channel_id), "remove unused custom channel");
                // Test hiding an external discovered source + channel persistently, then restoring
                Check(engine.RemoveSource("file:C:\\nonexistent\\old-dead.yaml") == "" && engine.GetHiddenCount() == 1, "hide external old source");
                Check(engine.RemoveChannel("legacy_client_id") == "" && engine.GetHiddenCount() == 2, "hide external old channel");
                int restored;
                Check(engine.RestoreHiddenChannelsAndSources(out restored) == "" && restored == 2 && engine.GetHiddenCount() == 0, "restore hidden sources and channels");
                var before = File.GetLastWriteTimeUtc(AppMeta.ConfigPath);
                var rulesTime = File.GetLastWriteTimeUtc(AppMeta.RulesPath);
                var second = new ProxyEngine(new ProxyGuard());
                Check(second.AttachRunningCore() && before == File.GetLastWriteTimeUtc(AppMeta.ConfigPath)
                    && rulesTime == File.GetLastWriteTimeUtc(AppMeta.RulesPath) && ProxyGuard.OwnsCore(), "read-only handover");
                Check(engine.ImportSource("blueberry_dir", berryDir, 0, "蓝莓加速 · 全部节点") == "" &&
                    Active("美国(高带宽)") && engine.SelectNode("GPT-Direct", "日本(高带宽)") != "", "blueberry_dir full channel with country lock");

                // === Independent Multi-Cycle Loop Verification: Direct Website Whitelist + Per-Group Proxy Bypass + Dual VPN + Blueberry Browser + Refresh ===
                bool normCidr; string normVal;
                Check(ProxyEngine.NormalizeDirectWebsite("https://www.Demo-Site.example:8443/path?k=1#top", out normCidr, out normVal) &&
                    !normCidr && normVal == "demo-site.example", "normalize URL + strip leading www");
                Check(ProxyEngine.NormalizeDirectWebsite("https://pan.baidu.com/disk/main#/index", out normCidr, out normVal) &&
                    !normCidr && normVal == "pan.baidu.com", "normalize non-www subdomain preserved");
                Check(ProxyEngine.NormalizeDirectWebsite("https://www.com.cn/", out normCidr, out normVal) &&
                    !normCidr && normVal == "www.com.cn", "normalize keeps bare public suffix safe");
                Check(ProxyEngine.NormalizeDirectWebsite("*.Corp-Test.example.", out normCidr, out normVal) &&
                    !normCidr && normVal == "corp-test.example", "normalize wildcard domain");
                Check(ProxyEngine.NormalizeDirectWebsite("198.51.100.7", out normCidr, out normVal) &&
                    normCidr && normVal == "198.51.100.7/32", "normalize IPv4 to /32 CIDR");
                Check(ProxyEngine.NormalizeDirectWebsite("198.51.100.0/24", out normCidr, out normVal) &&
                    normCidr && normVal == "198.51.100.0/24", "normalize IPv4 CIDR");
                Check(!ProxyEngine.NormalizeDirectWebsite("bad,DIRECT", out normCidr, out normVal) &&
                    !ProxyEngine.NormalizeDirectWebsite("nodot", out normCidr, out normVal) &&
                    !ProxyEngine.NormalizeDirectWebsite("has space.com", out normCidr, out normVal), "reject malformed whitelist inputs");

                using (var mockUs = new MockUpstreamProxy("US"))
                using (var mockJp = new MockUpstreamProxy("JP"))
                {
                    var loopYaml = Path.Combine(AppMeta.BaseDir, "loop-verify.yaml");
                    File.WriteAllText(loopYaml,
                        "proxies:\n" +
                        "  - {name: 'US Mock', server: 127.0.0.1, type: http, port: " + mockUs.Port + "}\n" +
                        "  - {name: 'JP Mock', server: 127.0.0.1, type: http, port: " + mockJp.Port + "}\n");
                    Check(engine.ImportSource("local_file", loopYaml, 0, "loop-fixture") == "", "loop fixture core reload");
                    Check(GroupNow("GPT-Direct", "US Mock") && GroupNow("Gemini-Direct", "JP Mock") && GroupNow("Browser-JP-Direct", "JP Mock"), "loop fixture initial groups");

                    var api = new ApiServer(engine, guard, () => { });
                    api.Start();
                    try
                    {
                        // Run 2 full end-to-end verification cycles over REAL isolated Mihomo + ApiServer
                        for (int cycle = 1; cycle <= 2; cycle++)
                        {
                            // 1) Baseline data-plane: all routes go through their fixed Mock VPN nodes
                            Check(ProxyHttpGet("http://chatgpt.com/ping") == "VIA_VPN:US", "cycle " + cycle + " baseline GPT -> US VPN");
                            Check(ProxyHttpGet("http://claude.ai/ping") == "VIA_VPN:US", "cycle " + cycle + " baseline claude.ai -> US VPN");
                            Check(ProxyHttpGet("http://gemini.google.com/ping") == "VIA_VPN:JP", "cycle " + cycle + " baseline Gemini -> JP VPN");
                            Check(ProxyHttpGet("http://example.org/ping") == "VIA_VPN:JP", "cycle " + cycle + " baseline example.org -> JP VPN");

                            // 2) Add websites (both General-Proxy site & explicit VPN-rule site!) to direct whitelist via live HTTP API -> bypasses ALL VPN channels!
                            string addRes = ApiPost("/api/direct-websites", "{\"action\":\"add\",\"domain\":\"https://example.org/page?a=1#frag\",\"note\":\"loop\"}");
                            Check(addRes.Contains("\"ok\":true") && addRes.Contains("example.org"), "cycle " + cycle + " API add whitelist example.org");
                            string addRes2 = ApiPost("/api/direct-websites", "{\"action\":\"add\",\"domain\":\"claude.ai\",\"note\":\"override-gpt\"}");
                            Check(addRes2.Contains("\"ok\":true") && addRes2.Contains("claude.ai"), "cycle " + cycle + " API add whitelist claude.ai");
                            string cfgWl = File.ReadAllText(AppMeta.ConfigPath);
                            int idxWl = cfgWl.IndexOf("DOMAIN-SUFFIX,example.org,DIRECT");
                            int idxProc = cfgWl.IndexOf("PROCESS-NAME,");
                            Check(idxWl > 0 && idxProc > idxWl, "cycle " + cycle + " whitelist precedes PROCESS-NAME");
                            ValidateTun(cfgWl, "antigravity");
                            ValidateTun(cfgWl, "global");

                            mockJp.ClearHosts(); mockUs.ClearHosts();
                            string directResp = ProxyHttpGet("http://example.org/ping");
                            string directResp2 = ProxyHttpGet("http://claude.ai/ping");
                            Check(directResp != "VIA_VPN:JP" && directResp != "VIA_VPN:US" &&
                                directResp2 != "VIA_VPN:US" && directResp2 != "VIA_VPN:JP" &&
                                !mockJp.SawHost("example.org") && !mockUs.SawHost("example.org") &&
                                !mockJp.SawHost("claude.ai") && !mockUs.SawHost("claude.ai"),
                                "cycle " + cycle + " whitelisted sites bypass all VPN nodes");
                            // Other sites still route through VPN unaffected
                            Check(ProxyHttpGet("http://chatgpt.com/ping") == "VIA_VPN:US" &&
                                ProxyHttpGet("http://gemini.google.com/ping") == "VIA_VPN:JP", "cycle " + cycle + " non-whitelisted traffic unaffected");

                            // 3) Remove websites from whitelist -> immediately resumes VPN routing!
                            Check(ApiPost("/api/direct-websites", "{\"action\":\"delete\",\"domain\":\"example.org\"}").Contains("\"ok\":true"), "cycle " + cycle + " API delete whitelist example.org");
                            Check(ApiPost("/api/direct-websites", "{\"action\":\"delete\",\"domain\":\"claude.ai\"}").Contains("\"ok\":true"), "cycle " + cycle + " API delete whitelist claude.ai");
                            Check(ProxyHttpGet("http://example.org/ping") == "VIA_VPN:JP" &&
                                ProxyHttpGet("http://claude.ai/ping") == "VIA_VPN:US", "cycle " + cycle + " removed whitelist sites return to VPN");

                            // 4) Disconnect ONLY GPT-Direct -> GPT bypasses VPN, Gemini & General stay on VPN!
                            string gptOff = ApiPost("/api/route-lines", "{\"action\":\"set_bypass\",\"id\":\"GPT-Direct\",\"bypass_direct\":true}");
                            Check(gptOff.Contains("\"ok\":true") && GroupNow("GPT-Direct", "DIRECT") &&
                                GroupNow("Gemini-Direct", "JP Mock") && GroupNow("Browser-JP-Direct", "JP Mock"), "cycle " + cycle + " GPT bypassed alone");
                            Check(engine.SelectNode("GPT-Direct", "US Mock") != "", "cycle " + cycle + " SelectNode blocked while bypassed");
                            mockUs.ClearHosts();
                            string gptDirectResp = ProxyHttpGet("http://chatgpt.com/ping");
                            Check(gptDirectResp != "VIA_VPN:US" && !mockUs.SawHost("chatgpt.com"), "cycle " + cycle + " GPT traffic leaves VPN when bypassed");
                            Check(ProxyHttpGet("http://gemini.google.com/ping") == "VIA_VPN:JP", "cycle " + cycle + " Gemini unaffected while GPT bypassed");
                            Check(ApiGet("/api/status").Contains("\"bypass_direct\":true"), "cycle " + cycle + " status reports bypass_direct=true");

                            // 5) Reconnect GPT-Direct -> restores exact remembered US Mock node & traffic resumes VPN!
                            string gptOn = ApiPost("/api/route-lines", "{\"action\":\"set_bypass\",\"id\":\"GPT-Direct\",\"bypass_direct\":false}");
                            Check(gptOn.Contains("\"ok\":true") && GroupNow("GPT-Direct", "US Mock"), "cycle " + cycle + " GPT reconnected with remembered node");
                            Check(ProxyHttpGet("http://chatgpt.com/ping") == "VIA_VPN:US", "cycle " + cycle + " GPT traffic back on US VPN");

                            // 6) Disconnect ONLY Gemini-Direct -> Gemini bypasses VPN, GPT stays on US VPN!
                            string gemOff = ApiPost("/api/route-lines", "{\"action\":\"set_bypass\",\"id\":\"Gemini-Direct\",\"bypass_direct\":true}");
                            Check(gemOff.Contains("\"ok\":true") && GroupNow("Gemini-Direct", "DIRECT") && GroupNow("GPT-Direct", "US Mock"), "cycle " + cycle + " Gemini bypassed alone");
                            mockJp.ClearHosts();
                            string gemDirectResp = ProxyHttpGet("http://gemini.google.com/ping");
                            Check(gemDirectResp != "VIA_VPN:JP" && !mockJp.SawHost("gemini.google.com"), "cycle " + cycle + " Gemini traffic leaves VPN when bypassed");
                            Check(ProxyHttpGet("http://chatgpt.com/ping") == "VIA_VPN:US", "cycle " + cycle + " GPT unaffected while Gemini bypassed");
                            string gemOn = ApiPost("/api/route-lines", "{\"action\":\"set_bypass\",\"id\":\"Gemini-Direct\",\"bypass_direct\":false}");
                            Check(gemOn.Contains("\"ok\":true") && GroupNow("Gemini-Direct", "JP Mock") &&
                                ProxyHttpGet("http://gemini.google.com/ping") == "VIA_VPN:JP", "cycle " + cycle + " Gemini reconnected cleanly");

                            // 7) Disconnect ONLY Browser-JP-Direct -> Browser is DIRECT while General-Proxy, GPT, Gemini stay on VPN!
                            string brOff = ApiPost("/api/route-lines", "{\"action\":\"set_bypass\",\"id\":\"Browser-JP-Direct\",\"bypass_direct\":true}");
                            Check(brOff.Contains("\"ok\":true") && GroupNow("Browser-JP-Direct", "DIRECT") &&
                                GroupNow("General-Proxy", "JP Mock") && GroupNow("GPT-Direct", "US Mock") && GroupNow("Gemini-Direct", "JP Mock"),
                                "cycle " + cycle + " Browser bypassed without affecting General/GPT/Gemini");
                            Check(ProxyHttpGet("http://example.net/ping") == "VIA_VPN:JP", "cycle " + cycle + " General-Proxy stays on VPN while Browser bypassed");
                            string brOn = ApiPost("/api/route-lines", "{\"action\":\"set_bypass\",\"id\":\"Browser-JP-Direct\",\"bypass_direct\":false}");
                            Check(brOn.Contains("\"ok\":true") && GroupNow("Browser-JP-Direct", "JP Mock"), "cycle " + cycle + " Browser reconnected cleanly");
                        }

                        // === Verify Developer Email & Share Metadata in /api/status ===
                        string stJson = ApiGet("/api/status");
                        Check(stJson.Contains("\"developer_email\":\"aluo0625@qq.com\"") && stJson.Contains("\"repo\":\"aluoaction-ai/app-exit-router\""), "share repo & developer email exposed");

                        // === Verify Real Domestic Website Whitelist Bypass even when process is bound to Browser-JP-Direct (simulating Chrome!) ===
                        var browserSimRules = engine.GetAppRulesCopy();
                        browserSimRules.Insert(0, new AppRouteRule { process = "Regression.exe", target = "Browser-JP-Direct", note = "sim-browser" });
                        Check(engine.UpdateAppRules(browserSimRules) == "", "bind Regression.exe to Browser-JP-Direct");
                        // Add domestic IP check site https://www.ipip.net/ (normalizes to ipip.net -> covers myip.ipip.net!)
                        Check(ApiPost("/api/direct-websites", "{\"action\":\"add\",\"domain\":\"https://www.ipip.net/\",\"note\":\"domestic-check\"}").Contains("\"ipip.net\""), "add domestic ipip.net to whitelist");
                        mockJp.ClearHosts(); mockUs.ClearHosts();
                        string cnResp = ProxyHttpGet("http://myip.ipip.net/");
                        Check(!cnResp.StartsWith("VIA_VPN:") && !mockJp.SawHost("ipip.net") && !mockUs.SawHost("ipip.net") &&
                            (cnResp.Contains("IP") || cnResp.Contains("中国") || cnResp.StartsWith("ERR:")),
                            "domestic site whitelisted bypasses browser PROCESS-NAME VPN (resp=" + (cnResp.Length > 40 ? cnResp.Substring(0, 40) : cnResp) + ")");
                        Check(ApiPost("/api/direct-websites", "{\"action\":\"delete\",\"domain\":\"ipip.net\"}").Contains("\"ok\":true"), "cleanup domestic whitelist");
                        browserSimRules.RemoveAll(r => r.process.Equals("Regression.exe", StringComparison.OrdinalIgnoreCase));
                        Check(engine.UpdateAppRules(browserSimRules) == "", "cleanup Regression.exe sim rule");

                        // === Verify Strict Scoped Blueberry Visibility (OFF when dual_vpn_channels=false, ON only when dual_vpn_channels=true!) ===
                        var browserLineSingle = engine.GetProbeSnapshot().route_lines.FirstOrDefault(l => l.id == "Browser-JP-Direct");
                        Check(browserLineSingle != null && !browserLineSingle.options.Any(o => o.StartsWith("蓝莓 · ")),
                            "single-channel mode NEVER injects Blueberry nodes into Browser-JP-Direct");

                        // === Verify Read-Only Same-Country Node Speed Probe (/api/probe-options) — NEVER auto-switches IP! ===
                        {
                            var probeRes = ApiPost("/api/probe-options", "{\"group\":\"Browser-JP-Direct\"}");
                            Check(probeRes.Contains("\"ok\":true") && probeRes.Contains("\"probed\":"), "POST /api/probe-options succeeds read-only");
                            Check(GroupNow("Browser-JP-Direct", "JP Mock"), "probe-options never changes pinned node");
                            string stAfterProbe = ApiGet("/api/status");
                            Check(stAfterProbe.Contains("\"probe_ok\":") && stAfterProbe.Contains("\"alive_options_count\":"), "status exposes per-option probe metadata");
                        }

                        // === Verify VPN Dual-Channel (Channel 1 + Channel 2 + Scoped Blueberry), Channel Refresh, & Seamless Promote ===
                        using (var mockCh2Us = new MockUpstreamProxy("CH2_US"))
                        using (var mockCh2Jp = new MockUpstreamProxy("CH2_JP"))
                        {
                            var ch2Yaml = Path.Combine(AppMeta.BaseDir, "dual-cheap.yaml");
                            File.WriteAllText(ch2Yaml,
                                "proxies:\n" +
                                "  - {name: 'Cheap US 1', server: 127.0.0.1, type: http, port: " + mockCh2Us.Port + "}\n" +
                                "  - {name: 'Cheap JP 1', server: 127.0.0.1, type: http, port: " + mockCh2Jp.Port + "}\n");
                            SavedSubscription ch2Sub;
                            Check(engine.AddSavedSubscription("CheapAirport", "便宜节点订阅", "local_file", ch2Yaml, false, out ch2Sub) == "", "register Channel 2 subscription");

                            Check(ApiPost("/api/settings/set?dual_vpn_channels=1", "{}").Contains("\"ok\":true") &&
                                StateStore.LoadSettings().dual_vpn_channels, "enable dual_vpn_channels setting");
                            // In dual-channel mode, Blueberry same-country nodes appear ONLY in Browser-JP-Direct (if installed locally)
                            var browserLineDual = engine.GetProbeSnapshot().route_lines.FirstOrDefault(l => l.id == "Browser-JP-Direct");
                            var gptLineDual = engine.GetProbeSnapshot().route_lines.FirstOrDefault(l => l.id == "GPT-Direct");
                            var firstBerryJp = browserLineDual != null ? browserLineDual.options.FirstOrDefault(o => o.StartsWith("蓝莓 · ")) : null;
                            if (firstBerryJp != null)
                            {
                                Check(gptLineDual != null && !gptLineDual.options.Any(o => o.StartsWith("蓝莓 · ")), "dual-channel Blueberry isolated from GPT-Direct");
                                Check(engine.SelectNode("GPT-Direct", firstBerryJp) != "", "GPT-Direct refuses Blueberry node");
                                Check(engine.SelectNode("Browser-JP-Direct", firstBerryJp) == "" && GroupNow("Browser-JP-Direct", firstBerryJp) &&
                                    GroupNow("General-Proxy", "JP Mock"), "dual-channel Browser-JP-Direct selects Blueberry cleanly");
                            }

                            Check(ApiPost("/api/channels/secondary", "{\"action\":\"set\",\"source_id\":\"" + ch2Sub.id + "\"}").Contains("\"ok\":true"), "set VPN Channel 2");
                            Check(ApiGet("/api/status").Contains("\"secondary_node_count\":2"), "status reports Channel 2 node count");
                            // Channel 1 pinned nodes untouched when Channel 2 enabled!
                            Check(GroupNow("GPT-Direct", "US Mock") && GroupNow("Gemini-Direct", "JP Mock"), "Channel 1 pinned IPs unchanged after enabling Channel 2");
                            // Select cheap Channel 2 node on Gemini-Direct while keeping GPT-Direct on fast Channel 1!
                            Check(engine.SelectNode("Gemini-Direct", "[通道2] Cheap JP 1") == "" && GroupNow("Gemini-Direct", "[通道2] Cheap JP 1"), "select Channel 2 node on Gemini-Direct");
                            Check(ProxyHttpGet("http://gemini.google.com/ping") == "VIA_VPN:CH2_JP" &&
                                ProxyHttpGet("http://chatgpt.com/ping") == "VIA_VPN:US", "dual-channel simultaneous routing (CH1 US + CH2 JP)");

                            // Simulate adding a new node in local VPN file -> hit /api/channels/refresh -> detects new node without jumping pinned IP!
                            File.WriteAllText(ch2Yaml,
                                "proxies:\n" +
                                "  - {name: 'Cheap US 1', server: 127.0.0.1, type: http, port: " + mockCh2Us.Port + "}\n" +
                                "  - {name: 'Cheap JP 1', server: 127.0.0.1, type: http, port: " + mockCh2Jp.Port + "}\n" +
                                "  - {name: 'Cheap JP New', server: 127.0.0.1, type: http, port: " + mockCh2Jp.Port + "}\n");
                            string refRes = ApiPost("/api/channels/refresh", "{}");
                            Check(refRes.Contains("\"ok\":true") && refRes.Contains("\"secondary_node_count\":3") &&
                                engine.GetProbeSnapshot().all_nodes.Contains("[通道2] Cheap JP New") &&
                                GroupNow("Gemini-Direct", "[通道2] Cheap JP 1"), "channel refresh detects newly added local VPN node without IP jump");

                            // Promote Channel 2 to Primary Channel 1 seamlessly -> remaps [通道2] Cheap JP 1 -> Cheap JP 1!
                            Check(ApiPost("/api/channels/secondary", "{\"action\":\"promote\"}").Contains("\"ok\":true"), "promote Channel 2 to Primary Channel 1");
                            Check(GroupNow("Gemini-Direct", "Cheap JP 1") &&
                                ProxyHttpGet("http://gemini.google.com/ping") == "VIA_VPN:CH2_JP", "promoted Channel 2 seamlessly keeps Gemini node");

                            // Disable dual_vpn_channels cleanly -> removes both [通道2] and 蓝莓 · cleanly, zero REJECT!
                            Check(ApiPost("/api/settings/set?dual_vpn_channels=0", "{}").Contains("\"ok\":true") &&
                                !StateStore.LoadSettings().dual_vpn_channels &&
                                GroupNow("Gemini-Direct", "Cheap JP 1") &&
                                !GroupNow("Browser-JP-Direct", "REJECT"), "disable dual_vpn_channels cleanly without REJECT");
                            var browserAfterOff = engine.GetProbeSnapshot().route_lines.FirstOrDefault(l => l.id == "Browser-JP-Direct");
                            Check(browserAfterOff != null && !browserAfterOff.options.Any(o => o.StartsWith("蓝莓 · ")),
                                "Blueberry nodes removed from Browser-JP-Direct after disabling dual_vpn_channels");
                        }

                        // === Verify v1.8.2 Built-in CN Games & Anti-Cheat Direct Protection ===
                        {
                            bool ovChanged;
                            string ov1 = ProxyGuard.MergeProxyOverride("localhost;127.*;<local>;windows10.microdone.cn", true, out ovChanged);
                            Check(ovChanged && ov1.Contains("windows10.microdone.cn") &&
                                ov1.Contains("*.yjwujian.cn") && ov1.Contains("*.netease.com") && ov1.Contains("*.qq.com") &&
                                ov1.Contains("*.wegame.com.cn") && ov1.Contains("*.anticheatexpert.com") &&
                                ov1.Contains("yjwujian.cn") && ov1.Contains("wegame.com") &&
                                ov1.EndsWith(";<local>") && ov1.Length < 1800,
                                "MergeProxyOverride enables game bypasses with <local> last");
                            bool ovChanged2;
                            string ov2 = ProxyGuard.MergeProxyOverride(ov1, true, out ovChanged2);
                            Check(!ovChanged2 && ov2 == ov1, "MergeProxyOverride is idempotent when enabled");
                            bool ovChangedOff;
                            string ovOff = ProxyGuard.MergeProxyOverride(ov1, false, out ovChangedOff);
                            Check(ovChangedOff && ovOff.Contains("windows10.microdone.cn") &&
                                !ovOff.Contains("*.yjwujian.cn") && !ovOff.Contains("*.qq.com") && !ovOff.Contains("*.anticheatexpert.com") &&
                                ovOff.EndsWith(";<local>"),
                                "MergeProxyOverride cleanly removes game bypasses when disabled");
                            bool ovChangedOff2;
                            string ovOff2 = ProxyGuard.MergeProxyOverride(ovOff, false, out ovChangedOff2);
                            Check(!ovChangedOff2 && ovOff2 == ovOff, "MergeProxyOverride is idempotent when disabled");

                            bool npChanged;
                            string np1 = ProxyGuard.MergeNoProxy("localhost,127.0.0.1,.zhihu.com", true, out npChanged);
                            Check(npChanged && np1.Contains(".zhihu.com") &&
                                np1.Contains(".qq.com") && np1.Contains(".netease.com") && np1.Contains(".yjwujian.cn") &&
                                np1.Contains(".wegame.com.cn") && np1.Contains(".anticheatexpert.com"),
                                "MergeNoProxy merges game domains while keeping existing entries");
                            bool npChanged2;
                            string np2 = ProxyGuard.MergeNoProxy(np1, true, out npChanged2);
                            Check(!npChanged2 && np2 == np1, "MergeNoProxy is idempotent when enabled");
                            bool npChangedOff;
                            string npOff = ProxyGuard.MergeNoProxy(np1, false, out npChangedOff);
                            Check(npChangedOff && npOff.Contains(".zhihu.com") && npOff.Contains("localhost") &&
                                !npOff.Contains(".qq.com") && !npOff.Contains(".yjwujian.cn") && !npOff.Contains(".anticheatexpert.com"),
                                "MergeNoProxy cleanly removes game domains when disabled");
                            bool npChangedOff2;
                            string npOff2 = ProxyGuard.MergeNoProxy(npOff, false, out npChangedOff2);
                            Check(!npChangedOff2 && npOff2 == npOff, "MergeNoProxy is idempotent when disabled");

                            string stGame = ApiGet("/api/status");
                            Check(stGame.Contains("\"version\":\"" + AppMeta.Version + "\"") && stGame.Contains("\"builtin_game_direct\"") && stGame.Contains("\"enabled\":true"),
                                "status reports current version and builtin_game_direct enabled");

                            Check(ApiPost("/api/direct-websites", "{\"action\":\"add\",\"domain\":\"example.org\",\"note\":\"order-check\"}").Contains("\"ok\":true"),
                                "add whitelist domain for rule ordering check");
                            string cfgGame = File.ReadAllText(AppMeta.ConfigPath);
                            int idxWlGame = cfgGame.IndexOf("DOMAIN-SUFFIX,example.org,DIRECT");
                            int idxProcGame = cfgGame.IndexOf("PROCESS-NAME,");
                            Check(idxWlGame > 0 && idxProcGame > idxWlGame, "whitelist precedes game & app PROCESS-NAME rules");
                            foreach (var proc in new[] { "NarakaBladepoint.exe", "NeacClient.exe", "LootHoarder.exe", "wegame.exe", "rail.exe", "DeltaForceClient-Win64-Shipping.exe", "crossfire.exe", "SGuard64.exe", "ACE-Tray.exe" })
                            {
                                Check(cfgGame.Contains("PROCESS-NAME," + proc + ",DIRECT"), "config contains DIRECT rule for " + proc);
                            }
                            foreach (var dom in new[] { "yjwujian.cn", "netease.com", "easebar.com", "wegame.com.cn", "anticheatexpert.com", "gcloudsdk.com" })
                            {
                                Check(cfgGame.Contains("DOMAIN-SUFFIX," + dom + ",DIRECT"), "config contains DIRECT rule for " + dom);
                            }
                            ValidateTun(cfgGame, "antigravity");
                            ValidateTun(cfgGame, "global");
                            Check(ApiPost("/api/direct-websites", "{\"action\":\"delete\",\"domain\":\"example.org\"}").Contains("\"ok\":true"),
                                "cleanup whitelist domain after rule ordering check");

                            Check(ApiPost("/api/settings/set?cn_game_direct=0", "{}").Contains("\"ok\":true") && !StateStore.LoadSettings().cn_game_direct,
                                "disable cn_game_direct via API");
                            string cfgGameOff = File.ReadAllText(AppMeta.ConfigPath);
                            Check(!cfgGameOff.Contains("PROCESS-NAME,NarakaBladepoint.exe,DIRECT") && !cfgGameOff.Contains("DOMAIN-SUFFIX,yjwujian.cn,DIRECT"),
                                "config omits builtin game direct rules when disabled");
                            Check(ApiPost("/api/settings/set?cn_game_direct=1", "{}").Contains("\"ok\":true") && StateStore.LoadSettings().cn_game_direct,
                                "re-enable cn_game_direct via API");
                            string cfgGameOn = File.ReadAllText(AppMeta.ConfigPath);
                            Check(cfgGameOn.Contains("PROCESS-NAME,NarakaBladepoint.exe,DIRECT") && cfgGameOn.Contains("DOMAIN-SUFFIX,yjwujian.cn,DIRECT"),
                                "config restores builtin game direct rules when re-enabled");
                        }
                    }
                    finally { api.Stop(); }
                }
            }
            finally { listener.Stop(); }
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        finally { engine.Shutdown(); }
    }
}
