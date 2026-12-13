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
        using (var wc = new WebClient { Proxy = null, Encoding = System.Text.Encoding.UTF8 })
        {
            wc.Headers[HttpRequestHeader.Authorization] = "Bearer " + File.ReadLines(AppMeta.ConfigPath).First(x => x.StartsWith("secret: ")).Substring(8);
            return wc.DownloadString("http://127.0.0.1:" + AppMeta.MihomoApiPort + "/proxies/GPT-Direct").Contains("\"now\":\""+name+"\"");
        }
    }
    static int Main()
    {
        if (AppMeta.ProxyPort == 7891 || AppMeta.UiPort == 19092 || AppMeta.MihomoApiPort == 19091 ||
            File.Exists(AppMeta.RulesPath) || ProxyGuard.IsPortOpen(AppMeta.ProxyPort) ||
            ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort) || ProxyGuard.IsPortOpen(AppMeta.UiPort)) return 2;
        var guard = new ProxyGuard(); // never start the registry watcher
        var engine = new ProxyEngine(guard);
        try
        {
            var p = ProxyEngine.ExtractNodesAndHintsFromYaml("proxies: # top\n- name: 'JP, A: 1'\n  type: http\n  server: 127.0.0.1\n  port: 1\n  alpn:\n    - h2\n    - http/1.1\nproxy-groups:\n- name: ignore\n");
            Check(p.Nodes.Count == 1 && p.Nodes[0].Name == "JP, A: 1" && p.Nodes[0].RawYamlBlock.Contains("http/1.1"), "nested list, punctuation");
            Check(ProxyEngine.ExtractNodesFromYaml("{\"proxies\":[{\"name\":\"US 1\",\"server\":\"127.0.0.1\",\"port\":1,\"type\":\"http\"}]}").Count == 1, "flow JSON");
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
                var before = File.GetLastWriteTimeUtc(AppMeta.ConfigPath);
                var rulesTime = File.GetLastWriteTimeUtc(AppMeta.RulesPath);
                var second = new ProxyEngine(new ProxyGuard());
                Check(second.AttachRunningCore() && before == File.GetLastWriteTimeUtc(AppMeta.ConfigPath)
                    && rulesTime == File.GetLastWriteTimeUtc(AppMeta.RulesPath) && ProxyGuard.OwnsCore(), "read-only handover");
                Check(engine.ImportSource("blueberry_dir", berryDir, 0, "蓝莓加速 · 全部节点") == "" &&
                    Active("美国(高带宽)") && engine.SelectNode("GPT-Direct", "日本(高带宽)") != "", "blueberry_dir full channel with country lock");
            }
            finally { listener.Stop(); }
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        finally { engine.Shutdown(); }
    }
}
