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
        using (var wc = new WebClient { Proxy = null })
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
            Check(ProxyEngine.ExtractNodesAndHintsFromYaml("proxies:\n"+Node("套餐流量已用完")+Node("US 1")).QuotaExhausted, "mixed exhausted");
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
                Check(engine.UpdateAppRules(rules) == "" && File.ReadAllText(AppMeta.ConfigPath).Contains("PROCESS-NAME,ChatGPT.exe,REJECT"), "missing node blocked on subscription");
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                Check(engine.ImportSource("local_port","",port,"fixture") == "" && File.ReadAllText(AppMeta.ConfigPath).Contains("PROCESS-NAME,ChatGPT.exe,General-Proxy"), "existing local-port route preserved");
                var before = File.GetLastWriteTimeUtc(AppMeta.ConfigPath);
                var rulesTime = File.GetLastWriteTimeUtc(AppMeta.RulesPath);
                var second = new ProxyEngine(new ProxyGuard());
                Check(second.AttachRunningCore() && before == File.GetLastWriteTimeUtc(AppMeta.ConfigPath)
                    && rulesTime == File.GetLastWriteTimeUtc(AppMeta.RulesPath) && ProxyGuard.OwnsCore(), "read-only handover");
            }
            finally { listener.Stop(); }
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        finally { engine.Shutdown(); }
    }
}
