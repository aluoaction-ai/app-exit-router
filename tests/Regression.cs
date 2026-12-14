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
            }
            finally { listener.Stop(); }
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e); return 1; }
        finally { engine.Shutdown(); }
    }
}
