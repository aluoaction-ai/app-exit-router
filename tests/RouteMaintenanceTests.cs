using System;
using System.Collections.Generic;
using System.Linq;
using AppExitRouter;

internal static class RouteMaintenanceTests
{
    private static int _checks;

    private static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
        _checks++;
    }

    private static TimeSpan At(int seconds) { return TimeSpan.FromSeconds(seconds); }

    private static void NodeSources()
    {
        var cfg = new RouterConfig
        {
            active_source_id = "fixture-primary", active_channel = "fixture-vpn", source_type = "local_file", source_path = "first-fixture.yml",
            secondary_source_id = "fixture-secondary", secondary_channel = "fixture-vpn", secondary_source_type = "subscription_url",
            secondary_source_path = "second-fixture.yml"
        };
        var one = RouteNodeOrigin.ForConfig(cfg, false);
        var two = RouteNodeOrigin.ForConfig(cfg, true);
        var parsed = ProxyEngine.ExtractNodesAndHintsFromYaml(@"proxies:
  - { name: '[通道2] JP fixture primary', type: ss, server: 192.0.2.2, port: 443 }
  - { name: 'JP fixture secondary', type: ss, server: 192.0.2.3, port: 443 }
  - { name: 'JP fixture other', type: ss, server: 198.51.100.2, port: 443 }
  - { name: 'JP US fixture ambiguous', type: ss, server: 198.51.100.3, port: 443 }
  - { name: 'JP fixture duplicate', type: ss, server: 192.0.2.5, port: 443 }
  - { name: 'JP fixture duplicate', type: ss, server: 192.0.2.6, port: 443 }
  - { name: 'JP fixture direct', type: direct, server: 192.0.2.7, port: 443 }
  - { name: 'JP fixture local', type: http, server: '[::ffff:127.0.0.2]', port: 8999 }
  - { name: 'JP fixture chained', type: ss, server: 192.0.2.8, port: 443, dialer-proxy: 'DIRECT' }
  - { name: 'Unspecified fixture', type: ss, server: 192.0.2.9, port: 443 }");
        foreach (var node in parsed.Nodes) node.MaintenanceOrigin = one;
        parsed.Nodes[1].MaintenanceOrigin = two;
        Check(one.Matches(cfg) && two.Matches(cfg), "defined sources match their slots");
        Check(one.Contains(parsed.Nodes[0], "JP"), "source identity ignores a display prefix");
        Check(two.Contains(parsed.Nodes[1], "JP") && !one.Contains(parsed.Nodes[1], "JP"), "identical channel, different subscriptions");
        Check(one.Contains(parsed.Nodes[2], "JP") && !one.Contains(parsed.Nodes[2], "US"), "one subscription, exact country");
        Check(parsed.Nodes.Skip(3).All(n => !one.Contains(n, "JP")), "ambiguous, duplicate, direct, local, chained and unknown exits are excluded");
        cfg.secondary_channel = "another-vpn";
        Check(!two.Matches(cfg) && one.Matches(cfg), "channel identity is checked");
        cfg.secondary_channel = "fixture-vpn";
        cfg.secondary_source_path = "changed-fixture.yml";
        Check(!two.Matches(cfg), "configuration source path change invalidates provenance");
        cfg.active_source_id = "";
        Check(RouteNodeOrigin.ForConfig(cfg, false) == null && !one.Matches(cfg), "missing identity refuses candidates");
        cfg.active_source_id = "fixture-primary";
        cfg.source_type = "blueberry_dir";
        Check(RouteNodeOrigin.ForConfig(cfg, false) == null, "special source refused");
        cfg.source_type = "local_port";
        Check(RouteNodeOrigin.ForConfig(cfg, false) == null, "local forwarder refused");

        var line = new RouteLineRule { id = "Custom-fixture", country = "JP" };
        Check(!line.timeout_switch && ProxyEngine.IsCountryLockedProxyLine(line), "custom group supports an opt-in which defaults off");
        line.timeout_switch = true;
        line.country = "ANY";
        Check(!ProxyEngine.IsCountryLockedProxyLine(line), "wildcard country is ineligible even when enabled");
        line.country = "OTHER";
        Check(!ProxyEngine.IsCountryLockedProxyLine(line), "unknown country is ineligible");
        line.country = "JP";
        line.bypass_direct = true;
        Check(!ProxyEngine.IsCountryLockedProxyLine(line), "direct mode is ineligible");
        line.bypass_direct = false;
        line.exit_id = "Exit-fixture";
        Check(!ProxyEngine.IsCountryLockedProxyLine(line), "independent exit is ineligible");
    }

    private static void TimeoutHistory()
    {
        RouteTimeout state = null;
        for (int second = 0; second <= 180; second += 10)
            state = RouteTimeout.Observe(state, "JP-original", At(second), RouteProbeResult.Timeout);
        Check(!state.CanAttempt(At(180)) && !state.CanAttempt(At(181)), "strict threshold requires a new sample beyond 180 seconds");
        state = RouteTimeout.Observe(state, "JP-original", At(190), RouteProbeResult.Timeout);
        Check(state.CanAttempt(At(190)), "continuous timeouts past 180 seconds qualify");
        state.NextAttempt = At(235);
        Check(!state.CanAttempt(At(200)), "retry cooldown holds even after the threshold");
        Check(RouteTimeout.Observe(state, "JP-original", At(200), RouteProbeResult.Reply) == null, "any valid reply clears history");
        Check(RouteTimeout.Observe(state, "JP-original", At(200), RouteProbeResult.Unknown) == null, "uncertain core result clears history");
        var gap = RouteTimeout.Observe(state, "JP-original", At(221), RouteProbeResult.Timeout);
        Check(gap.First == At(221) && !gap.CanAttempt(At(221)), "missed samples restart timing");
        var manual = RouteTimeout.Observe(state, "JP-manually-selected", At(200), RouteProbeResult.Timeout);
        Check(manual.First == At(200) && !manual.CanAttempt(At(200)), "a changed selection restarts timing");
        Check(ProxyEngine.CombineMaintenanceProbe(RouteProbeResult.Timeout, RouteProbeResult.Timeout, false) == RouteProbeResult.Timeout,
            "two addresses must time out");
        Check(ProxyEngine.CombineMaintenanceProbe(RouteProbeResult.Timeout, RouteProbeResult.Reply, false) == RouteProbeResult.Reply,
            "one valid response protects the current node");
        Check(ProxyEngine.CombineMaintenanceProbe(RouteProbeResult.Timeout, RouteProbeResult.Unknown, false) == RouteProbeResult.Unknown,
            "controller errors never masquerade as a node timeout");
        Check(ProxyEngine.CombineMaintenanceProbe(RouteProbeResult.Reply, RouteProbeResult.Timeout, true) == RouteProbeResult.Unknown,
            "an alternate needs both addresses to pass");
        Check(ProxyEngine.CombineMaintenanceProbe(RouteProbeResult.Reply, RouteProbeResult.Reply, true) == RouteProbeResult.Reply,
            "healthy alternate passes both addresses");
    }

    private static Dictionary<string, ConnectionCounters> Snapshot(params ConnectionCounters[] rows)
    {
        return rows.ToDictionary(row => row.Id, StringComparer.Ordinal);
    }

    private static ConnectionCounters Connection(string id, string start, long down, long up, string group)
    {
        return new ConnectionCounters { Id = id, Start = start, Download = down, Upload = up, Chains = new[] { group } };
    }

    private static void ConnectionHistory()
    {
        var history = new IdleConnections();
        var idle = Connection("idle", "old", 150, 60, "Custom-fixture");
        var first = history.Observe(Snapshot(idle), At(0));
        Check(first.SetEquals(new[] { "Custom-fixture" }), "new connections with return traffic count as evidence");
        for (int second = 10; second <= 180; second += 10)
        {
            var inbound = history.Observe(Snapshot(idle,
                Connection("download", "old", second, 0, "GPT-Direct"),
                Connection("upload", "old", 0, second, "Gemini-Direct")), At(second));
            Check(inbound.SetEquals(new[] { "GPT-Direct" }), "return traffic resets only the affected route");
            if (second == 170) Check(history.Eligible(At(170)).Count == 0, "never under three minutes");
        }
        var ready = history.Eligible(At(180));
        Check(ready.Count == 1 && ready[0].Id == "idle", "keeps download and upload activity and admits previously active long connections after idle");
        Check(history.StillIdle(ready[0], At(180), At(180)), "fresh counters match candidate");
        Check(!history.StillIdle(ready[0], At(181), At(180)), "a new observation is required before deletion");
        Check(!history.StillIdle(ready[0], At(180), At(179)), "controller response delay cannot count as idle time");
        history.Observe(Snapshot(Connection("idle", "old", 151, 60, "Custom-fixture")), At(181));
        Check(!history.StillIdle(ready[0], At(181), At(181)), "refresh detects newly resumed download");
        history.Observe(Snapshot(Connection("idle", "new", 150, 60, "Custom-fixture")), At(182));
        Check(!history.StillIdle(ready[0], At(182), At(182)), "reused connection ID is treated as new");
        history.Observe(null, At(183));
        Check(history.Eligible(At(183)).Count == 0, "controller sampling error clears history");
        for (int second = 0; second <= 170; second += 10) history.Observe(Snapshot(idle), At(200 + second));
        history.Observe(Snapshot(idle), At(400));
        Check(history.Eligible(At(400)).Count == 0, "sampling gap is never counted as idle");
        history.Observe(Snapshot(), At(401));
        history.Observe(Snapshot(idle), At(402));
        Check(history.Eligible(At(402)).Count == 0, "connection disappearance clears its previous samples");

        const string prefix = "{\"downloadTotal\":12345,\"uploadTotal\":789,\"connections\":";
        Check(ProxyEngine.ParseMaintenanceConnections(prefix + "null}").Count == 0, "core may represent no connections as null");
        Check(ProxyEngine.ParseMaintenanceConnections(prefix + "[]}").Count == 0, "empty list is a valid sample");
        Check(ProxyEngine.ParseMaintenanceConnections("{\"connections\":null}") == null, "partial controller response is discarded");
        string row = "{\"id\":\"ba5b75eb-0bb3-47ff-a718-123456789012\",\"start\":\"2026-01-01T00:00:00Z\",\"download\":4294967297,\"upload\":10,\"chains\":[\"Custom-fixture\"]}";
        var parsed = ProxyEngine.ParseMaintenanceConnections(prefix + "[" + row + "]}").Values.Single();
        Check(parsed.Download == 4294967297 && parsed.Upload == 10 && parsed.Chains[0] == "Custom-fixture", "64-bit byte counters and group metadata are parsed");
        Check(ProxyEngine.ParseMaintenanceConnections(prefix + "[" + row + "," + row + "]}") == null, "duplicate IDs invalidate the observation");
    }

    private static string SelectGroup(string id, params string[] nodes)
    {
        return string.Join(Environment.NewLine, new[] { "  - name: \"" + id + "\"", "    type: select", "    proxies:" }
            .Concat(nodes.Select(n => "      - \"" + n + "\""))) + Environment.NewLine;
    }

    private static void TargetedYaml()
    {
        string before = "proxy-groups:" + Environment.NewLine;
        string unchanged = SelectGroup("GPT-Direct", "US A", "US B");
        string general = SelectGroup("General-Proxy", "JP A", "JP B", "US A");
        string after = "rules:" + Environment.NewLine + "  - MATCH,General-Proxy" + Environment.NewLine;
        string original = before + unchanged + SelectGroup("Browser-JP-Direct", "JP A", "JP B", "JP C") + general + after;
        Check(ProxyEngine.MoveMaintenanceNodeFirst(original, "Browser-JP-Direct", "JP A", "JP B") ==
            before + unchanged + SelectGroup("Browser-JP-Direct", "JP B", "JP A", "JP C") + general + after,
            "only the target select group changes, including when General shares the same nodes");
        Check(ProxyEngine.MoveMaintenanceNodeFirst(original, "Browser-JP-Direct", "JP A", "US A") == null,
            "candidate in another group's options is refused");
        Check(ProxyEngine.MoveMaintenanceNodeFirst(original, "Browser-JP-Direct", "JP B", "JP C") == null,
            "configuration with a different pinned node is refused");
        Check(ProxyEngine.MoveMaintenanceNodeFirst(original, "General-Proxy", "JP A", "JP A") == original,
            "validate General's existing default without changing it");
        Check(ProxyEngine.MoveMaintenanceNodeFirst(original + general, "General-Proxy", "JP A", "JP A") == null,
            "ambiguous duplicate group is refused");
        Check(ProxyEngine.MoveMaintenanceNodeFirst(original.Replace("type: select", "type: fallback"), "GPT-Direct", "US A", "US B") == null,
            "non-select cores cannot be used");
    }

    private static void GuardChecks()
    {
        var cfg = new RouterConfig {active_source_id="a",secondary_source_id="b",secondary_source_path="other.yaml"};
        Check(ProxyEngine.InUseByChannel(cfg,"a",null),"primary protected");
        Check(ProxyEngine.InUseByChannel(cfg,"b",null),"secondary protected");
        Check(ProxyEngine.InUseByChannel(cfg,"alias","OTHER.yaml"),"secondary path alias protected");
        Check(!ProxyEngine.InUseByChannel(cfg,"unused",null),"unused subscription removable");
        Check(ProxyEngine.CountriesAgree("JP","JP","JP"),"matching duplicate checks");
        Check(ProxyEngine.CountriesAgree("UK","GB","GB"),"UK canonical mapping");
        Check(!ProxyEngine.CountriesAgree("JP","US","JP"),"conflicting country");
        Check(!ProxyEngine.CountriesAgree("US",null,"US"),"unverified country");
        Check(!ProxyEngine.CountriesAgree("ZZ","ZZ","ZZ"),"unknown country");
        Check(ProxyGuard.LocalTarget(1,"http=127.0.0.1:7890;https=localhost:7890",""),"loopback protocol proxies");
        Check(ProxyGuard.LocalTarget(0,"",""),"cleared system proxy");
        Check(!ProxyGuard.LocalTarget(1,"http=127.0.0.1:7890;https=example.org:1234",""),"external proxy protected");
        Check(!ProxyGuard.LocalTarget(1,"127.0.0.1:7890","example.pac"),"PAC protected");
        var f = new CoreFailureWindow();
        Check(!f.NeedRestart(0,false,true) && !f.NeedRestart(2000,false,true) && f.NeedRestart(4000,false,true),"three failures to restart");
        f.Started(4000);
        Check(!f.NeedRestart(4200,true,true) && f.NeedRestart(6100,true,true),"crash backoff then restart");
        f.Healthy(7000);
        Check(!f.NeedRestart(9000,false,true),"success resets failures");
        Check(!f.NeedRestart(12000,false,false) && !f.NeedRestart(14000,false,false),"hang toggle respected");
        var t = new RepairThrottle();
        for (int i=0;i<5;i++) { Check(t.Allow(500*i),"permit bounded recovery"); t.Record(500*i,true); }
        Check(!t.Allow(7000) && t.Allow(30000),"bounded write rate");
        t.Reset(); t.Record(0,false);
        Check(!t.Allow(999) && t.Allow(1000),"failed verification backs off");
        Check(!new RouteLineRule().timeout_switch && new UserSettings().auto_clear_stalls,"opt-in switching and scheduled maintenance");
    }

    public static int Main()
    {
        GuardChecks();
        NodeSources();
        TimeoutHistory();
        ConnectionHistory();
        TargetedYaml();
        Console.WriteLine("Routing maintenance checks passed ({0})", _checks);
        return 0;
    }
}
