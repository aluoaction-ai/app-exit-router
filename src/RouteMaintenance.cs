using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace AppExitRouter
{
    internal sealed class RouteNodeOrigin
    {
        private readonly bool _secondary;
        private readonly string _channel, _subscription, _type, _path;

        private RouteNodeOrigin(bool secondary, string channel, string subscription, string type, string path)
        {
            _secondary = secondary;
            _channel = channel;
            _subscription = subscription;
            _type = type;
            _path = path;
        }

        internal static RouteNodeOrigin ForConfig(RouterConfig cfg, bool secondary)
        {
            string type = secondary ? cfg.secondary_source_type : cfg.source_type;
            string path = secondary ? cfg.secondary_source_path : cfg.source_path;
            string channel = secondary ? cfg.secondary_channel : cfg.active_channel;
            string source = secondary ? cfg.secondary_source_id : cfg.active_source_id;
            if ((type != "local_file" && type != "subscription_url") || string.IsNullOrWhiteSpace(path) ||
                string.IsNullOrWhiteSpace(channel) || string.IsNullOrWhiteSpace(source)) return null;
            return new RouteNodeOrigin(secondary, channel, source, type, path);
        }

        internal bool Matches(RouterConfig cfg)
        {
            var current = ForConfig(cfg, _secondary);
            return current != null && _channel == current._channel && _subscription == current._subscription &&
                _type == current._type && _path == current._path;
        }

        internal bool Contains(ParsedNode node, string country)
        {
            return node != null && ReferenceEquals(this, node.MaintenanceOrigin) && node.CountryCode == country &&
                node.MaintenanceCountry == country;
        }

        private static readonly HashSet<string> RemoteProxyTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "wireguard", "anytls",
            "ssh", "snell", "socks5", "http", "mieru"
        };

        internal static string DetectCountry(string name, string server, string type)
        {
            if (!RemoteProxyTypes.Contains(type) || !IsRemoteHost(server)) return null;
            var countries = CountryCatalog.Specs.Where(s => s.Pattern.IsMatch(name)).Take(2).ToArray();
            return countries.Length == 1 ? countries[0].Code : null;
        }

        private static bool IsRemoteHost(string server)
        {
            string host = server.Trim().Trim('[', ']').TrimEnd('.');
            IPAddress ip;
            if (!IPAddress.TryParse(host, out ip))
                return host.IndexOf('.') > 0 && Uri.CheckHostName(host) == UriHostNameType.Dns &&
                    !host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) &&
                    !host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) &&
                    !host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase);
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (IPAddress.IsLoopback(ip)) return false;
            byte[] bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                return !ip.IsIPv6LinkLocal && !ip.IsIPv6SiteLocal && !ip.IsIPv6Multicast &&
                    !ip.Equals(IPAddress.IPv6Any) && (bytes[0] & 0xFE) != 0xFC;
            return bytes[0] != 0 && bytes[0] != 10 && bytes[0] < 224 &&
                !(bytes[0] == 169 && bytes[1] == 254) && !(bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) &&
                !(bytes[0] == 192 && bytes[1] == 168) && !(bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127);
        }
    }

    internal enum RouteProbeResult { Unknown, Reply, Timeout }

    internal sealed class RouteTimeout
    {
        internal const int LimitSeconds = 180;
        private const int MaximumGapSeconds = 30;
        internal readonly string Node;
        internal TimeSpan First, Last, NextAttempt;
        internal int CandidateOffset;

        internal RouteTimeout(string node, TimeSpan at)
        {
            Node = node;
            First = Last = at;
        }

        internal static RouteTimeout Observe(RouteTimeout previous, string node, TimeSpan at, RouteProbeResult result)
        {
            if (result != RouteProbeResult.Timeout) return null;
            if (previous == null || previous.Node != node || !previous.IsContinuous(at))
                return new RouteTimeout(node, at);
            previous.Last = at;
            return previous;
        }

        internal bool IsContinuous(TimeSpan at) { return at >= Last && (at - Last).TotalSeconds <= MaximumGapSeconds; }
        internal bool CanAttempt(TimeSpan at)
        {
            return (Last - First).TotalSeconds > LimitSeconds && at >= NextAttempt && IsContinuous(at);
        }
    }

    internal sealed class ConnectionCounters
    {
        internal string Id, Start;
        internal long Download, Upload;
        internal string[] Chains;

        internal bool HasSameCounters(ConnectionCounters other)
        {
            return Id == other.Id && Start == other.Start && Download == other.Download && Upload == other.Upload;
        }
    }

    internal sealed class IdleConnections
    {
        private const int MinimumIdleSeconds = 180;
        private const int MaximumGapSeconds = 25;
        private sealed class Sample
        {
            internal ConnectionCounters Counters;
            internal TimeSpan UnchangedSince;
        }
        private Dictionary<string, Sample> _samples = new Dictionary<string, Sample>(StringComparer.Ordinal);
        private TimeSpan? _last;

        internal void Reset() { _samples.Clear(); _last = null; }

        internal HashSet<string> Observe(Dictionary<string, ConnectionCounters> counters, TimeSpan at)
        {
            var inbound = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (counters == null || !_last.HasValue || at < _last.Value || (at - _last.Value).TotalSeconds > MaximumGapSeconds)
                Reset();
            if (counters == null) return inbound;
            var next = new Dictionary<string, Sample>(StringComparer.Ordinal);
            foreach (var row in counters.Values)
            {
                Sample before;
                _samples.TryGetValue(row.Id, out before);
                bool sameConnection = before != null && before.Counters.Start == row.Start;
                if (row.Download > (sameConnection ? before.Counters.Download : 0)) inbound.UnionWith(row.Chains);
                next.Add(row.Id, new Sample
                {
                    Counters = row,
                    UnchangedSince = sameConnection && before.Counters.HasSameCounters(row) ? before.UnchangedSince : at
                });
            }
            _samples = next;
            _last = at;
            return inbound;
        }

        internal List<ConnectionCounters> Eligible(TimeSpan at)
        {
            if (!_last.HasValue || at < _last.Value || (at - _last.Value).TotalSeconds > MaximumGapSeconds)
                return new List<ConnectionCounters>();
            return _samples.Values.Where(s => (at - s.UnchangedSince).TotalSeconds >= MinimumIdleSeconds)
                .OrderBy(s => s.UnchangedSince).Select(s => s.Counters).ToList();
        }

        internal bool StillIdle(ConnectionCounters candidate, TimeSpan receivedAt, TimeSpan requestedAt)
        {
            Sample sample;
            return _last == receivedAt && _samples.TryGetValue(candidate.Id, out sample) &&
                (requestedAt - sample.UnchangedSince).TotalSeconds >= MinimumIdleSeconds && sample.Counters.HasSameCounters(candidate);
        }
    }

    public partial class ProxyEngine
    {
        private static readonly string[] MaintenanceProbeUrls =
        {
            "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"
        };
        private const int MaintenanceProbeTimeoutMs = 3500;
        private const int CandidateBatchSize = 4;
        private readonly Stopwatch _maintenanceClock = Stopwatch.StartNew();
        private readonly object _maintenanceLock = new object();
        private readonly object _connectionObservationLock = new object();
        private readonly Dictionary<string, RouteTimeout> _maintenanceTimeouts = new Dictionary<string, RouteTimeout>(StringComparer.OrdinalIgnoreCase);
        private readonly IdleConnections _idleConnections = new IdleConnections();
        private Dictionary<string, bool> _maintenanceEligible = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private long _maintenanceEpoch;
        private int _maintenanceTickBusy, _connectionMaintenanceBusy;
        private TimeSpan _nextMaintenanceSweep, _nextAutoClear;
        private int _clearRuns, _clearCount;
        private string _switchingLine = "", _lastSwitch = "";

        private sealed class MaintenanceLine
        {
            internal string Id, Current;
            internal string[] Candidates;
            internal long Epoch;
            internal int Revision;
        }

        public void ResetLineMaintenance()
        {
            lock (_maintenanceLock)
            {
                Interlocked.Increment(ref _maintenanceEpoch);
                _maintenanceTimeouts.Clear();
                _maintenanceEligible.Clear();
                _idleConnections.Reset();
                _nextMaintenanceSweep = TimeSpan.Zero;
            }
        }

        public Dictionary<string, object> MaintenanceSummary()
        {
            lock (_maintenanceLock)
            {
                TimeSpan now = _maintenanceClock.Elapsed;
                return new Dictionary<string, object>
                {
                    { "eligible", new Dictionary<string, bool>(_maintenanceEligible, StringComparer.OrdinalIgnoreCase) },
                    { "timeouts", _maintenanceTimeouts.Where(p => p.Value.IsContinuous(now))
                        .ToDictionary(p => p.Key, p => (int)(p.Value.Last - p.Value.First).TotalSeconds, StringComparer.OrdinalIgnoreCase) },
                    { "switching", _switchingLine },
                    { "next_clear", Math.Max(0, (int)Math.Ceiling((_nextAutoClear - now).TotalSeconds)) },
                    { "clear_runs", _clearRuns }, { "clear_count", _clearCount }, { "last_switch", _lastSwitch }
                };
            }
        }

        public void MaintenanceTick(bool autoClear)
        {
            if (Interlocked.Exchange(ref _maintenanceTickBusy, 1) != 0) return;
            try
            {
                TimeSpan now = _maintenanceClock.Elapsed;
                bool runSweep, runClear;
                lock (_maintenanceLock)
                {
                    if (!autoClear) _nextAutoClear = TimeSpan.Zero;
                    else if (_nextAutoClear == TimeSpan.Zero) _nextAutoClear = now.Add(TimeSpan.FromMinutes(30));
                    runClear = autoClear && _nextAutoClear <= now;
                    runSweep = now >= _nextMaintenanceSweep;
                    if (runSweep) _nextMaintenanceSweep = now.Add(TimeSpan.FromSeconds(10));
                }
                if (!runSweep && !runClear) return;
                bool allowed = MaintenanceAllowed;
                if (!allowed)
                {
                    ResetLineMaintenance();
                    if (runClear) lock (_maintenanceLock) _nextAutoClear = now.Add(TimeSpan.FromMinutes(30));
                }
                long epoch = Interlocked.Read(ref _maintenanceEpoch);
                if (allowed && runClear && Interlocked.Exchange(ref _connectionMaintenanceBusy, 1) == 0)
                {
                    lock (_maintenanceLock) _nextAutoClear = now.Add(TimeSpan.FromMinutes(30));
                    ThreadPool.QueueUserWorkItem(_ => RunIdleCleanup(epoch));
                }
                if (!runSweep) return;
                var lines = new List<MaintenanceLine>();
                var eligibility = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                lock (_cfgLock)
                {
                    foreach (var rule in _routerCfg.route_lines)
                    {
                        var line = GetMaintenanceLine(rule, epoch);
                        eligibility[rule.id] = line != null;
                        if (line != null && rule.timeout_switch) lines.Add(line);
                    }
                }
                lock (_maintenanceLock)
                {
                    if (_maintenanceEpoch != epoch) return;
                    _maintenanceEligible = eligibility;
                    if (!allowed) _nextMaintenanceSweep = now.Add(TimeSpan.FromSeconds(10));
                    var active = new HashSet<string>(lines.Select(l => l.Id), StringComparer.OrdinalIgnoreCase);
                    foreach (string disabled in _maintenanceTimeouts.Keys.Where(k => !active.Contains(k)).ToArray())
                        _maintenanceTimeouts.Remove(disabled);
                }
                if (!allowed || !ObserveMaintenanceConnections(epoch)) return;
                Parallel.ForEach(lines, new ParallelOptions { MaxDegreeOfParallelism = 4 }, CheckLineTimeout);
            }
            finally { Interlocked.Exchange(ref _maintenanceTickBusy, 0); }
        }

        private MaintenanceLine GetMaintenanceLine(RouteLineRule rule, long epoch)
        {
            string pinned;
            ParsedNode node;
            List<string> pool;
            bool fallback;
            if (!IsCountryLockedProxyLine(rule) ||
                !_groupFallbackMap.TryGetValue(rule.id, out fallback) || fallback ||
                !_routerCfg.selected_nodes.TryGetValue(rule.id, out pinned) || string.IsNullOrEmpty(pinned) ||
                !_nodeMap.TryGetValue(pinned, out node) || node.MaintenanceOrigin == null ||
                !node.MaintenanceOrigin.Matches(_routerCfg) || !node.MaintenanceOrigin.Contains(node, rule.country) ||
                !_groupPools.TryGetValue(rule.id, out pool) || !pool.Contains(pinned)) return null;

            var candidates = pool.Where(name =>
            {
                ParsedNode option;
                return name != pinned && _nodeMap.TryGetValue(name, out option) && node.MaintenanceOrigin.Contains(option, rule.country);
            }).Distinct(StringComparer.Ordinal).ToArray();
            return candidates.Length == 0 ? null : new MaintenanceLine
            {
                Id = rule.id, Current = pinned, Candidates = candidates, Epoch = epoch, Revision = _revision
            };
        }

        internal static bool IsCountryLockedProxyLine(RouteLineRule rule)
        {
            return !rule.bypass_direct && string.IsNullOrEmpty(rule.exit_id) &&
                CountryCatalog.Specs.Any(c => c.Code == rule.country);
        }

        private bool CurrentMaintenanceEpoch(long epoch)
        {
            return Interlocked.Read(ref _maintenanceEpoch) == epoch;
        }

        private void CheckLineTimeout(MaintenanceLine line)
        {
            if (!CurrentMaintenanceEpoch(line.Epoch)) return;
            string now;
            List<string> options;
            ReadGroupInfo(line.Id, out now, out options, true);
            var result = now == line.Current && options.Contains(now) ? ProbeMaintenanceNode(now) : RouteProbeResult.Unknown;
            lock (_maintenanceLock)
            {
                if (_maintenanceEpoch != line.Epoch || Volatile.Read(ref _revision) != line.Revision) return;
                TimeSpan sampledAt = _maintenanceClock.Elapsed;
                RouteTimeout existing;
                _maintenanceTimeouts.TryGetValue(line.Id, out existing);
                var state = RouteTimeout.Observe(existing, line.Current, sampledAt, result);
                if (state == null) { _maintenanceTimeouts.Remove(line.Id); return; }
                _maintenanceTimeouts[line.Id] = state;
                if (_switchingLine.Length != 0 || !state.CanAttempt(sampledAt)) return;
                _switchingLine = line.Id;
                _lastSwitch = "正在复测原节点和同订阅同国节点";
                int offset = state.CandidateOffset;
                state.CandidateOffset = offset + CandidateBatchSize >= line.Candidates.Length ? 0 : offset + CandidateBatchSize;
                state.NextAttempt = sampledAt.Add(TimeSpan.FromSeconds(45));
                ThreadPool.QueueUserWorkItem(_ => TrySwitchLine(line, offset));
            }
        }

        private void TrySwitchLine(MaintenanceLine line, int offset)
        {
            string message = "未找到通过复验的同订阅同国节点";
            try
            {
                if (!CurrentMaintenanceEpoch(line.Epoch) || !MaintenanceAllowed || !ConfirmOriginalTimeout(line))
                {
                    message = "原节点恢复或状态已变化，已取消换线";
                    return;
                }
                var candidates = line.Candidates.Skip(offset).Take(CandidateBatchSize).ToArray();
                var responsive = new bool[candidates.Length];
                Parallel.For(0, candidates.Length, new ParallelOptions { MaxDegreeOfParallelism = 2 }, i =>
                {
                    responsive[i] = CurrentMaintenanceEpoch(line.Epoch) && ProbeMaintenanceNode(candidates[i], true) == RouteProbeResult.Reply;
                });
                string candidate = null;
                foreach (string option in candidates.Where((_, i) => responsive[i]))
                {
                    if (!CurrentMaintenanceEpoch(line.Epoch) || !MaintenanceAllowed) return;
                    if (ProbeMaintenanceNode(option, true) != RouteProbeResult.Reply) continue;
                    if (VerifyCandidateCountry(line, option)) { candidate = option; break; }
                    message = "候选出口国家未通过双重核验，保留原节点";
                }
                if (candidate == null || !CurrentMaintenanceEpoch(line.Epoch)) return;
                if (!ConfirmOriginalTimeout(line)) { message = "原节点恢复或状态已变化，已取消换线"; return; }
                if (!ObserveMaintenanceConnections(line.Epoch) || !MaintenanceAllowed)
                {
                    message = "网络或内核状态未确认，已取消换线";
                    return;
                }
                message = CommitMaintenanceSwitch(line, candidate);
            }
            catch { message = "换线校验未完成，已停止本次尝试"; }
            finally
            {
                lock (_maintenanceLock)
                {
                    _switchingLine = "";
                    _lastSwitch = _maintenanceEpoch == line.Epoch ? message : "状态已变化，已结束换线检测";
                }
            }
        }

        private bool ConfirmOriginalTimeout(MaintenanceLine line)
        {
            if (!CurrentMaintenanceEpoch(line.Epoch)) return false;
            var result = ProbeMaintenanceNode(line.Current);
            lock (_maintenanceLock)
            {
                RouteTimeout state;
                if (_maintenanceEpoch != line.Epoch || !_maintenanceTimeouts.TryGetValue(line.Id, out state) || state.Node != line.Current)
                    return false;
                TimeSpan at = _maintenanceClock.Elapsed;
                if (result != RouteProbeResult.Timeout || !state.IsContinuous(at))
                {
                    _maintenanceTimeouts.Remove(line.Id);
                    return false;
                }
                state.Last = at;
                return true;
            }
        }

        private RouteProbeResult ProbeMaintenanceNode(string node, bool requireBothReplies = false)
        {
            var first = ProbeMaintenanceAddress(node, MaintenanceProbeUrls[0]);
            if (requireBothReplies && first != RouteProbeResult.Reply) return RouteProbeResult.Unknown;
            if (!requireBothReplies && first == RouteProbeResult.Reply) return RouteProbeResult.Reply;
            var second = ProbeMaintenanceAddress(node, MaintenanceProbeUrls[1]);
            return CombineMaintenanceProbe(first, second, requireBothReplies);
        }

        internal static RouteProbeResult CombineMaintenanceProbe(RouteProbeResult first, RouteProbeResult second, bool requireBothReplies)
        {
            if (requireBothReplies)
                return first == RouteProbeResult.Reply && second == RouteProbeResult.Reply ? RouteProbeResult.Reply : RouteProbeResult.Unknown;
            if (first == RouteProbeResult.Reply || second == RouteProbeResult.Reply) return RouteProbeResult.Reply;
            return first == RouteProbeResult.Timeout && second == RouteProbeResult.Timeout ? RouteProbeResult.Timeout : RouteProbeResult.Unknown;
        }

        private RouteProbeResult ProbeMaintenanceAddress(string node, string url)
        {
            var elapsed = Stopwatch.StartNew();
            try
            {
                string path = "/proxies/" + Uri.EscapeDataString(node) + "/delay?url=" + Uri.EscapeDataString(url) +
                    "&timeout=" + MaintenanceProbeTimeoutMs;
                var reply = Json.DeserializeObject(MihomoApi(path, "GET", null, MaintenanceProbeTimeoutMs + 1500)) as Dictionary<string, object>;
                long delay;
                return ReadCounter(reply, "delay", out delay) && delay > 0 ? RouteProbeResult.Reply : RouteProbeResult.Unknown;
            }
            catch (WebException ex)
            {
                try
                {
                    using (var response = ex.Response as HttpWebResponse)
                    {
                        if (response == null || response.StatusCode != HttpStatusCode.GatewayTimeout ||
                            elapsed.ElapsedMilliseconds < MaintenanceProbeTimeoutMs - 300) return RouteProbeResult.Unknown;
                        using (var reader = new StreamReader(response.GetResponseStream()))
                        {
                            var obj = Json.DeserializeObject(reader.ReadToEnd()) as Dictionary<string, object>;
                            string message = ReadText(obj, "message");
                            if (String.Equals(message, "timeout", StringComparison.OrdinalIgnoreCase) ||
                                message.IndexOf("deadline exceeded", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                message.IndexOf("i/o timeout", StringComparison.OrdinalIgnoreCase) >= 0)
                                return RouteProbeResult.Timeout;
                        }
                    }
                }
                catch { }
            }
            catch { }
            return RouteProbeResult.Unknown;
        }

        private static bool MaintenanceSourceChanged(RouterConfig old, RouterConfig next)
        {
            var oldBrowser = old.route_lines.FirstOrDefault(l => l.id.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase));
            var nextBrowser = next.route_lines.FirstOrDefault(l => l.id.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase));
            return old.active_channel != next.active_channel || old.active_source_id != next.active_source_id ||
                old.source_type != next.source_type || old.source_path != next.source_path ||
                old.secondary_channel != next.secondary_channel || old.secondary_source_id != next.secondary_source_id ||
                old.secondary_source_type != next.secondary_source_type || old.secondary_source_path != next.secondary_source_path ||
                oldBrowser == null || nextBrowser == null || oldBrowser.exit_id != nextBrowser.exit_id;
        }

        private string CommitMaintenanceSwitch(MaintenanceLine line, string candidate)
        {
            const string cancelled = "线路或选择已变化，已取消换线";
            lock (_cfgLock)
            {
                if (!CurrentMaintenanceEpoch(line.Epoch) || _revision != line.Revision || !MaintenanceAllowed) return cancelled;
                var rule = _routerCfg.route_lines.FirstOrDefault(r => r.id == line.Id);
                var current = rule != null && rule.timeout_switch ? GetMaintenanceLine(rule, line.Epoch) : null;
                if (current == null || current.Current != line.Current || !current.Candidates.Contains(candidate)) return cancelled;
                lock (_maintenanceLock)
                {
                    RouteTimeout state;
                    if (!_maintenanceTimeouts.TryGetValue(line.Id, out state) || state.Node != line.Current ||
                        (state.Last - state.First).TotalSeconds <= RouteTimeout.LimitSeconds ||
                        !state.IsContinuous(_maintenanceClock.Elapsed)) return cancelled;
                }
                string live;
                List<string> options;
                ReadGroupInfo(line.Id, out live, out options, true);
                var pool = _groupPools[line.Id];
                if (live != line.Current || options.Count != pool.Count ||
                    !new HashSet<string>(options, StringComparer.Ordinal).SetEquals(pool)) return cancelled;
                string priorYaml = _baseYaml;
                string newYaml = MoveMaintenanceNodeFirst(priorYaml, line.Id, line.Current, candidate);
                if (newYaml == null || !File.Exists(AppMeta.ConfigPath) || File.ReadAllText(AppMeta.ConfigPath) != priorYaml)
                    return "无法确认当前线路配置，已取消换线";
                var next = Copy(_routerCfg);
                if (line.Id.Equals(BrowserGroup, StringComparison.OrdinalIgnoreCase))
                {
                    string general;
                    ReadGroupInfo("General-Proxy", out general, out options, true);
                    if (!options.Contains(general) || MoveMaintenanceNodeFirst(priorYaml, "General-Proxy", general, general) == null)
                        return "无法确认通用线路出口，已取消换线";
                    next.maintenance_general_node = general;
                }
                next.selected_nodes[line.Id] = candidate;
                next.source_selected_nodes[next.active_source_id] = new Dictionary<string, string>(next.selected_nodes);
                bool attempted = false, yamlSaved = false;
                try
                {
                    if (!CurrentMaintenanceEpoch(line.Epoch)) return cancelled;
                    attempted = true;
                    PutMaintenanceSelection(line.Id, candidate);
                    ReadGroupInfo(line.Id, out live, out options, true);
                    if (live != candidate || !CurrentMaintenanceEpoch(line.Epoch)) throw new InvalidOperationException();
                    SafeFile.WriteAllTextAtomic(AppMeta.ConfigPath, newYaml);
                    yamlSaved = true;
                    if (!CurrentMaintenanceEpoch(line.Epoch)) throw new InvalidOperationException();
                    StateStore.SaveRouterConfig(next);
                }
                catch
                {
                    bool restored = !attempted || RestoreMaintenanceSelection(line, candidate);
                    if (yamlSaved)
                    {
                        try { SafeFile.WriteAllTextAtomic(AppMeta.ConfigPath, priorYaml); }
                        catch { restored = false; }
                    }
                    if (!restored)
                    {
                        lock (_probeLock) _probe.source_warning = "自动换线回退未能确认，请检查当前专线与内核。";
                        lock (_maintenanceLock) _maintenanceTimeouts.Remove(line.Id);
                    }
                    return restored ? "换线未完成，原节点已确认" : "换线回退未能确认，请检查专线";
                }

                _routerCfg = next;
                _baseYaml = newYaml;
                var reordered = new List<string> { candidate };
                reordered.AddRange(pool.Where(n => n != candidate));
                _groupPools[line.Id] = reordered;
                _revision++;
                lock (_maintenanceLock) _maintenanceTimeouts.Remove(line.Id);
                Logger.Info("同订阅同国自动换线已完成");
                ThreadPool.QueueUserWorkItem(_ => { try { RunReadOnlyProbe(); } catch { } });
                return "同订阅同国换线成功";
            }
        }

        private void PutMaintenanceSelection(string group, string node)
        {
            MihomoApi("/proxies/" + Uri.EscapeDataString(group), "PUT", new { name = node }, 1500);
        }

        private bool RestoreMaintenanceSelection(MaintenanceLine line, string candidate)
        {
            try
            {
                string live;
                List<string> options;
                ReadGroupInfo(line.Id, out live, out options, true);
                if (live == line.Current) return true;
                if (live != candidate || !options.Contains(line.Current)) return false;
                PutMaintenanceSelection(line.Id, line.Current);
                ReadGroupInfo(line.Id, out live, out options, true);
                return live == line.Current;
            }
            catch { return false; }
        }

        internal static string MoveMaintenanceNodeFirst(string yaml, string group, string current, string candidate)
        {
            if (string.IsNullOrEmpty(yaml)) return null;
            string eol = Environment.NewLine;
            string header = eol + "  - name: " + YamlQuote(group) + eol + "    type: select" + eol + "    proxies:" + eol;
            int groupAt = yaml.IndexOf(header, StringComparison.Ordinal);
            if (groupAt < 0 || yaml.IndexOf(header, groupAt + header.Length, StringComparison.Ordinal) >= 0) return null;
            int first = groupAt + header.Length;
            string firstOption = "      - " + YamlQuote(current) + eol;
            string newOption = "      - " + YamlQuote(candidate) + eol;
            if (yaml.IndexOf(firstOption, first, StringComparison.Ordinal) != first) return null;
            if (current == candidate) return yaml;
            for (int at = first + firstOption.Length; at < yaml.Length;)
            {
                int end = yaml.IndexOf(eol, at, StringComparison.Ordinal);
                if (end < 0 || end - at < 8 || yaml.IndexOf("      - ", at, StringComparison.Ordinal) != at) return null;
                if (yaml.IndexOf(newOption, at, StringComparison.Ordinal) == at)
                    return yaml.Substring(0, first) + newOption + yaml.Substring(first, at - first) + yaml.Substring(end + eol.Length);
                at = end + eol.Length;
            }
            return null;
        }

        private static string ReadText(Dictionary<string, object> row, string key)
        {
            object raw;
            return row != null && row.TryGetValue(key, out raw) ? raw as string ?? "" : "";
        }

        private static bool ReadCounter(Dictionary<string, object> row, string key, out long value)
        {
            object raw;
            value = 0;
            if (row == null || !row.TryGetValue(key, out raw) || !(raw is int || raw is long)) return false;
            value = Convert.ToInt64(raw);
            return value >= 0;
        }

        private Dictionary<string, ConnectionCounters> ReadConnectionCounters()
        {
            try { return ParseMaintenanceConnections(MihomoApi("/connections", "GET", null, 2000)); }
            catch { return null; }
        }

        internal static Dictionary<string, ConnectionCounters> ParseMaintenanceConnections(string json)
        {
            try
            {
                var reply = Json.DeserializeObject(json) as Dictionary<string, object>;
                object raw;
                long total;
                if (!ReadCounter(reply, "downloadTotal", out total) || !ReadCounter(reply, "uploadTotal", out total) ||
                    !reply.TryGetValue("connections", out raw)) return null;
                var result = new Dictionary<string, ConnectionCounters>(StringComparer.Ordinal);
                if (raw == null) return result;
                if (!(raw is object[])) return null;
                foreach (var item in (object[])raw)
                {
                    var row = item as Dictionary<string, object>;
                    string id = ReadText(row, "id"), start = ReadText(row, "start");
                    long down, up;
                    Guid validId;
                    if (!Guid.TryParseExact(id, "D", out validId) || string.IsNullOrWhiteSpace(start) ||
                        !ReadCounter(row, "download", out down) || !ReadCounter(row, "upload", out up) ||
                        !row.TryGetValue("chains", out raw) || !(raw is object[])) return null;
                    var chains = ((object[])raw).OfType<string>().ToArray();
                    if (chains.Length != ((object[])raw).Length || result.ContainsKey(id)) return null;
                    result.Add(id, new ConnectionCounters { Id = id, Start = start, Download = down, Upload = up, Chains = chains });
                }
                return result;
            }
            catch { return null; }
        }

        private bool ObserveMaintenanceConnections(long epoch)
        {
            if (!CurrentMaintenanceEpoch(epoch)) return false;
            lock (_connectionObservationLock)
            {
                var counters = ReadConnectionCounters();
                lock (_maintenanceLock)
                {
                    return UpdateMaintenanceConnections(epoch, counters, _maintenanceClock.Elapsed);
                }
            }
        }

        private bool UpdateMaintenanceConnections(long epoch, Dictionary<string, ConnectionCounters> counters, TimeSpan at)
        {
            if (_maintenanceEpoch != epoch) return false;
            var inbound = _idleConnections.Observe(counters, at);
            if (counters == null) _maintenanceTimeouts.Clear();
            else foreach (string group in inbound) _maintenanceTimeouts.Remove(group);
            return counters != null;
        }

        public int ClearIdleNow()
        {
            if (!MaintenanceAllowed || Interlocked.Exchange(ref _connectionMaintenanceBusy, 1) != 0) return 0;
            return RunIdleCleanup(Interlocked.Read(ref _maintenanceEpoch));
        }

        private int RunIdleCleanup(long epoch)
        {
            int closed = 0;
            bool sampled = false;
            try
            {
                if (!MaintenanceAllowed || !ObserveMaintenanceConnections(epoch)) return 0;
                sampled = true;
                List<ConnectionCounters> candidates;
                lock (_maintenanceLock) candidates = _idleConnections.Eligible(_maintenanceClock.Elapsed);
                foreach (var candidate in candidates)
                {
                    if (!CurrentMaintenanceEpoch(epoch) || !MaintenanceAllowed) break;
                    lock (_connectionObservationLock)
                    {
                        TimeSpan requestedAt = _maintenanceClock.Elapsed;
                        var fresh = ReadConnectionCounters();
                        lock (_maintenanceLock)
                        {
                            TimeSpan now = _maintenanceClock.Elapsed;
                            if (!UpdateMaintenanceConnections(epoch, fresh, now)) break;
                            if (!_idleConnections.StillIdle(candidate, now, requestedAt)) continue;
                        }
                        if (!CurrentMaintenanceEpoch(epoch) || !MaintenanceAllowed) break;
                        try
                        {
                            MihomoApi("/connections/" + Uri.EscapeDataString(candidate.Id), "DELETE", null, 1500);
                            closed++;
                        }
                        catch { }
                    }
                }
                return closed;
            }
            finally
            {
                if (sampled)
                {
                    lock (_maintenanceLock) { _clearRuns++; _clearCount = closed; }
                }
                Interlocked.Exchange(ref _connectionMaintenanceBusy, 0);
            }
        }
    }
}
