using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace AppExitRouter
{
    /// <summary>
    /// Built-in local HTTP API & static SPA server on http://127.0.0.1:19092/
    /// </summary>
    public class ApiServer
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
        private readonly object _settingsLock = new object();
        private readonly ProxyEngine _engine;
        private readonly ProxyGuard _guard;
        private readonly Action _exitForUpdate;
        private readonly Action<string> _onThemeChanged;
        private readonly DateTime _startedAt = DateTime.Now;
        private readonly object _procCacheLock = new object();
        private DateTime _procCacheAt = DateTime.MinValue;
        private List<string> _procCache = new List<string>();
        private readonly object _chanCacheLock = new object();
        private DateTime _chanCacheAt = DateTime.MinValue;
        private List<VpnChannelDto> _chanCache = new List<VpnChannelDto>();
        private HttpListener _listener;
        private Thread _thread;
        private volatile bool _running = false;
        private UpdateCheckResult _lastUpdateCheck = null;

        public ApiServer(ProxyEngine engine, ProxyGuard guard, Action exitForUpdate, Action<string> onThemeChanged = null)
        {
            _engine = engine;
            _guard = guard;
            _exitForUpdate = exitForUpdate;
            _onThemeChanged = onThemeChanged;
        }

        public void Start()
        {
            if (_running) return;
            _listener = new HttpListener();
            _listener.Prefixes.Add("http://127.0.0.1:" + AppMeta.UiPort + "/");
            _listener.Start();
            _running = true;
            _thread = new Thread(ListenLoop) { IsBackground = true, Name = "ApiServer" };
            _thread.Start();
            Logger.Info("本地界面与 API 服务已启动: http://127.0.0.1:" + AppMeta.UiPort + "/");

            ThreadPool.QueueUserWorkItem(_ =>
            {
                Thread.Sleep(5000);
                if (AppMeta.Trial) return;
                try { _lastUpdateCheck = Updater.CheckForUpdates(); }
                catch { }
            });
        }

        public void Stop()
        {
            _running = false;
            try { if (_listener != null) _listener.Stop(); }
            catch { }
        }

        private void ListenLoop()
        {
            while (_running)
            {
                try
                {
                    var ctx = _listener.GetContext();
                    ThreadPool.QueueUserWorkItem(_ => Handle(ctx));
                }
                catch
                {
                    if (!_running) break;
                }
            }
        }

        private List<VpnChannelDto> GetChannelsCached(bool forceRefresh)
        {
            lock (_chanCacheLock)
            {
                if (!forceRefresh && (DateTime.Now - _chanCacheAt).TotalSeconds < 6 && _chanCache.Count > 0)
                    return _chanCache;
                _chanCache = _engine.DiscoverChannels();
                _chanCacheAt = DateTime.Now;
                return _chanCache;
            }
        }

        private void InvalidateChannelsCache()
        {
            lock (_chanCacheLock)
            {
                _chanCacheAt = DateTime.MinValue;
            }
        }

        private List<string> GetRunningProcessesCached(bool forceRefresh)
        {
            lock (_procCacheLock)
            {
                if (!forceRefresh && (DateTime.Now - _procCacheAt).TotalSeconds < 4 && _procCache.Count > 0)
                    return _procCache;

                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (var p in Process.GetProcesses())
                    {
                        try
                        {
                            string n = p.ProcessName + ".exe";
                            if (!n.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                                !n.Equals("conhost.exe", StringComparison.OrdinalIgnoreCase) &&
                                !n.Equals("Idle.exe", StringComparison.OrdinalIgnoreCase) &&
                                !n.Equals("System.exe", StringComparison.OrdinalIgnoreCase))
                                names.Add(n);
                        }
                        catch { }
                    }
                }
                catch { }

                _procCache = names.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
                _procCacheAt = DateTime.Now;
                return _procCache;
            }
        }

        private static void WriteBytes(HttpListenerResponse resp, int status, string contentType, byte[] data)
        {
            resp.StatusCode = status;
            resp.ContentType = contentType;
            resp.Headers["Cache-Control"] = "no-store";
            resp.ContentLength64 = data.Length;
            using (var s = resp.OutputStream) s.Write(data, 0, data.Length);
        }

        private static void WriteJson(HttpListenerResponse resp, object obj, int status = 200)
        {
            byte[] data = Encoding.UTF8.GetBytes(Json.Serialize(obj));
            WriteBytes(resp, status, "application/json; charset=utf-8", data);
        }

        private static string ReadBody(HttpListenerRequest req)
        {
            using (var sr = new StreamReader(req.InputStream, Encoding.UTF8))
                return sr.ReadToEnd();
        }

        private static Dictionary<string, string> ParseQueryUtf8(string rawQuery)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(rawQuery)) return map;
            string q = rawQuery.StartsWith("?") ? rawQuery.Substring(1) : rawQuery;
            foreach (string part in q.Split('&'))
            {
                if (string.IsNullOrEmpty(part)) continue;
                int eq = part.IndexOf('=');
                if (eq < 0)
                    map[Uri.UnescapeDataString(part.Replace('+', ' '))] = "";
                else
                    map[Uri.UnescapeDataString(part.Substring(0, eq).Replace('+', ' '))] =
                        Uri.UnescapeDataString(part.Substring(eq + 1).Replace('+', ' '));
            }
            return map;
        }

        private void Handle(HttpListenerContext ctx)
        {
            var req = ctx.Request;
            var resp = ctx.Response;
            try
            {
                resp.Headers["X-Content-Type-Options"] = "nosniff";
                resp.Headers["X-Frame-Options"] = "DENY";
                resp.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'";
                // CSRF / DNS-Rebinding guard
                string origin = req.Headers["Origin"];
                string expectedOrigin = "http://127.0.0.1:" + AppMeta.UiPort;
                if (!string.IsNullOrEmpty(origin) && !origin.Equals(expectedOrigin, StringComparison.OrdinalIgnoreCase))
                {
                    WriteJson(resp, new { ok = false, error = "Forbidden cross-origin request" }, 403);
                    return;
                }
                string hostHdr = req.Headers["Host"];
                if (!string.Equals(hostHdr, "127.0.0.1:" + AppMeta.UiPort, StringComparison.OrdinalIgnoreCase))
                {
                    WriteJson(resp, new { ok = false, error = "Invalid Host header" }, 403);
                    return;
                }

                string path = req.Url.AbsolutePath;
                if (path.StartsWith("/api/", StringComparison.Ordinal))
                {
                    bool read = path == "/api/status" || path == "/api/channels" || path == "/api/discover" ||
                        path == "/api/processes" || path == "/api/update/check";
                    if (req.HttpMethod != (read ? "GET" : "POST"))
                    {
                        WriteJson(resp, new { ok = false, error = "请求方法不支持" }, 405);
                        return;
                    }
                    if ((!read && req.Headers["X-Requested-With"] != "IPExitStabilizer") ||
                        (!string.IsNullOrEmpty(req.Headers["Sec-Fetch-Site"]) && req.Headers["Sec-Fetch-Site"] != "same-origin" && req.Headers["Sec-Fetch-Site"] != "none"))
                    {
                        WriteJson(resp, new { ok = false, error = "请求来源无效" }, 403);
                        return;
                    }
                    if (req.HasEntityBody && (req.ContentLength64 < 0 || req.ContentLength64 > 65536))
                    {
                        WriteJson(resp, new { ok = false, error = "请求过大" }, 413);
                        return;
                    }
                }
                var qs = ParseQueryUtf8(req.Url.Query);

                if (AppMeta.Trial && (path == "/api/toggle" || path == "/api/tun" || path == "/api/update/install" ||
                    path == "/api/codex/repair" || (path == "/api/settings/set" &&
                    (qs.ContainsKey("auto_start") || qs.ContainsKey("cn_game_direct")))))
                {
                    WriteJson(resp, new { ok = false, error = "实网试用不改系统设置或安装版本" }, 403);
                    return;
                }
                if (path == "/api/guard/settings")
                {
                    string key, value, group;
                    qs.TryGetValue("key",out key); qs.TryGetValue("value",out value); qs.TryGetValue("group",out group);
                    string error;
                    lock (_settingsLock) error = _engine.SetGuardSetting(key, value, group);
                    WriteJson(resp, new { ok = error == "", error = error, message = error == "" ? "已保存" : "" });
                    return;
                }
                if (path == "/api/guard/action")
                {
                    string action, message;
                    qs.TryGetValue("action", out action);
                    string error = _engine.GuardAction(action, out message);
                    WriteJson(resp, new { ok = error == "", error = error, message = message });
                    return;
                }

                if (path == "/favicon.ico")
                {
                    if (File.Exists(AppMeta.IconPath))
                        WriteBytes(resp, 200, "image/x-icon", File.ReadAllBytes(AppMeta.IconPath));
                    else
                        WriteBytes(resp, 404, "text/plain", Encoding.UTF8.GetBytes("not found"));
                    return;
                }

                if (path == "/icon.png")
                {
                    if (File.Exists(AppMeta.PngPath))
                        WriteBytes(resp, 200, "image/png", File.ReadAllBytes(AppMeta.PngPath));
                    else
                        WriteBytes(resp, 404, "text/plain", Encoding.UTF8.GetBytes("not found"));
                    return;
                }

                if (path == "/api/status")
                {
                    RouterConfig rcfg;
                    ProbeSnapshot probe;
                    lock (_engine.ConfigLock)
                    {
                        probe = _engine.GetProbeSnapshot();
                        rcfg = _engine.RouterCfg;
                    }
                    var settings = StateStore.LoadSettings();
                    var channels = GetChannelsCached(false);
                    var payload = new Dictionary<string, object>
                    {
                        { "app_name", AppMeta.AppName },
                        { "version", AppMeta.Version },
                        { "repo", AppMeta.RepoSlug },
                        { "developer_email", "aluo0625@qq.com" },
                        { "proxy_addr", AppMeta.ProxyAddr },
                        { "guard", _engine.GuardStatus(settings) },
                        { "paused", _guard.Paused },
                        { "tun_mode", _engine.TunMode },
                        { "tun_admin", ProxyEngine.IsAdmin },
                        { "sys_proxy_ok", ProxyGuard.IsSystemProxyLocked() },
                        { "port_alive", _guard.Ready && ProxyGuard.OwnsCore() },
                        { "hijacks_blocked", _guard.HijacksBlocked },
                        { "last_hijack", _guard.LastHijack },
                        { "uptime_sec", (int)(DateTime.Now - _startedAt).TotalSeconds },
                        { "line_exits", rcfg.route_lines.ToDictionary(x=>x.id,x=>x.exit_id ?? "") },
                        { "berry_state", _engine.BerryState },
                        { "independent_node", _engine.Independent },
                        { "active_channel", rcfg.active_channel },
                        { "active_channel_name", rcfg.active_channel_name },
                        { "active_source_id", rcfg.active_source_id },
                        { "source_type", rcfg.source_type },
                        { "source_label", rcfg.source_label },
                        { "secondary_channel", rcfg.secondary_channel ?? "" },
                        { "secondary_channel_name", rcfg.secondary_channel_name ?? "" },
                        { "secondary_source_id", rcfg.secondary_source_id ?? "" },
                        { "secondary_source_type", rcfg.secondary_source_type ?? "" },
                        { "secondary_source_label", rcfg.secondary_source_label ?? "" },
                        { "secondary_node_count", probe.secondary_node_count },
                        { "secondary_warning", probe.secondary_warning ?? "" },
                        { "active_quota_hints", probe.active_quota_hints },
                        { "blocked_app_rules", probe.blocked_app_rules },
                        { "active_quota_exhausted", probe.active_quota_exhausted },
                        { "all_lines_down", probe.all_lines_down },
                        { "source_warning", probe.source_warning },
                        { "channels", channels },
                        { "hidden_count", _engine.GetHiddenCount() },
                        // Legacy 3-line fields
                        { "gpt_node", probe.gpt_node },
                        { "gpt_options", probe.gpt_options },
                        { "gpt_ms", probe.gpt_ms },
                        { "gpt_ok", probe.gpt_ok },
                        { "gemini_node", probe.gemini_node },
                        { "gemini_options", probe.gemini_options },
                        { "gemini_ms", probe.gemini_ms },
                        { "gemini_ok", probe.gemini_ok },
                        { "browser_node", probe.browser_node },
                        { "browser_options", probe.browser_options },
                        { "browser_ms", probe.browser_ms },
                        { "browser_ok", probe.browser_ok },
                        // Dynamic multi-line & country data
                        { "route_lines", probe.route_lines },
                        { "countries", probe.countries },
                        { "all_nodes", probe.all_nodes },
                        { "all_nodes_meta", probe.all_nodes_meta },
                        { "running_processes", GetRunningProcessesCached(false) },
                        { "last_probe", probe.last_probe },
                        { "app_rules", rcfg.app_rules },
                        { "direct_websites", rcfg.direct_websites ?? new List<DirectWebsiteRule>() },
                        { "builtin_game_direct", new Dictionary<string, object>
                            {
                                { "enabled", settings.cn_game_direct },
                                { "process_count", BuiltinGameDirectCatalog.Processes.Length },
                                { "domain_count", BuiltinGameDirectCatalog.Domains.Length },
                                { "processes", BuiltinGameDirectCatalog.Processes },
                                { "domains", BuiltinGameDirectCatalog.Domains }
                            }
                        },
                        { "settings", settings },
                        { "update_info", _lastUpdateCheck },
                        { "conns", _engine.GetRecentConnections() },
                        { "traffic", _engine.Traffic() },
                        { "logs", Logger.ReadTail(50) }
                    };
                    WriteJson(resp, payload);
                    return;
                }

                if (path == "/api/channels" || path == "/api/discover")
                {
                    var channels = GetChannelsCached(true);
                    var flat = channels.SelectMany(c => c.sources).ToList();
                    WriteJson(resp, new { ok = true, channels = channels, sources = flat, hidden_count = _engine.GetHiddenCount() });
                    return;
                }

                if (path == "/api/line-exit" || path == "/api/blueberry/check")
                {
                    string err;
                    if (path == "/api/blueberry/check") err = _engine.CheckBerry();
                    else
                    {
                        var body = Json.Deserialize<Dictionary<string,string>>(ReadBody(req));
                        err = _engine.SetLineExit(body["line"],body["exit"]);
                    }
                    WriteJson(resp,new {ok=err=="",error=err});
                    return;
                }

                if (path == "/api/channels/switch" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string sourceId = body.ContainsKey("source_id") ? Convert.ToString(body["source_id"]) : "";
                    var candidate = GetChannelsCached(true).SelectMany(ch => ch.sources).FirstOrDefault(x => x.id == sourceId);
                    if (candidate == null || candidate.type == "browser_only" || candidate.quota_exhausted || candidate.node_count == 0)
                    {
                        WriteJson(resp, new { ok = false, error = "订阅不可用、已过期或流量耗尽，请刷新列表" });
                        return;
                    }
                    var saved = _engine.RouterCfg.saved_sources.FirstOrDefault(x => x.id == sourceId);
                    string err = _engine.SwitchSource(candidate.id, candidate.channel_id, candidate.channel_name, candidate.type,
                        candidate.path, candidate.port, candidate.label, saved == null ? "" : saved.url);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err });
                    return;
                }

                if (path == "/api/channels/refresh" && req.HttpMethod == "POST")
                {
                    int chCnt, srcCnt, nodeCnt, secNodeCnt;
                    string err = _engine.RefreshChannelsAndReload(out chCnt, out srcCnt, out nodeCnt, out secNodeCnt);
                    InvalidateChannelsCache();
                    var channels = GetChannelsCached(true);
                    WriteJson(resp, new
                    {
                        ok = string.IsNullOrEmpty(err),
                        error = err,
                        channels = channels,
                        channel_count = chCnt,
                        source_count = srcCnt,
                        node_count = nodeCnt,
                        secondary_node_count = secNodeCnt,
                        hidden_count = _engine.GetHiddenCount()
                    });
                    return;
                }

                if (path == "/api/channels/secondary" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string action = body.ContainsKey("action") ? Convert.ToString(body["action"]) : "set";
                    string err = "";
                    if (action == "clear")
                    {
                        err = _engine.ClearSecondarySource();
                    }
                    else if (action == "promote")
                    {
                        err = _engine.PromoteSecondaryToPrimary();
                    }
                    else
                    {
                        string sourceId = body.ContainsKey("source_id") ? Convert.ToString(body["source_id"]) : "";
                        var candidate = GetChannelsCached(true).SelectMany(ch => ch.sources).FirstOrDefault(x => x.id == sourceId);
                        if (candidate == null || candidate.type == "browser_only" || candidate.quota_exhausted || candidate.node_count == 0)
                        {
                            WriteJson(resp, new { ok = false, error = "所选通道 2 订阅不可用、已过期或流量耗尽，请刷新列表" });
                            return;
                        }
                        var saved = _engine.RouterCfg.saved_sources.FirstOrDefault(x => x.id == sourceId);
                        err = _engine.SetSecondarySource(candidate.id, candidate.channel_id, candidate.channel_name, candidate.type,
                            candidate.path, candidate.label, saved == null ? "" : saved.url);
                    }
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err });
                    return;
                }

                if (path == "/api/sources/save" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string channelName = body.ContainsKey("channel_name") ? Convert.ToString(body["channel_name"]) : "";
                    string name = body.ContainsKey("name") ? Convert.ToString(body["name"]) : "";
                    string type = body.ContainsKey("type") ? Convert.ToString(body["type"]) : "";
                    string val = body.ContainsKey("value") ? Convert.ToString(body["value"]) : "";
                    bool activate = !body.ContainsKey("activate") || Convert.ToBoolean(body["activate"]);

                    SavedSubscription created;
                    string err = _engine.AddSavedSubscription(channelName, name, type, val, activate, out created);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err, id = created != null ? created.id : "" });
                    return;
                }

                if (path == "/api/sources/refresh" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string id = body.ContainsKey("id") ? Convert.ToString(body["id"]) : "";
                    string err = _engine.RefreshSavedSubscription(id);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err });
                    return;
                }

                if (path == "/api/sources/delete" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string id = body.ContainsKey("id") ? Convert.ToString(body["id"]) : "";
                    bool delDisk = body.ContainsKey("delete_disk_file") && Convert.ToBoolean(body["delete_disk_file"]);
                    int deletedFiles;
                    long freedBytes;
                    string err = _engine.RemoveSource(id, delDisk, out deletedFiles, out freedBytes);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err, deleted_files = deletedFiles, freed_bytes = freedBytes, hidden_count = _engine.GetHiddenCount() });
                    return;
                }

                if (path == "/api/channels/delete" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string cid = body.ContainsKey("channel_id") ? Convert.ToString(body["channel_id"]) : "";
                    bool delDisk = body.ContainsKey("delete_disk_files") && Convert.ToBoolean(body["delete_disk_files"]);
                    int deletedFiles;
                    long freedBytes;
                    string err = _engine.RemoveChannel(cid, delDisk, out deletedFiles, out freedBytes);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err, deleted_files = deletedFiles, freed_bytes = freedBytes, hidden_count = _engine.GetHiddenCount() });
                    return;
                }

                if (path == "/api/sources/cleanup" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string cid = body.ContainsKey("channel_id") ? Convert.ToString(body["channel_id"]) : "";
                    bool delDisk = body.ContainsKey("delete_disk_files") && Convert.ToBoolean(body["delete_disk_files"]);
                    int removed, deletedFiles;
                    long freedBytes;
                    string err = _engine.CleanupUnavailableSources(cid, delDisk, out removed, out deletedFiles, out freedBytes);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), removed = removed, deleted_files = deletedFiles, freed_bytes = freedBytes, error = err, hidden_count = _engine.GetHiddenCount() });
                    return;
                }

                if (path == "/api/sources/restore" && req.HttpMethod == "POST")
                {
                    int restored;
                    string err = _engine.RestoreHiddenChannelsAndSources(out restored);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), restored = restored, error = err, hidden_count = _engine.GetHiddenCount() });
                    return;
                }

                if (path == "/api/select")
                {
                    string group = qs.ContainsKey("group") ? qs["group"] : "";
                    string node = qs.ContainsKey("node") ? qs["node"] : "";
                    string err = _engine.SelectNode(group, node);
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err });
                    return;
                }

                if (path == "/api/route-lines" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string action = body.ContainsKey("action") ? Convert.ToString(body["action"]) : "";
                    string id = body.ContainsKey("id") ? Convert.ToString(body["id"]) : "";
                    string name = body.ContainsKey("name") ? Convert.ToString(body["name"]) : "";
                    string desc = body.ContainsKey("description") ? Convert.ToString(body["description"]) : null;
                    string country = body.ContainsKey("country") ? Convert.ToString(body["country"]) : "";
                    string node = body.ContainsKey("selected_node") ? Convert.ToString(body["selected_node"]) : "";

                    string err = "";
                    RouteLineRule created = null;
                    if (action == "update")
                        err = _engine.UpdateRouteLine(id, name, desc, country, node);
                    else if (action == "add")
                        err = _engine.AddRouteLine(name, desc, country, node, out created);
                    else if (action == "delete")
                        err = _engine.DeleteRouteLine(id);
                    else if (action == "set_bypass")
                    {
                        bool bypass = body.ContainsKey("bypass_direct") && Convert.ToBoolean(body["bypass_direct"]);
                        err = _engine.SetRouteLineBypass(id, bypass);
                    }
                    else
                        err = "不支持的操作类型: " + action;

                    WriteJson(resp, new
                    {
                        ok = string.IsNullOrEmpty(err),
                        error = err,
                        created = created,
                        route_lines = _engine.GetProbeSnapshot().route_lines
                    });
                    return;
                }

                if (path == "/api/direct-websites" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string action = body.ContainsKey("action") ? Convert.ToString(body["action"]) : "";
                    string domain = body.ContainsKey("domain") ? Convert.ToString(body["domain"]) : "";
                    string note = body.ContainsKey("note") ? Convert.ToString(body["note"]) : "";
                    string err = "";
                    DirectWebsiteRule added = null;
                    if (action == "add")
                        err = _engine.AddDirectWebsite(domain, note, out added);
                    else if (action == "delete")
                        err = _engine.RemoveDirectWebsite(domain);
                    else if (action == "clear")
                        err = _engine.ClearDirectWebsites();
                    else
                        err = "不支持的操作类型: " + action;

                    WriteJson(resp, new
                    {
                        ok = string.IsNullOrEmpty(err),
                        error = err,
                        added = added,
                        direct_websites = _engine.GetDirectWebsitesCopy()
                    });
                    return;
                }

                if (path == "/api/reset-conn")
                {
                    string key = qs.ContainsKey("key") ? qs["key"] : "";
                    int closed = _engine.CloseConnectionsByKey(key);
                    WriteJson(resp, new { ok = true, closed = closed });
                    return;
                }

                if (path == "/api/probe")
                {
                    _engine.RunReadOnlyProbe(true);
                    WriteJson(resp, new { ok = true });
                    return;
                }

                if (path == "/api/probe-options")
                {
                    string group = qs.ContainsKey("group") ? qs["group"] : "";
                    if (string.IsNullOrEmpty(group) && req.HasEntityBody)
                    {
                        var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req));
                        if (body != null && body.ContainsKey("group")) group = Convert.ToString(body["group"]);
                    }
                    var res = _engine.ProbeSameCountryOptions(group);
                    WriteJson(resp, res);
                    return;
                }

                if (path == "/api/tun")
                {
                    string mode;
                    qs.TryGetValue("mode", out mode);
                    string error = _engine.SetTunMode(mode);
                    WriteJson(resp, new { ok = error == "", error = error, mode = _engine.TunMode });
                    return;
                }

                if (path == "/api/toggle")
                {
                    bool wantEnable = _guard.Paused;
                    if (qs.ContainsKey("enable"))
                    {
                        wantEnable = qs["enable"] == "1" || qs["enable"].Equals("true", StringComparison.OrdinalIgnoreCase);
                    }
                    else if (req.HasEntityBody)
                    {
                        var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req));
                        if (body != null && body.ContainsKey("enable"))
                            wantEnable = Convert.ToBoolean(body["enable"]);
                    }
                    string err = _engine.SetProxyEnabled(wantEnable);
                    WriteJson(resp, new
                    {
                        ok = string.IsNullOrEmpty(err),
                        paused = _guard.Paused,
                        sys_proxy_ok = ProxyGuard.IsSystemProxyLocked(),
                        port_alive = _guard.Ready && ProxyGuard.OwnsCore(),
                        error = err
                    });
                    return;
                }

                if (path == "/api/restart")
                {
                    lock (_engine.ConfigLock) _engine.RestartMihomo();
                    WriteJson(resp, new { ok = true });
                    return;
                }

                if (path == "/api/import" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string type = body.ContainsKey("type") ? Convert.ToString(body["type"]) : "";
                    string target = body.ContainsKey("value") ? Convert.ToString(body["value"]) : "";
                    string label = body.ContainsKey("label") ? Convert.ToString(body["label"]) : "";
                    int port = 0;
                    if (body.ContainsKey("port")) int.TryParse(Convert.ToString(body["port"]), out port);
                    string err = _engine.ImportSource(type, target, port, label);
                    InvalidateChannelsCache();
                    WriteJson(resp, new { ok = string.IsNullOrEmpty(err), error = err });
                    return;
                }

                if (path == "/api/processes")
                {
                    WriteJson(resp, new { ok = true, processes = GetRunningProcessesCached(true) });
                    return;
                }

                if (path == "/api/app-rules" && req.HttpMethod == "POST")
                {
                    var body = Json.Deserialize<Dictionary<string, object>>(ReadBody(req)) ?? new Dictionary<string, object>();
                    string action = body.ContainsKey("action") ? Convert.ToString(body["action"]) : "";
                    string proc = (body.ContainsKey("process") ? Convert.ToString(body["process"]) : "").Trim();
                    string oldProc = (body.ContainsKey("old_process") ? Convert.ToString(body["old_process"]) : "").Trim();
                    string target = (body.ContainsKey("target") ? Convert.ToString(body["target"]) : "").Trim();
                    string note = (body.ContainsKey("note") ? Convert.ToString(body["note"]) : "").Trim();

                    lock (_engine.ConfigLock)
                    {
                    var rules = _engine.GetAppRulesCopy();
                    if (action == "delete")
                    {
                        rules.RemoveAll(r => r.process.Equals(proc, StringComparison.OrdinalIgnoreCase));
                    }
                    else if (action == "upsert" && !string.IsNullOrEmpty(proc) && !string.IsNullOrEmpty(target))
                    {
                        if (!proc.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) proc += ".exe";
                        if (!string.IsNullOrEmpty(oldProc) && !oldProc.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) oldProc += ".exe";

                        int editIdx = -1;
                        if (!string.IsNullOrEmpty(oldProc))
                            editIdx = rules.FindIndex(r => r.process.Equals(oldProc, StringComparison.OrdinalIgnoreCase));
                        if (editIdx < 0)
                            editIdx = rules.FindIndex(r => r.process.Equals(proc, StringComparison.OrdinalIgnoreCase));

                        if (editIdx >= 0)
                        {
                            rules[editIdx].process = proc;
                            rules[editIdx].target = target;
                            rules[editIdx].note = note;
                            for (int i = rules.Count - 1; i >= 0; i--)
                            {
                                if (i != editIdx && rules[i].process.Equals(proc, StringComparison.OrdinalIgnoreCase))
                                    rules.RemoveAt(i);
                            }
                        }
                        else
                        {
                            rules.Insert(0, new AppRouteRule { process = proc, target = target, note = note });
                        }
                    }
                    else if (action == "repair_blocked")
                    {
                        string repErr = _engine.RepairBlockedAppRules();
                        WriteJson(resp, new { ok = repErr == "", error = repErr, app_rules = _engine.GetAppRulesCopy() });
                        return;
                    }
                    else if (action == "reset")
                    {
                        rules = StateStore.DefaultAppRules();
                    }

                    else { WriteJson(resp, new { ok = false, error = "软件规则参数不完整" }); return; }
                    string err = _engine.UpdateAppRules(rules);
                    WriteJson(resp, new { ok = err == "", error = err, app_rules = _engine.GetAppRulesCopy() });
                    }
                    return;
                }

                if (path == "/api/settings/set")
                lock (_settingsLock)
                {
                    var s = StateStore.LoadSettings();
                    if (qs.ContainsKey("minimize_to_tray"))
                        s.minimize_to_tray = qs["minimize_to_tray"] == "1" || qs["minimize_to_tray"].Equals("true", StringComparison.OrdinalIgnoreCase);
                    if (qs.ContainsKey("auto_start"))
                        s.auto_start = qs["auto_start"] == "1" || qs["auto_start"].Equals("true", StringComparison.OrdinalIgnoreCase);
                    bool dualChanged = false;
                    if (qs.ContainsKey("dual_vpn_channels"))
                    {
                        bool wantDual = qs["dual_vpn_channels"] == "1" || qs["dual_vpn_channels"].Equals("true", StringComparison.OrdinalIgnoreCase);
                        dualChanged = (s.dual_vpn_channels != wantDual);
                        s.dual_vpn_channels = wantDual;
                    }
                    bool cnGameDirectChanged = false;
                    if (qs.ContainsKey("cn_game_direct"))
                    {
                        bool wantGameDirect = qs["cn_game_direct"] == "1" || qs["cn_game_direct"].Equals("true", StringComparison.OrdinalIgnoreCase);
                        cnGameDirectChanged = (s.cn_game_direct != wantGameDirect);
                        s.cn_game_direct = wantGameDirect;
                    }
                    if (qs.ContainsKey("theme"))
                    {
                        string t = (qs["theme"] ?? "").Trim().ToLowerInvariant();
                        if (t == "light" || t == "dark")
                        {
                            s.theme = t;
                        }
                        else { WriteJson(resp, new { ok = false, error = "未知外观" }, 400); return; }
                    }
                    StateStore.SaveSettings(s, qs.ContainsKey("auto_start"));
                    if (qs.ContainsKey("theme") && _onThemeChanged != null) _onThemeChanged(s.theme);
                    if (dualChanged)
                    {
                        string dualErr = _engine.SetDualChannelEnabled(s.dual_vpn_channels);
                        if (!string.IsNullOrEmpty(dualErr))
                        {
                            WriteJson(resp, new { ok = false, error = dualErr, settings = s });
                            return;
                        }
                    }
                    if (cnGameDirectChanged)
                    {
                        string gameErr = _engine.SetCnGameDirectEnabled(s.cn_game_direct);
                        if (!string.IsNullOrEmpty(gameErr))
                        {
                            WriteJson(resp, new { ok = false, error = gameErr, settings = s });
                            return;
                        }
                    }
                    else if (qs.ContainsKey("cn_game_direct"))
                    {
                        _guard.SetCnGameDirect(s.cn_game_direct);
                    }
                    WriteJson(resp, new { ok = true, settings = s });
                    return;
                }

                if (path == "/api/codex/repair")
                {
                    var res = CodexRepair.RunDetailed();
                    WriteJson(resp, new { ok = res.Ok, changed = res.Changed, message = res.Message, backup = res.BackupDir ?? "", error = res.Ok ? "" : res.Message });
                    return;
                }

                if (path == "/api/update/check")
                {
                    _lastUpdateCheck = Updater.CheckForUpdates();
                    WriteJson(resp, _lastUpdateCheck);
                    return;
                }

                if (path == "/api/update/install" && req.HttpMethod == "POST")
                {
                    if (_engine.TunMode != "off")
                    {
                        WriteJson(resp, new { ok = false, error = "更新程序前请先关闭 TUN" });
                        return;
                    }
                    var check = _lastUpdateCheck ?? Updater.CheckForUpdates();
                    if (!check.ok || !check.has_update || string.IsNullOrEmpty(check.download_url))
                    {
                        WriteJson(resp, new { ok = false, error = string.IsNullOrEmpty(check.error) ? "当前没有可下载的安装包" : check.error });
                        return;
                    }
                    WriteJson(resp, new { ok = true, message = "正在下载并启动更新..." });
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        string err = Updater.DownloadAndLaunchUpdate(check.download_url, _exitForUpdate);
                        if (!string.IsNullOrEmpty(err)) Logger.Info("自动更新失败: " + err);
                    });
                    return;
                }

                if (path != "/" && path != "/index.html") { WriteJson(resp, new { ok = false }, 404); return; }
                string uiFile = Path.Combine(AppMeta.UiDir, "index.html");
                if (File.Exists(uiFile))
                    WriteBytes(resp, 200, "text/html; charset=utf-8", File.ReadAllBytes(uiFile));
                else
                    WriteBytes(resp, 404, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes("ui/index.html not found"));
            }
            catch (Exception ex)
            {
                try { WriteJson(resp, new { ok = false, error = ex.Message }, 500); }
                catch { }
            }
        }
    }
}
