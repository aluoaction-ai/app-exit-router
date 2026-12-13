using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

namespace AppExitRouter
{
    public class UpdateCheckResult
    {
        public bool ok = false;
        public string current_version = AppMeta.Version;
        public string latest_version = "";
        public bool has_update = false;
        public string release_url = "https://github.com/" + AppMeta.RepoSlug + "/releases";
        public string download_url = "";
        public string asset_name = "";
        public string notes = "";
        public string error = "";
    }

    /// <summary>
    /// Checks GitHub Releases API for newer versions and performs 1-click in-app self-update.
    /// </summary>
    public static class Updater
    {
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        static Updater()
        {
            try { ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls12; }
            catch { }
        }

        private sealed class TimedWebClient : WebClient
        {
            private readonly int _timeoutMs;
            public TimedWebClient(int timeoutMs) { _timeoutMs = timeoutMs; }
            protected override WebRequest GetWebRequest(Uri address)
            {
                var req = base.GetWebRequest(address);
                if (req != null) req.Timeout = _timeoutMs;
                var hreq = req as HttpWebRequest;
                if (hreq != null) hreq.ReadWriteTimeout = _timeoutMs;
                return req;
            }
        }

        private static WebClient CreateClient(bool useProxy, int timeoutMs = 12000)
        {
            var wc = new TimedWebClient(timeoutMs);
            wc.Encoding = Encoding.UTF8;
            wc.Headers.Add("User-Agent", "AppExitRouter/" + AppMeta.Version);
            wc.Headers.Add("Accept", "application/vnd.github+json");
            if (useProxy && ProxyGuard.IsPortOpen(AppMeta.ProxyPort))
                wc.Proxy = new WebProxy("http://" + AppMeta.ProxyAddr);
            else
                wc.Proxy = null;
            return wc;
        }

        private static int CompareSemVer(string a, string b)
        {
            string[] pa = (a ?? "0").TrimStart('v', 'V').Split('.');
            string[] pb = (b ?? "0").TrimStart('v', 'V').Split('.');
            int n = Math.Max(pa.Length, pb.Length);
            for (int i = 0; i < n; i++)
            {
                int ia = 0, ib = 0;
                if (i < pa.Length) int.TryParse(pa[i].Split('-')[0], out ia);
                if (i < pb.Length) int.TryParse(pb[i].Split('-')[0], out ib);
                if (ia != ib) return ia.CompareTo(ib);
            }
            return 0;
        }

        public static UpdateCheckResult CheckForUpdates()
        {
            var res = new UpdateCheckResult();
            string apiUrl = "https://api.github.com/repos/" + AppMeta.RepoSlug + "/releases/latest";
            string raw = null;
            Exception lastErr = null;

            // Try via local proxy first, then direct fallback
            foreach (bool useProxy in new[] { true, false })
            {
                try
                {
                    using (var wc = CreateClient(useProxy, 12000))
                    {
                        raw = wc.DownloadString(apiUrl);
                        break;
                    }
                }
                catch (Exception ex)
                {
                    lastErr = ex;
                }
            }

            if (string.IsNullOrEmpty(raw))
            {
                res.error = lastErr != null ? lastErr.Message : "无法连接 GitHub Releases";
                return res;
            }

            try
            {
                var obj = Json.DeserializeObject(raw) as Dictionary<string, object>;
                if (obj == null)
                {
                    res.error = "GitHub 返回数据格式异常";
                    return res;
                }
                string tag = obj.ContainsKey("tag_name") ? Convert.ToString(obj["tag_name"]) : "";
                res.latest_version = tag.TrimStart('v', 'V');
                res.release_url = obj.ContainsKey("html_url") ? Convert.ToString(obj["html_url"]) : res.release_url;
                res.notes = obj.ContainsKey("body") ? Convert.ToString(obj["body"]) : "";
                res.has_update = !string.IsNullOrEmpty(res.latest_version) && CompareSemVer(res.latest_version, AppMeta.Version) > 0;

                if (obj.ContainsKey("assets") && obj["assets"] is object[])
                {
                    foreach (object item in (object[])obj["assets"])
                    {
                        var asset = item as Dictionary<string, object>;
                        if (asset == null) continue;
                        string name = asset.ContainsKey("name") ? Convert.ToString(asset["name"]) : "";
                        string dl = asset.ContainsKey("browser_download_url") ? Convert.ToString(asset["browser_download_url"]) : "";
                        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(dl))
                        {
                            res.asset_name = name;
                            res.download_url = dl;
                            break;
                        }
                    }
                }
                res.ok = true;
            }
            catch (Exception ex)
            {
                res.error = ex.Message;
            }
            return res;
        }

        public static string DownloadAndLaunchUpdate(string downloadUrl, Action beforeExit)
        {
            if (string.IsNullOrEmpty(downloadUrl))
                return "未找到可用的 Windows 安装包资产";

            string expectedPrefix = "https://github.com/" + AppMeta.RepoSlug + "/releases/download/";
            if (!downloadUrl.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
                return "安全拦截：更新包下载地址不属于官方 GitHub 仓库";

            string tempInstaller = Path.Combine(Path.GetTempPath(), "IPExitStabilizer-Update-" + DateTime.Now.ToString("yyyyMMddHHmmss") + ".exe");
            Exception lastErr = null;
            bool downloaded = false;

            foreach (bool useProxy in new[] { true, false })
            {
                try
                {
                    Logger.Info("正在从 GitHub 下载更新包: " + downloadUrl);
                    using (var wc = CreateClient(useProxy, 60000))
                    {
                        wc.DownloadFile(downloadUrl, tempInstaller);
                    }
                    if (File.Exists(tempInstaller) && new FileInfo(tempInstaller).Length > 100 * 1024)
                    {
                        downloaded = true;
                        break;
                    }
                }
                catch (Exception ex)
                {
                    lastErr = ex;
                }
            }

            if (!downloaded)
                return "下载更新失败: " + (lastErr != null ? lastErr.Message : "文件不完整");

            Logger.Info("更新包下载完成，正在启动静默升级...");
            var psi = new ProcessStartInfo
            {
                FileName = tempInstaller,
                Arguments = "/SILENT /DIR=\"" + AppMeta.BaseDir + "\" /RELAUNCH",
                UseShellExecute = true
            };
            Process.Start(psi);
            if (beforeExit != null) beforeExit();
            return "";
        }
    }
}
