using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace AppExitRouter
{
    public partial class ProxyEngine
    {
        internal static bool CountriesAgree(string expected, string first, string second)
        {
            string iso = expected == "UK" ? "GB" : expected;
            return iso != null && iso.Length == 2 && CountryCatalog.Specs.Any(c => c.Code == expected) &&
                first == iso && second == iso;
        }

        // A delay result cannot identify the exit country. Never select a candidate
        // on a live group to test it. Only the isolated probe gets its credentials.
        private bool VerifyCandidateCountry(MaintenanceLine line, string candidate)
        {
            string block, expected;
            lock (_cfgLock)
            {
                var rule = _routerCfg.route_lines.FirstOrDefault(r => r.id == line.Id);
                if (rule == null || !rule.timeout_switch || line.Revision != _revision || !CurrentMaintenanceEpoch(line.Epoch)) return false;
                var current = GetMaintenanceLine(rule, line.Epoch);
                if (current == null || current.Current != line.Current || !current.Candidates.Contains(candidate)) return false;
                expected = rule.country;
                block = RenameNode(_nodeMap[candidate], "CountryCheck", TransportInterface());
            }
            return VerifyCountryThroughNode(block, expected);
        }

        internal static bool VerifyCountryThroughNode(string block, string expected)
        {
            string dir = Path.Combine(AppMeta.DataDir, "check-" + Guid.NewGuid().ToString("N"));
            string file = Path.Combine(dir,"check.yaml");
            Process child = null;
            try
            {
                var acl = new DirectorySecurity();
                acl.SetAccessRuleProtection(true, false);
                acl.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                Directory.CreateDirectory(dir, acl);
                var listener = new TcpListener(IPAddress.Loopback, 0);
                int port;
                try { listener.Start(); port = ((IPEndPoint)listener.LocalEndpoint).Port; }
                finally { listener.Stop(); }
                string pass = Guid.NewGuid().ToString("N");
                string yaml = "mixed-port: " + port + "\nallow-lan: false\nbind-address: 127.0.0.1\nipv6: false\n" +
                    "mode: rule\nlog-level: silent\nauthentication:\n  - 'check:" + pass + "'\nproxies:\n" + block +
                    "\nrules:\n  - MATCH,CountryCheck\n";
                SafeFile.WriteAllTextAtomic(file, yaml);
                child = Process.Start(new ProcessStartInfo {
                    FileName = Path.Combine(AppMeta.BaseDir,"mihomo.exe"), WorkingDirectory = dir,
                    Arguments = "-d \"" + dir + "\" -f \"" + file + "\"",
                    UseShellExecute = false, CreateNoWindow = true
                });
                var watch = Stopwatch.StartNew();
                while (!child.HasExited && ProxyGuard.ListenerOwner(port, port) != child.Id)
                {
                    if (watch.ElapsedMilliseconds > 4000) return false;
                    Thread.Sleep(80);
                }
                File.Delete(file);
                var proxy = new WebProxy("http://127.0.0.1:" + port, false) { Credentials = new NetworkCredential("check",pass) };
                if (child.HasExited || ProxyGuard.ListenerOwner(port, port) != child.Id) return false;
                string trace = ReadCountryResponse("https://www.cloudflare.com/cdn-cgi/trace",proxy);
                string location = trace.Split('\n').Single(s => s.StartsWith("loc=", StringComparison.Ordinal)).Substring(4).Trim();
                if (child.HasExited || ProxyGuard.ListenerOwner(port, port) != child.Id) return false;
                string json = ReadCountryResponse("https://api.country.is/",proxy);
                string country = ReadText(Json.DeserializeObject(json) as Dictionary<string,object>, "country");
                return !child.HasExited && CountriesAgree(expected,location,country);
            }
            catch { return false; }
            finally
            {
                if (child != null)
                {
                    try { if (!child.HasExited) { child.Kill(); child.WaitForExit(1500); } } catch { }
                    child.Dispose();
                }
                try { File.Delete(file); File.Delete(Path.Combine(dir,"cache.db")); Directory.Delete(dir,false); } catch { }
            }
        }

        private static string ReadCountryResponse(string url, WebProxy proxy)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Proxy = proxy;
            req.Timeout = req.ReadWriteTimeout = 4500;
            req.AllowAutoRedirect = false;
            req.KeepAlive = false;
            req.UserAgent = "AppExitRouter/" + AppMeta.Version;
            req.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            using (var response = (HttpWebResponse)req.GetResponse())
            using (var reader = new StreamReader(response.GetResponseStream()))
            {
                if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException();
                char[] buffer = new char[4096];
                int count = reader.ReadBlock(buffer, 0, buffer.Length);
                if (count == buffer.Length) throw new InvalidDataException();
                return new string(buffer,0,count);
            }
        }
    }
}
