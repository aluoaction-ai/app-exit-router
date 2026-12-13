using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;

class InstallSmoke
{
    static string Hash(string path)
    {
        using (var hash = SHA256.Create())
        using (var file = File.OpenRead(path))
            return Convert.ToBase64String(hash.ComputeHash(file));
    }
    static void Main(string[] args)
    {
        var installer = Assembly.LoadFile(Path.GetFullPath(args[0]));
        var dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "isolated-install");
        if (Directory.Exists(dir)) throw new Exception("Requires a fresh test directory");
        var method = installer.GetType("IPExitStabilizerSetup.InstallerCore").GetMethod("InstallFiles");
        Action<int, string> report = (p, m) => { };
        var sample = Path.Combine(dir, "settings.json");
        var host = Path.Combine(dir, "IPExitStabilizer.exe");
        var core = Path.Combine(dir, "mihomo.exe");
        foreach (bool upgrade in new[] {false,true})
        {
            if (upgrade)
            {
                File.WriteAllText(sample, "{\"theme\":\"dark\"}");
                File.WriteAllText(host, "old fixture");
                File.SetLastWriteTimeUtc(core, new DateTime(2020,1,1,0,0,0,DateTimeKind.Utc));
            }
            method.Invoke(null, new object[]{dir, upgrade, report});
            int count = 0;
            foreach (var source in Directory.GetFiles(args[1], "*", SearchOption.AllDirectories))
            {
                string rel = source.Substring(args[1].Length + 1);
                if (Hash(source) != Hash(Path.Combine(dir,rel))) throw new Exception(rel);
                count++;
            }
            if (upgrade && (File.GetLastWriteTimeUtc(core).Year != 2020 || File.ReadAllText(sample) != "{\"theme\":\"dark\"}"))
                throw new Exception("Settings or running core overwritten");
            Console.WriteLine("PASS {0} {1} files", upgrade ? "upgrade" : "install", count);
        }
        var app = Assembly.LoadFile(host);
        foreach (var name in app.GetReferencedAssemblies())
        {
            var dll = Path.Combine(dir,name.Name + ".dll");
            if (File.Exists(dll)) Assembly.LoadFile(dll);
            else Assembly.Load(name);
        }
        Console.WriteLine("PASS packaged assembly dependencies");
    }
}
