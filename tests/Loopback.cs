using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class Loopback
{
    // Replace TUN ingress with HTTP for this fixture. Both possible exits lead only to local listeners.
    static TcpListener Listen()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return listener;
    }
    static int Port(TcpListener l) { return ((IPEndPoint)l.LocalEndpoint).Port; }
    static void Probe(string file, int port, TcpListener selected, TcpListener bypass, bool expected)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file));
        File.Copy(typeof(Loopback).Assembly.Location, file, true);
        using (var client = Process.Start(new ProcessStartInfo(file, port.ToString()) {UseShellExecute=false,CreateNoWindow=true}))
        {
            try
            {
                for (int n=0; n<100 && !selected.Pending() && !bypass.Pending(); ++n) Thread.Sleep(50);
                if (selected.Pending() != expected || bypass.Pending() == expected) throw new Exception("route failed "+file+" selected="+selected.Pending()+" bypass="+bypass.Pending()+" exited="+client.HasExited);
                using (var c = (expected ? selected : bypass).AcceptTcpClient())
                {
                    var s = c.GetStream();
                    s.ReadTimeout = 2500;
                    var reader = new StreamReader(s);
                    while (!string.IsNullOrEmpty(reader.ReadLine())) {}
                    var ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    s.Write(ok,0,ok.Length);
                    s.ReadByte();
                }
                Console.WriteLine("PASS loopback {0} {1}",Path.GetFileName(file),expected?"selected":"bypass");
            }
            finally { if (!client.WaitForExit(500)) client.Kill(); }
        }
    }
    static int Main(string[] args)
    {
        try { Run(args); return 0; }
        catch (Exception e) { Console.WriteLine(e.Message); return 1; }
    }
    static void Run(string[] args)
    {
        if (args.Length > 0)
        {
            using (var socket = new TcpClient("127.0.0.1", int.Parse(args[0])))
            {
                var stream = socket.GetStream();
                var bytes = Encoding.ASCII.GetBytes("CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n");
                stream.Write(bytes,0,bytes.Length);
                try { stream.WriteByte(65); while(stream.ReadByte() >= 0) {} } catch { }
            }
            return;
        }
        var dir=AppDomain.CurrentDomain.BaseDirectory;
        Directory.SetCurrentDirectory(dir);
        var selected=Listen();
        var bypass=Listen();
        var gateway=Listen();
        int port=Port(gateway);
        gateway.Stop();
        var rules = File.ReadAllLines("check-antigravity.yaml").Where(x=>x.Contains("IN-TYPE,TUN")).ToArray();
        if (rules.Length!=3) throw new Exception("unexpected scoped rules");
        var config = "mixed-port: "+port+"\nfind-process-mode: always\nmode: rule\nlog-level: warning\nproxies:\n"+
            "  - {name: Gemini-Direct, type: http, server: 127.0.0.1, port: "+Port(selected)+"}\n"+
            "  - {name: BYPASS, type: http, server: 127.0.0.1, port: "+Port(bypass)+"}\nrules:\n"+
            string.Join("\n",rules).Replace("IN-TYPE,TUN","IN-TYPE,HTTP/HTTPS").Replace(",DIRECT\"",",BYPASS\"")+"\n  - MATCH,REJECT\n";
        File.WriteAllText("loop.yaml",config);
        using (var core = Process.Start(new ProcessStartInfo(Path.Combine(dir,"mihomo.exe"), "-d . -f loop.yaml")
            {UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,WorkingDirectory=dir}))
        {
            try
            {
                core.OutputDataReceived += (s,e) => { if(e.Data != null) Console.WriteLine(e.Data); };
                core.BeginOutputReadLine();
                for(int i=0;;i++)
                {
                    try { using (var sock = new TcpClient("127.0.0.1",port)) break; }
                    catch (SocketException) { if(i>60 || core.HasExited) throw; Thread.Sleep(100); }
                }
                Probe(Path.Combine(dir,@"Antigravity\Antigravity.exe"),port,selected,bypass,true);
                Probe(Path.Combine(dir,@"Antigravity\resources\bin\language_server.exe"),port,selected,bypass,true);
                Probe(Path.Combine(dir,@"unrelated\language_server.exe"),port,selected,bypass,false);
                Probe(Path.Combine(dir,@"unrelated\control.exe"),port,selected,bypass,false);
            }
            finally { if (!core.HasExited) { core.Kill(); core.WaitForExit(2000); } selected.Stop(); bypass.Stop(); }
        }
    }
}
