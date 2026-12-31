using System;
using System.Threading;
using System.Windows.Forms;

namespace AppExitRouter
{
    internal static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            NativeWin.SetCurrentProcessExplicitAppUserModelID(AppMeta.AppUserModelId);

            bool startInTray = false;
            bool attachOnly = false;
            bool startPaused = false;
            bool repairCodex = false;
            if (args != null)
            {
                foreach (var a in args)
                {
                    if (string.Equals(a, "--attach-running", StringComparison.OrdinalIgnoreCase)) attachOnly = true;
                    if (string.Equals(a, "--paused", StringComparison.OrdinalIgnoreCase)) startPaused = true;
                    if (string.Equals(a, "--repair-codex", StringComparison.OrdinalIgnoreCase)) repairCodex = true;
                    if (a != null && a.Equals("--tray", StringComparison.OrdinalIgnoreCase))
                        startInTray = true;
                }
            }

            if (AppMeta.Trial && (repairCodex || attachOnly || startPaused)) return 64;
            if (repairCodex)
            {
                try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
                var res = CodexRepair.RunDetailed(false);
                Console.WriteLine(res.Message);
                return res.Ok ? 0 : 1;
            }

            bool createdNew;
            Mutex mutex = null;
            EventWaitHandle showEvent = null;
            try
            {
                mutex = new Mutex(true, "Global\\AppExitRouter_SingleInstance_v1" + AppMeta.InstanceSuffix, out createdNew);
                showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, "Global\\AppExitRouter_ShowWindowEvent_v1" + AppMeta.InstanceSuffix);
            }
            catch (UnauthorizedAccessException)
            {
                // An elevated instance already owns the global single-instance kernel objects.
                return 0;
            }

            using (mutex)
            using (showEvent)
            {
                if (!createdNew)
                {
                    if (!startInTray) showEvent.Set();
                    return 0;
                }

                Logger.Info("=== " + AppMeta.AppName + " v" + AppMeta.Version + " 启动 ===");

                var guard = new ProxyGuard();
                var engine = new ProxyEngine(guard);
                MainForm form = null;
                var api = new ApiServer(
                    engine,
                    guard,
                    () => { if (form != null) form.ForceExitForUpdate(); },
                    theme => { if (form != null) form.ApplyTheme(theme); }
                );

                // Start core engine, proxy guard, and local API
                if (startPaused) guard.SetPausedInitial();
                else if (attachOnly) guard.InitializeFromSystem();
                api.Start();
                guard.Start();
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try { engine.InitializeAndStart(attachOnly); }
                    catch (Exception ex) { Logger.Info("引擎初始化异常: " + ex.Message); }
                });

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                form = new MainForm(guard, engine, api, startInTray, showEvent);
                Application.Run(form);

                Logger.Info("=== " + AppMeta.AppName + " 已退出 ===");
            }
            return 0;
        }
    }
}
