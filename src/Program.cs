using System;
using System.Threading;
using System.Windows.Forms;

namespace AppExitRouter
{
    internal static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            NativeWin.SetCurrentProcessExplicitAppUserModelID(AppMeta.AppUserModelId);

            bool startInTray = false;
            bool attachOnly = false;
            if (args != null)
            {
                foreach (var a in args)
                {
                    if (string.Equals(a, "--attach-running", StringComparison.OrdinalIgnoreCase)) attachOnly = true;
                    if (a != null && a.Equals("--tray", StringComparison.OrdinalIgnoreCase))
                        startInTray = true;
                }
            }

            bool createdNew;
            using (var mutex = new Mutex(true, "Global\\AppExitRouter_SingleInstance_v1", out createdNew))
            using (var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, "Global\\AppExitRouter_ShowWindowEvent_v1"))
            {
                if (!createdNew)
                {
                    if (!startInTray) showEvent.Set();
                    return;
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
                if (attachOnly) guard.InitializeFromSystem();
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
        }
    }
}
