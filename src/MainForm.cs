using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace AppExitRouter
{
    internal static class NativeWin
    {
        [DllImport("shell32.dll", SetLastError = true)]
        public static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string AppID);

        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        public const int SW_RESTORE = 9;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    }

    public class MainForm : Form
    {
        private readonly ProxyGuard _guard;
        private readonly ProxyEngine _engine;
        private readonly ApiServer _api;
        private readonly EventWaitHandle _showEvent;
        private WebView2 _webView;
        private NotifyIcon _trayIcon;
        private bool _forceExit = false;
        private bool _preserveProxyOnExit = false;
        private bool _startInTray = false;
        private bool _trayHintShown = false;
        private string _currentTheme = "light";

        public MainForm(ProxyGuard guard, ProxyEngine engine, ApiServer api, bool startInTray, EventWaitHandle showEvent)
        {
            _guard = guard;
            _engine = engine;
            _api = api;
            _startInTray = startInTray;
            _showEvent = showEvent;
            _currentTheme = StateStore.LoadSettings().theme;

            bool isDark = (_currentTheme == "dark");
            Color bgColor = isDark ? Color.FromArgb(22, 22, 24) : Color.FromArgb(245, 245, 247);

            Text = AppMeta.AppName + " v" + AppMeta.Version;
            Width = 1140;
            Height = 860;
            MinimumSize = new Size(860, 640);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = bgColor;

            Icon appIcon = null;
            try
            {
                if (File.Exists(AppMeta.IconPath))
                    appIcon = new Icon(AppMeta.IconPath);
                else
                    appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch { }
            if (appIcon != null) Icon = appIcon;

            SetupTray(appIcon);

            _webView = new WebView2
            {
                Dock = DockStyle.Fill,
                DefaultBackgroundColor = bgColor
            };
            Controls.Add(_webView);

            HandleCreated += (s, e) =>
            {
                ApplyTitleBarTheme(_currentTheme);
            };

            FormClosing += OnFormClosing;

            Shown += (s, e) =>
            {
                if (_startInTray)
                {
                    _startInTray = false;
                    HideToTray(false);
                }
            };

            Load += async (s, e) =>
            {
                StartShowSignalListener();
                try
                {
                    string userData = Path.Combine(AppMeta.BaseDir, "webview2-data");
                    Directory.CreateDirectory(userData);
                    var env = await CoreWebView2Environment.CreateAsync(null, userData);
                    await _webView.EnsureCoreWebView2Async(env);
                    _webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = true;
                    _webView.CoreWebView2.Settings.AreDevToolsEnabled = false;
                    _webView.CoreWebView2.Settings.IsStatusBarEnabled = false;
                    _webView.CoreWebView2.Navigate("http://127.0.0.1:" + AppMeta.UiPort + "/");
                }
                catch (Exception ex)
                {
                    Logger.Info("WebView2 初始化失败: " + ex.Message);
                    if (!_startInTray)
                        MessageBox.Show("WebView2 界面加载失败，请确保系统已安装 Edge WebView2 运行时：\n" + ex.Message, AppMeta.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            };
        }

        private void ApplyTitleBarTheme(string theme)
        {
            try
            {
                int dark = (theme == "dark") ? 1 : 0;
                NativeWin.DwmSetWindowAttribute(Handle, NativeWin.DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
            }
            catch { }
        }

        public void ApplyTheme(string theme)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<string>(ApplyTheme), theme); } catch { }
                return;
            }
            _currentTheme = (theme == "dark") ? "dark" : "light";
            Color bg = (_currentTheme == "dark") ? Color.FromArgb(22, 22, 24) : Color.FromArgb(245, 245, 247);
            BackColor = bg;
            if (_webView != null)
            {
                try { _webView.DefaultBackgroundColor = bg; } catch { }
            }
            ApplyTitleBarTheme(_currentTheme);
        }

        private void SetupTray(Icon appIcon)
        {
            var menu = new ContextMenuStrip();
            var itemShow = new ToolStripMenuItem("显示主界面");
            itemShow.Font = new Font(itemShow.Font, FontStyle.Bold);
            itemShow.Click += (s, e) => RestoreFromTray();

            var itemToggle = new ToolStripMenuItem("暂停 / 恢复固定网络");
            itemToggle.Click += (s, e) => _guard.SetPaused(!_guard.Paused);

            var itemExit = new ToolStripMenuItem("彻底退出（释放系统代理）");
            itemExit.Click += (s, e) => ForceExitApp();

            menu.Items.Add(itemShow);
            menu.Items.Add(itemToggle);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(itemExit);

            _trayIcon = new NotifyIcon
            {
                Icon = appIcon ?? SystemIcons.Shield,
                Text = AppMeta.AppName + " · 防风控定死IP守护",
                Visible = true,
                ContextMenuStrip = menu
            };
            _trayIcon.DoubleClick += (s, e) => RestoreFromTray();
            _trayIcon.MouseUp += (s, e) =>
            {
                if (e.Button == MouseButtons.Left) RestoreFromTray();
            };
        }

        public void ForceExitApp()
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action(ForceExitApp));
                return;
            }
            _forceExit = true;
            _preserveProxyOnExit = false;
            if (_trayIcon != null) _trayIcon.Visible = false;
            Close();
        }

        /// <summary>
        /// Exits UI host cleanly for seamless self-update while keeping system proxy & mihomo.exe running (zero network disruption).
        /// </summary>
        public void ForceExitForUpdate()
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action(ForceExitForUpdate));
                return;
            }
            _forceExit = true;
            _preserveProxyOnExit = true;
            if (_trayIcon != null) _trayIcon.Visible = false;
            Close();
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_forceExit && e.CloseReason == CloseReason.UserClosing && StateStore.LoadSettings().minimize_to_tray)
            {
                e.Cancel = true;
                HideToTray(!_trayHintShown);
                _trayHintShown = true;
                return;
            }

            if (_trayIcon != null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                _trayIcon = null;
            }
            _api.Stop();
            if (_preserveProxyOnExit)
            {
                _guard.Stop(disableProxy: false);
            }
            else
            {
                _guard.Stop(disableProxy: true);
                _engine.Shutdown();
            }
        }

        private void HideToTray(bool showBalloon)
        {
            ShowInTaskbar = false;
            Hide();
            if (showBalloon && _trayIcon != null)
            {
                _trayIcon.ShowBalloonTip(2000, AppMeta.AppName, "已最小化到系统托盘，后台持续守护固定 IP。", ToolTipIcon.Info);
            }
        }

        public void RestoreFromTray()
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action(RestoreFromTray));
                return;
            }
            ShowInTaskbar = true;
            Show();
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            Activate();
            NativeWin.ShowWindow(Handle, NativeWin.SW_RESTORE);
            NativeWin.SetForegroundWindow(Handle);
        }

        protected override void SetVisibleCore(bool value)
        {
            if (_startInTray && !IsHandleCreated)
            {
                CreateHandle();
                ShowInTaskbar = false;
                base.SetVisibleCore(false);
                return;
            }
            base.SetVisibleCore(value);
        }

        private void StartShowSignalListener()
        {
            if (_showEvent == null) return;
            var t = new Thread(() =>
            {
                while (!IsDisposed)
                {
                    try
                    {
                        if (_showEvent.WaitOne(1000) && !IsDisposed)
                            RestoreFromTray();
                    }
                    catch { break; }
                }
            }) { IsBackground = true };
            t.Start();
        }
    }
}
