using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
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
        private bool _signalListenerStarted = false;
        private bool _webViewReady = false;
        private bool _webViewInitializing = false;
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
            Color bgColor = isDark ? Color.FromArgb(13, 14, 18) : Color.FromArgb(247, 248, 250);

            Text = AppMeta.AppName + " v" + AppMeta.Version + (AppMeta.Trial ? " · 实网试用（独立端口）" : "");
            Width = 1140;
            Height = 860;
            MinimumSize = new Size(860, 640);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = bgColor;
            // Keep ShowInTaskbar constant (true) forever: WinForms Hide() already removes
            // the window from the taskbar without calling RecreateHandle(), which previously
            // destroyed the Form HWND mid-WebView2 init and caused HRESULT 0x80004004 (E_ABORT).
            ShowInTaskbar = true;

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
            CreateWebViewControl(bgColor);

            HandleCreated += (s, e) =>
            {
                ApplyTitleBarTheme(_currentTheme);
                StartShowSignalListener();
            };

            FormClosing += OnFormClosing;

            // Initialize WebView2 only when the form is actually visible (never during hidden --tray boot)
            VisibleChanged += async (s, e) =>
            {
                if (Visible && !IsDisposed)
                {
                    await EnsureWebViewReadyAsync(false);
                }
            };

            Load += async (s, e) =>
            {
                StartShowSignalListener();
                if (Visible && !IsDisposed)
                {
                    await EnsureWebViewReadyAsync(false);
                }
            };
        }

        private void CreateWebViewControl(Color bgColor)
        {
            if (_webView != null)
            {
                try
                {
                    Controls.Remove(_webView);
                    _webView.Dispose();
                }
                catch { }
            }
            _webViewReady = false;
            _webView = new WebView2
            {
                Dock = DockStyle.Fill,
                DefaultBackgroundColor = bgColor
            };
            Controls.Add(_webView);
        }

        private string UiHomeUrl
        {
            get { return "http://127.0.0.1:" + AppMeta.UiPort + "/"; }
        }

        private async Task EnsureWebViewReadyAsync(bool forceReload)
        {
            if (IsDisposed || !IsHandleCreated) return;
            if (_webViewInitializing) return;

            if (_webViewReady && _webView != null && _webView.CoreWebView2 != null)
            {
                try
                {
                    string curSrc = _webView.CoreWebView2.Source ?? "";
                    if (forceReload || string.IsNullOrEmpty(curSrc) || curSrc.Equals("about:blank", StringComparison.OrdinalIgnoreCase))
                    {
                        _webView.CoreWebView2.Navigate(UiHomeUrl);
                    }
                }
                catch
                {
                    _webViewReady = false;
                }
                if (_webViewReady) return;
            }

            _webViewInitializing = true;
            try
            {
                string userData = Path.Combine(AppMeta.BaseDir, "webview2-data");
                Directory.CreateDirectory(userData);
                Exception lastErr = null;

                for (int attempt = 1; attempt <= 3; attempt++)
                {
                    if (IsDisposed) return;
                    bool retryNeeded = false;
                    try
                    {
                        if (_webView == null || _webView.IsDisposed)
                        {
                            Color bg = (_currentTheme == "dark") ? Color.FromArgb(13, 14, 18) : Color.FromArgb(247, 248, 250);
                            CreateWebViewControl(bg);
                        }

                        var env = await CoreWebView2Environment.CreateAsync(null, userData);
                        if (IsDisposed) return;
                        await _webView.EnsureCoreWebView2Async(env);
                        if (IsDisposed || _webView.CoreWebView2 == null) return;

                        _webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = true;
                        _webView.CoreWebView2.Settings.AreDevToolsEnabled = false;
                        _webView.CoreWebView2.Settings.IsStatusBarEnabled = false;

                        _webView.CoreWebView2.ProcessFailed += (ps, pe) =>
                        {
                            Logger.Info("WebView2 渲染进程异常 (" + pe.ProcessFailedKind + ")，正在自动恢复界面...");
                            _webViewReady = false;
                            if (!IsDisposed)
                            {
                                BeginInvoke(new Action(async () =>
                                {
                                    await Task.Delay(500);
                                    if (!IsDisposed && Visible)
                                    {
                                        Color bg = (_currentTheme == "dark") ? Color.FromArgb(13, 14, 18) : Color.FromArgb(247, 248, 250);
                                        CreateWebViewControl(bg);
                                        await EnsureWebViewReadyAsync(true);
                                    }
                                }));
                            }
                        };

                        _webView.CoreWebView2.NavigationCompleted += (ns, ne) =>
                        {
                            if (!ne.IsSuccess && ne.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
                            {
                                Logger.Info("WebView2 页面导航失败 (" + ne.WebErrorStatus + ")，1 秒后自动重试...");
                                if (!IsDisposed)
                                {
                                    BeginInvoke(new Action(async () =>
                                    {
                                        await Task.Delay(1000);
                                        if (!IsDisposed && Visible && _webView != null && _webView.CoreWebView2 != null)
                                        {
                                            try { _webView.CoreWebView2.Navigate(UiHomeUrl); } catch { }
                                        }
                                    }));
                                }
                            }
                        };

                        _webViewReady = true;
                        _webView.CoreWebView2.Navigate(UiHomeUrl);
                        if (attempt > 1)
                            Logger.Info("WebView2 第 " + attempt + " 次自愈初始化成功。");
                        return;
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                        Logger.Info("WebView2 初始化失败 (第 " + attempt + "/3 次): " + ex.Message);
                        retryNeeded = (attempt < 3 && !IsDisposed);
                    }

                    if (retryNeeded)
                    {
                        // Rebuild fresh WebView2 control outside catch (C# 5 compatible)
                        Color bg = (_currentTheme == "dark") ? Color.FromArgb(13, 14, 18) : Color.FromArgb(247, 248, 250);
                        CreateWebViewControl(bg);
                        await Task.Delay(600 * attempt);
                    }
                }

                if (lastErr != null && Visible && !IsDisposed)
                {
                    if (_trayIcon != null)
                    {
                        _trayIcon.ShowBalloonTip(3000, AppMeta.AppName, "界面初始化暂未就绪，可右键托盘选择「刷新界面」重试。", ToolTipIcon.Warning);
                    }
                }
            }
            finally
            {
                _webViewInitializing = false;
            }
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
            Color bg = (_currentTheme == "dark") ? Color.FromArgb(13, 14, 18) : Color.FromArgb(247, 248, 250);
            BackColor = bg;
            if (_webView != null && !_webView.IsDisposed)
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

            var itemReload = new ToolStripMenuItem("刷新 / 重载界面");
            itemReload.Click += async (s, e) =>
            {
                RestoreFromTray();
                await EnsureWebViewReadyAsync(true);
            };

            var itemToggle = new ToolStripMenuItem("暂停 / 恢复固定网络");
            itemToggle.Click += async (s, e) =>
            {
                itemToggle.Enabled = false;
                try
                {
                    var message = await Task.Run(() => _engine.SetProxyEnabled(_guard.Paused));
                    if (message.Length != 0) MessageBox.Show(this, message, AppMeta.AppName);
                }
                finally { itemToggle.Enabled = true; }
            };

            var itemExit = new ToolStripMenuItem("彻底退出（释放系统代理）");
            itemExit.Click += (s, e) => ForceExitApp();

            menu.Items.Add(itemShow);
            menu.Items.Add(itemReload);
            if (!AppMeta.Trial) menu.Items.Add(itemToggle);
            else itemExit.Text = "退出实网试用";
            var repair = new ToolStripMenuItem("修复 ChatGPT 应用代理…");
            repair.Click += async (s, e) =>
            {
                if (MessageBox.Show("请完全退出 ChatGPT 桌面版。将先在本机备份其私有注册表，仅移除已确认的 ProxyEnable=0 覆盖项（完整保留账号数据与文件权限），不会更改系统代理。\r\n继续检查并修复吗？",
                    AppMeta.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return;
                repair.Enabled = false;
                try
                {
                    var message = await Task.Run(() => CodexRepair.Run());
                    MessageBox.Show(this, message, AppMeta.AppName);
                }
                finally { repair.Enabled = true; }
            };
            if (!AppMeta.Trial) menu.Items.Add(repair);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(itemExit);

            _trayIcon = new NotifyIcon
            {
                Icon = appIcon ?? SystemIcons.Shield,
                Text = AppMeta.AppName + (AppMeta.Trial ? " · 实网试用 27891" : " · 固定出口守护"),
                Visible = true,
                ContextMenuStrip = menu
            };
            _engine.GuardNotice = text => {
                if (IsDisposed || !IsHandleCreated) return;
                BeginInvoke(new Action(() => {
                    if (_trayIcon != null && !_forceExit)
                        _trayIcon.ShowBalloonTip(3500, AppMeta.AppName + (AppMeta.Trial ? " · 试用" : ""), text, ToolTipIcon.Info);
                }));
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
            _engine.StopMonitoring();
            if (_preserveProxyOnExit)
            {
                _engine.SetTunMode("off");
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
            // Do NOT toggle ShowInTaskbar here (toggling calls RecreateHandle() and breaks WebView2).
            // Hide() already removes the window from the Windows taskbar cleanly.
            Hide();
            if (showBalloon && _trayIcon != null)
            {
                _trayIcon.ShowBalloonTip(2000, AppMeta.AppName, AppMeta.Trial ? "独立代理继续运行，不接管系统代理。" : "已最小化到系统托盘，后台持续守护固定 IP。", ToolTipIcon.Info);
            }
        }

        public async void RestoreFromTray()
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                BeginInvoke(new Action(RestoreFromTray));
                return;
            }
            _startInTray = false;
            Show();
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            Activate();
            NativeWin.ShowWindow(Handle, NativeWin.SW_RESTORE);
            NativeWin.SetForegroundWindow(Handle);
            await EnsureWebViewReadyAsync(false);
        }

        protected override void SetVisibleCore(bool value)
        {
            if (_startInTray)
            {
                // Consume _startInTray ONCE here so later RestoreFromTray() -> Show() never gets hidden back!
                _startInTray = false;
                if (!IsHandleCreated) CreateHandle();
                base.SetVisibleCore(false);
                return;
            }
            base.SetVisibleCore(value);
        }

        private void StartShowSignalListener()
        {
            if (_showEvent == null || _signalListenerStarted) return;
            _signalListenerStarted = true;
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
