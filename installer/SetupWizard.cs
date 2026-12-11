using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace IPExitStabilizerSetup
{
    static class Native
    {
        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    }

    public class SetupForm : Form
    {
        private const string AppName = "IP出口稳定器";
        private const string AppVersion = "1.0.0";
        private TextBox _txtDir;
        private CheckBox _chkDesktop;
        private CheckBox _chkAutoStart;
        private CheckBox _chkLaunch;
        private Button _btnInstall;
        private Button _btnBrowse;
        private ProgressBar _progress;
        private Label _lblStatus;

        public SetupForm(string defaultDir)
        {
            Text = AppName + " v" + AppVersion + " 安装向导";
            Width = 540;
            Height = 400;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(11, 17, 32);
            ForeColor = Color.FromArgb(226, 232, 240);
            Font = new Font("Microsoft YaHei UI", 9.5f);

            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }

            HandleCreated += (s, e) =>
            {
                int dark = 1;
                Native.DwmSetWindowAttribute(Handle, Native.DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
            };

            var lblTitle = new Label
            {
                Text = "🛡️ " + AppName + " v" + AppVersion,
                Font = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 20),
                AutoSize = true
            };
            var lblSub = new Label
            {
                Text = "安装后自动扫描本机已装/已开的 VPN（阡陌星云、Clash Verge 等），\n一键为 GPT、Gemini、浏览器定死独立固定 IP，防断网防风控。",
                ForeColor = Color.FromArgb(148, 163, 184),
                Location = new Point(26, 56),
                Size = new Size(480, 42)
            };

            var lblDir = new Label
            {
                Text = "安装目录：",
                Location = new Point(26, 114),
                AutoSize = true
            };
            _txtDir = new TextBox
            {
                Text = defaultDir,
                Location = new Point(26, 138),
                Size = new Size(392, 26),
                BackColor = Color.FromArgb(17, 26, 46),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle
            };
            _btnBrowse = new Button
            {
                Text = "浏览...",
                Location = new Point(426, 137),
                Size = new Size(76, 27),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(23, 35, 59),
                ForeColor = Color.White
            };
            _btnBrowse.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            _btnBrowse.Click += (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog { SelectedPath = _txtDir.Text, Description = "选择安装目录" })
                {
                    if (fbd.ShowDialog() == DialogResult.OK)
                    {
                        string p = fbd.SelectedPath;
                        if (!p.EndsWith("IPExitStabilizer", StringComparison.OrdinalIgnoreCase))
                            p = Path.Combine(p, "IPExitStabilizer");
                        _txtDir.Text = p;
                    }
                }
            };

            _chkDesktop = new CheckBox { Text = "创建桌面快捷方式（IP出口稳定器）", Checked = true, Location = new Point(28, 180), AutoSize = true };
            _chkAutoStart = new CheckBox { Text = "开机自动启动并最小化到系统托盘（推荐）", Checked = true, Location = new Point(28, 208), AutoSize = true };
            _chkLaunch = new CheckBox { Text = "安装完成后立即启动并自动识别本机 VPN", Checked = true, Location = new Point(28, 236), AutoSize = true };

            _progress = new ProgressBar { Location = new Point(26, 276), Size = new Size(476, 16), Style = ProgressBarStyle.Continuous };
            _lblStatus = new Label { Text = "准备就绪，点击下方按钮开始安装（无需管理员权限）", ForeColor = Color.FromArgb(148, 163, 184), Location = new Point(26, 298), Size = new Size(476, 22) };

            _btnInstall = new Button
            {
                Text = "立即安装",
                Location = new Point(362, 326),
                Size = new Size(140, 34),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.FromArgb(37, 99, 235),
                ForeColor = Color.White,
                Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold)
            };
            _btnInstall.FlatAppearance.BorderSize = 0;
            _btnInstall.Click += OnInstallClick;

            Controls.AddRange(new Control[] { lblTitle, lblSub, lblDir, _txtDir, _btnBrowse, _chkDesktop, _chkAutoStart, _chkLaunch, _progress, _lblStatus, _btnInstall });
        }

        private void OnInstallClick(object sender, EventArgs e)
        {
            string targetDir = _txtDir.Text.Trim();
            if (string.IsNullOrEmpty(targetDir)) return;

            _btnInstall.Enabled = false;
            _btnBrowse.Enabled = false;
            _txtDir.Enabled = false;
            bool mkDesktop = _chkDesktop.Checked;
            bool autoStart = _chkAutoStart.Checked;
            bool launchNow = _chkLaunch.Checked;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    InstallerCore.RunInstall(targetDir, mkDesktop, autoStart, launchNow, (pct, msg) =>
                    {
                        BeginInvoke(new Action(() =>
                        {
                            _progress.Value = Math.Min(100, Math.Max(0, pct));
                            _lblStatus.Text = msg;
                        }));
                    });
                    BeginInvoke(new Action(() =>
                    {
                        _progress.Value = 100;
                        _lblStatus.ForeColor = Color.FromArgb(74, 222, 128);
                        _lblStatus.Text = "安装成功！软件已启动。";
                        MessageBox.Show(AppName + " 安装完成！\n\n已安装至：" + targetDir + "\n首次启动会自动扫描本机 VPN 并固定 IP。", AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Close();
                    }));
                }
                catch (Exception ex)
                {
                    BeginInvoke(new Action(() =>
                    {
                        _lblStatus.ForeColor = Color.FromArgb(248, 113, 113);
                        _lblStatus.Text = "安装失败：" + ex.Message;
                        _btnInstall.Enabled = true;
                        _btnBrowse.Enabled = true;
                        _txtDir.Enabled = true;
                        MessageBox.Show("安装失败：\n" + ex.Message, AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }));
                }
            });
        }
    }

    public static class InstallerCore
    {
        public static string DefaultInstallDir()
        {
            if (Directory.Exists(@"D:\")) return @"D:\IPExitStabilizer";
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IPExitStabilizer");
        }

        private static void StopExistingInDir(string targetDir)
        {
            foreach (var pname in new[] { "IPExitStabilizer", "mihomo" })
            {
                try
                {
                    foreach (var p in Process.GetProcessesByName(pname))
                    {
                        try
                        {
                            string path = p.MainModule != null ? p.MainModule.FileName : "";
                            if (pname == "IPExitStabilizer" || path.StartsWith(targetDir, StringComparison.OrdinalIgnoreCase))
                            {
                                p.Kill();
                                p.WaitForExit(2000);
                            }
                        }
                        catch { }
                    }
                }
                catch { }
            }
            Thread.Sleep(500);
        }

        private static void CreateShortcut(string lnkPath, string targetPath, string workingDir, string desc)
        {
            string ps =
                "$w=New-Object -ComObject WScript.Shell;" +
                "$s=$w.CreateShortcut('" + lnkPath.Replace("'", "''") + "');" +
                "$s.TargetPath='" + targetPath.Replace("'", "''") + "';" +
                "$s.WorkingDirectory='" + workingDir.Replace("'", "''") + "';" +
                "$s.IconLocation='" + targetPath.Replace("'", "''") + ",0';" +
                "$s.Description='" + desc.Replace("'", "''") + "';" +
                "$s.Save()";
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"" + ps + "\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi)) p.WaitForExit(6000);
        }

        public static void RunInstall(string targetDir, bool createDesktop, bool autoStart, bool launchAfter, Action<int, string> report)
        {
            report(10, "正在停止旧版进程...");
            StopExistingInDir(targetDir);

            report(25, "正在创建安装目录...");
            Directory.CreateDirectory(targetDir);

            report(45, "正在解压程序文件与代理内核...");
            using (Stream resStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
            {
                if (resStream == null) throw new Exception("安装包资源损坏（缺少 payload.zip）");
                using (var archive = new ZipArchive(resStream, ZipArchiveMode.Read))
                {
                    int total = Math.Max(1, archive.Entries.Count);
                    int idx = 0;
                    foreach (var entry in archive.Entries)
                    {
                        idx++;
                        string fullPath = Path.Combine(targetDir, entry.FullName.Replace('/', '\\'));
                        if (string.IsNullOrEmpty(entry.Name))
                        {
                            Directory.CreateDirectory(fullPath);
                            continue;
                        }
                        // Preserve user's existing rules.json / settings.json on upgrade!
                        if ((entry.Name.Equals("rules.json", StringComparison.OrdinalIgnoreCase) ||
                             entry.Name.Equals("settings.json", StringComparison.OrdinalIgnoreCase)) &&
                            File.Exists(fullPath))
                            continue;

                        Directory.CreateDirectory(Path.GetDirectoryName(fullPath));
                        using (var src = entry.Open())
                        using (var dst = File.Create(fullPath))
                            src.CopyTo(dst);

                        report(45 + (int)(35.0 * idx / total), "正在写入：" + entry.Name);
                    }
                }
            }

            string exePath = Path.Combine(targetDir, "IPExitStabilizer.exe");

            report(85, "正在创建快捷方式与卸载注册项...");
            if (createDesktop)
            {
                string desktopLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "IP出口稳定器.lnk");
                CreateShortcut(desktopLnk, exePath, targetDir, "IP出口稳定器 · 分软件固定IP防断网防风控");
            }
            string startMenuDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "IP出口稳定器");
            Directory.CreateDirectory(startMenuDir);
            CreateShortcut(Path.Combine(startMenuDir, "IP出口稳定器.lnk"), exePath, targetDir, "IP出口稳定器");

            // Write simple uninstaller script & register in Windows Apps list (HKCU)
            string uninstBat = Path.Combine(targetDir, "Uninstall.bat");
            File.WriteAllText(uninstBat,
                "@echo off\r\n" +
                "taskkill /F /IM IPExitStabilizer.exe >nul 2>&1\r\n" +
                "taskkill /F /IM mihomo.exe >nul 2>&1\r\n" +
                "reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v IPExitStabilizer /f >nul 2>&1\r\n" +
                "reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\IPExitStabilizer\" /f >nul 2>&1\r\n" +
                "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyEnable /t REG_DWORD /d 0 /f >nul 2>&1\r\n" +
                "del /f /q \"%USERPROFILE%\\Desktop\\IP出口稳定器.lnk\" >nul 2>&1\r\n" +
                "rmdir /s /q \"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\IP出口稳定器\" >nul 2>&1\r\n" +
                "echo 已卸载完成，可手动删除本目录。\r\n" +
                "pause\r\n",
                Encoding.Default);

            try
            {
                using (var uk = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\IPExitStabilizer"))
                {
                    if (uk != null)
                    {
                        uk.SetValue("DisplayName", "IP出口稳定器");
                        uk.SetValue("DisplayVersion", "1.0.0");
                        uk.SetValue("Publisher", "aluoaction-ai");
                        uk.SetValue("DisplayIcon", exePath + ",0");
                        uk.SetValue("InstallLocation", targetDir);
                        uk.SetValue("UninstallString", "\"" + uninstBat + "\"");
                    }
                }
            }
            catch { }

            if (autoStart)
            {
                try
                {
                    using (var rk = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                    {
                        if (rk != null) rk.SetValue("IPExitStabilizer", "\"" + exePath + "\" --tray", RegistryValueKind.String);
                    }
                }
                catch { }
            }

            report(95, "正在启动 IP出口稳定器...");
            if (launchAfter && File.Exists(exePath))
            {
                Process.Start(new ProcessStartInfo { FileName = exePath, WorkingDirectory = targetDir, UseShellExecute = true });
            }
            report(100, "完成！");
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            bool silent = false;
            bool relaunch = false;
            string customDir = null;
            if (args != null)
            {
                foreach (var a in args)
                {
                    if (a == null) continue;
                    if (a.Equals("/SILENT", StringComparison.OrdinalIgnoreCase)) silent = true;
                    else if (a.Equals("/RELAUNCH", StringComparison.OrdinalIgnoreCase)) relaunch = true;
                    else if (a.StartsWith("/DIR=", StringComparison.OrdinalIgnoreCase))
                        customDir = a.Substring(5).Trim('"');
                }
            }

            string targetDir = string.IsNullOrEmpty(customDir) ? InstallerCore.DefaultInstallDir() : customDir;

            if (silent)
            {
                try
                {
                    InstallerCore.RunInstall(targetDir, createDesktop: true, autoStart: true, launchAfter: relaunch || true, report: (p, m) => { });
                }
                catch { }
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm(targetDir));
        }
    }
}
