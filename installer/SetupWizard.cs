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
        private const string AppVersion = InstallerCore.AppVersion;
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
            Height = 408;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(245, 245, 247);
            ForeColor = Color.FromArgb(29, 29, 31);
            Font = new Font("Microsoft YaHei UI", 9.5f);

            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }

            HandleCreated += (s, e) =>
            {
                int dark = 0;
                Native.DwmSetWindowAttribute(Handle, Native.DWMWA_USE_IMMERSIVE_DARK_MODE, ref dark, sizeof(int));
            };

            var lblTitle = new Label
            {
                Text = AppName + "  v" + AppVersion,
                Font = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold),
                ForeColor = Color.FromArgb(29, 29, 31),
                Location = new Point(26, 22),
                AutoSize = true
            };
            var lblSub = new Label
            {
                Text = "安装后自动扫描本机 VPN 客户端（Clash Verge、阡陌星云、蓝莓加速等），\n按国家定死独立固定出口 IP，支持同国线路切换与分软件规则编辑。",
                ForeColor = Color.FromArgb(100, 116, 139),
                Location = new Point(26, 58),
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
                BackColor = Color.White,
                ForeColor = Color.FromArgb(29, 29, 31),
                BorderStyle = BorderStyle.FixedSingle
            };
            _btnBrowse = new Button
            {
                Text = "浏览...",
                Location = new Point(426, 137),
                Size = new Size(76, 27),
                FlatStyle = FlatStyle.Flat,
                BackColor = Color.White,
                ForeColor = Color.FromArgb(29, 29, 31)
            };
            _btnBrowse.FlatAppearance.BorderColor = Color.FromArgb(209, 209, 214);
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
            _chkLaunch = new CheckBox { Text = "安装完成后启动应用", Checked = true, Location = new Point(28, 236), AutoSize = true };

            if (File.Exists(Path.Combine(_txtDir.Text, "IPExitStabilizer.exe")))
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                    _chkAutoStart.Checked = key != null && key.GetValue("IPExitStabilizer") != null;
                _chkDesktop.Checked = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "IP出口稳定器.lnk"));
            }
            _progress = new ProgressBar { Location = new Point(26, 278), Size = new Size(476, 14), Style = ProgressBarStyle.Continuous };
            _lblStatus = new Label { Text = "准备就绪，点击下方按钮开始安装（无需管理员权限）", ForeColor = Color.FromArgb(110, 110, 115), Location = new Point(26, 300), Size = new Size(476, 22) };

            _btnInstall = new Button
            {
                Text = "立即安装",
                Location = new Point(362, 330),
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
                    InstallerCore.RunInstall(targetDir, mkDesktop, autoStart, launchNow, preserveLiveMihomo: true, report: (pct, msg) =>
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
                        _lblStatus.ForeColor = Color.FromArgb(5, 150, 105);
                        _lblStatus.Text = "安装成功。";
                        MessageBox.Show(AppName + " 安装完成！\n\n已安装至：" + targetDir + "\n原有规则与偏好设置已保留。", AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Close();
                    }));
                }
                catch (Exception ex)
                {
                    BeginInvoke(new Action(() =>
                    {
                        _lblStatus.ForeColor = Color.FromArgb(255, 59, 48);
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
        public const string AppVersion = "1.10.0";
        public static string DefaultInstallDir()
        {
            using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\IPExitStabilizer"))
            {
                string path = key == null ? null : key.GetValue("InstallLocation") as string;
                if (!string.IsNullOrWhiteSpace(path) && Path.IsPathRooted(path) &&
                    File.Exists(Path.Combine(path, "IPExitStabilizer.exe"))) return path;
            }
            if (Directory.Exists(@"E:\")) return @"E:\IPExitStabilizer";
            if (Directory.Exists(@"D:\")) return @"D:\IPExitStabilizer";
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IPExitStabilizer");
        }

        private static void StopProcesses(string targetDir, bool includeMihomo)
        {
            var names = includeMihomo ? new[] { "IPExitStabilizer", "mihomo" } : new[] { "IPExitStabilizer" };
            foreach (var pname in names)
            {
                try
                {
                    foreach (var p in Process.GetProcessesByName(pname))
                    {
                        try
                        {
                            string path = p.MainModule != null ? p.MainModule.FileName : "";
                            if (path.Equals(Path.Combine(targetDir, pname + ".exe"), StringComparison.OrdinalIgnoreCase))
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
            Thread.Sleep(450);
        }

        private static void CreateShortcut(string lnkPath, string targetPath, string workingDir, string desc)
        {
            string ps =
                "$w=New-Object -ComObject WScript.Shell;" +
                "$s=$w.CreateShortcut('" + lnkPath.Replace("'", "''") + "');" +
                "$s.TargetPath='" + targetPath.Replace("'", "''") + "';" +
                "$s.Arguments='';" +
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

        // The installer smoke test uses this same path, without shell integration or process control.
        public static void InstallFiles(string targetDir, bool keepRunningMihomo, Action<int, string> report)
        {
            report(25, "正在创建安装目录...");
            Directory.CreateDirectory(targetDir);

            report(45, "正在解压程序文件...");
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
                        if ((entry.Name.Equals("rules.json", StringComparison.OrdinalIgnoreCase) ||
                             entry.Name.Equals("settings.json", StringComparison.OrdinalIgnoreCase)) &&
                            File.Exists(fullPath))
                            continue;

                        if (keepRunningMihomo && entry.Name.Equals("mihomo.exe", StringComparison.OrdinalIgnoreCase))
                            continue;

                        Directory.CreateDirectory(Path.GetDirectoryName(fullPath));
                        if (File.Exists(fullPath) && new FileInfo(fullPath).Length == entry.Length)
                        {
                            using (var sha = System.Security.Cryptography.SHA256.Create())
                            using (var current = File.OpenRead(fullPath))
                            using (var bundled = entry.Open())
                                if (Convert.ToBase64String(sha.ComputeHash(current)) == Convert.ToBase64String(sha.ComputeHash(bundled))) continue;
                        }
                        bool written = false;
                        Exception lastIoErr = null;
                        for (int attempt = 0; attempt < 6; attempt++)
                        {
                            try
                            {
                                string staged = fullPath + ".tmp." + Guid.NewGuid().ToString("N");
                                try
                                {
                                    using (var src = entry.Open())
                                    using (var dst = File.Create(staged))
                                        src.CopyTo(dst);
                                    if (File.Exists(fullPath)) File.Replace(staged, fullPath, null);
                                    else File.Move(staged, fullPath);
                                }
                                finally { if (File.Exists(staged)) File.Delete(staged); }
                                written = true;
                                break;
                            }
                            catch (IOException ex)
                            {
                                lastIoErr = ex;
                                Thread.Sleep(350);
                            }
                        }
                        if (!written && lastIoErr != null) throw lastIoErr;

                        report(45 + (int)(35.0 * idx / total), "正在写入：" + entry.Name);
                    }
                }
            }

        }

        public static void RunInstall(string targetDir, bool createDesktop, bool autoStart, bool launchAfter, bool preserveLiveMihomo, Action<int, string> report)
        {
            // Check whether mihomo.exe is already identical so we can upgrade with ZERO network interruption!
            bool keepRunningMihomo = false;
            string existingMihomo = Path.Combine(targetDir, "mihomo.exe");
            if (preserveLiveMihomo && File.Exists(existingMihomo))
            {
                try
                {
                    using (Stream checkStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
                    {
                        if (checkStream != null)
                        {
                            using (var archive = new ZipArchive(checkStream, ZipArchiveMode.Read))
                            {
                                var mEntry = archive.GetEntry("mihomo.exe");
                                if (mEntry != null && mEntry.Length == new FileInfo(existingMihomo).Length)
                                {
                                    using (var sha = System.Security.Cryptography.SHA256.Create())
                                    using (var existing = File.OpenRead(existingMihomo))
                                    using (var bundled = mEntry.Open())
                                        keepRunningMihomo = Convert.ToBase64String(sha.ComputeHash(existing)) == Convert.ToBase64String(sha.ComputeHash(bundled));
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            bool attach = false;
            if (keepRunningMihomo)
            {
                foreach (var p in Process.GetProcessesByName("mihomo"))
                {
                    using (p)
                    {
                        try { if (string.Equals(p.MainModule.FileName, existingMihomo, StringComparison.OrdinalIgnoreCase)) attach = true; }
                        catch { }
                    }
                }
            }
            report(10, keepRunningMihomo ? "正在平滑停止旧版界面（保留代理内核零断网）..." : "正在停止旧版进程...");
            StopProcesses(targetDir, includeMihomo: !keepRunningMihomo);

            InstallFiles(targetDir, keepRunningMihomo, report);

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

            string uninstBat = Path.Combine(targetDir, "Uninstall.bat");
            File.WriteAllText(uninstBat,
                "@echo off\r\n" +
                "set \"EXIT_ROUTER_DIR=%~dp0\"\r\n" +
                "powershell.exe -NoProfile -Command \"Get-Process -Name IPExitStabilizer,mihomo -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $env:EXIT_ROUTER_DIR ($_.ProcessName + '.exe')) } | Stop-Process -Force\"\r\n" +
                "reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v IPExitStabilizer /f >nul 2>&1\r\n" +
                "reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\IPExitStabilizer\" /f >nul 2>&1\r\n" +
                "powershell.exe -NoProfile -Command \"$k='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; $v=Get-ItemProperty $k; if ($v.ProxyServer -eq '127.0.0.1:7891' -and !$v.AutoConfigURL) { Set-ItemProperty $k ProxyEnable 0 }\"\r\n" +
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
                        uk.SetValue("DisplayVersion", AppVersion);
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
                Process.Start(new ProcessStartInfo { FileName = exePath, Arguments = attach ? "--attach-running" : "", WorkingDirectory = targetDir, UseShellExecute = true });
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
            string customDir = null;
            if (args != null)
            {
                foreach (var a in args)
                {
                    if (a == null) continue;
                    if (a.Equals("/SILENT", StringComparison.OrdinalIgnoreCase)) silent = true;
                    else if (a.StartsWith("/DIR=", StringComparison.OrdinalIgnoreCase))
                        customDir = a.Substring(5).Trim('"');
                }
            }

            string targetDir = string.IsNullOrEmpty(customDir) ? InstallerCore.DefaultInstallDir() : customDir;

            if (silent)
            {
                try
                {
                    bool fresh = !File.Exists(Path.Combine(targetDir, "IPExitStabilizer.exe"));
                    bool shortcut = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "IP出口稳定器.lnk"));
                    bool startOnLogin = fresh;
                    using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                        startOnLogin |= key != null && key.GetValue("IPExitStabilizer") != null;
                    InstallerCore.RunInstall(targetDir, createDesktop: fresh || shortcut, autoStart: startOnLogin, launchAfter: true, preserveLiveMihomo: true, report: (p, m) => { });
                }
                catch { Environment.ExitCode = 1; }
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm(targetDir));
        }
    }
}
