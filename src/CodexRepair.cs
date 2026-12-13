using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace AppExitRouter
{
    internal sealed class CodexRepairResult
    {
        public bool Ok;
        public bool Changed;
        public string Message;
        public string BackupDir;
    }

    // A manual repair action only. Never mount HKU, touch system proxy settings, or terminate an application.
    internal static class CodexRepair
    {
        internal const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string PreferredPackageDir = "OpenAI.Codex_2p2nqsd0c76g0";
        private const int ErrorSuccess = 0;
        private const int ErrorFileNotFound = 2;
        private const uint RegSz = 1;
        private const uint RegExpandSz = 2;
        private const uint RegDword = 4;

        private static readonly string[] BusyProcessNames = new[]
        {
            "ChatGPT",
            "codex",
            "codex-code-mode-host",
            "codex-command-runner"
        };

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegLoadAppKeyW(string path, out SafeRegistryHandle result, int access, int options, int reserved);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint OROpenHive(string lpHivePath, out IntPtr phkResult);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint ORCloseHive(IntPtr hKey);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint OROpenKey(IntPtr hKey, string lpSubKeyName, out IntPtr phkResult);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint ORCloseKey(IntPtr hKey);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint ORGetValue(IntPtr hKey, string lpSubKey, string lpValue, out uint pdwType, byte[] pvData, ref uint pcbData);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint ORDeleteValue(IntPtr hKey, string lpValueName);

        [DllImport("offreg.dll", CharSet = CharSet.Unicode)]
        static extern uint ORSaveHive(IntPtr hKey, string lpHivePath, uint dwOsMajorVersion, uint dwOsMinorVersion);

        internal struct HiveHeaderInfo
        {
            public uint Seq1;
            public uint Seq2;
            public uint MajorVersion;
            public uint MinorVersion;
            public uint Flags;
            public uint Checksum;
        }

        internal static RegistryKey OpenPrivate(string path)
        {
            SafeRegistryHandle handle;
            int err = RegLoadAppKeyW(path, out handle, 0x2001f, 1, 0);
            if (err != 0) throw new IOException("无法独占打开应用配置，错误码 " + err);
            return RegistryKey.FromHandle(handle);
        }

        internal static bool ClearDisabledOverride(RegistryKey root)
        {
            using (var k = root.OpenSubKey(KeyPath, true))
            {
                if (k == null || !object.Equals(k.GetValue("ProxyEnable"), 0) ||
                    !string.IsNullOrEmpty(Convert.ToString(k.GetValue("AutoConfigURL")))) return false;
                string server = Convert.ToString(k.GetValue("ProxyServer"));
                if (server.Length > 0 && server != AppMeta.ProxyAddr) return false;
                k.DeleteValue("ProxyEnable", true);
                k.Flush();
                if (k.GetValue("ProxyEnable") != null) throw new IOException("未能核实应用代理设置");
                return true;
            }
        }

        internal static HiveHeaderInfo ValidateCleanHiveHeader(Stream stream)
        {
            if (stream.Length < 4096)
                throw new IOException("应用配置文件过小，结构无效");
            byte[] hdr = new byte[512];
            stream.Position = 0;
            int total = 0;
            while (total < hdr.Length)
            {
                int n = stream.Read(hdr, total, hdr.Length - total);
                if (n <= 0) throw new IOException("无法完整读取应用配置头部");
                total += n;
            }
            if (hdr[0] != (byte)'r' || hdr[1] != (byte)'e' || hdr[2] != (byte)'g' || hdr[3] != (byte)'f')
                throw new IOException("应用配置不是有效的注册表文件（缺少 regf 头）");

            uint seq1 = BitConverter.ToUInt32(hdr, 4);
            uint seq2 = BitConverter.ToUInt32(hdr, 8);
            if (seq1 != seq2)
                throw new IOException("应用配置存在未提交事务（seq " + seq1 + "/" + seq2 + "），请先打开再完全退出 ChatGPT 后重试");

            uint calc = ComputeHeaderChecksum(hdr);
            uint stored = BitConverter.ToUInt32(hdr, 0x1FC);
            if (calc != stored)
                throw new IOException("应用配置头部校验和不匹配，已中止以避免损坏");

            var info = new HiveHeaderInfo
            {
                Seq1 = seq1,
                Seq2 = seq2,
                MajorVersion = BitConverter.ToUInt32(hdr, 20),
                MinorVersion = BitConverter.ToUInt32(hdr, 24),
                Flags = BitConverter.ToUInt32(hdr, 0x90),
                Checksum = stored
            };
            return info;
        }

        internal static HiveHeaderInfo ValidateCleanHiveHeader(string filePath)
        {
            using (var fs = File.Open(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                return ValidateCleanHiveHeader(fs);
            }
        }

        internal static uint ComputeHeaderChecksum(byte[] hdr)
        {
            uint cs = 0;
            for (int i = 0; i < 127; i++)
            {
                cs ^= BitConverter.ToUInt32(hdr, i * 4);
            }
            if (cs == 0xFFFFFFFFu) return 0xFFFFFFFEu;
            if (cs == 0u) return 1u;
            return cs;
        }

        private static void EnsureLogsNotNewer(string dir, uint primarySeq)
        {
            foreach (var logName in new[] { "User.dat.LOG1", "User.dat.LOG2" })
            {
                string lp = Path.Combine(dir, logName);
                if (!File.Exists(lp)) continue;
                var fi = new FileInfo(lp);
                if (fi.Length < 512) continue;
                byte[] hdr = new byte[512];
                using (var fs = File.Open(lp, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    int n = fs.Read(hdr, 0, hdr.Length);
                    if (n < 12) continue;
                }
                if (hdr[0] == (byte)'r' && hdr[1] == (byte)'e' && hdr[2] == (byte)'g' && hdr[3] == (byte)'f')
                {
                    uint lseq1 = BitConverter.ToUInt32(hdr, 4);
                    uint lseq2 = BitConverter.ToUInt32(hdr, 8);
                    if (lseq1 > primarySeq || lseq2 > primarySeq)
                        throw new IOException("应用配置日志（" + logName + "）包含更新的未落盘记录，请先正常启动并完全退出 ChatGPT 后重试");
                }
            }
        }

        private static bool TryReadOfflineValue(IntPtr hKey, string valueName, out uint regType, out byte[] data)
        {
            regType = 0;
            data = null;
            uint cb = 0;
            uint rc = ORGetValue(hKey, null, valueName, out regType, null, ref cb);
            if (rc == ErrorFileNotFound) return false;
            if (rc != ErrorSuccess) throw new IOException("读取应用配置项 " + valueName + " 失败，错误码 " + rc);
            if (cb == 0)
            {
                data = new byte[0];
                return true;
            }
            byte[] buf = new byte[cb];
            rc = ORGetValue(hKey, null, valueName, out regType, buf, ref cb);
            if (rc != ErrorSuccess) throw new IOException("读取应用配置项 " + valueName + " 数据失败，错误码 " + rc);
            if (cb < buf.Length)
            {
                var trimmed = new byte[cb];
                Buffer.BlockCopy(buf, 0, trimmed, 0, (int)cb);
                buf = trimmed;
            }
            data = buf;
            return true;
        }

        private static bool TryDecodeOfflineString(uint regType, byte[] data, out string value)
        {
            value = "";
            if (data == null || data.Length == 0) return true;
            if (regType != RegSz && regType != RegExpandSz) return false;
            int evenLen = data.Length - (data.Length % 2);
            value = Encoding.Unicode.GetString(data, 0, evenLen).TrimEnd('\0');
            return true;
        }

        /// <summary>
        /// Repairs a standard (v1.5) or Windows 11 MSIX Helium differencing hive (v1.6, flags=0x2)
        /// using Windows' native Offline Registry Library (offreg.dll), writing to outputPath.
        /// Returns true if ProxyEnable=0 was removed; false if no eligible override was present.
        /// </summary>
        internal static bool ClearDisabledOverrideOfflineToFile(string inputHivePath, string outputHivePath)
        {
            HiveHeaderInfo origHeader = ValidateCleanHiveHeader(inputHivePath);
            IntPtr hHive = IntPtr.Zero;
            IntPtr hKey = IntPtr.Zero;
            try
            {
                uint rc = OROpenHive(inputHivePath, out hHive);
                if (rc != ErrorSuccess || hHive == IntPtr.Zero)
                    throw new IOException("无法通过离线注册表引擎打开应用配置，错误码 " + rc);

                rc = OROpenKey(hHive, KeyPath, out hKey);
                if (rc == ErrorFileNotFound) return false;
                if (rc != ErrorSuccess || hKey == IntPtr.Zero)
                    throw new IOException("无法打开应用代理配置键，错误码 " + rc);

                uint peType;
                byte[] peData;
                if (!TryReadOfflineValue(hKey, "ProxyEnable", out peType, out peData)) return false;
                if (peType != RegDword || peData == null || peData.Length < 4 || BitConverter.ToInt32(peData, 0) != 0)
                    return false;

                uint pacType;
                byte[] pacData;
                if (TryReadOfflineValue(hKey, "AutoConfigURL", out pacType, out pacData))
                {
                    string pac;
                    if (!TryDecodeOfflineString(pacType, pacData, out pac) || !string.IsNullOrEmpty(pac))
                        return false;
                }

                uint srvType;
                byte[] srvData;
                if (TryReadOfflineValue(hKey, "ProxyServer", out srvType, out srvData))
                {
                    string server;
                    if (!TryDecodeOfflineString(srvType, srvData, out server)) return false;
                    if (server.Length > 0 && !string.Equals(server, AppMeta.ProxyAddr, StringComparison.OrdinalIgnoreCase))
                        return false;
                }

                rc = ORDeleteValue(hKey, "ProxyEnable");
                if (rc != ErrorSuccess)
                    throw new IOException("移除应用内 ProxyEnable 失败，错误码 " + rc);

                ORCloseKey(hKey);
                hKey = IntPtr.Zero;

                if (File.Exists(outputHivePath)) File.Delete(outputHivePath);
                uint saveMajor = origHeader.MinorVersion >= 6 ? 10u : 6u;
                uint saveMinor = origHeader.MinorVersion >= 6 ? 0u : 1u;
                rc = ORSaveHive(hHive, outputHivePath, saveMajor, saveMinor);
                if (rc != ErrorSuccess)
                    throw new IOException("保存修复后的应用配置失败，错误码 " + rc);
            }
            finally
            {
                if (hKey != IntPtr.Zero) { try { ORCloseKey(hKey); } catch { } }
                if (hHive != IntPtr.Zero) { try { ORCloseHive(hHive); } catch { } }
            }

            // Self-verify the saved output BEFORE touching live User.dat
            HiveHeaderInfo newHeader = ValidateCleanHiveHeader(outputHivePath);
            if (newHeader.MajorVersion != origHeader.MajorVersion ||
                newHeader.MinorVersion != origHeader.MinorVersion ||
                newHeader.Flags != origHeader.Flags)
            {
                throw new IOException("修复后的注册表版本或差分标志不一致（" +
                    newHeader.MajorVersion + "." + newHeader.MinorVersion + " flags=0x" + newHeader.Flags.ToString("X") + "），已中止写入");
            }
            VerifyProxyEnableRemovedOffline(outputHivePath);
            return true;
        }

        internal static void VerifyProxyEnableRemovedOffline(string hivePath)
        {
            IntPtr hHive = IntPtr.Zero;
            IntPtr hKey = IntPtr.Zero;
            try
            {
                uint rc = OROpenHive(hivePath, out hHive);
                if (rc != ErrorSuccess || hHive == IntPtr.Zero)
                    throw new IOException("核验修复结果失败（无法重新打开配置），错误码 " + rc);
                rc = OROpenKey(hHive, KeyPath, out hKey);
                if (rc != ErrorSuccess || hKey == IntPtr.Zero)
                    throw new IOException("核验修复结果失败（Internet Settings 键丢失），错误码 " + rc);
                uint t;
                byte[] d;
                if (TryReadOfflineValue(hKey, "ProxyEnable", out t, out d))
                    throw new IOException("核验失败：ProxyEnable 仍然存在");
            }
            finally
            {
                if (hKey != IntPtr.Zero) { try { ORCloseKey(hKey); } catch { } }
                if (hHive != IntPtr.Zero) { try { ORCloseHive(hHive); } catch { } }
            }
        }

        /// <summary>
        /// In-place offline repair for a target hive file (used by both Run() and unit tests).
        /// Preserves original file NTFS ACLs by writing into the locked FileStream.
        /// </summary>
        internal static bool ClearDisabledOverrideFile(string filePath, string backupDir, bool checkBusy = true)
        {
            string dir = Path.GetDirectoryName(filePath);
            string backupFile = Path.Combine(backupDir, "User.dat");
            string tempRepaired = Path.Combine(backupDir, "User.dat.repaired.tmp");
            bool startedOverwrite = false;

            try
            {
                FileStream live;
                try
                {
                    live = File.Open(filePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                }
                catch (IOException)
                {
                    throw new IOException("ChatGPT 应用配置文件正被系统或后台进程占用，请确认已完全退出 ChatGPT 后等待 3 秒重试");
                }
                catch (UnauthorizedAccessException)
                {
                    throw new IOException("无权写入 ChatGPT 应用配置文件，请确认当前用户与 ChatGPT 安装用户一致");
                }

                using (live)
                {
                    HiveHeaderInfo orig = ValidateCleanHiveHeader(live);
                    EnsureLogsNotNewer(dir, orig.Seq1);

                    // Verified full backup while holding exclusive lock on live User.dat
                    live.Position = 0;
                    using (var dest = File.Open(backupFile, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        live.CopyTo(dest);
                        dest.Flush(true);
                        if (live.Length != dest.Length) throw new IOException("备份校验失败");
                    }
                    foreach (var log in new[] { "User.dat.LOG1", "User.dat.LOG2" })
                    {
                        string srcLog = Path.Combine(dir, log);
                        if (File.Exists(srcLog)) File.Copy(srcLog, Path.Combine(backupDir, log), true);
                    }

                    // Offline repair from verified backup copy to temp output while live stays locked
                    if (!ClearDisabledOverrideOfflineToFile(backupFile, tempRepaired))
                        return false;

                    if (checkBusy && Busy()) throw new IOException("检测到 ChatGPT 在修复期间重新启动，已中止写入");

                    byte[] repairedBytes = File.ReadAllBytes(tempRepaired);
                    try
                    {
                        startedOverwrite = true;
                        live.Position = 0;
                        live.Write(repairedBytes, 0, repairedBytes.Length);
                        live.SetLength(repairedBytes.Length);
                        live.Flush(true);
                    }
                    catch
                    {
                        // Roll back in-place from verified backup if write failed mid-stream
                        if (startedOverwrite && File.Exists(backupFile))
                        {
                            try
                            {
                                byte[] origBytes = File.ReadAllBytes(backupFile);
                                live.Position = 0;
                                live.Write(origBytes, 0, origBytes.Length);
                                live.SetLength(origBytes.Length);
                                live.Flush(true);
                            }
                            catch { }
                        }
                        throw;
                    }
                }

                // Final post-commit read-only verification on the live file
                ValidateCleanHiveHeader(filePath);
                VerifyProxyEnableRemovedOffline(filePath);
                return true;
            }
            finally
            {
                try { if (File.Exists(tempRepaired)) File.Delete(tempRepaired); } catch { }
            }
        }

        internal static bool Busy()
        {
            foreach (var name in BusyProcessNames)
            {
                Process[] apps = null;
                try
                {
                    apps = Process.GetProcessesByName(name);
                    if (apps.Length != 0) return true;
                }
                catch { }
                finally
                {
                    if (apps != null)
                    {
                        foreach (var p in apps) { try { p.Dispose(); } catch { } }
                    }
                }
            }
            return false;
        }

        private static string FindCodexHivePath(string localAppData)
        {
            string packagesDir = Path.Combine(localAppData, "Packages");
            string preferred = Path.Combine(packagesDir, PreferredPackageDir, @"SystemAppData\Helium\User.dat");
            if (File.Exists(preferred)) return preferred;

            if (!Directory.Exists(packagesDir)) return null;
            string[] dirs = Directory.GetDirectories(packagesDir, "OpenAI.Codex_*");
            foreach (var d in dirs)
            {
                string cand = Path.Combine(d, @"SystemAppData\Helium\User.dat");
                if (File.Exists(cand)) return cand;
            }
            return null;
        }

        internal static CodexRepairResult RunDetailed(bool requireExactCorePath = true)
        {
            string backup = "";
            string saved = "";
            try
            {
                if (Busy())
                {
                    return new CodexRepairResult
                    {
                        Ok = false,
                        Changed = false,
                        Message = "请先保存工作并完全退出 ChatGPT 桌面版（含后台进程），再重试。"
                    };
                }
                bool coreOk = requireExactCorePath
                    ? ProxyGuard.OwnsCore()
                    : (ProxyGuard.IsPortOpen(AppMeta.ProxyPort) && ProxyGuard.IsPortOpen(AppMeta.MihomoApiPort));
                if (!coreOk || !ProxyGuard.IsSystemProxyLocked())
                {
                    return new CodexRepairResult
                    {
                        Ok = false,
                        Changed = false,
                        Message = "请先确认稳定器已开启并接管系统代理。"
                    };
                }
                var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                var file = FindCodexHivePath(local);
                if (string.IsNullOrEmpty(file) || !File.Exists(file))
                {
                    return new CodexRepairResult
                    {
                        Ok = false,
                        Changed = false,
                        Message = "未找到当前用户的 ChatGPT 桌面版配置（Helium\\User.dat）。"
                    };
                }

                backup = Path.Combine(local, "IPExitStabilizer", "CodexBackup", DateTime.Now.ToString("yyyyMMdd-HHmmss-fff"));
                Directory.CreateDirectory(backup);
                saved = "\r\n本地备份：" + backup;

                bool changed = ClearDisabledOverrideFile(file, backup);
                if (!changed)
                {
                    Logger.Info("ChatGPT 应用代理检查完成：未发现 ProxyEnable=0 覆盖项，未修改。");
                    return new CodexRepairResult
                    {
                        Ok = true,
                        Changed = false,
                        BackupDir = backup,
                        Message = "未发现符合条件的禁用代理项，未更改（其他代理或 PAC 设置已保留）。" + saved
                    };
                }

                Logger.Info("ChatGPT 应用代理修复完成：已通过离线注册表引擎移除 Helium\\User.dat 中的 ProxyEnable=0 覆盖项，备份位于 " + backup);
                return new CodexRepairResult
                {
                    Ok = true,
                    Changed = true,
                    BackupDir = backup,
                    Message = "已成功移除 ChatGPT 私有配置中的 ProxyEnable=0 禁用覆盖项（已保留所有账号与本地数据及文件权限）。\r\n请重新打开 ChatGPT 桌面版，左下角头像、用户名与用量栏将恢复正常。" + saved
                };
            }
            catch (Exception ex)
            {
                Logger.Info("ChatGPT 应用代理修复未完成：" + ex.Message);
                return new CodexRepairResult
                {
                    Ok = false,
                    Changed = false,
                    BackupDir = backup,
                    Message = "修复未完成，请勿删除应用数据。\r\n" + ex.Message + saved
                };
            }
        }

        internal static string Run()
        {
            return RunDetailed().Message;
        }
    }
}
