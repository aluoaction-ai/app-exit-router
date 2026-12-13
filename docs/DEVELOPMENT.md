# 二次开发指南（DEVELOPMENT.md）

## 技术栈

- **桌面宿主与后端守护**：C#（.NET Framework 4.8，Windows 10/11 原生内置，使用系统自带 `csc.exe` 即可零安装编译）
- **界面渲染**：Microsoft Edge WebView2（Windows 11 原生自带）+ 纯原生 HTML/CSS/JS 单文件 SPA（`src/ui/index.html`）
- **代理内核**：开源 [Mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo)
- **安装程序**：纯 C# WinForms 自解压图形化安装向导（`installer/SetupWizard.cs`）

## 环境准备

在任何一台 Windows 10/11 电脑上均可直接编译，无需安装 Visual Studio：
1. 系统自带 C# 编译器：`C:\Windows\Microsoft\NET\Framework64\v4.0.30319\csc.exe`
2. 准备 3 个运行库文件放到构建依赖目录（`build.ps1` 会自动从本机 Clash Verge / pywebview 或 `vendor/` 目录查找）：
   - `Microsoft.Web.WebView2.Core.dll`
   - `Microsoft.Web.WebView2.WinForms.dll`
   - `WebView2Loader.dll` (x64)
   - `mihomo.exe`（开源 Mihomo x64 内核）
   - `geoip.dat`、`geosite.dat`、`Country.mmdb`

## 1.3.0 变更

- 构建脚本校验并打包 YamlDotNet 16.3.0 的 .NET Framework 版本，首次构建需要连接 NuGet，也可以提前准备 build/YamlDotNet-16.3.0.zip。
- 界面写操作使用 POST 和 X-Requested-With 请求头，值为 IPExitStabilizer。旧的 GET 写请求已停用。
- 使用 --attach-running 启动时只核对运行中的内核、策略组和已选节点，未匹配时暂停接管并提示。此路径不重新加载现网 YAML。
- 构建后运行 tests/run.ps1。测试在独立目录调用安装器的文件安装流程，并用临时配置和独立端口验证内核。不写入系统代理、注册表自启动或桌面快捷方式。

## 一键构建

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Version "1.3.0"
```

构建产物会生成在 `dist\`：
- `dist\app\` — 绿色免安装目录（包含 `IPExitStabilizer.exe` 与运行依赖）
- `dist\IP出口稳定器-Setup-v1.3.0.exe` — 单文件自解压安装包（可直接分发给小白双击安装，也用于 GitHub Releases 自动更新）

## 架构数据流

```
[WebView2 UI (index.html)]
       │  HTTP JSON (127.0.0.1:19092)
       ▼
[IPExitStabilizer.exe (C# .NET 4.8)]
  ├─ ApiServer      ── 接收 UI 操作、管理 rules.json / settings.json
  ├─ ProxyGuard     ── Win32 RegNotifyChangeKeyValue (<50ms 锁定 HKCU 系统代理)
  ├─ ProxyEngine    ── 扫描本地 VPN 配置 → 生成纯 select config.yaml → 托管 mihomo.exe (7891)
  ├─ Updater        ── 请求 GitHub Releases API → 下载新安装包 → /SILENT 静默升级
  └─ MainForm+Tray  ── 独立图标窗口 + 系统托盘常驻
```

## 本地调试建议

- 前端 UI 调试：修改 `src/ui/index.html` 后，直接替换运行目录的 `ui\index.html` 并在界面按 `F5` 即可立即预览，无需重新编译 `.exe`。
- 后端日志：运行目录下的 `daemon.log` 记录了所有代理守卫拦截、配置导入、内核重载与更新日志。
- 代理内核直查：可访问 `http://127.0.0.1:19091/proxies` 与 `http://127.0.0.1:19091/connections` 查看 Mihomo 实时路由状态。
