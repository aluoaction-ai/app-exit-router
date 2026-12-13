# AGENTS.md — AI Coding Agent 开发与维护指南

本文档面向参与 `app-exit-router`（**IP出口稳定器**）二次开发、排障与发版的 AI Agent（Antigravity / Codex / Claude Code / Cursor 等）。修改任何代码前请先完整阅读本规范。

---

## 1. 项目定位与不可违背的核心约束（Invariants）

1. **严禁自动换 IP（Anti-Risk-Control Invariant）**
   - `ProxyEngine.cs` 生成的 `config.yaml` 中，所有代理组 **必须** 为 `type: select`（手动固定单一节点）。
   - **禁止** 擅自引入 `url-test`、`fallback`、`load-balance` 或在探活线程中自动切换节点——网速变慢也不得自动换 IP，以防止 OpenAI / Google 账号触发风控。
   - 允许提供「清理卡死旧连接（不换 IP）」功能（`DELETE /connections/{id}`）。
2. **严禁泄露用户隐私与节点凭据（Privacy Invariant）**
   - Git 仓库中**绝对禁止**提交任何真实订阅链接、节点 YAML、UUID、密码、Token、`config.yaml`、`settings.json`、`rules.json`、`*.mmdb`、`*.dat`、二进制 `.exe/.dll`。
   - 用户节点配置仅在用户本机运行时动态生成并保存在运行目录（如 `D:\IPExitStabilizer\config.yaml`）。
3. **零外部运行时依赖（Zero-Dependency Invariant）**
   - 主程序与安装向导均基于 Windows 10/11 系统自带的 **.NET Framework 4.8 (`csc.exe`)** + **WebView2** 编译，不得引入要求目标机器安装 Python / Node.js / .NET 8 Runtime 的依赖。
4. **独立任务栏图标（UX Invariant）**
   - 必须通过原生 WinForms 宿主 + `SetCurrentProcessExplicitAppUserModelID("AppExitRouter.IPExitStabilizer")` + `/win32icon:assets\app.ico` 渲染界面，严禁退回 `msedge.exe --app`（会导致 Win11 任务栏与 Edge 图标合并）。
5. **非侵入式实时守护（Safe Proxy Guard Invariant）**
   - 使用 Win32 `RegNotifyChangeKeyValue` 实时监听 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`。
   - 仅当 `Paused == false` 且本机 `7891` 端口存活时才恢复 `ProxyEnable=1` 与 `ProxyServer=127.0.0.1:7891`；用户手动暂停或退出时必须立即释放系统代理。

---

## 2. 目录与模块映射

| 路径 | 职责 |
|---|---|
| `src/Program.cs` | 入口、单实例 `Mutex`、托盘唤醒 `EventWaitHandle`、`AppUserModelID`、`--tray` 参数解析 |
| `src/MainForm.cs` | WinForms 原生窗口、Win11 深色标题栏、WebView2 宿主、系统托盘 `NotifyIcon`、关闭最小化到托盘 |
| `src/AppState.cs` | 持久化配置模型：`settings.json`（最小化/自启/端口）、`rules.json`（分软件路由表/已选节点/来源配置）、开机自启注册表管理 |
| `src/ProxyEngine.cs` | 多 VPN 自动发现（阡陌星云/Clash Verge/CFW/FlClash/Mihomo Party/本地端口）、YAML 节点解析与精选分类、`config.yaml` 生成、Mihomo 子进程与 REST API 管理 |
| `src/ProxyGuard.cs` | `<50ms` 实时注册表守卫线程 + WinINET `InternetSetOptionW` 广播 |
| `src/ApiServer.cs` | 本地 `HttpListener` (`127.0.0.1:19092`)，向前端 SPA 提供全部 JSON REST API 与静态文件 |
| `src/Updater.cs` | GitHub Releases API (`aluoaction-ai/app-exit-router`) 版本比对、安装包下载与 `/SILENT` 一键自更新 |
| `src/ui/index.html` | 单文件 Apple macOS 风格中文 SPA 前端（浅色/深色外观切换，中层同国微调 + 底层定死规则，零外部 CDN 依赖） |
| `installer/SetupWizard.cs` | 纯原生 WinForms 自解压图形化安装程序（支持交互安装与 `/SILENT` 静默更新，注册 Windows 卸载项） |
| `build.ps1` | 一键构建脚本：编译 `IPExitStabilizer.exe`，打包 `payload.zip`（含 Mihomo 与 WebView2 DLL），编译自解压 `IP出口稳定器-Setup-vX.X.X.exe` |

---

## 3. 本地 HTTP API 契约（`http://127.0.0.1:19092`）

| 方法与路径 | 说明 |
|---|---|
| `GET /` | 返回 `ui/index.html` |
| `GET /favicon.ico`, `GET /icon.png` | 返回程序图标 |
| `GET /api/status` | 返回守护状态、当前激活的 VPN 通道/子订阅与流量诊断、全部国家锁死专线状态、全部国家分组、自定义分软件规则、运行中进程、设置、活跃连接、日志尾部 |
| `GET /api/channels` (`GET /api/discover`) | 多 VPN 通道发现（Clash Verge Rev / 阡陌星云 / FlClash / Mihomo Party / CFW / ClashMi / 自定义多订阅库 / 本地代理端口），含每个子订阅的流量配额、到期日、可用国家预览与流量耗尽检测 |
| `POST /api/channels/switch` | 切换激活的 VPN 通道/子订阅（前置校验节点非空且流量未耗尽；完整保留各专线锁死国家与分软件规则，并按订阅独立记忆固定节点） |
| `POST /api/sources/save` | 新增远程 Clash URL 或本地 `.yaml` 订阅到多订阅库（可归入自定义 VPN 通道分组），支持校验后立即切换 |
| `POST /api/sources/refresh` | 在线刷新已保存的远程订阅节点与 `Subscription-Userinfo` 流量头（零节点响应绝不覆盖本地旧缓存） |
| `POST /api/sources/delete` | 删除非激活状态的已保存自定义订阅 |
| `GET /api/select?group=...&node=...` | 中层手动切换指定专线的固定节点（后端严格校验同国家锁死，拒绝跨国切换；同步持久化至 `rules.json`） |
| `POST /api/route-lines` | 底层专线国家锁死规则管理（`action=update\|add\|delete`）：修改锁定国家/默认节点/名称或新增自定义国家锁死专线，热重载 Mihomo 不中断其他连接 |
| `GET /api/reset-conn?key=...` | 仅清理对应专线（支持组 ID 或 `gpt\|gemini\|browser`）卡死的旧连接，**不换 IP** |
| `GET /api/probe` | 只读连通性与延迟检测（**不换 IP**） |
| `GET /api/toggle` | 暂停 / 恢复系统代理锁定 |
| `GET /api/restart` | 重启 Mihomo 内核并保持固定节点不变 |
| `GET /api/discover` | 扫描本机已安装/运行中的 VPN 客户端配置列表（阡陌/Clash Verge/CFW/FlClash/Mihomo Party） |
| `POST /api/import` | 导入指定本地 YAML 路径或远程 Clash 订阅 URL，自动重建 `config.yaml` 并热重载内核 |
| `GET /api/processes` | 返回当前 Windows 运行中的进程名列表（供前端「添加软件规则」下拉选择） |
| `POST /api/app-rules` | 新增/原位修改（支持 `old_process`）/删除/恢复默认自定义分软件规则（`process` -> `target`），重写 `config.yaml` 并零断网热重载 |
| `GET /api/settings/set?minimize_to_tray=1&auto_start=1&theme=light\|dark` | 更新最小化到托盘、开机自启与 macOS 浅色/深色外观主题（联动 Win11 标题栏） |
| `GET /api/update/check` | 查询 GitHub Releases 最新版本并与当前 `AppMeta.Version` 对比 |
| `POST /api/update/install` | 下载最新 GitHub Release 安装包并以 `/SILENT` 启动自更新 |

---

## 4. 构建与发版流程

```powershell
# 1. 编译主程序与桌面安装包（输出到 dist\）
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Version "1.0.0"

# 2. 发版前隐私自检（确保无任何真实节点/订阅混入 Git）
git status
git grep -iE "token=|uuid:|password:|subscribe\?" -- src/ installer/ docs/ README.md AGENTS.md

# 3. 发布新版本到 GitHub Releases（触发客户端内一键更新）
gh release create v1.0.0 "dist\IP出口稳定器-Setup-v1.0.0.exe" --title "v1.0.0" --notes "发布说明"
```

---

## 5. 常见二次开发扩展点

- **新增支持其他代理客户端自动发现**：在 `src/ProxyEngine.cs` 的 `DiscoverSources()` 中增加配置目录与文件名匹配规则即可。
- **新增默认专线策略组**：在 `src/AppState.cs` 与 `src/ProxyEngine.cs` 的 `BuildMihomoConfig()` 中注册新组名（保持 `type: select`），并在 `src/ui/index.html` 中增加卡片。
- **变更默认端口**：修改 `AppState.ProxyPort`（默认 `7891`，避免与 Clash/阡陌默认 `7890` 冲突）。
- **发版升级版本号**：只需修改 `src/AppState.cs` 中的 `AppMeta.Version` 并用 `build.ps1 -Version` 构建即可，GitHub Updater 会自动按语义化版本比对。
