# Windows 开发与验证报告

## 1.10.0 · 2027-01-01

基线为 main 的 `80b5c3d`，Windows 升级起点为 v1.9.0。关联[版本记录](../CHANGELOG.md)、[原功能地图与 macOS 对照](CODE_MAP.md)、[构建说明](DEVELOPMENT.md)。本轮只交付 Windows x64。用户已确认实网试用并批准封装。发布与在用实例的验收分别记录。

### 功能地图

| 平台和入口 | 文件及关键符号 | 本轮证据 |
| --- | --- | --- |
| Windows 启动、托盘、主题、单实例 | src/Program.cs 的 Main，src/MainForm.cs 的 RestoreFromTray、OnFormClosing，src/AppState.cs 的 LoadSettings、ApplyAutoStart | 实网独立窗口、托盘退出、再次启动。没有重启机器 |
| Windows 网络修复和守护栏 | src/ui/index.html 的 renderGuard、runGuardAction，src/ApiServer.cs 的 /api/guard/settings 和 /api/guard/action | 实网界面和 HTTP、SOCKS 验证，试用不写系统代理 |
| Windows 代理接管、暂停、核心恢复 | src/ProxyGuard.cs 的 WatchLoop、OwnerPid、EnforceSystemProxy，src/CoreRecovery.cs 的 WatchRecovery、RebuildOwnedCore | 隔离注册表事件和实网核心退出、假死。未让第三方 VPN 改写在用系统代理 |
| Windows 线路卡片、三分钟超时换线 | src/RouteMaintenance.cs 的 RouteNodeOrigin、CheckLineTimeout、CommitMaintenanceSwitch，src/ProbeExitCountry.cs 的 VerifyCandidateCountry | 边界测试和真实隔离核心计时换线 |
| Windows 空闲清理 | src/RouteMaintenance.cs 的 MaintenanceTick、IdleConnections、RunIdleCleanup | 真实 TCP 空闲与活动对照测试，未连续等待完整 30 分钟 |
| Windows 通道、订阅、删除确认 | src/ProxyEngine.cs 的 DiscoverChannels、InUseByChannel、SwitchSource、RemoveSource，src/ui/index.html 的 openRemoveModal、confirmRemoveAction | 双通道、第二通道保护、取消和 Esc 焦点返回实测。实际用户文件未删除 |
| Windows 线路、应用分流、直连、独立出口、流量 | src/ProxyEngine.cs 的 RebuildConfigYaml、SelectNode、ChangeConfig，src/ChannelRoutes.cs 的 BuildExits、SetLineExit、Traffic | 原回归和进程环回通过。未逐一启动所有外部客户端 |
| Windows TUN、蓝莓、ChatGPT 修复 | src/Tun.cs 的 SetTunMode，src/ChannelRoutes.cs 的 CheckBerry，src/CodexRepair.cs 的 RunDetailed | 配置检查及隔离测试，未切换真实网卡或修复真实应用 |
| Windows 检查更新、安装与接手 | src/Updater.cs 的 CheckForUpdates、DownloadAndLaunchUpdate，installer/SetupWizard.cs 的 RunInstall，src/ProxyEngine.cs 的 AttachRunningCore | 安装与覆盖测试，生产核心只读接手预检通过 |
| macOS | [Mac 代码和验收导航](CODE_MAP.md) | 本次未交付 Mac 包，未复测 Mac |

### 行为和数据影响

- 默认固定原节点。单张卡片明确勾选后，两个探测地址均持续超时超过 180 秒才进入复验。成功流量、手动改线、来源变更、网络或核心异常会取消本轮判断。原节点复测恢复时不切换。只修改目标 select 组，不改其他应用的选择。
- 候选限定原通道、订阅标识、类型、路径、同批解析来源和国家。实际通过候选访问 Cloudflare trace 和 country.is，两个服务都会看到该候选的出口 IP。返回国家必须一致且符合锁定国家，失败时保留原选择。仅向检测服务发起常规 HTTPS 请求，不发送订阅和凭据。运营商后续改变出口及第三方地理库误差不在软件控制范围内。
- 默认每 30 分钟检查一次。只处理连续至少 180 秒双向计数无变化的连接，关闭前复核连接 ID、建立时间和计数。查询与删除为两个核心请求，极短间隔内仍可能有新流量。长期静默连接可能需要应用重连。
- 系统代理仅作用于本机地址或关闭状态，遇到 PAC、非本机代理或其他程序占用端口则保留现场并提示。只重建本程序启动或认证接手的进程，暂停期间停止守护。启动设置写入当前用户 Run 项，登录后带 --tray 运行。
- 兼容现有 rules.json、settings.json 和固定节点记忆。试用使用独立目录、端口和配置副本，试用修改不会自动覆盖正式数据。正式安装包只包含程序、界面、依赖、图标和地理数据。

### 构建与验收

在 Windows x64、.NET Framework 4.8、WebView2 和当前发行版 Mihomo 上，从仓库根运行以下命令。将 $installed 指向已有安装目录。试用代理端口为 27891，试用界面为 29092。测试前退出已有试用实例。

```powershell
.\tests\LiveTrial.ps1 -Installed $installed
.\tests\run.ps1 -RuntimeOnly $installed
# 发布获准后执行
.\build.ps1 -Version 1.10.0 -PreserveCoreFrom $installed
.\tests\run.ps1
```

1. 安装包解压和覆盖各核验 13 个文件，程序集加载通过。209 项原回归、4 项环回和 92 项新检查通过。测试包含隔离样例，用户试用窗口使用真实订阅快照。
2. 独立真实核心异常退出后约 2 至 3.3 秒恢复，进程暂停后约 14 秒重建，代理实网返回 HTTP 204。隔离注册表键使用真实 Windows 注册表通知，替代 WinINET 写入，单次约 48 毫秒恢复并验证暂停和关闭开关。
3. 独立故障测试仅阻断一条原线路，真实核心返回 504。连续超时 183 秒进入复验，至测试第 224 秒观察到成功，只改变目标组。未修改试用窗口和正式线路。两条本机 TCP 连接持续 205 秒后手动调用同一清理逻辑，只关闭空闲连接，活动连接继续传输。
4. 在真实数据页面复现删除框层级 60 被管理页 90 遮挡。改用原生模态对话框，复核确认按钮命中、取消、Esc、原列表保留和焦点返回。正式设置、订阅与配置在试用前后哈希一致。
5. 旧包及现用文件逐一校验，正式包只有主程序和界面与旧包不同。旧版、数据备份和试用期间的截图留在本机受保护目录，不入仓。已清理本轮独立测试的可重建大文件与临时个人数据，开发卷清理前后约 105.94 和 106.41 GiB，净增约 475.8 MiB，其他写入可能影响读数。保留当前交付、前版和必要测试记录。

### 恢复

试用退出使用试用托盘菜单。源码可从基线提交另建工作树对照。升级前备份原程序、网页、设置、规则、生成配置、快捷方式及上一版安装包，核对文件哈希。若仅新版界面故障且原核心仍健康，先核对核心路径、端口和哈希，保持核心运行，用已验证的上一版界面和同版本静态页通过 --attach-running 接回。若需恢复数据，先备份故障时的新数据，在可中断维护窗口退出程序后按同一份备份恢复配置与规则，核对订阅引用、各组节点、登录启动项和桌面目标。不要跨设备复制实际订阅或日志。


### 发布和本机验收 · 2027-01-01

- 已通过试用验收。标签 v1.10.0 对应提交 b048569，正式安装包发布到现有公开仓库。GitHub 资产、本地包和旧版更新器的实际下载文件 SHA-256 一致，均为 `5cf74153b5362a15d1eaf58ff1589138ab5139dd7ad6e948e44fc0bca1a32f59`。安装包内所有文件均在白名单内。
- 从正在运行的 v1.9.0 本地真实页面点击检查更新和立即下载。约 14 秒后获准接手的新版开始响应。原核心 PID 保持不变，53 次本机 SOCKS 握手全部成功。管理界面有 3 次轮询短暂不可用，不代表所有上层长连接都经过验证。升级后再次检查显示已是最新版本。
- 线上安装目录的 13 个发行文件与包内一致。原 rules.json 和生成配置的哈希不变，三个选择组与升级前固定节点相同。旧设置各项取值不变。设置页开机启动关闭再启用均回读成功，最终为登录后最小化启动。检查了原桌面快捷方式的目标并从快捷方式唤醒新版单实例。未注销或重启系统。
- Windows 卸载注册项仍显示旧历史版本，核对实际文件和路径后单独修正 DisplayVersion。该机的设置页显示值可能曾与应用版本不同，安装器未能写入的原因尚未查明。未验证其他机器或受限用户环境。
- 试用入口已经撤下。保留本机回滚材料、试用配置和验证截图，未将试用修改同步到正式数据。清理本轮重复的测试依赖、临时下载和试用程序后，开发卷约从 106.05 增至 106.32 GiB，实测净增约 270 MiB。此为卷可用空间变化，含其他并发写入。
