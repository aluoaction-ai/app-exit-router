# IP出口稳定器 macOS arm64 v1.10.6 正式版最终交付报告

- **交付版本**：`1.10.6`（正式版）
- **构建号**：`11024`
- **目标平台**：macOS 13.0+，Apple Silicon（`arm64`）
- **开发工程**：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106`
- **开发分支**：`macos/release-1106`（基于 `ba21caa05f31b262bdff4c1af6374f35480b8c1c`）
- **只读基线**：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac103`（零改动，HEAD 维持 `28d1df648800d33a4c4e63b3b29c5037cf0d6aa1`）

---

## 一、五级成熟度严格区分

| 状态类别 | 范围与结论 |
| --- | --- |
| **已实现** | 网络稳定与原线路自动重连状态机（`Reconnect.swift`）、多订阅库与 macOS 钥匙串加密存储（`Vault.swift`）、完整 GitHub 后台自动更新与并行 WAL 事务系统（`AutoUpdater.swift` / `MacUpdate.swift`）、Codex 终审全部 7 项缺陷修复（B01–B07）、8 处 `Process + Pipe` FD 泄漏根治、正式版界面与 18 场景 UI 适配、构建/测试/校验/签名/发布工具链及 7 份中文文档。 |
| **已通过本地测试** | 3 轮完整本地隔离回归全部通过；60 分钟（实际 3713 秒）三路并发 soak 10,800 次请求零错误、零跨线、`proc_fds=10→10`、`core_fds=17→17`；200 轮零掩盖 RACE（`normal=67, missingCommit=0`）；14/14 自动重连场景；24/24 隔离更新事务场景；多场景毫秒级 `curl` 取消；候选隔离防降级与实例锁测试；临时密钥 Ed25519 签验自检；18 张隔离 UI 截图 WKWebView 断言与视觉检查。 |
| **已完成正式封装** | `IPExitStabilizer-macOS-arm64-v1.10.6.zip` + `.sha256` 及候选隔离包 `IPExitStabilizer-macOS-arm64-v1.10.6-candidate.zip` + `.sha256` 均已生成并通过 `verify_package.sh`（SHA-256、ZIP 结构、Info.plist、`arm64`、`codesign --verify --deep --strict`）。 |
| **已通过实网验证** | **未执行**（待用户在真实生产网络与真实订阅环境人工验证）。 |
| **已正式发布** | **未执行**（生产私钥 `.sig` 正式签名、Git 推送及 GitHub Release `macos-v1.10.6` 发布均按规范留待用户显式授权后执行）。 |

---

## 二、交付产物清单与绝对路径

### 1. 正式安装包与候选隔离包
- **正式安装包**：
  - `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/IPExitStabilizer-macOS-arm64-v1.10.6.zip`
  - `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/IPExitStabilizer-macOS-arm64-v1.10.6.zip.sha256`
  - **SHA-256**：`8436cdf917a408dc616d7682e84e69c2309f804b9c063592faa85f788dd88c22`
  - **正式签名 `.sig`**：**未生成**（检测到本机私钥路径 `~/Library/Application Support/chukou_baohu/mac_signing/mac-update-v1.key` 存在，但按授权规范未读取或调用，待用户亲自执行 `sign_release.sh`）。
- **候选隔离验证包**：
  - `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/candidate/IPExitStabilizer-macOS-arm64-v1.10.6-candidate.zip`
  - `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/candidate/IPExitStabilizer-macOS-arm64-v1.10.6-candidate.zip.sha256`
  - **SHA-256**：`87401a7a515deb4b623cb77307fc3c2dca9f32643c0c34563fc2fbcd7db07683`

### 2. 发布与维护工具脚本（默认不执行对外推送或发布）
- 正式构建脚本：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/scripts/build_release_1106.sh`
- 自动化隔离测试脚本：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/scripts/run_isolated_tests.sh`
- 发布包完整性校验脚本：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/scripts/verify_package.sh`
- Ed25519 正式签名工具：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/scripts/sign_release.sh`
- GitHub Release 发布脚本（默认 DRY-RUN）：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/scripts/publish_github_release.sh`

### 3. 中文文档（共 7 份）
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/README_1106.md`
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/INSTALL_1106.md`
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/UPDATE_1106.md`
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/ROLLBACK_1106.md`
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/CHANGELOG_1106.md`
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/TEST_REPORT_1106.md`
- `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/docs/FINAL_HANDOFF_1106.md`

### 4. 隔离验收截图（共 18 张）
目录：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/screenshots_1106/`
1. `01_first_launch.png`（首次启动）
2. `02_single_channel.png`（单通道）
3. `03_dual_channel.png`（双通道）
4. `04_multi_subscriptions.png`（多订阅管理）
5. `05_upstream_port.png`（上游端口模式）
6. `06_normal_running.png`（正常运行）
7. `07_single_blocked.png`（单组阻断）
8. `08_all_blocked.png`（全部阻断）
9. `09_auto_reconnecting.png`（自动重连中）
10. `10_reconnect_failed.png`（重连失败）
11. `11_update_settings.png`（自动更新设置）
12. `12_update_check.png`（检查更新）
13. `13_update_download.png`（自动下载更新）
14. `14_update_installed.png`（更新安装成功）
15. `15_update_failed.png`（更新失败）
16. `16_update_rollback.png`（更新回滚）
17. `17_network_recovery.png`（网络恢复）
18. `18_dark_mode.png`（深色模式）

---

## 三、核心要求逐项核对结论

1. **正式版是否完成**：代码实现、本地隔离全量测试（含 3 轮回归与 60 分钟 soak）及正式安装包封装均已全部完成；待用户授权执行正式私钥签名、实网验收与 GitHub Release 发布。
2. **自动检查、下载、安装与切换**：已完整实现并通过 24 项隔离测试（含 60s 启动检查、6h 周期、唤醒重查、单飞互斥、跳过版本、三种策略、`auto_install` 静默并行安装、下次正常重启自动切换、`立即更新并重启`、7 项启动健康检查与启动失败自动回滚）。
3. **固定节点自动重连**：14/14 正向与负向测试全部通过（1/2/3 次退避成功、3 次失败告警与手动重试、内核崩溃重建、原接管事务重建、`willSleep → didWake`、上游断开重现、属主变化拦截、路径防抖、配置变更与手动停止取消、漂移后禁止重连、候选禁止重连）。
4. **多订阅保存与恢复**：已实现本地 YAML/JSON 与 HTTPS 在线订阅持久库（`Vault.swift`），HTTPS URL/凭据仅存入 macOS Keychain（测试通过隔离 `SecretStore` 闭环验证重启恢复、刷新失败保留旧配置、不改固定节点、同名节点身份变化检测）。
5. **更新回滚安全性**：B04/B05 全部修复并通过测试——清理前强制重新从磁盘实读 LaunchAgent、严格 10 项归属证明、守护被外部修改拒绝覆盖并保留应用、新版本启动失败自动回退旧版。
6. **Windows 与 `Mac103` 零改动**：经 `git diff --name-only ba21caa`、`git ls-files` 及 `git -C Mac103 status` 确认，`macos/` 之外零变更，`Mac103` 零变更。

---

## 四、用户后续正式签名与 GitHub 发布命令

确认本地验收无误后，按顺序手工执行：

```bash
cd /Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos

# 1. 使用本机正式 Ed25519 私钥生成 .sig 并自动按官方公钥验签
./scripts/sign_release.sh out/IPExitStabilizer-macOS-arm64-v1.10.6.zip

# 2. 预检（DRY-RUN，确认无误）
./scripts/publish_github_release.sh 1.10.6

# 3. 正式发布 macos-v1.10.6（上传 .zip、.zip.sig、.zip.sha256，且 --latest=false 隔离 Windows）
./scripts/publish_github_release.sh 1.10.6 --execute --confirm-publish
```
