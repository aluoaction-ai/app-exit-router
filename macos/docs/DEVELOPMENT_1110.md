# macOS 1.10.10 开发与排障报告

## 1. 现场问题与根因分析

在 Apple Silicon Mac（macOS 27.3，arm64）实机排障中，定位到导致 `1.10.9` 无法完成独占接管且固定节点探针全败的 5 项根本原因：

1. **后台静默 VPN 驻留**：系统级 LaunchDaemon `com.qianmoltd.qianmo.Helper`（`RunAtLoad=true` + `KeepAlive`）持续以 root 身份托管 `QianmoCore`，同时前台菜单栏应用运行，导致独占接管条件受阻。
2. **`ps` 默认 C locale 路径转义导致无法识别中文路径进程**：通过 `osascript` 提权执行 `exclusive_takeover.sh` 时默认处于 `C` locale，`/bin/ps -p "$pid" -o comm=` 将含中文字符的应用路径转义为八进制/ASCII 序列，导致白名单 `case "$job:$path"` 永远不命中 `QianmoCore`，`Exclusive.hasExternalCore()` 判定残留内核并立即回滚。
3. **停服顺序与未禁用重启导致 XPC 拉活**：先 `bootout` 后台服务再退出前台应用，菜单栏客户端可通过 XPC 再次触发守护；同时缺少 `launchctl disable`，无法阻止服务后续静默重启。此外孤儿 root 核心未纳入 `jobs` 合并判断。
4. **系统 DNS 残留 `198.18.0.1` 与受控内核缺独立 DNS**：物理网卡 Ethernet 被此前代理残留为失效 Fake-IP DNS `198.18.0.1`，导致直连域名解析超时，且 `Router.swift` 生成的 Mihomo 配置缺少 `dns` 节，致使 `--check-saved-pins` 三组固定节点全部报 `网络代码 35`。
5. **多网卡接管收据恢复遗留**：当竞争客户端仅改写主网卡系统代理而备用网卡仍指向本机端口时，`Takeover.restore` 此前缺少局部释放逻辑，容易停留在 `recovery` 状态并记入 `rollback_unsafe_refused`。

## 2. 核心改动与模块边界

- **`macos/Router.swift`**：在 `config(...)` 生成的配置字典中新增独立 IPv4 `dns` 节（`enable: true`、`ipv6: false`、`enhanced-mode: "redir-host"`、`use-hosts: true`、`use-system-hosts: true`、`default-nameserver: ["223.5.5.5", "119.29.29.29"]`、`nameserver` 与 `proxy-server-nameserver` 兼配 IPv4 直连与阿里/腾讯 DoH），不改动 `type: select` 固定节点与 IPv6 `REJECT` 规则。
- **`macos/scripts/exclusive_takeover.sh`**：
  - 顶层及 `osascript` 提权命令均显式注入 `export LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8`。
  - `--stop` 时对指定服务执行 `bootout` 与 `launchctl disable`，合并排查 `pgrep -U 0` 精确匹配白名单路径的孤儿 root 内核，先发 `TERM` 等待最多 3 秒再以 `KILL` 兜底（只作用于 `uid == 0` 且路径精确匹配的进程，绝不误伤用户态自有 `verge-mihomo`）。
  - 自动检测仅包含 `198.18.0.1` / `198.18.0.2` 的网络服务 DNS 并通过 `networksetup -setdnsservers <svc> Empty` 清除后刷新 `mDNSResponder` 缓存，不改动其他真实 DNS。
  - `--restore` 与 `undo` trap 均先执行 `launchctl enable` 再 `bootstrap`，保持恢复可逆。
- **`macos/yulan/Exclusive.swift`**：新增 `psRowsUTF8()`、`externalCoreJobs()` 与 `hasStaleFakeIPDNS()`；在 `prepare(...)` 中先温和退出前台客户端（最多等待 3 秒，超时再针对精确 bundle ID 强制退出并等待最多 2 秒），若提权脚本失败则自动重新拉起原应用；停服后轮询最多 5 秒复核前台进程、端口、LaunchDaemon 与 root 核心均已清零。
- **`macos/yulan/Takeover.swift`**：新增 `releaseRemainingOwned(_:store:)`，在确认动态代理已归属他方且保留收据原值为 OFF 基线的前提下，仅恢复仍指向本机端口的适配器并安全清理收据。
- **版本与测试**：`MacUpdate.swift`、`preview.sh` 及打包/校验/发布脚本统一升至 `1.10.10`（Build `11032`）；`Checks.swift` 新增 `Router.config` DNS 配置断言与多网卡 `MultiNicProxyStore` 恢复断言；`check.sh` 增加 `exclusive_takeover.sh` 语法与关键守卫检查。

## 3. 验证记录

- **打包与完整性校验（`scripts/build_release_1106.sh`）**：
  - 正式包 `IPExitStabilizer-macOS-arm64-v1.10.10.zip`（17 个 ZIP 条目，arm64，Build `11032`，SHA-256 `703fd462bda62e098e8ac0f4ab7ea43ede00edf579bab3521bfef995e39b8858`）与候选隔离包 `IPExitStabilizer-macOS-arm64-v1.10.10-candidate.zip`（16 个条目，SHA-256 `0eefa7d52e1cb2c51dc9f52903fee516e299aad6bfb7cc35db3a51cdd883c4a3`）均通过 `verify_package.sh`。
  - 使用官方私钥生成 `.zip.sig` 并通过 `verify_package.sh --require-sig` Ed25519 签名验证。
- **全量隔离回归测试（`scripts/run_isolated_tests.sh`）**：
  - 全部套件通过（`[Release1110] PASS Router DNS config and multi-NIC releaseRemainingOwned`、`[Release1110] ALL ISOLATED SUITES PASSED`），包含候选隔离降级免疫与生产 CLI 拦截验证。
- **真机实测**：
  - `--check-saved-pins` 三组固定线路（`GPT-Direct`、`Gemini-Direct`、`Browser-JP-Direct`）在加入独立 IPv4 DNS 后全部一次通过，实测地区与原固定基准一致。
  - 真机启动 `1.10.10` 完成独占接管：系统代理 HTTP / HTTPS / SOCKS 均指向 `127.0.0.1:17891`；`health.json` 显示 `version="1.10.10"`、`owned=true`、`independentVerified=true`、`warning=false`、三组 `protected` 且租约正常续期；Ethernet 残留 `198.18.0.1` 已清除恢复默认解析；经 `127.0.0.1:17891` 访问海外连通性测试端点与 GitHub API 均返回 `200/204`。
