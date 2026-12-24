# IP出口稳定器 macOS 1.10.10 · Build 11032

适用于 Apple Silicon，macOS 13 及以上。保留原三组固定节点与本地旧版应用。

本次更新重点解决订阅模式下独占接管失败、旧版内核路径识别异常及残留 Fake-IP DNS 导致无法解析节点与探测地址的问题：

- **内置独立 IPv4 DNS**：`Router.swift` 为受控 Mihomo 配置补齐 `default-nameserver`（`223.5.5.5`、`119.29.29.29`）、`nameserver` 与 `proxy-server-nameserver`（含 DoH），彻底摆脱系统网卡残留失效 DNS 的影响。
- **修复 UTF-8 进程路径识别与彻底停服**：`Exclusive.swift` 与 `exclusive_takeover.sh` 统一显式设置 `LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8`，修复非 ASCII 应用路径被 `ps` 转义导致无法识别和终止的问题；停服时先退出前台客户端防 XPC 重新拉起，再执行 `bootout` 与 `launchctl disable`，并兜底清理孤儿 root 内核进程（`TERM` 后超时转 `KILL`）。恢复入口 `--restore` 会先执行 `launchctl enable` 再 `bootstrap`，保持完全可逆。
- **残留 Fake-IP DNS 自愈**：停服接管期间若检测到系统已启用网络服务仍指向纯 `198.18.0.1` / `198.18.0.2`，自动重置为默认 DHCP DNS 并刷新系统 DNS 缓存，不影响其他自定义真实 DNS。
- **多网卡部分接管安全恢复**：合入 `Takeover.releaseRemainingOwned`，当主网卡被第三方客户端接管而备用网卡仍指向本机端口时，安全释放其余自有适配器至 OFF 基线并清理收据，不破坏第三方代理配置。
- **保持核心安全边界**：继续严禁自动换 IP、保留三组 `type: select` 固定节点锁定、保留 Ed25519 签名验证与本地沙箱防泄漏校验。
