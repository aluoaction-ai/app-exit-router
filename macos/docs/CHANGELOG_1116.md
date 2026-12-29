# IP 出口稳定器 macOS 1.10.16 · Build 11038

适用于 Apple Silicon 和 macOS 13 及以上版本。请自备 VPN 订阅。此版本只更新 Mac 客户端。

## 运行中切换线路

1. 在顶部「01 确定 VPN 通道与订阅」选择 VPN、订阅、应用组和同国节点。
2. 点击「立即应用」。如果弹出确认框，请核对目标组和新出口。两次核验通过后，只有所选组的旧连接需要重连。
3. 核验超时或取消时保留原绑定。也可以继续从「02 出口线路」选择节点。「交换主备顺序」只调整通道排序。

## 变化和限制

- 两条通道各占一行。手动操作优先于后台恢复，轮询时保留当前选择。已过期的线路可以直接改选节点。
- 已接管的订阅模式在应用重启后按组复核。原出口通过核验的组先恢复，不可达组保持隔离并重试。本地代理的握手应答不再单独作为远端可达的依据。
- **与上个公开版 1.10.10 相比，自动恢复可能更换公网 IP。** 仅当原线路不可达且备选通过核验，才自动切到当前订阅内同一国家的节点。不会自动跨套餐或改为直连。没有可用节点时仍可能断网。对 IP 变化敏感的任务请在更新前确认可接受这一行为。
- 如需恢复旧版，请先用「关闭代理」释放当前接管并核对网络状态，退出后再启动旧版。避免两个版本同时运行。

## 下载与校验

[安装和使用说明](https://github.com/aluoaction-ai/app-exit-router/blob/macos-v1.10.16/macos/README.md) · [开发报告与测试范围](https://github.com/aluoaction-ai/app-exit-router/blob/macos-v1.10.16/docs/DEV_REPORT.md)

ZIP 提供 SHA-256 摘要和 Ed25519 更新签名。应用使用本机临时签名，未经 Apple 公证。内含独立运行的 verge-mihomo（Mihomo v1.19.25，darwin arm64，with_gvisor）。[Mihomo 源码与构建文件](https://github.com/MetaCubeX/mihomo/tree/v1.19.25) · [源码压缩包](https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.25.zip) · [GPL-3.0 许可](https://github.com/aluoaction-ai/app-exit-router/blob/macos-v1.10.16/macos/docs/Mihomo-LICENSE.txt)
