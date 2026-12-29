# macOS 1.10.16 开发报告

[版本记录](../macos/docs/CHANGELOG_1116.md) · [构建与试用](../macos/README.md) · [项目入口](../README.md)

上一公开版本为 macos-v1.10.10（d8e8f96）。本次按 Mac 发布分支汇总 1.10.11 至 1.10.16 的源码变更。Windows 的入口、更新通道和默认版本不变。现有配置可继续使用。换线成功后，目标组的节点绑定和出口基准会更新。

| 功能和入口 | 实现位置 | 验证范围 |
| --- | --- | --- |
| 01 通道与订阅、02 出口线路 | macos/yulan/adapter.js 的 updateLive、Bridge.swift 的 /api/channels/apply、Manual.swift 的 liveSourceChange 与 liveChange | WebKit 模拟和隔离切换 |
| 断线恢复、登录重启 | macos/yulan/Continuity.swift 的 beginFailover、Protection.swift 的 ResumeSamples.collect、Session.swift 的 finishVerifiedStart | 已接管场景实机分组恢复，同订阅候选检查 |
| 应用分流、转发与握手 | macos/Relay.swift 的 ReplyEvidence 与 replace、macos/Handshake.swift | 模拟回执、租约和并发回调，实机 HTTPS 探针 |
| 订阅、系统代理与守护 | macos/yulan/Discovery.swift、Vault.swift、Takeover.swift、Resident.swift | 本机订阅发现、代理接管及登录守护 |
| 更新和校验 | macos/yulan/MacUpdate.swift、AutoUpdater.swift、macos/scripts/verify_package.sh | 本地 ZIP 结构、架构、构建号、摘要和 Ed25519 验签 |

在 macOS 27.3 arm64 的 macos 目录执行 bash scripts/check_guard_offline.sh 和 bash check.sh "$PWD/embedded_core/verge-mihomo"。隔离检查包括双线往返、取消、候选失效、过期组、其他组保持和 200 轮并发回调。运行 node scripts/check_switch_ui.js 检查前端请求。通过模拟数据检查常规与窄窗口。正式包截图与预览一致。

实机重启时可达组恢复，无法核验的组保持隔离。探测中出现过短暂 HTTPS 失败，不能据此保证长期可用。未对真实账户执行跨套餐手动切换，未做整机重启、持续多日测试或 Windows 回归。

在 macos 目录使用 bash preview.sh 构建。发布 ZIP 的 SHA-256 为 6e595db8346bd1cd0fa38ac44c2def1d6c549b3b2d15cb4a64e35c6902eea262。将三个附件置于同一目录，可用 bash scripts/verify_package.sh 跟随 ZIP 路径及 --expected-version 1.10.16 --expected-build 11038 --expected-mode release --require-sig 验证。

恢复时先释放代理，核对系统代理，再退出并切回已验证的旧版。需要还原配置时，先备份当前设置，应用退出后仅恢复可信的原策略文件。不要用历史接管收据覆盖当前网络状态。源代码可从上一公开标签重新检出。
