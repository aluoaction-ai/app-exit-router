# IP 出口稳定器 · Mac 预览版

适用 Apple Silicon，部署目标为 macOS 13 及以上。实测环境为 macOS 27.3 arm64 和 Mihomo 1.19.25。应用使用 Swift、AppKit 和 Network.framework，沿用 Windows 版的四组分流与手动固定节点策略。

## 本地开发版 1.10.1-preview.3

启动时恢复上次的固定节点，代理默认关闭。点击「接管代理」自动检查已保存的线路、识别并断开可控制的旧隧道、切换系统代理。点击「关闭代理」恢复原网络。过程可能短暂中断，macOS 可能要求网络设置授权。当前入口只接管使用系统代理的 TCP。

如选定节点不支持 IPv6，请改选双栈节点。若已确认的 ChatGPT 线路在日本，可明确点击「三组改用当前日本节点并接管」，用该固定节点和已记录的基准覆盖三个预设。不会自动更换线路。详细限制见[开发版说明](../docs/MAC_PREVIEW.md)。

## 历史版本 1.10.1-preview.2

新版与 v1.9.0 并行安装，使用独立的包标识和用户目录。执行 `bash macos/preview.sh` 构建 Apple Silicon 版本。详细功能、四组策略前提、风险和恢复步骤见[开发版说明](../docs/MAC_PREVIEW.md)。

界面提供 ChatGPT / Codex、Gemini / Antigravity、浏览器三组。独立运行时，其他进程默认共用浏览器端口，明确勾选的大陆应用可使用本地网络。此开发版仍可核验已有 Clash TUN 的四组出口。只在识别出四个已批准的固定选择器、规则顺序与双栈路径后，才支持确认 IP 变化时阻断异常组。默认不会接管系统网络。不要用空白策略模板覆盖本机配置。

## v1.9.0 开始使用

1. 从 [v1.9.0 发布页](https://github.com/aluoaction-ai/app-exit-router/releases/tag/v1.9.0) 下载 Mac ZIP，核对 SHA-256 后解压。应用使用本地临时签名，尚无 Apple 开发者公证。系统可能阻止下载版运行，可审查本目录源码后在 Mac 上自行构建。
2. 准备可信的 Mihomo 内核。Mac ZIP 不捆绑内核。默认查找 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo`，其他安装位置请点「选择 Mihomo」，用 ⌘⇧G 定位可执行文件。
3. 选择本地代理端口，或导入可信的本地 Clash YAML / JSON。仅提取支持的独立 proxies 节点，不执行订阅规则。YAML 需要系统 Ruby 和 Psych，遇到锚点或不支持的格式请改用 JSON。本机上游需要自行保持运行，且必须在上游关闭自动换线。
4. 分别给 ChatGPT 与 Codex、Gemini 与 Antigravity、浏览器、其他应用选定节点。默认全部拒绝。可以手写进程名，例如 `Firefox=3`，每行一条。按可执行文件名匹配，共用 WebKit 或同名进程有误分可能。识别失败断开，已识别但未列出的进程走第 4 组。
5. 点「启动本地代理」，核对内核路径，复制入口。在需要分流的软件里手动填写 HTTP 或 SOCKS5 代理，默认地址为 `127.0.0.1:17891`。仅处理送入该入口的 TCP 连接。停用前先撤销客户端代理设置。切换配置前先停止入口，重新启动会断开旧连接。

应用记住端口、内核路径、规则和选中的节点名称。订阅内容需要下次手动导入。名称相同的节点可能已经更换地址，使用前请核实。该工具不会替你确认节点所属国家或保证公网 IP 不变。

## 支持范围

Mac 版不自动接管系统代理，不含 TUN、订阅自动发现、双通道管理、地域库、Windows 游戏直连保护或自动更新。入口仅监听本机，内部分流端口使用每次启动生成的认证信息。应用只在当前用户下按回环连接查找进程名，不提供不同用户或应用之间的安全隔离。请勿发布自己的节点文件或认证信息。

## 构建和验证

在 Apple Silicon Mac 安装 Xcode Command Line Tools，从仓库根目录运行以下命令。

```sh
bash macos/build.sh
bash macos/check.sh "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
```

测试要求本机 Ruby、curl、可信的 Mihomo 及空闲回环端口 36782、36783、36791。测试用名为 Quark 的进程替身和 curl 访问两个本地模拟节点，覆盖固定出口、重写、拒绝、缺失节点、端口冲突、并发和停止释放。测试未使用真实账号或订阅，未验证所有浏览器辅助进程、真实公网出口或长期稳定性。
