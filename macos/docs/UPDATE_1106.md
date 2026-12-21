# IP出口稳定器 macOS 自动更新系统与后续版本发布说明

## 一、内置 GitHub 自动更新机制

### 1. 后台自动检查
- **默认开启**，可在「偏好设置 → GitHub 自动更新（macOS 正式版）」中随时开关。
- **检查节奏**：
  - 应用启动稳定后延迟约 **60 秒** 执行首次检查；
  - 此后每 **6 小时** 自动检查一次；
  - 睡眠唤醒后根据上次检查时间自动判断是否需要补查；
  - 支持单飞互斥（避免并发重复检查）、跳过指定版本、无网络静默等待、GitHub `403/429` 限流指数退避。
- **状态可见**：偏好设置与更新窗口均展示上次检查时间、检查结果及已跳过版本。

### 2. 更新模式与无中断并行安装
偏好设置提供三种模式：
1. **自动下载并安装（默认）**：后台通过已锁定代理静默下载、完成完整安全校验并并行安装到相邻 `.app` 目录（保留旧版完整不删），下次正常重启应用时自动切换到新版本，同时界面弹出简洁横幅提供「立即更新并重启」。
2. **自动下载，手动安装**：静默下载并校验后缓存至本地，待用户点击「安装已下载缓存」后执行并行安装。
3. **仅通知**：发现可用正式版后在更新图标显示提示点，由用户手动触发下载安装。

> 自动更新全程绝不强行中断正在运行的代理线路；下载失败按 `15 秒 → 60 秒` 自动重试，失败后当前版本照常工作。

### 3. 更新网络策略（零直连回退）
- **稳定器接管运行中**：强制锁定已核验的 **浏览器组保护线路**（内部隔离通道），绝不因浏览器组阻断而改走其他分组，绝不绕过代理直连或自动切换 VPN；下载期间实时监控内部内核 PID、浏览器组租约与外部上游属主，一旦线路/节点变化、代理抢占、暂停、停止或系统睡眠，毫秒级中止 `curl` 下载进程。
- **上游端口模式**：优先使用用户明确绑定的浏览器组上游端口；无可用明确端口时拒绝更新并静默等待，不擅自借用其他未授权本机端口。
- **未运行稳定器时**：仅通过已核实属主与协议的本机系统代理检查与下载；无合法代理时延迟等待，不影响后续定时检查。

### 4. 安全校验链与官方公钥
客户端严格校验以下全部环节，任意一项失败立即中止且绝不安装：
1. HTTPS TLS 验证 + 固定仓库 `aluoaction-ai/app-exit-router` + 受限官方重定向域名；
2. 仅接受 `macos-vX.Y.Z` 正式 Tag 与 `IPExitStabilizer-macOS-arm64-vX.Y.Z.zip` 资产（严格隔离 Windows 安装包、默认忽略 `draft` 与 `prerelease`，正式版绝不降级至 `preview`，支持 `preview.5` 升正式版 `1.10.6`，严格数值版本比较且正确处理 GitHub Releases 分页）；
3. 核验 `.sha256` 文件摘要 + GitHub Release API `digest` 双重 SHA-256；
4. 核验 `.sig` 独立 Ed25519 签名（签名消息为 `"<ZIP文件名>\n" + <ZIP字节>`），固定使用既有官方可信公钥：
   `hbU/nqsQt1ghmec/PS8TCjHYcnefOJvXUAXGTfSiIUQ=`
5. ZIP 结构安全校验（防目录穿越、符号链接、重复条目、加密项、超大解压炸弹）；
6. 解压后文件清单、Bundle ID、`RouterVersion`、Build 递增、`arm64` 架构、`codesign --verify --deep --strict` 复核。

---

## 二、维护者后续版本构建、签名与 GitHub Release 发布流程

> 所有本地脚本默认只做本地构建与预检（DRY-RUN），绝不会自动访问生产私钥、推送代码或发布 GitHub Release。

### 步骤 1：更新版本号与构建号
在 `macos/preview.sh`、`macos/yulan/MacUpdate.swift` 中递增正式版本号 `X.Y.Z`（例如 `1.10.7`）并严格递增 Build 号（`> 11024`，例如 `11025`）。

### 步骤 2：本地构建与完整隔离测试
```bash
cd /Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos

# 1. 构建正式包与候选隔离包并执行完整性校验
MAC_RELEASE_VERSION=1.10.7 MAC_RELEASE_BUILD=11025 ./scripts/build_release_1106.sh

# 2. 执行隔离回归测试
./scripts/run_isolated_tests.sh --runs 3
```

### 步骤 3：使用官方 Ed25519 私钥正式签名（维护者本机授权后执行）
确认私钥位于 `~/Library/Application Support/chukou_baohu/mac_signing/mac-update-v1.key`（权限 `0600`），且切勿将其放入源码、ZIP、Git 仓库或日志中：

```bash
cd /Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos
./scripts/sign_release.sh out/IPExitStabilizer-macOS-arm64-v1.10.6.zip
```

该脚本会编译并调用 `ReleaseKey.swift` 生成 `IPExitStabilizer-macOS-arm64-v1.10.6.zip.sig`，随后自动调用 `verify_package.sh --require-sig` 使用官方公钥完成验签。

### 步骤 4：发布 GitHub Release（仅在确认后执行）
1. **先执行安全预检（默认 DRY-RUN，无任何外部写入）**：
   ```bash
   ./scripts/publish_github_release.sh 1.10.6
   ```
2. **确认无误后显式带双确认参数发布**：
   ```bash
   ./scripts/publish_github_release.sh 1.10.6 --execute --confirm-publish
   ```
   发布脚本会自动校验 `.zip`、`.zip.sha256`、`.zip.sig` 齐全且验签通过，使用 `gh release create macos-v1.10.6 ... --latest=false` 上传全部三个资产到 `aluoaction-ai/app-exit-router`（不覆盖 Windows 的 `latest` 标签，确保双平台发布完全隔离）。

### Release 资产命名规范（必须严格遵守）
| 项目 | 正式版 1.10.6 | 后续正式版 X.Y.Z |
| --- | --- | --- |
| Git Tag | `macos-v1.10.6` | `macos-vX.Y.Z` |
| 安装包 | `IPExitStabilizer-macOS-arm64-v1.10.6.zip` | `IPExitStabilizer-macOS-arm64-vX.Y.Z.zip` |
| Ed25519 签名 | `IPExitStabilizer-macOS-arm64-v1.10.6.zip.sig` | `IPExitStabilizer-macOS-arm64-vX.Y.Z.zip.sig` |
| SHA-256 摘要 | `IPExitStabilizer-macOS-arm64-v1.10.6.zip.sha256` | `IPExitStabilizer-macOS-arm64-vX.Y.Z.zip.sha256` |
