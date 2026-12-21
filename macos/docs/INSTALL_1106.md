# IP出口稳定器 macOS arm64 v1.10.6 安装与升级指南

## 一、系统要求

- **操作系统**：macOS 13.0（Ventura）及以上
- **芯片架构**：Apple Silicon（M1 / M2 / M3 / M4，`arm64`）
- **独立内核（私有订阅引擎模式所需）**：可信 `arm64` Mihomo 内核（优先自动发现外置盘 `/Volumes/MacData/03_Apps/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo` 或 `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo`；也可在「偏好设置 → 独立代理内核」中手动指定，程序会严格校验 `arm64` 架构、权限、可执行性与代码签名）。
  - 若仅使用 **上游端口模式**，无需独立内核，只需本机已有兼容 HTTP / SOCKS5 的代理端口即可。

---

## 二、安装前校验（推荐）

在解压替换前，建议先核验发布包完整性和校验值：

```bash
cd /Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos
./scripts/verify_package.sh \
  out/IPExitStabilizer-macOS-arm64-v1.10.6.zip \
  --expected-version 1.10.6 \
  --expected-build 11024 \
  --expected-mode release
```

若已完成维护者正式 Ed25519 签名（存在 `.zip.sig`），可追加 `--require-sig` 同步验证官方公钥签名。

---

## 三、全新安装步骤

1. **解压正式包**：
   ```bash
   ditto -x -k /Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/IPExitStabilizer-macOS-arm64-v1.10.6.zip /tmp/exitrouter_stage
   ```
2. **放置到目标目录**（优先沿用外置盘既有应用目录，保持稳定路径）：
   - 外置盘推荐位置：`/Volumes/MacData/03_Apps/Applications/IPExitStabilizer.app`
   - 或系统应用目录：`/Applications/IPExitStabilizer.app`
3. **首次从 Finder 启动**：
   - 因本应用采用个人本地 ad-hoc 签名（未使用付费 Apple Developer 证书），若首次双击出现 Gatekeeper 拦截，可在 Finder 中右键点击 `IPExitStabilizer.app` → 选择「打开」→ 确认，或在终端执行：
     ```bash
     xattr -dr com.apple.quarantine "/Volumes/MacData/03_Apps/Applications/IPExitStabilizer.app"
     ```
4. **配置订阅或上游端口**：
   - **私有订阅引擎模式**：点击「管理多订阅」导入本地 YAML/JSON 或添加 HTTPS 在线订阅（将存入 macOS 钥匙串），再分别为三组选择国家与固定节点。
   - **上游端口模式**：点击顶部「上游端口模式」，点选自动发现的本机兼容端口或手动输入端口号。
5. **（可选）开启登录自启与后台守护**：
   - 在右上角「偏好设置」中开启「登录自启与后台守护」。关闭主窗口后程序会最小化至菜单栏持续运行。

---

## 四、从 preview.5 或既有 1.10.x 安全升级

1. **先停止现有版本**：
   - 在运行中的旧版点击「关闭代理」恢复原网络，然后通过菜单栏选择「退出」。
2. **保留旧版副本（强烈建议）**：
   - 将旧版重命名保留在同一父目录下（例如 `IPExitStabilizer-1.10.6-preview5.app`），以便随时回退。
3. **复制新版 `IPExitStabilizer.app` 到原安装路径**并启动。
4. **自动配置兼容性与安全备份**：
   - 首次启动 1.10.6 时，程序自动读取既有数据目录：
     `~/Library/Application Support/io.github.aluoaction-ai.router-preview/`
   - 若检测到由旧版本升级，会自动创建升级前安全备份 `policy.pre-upgrade-<旧版本>-to-1.10.6.json`（权限 `0600`），保留所有既有分组国家锁定、固定节点、多订阅库、双通道设置与运行偏好。
   - 首次启动同时执行 7 项健康自检（配置解析、订阅引用、钥匙串可访问性、内核身份、数据目录、守护引用、基础启动状态）。

---

## 五、外置盘与磁盘规范

- 遵循 `/Volumes/MacData/AGENTS.md`：
  - 外置应用目录为 `/Volumes/MacData/03_Apps/Applications/`；
  - 本软件更新、配置备份、WAL 更新记录和脱敏日志默认存放在 `~/Library/Application Support/io.github.aluoaction-ai.router-preview/`（目录 `0700`，文件 `0600`），不污染工程目录。
- 未来通过内置 GitHub 自动更新升级时，新版会以并行目录方式安装在当前 `.app` 所在的同一可信父目录下，旧版保持完整不被覆盖删除。
