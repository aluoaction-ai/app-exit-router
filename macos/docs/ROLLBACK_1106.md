# IP出口稳定器 macOS v1.10.6 安全回滚与应急恢复指南

## 一、内置并行更新回滚机制（WAL 事务保障）

本版本的更新系统采用 **并行安装 + WAL 预写日志**，完整支持以下事务状态：
`downloading → verifying → preparing → staged → registering → switchPending → activating → completed`（以及 `rollingBack` / `rollbackFailed`）。

### 自动保护原则
1. **旧版永不原地覆盖**：新版安装在独立并行目录，旧版 `.app` 保持完整可用，至少保留一个可用旧版本。
2. **新版本启动失败自动回滚**：
   - 切换启动前将事务标记为 `activating`（最多尝试 1 次，防止启动死循环）；
   - 若新版未完成 7 项启动健康检查或异常退出，下次启动旧版时 `reconcileOnStartup` 自动检测失效的 `activating` 记录，先恢复守护指向旧版、重新从磁盘实读 LaunchAgent 确认不再引用新版，再安全回滚。
3. **严格删除归属证明（防误删）**：
   - 任何自动清理仅在同时证明以下全部条件时才允许删除暂存新版：可信父目录、实体路径与设备/inode 身份、Bundle ID、版本与 Build、本次安装产生的 SHA-256 摘要/CDHash、非当前运行应用、非原旧版本、未运行中、**重新从磁盘读取** 确认 LaunchAgent 已不再引用目标。
   - 若守护 plist 被外部修改、读取失败或任意一项归属证明不成立，立即停止删除并进入 `rollbackFailed` 明确告警，宁可保留文件也绝不误删。

---

## 二、图形界面一键撤销待切换更新

当新版已并行安装但尚未重启切换，或发生未完成事务时：
1. 点击界面顶部横幅或更新窗口中的 **「撤销待切换」**（或「恢复/清理未完成更新」）。
2. 程序将把登录守护（如已更新）安全回指当前旧版本，实读磁盘核实生效后清理本次暂存的新版应用与事务记录。
3. 当前运行的旧版本与代理线路不受影响。

---

## 三、极端情况下的手工回滚步骤

若因断电、外置盘提前弹出或外部程序修改了 LaunchAgent 导致新版无法启动：

### 1. 恢复系统网络代理（如代理仍处于接管态）
- 优先使用旧版菜单栏 →「停止代理 / 恢复原网络」；
- 或在「系统设置 → 网络 →（Wi-Fi / 以太网）→ 详细信息 → 代理」中关闭指向 `127.0.0.1:17891` 的 HTTP / HTTPS / SOCKS 代理。

### 2. 检查并清理更新事务记录
查看数据目录：
```bash
ls -la "$HOME/Library/Application Support/io.github.aluoaction-ai.router-preview/"
```
- `pending_update.json`：更新事务记录，如确认要回退旧版且守护已恢复，可移走备份（`mv pending_update.json pending_update.json.bak`）。
- `policy.pre-upgrade-<旧版本>-to-1.10.6.json`：升级前自动创建的配置快照。

### 3. 恢复上一份配置（如 `policy.json` 异常）
- 在旧版菜单栏点击 **「恢复上一份配置」**；
- 或手动将安全备份复制回 `policy.json` 并保持 `0600` 权限：
  ```bash
  DATA="$HOME/Library/Application Support/io.github.aluoaction-ai.router-preview"
  cp "$DATA/policy.pre-upgrade-"*.json "$DATA/policy.json"
  chmod 600 "$DATA/policy.json"
  ```

### 4. 核对登录守护指向（如开启了登录自启）
```bash
PLIST="$HOME/Library/LaunchAgents/io.github.aluoaction-ai.router-preview.guard.plist"
if [[ -f "$PLIST" ]]; then
  plutil -p "$PLIST"
fi
```
若 `ProgramArguments` 仍指向异常的新版 `.app`，可先卸载并重新在旧版「偏好设置」中关闭再开启「登录自启与后台守护」：
```bash
launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
```

### 5. 启动保留的旧版应用
直接从 Finder 打开保留的旧版 `.app` 即可恢复原有订阅、国家锁定与固定节点。
