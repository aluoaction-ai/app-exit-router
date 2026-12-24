# Engine 交接 · macOS 1.10.10

## 启动与诊断

从项目 `macos` 目录执行。若本地已安装 `IPExitStabilizer-macOS-1.10.10.app`，可直接打开并在「出口线路」点击 **停止其他代理并接管**，或执行：

```bash
bash scripts/exclusive_takeover.sh --inspect
bash scripts/exclusive_takeover.sh --start
```

诊断保存节点与独立 DNS 配置可执行（需先确认 17891 未被占用）：

```bash
/Volumes/MacData/03_Apps/Applications/IPExitStabilizer-macOS-1.10.10.app/Contents/MacOS/IPExitStabilizer --check-saved-pins
```

## 验收标准

1. `scutil --proxy` 三项（HTTP / HTTPS / SOCKS）均启用且指向 `127.0.0.1:17891`。
2. `health.json` 中 `version == "1.10.10"`、`owned == true`、`independentVerified == true`、`blockedGroups == []`、`expiredGroups == []`，三组处于 `protected` 状态。
3. 若此前网卡存在 `198.18.0.1` / `198.18.0.2` 残留 DNS，停服接管后应已自动重置为空（恢复物理网卡默认 DNS）。
4. 原第三方代理未占用 `7890` 或抢占系统代理，经 `127.0.0.1:17891` 实测出口地区与固定基准一致。

## 恢复旧版或旧客户端

- 稳定器内关闭代理并退出后，系统代理保持关闭。如需恢复被停用的原客户端后台服务，可执行：

```bash
bash scripts/exclusive_takeover.sh --restore vq
```

- 版本回退时保留原应用同级目录的 `IPExitStabilizer-macOS-1.10.9.app`，先关闭当前接管代理，再重新注册对应版本登录守护即可。
