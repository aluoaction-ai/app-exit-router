# IP出口稳定器 macOS arm64 v1.10.6 本地隔离测试报告

- **测试对象**：IP出口稳定器 `v1.10.6`（Build `11024`，Apple Silicon `arm64`，macOS 13.0+）
- **开发分支**：`macos/release-1106`（基于 `ba21caa05f31b262bdff4c1af6374f35480b8c1c`）
- **正式包路径**：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/IPExitStabilizer-macOS-arm64-v1.10.6.zip`
- **正式包 SHA-256**：`8436cdf917a408dc616d7682e84e69c2309f804b9c063592faa85f788dd88c22`
- **候选包路径**：`/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/candidate/IPExitStabilizer-macOS-arm64-v1.10.6-candidate.zip`
- **候选包 SHA-256**：`87401a7a515deb4b623cb77307fc3c2dca9f32643c0c34563fc2fbcd7db07683`
- **受控测试内核**：`/Volumes/MacData/03_Apps/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo`（`arm64`，签名团队 `JPH3Z7PPBB`）
- **完整执行日志**：`/Users/ro/.gemini/antigravity/brain/1e81c479-257f-4ca5-84dd-3646158c8e1e/final_regression_soak_1106.log`
- **测试边界**：全部测试均在本地隔离环境（回环模拟上游 + 内存 Keychain/模拟代理存储 + 独立临时数据目录）完成，**未触碰任何真实生产网络、系统代理、生产 LaunchAgent、生产签名私钥或 GitHub 远端**。

---

## 一、三轮完整本地隔离回归总览

执行命令：
```bash
cd /Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos
./scripts/run_isolated_tests.sh --runs 3 --soak-seconds 3600
```

总耗时：**1 小时 5 分 2 秒**（退出码 `0`，`ALL ISOLATED TESTS PASSED`）。

| 轮次 | UTC 启动时间 | 常规功能与 B01–B07 回归 | RACE 200 轮零掩盖 | 自动重连 14 场景 | 更新事务 24 场景 | curl 即时取消（ms） | 60 分钟三路 soak | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Run 1/3 | 2026-12-21T07:37:27Z | PASS | `normal=67, missingCommit=0, stale=0, timeouts=0, leaked=0, wrongBlocks=0` | PASS (14/14) | PASS (24/24) | `blocked=1, owner=107, suspend=1, sleep=1, stop=4` | — | **PASS** |
| Run 2/3 | 2026-12-21T07:38:29Z | PASS | `normal=67, missingCommit=0, stale=0, timeouts=0, leaked=0, wrongBlocks=0` | PASS (14/14) | PASS (24/24) | `blocked=1, owner=110, suspend=1, sleep=0, stop=4` | — | **PASS** |
| Run 3/3 | 2026-12-21T07:39:30Z | PASS | `normal=67, missingCommit=0, stale=0, timeouts=0, leaked=0, wrongBlocks=0` | PASS (14/14) | PASS (24/24) | `blocked=1, owner=102, suspend=1, sleep=1, stop=4` | **PASS（3713s / 10800 次）** | **PASS** |

---

## 二、60 分钟三路并发 Soak 稳定性实测

### 1. 压测拓扑
- **3 个独立客户端二进制**：`SoakCodex`、`SoakGemini`、`SoakBrowser`（独立编译并签名），每轮并发同时发起请求；
- **真实中继 + 受控 Mihomo 内核**：经稳定器本地 Relay + 真实受控 `verge-mihomo` 子进程（`core_pid=41330`）按应用归属分别路由至 3 个独立回环模拟上游（`:36782 → MOCK-JP`、`:36783 → MOCK-US`、`:36785 → MOCK-SG`）；
- **租约持续续租**：每 4 秒对 3 组独立调用 `renewLine`，全程完成 `900 × 3 = 2,700` 次分租约续租。

### 2. 资源与正确性时序曲线（实测日志摘录）

| 时间点 | 累计成功请求 | 三路成功 `[JP, US, SG]` | 错误数 | 续租次数 | 并发峰值 `peak_conc` | 测试进程 FD | 测试进程 RSS (KB) | Mihomo 内核 FD | Mihomo 内核 RSS (KB) | 残留连接 `relay_cnt` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `t=1/3600s` | 3 | `[1, 1, 1]` | `[0,0,0]` | `[1,1,1]` | 3 | `10` | `19232` | `17` | `30368` | `0` |
| `t=601/3600s` | 1,803 | `[601, 601, 601]` | `[0,0,0]` | `[151,151,151]` | 3 | `10` | `20480` | `17` | `35360` | `0` |
| `t=1201/3600s` | 3,603 | `[1201, 1201, 1201]` | `[0,0,0]` | `[301,301,301]` | 3 | `10` | `20080` | `17` | `36208` | `0` |
| `t=1801/3600s` | 5,403 | `[1801, 1801, 1801]` | `[0,0,0]` | `[451,451,451]` | 3 | `10` | `21232` | `17` | `36736` | `0` |
| `t=2401/3600s` | 7,203 | `[2401, 2401, 2401]` | `[0,0,0]` | `[601,601,601]` | 3 | `10` | `21600` | `17` | `36944` | `0` |
| `t=3001/3600s` | 9,003 | `[3001, 3001, 3001]` | `[0,0,0]` | `[751,751,751]` | 3 | `10` | `21840` | `17` | `37056` | `0` |
| `t=3600/3600s` | **10,800** | **`[3600, 3600, 3600]`** | **`[0,0,0]`** | **`[900,900,900]`** | **3** | **`10`** | **`21920`** | **`17`** | **`37120`** | **`0`** |

- **实际墙钟耗时**：`wall=3713s`（61 分 53 秒，满足 ≥ 60 分钟要求）。
- **跨线 / 错误 / 连接泄漏**：`err=[0, 0, 0]`，零跨线（全部返回对应组预期标记），每轮结束 `relay_cnt=0`。
- **FD 与内存稳定性**：
  - 测试进程 FD：`10 → 10`（绝对零增长）；
  - Mihomo 内核 FD：`17 → 17`（绝对零增长）；
  - 测试进程 RSS：`18976 KB → 21920 KB`（稳定在 ~21.4 MB 平台，最后 20 分钟仅波动 +0.3 MB）；
  - Mihomo 内核 RSS：`28800 KB → 37120 KB`（稳定在 ~36.3 MB 平台，最后 20 分钟仅波动 +0.2 MB）。
- **并发采样说明**：每轮 3 个客户端进程实际并行执行（`peak_conc=3`）；由于本地回环单次请求在 <1 ms 内完成，调用 `c.run()` 后的瞬时 `engine.relay.count` 采样值为 `peak_relay=0`。

### 3. 长稳测试期间捕获并修复的真实缺陷
- 首轮 60 分钟 soak 运行结束时，`precondition(endFDs - startFDs < 64)` 触发告警（`start=21 → end=145`，每分钟稳定 `+2 FD`）。
- 根因定位为 `Resident.output` 等 8 处 `Process + Pipe` 封装未在 `defer` 中显式关闭管道读写端且缺少 `autoreleasepool`。
- 修复全部 8 处生产源码并补充 `Resident.output` 20 连呼 FD 回归断言后，重新构建全部正式包与候选包，并完成了上述完整 **3 轮回归 + 60 分钟 soak**，最终实现 `proc_fds=10 → 10` 零增长。

---

## 三、各专项测试覆盖明细

### 1. 功能回归与隐私配置保护（全部通过）
- 单订阅、多订阅保存与重启恢复（`Vault.swift` + `SecretStore` 隔离内存/Keychain 接口）、双通道与主备晋升；
- 订阅刷新失败保留上一份有效配置、刷新成功不改固定节点、同名节点身份变化检测；
- 三组独立选国锁国、同国切换、单组清卡顿不换节点、单组独立断开与恢复、单组漂移阻断（不中断其他正常组）、三组全部阻断；
- 配置损坏保护与回退、升级前 `0600` 安全备份（`policy.pre-upgrade-*.json`）、目录 `0700` / 文件 `0600` 权限、符号链接/硬链接拒绝、日志脱敏（过滤订阅 URL、凭据及公网 IP）；
- 上游端口模式（HTTP/SOCKS5/混合端口识别、控制接口排除、未知属主与多监听冲突拦截、`TAKE-01..20` 两类回滚矩阵）。

### 2. 自动重连专项（14/14 全部通过）
使用可控时钟 `ReconnectClock` 与隔离依赖，逐项断言重试次数、原节点身份、原出口基准与最终租约状态：
1. 首次重试（3s）成功；
2. 第二次重试（8s）成功；
3. 第三次重试（20s）成功；
4. 三次全部失败进入 `exhausted` 告警，手动 `retryNow()` 成功恢复；
5. 独立内核异常退出重建原线路；
6. 持有原接管事务（`takeover.pending == true`）情况下重建受控内核；
7. 完整 `willSleep → .sleeping → didWake` 通知序列（不丢失 `plan` / 冻结意图）；
8. 上游端口断开后同属主重新出现恢复；
9. 上游端口被不同进程/属主占用时立即中止并阻断；
10. 网络路径变化防抖（1.5s 合并抖动）；
11. 等待期间用户修改配置取消重连；
12. 等待期间用户手动停止取消排队任务；
13. 出口漂移阻断后再次网络变化禁止自动重连；
14. 候选隔离模式下严格禁止自动重连。

### 3. 并发竞态专项（RACE 200 轮零掩盖，三轮均 100% 通过）
- 每轮断言实际启动探测数（`2` 或 `3`），为每个 `ProbeContext` 独立校验 token，等待全部工作线程（含漂移复核）及主队列栅栏完成，禁止提前清除状态掩盖错误；
- 正常提交严格验证 Relay `lineLeaseGeneration` 实际递增；
- 三轮实测均为：`normal=67, missingCommit=0, cancelled=134, revoked=66, stale=0, timeouts=0, leaked=0, wrongBlocks=0`。

### 4. 更新系统专项（24/24 全部通过）
覆盖 B04、B05、B07 及第 3 节全部要求：
- 后台自动检查（60 秒启动延迟、6 小时周期、睡眠唤醒重算、跳过版本、无网络静默等待、GitHub 限流退避、单飞互斥）；
- 自动下载、自动并行安装、下次重启自动切换（`markActivating` 最多尝试 1 次防死循环）、立即重启切换逻辑与启动失败自动回滚旧版；
- GitHub Releases 分页与乱序选择最高正式版、正式版与 preview 隔离、`preview.5 → 1.10.6` 升级、Windows 包排除；
- 错误 SHA-256、错误 Ed25519、缺失签名、不完整/截断 ZIP、异常路径穿越与 Unicode 重复条目、错误 Bundle ID、错误 `x86_64` 架构拒绝；
- 守护外部修改拒绝覆盖、WAL 损坏锁定、写后校验失败（B04 实读磁盘 plist 判定）、10 项归属证明删除保护（B05，含同 Bundle ID 不同版本保护）；
- 下载期间上游属主变化、浏览器组阻断取消及取消后迟到回调隔离。

### 5. `curl` 即时取消专项（三轮全部毫秒级通过）
- 真实 chunked 滴流取消（`chunks=2, elapsed_s=0`）；
- 阻塞读取取消（`1ms`）、外部上游属主变化取消（`102–110ms`）、Relay suspend 取消（`1ms`）、`willSleep` 取消（`0–1ms`）、用户停止取消（`4ms`）；
- 全部用例独立确认 `curl` 进程实际退出且服务端收到连接断开（EOF）。

### 6. 候选隔离、包完整性与 18 张 UI 验收截图
- **候选隔离**：`--verify-candidate-isolation` 通过；`ROUTER_BUILD_MODE=release` 无法降级候选身份；`--audit` 生产命令被拒绝（exit `78`）；正式包拒绝 `--verify-candidate-isolation`（exit `78`）；候选 `.instance.lock` 冲突立即 fail-closed 退出（exit `75`）。
- **包校验与临时签名自检**：`verify_package.sh` 通过正式包与候选包的 SHA-256、ZIP 结构、Info.plist、arm64 架构、`codesign --verify --deep --strict` 校验；`sign_release.sh --self-test-ephemeral` 验证通过且未触碰生产私钥。
- **18 张 UI 验收截图**：位于 `/Volumes/MacData/01_Projects/ExitRouter/Work/Mac106/macos/out/screenshots_1106/`（`01_first_launch.png` 至 `18_dark_mode.png`），全部通过 WKWebView 断言及人工视觉核对，不含真实订阅、账号、凭据或个人公网 IP。

---

## 四、明确未在本次执行的实网与外部发布事项
以下事项需要用户明确授权后方可操作，本次未执行且未包装为已完成：
1. 生产 Ed25519 私钥正式签名（`.zip.sig` 尚未生成）；
2. 推送分支至 GitHub 及发布 `macos-v1.10.6` GitHub Release；
3. 真实生产网络、真实第三方 VPN、真实系统代理切换与真实外置盘生产应用替换；
4. 真实公网环境下跨版本从 GitHub 在线自动下载、切换重启与回滚实网演练；
5. macOS 真实钥匙串首次授权弹窗及跨重启读取实机人工点击验证。
