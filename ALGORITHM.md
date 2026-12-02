# SmartRelease 算法设计：智能后台资源托管

> 目标：**自动判断什么是我需要的软件（不杀后台），否则在不使用时自动释放资源。**
>
> 版本：v1.0 ｜ 日期：2026-11-21 ｜ 参考实现：`SmartRelease.ps1` ｜ 配置：`config.json`

---

## 1. 设计原则

| 原则 | 含义 |
|---|---|
| **释放 ≠ 杀死** | 对"不需要"的软件默认只回收它占用的内存和 CPU（修剪工作集、降优先级、挂起），**进程状态完整保留，随时恢复**。结束进程是可选动作，默认关闭 |
| **误杀代价 > 不杀代价** | 宁可少释放，不可错杀。拿不准的一律归入"人工复核" |
| **保护集绝对优先** | 系统进程、安全软件、驱动、用户白名单、正在交互中的应用，永不动作 |
| **可解释、可审计、可撤销** | 每个动作都有原因、指标快照和恢复手段 |
| **半自动学习** | 算法提出建议，用户的真实使用行为（启动/恢复/手动关闭）持续修正名单，不偷偷改配置 |

## 2. 总体架构

```
                 ┌────────────────────────────────────────────┐
                 │                 信号采集层                  │
                 │  身份信号  交互信号  活动信号  历史信号        │
                 └───────────────┬────────────────────────────┘
                                 ▼
                 ┌────────────────────────────────────────────┐
                 │     判定层（每个进程 → 一个分类 + 一个动作）    │
                 │   P 保护  U 用户需要  R 可释放  B 黑名单  ? 复核 │
                 └───────────────┬────────────────────────────┘
                                 ▼
                 ┌────────────────────────────────────────────┐
                 │     执行层（按侵入性升序，全部可逆）           │
                 │   trim → deprioritize → suspend → close       │
                 └───────────────┬────────────────────────────┘
                                 ▼
                 ┌────────────────────────────────────────────┐
                 │     学习层（history.jsonl → 名单演进）        │
                 └────────────────────────────────────────────┘
```

采样周期：默认每 300 秒一轮（守护模式）；每轮内相隔 `sampleSeconds`（默认 5 秒）采两份快照，用于计算增量信号。

## 3. 信号采集

对每个进程采集四类信号：

### 3.1 身份信号
- 进程名、PID、可执行路径、命令行、父进程 PID、启动时间
- 是否位于 `C:\Windows\*`（系统组件）
- 是否位于 `DriverStore`（驱动栈）

### 3.2 交互信号（判断"用户正在用"）
- 是否为**前台进程**（`GetForegroundWindow` → PID）
- 是否**有可见顶层窗口**（`EnumWindows` + `IsWindowVisible` → PID 集合）
- 全局用户闲置时长（`GetLastInputInfo`，用于抑制"用户不在电脑前"时的误判）

### 3.3 活动信号（判断"正在干活"）
- 两份快照间的 **CPU 时间增量 Δcpu**（秒）
- **句柄数增量 Δhandles**、线程数
- **工作集 WS** 及其变化
- **TCP 连接数及其变化**（`Get-NetTCPConnection` 按 OwningProcess 聚合；仅“存在连接”不算活动——否则带常驻连接的进程永远无法释放，**连接数变化**才算活动）

> 说明：Windows 性能计数器按进程"名"索引，同名多进程会混淆（如多个 msedge），故实现用 `Get-Process` 的 `TotalProcessorTime/HandleCount` 差值近似 I/O 活动，避免索引歧义；这是有意的工程折中。

### 3.4 历史信号（学习层输入）
- 近 7 天被用户**手动启动**的次数（父进程 = explorer 且用户当时活跃）
- 每次的活跃时段直方图
- 曾被本工具挂起后 **5 分钟内被用户手动恢复/重启** 的记录（强"需要"信号）
- 曾被用户**手动结束**的记录（"不需要"信号）

## 4. 判定算法

### 4.1 需要度打分 `needScore ∈ [0, 220]`

```
needScore = 100·whitelisted        # 用户在 config.json 的 keep[] 中
          +  80·interactive        # 当前是前台进程或有可见窗口
          +  60·learnedKeep        # 学习层判定：近7天手动启动 ≥ 3 次，或被挂起后用户主动恢复
          +  40·commActive         # 通信/同步类（IM/邮件/云盘，可配置）且当前有 TCP 连接
          +  20·active01           # 当前活动强度归一化（Δcpu、Δhandles、TCP 加权）
```

### 4.2 闲置度

对每个 PID 在状态文件中维护 `lastActiveAt`：任一周期内出现"有窗口 / 前台 / Δcpu>ε / Δhandles>0 / Δtcp≠0"即刷新。则

```
idleSeconds = now − lastActiveAt(pid)
```

**基线规则**：进程首次被观测到时（或 PID 被其他进程复用）即建立基线 `lastActiveAt = now`，视为"自此刻起闲置"——否则从未活动过的进程永远算不出闲置时间，永远进不了释放集。

### 4.3 分类规则（按优先级顺序判定）

```
1. protected(name, path)                    → P  保护，永不动作
     命中：PID≤4；关键系统进程名表；路径在 C:\Windows\*；DriverStore；
           安全软件目录（Windows Defender 等）；用户 protected[] 扩展
     特例：位于 C:\Windows 但名字匹配"更新器/遥测"模式 → 仍保护，
           但在报告中标记"系统目录内第三方组件，建议人工复核"

2. whitelisted                              → U  用户需要，永不动作
3. interactive（前台进程或有可见窗口）       → U  正在交互，永不动作
4. kill[]                                   → B  用户黑名单：立即挂起（不等确认；
                                                 allowTerminate=true 才结束进程）
5. learnedKeep                              → U  学习判定为用户需要
6. 更新器/遥测量特征命中                     → 三类豁免后走 RP→R（动作 suspend）：
     微软签名的官方更新组件（Edge/Office 更新器等） → K 保留，保证正常更新
     WS < θ_mem                                    → K 不值得处理
     其余                                           → RP 确认 → R
7. idleSeconds ≥ θ_idle 且 WS ≥ θ_mem       → R  可释放（Loop 模式先 RP 双周期确认）
8. 其余                                     → K  默认保留（有活动的后台程序）
```

**为什么 whitelist/interactive 排在 idle 之前**：OneDrive 这类同步软件可能连续几小时"闲置"，但它显然是用户需要的软件——"需要"的判定优先于"闲置"的判定。

**为什么交互排在黑名单之前**：用户正在看的窗口，即使名字撞上了黑名单/特征模式也不动作——当前意图优先于历史配置。

### 4.4 动作选择（内存压力联动）

全局内存压力 = 空闲物理内存百分比：

| 压力 | 空闲率 | R 级动作 | B 级动作 |
|---|---|---|---|
| low | > 35% | WS > 200MB 才 trim，否则不动作 | suspend |
| medium | 15% ~ 35% | trim；WS > 500MB 追加 suspend | suspend |
| high | < 15% | suspend（通信类只 trim，避免超时断连） | suspend；allowTerminate=true 时 graceful close → terminate |

`commActive` 的进程只 trim 不 suspend——挂起 IM/云盘会导致心跳超时、账号异常下线。

## 5. 执行层：分级释放动作

| 级别 | 动作 | 实现 | 可逆性 |
|---|---|---|---|
| 1 | **trim 修剪** | `EmptyWorkingSet(pid)`：把工作集立即交还系统，页面保留在页文件/内存压缩存储，再次触碰时自动换入 | 完全无感知，随时恢复 |
| 2 | **deprioritize 降级** | 进程优先级 Below Normal、内存/IO 优先级低、电源 throttling | 完全可逆 |
| 3 | **suspend 挂起** | `NtSuspendProcess(pid)`：所有线程冻结，CPU 占用归零，内存驻留不变 | `NtResumeProcess` 恢复 |
| 4 | **close 优雅关闭** | `WM_CLOSE` → 等待 → `TerminateProcess` | 不可逆，**默认关闭** |

> 挂起的风险控制：只对 Tier R 且非通信类执行；单轮最多动作 `maxActionsPerCycle` 个；每个进程动作后进入 `cooldownMinutes` 冷却期。

## 6. 稳定性机制（防抖）

1. **双周期确认**：进程必须连续两个周期都被判为 R 才执行动作（第一周期记入 pending）
2. **冷却期**：同一进程动作后 10 分钟内不重复处理
3. **限流**：单轮最多 5 个动作，防止系统颠簸
4. **重启检测**：若被挂起/结束的进程在 60 秒内被重新拉起 → 记录负反馈，加入 U 候选并提示用户
5. **用户在场检测**：`GetLastInputInfo` 显示用户正在操作时，暂停所有 suspend 及以上动作（只做 trim）

## 7. 学习闭环

```
history.jsonl 事件流：
  userLaunch   {pid,name,at,sessionActive}      父进程=explorer 且用户活跃
  userRestore  {pid,name,at}                    挂起后 5 分钟内用户恢复/重启
  userClose    {pid,name,at}                    用户手动结束

每周聚合：
  userLaunch 近7天 ≥ 3 次                        → 晋升 keep 候选
  userRestore 出现过 ≥ 1 次                       → 立即晋升 keep 候选（强信号）
  userClose 出现过                                → 进入 release 候选

所有"候选"进入建议清单由用户确认（--Review 查看），不自动写入 config.json
```

## 8. 安全边界

1. Tier P 进程**在任何参数下都不可被动作**（包括 `-Execute`）
2. 默认**干跑**：不加 `-Execute` 只输出报告，不产生任何副作用
3. `allowTerminate=false`（默认）时不存在任何结束进程的代码路径
4. 所有动作写入 `state/logs/*.jsonl`：时间、PID、进程、动作、原因、指标快照
5. `-Undo` 一键恢复所有被本工具挂起的进程
6. 位于 `C:\Windows` 的第三方组件只标记不动作（人工复核区）

## 9. 参数表（config.json）

| 参数 | 默认 | 含义 |
|---|---|---|
| `keep.processes[]` | OneDrive、PC Manager 套件、msedge | 用户明确需要保留后台的进程名 |
| `kill.processes[]` | 空 | 用户明确要处理的进程名 |
| `protected.processes[]` | 空 | 在系统内置保护名单外追加 |
| `patterns.releaseFirst[]` | `*Updater*`、`*Update*`、`*CrashReporter*`、`*Telemetry*`… | 更新器/遥测量特征，优先处理 |
| `thresholds.idleMinutes` | 15 | 闲置多久才允许释放 |
| `thresholds.minWsMB` | 50 | 工作集小于此值不值得动手 |
| `thresholds.sampleSeconds` | 5 | 增量采样间隔 |
| `thresholds.intervalSeconds` | 300 | 守护模式轮间隔 |
| `thresholds.cooldownMinutes` | 10 | 单进程动作冷却 |
| `thresholds.maxActionsPerCycle` | 5 | 单轮动作上限 |
| `thresholds.allowTerminate` | false | 是否允许结束进程（默认否） |
| `thresholds.memFreeHighPct / memFreeLowPct` | 35 / 15 | 内存压力档位 |

## 10. 参考实现映射

| 设计组件 | `SmartRelease.ps1` |
|---|---|
| 信号采集 | `Get-Snapshot`（P/Invoke + Get-Process + Win32_Process + Get-NetTCPConnection） |
| 判定 | `Get-Classification`（needScore / idleSeconds / 分级规则） |
| 执行 | `Invoke-Release`（trim/suspend/close + 压力联动 + 防抖） |
| 学习 | `Save-History` / `Get-LearnedKeep`（history.jsonl 聚合） |
| 撤销 | `-Undo`（state/suspended.json） |
| 自检 | `-SelfTest`（修剪/挂起/恢复/保护断言） |

## 11. 常驻部署

重启后持续运行靠两个计划任务（`SmartRelease.ps1 -Install` 一键安装）：

| 任务 | 触发 | 权限 | 容错 |
|---|---|---|---|
| `SmartRelease Daemon` | 登录后 1 分钟 | 最高权限（InteractiveToken） | 失败每 1 分钟重试 999 次；电池供电也运行；无运行时限 |
| `SmartRelease Watchdog` | 每 5 分钟 | 最高权限 | 进程枚举确认守护进程存活，掉了就重新拉起 |

三层保障：登录触发器（重启后自动起来）→ 任务失败自动重试 → 看门狗巡检。守护进程自身每轮循环有 try/catch，单轮采样/分类出错只记日志不退出。

必须用计划任务而非服务/启动文件夹的原因：算法依赖用户会话的前台窗口判断"正在交互"，服务在会话 0 看不到；启动文件夹无法提权，看不到系统账户服务的路径，分类会退化为保守保护。

## 12. 已知局限与演进方向

1. **会话隔离**：非提权时看不到其他用户的进程；计划任务以最高权限运行可缓解
2. **按进程而非按窗口**：浏览器多标签的资源归属粒度是进程级；演进方向：结合 `GetWindowThreadProcessId` + 窗口标题判断"标签页是否在前台"
3. **游戏/全屏检测**：目前以"有可见窗口"近似；可加 `SHQueryUserNotificationState` / 全屏窗口检测
4. **未保存工作**：无法知道编辑器里有没有未保存内容——这是"默认不杀、只释放"的核心原因
5. **I/O 信号近似**：用句柄增量近似磁盘/网络 I/O；可换 ETW 实时跟踪（成本高）
