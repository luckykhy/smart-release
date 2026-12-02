# SmartRelease — 智能后台资源托管

自动判断"什么是我需要的软件"（保留后台），对闲置的非必要后台**自动释放资源**（内存/CPU），且**默认不杀进程**。

- 算法设计：[ALGORITHM.md](ALGORITHM.md)
- 参考实现：`SmartRelease.ps1`（Windows PowerShell 5.1，零依赖）
- 配置：`config.json`
- 运行时状态与审计日志：`state/`

---

## 快速开始

```powershell
cd D:\Portable\Projects\smart-release

# 功能自检（约 30 秒：实测修剪/挂起/恢复 + 保护规则断言）
.\SmartRelease.ps1 -SelfTest

# 干跑一轮：全机分类报告，不做任何动作（默认模式，安全）
.\SmartRelease.ps1

# 执行模式：真的释放闲置后台资源
.\SmartRelease.ps1 -Execute

# 查看运行状态（计划任务/守护进程/心跳/最近动作）
.\SmartRelease.ps1 -Status

# 恢复所有被挂起的进程
.\SmartRelease.ps1 -Undo

# 查看学习层的建议清单（候选保留/候选释放，供人工确认）
.\SmartRelease.ps1 -Review
```

## 常驻部署（重启后持续运行）

```powershell
# 安装（需管理员）：登录后 1 分钟自动启动守护进程 + 看门狗巡检
.\SmartRelease.ps1 -Install

# 卸载（需管理员）
.\SmartRelease.ps1 -Uninstall
```

安装后生效的两个计划任务：

| 任务 | 作用 | 关键设置 |
|---|---|---|
| `SmartRelease Daemon` | 登录后 1 分钟以**最高权限**启动守护进程（`-Execute -Loop`） | 失败后每 1 分钟重试（999 次）；电池供电也启动/不停止；无运行时限；每 5 分钟一轮 |
| `SmartRelease Watchdog` | 每 5 分钟巡检，守护进程不在就自动拉起 | 同样最高权限，电池供电也运行 |

三层保障确保"时刻运行"：① 登录触发器保证重启后自动起来；② 任务失败 1 分钟内自动重试；③ 看门狗 5 分钟巡检兜底（进程被强杀也能恢复）。守护进程自身每轮循环有 try/catch，单轮出错不会退出。

**为什么用计划任务而不是服务/启动文件夹**：算法需要看到用户会话的前台窗口来判断"正在交互"，服务跑在会话 0 看不到；启动文件夹的快捷方式无法提权（看不到系统服务的路径，分类会变保守）。

## 输出怎么看

每轮输出每个进程的一行：`分类  进程名  工作集  Δcpu  动作  原因`

| 分类 | 含义 | 是否动作 |
|---|---|---|
| `P` | 保护集：系统进程/安全软件/驱动/宿主调用链/路径不可读（保守） | 永不 |
| `U` | 用户需要：白名单、正在交互（前台/有窗口）、学习判定常用 | 永不 |
| `RP` | 首轮检测到闲置或"更新器特征"，等待下一周期确认（防抖） | 不动作 |
| `R` | 确认闲置且工作集够大 → 按内存压力选择 trim/suspend | **释放** |
| `B` | 用户黑名单（`kill.processes[]`）→ 立即挂起；`allowTerminate=true` 才结束进程 | 立即 |
| `K` | 后台活动中 / 不值得处理（保留） | 不动作 |

> "更新器/遥测量特征"（`patterns.releaseFirst[]`）命中的进程走 `RP → R`（需确认、且要求工作集 ≥50MB），但**微软签名的官方更新组件豁免**（保证 Edge/Office 能正常更新）。

## 配置（config.json）

| 键 | 说明 |
|---|---|
| `keep.processes[]` | **你明确需要保留后台的进程名**（不带 .exe）。已按你的选择预置 OneDrive、华为 PC Manager 套件、msedge |
| `comm.processes[]` | 通信/同步类：只修剪不挂起（避免心跳超时掉线） |
| `kill.processes[]` | 明确要处理的进程；默认也只挂起 |
| `protected.processes[]` | 在系统内置保护名单外追加 |
| `patterns.releaseFirst[]` | 更新器/遥测量名字特征，优先处理（微软签名组件豁免） |
| `thresholds.*` | idleMinutes(15)、minWsMB(50)、sampleSeconds(5)、intervalSeconds(300)、cooldownMinutes(10)、maxActionsPerCycle(5)、allowTerminate(false)、内存压力档位(35%/15%) |

改完保存即生效，下一轮生效（守护进程无需重启，正在运行的代码除外）。

## 释放动作（按侵入性升序，全部可逆）

1. **trim** `EmptyWorkingSet` — 工作集交还系统，进程无感知，日志记录实际释放量（savedMB）
2. **suspend** `NtSuspendProcess` — CPU 归零、状态保留，`-Undo` 恢复
3. **close** — 仅 `allowTerminate=true` 时启用（优雅关闭→结束），**默认关闭**

## 学习层（半自动）

- 你手动启动的软件（父进程=explorer 且你在操作电脑）记入 `history.jsonl`
- 近 7 天启动 ≥3 次、或被挂起后你主动恢复 → 晋升"候选保留"
- 你手动结束的进程 → "候选释放"
- 所有候选只进建议清单（`-Review` 查看），**不自动改写配置**

## 安全设计

- Tier P 在任何参数下都不可被动作（含 `-Execute`）
- 默认干跑；`allowTerminate=false` 时不存在结束进程的代码路径
- 双周期确认 + 冷却期 + 单轮限流 + 用户在场检测
- 全部动作写 `state/logs/actions.jsonl`（时间/PID/进程/动作/原因/指标快照/实际释放量）
- `-Undo` 一键恢复挂起
- 微软签名的更新组件、系统目录内组件、路径不可读进程均有豁免/保守保护

## 实测验证记录（2026-11-21，本机）

| 项目 | 结果 |
|---|---|
| 自检：trim | 测试进程 214.3MB → 3.3MB ✅ |
| 自检：suspend/resume | 挂起后 CPU 增量 0.00s/3s，恢复后正常 ✅ |
| 自检：保护规则断言 | 256 个进程，Defender/explorer/dwm/svchost/lsass 等 0 违规 ✅ |
| 自检：干跑安全 | 动作日志增量 0 ✅ |
| 分类准确性 | OneDrive/msedge/PC Manager→U；前台进程→U；MsMpEng→P；MicrosoftEdgeUpdate→K（微软签名豁免）✅ |
| 闲置检测管线 | 基线 K → RP(37个待确认) → R(37个确认) ✅ |
| 执行模式实战 | AppGallery 182MB→0.8MB、MessageCenterUI 68MB→6.3MB、WidgetBoard 105MB→10.3MB ✅ |
| 对照组实验 | 非系统路径测试进程 219.9MB → 3.1MB（释放 98.6%），进程正常运行 ✅ |
| 安全审计 | 37 次动作中，Defender/资源管理器/OneDrive/Edge 等 0 次被误动作 ✅ |
| 常驻部署 | 两计划任务注册成功（登录触发+1分钟延迟、最高权限、失败每分钟重试、电池可用）；手动启动后心跳正常；看门狗在守护进程被杀后 21:40:56 自动重启；守护进程第 2 轮闭环：RP→R→trim（MBAMessageCenter 释放 89.5MB、ZCode 102.2MB）✅ |

**已知特性**：从 `C:\Windows` 运行的进程（包括系统自带的 powershell/cmd）会被保守保护为"Windows 系统组件"——这是有意的安全取舍，代价是这类进程不会被自动释放。

## 局限

- 非提权时看不到其他用户进程；以管理员运行（`-Install` 部署即是）可改善
- 无法知道编辑器里有没有未保存内容——这是"默认不杀、只释放"的核心原因
- 资源粒度是进程级（浏览器多标签无法细分）
