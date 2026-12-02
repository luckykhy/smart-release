<#
.SYNOPSIS
    SmartRelease — 智能后台资源托管：自动区分"用户需要的软件"与"闲置后台"，对后者自动释放资源。

.DESCRIPTION
    算法设计见 ALGORITHM.md。核心规则：
      P 保护集（系统/安全/驱动/白名单/正在交互）→ 永不动作
      U 用户需要（白名单/学习判定）→ 永不动作
      R 可释放（闲置超阈值且工作集够大）→ 修剪/挂起（可逆）
      B 黑名单 → 默认挂起；仅当 allowTerminate=true 才结束进程
    默认干跑：只输出报告，不产生任何副作用。

.PARAMETER Execute
    实际执行释放动作。不加此开关时所有动作仅记录到日志（executed=false）。

.PARAMETER Loop
    守护模式：按 IntervalSeconds 循环运行。Loop 模式下启用"双周期确认"防抖。

.PARAMETER MaxCycles
    仅守护模式：运行指定轮数后退出（0=无限，测试用）。

.PARAMETER SampleSeconds
    单轮内两次采样的间隔（秒），用于计算 CPU/句柄增量。0=用配置值。

.PARAMETER IntervalSeconds
    守护模式两轮之间的间隔（秒）。0=用配置值。

.PARAMETER IdleMinutes
    覆盖配置中的闲置阈值（分钟）。-1=用配置值。

.PARAMETER MinWsMB
    覆盖配置中的最小工作集阈值（MB）。-1=用配置值。

.PARAMETER ConfigPath
    配置文件路径，默认脚本同目录 config.json。

.PARAMETER StateDir
    状态与日志目录，默认脚本同目录 state。

.PARAMETER Undo
    恢复所有被本工具挂起的进程。

.PARAMETER SelfTest
    功能自检：修剪/挂起/恢复实测 + 保护规则断言（会在本机启动/结束两个临时测试进程）。

.PARAMETER Review
    查看学习层产生的"建议清单"（候选保留/候选释放），供人工确认。

.PARAMETER Install
    安装常驻计划任务（需管理员）：登录后自动以最高权限启动守护进程，并注册看门狗。

.PARAMETER Uninstall
    卸载计划任务并停止守护进程（需管理员）。

.PARAMETER Status
    查看运行状态：计划任务、守护进程、心跳、最近动作、挂起列表。

.PARAMETER EnsureRunning
    看门狗用：若守护进程不在运行则启动它（无需人工干预）。

.EXAMPLE
    .\SmartRelease.ps1
    干跑一轮，输出全机分类报告，不做任何动作。

.EXAMPLE
    .\SmartRelease.ps1 -Execute -Loop
    守护模式实际执行：每 5 分钟一轮，自动释放闲置后台资源。

.EXAMPLE
    .\SmartRelease.ps1 -SelfTest
    运行功能自检。

.EXAMPLE
    .\SmartRelease.ps1 -Install
    安装常驻任务（管理员权限），之后每次开机自动运行。

#>
#requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$Execute,
    [switch]$Loop,
    [int]$MaxCycles = 0,
    [int]$SampleSeconds = 0,
    [int]$IntervalSeconds = 0,
    [double]$IdleMinutes = -1,
    [double]$MinWsMB = -1,
    [string]$ConfigPath = '',
    [string]$StateDir = '',
    [switch]$Undo,
    [switch]$SelfTest,
    [switch]$Review,
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Status,
    [switch]$EnsureRunning
)

# ---- 解析脚本目录（$PSScriptRoot 在个别调用方式下为空，用 MyInvocation 兜底）----
$scriptRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($scriptRoot)) {
    $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath = Join-Path $scriptRoot 'config.json' }
if ([string]::IsNullOrWhiteSpace($StateDir))    { $StateDir = Join-Path $scriptRoot 'state' }

# ---------------------------------------------------------------- 原生 API
$nativeCode = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class WinNative {
    [StructLayout(LayoutKind.Sequential)]
    public struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }

    [DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);
    [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);
    [DllImport("psapi.dll", SetLastError = true)] public static extern bool EmptyWorkingSet(IntPtr h);

    public const uint PROCESS_SUSPEND_RESUME = 0x0800;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint PROCESS_SET_QUOTA = 0x0100;
    public const uint PROCESS_ALL_ACCESS = 0x001F0FFF;

    public static int Suspend(uint pid) {
        IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (h == IntPtr.Zero) return -1;
        int r = NtSuspendProcess(h);
        CloseHandle(h);
        return r;
    }
    public static int Resume(uint pid) {
        IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (h == IntPtr.Zero) return -1;
        int r = NtResumeProcess(h);
        CloseHandle(h);
        return r;
    }
    public static bool Trim(uint pid) {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, false, pid);
        if (h == IntPtr.Zero) h = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
        if (h == IntPtr.Zero) return false;
        bool r = EmptyWorkingSet(h);
        CloseHandle(h);
        return r;
    }
    public static HashSet<uint> VisibleWindowPids() {
        HashSet<uint> set = new HashSet<uint>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
            if (IsWindowVisible(hWnd)) {
                uint pid;
                GetWindowThreadProcessId(hWnd, out pid);
                if (pid > 0) set.Add(pid);
            }
            return true;
        }, IntPtr.Zero);
        return set;
    }
    public static uint ForegroundPid() {
        IntPtr fg = GetForegroundWindow();
        if (fg == IntPtr.Zero) return 0;
        uint pid;
        GetWindowThreadProcessId(fg, out pid);
        return pid;
    }
    public static double IdleSeconds() {
        LASTINPUTINFO lii = new LASTINPUTINFO();
        lii.cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO));
        if (!GetLastInputInfo(ref lii)) return -1;
        return (Environment.TickCount - (int)lii.dwTime) / 1000.0;
    }
}
'@
try {
    Add-Type -TypeDefinition $nativeCode -ReferencedAssemblies System.Core
} catch {
    Write-Host "[FATAL] 本机代码编译失败: $_" -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------- 关键系统进程（保护集内置名单）
# 注意：Get-Process 的进程名不带 .exe，此处一律使用不带后缀的形式
$script:criticalNames = @(
    'system', 'registry', 'memory compression', 'idle',
    'smss', 'csrss', 'wininit', 'services', 'lsass', 'winlogon',
    'explorer', 'dwm', 'svchost', 'taskhostw', 'runtimebroker',
    'sihost', 'ctfmon', 'audiodg', 'fontdrvhost', 'conhost',
    'msmpeng', 'msmpengcp', 'nissrv', 'sgrmbroker', 'securityhealthsystray', 'secure system',
    'applicationframehost', 'startmenuexperiencehost', 'shellexperiencehost', 'textinputhost'
)

# ---------------------------------------------------------------- 工具函数
function Write-Jsonl {
    param([string]$Path, [object]$Obj)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    ($Obj | ConvertTo-Json -Compress -Depth 4) | Add-Content -Path $Path -Encoding UTF8
}

function Get-Config {
    param([string]$Path)
    if (-not (Test-Path $Path)) { throw "配置文件不存在: $Path" }
    Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Get-MemPressure {
    param($Thresholds)
    $os = Get-CimInstance Win32_OperatingSystem
    $free = $os.FreePhysicalMemory / $os.TotalVisibleMemorySize
    if ($free -lt ($Thresholds.memFreeLowPct / 100.0)) { 'high' }
    elseif ($free -lt ($Thresholds.memFreeHighPct / 100.0)) { 'medium' }
    else { 'low' }
}

# ---------------------------------------------------------------- 信号采集
function Get-Snapshot {
    $fgPid = [WinNative]::ForegroundPid()
    $visPids = [WinNative]::VisibleWindowPids()

    $cimMap = @{}
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
            $cimMap[[int]$_.ProcessId] = $_
        }
    } catch {}

    $tcpMap = @{}
    try {
        Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Group-Object OwningProcess |
            ForEach-Object { $tcpMap[[int]$_.Name] = $_.Count }
    } catch {}

    # 服务名/可执行文件名 → 路径（非提权时 Win32_Process.ExecutablePath 对系统账户进程为空，用服务注册表兜底）
    $svcMap = @{}
    try {
        Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -and $_.PathName) {
                $svcPath = $_.PathName.Trim('"')
                $svcMap[$_.Name] = $svcPath
                $leaf = Split-Path $svcPath -Leaf
                if ($leaf -match '^[^\\\s]+\.exe$') {
                    $base = $leaf -replace '\.exe$', ''
                    if (-not $svcMap.ContainsKey($base)) { $svcMap[$base] = $svcPath }
                }
            }
        }
    } catch {}

    Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $p = $_
        $path = $null; $parent = 0; $cmd = $null
        if ($cimMap.ContainsKey([int]$p.Id)) {
            $meta = $cimMap[[int]$p.Id]
            $path = $meta.ExecutablePath
            $parent = [int]$meta.ParentProcessId
            $cmd = $meta.CommandLine
        }
        if (-not $path -and $svcMap.ContainsKey($p.ProcessName)) { $path = $svcMap[$p.ProcessName] }
        $cpu = 0.0; $handles = 0; $threads = 0; $ws = [int64]0
        try { $cpu = $p.TotalProcessorTime.TotalSeconds } catch {}
        try { $handles = $p.HandleCount } catch {}
        try { $threads = $p.Threads.Count } catch {}
        try { $ws = $p.WorkingSet64 } catch {}
        $tcp = 0
        if ($tcpMap.ContainsKey([int]$p.Id)) { $tcp = $tcpMap[[int]$p.Id] }

        [pscustomobject]@{
            Id           = $p.Id
            Name         = $p.ProcessName
            Path         = $path
            Cmd          = $cmd
            ParentPid    = $parent
            WS           = $ws
            CPU          = $cpu
            Handles      = $handles
            Threads      = $threads
            IsForeground = ([uint32]$p.Id -eq $fgPid)
            HasWindow    = $visPids.Contains([uint32]$p.Id)
            Tcp          = $tcp
        }
    }
}

# ---------------------------------------------------------------- 保护判定
function Test-IsMicrosoftSigned {
    param($Path)
    # 微软签名的官方组件（如 Edge/Office 更新器）不按"更新器特征"处理，保证能正常更新
    if (-not $Path) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $false }
        $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
        return ($sig.Status -eq 'Valid' -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject -like '*Microsoft*')
    } catch {
        return $false
    }
}

function Test-Protected {
    param($S, $Ctx)
    if ($S.Id -le 4) { return '系统内核进程' }
    if ($S.Id -eq $Ctx.SelfPid -or $S.Id -eq $Ctx.ParentPid) { return '本工具自身' }
    if ($Ctx.Ancestors -contains $S.Id) { return '工具调用链（宿主进程）' }
    if ($Ctx.Protected -contains $S.Name) { return '用户保护名单' }
    if ($script:criticalNames -contains $S.Name.ToLower()) { return '关键系统进程' }
    if ($S.Path) {
        if ($S.Path -like '*\DriverStore\*') { return '驱动组件' }
        if (($S.Path -like '*\Windows Defender\*') -or ($S.Path -like '*\Microsoft Security Client\*')) { return '安全软件组件' }
        if (($S.Path -like 'C:\Windows\*') -or ($S.Path -like "$env:SystemRoot\*")) {
            foreach ($pat in $Ctx.Patterns) {
                if ($S.Name -like $pat) { return '系统目录内第三方组件（建议人工复核，不自动处理）' }
            }
            return 'Windows 系统组件'
        }
    }
    else {
        # 路径不可读（非提权时系统账户进程常见）：保守保护
        return '路径不可读（保守保护）'
    }
    return $null
}

# ---------------------------------------------------------------- 分类判定
function Get-Classification {
    param($S, $Prev, $IdleSeconds, $Ctx)

    $whitelisted = $Ctx.Keep    -contains $S.Name
    $blacklisted = $Ctx.Kill    -contains $S.Name
    $learned     = $Ctx.Learned -contains $S.Name
    $interactive = $S.IsForeground -or $S.HasWindow
    $commActive  = ($Ctx.Comm -contains $S.Name) -and ($S.Tcp -gt 0)
    $patternHit  = $false
    foreach ($pat in $Ctx.Patterns) { if ($S.Name -like $pat) { $patternHit = $true; break } }

    # ---- 增量信号 ----
    $dCpu = 0.0; $dHandles = 0
    if ($Prev) {
        $dCpu = [math]::Max(0.0, $S.CPU - $Prev.CPU)
        $dHandles = [math]::Max(0, $S.Handles - $Prev.Handles)
    }
    $netPart = 0.0; if ($S.Tcp -gt 0) { $netPart = 0.3 }
    $active01 = [math]::Min(1.0, ($dCpu / [math]::Max(1.0, [double]$Ctx.SampleSeconds)) * 2.0 + ($dHandles / 20.0) + $netPart)

    # ---- needScore（与 ALGORITHM.md 公式一致）----
    $need = 100.0 * [int]$whitelisted + 80.0 * [int]$interactive + 60.0 * [int]$learned `
          + 40.0 * [int]$commActive + 20.0 * $active01

    $tier = 'K'; $action = 'none'; $reason = '后台活动中（保留）'

    # ---- 分级规则：顺序即优先级 ----
    $prot = Test-Protected -S $S -Ctx $Ctx
    if ($prot) {
        return [pscustomobject]@{ Tier='P'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason=$prot; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }
    if ($whitelisted) {
        return [pscustomobject]@{ Tier='U'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason='用户白名单（明确需要）'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }
    if ($interactive) {
        $why = '正在交互'
        if ($S.IsForeground) { $why = '前台进程' } elseif ($S.HasWindow) { $why = '有可见窗口' }
        return [pscustomobject]@{ Tier='U'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason=$why; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }
    if ($blacklisted) {
        $act = 'suspend'
        if ($Ctx.AllowTerminate) { $act = 'close' }
        return [pscustomobject]@{ Tier='B'; Action=$act; Need=$need; Idle=$IdleSeconds; Reason='用户黑名单'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }
    if ($learned) {
        return [pscustomobject]@{ Tier='U'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason='学习判定：近7天常用软件'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }
    if ($patternHit) {
        # 更新器/遥测量特征：三类豁免——微软签名组件、内存占用太小、以及必须双周期确认
        if (Test-IsMicrosoftSigned $S.Path) {
            return [pscustomobject]@{ Tier='K'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason='微软官方更新组件（保留，保证正常更新）'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
        }
        if (($S.WS / 1MB) -lt $Ctx.MinWsMB) {
            return [pscustomobject]@{ Tier='K'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason='更新器/遥测量特征但工作集小，不处理'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
        }
        if ($Ctx.LoopMode -and -not ($Ctx.Pending.ContainsKey($S.Id) -and $Ctx.Pending[$S.Id] -eq $S.Name)) {
            return [pscustomobject]@{ Tier='RP'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason='更新器/遥测量特征，等待下一周期确认'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
        }
        return [pscustomobject]@{ Tier='R'; Action='suspend'; Need=$need; Idle=$IdleSeconds; Reason='更新器/遥测量特征（releaseFirst）'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }

    # ---- 闲置释放判定 ----
    $wsMB = $S.WS / 1MB
    if (($IdleSeconds -ge $Ctx.IdleSecondsThreshold) -and ($wsMB -ge $Ctx.MinWsMB)) {
        # Loop 模式要求双周期确认
        if ($Ctx.LoopMode -and -not ($Ctx.Pending.ContainsKey($S.Id) -and $Ctx.Pending[$S.Id] -eq $S.Name)) {
            return [pscustomobject]@{ Tier='RP'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason=('闲置 {0:N0}s 已超阈值，等待下一周期确认' -f $IdleSeconds); DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
        }
        # ---- 按内存压力选择动作 ----
        $act = 'none'
        if ($commActive) {
            $act = 'trim'   # 通信类只修剪，避免挂起导致心跳超时
        }
        elseif ($Ctx.Pressure -eq 'high') {
            $act = 'suspend'
        }
        elseif ($Ctx.Pressure -eq 'medium') {
            $act = $(if ($wsMB -gt 500) { 'suspend' } else { 'trim' })
        }
        else {
            $act = $(if ($wsMB -gt 200) { 'trim' } else { 'none' })
        }
        $reason = '闲置 {0:N0} 秒 / 工作集 {1:N0} MB / 压力 {2}' -f $IdleSeconds, $wsMB, $Ctx.Pressure
        return [pscustomobject]@{ Tier='R'; Action=$act; Need=$need; Idle=$IdleSeconds; Reason=$reason; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
    }

    return [pscustomobject]@{ Tier='K'; Action='none'; Need=$need; Idle=$IdleSeconds; Reason='后台活动中（保留）'; DeltaCpu=$dCpu; DeltaHandles=$dHandles; PatternHit=$patternHit }
}

# ---------------------------------------------------------------- 执行动作
function Invoke-Release {
    param($S, $Row, $Ctx)

    if ($Row.Action -eq 'none') { return $null }

    $log = [pscustomobject]@{
        at       = (Get-Date).ToString('o')
        pid      = $S.Id
        name     = $S.Name
        path     = $S.Path
        wsMB     = [math]::Round($S.WS / 1MB, 1)
        tier     = $Row.Tier
        action   = $Row.Action
        reason   = $Row.Reason
        executed = $false
        result   = 'dry-run'
        savedMB  = 0
    }

    if ($Ctx.Execute) {
        switch ($Row.Action) {
            'trim' {
                $wsBefore = $S.WS
                $ok = [WinNative]::Trim($S.Id)
                $log.executed = $ok
                $log.result = $(if ($ok) { 'ok' } else { 'fail' })
                if ($ok) {
                    # 实测释放量：修剪后回读工作集
                    Start-Sleep -Milliseconds 300
                    $wsAfter = $null
                    try { $wsAfter = (Get-Process -Id $S.Id -ErrorAction SilentlyContinue).WorkingSet64 } catch {}
                    if ($null -ne $wsAfter) {
                        $log.savedMB = [math]::Round([math]::Max(0, $wsBefore - $wsAfter) / 1MB, 1)
                    }
                }
            }
            'suspend' {
                $r = [WinNative]::Suspend($S.Id)
                $ok = ($r -eq 0)
                $log.executed = $ok
                $log.result = $(if ($ok) { 'ok' } else { "ntstatus=$r" })
                if ($ok) {
                    $suspFile = Join-Path $Ctx.StateDir 'suspended.json'
                    $susp = @(Read-PidEntries $suspFile)
                    $susp += [pscustomobject]@{ pid = $S.Id; name = $S.Name; at = (Get-Date).ToString('o') }
                    (ConvertTo-Json -InputObject @($susp) -Depth 3) | Set-Content -Path $suspFile -Encoding UTF8
                }
            }
            'close' {
                try {
                    Stop-Process -Id $S.Id -ErrorAction Stop
                    $log.executed = $true
                    $log.result = 'terminated'
                } catch {
                    $log.executed = $false
                    $log.result = "fail: $($_.Exception.Message)"
                }
            }
        }
    }

    Write-Jsonl (Join-Path $Ctx.StateDir 'logs\actions.jsonl') $log
    return $log
}

# ---------------------------------------------------------------- 撤销
function Read-PidEntries {
    # 读取 { pid, name } 列表。ConvertFrom-Json 对单元素数组/嵌套数组的返回形状不稳定，
    # 这里统一递归展平成标量条目，避免 [uint32]$item.pid 收到 Object[] 导致整批失败。
    param([string]$Path)
    $result = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path $Path)) { return ,$result }
    try {
        $parsed = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $queue = New-Object System.Collections.Generic.Queue[object]
        $queue.Enqueue($parsed)
        while ($queue.Count -gt 0) {
            $cur = $queue.Dequeue()
            if ($null -eq $cur) { continue }
            if ($cur -is [System.Array]) { foreach ($e in $cur) { $queue.Enqueue($e) }; continue }
            $pidProp = $cur.PSObject.Properties['pid']
            if ($pidProp -and $null -ne $pidProp.Value) {
                $nameVal = ''
                if ($cur.PSObject.Properties['name']) { $nameVal = [string]$cur.name }
                $result.Add([pscustomobject]@{ pid = [int]$pidProp.Value; name = $nameVal })
            }
        }
    }
    catch { return ,$result }
    return ,$result
}

function Undo-Suspensions {
    param($StateDir)
    $suspFile = Join-Path $StateDir 'suspended.json'
    if (-not (Test-Path $suspFile)) { Write-Host '没有被本工具挂起的进程。'; return }
    $list = @(Read-PidEntries $suspFile)
    $n = 0
    $failed = New-Object System.Collections.Generic.List[object]
    foreach ($item in $list) {
        $r = [WinNative]::Resume([uint32]$item.pid)
        if ($r -eq 0) {
            $n++
            Write-Host ("  已恢复: {0} (PID {1})" -f $item.name, $item.pid) -ForegroundColor Green
            Write-Jsonl (Join-Path $StateDir 'logs\actions.jsonl') ([pscustomobject]@{
                at = (Get-Date).ToString('o'); pid = $item.pid; name = $item.name
                action = 'resume'; reason = '用户执行 -Undo'; executed = $true; result = 'ok'
            })
        }
        else {
            $failed.Add($item) | Out-Null
            Write-Host ("  恢复失败（进程可能已退出或无权限）: {0} (PID {1}) ntstatus={2}" -f $item.name, $item.pid, $r) -ForegroundColor Yellow
        }
    }
    # 只有全部处理完才清空记录；恢复失败的保留下来，避免像旧版那样"0 恢复却删掉状态"
    if ($failed.Count -eq 0) { Remove-Item $suspFile -Force -ErrorAction SilentlyContinue }
    else { (ConvertTo-Json -InputObject @($failed) -Depth 3) | Set-Content -Path $suspFile -Encoding UTF8 }
    Write-Host ("共恢复 {0} 个进程。" -f $n)
}

# ---------------------------------------------------------------- 学习层
function Get-LearnedKeep {
    param($HistoryFile)
    $result = @{}
    if (-not (Test-Path $HistoryFile)) { return ,@() }
    $since = (Get-Date).AddDays(-7)
    $launchCount = @{}
    $restoreNames = @{}
    foreach ($line in (Get-Content $HistoryFile)) {
        try { $e = $line | ConvertFrom-Json } catch { continue }
        $at = [datetime]::MinValue
        try { $at = [datetime]$e.at } catch {}
        if ($at -lt $since) { continue }
        if ($e.type -eq 'userLaunch') {
            $k = [string]$e.name
            if (-not $launchCount.ContainsKey($k)) { $launchCount[$k] = 0 }
            $launchCount[$k] = $launchCount[$k] + 1
        }
        elseif ($e.type -eq 'userRestore') {
            $restoreNames[[string]$e.name] = $true
        }
    }
    foreach ($k in $launchCount.Keys) {
        if ($launchCount[$k] -ge 3) { $result[$k] = $launchCount[$k] }
    }
    foreach ($k in $restoreNames.Keys) {
        if (-not $result.ContainsKey($k)) { $result[$k] = 'restore' }
    }
    return ,($result.Keys | Sort-Object)
}

function Show-Review {
    param($HistoryFile, $StateDir)
    Write-Host '`n===== 学习层建议清单（供人工确认，不会自动改写 config.json）=====' -ForegroundColor Cyan
    $learned = Get-LearnedKeep $HistoryFile
    if ($learned -and $learned.Count -gt 0) {
        Write-Host '候选【保留后台】（近7天你手动启动≥3次，或被挂起后主动恢复）:' -ForegroundColor Green
        $learned | ForEach-Object { Write-Host "    $_" }
    }
    else {
        Write-Host '候选【保留后台】：暂无（学习数据不足，继续使用几天后再看）'
    }
    $suspFile = Join-Path $StateDir 'suspended.json'
    if (Test-Path $suspFile) {
        $list = @(Get-Content $suspFile -Raw | ConvertFrom-Json)
        Write-Host "`n当前被挂起的进程（-Undo 可全部恢复）: $($list.Count) 个" -ForegroundColor Yellow
        $list | ForEach-Object { Write-Host ("    {0} (PID {1})" -f $_.name, $_.pid) }
    }
    Write-Host ''
}

# ---------------------------------------------------------------- 自检
function Invoke-SelfTest {
    Write-Host '================ SmartRelease 功能自检 ================' -ForegroundColor Cyan
    $results = New-Object System.Collections.Generic.List[object]

    # ---- 测试 1：修剪（trim）是否真正回收工作集 ----
    Write-Host "`n[1/4] 修剪测试：启动 120MB 测试进程 → trim → 观察工作集变化"
    $dummy = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-Command',
        '$b = New-Object byte[] (120*1024*1024); for($i=0;$i -lt $b.Length;$i+=4096){ $b[$i] = 1 }; while($true){ Start-Sleep -Milliseconds 500 }' `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 5
    $ws1 = (Get-Process -Id $dummy.Id).WorkingSet64 / 1MB
    [WinNative]::Trim([uint32]$dummy.Id) | Out-Null
    Start-Sleep -Seconds 2
    $ws2 = (Get-Process -Id $dummy.Id).WorkingSet64 / 1MB
    $pass1 = ($ws2 -lt ($ws1 * 0.6))
    Write-Host ("    修剪前 {0:N1} MB → 修剪后 {1:N1} MB  => {2}" -f $ws1, $ws2, $(if ($pass1) { 'PASS' } else { 'FAIL' }))
    $results.Add([pscustomobject]@{ Test='trim 修剪工作集'; Pass=$pass1; Detail=("{0:N1}MB → {1:N1}MB" -f $ws1, $ws2) })
    Stop-Process -Id $dummy.Id -Force -ErrorAction SilentlyContinue

    # ---- 测试 2：挂起是否冻结 CPU、恢复是否解冻 ----
    Write-Host "`n[2/4] 挂起测试：启动 CPU 占用测试进程 → suspend → CPU 应冻结 → resume → CPU 应恢复"
    $burner = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList '-NoProfile', '-Command', 'while($true){ [math]::Sqrt(2) }' `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 3
    $c1 = (Get-Process -Id $burner.Id).CPU
    Start-Sleep -Seconds 3
    $c2 = (Get-Process -Id $burner.Id).CPU
    $growing = ($c2 -gt $c1)
    $rs = [WinNative]::Suspend([uint32]$burner.Id)
    $suspended = ($rs -eq 0)
    Start-Sleep -Seconds 3
    $c3 = (Get-Process -Id $burner.Id).CPU
    $frozen = (($c3 - $c2) -lt 0.2)
    $rr = [WinNative]::Resume([uint32]$burner.Id)
    $resumed = ($rr -eq 0)
    Start-Sleep -Seconds 3
    $c4 = (Get-Process -Id $burner.Id).CPU
    $running = ($c4 -gt $c3)
    $pass2 = ($growing -and $suspended -and $frozen -and $resumed -and $running)
    Write-Host ("    运行中增长={0} 挂起成功={1} 冻结={2}(Δcpu={3:N2}s) 恢复成功={4} 解冻={5} => {6}" -f `
        $growing, $suspended, $frozen, ($c3 - $c2), $resumed, $running, $(if ($pass2) { 'PASS' } else { 'FAIL' }))
    $results.Add([pscustomobject]@{ Test='suspend/resume 挂起恢复'; Pass=$pass2; Detail=("ntstatus=$rs/$rr") })
    Stop-Process -Id $burner.Id -Force -ErrorAction SilentlyContinue

    # ---- 测试 3：保护规则断言 ----
    Write-Host "`n[3/4] 保护规则：全机分类，关键进程不得落入可释放/黑名单集合"
    $cfg = Get-Config $ConfigPath
    $Ctx = [pscustomobject]@{
        Keep = @($cfg.keep.processes); Kill = @($cfg.kill.processes)
        Protected = @($cfg.protected.processes); Comm = @($cfg.comm.processes)
        Patterns = @($cfg.patterns.releaseFirst)
        Learned = @(); Pending = @{}; LoopMode = $false; Execute = $false
        SelfPid = $PID; ParentPid = 0
        SampleSeconds = 5; IdleSecondsThreshold = 0; MinWsMB = 0
        Pressure = 'low'; AllowTerminate = [bool]$cfg.thresholds.allowTerminate
        StateDir = $StateDir
        Ancestors = @()
    }
    $snap = Get-Snapshot
    $rows = foreach ($s in $snap) {
        $c = Get-Classification -S $s -Prev $null -IdleSeconds 0 -Ctx $Ctx
        [pscustomobject]@{ S = $s; C = $c }
    }
    $mustProtect = @('explorer', 'dwm', 'svchost', 'MsMpEng', 'System', 'Idle', 'Memory Compression', 'winlogon', 'csrss', 'lsass')
    $bad = @()
    foreach ($r in $rows) {
        if (($mustProtect -contains $r.S.Name) -and ($r.C.Tier -ne 'P')) { $bad += ("{0}(PID {1}) 被分为 {2}" -f $r.S.Name, $r.S.Id, $r.C.Tier) }
    }
    if ($bad -contains $null) { $bad = @($bad | Where-Object { $_ }) }
    $pass3 = ($bad.Count -eq 0)
    Write-Host ("    检查进程数={0}，违规={1} => {2}" -f $rows.Count, $bad.Count, $(if ($pass3) { 'PASS' } else { 'FAIL' }))
    if (-not $pass3) { $bad | ForEach-Object { Write-Host "      !! $_" -ForegroundColor Red } }
    $results.Add([pscustomobject]@{ Test='保护规则断言'; Pass=$pass3; Detail=("违规 $($bad.Count) 项") })

    # ---- 测试 4：干跑无副作用 ----
    Write-Host "`n[4/4] 干跑安全：不加 -Execute 时分类一轮，确认无任何动作日志产生 executed=true"
    $before = 0
    $actFile = Join-Path $StateDir 'logs\actions.jsonl'
    if (Test-Path $actFile) { $before = (Get-Content $actFile).Count }
    $snapB = Get-Snapshot
    foreach ($s in $snapB) { $null = Get-Classification -S $s -Prev $null -IdleSeconds 0 -Ctx $Ctx }
    $after = 0
    if (Test-Path $actFile) { $after = (Get-Content $actFile).Count }
    $pass4 = ($after -eq $before)
    Write-Host ("    动作日志增量={0} => {1}" -f ($after - $before), $(if ($pass4) { 'PASS' } else { 'FAIL' }))
    $results.Add([pscustomobject]@{ Test='干跑无副作用'; Pass=$pass4; Detail=("日志增量 $($after - $before)") })

    # ---- 汇总 ----
    Write-Host "`n================ 自检结果 ================" -ForegroundColor Cyan
    $results | Format-Table -AutoSize | Out-String | Write-Host
    $all = ($results | Where-Object { -not $_.Pass }).Count -eq 0
    Write-Host $(if ($all) { '全部通过 [PASS]' } else { '存在失败项 [FAIL]' }) -ForegroundColor $(if ($all) { 'Green' } else { 'Red' })
    if (-not $all) { exit 2 }
}

# ---------------------------------------------------------------- 常驻部署（计划任务）
$script:DaemonTaskName   = 'SmartRelease Daemon'
$script:WatchdogTaskName = 'SmartRelease Watchdog'

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-DaemonProcess {
    # 正在以 -Loop 模式运行本脚本的进程（排除自己：看门狗调用时命令行里没有 -Loop）
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*SmartRelease.ps1*-Loop*' }
}

function Install-Daemon {
    param($ScriptRoot, $StateDir)
    $installLog = Join-Path $StateDir 'logs\install.log'
    if (-not (Test-Path (Split-Path $installLog))) { New-Item -ItemType Directory -Path (Split-Path $installLog) -Force | Out-Null }
    function Write-InstallLog {
        param([string]$Line)
        Write-Host $Line
        [System.IO.File]::AppendAllText($installLog, $Line + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    }

    if (-not (Test-IsAdmin)) {
        Write-InstallLog '[X] 安装计划任务需要管理员权限。请以管理员身份运行 PowerShell 后执行: .\SmartRelease.ps1 -Install'
        return $false
    }
    $user       = "$env:USERDOMAIN\$env:USERNAME"
    $scriptPath = Join-Path $ScriptRoot 'SmartRelease.ps1'
    $psPath     = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Write-InstallLog ('[{0}] 开始安装（用户 {1}）' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $user)

    try {
        $ErrorActionPreference = 'Stop'
        # 1) 守护任务：登录后 1 分钟以最高权限启动；失败 1 分钟后自动重试（999 次）；电池供电也运行
        $daemonAction = New-ScheduledTaskAction -Execute $psPath `
            -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"{0}`" -Execute -Loop" -f $scriptPath)
        $daemonTrigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $daemonTrigger.Delay = 'PT1M'
        $daemonPrincipal = New-ScheduledTaskPrincipal -UserId $user -RunLevel Highest -LogonType Interactive
        $daemonSettings = New-ScheduledTaskSettingsSet `
            -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
            -MultipleInstances IgnoreNew `
            -AllowStartIfOnBatteries:$true -DontStopIfGoingOnBatteries:$true `
            -StartWhenAvailable:$true
        Register-ScheduledTask -TaskName $script:DaemonTaskName -Action $daemonAction -Trigger $daemonTrigger `
            -Principal $daemonPrincipal -Settings $daemonSettings `
            -Description 'SmartRelease 智能后台资源托管：自动释放闲置后台，保留需要的软件' -Force | Out-Null
        Write-InstallLog '  守护任务已注册'

        # 2) 看门狗：每 5 分钟巡检一次，守护进程不在运行就重新拉起
        $wdAction = New-ScheduledTaskAction -Execute $psPath `
            -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"{0}`" -EnsureRunning" -f $scriptPath)
        $wdTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 5)
        $wdSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) `
            -MultipleInstances IgnoreNew -AllowStartIfOnBatteries:$true -DontStopIfGoingOnBatteries:$true
        Register-ScheduledTask -TaskName $script:WatchdogTaskName -Action $wdAction -Trigger $wdTrigger `
            -Principal $daemonPrincipal -Settings $wdSettings `
            -Description 'SmartRelease 看门狗：每 5 分钟检查守护进程，异常退出则自动重启' -Force | Out-Null
        Write-InstallLog '  看门狗任务已注册'
    }
    catch {
        Write-InstallLog ('[X] 安装失败: {0}' -f $_.Exception.Message)
        Write-InstallLog ('    {0}' -f $_.Exception.GetType().FullName)
        if ($_.InvocationInfo) { Write-InstallLog ('    位置: {0}:{1}' -f $_.InvocationInfo.ScriptName, $_.InvocationInfo.ScriptLineNumber) }
        return $false
    }

    Write-InstallLog "  守护任务 : $($script:DaemonTaskName)  登录后 1 分钟自动启动（最高权限，失败 1 分钟后重试，电池供电也运行）"
    Write-InstallLog "  看门狗   : $($script:WatchdogTaskName)  每 5 分钟巡检，进程掉了自动拉起"
    Write-InstallLog '  守护参数 : -Execute -Loop（按 config.json 阈值持续托管）'
    Write-InstallLog '[OK] 安装成功'
    return $true
}

function Uninstall-Daemon {
    param($StateDir)
    if (-not (Test-IsAdmin)) {
        Write-Host '[X] 卸载需要管理员权限。请以管理员身份运行: .\SmartRelease.ps1 -Uninstall' -ForegroundColor Red
        return $false
    }
    Unregister-ScheduledTask -TaskName $script:DaemonTaskName -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $script:WatchdogTaskName -Confirm:$false -ErrorAction SilentlyContinue
    $procs = Get-DaemonProcess
    if ($procs) { $procs | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
    Write-Host '[OK] 已卸载：计划任务已删除，守护进程已停止。' -ForegroundColor Green
    return $true
}

function Invoke-EnsureRunning {
    param($ScriptRoot, $StateDir)
    $wdLog = Join-Path $StateDir 'logs\watchdog.jsonl'
    # 看门狗与守护进程同为管理员权限，进程枚举可靠；不再用心跳兜底（会漏重启）
    $running = Get-DaemonProcess
    if ($running) {
        Write-Jsonl $wdLog ([pscustomobject]@{ at = (Get-Date).ToString('o'); event = 'alive'; pid = ($running.ProcessId -join ',') })
        return
    }
    $psPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Start-Process -FilePath $psPath `
        -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', (Join-Path $ScriptRoot 'SmartRelease.ps1'), '-Execute', '-Loop' `
        -WindowStyle Hidden
    Write-Jsonl $wdLog ([pscustomobject]@{ at = (Get-Date).ToString('o'); event = 'restarted'; note = 'daemon was not running' })
    # 日志轮换：最多保留 2000 条
    if (Test-Path $wdLog) {
        $all = Get-Content $wdLog
        if ($all.Count -gt 2000) { $all | Select-Object -Last 1000 | Set-Content $wdLog -Encoding UTF8 }
    }
    Write-Host '守护进程未运行，已重新启动。'
}

function Show-Status {
    param($StateDir)
    Write-Host '===== SmartRelease 运行状态 =====' -ForegroundColor Cyan
    foreach ($tn in @($script:DaemonTaskName, $script:WatchdogTaskName)) {
        $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        if ($t) {
            $info = Get-ScheduledTaskInfo -TaskName $tn -ErrorAction SilentlyContinue
            $label = if ($tn -eq $script:DaemonTaskName) { '守护任务' } else { '看门狗  ' }
            Write-Host ("  {0} {1}: {2}  上次运行 {3}  上次结果 {4}" -f $label, $tn, $t.State, $info.LastRunTime, $info.LastTaskResult)
        }
        else {
            Write-Host ("  {0}: 未安装（运行 -Install 安装）" -f $tn) -ForegroundColor Yellow
        }
    }
    $hbFile = Join-Path $StateDir 'heartbeat.json'
    $hb = $null; $hbAgeMin = $null
    if (Test-Path $hbFile) {
        try {
            $hb = Get-Content $hbFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $hbAgeMin = ((Get-Date) - [datetime]$hb.at).TotalMinutes
        } catch {}
    }
    $proc = Get-DaemonProcess
    if ($proc) {
        Write-Host ("  守护进程  : 运行中 (PID {0})" -f ($proc.ProcessId -join ',')) -ForegroundColor Green
    }
    elseif ($hbAgeMin -ne $null -and $hbAgeMin -lt 15) {
        # 守护进程以管理员权限运行时，非管理员会话枚举不到它的命令行，用心跳判定
        Write-Host ("  守护进程  : 运行中（心跳 {0:N1} 分钟前刷新；非管理员会话看不到进程详情）" -f $hbAgeMin) -ForegroundColor Green
    }
    else {
        Write-Host '  守护进程  : 未运行' -ForegroundColor Red
    }
    if ($hb) {
        Write-Host ("  最近一轮  : {0}  第{1}轮  内存压力 {2}  模式 {3}  进程 {4}" -f $hb.at, $hb.cycle, $hb.pressure, $hb.mode, $hb.processes)
        if ($hb.tiers) { Write-Host ("  分类分布  : {0}" -f $hb.tiers) }
    } else {
        Write-Host '  心跳      : 暂无（守护进程还没跑过一轮）'
    }
    $suspFile = Join-Path $StateDir 'suspended.json'
    if (Test-Path $suspFile) {
        $n = @(Get-Content $suspFile -Raw -Encoding UTF8 | ConvertFrom-Json).Count
        if ($n -gt 0) { Write-Host ("  当前挂起  : {0} 个进程（-Undo 可全部恢复）" -f $n) -ForegroundColor Yellow }
    }
    $actFile = Join-Path $StateDir 'logs\actions.jsonl'
    if (Test-Path $actFile) {
        $recent = Get-Content $actFile -Tail 5 | ForEach-Object {
            try { $_ | ConvertFrom-Json } catch { $null }
        } | Where-Object { $_ }
        if ($recent) {
            Write-Host '  最近动作  :'
            $recent | ForEach-Object {
                $saved = ''
                if ($_.PSObject.Properties.Name -contains 'savedMB' -and $_.savedMB -gt 0) { $saved = "  释放 $($_.savedMB) MB" }
                Write-Host ("    {0}  {1,-9} {2}{3}" -f ([datetime]$_.at).ToString('MM-dd HH:mm'), $_.action, $_.name, $saved)
            }
        }
    }
    Write-Host ''
}

# ---------------------------------------------------------------- 主流程
if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
$logDir = Join-Path $StateDir 'logs'
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

if ($SelfTest)   { Invoke-SelfTest; return }
if ($Undo)       { Undo-Suspensions -StateDir $StateDir; return }
if ($Install)       { Install-Daemon -ScriptRoot $scriptRoot -StateDir $StateDir; return }
if ($Uninstall)     { Uninstall-Daemon -StateDir $StateDir; return }
if ($Status)        { Show-Status -StateDir $StateDir; return }
if ($EnsureRunning) { Invoke-EnsureRunning -ScriptRoot $scriptRoot -StateDir $StateDir; return }

$cfg = Get-Config $ConfigPath
if ($Review)     { Show-Review -HistoryFile (Join-Path $StateDir 'history.jsonl') -StateDir $StateDir; return }

# ---- 上下文 ----
$sampleSeconds   = if ($SampleSeconds -gt 0)   { $SampleSeconds }   else { [int]$cfg.thresholds.sampleSeconds }
$intervalSeconds = if ($IntervalSeconds -gt 0) { $IntervalSeconds } else { [int]$cfg.thresholds.intervalSeconds }
$idleThreshold   = if ($IdleMinutes -ge 0)     { $IdleMinutes * 60 } else { [double]$cfg.thresholds.idleMinutes * 60 }
$minWsMB         = if ($MinWsMB -ge 0)         { $MinWsMB }         else { [double]$cfg.thresholds.minWsMB }

$historyFile = Join-Path $StateDir 'history.jsonl'
$seenFile    = Join-Path $StateDir 'seen.json'
$actStateFile = Join-Path $StateDir 'activity.json'
$pendingFile = Join-Path $StateDir 'pending.json'

$Ctx = [pscustomobject]@{
    Keep = @($cfg.keep.processes)
    Kill = @($cfg.kill.processes)
    Protected = @($cfg.protected.processes)
    Comm = @($cfg.comm.processes)
    Patterns = @($cfg.patterns.releaseFirst)
    Learned = @(Get-LearnedKeep $historyFile)
    Pending = @{}
    LoopMode = $Loop.IsPresent
    Execute = $Execute.IsPresent
    SelfPid = $PID
    ParentPid = 0
    SampleSeconds = $sampleSeconds
    IdleSecondsThreshold = $idleThreshold
    MinWsMB = $minWsMB
    Pressure = 'low'
    AllowTerminate = [bool]$cfg.thresholds.allowTerminate
    StateDir = $StateDir
    Ancestors = @()
}

# ---- 保护本工具的调用链（宿主进程），避免挂起/修剪自己的宿主 ----
$procParentMap = @{}
try {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
        $procParentMap[[int]$_.ProcessId] = [int]$_.ParentProcessId
    }
} catch {}
$anc = New-Object System.Collections.Generic.List[int]
$cur = $PID
for ($i = 0; $i -lt 20 -and $cur -gt 0; $i++) {
    if ($procParentMap.ContainsKey($cur)) {
        $cur = $procParentMap[$cur]
        if ($cur -gt 0) { $anc.Add($cur) }
    } else { break }
}
$Ctx.Ancestors = @($anc)

# 恢复挂起跟踪与活跃度状态
$suspFile = Join-Path $StateDir 'suspended.json'
if (Test-Path $pendingFile) {
    foreach ($item in (Read-PidEntries $pendingFile)) { $Ctx.Pending[[int]$item.pid] = [string]$item.name }
}
$script:activity = @{}   # pid -> @{ name; at }，at = 最后一次观察到活动的时刻
if (Test-Path $actStateFile) {
    try {
        $a = Get-Content $actStateFile -Raw | ConvertFrom-Json
        foreach ($prop in $a.PSObject.Properties) {
            $script:activity[[int]$prop.Name] = @{ name = [string]$prop.Value.name; at = [datetime]$prop.Value.at }
        }
    } catch {}
}
$seen = @{}
if (Test-Path $seenFile) {
    try {
        $s = Get-Content $seenFile -Raw | ConvertFrom-Json
        foreach ($prop in $s.PSObject.Properties) { $seen[[int]$prop.Name] = [string]$prop.Value }
    } catch {}
}

$explorerPid = 0
try { $explorerPid = (Get-Process -Name explorer -ErrorAction SilentlyContinue | Select-Object -First 1).Id } catch {}

# ---- 冷却期状态（动作后 cooldownMinutes 内不重复处理同一进程）----
$cooldownFile = Join-Path $StateDir 'cooldown.json'
$cooldown = @{}
if (Test-Path $cooldownFile) {
    try {
        $c = Get-Content $cooldownFile -Raw | ConvertFrom-Json
        foreach ($prop in $c.PSObject.Properties) { $cooldown[[int]$prop.Name] = [datetime]$prop.Value }
    } catch {}
}
$cooldownSeconds = [double]$cfg.thresholds.cooldownMinutes * 60

# ---- 重启检测状态（进程消失后 60 秒内同名重现 = 用户手动恢复，强"需要"信号）----
$script:recentlyGone = @{}

$cycle = 0
$actedTotal = 0
do {
    $cycle++
    $acted = 0
    try {
    # ---- 每轮热重载配置（长驻守护下改 config.json 下一轮即生效，无需重启）----
    try {
        $cfg = Get-Config $ConfigPath
        $Ctx.Keep              = @($cfg.keep.processes)
        $Ctx.Kill              = @($cfg.kill.processes)
        $Ctx.Protected         = @($cfg.protected.processes)
        $Ctx.Comm              = @($cfg.comm.processes)
        $Ctx.Patterns          = @($cfg.patterns.releaseFirst)
        $Ctx.AllowTerminate    = [bool]$cfg.thresholds.allowTerminate
        $sampleSeconds         = if ($SampleSeconds -gt 0)   { $SampleSeconds }   else { [int]$cfg.thresholds.sampleSeconds }
        $Ctx.SampleSeconds     = $sampleSeconds
        $Ctx.IdleSecondsThreshold = if ($IdleMinutes -ge 0)  { $IdleMinutes * 60 } else { [double]$cfg.thresholds.idleMinutes * 60 }
        $Ctx.MinWsMB           = if ($MinWsMB -ge 0)         { $MinWsMB }         else { [double]$cfg.thresholds.minWsMB }
        $intervalSeconds       = if ($IntervalSeconds -gt 0) { $IntervalSeconds } else { [int]$cfg.thresholds.intervalSeconds }
        $cooldownSeconds       = [double]$cfg.thresholds.cooldownMinutes * 60
    } catch {
        Write-Jsonl (Join-Path $logDir 'errors.jsonl') ([pscustomobject]@{
            at = (Get-Date).ToString('o'); cycle = $cycle; error = "配置热重载失败（沿用旧配置）: $($_.Exception.Message)"
        })
    }
    $now = [datetime]::Now
    $Ctx.Pressure = Get-MemPressure $cfg.thresholds
    $Ctx.Learned = @(Get-LearnedKeep $historyFile)

    # ---- 采样（两份，间隔 sampleSeconds）----
    $snapA = Get-Snapshot
    Start-Sleep -Seconds $sampleSeconds
    $snapB = Get-Snapshot
    $prevMap = @{}
    foreach ($s in $snapA) { $prevMap[$s.Id] = $s }

    # ---- 用户手动启动 / 手动恢复检测（学习层输入）----
    $userActive = ([WinNative]::IdleSeconds() -lt 120)
    $snapBIds = @($snapB | ForEach-Object { $_.Id })
    $dead = @($seen.Keys | Where-Object { $snapBIds -notcontains $_ })
    foreach ($d in $dead) {
        $script:recentlyGone[[string]$seen[$d]] = $now
        $seen.Remove($d) | Out-Null
    }
    $firstCycle = ($seen.Count -eq 0)
    foreach ($s in $snapB) {
        if (-not $seen.ContainsKey($s.Id)) {
            $seen[$s.Id] = $s.Name
            if ($firstCycle) { continue }   # 首轮只建基线，不记录启动事件
            if ($script:recentlyGone.ContainsKey($s.Name) -and (($now - $script:recentlyGone[$s.Name]).TotalSeconds -lt 60)) {
                Write-Jsonl $historyFile ([pscustomobject]@{
                    type = 'userRestore'; pid = $s.Id; name = $s.Name; at = $now.ToString('o')
                })
                $script:recentlyGone.Remove($s.Name) | Out-Null
            }
            elseif ($s.ParentPid -eq $explorerPid -and $userActive) {
                Write-Jsonl $historyFile ([pscustomobject]@{
                    type = 'userLaunch'; pid = $s.Id; name = $s.Name; at = $now.ToString('o'); sessionActive = $true
                })
            }
        }
    }

    # ---- 分类 ----
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($s in $snapB) {
        $prev = $null
        if ($prevMap.ContainsKey($s.Id)) { $prev = $prevMap[$s.Id] }
        $dCpu = 0.0; $dHandles = 0
        if ($prev) {
            $dCpu = [math]::Max(0.0, $s.CPU - $prev.CPU)
            $dHandles = [math]::Max(0, $s.Handles - $prev.Handles)
        }
        $dTcp = 0
        if ($prev) { $dTcp = $s.Tcp - $prev.Tcp }
        # 活动信号：前台/有窗口/CPU 增量/句柄增量/连接数变化。
        # 注意：仅"存在 TCP 连接"不算活动——否则带常驻连接的进程永远无法进入释放集
        $active = $s.IsForeground -or $s.HasWindow -or ($dCpu -gt 0.05) -or ($dHandles -gt 0) -or ($dTcp -ne 0)
        # 首次观测到该进程（或 PID 被其他进程复用）→ 建立闲置基线；此后仅在有活动时刷新
        if (-not $script:activity.ContainsKey($s.Id) -or $script:activity[$s.Id].name -ne $s.Name) {
            $script:activity[$s.Id] = @{ name = $s.Name; at = $now }
        }
        elseif ($active) {
            $script:activity[$s.Id].at = $now
        }
        $idle = ($now - $script:activity[$s.Id].at).TotalSeconds

        $c = Get-Classification -S $s -Prev $prev -IdleSeconds $idle -Ctx $Ctx
        $rows.Add([pscustomobject]@{ S = $s; C = $c })
    }

    # 清理已退出进程的闲置记录，防止状态文件无限增长（长驻运行必需）
    foreach ($k in @($script:activity.Keys)) {
        if ($snapBIds -notcontains $k) { $script:activity.Remove($k) | Out-Null }
    }

    # ---- 执行（Loop 模式双周期确认：本轮 R 且上轮已在 pending；冷却期内跳过）----
    $maxActions = [int]$cfg.thresholds.maxActionsPerCycle
    $newPending = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        if ($r.C.Tier -eq 'RP') {
            # 首轮检测到闲置/特征命中 → 记入 pending，下一轮仍在才升级为 R 并动作
            $newPending.Add([pscustomobject]@{ pid = $r.S.Id; name = $r.S.Name })
        }
        elseif ($r.C.Tier -eq 'B' -and $r.C.Action -ne 'none') {
            # 用户黑名单：立即动作（不等双周期确认）
            $inCooldown = ($cooldown.ContainsKey($r.S.Id) -and (($now - $cooldown[$r.S.Id]).TotalSeconds -lt $cooldownSeconds))
            if ($Ctx.Execute -and $acted -lt $maxActions -and -not $inCooldown) {
                $log = Invoke-Release -S $r.S -Row $r.C -Ctx $Ctx
                if ($log) {
                    $acted++
                    if ($log.executed) { $cooldown[$r.S.Id] = $now }
                }
            }
        }
        elseif ($r.C.Tier -eq 'R' -and $r.C.Action -ne 'none') {
            $inCooldown = ($cooldown.ContainsKey($r.S.Id) -and (($now - $cooldown[$r.S.Id]).TotalSeconds -lt $cooldownSeconds))
            if ($Ctx.Execute -and $acted -lt $maxActions -and -not $inCooldown) {
                $log = Invoke-Release -S $r.S -Row $r.C -Ctx $Ctx
                if ($log) {
                    $acted++
                    if ($log.executed) { $cooldown[$r.S.Id] = $now }
                }
            }
            else {
                $newPending.Add([pscustomobject]@{ pid = $r.S.Id; name = $r.S.Name })
            }
        }
    }
    $actedTotal += $acted
    ($newPending | ConvertTo-Json -Depth 3) | Set-Content -Path $pendingFile -Encoding UTF8
    # 刷新内存中的 pending，供下一轮"双周期确认"使用（只写文件不刷新会导致永远等不到确认）
    $pendMap = @{}
    foreach ($item in $newPending) { $pendMap[[int]$item.pid] = [string]$item.name }
    $Ctx.Pending = $pendMap

    # 冷却期状态持久化（清理 7 天前的记录）
    $cooldownPruned = @{}
    foreach ($k in @($cooldown.Keys)) {
        if (($now - $cooldown[$k]).TotalDays -lt 7) { $cooldownPruned["$k"] = $cooldown[$k].ToString('o') }
    }
    ($cooldownPruned | ConvertTo-Json -Depth 3) | Set-Content -Path $cooldownFile -Encoding UTF8

    # ---- 持久化状态 ----
    $actOut = @{}
    foreach ($k in $script:activity.Keys) { $actOut["$k"] = @{ name = $script:activity[$k].name; at = $script:activity[$k].at.ToString('o') } }
    ($actOut | ConvertTo-Json -Depth 3) | Set-Content -Path $actStateFile -Encoding UTF8
    $seenOut = @{}
    foreach ($k in $seen.Keys) { $seenOut["$k"] = $seen[$k] }
    ($seenOut | ConvertTo-Json -Depth 3) | Set-Content -Path $seenFile -Encoding UTF8

    # ---- 报告 ----
    $modeText = $(if ($Execute) { '执行模式 -Execute' } else { '干跑模式（不动作）' })
    Write-Host ("`n===== 第 {0} 轮 | {1} | 内存压力 {2} | 进程 {3} 个 | 模式 {4} =====" -f `
        $cycle, $now.ToString('HH:mm:ss'), $Ctx.Pressure, $rows.Count, $modeText) -ForegroundColor Cyan

    $summary = $rows | Group-Object { $_.C.Tier } | ForEach-Object { "$($_.Name)=$($_.Count)" }
    Write-Host ("分类统计: " + ($summary -join '  '))

    $interesting = $rows | Where-Object { $_.C.Tier -ne 'K' } | Sort-Object { $_.S.WS } -Descending
    $topK = $rows | Where-Object { $_.C.Tier -eq 'K' } | Sort-Object { $_.S.WS } -Descending | Select-Object -First 10
    $show = @($interesting) + @($topK)
    $show | Sort-Object { $_.S.WS } -Descending | ForEach-Object {
        $tierColor = switch ($_.C.Tier) {
            'P'  { 'DarkGray' }
            'U'  { 'Green' }
            'R'  { 'Yellow' }
            'RP' { 'Magenta' }
            'B'  { 'Red' }
            default { 'Gray' }
        }
        $actText = $_.C.Action
        if ($actText -ne 'none' -and -not $Execute) { $actText = "$actText(干跑)" }
        Write-Host ("  {0,-8} {1,-26} {2,7:N0}MB  Δcpu={3,5:N1}s  动作={4,-14} {5}" -f `
            $_.C.Tier, $_.S.Name, ($_.S.WS / 1MB), $_.C.DeltaCpu, $actText, $_.C.Reason) -ForegroundColor $tierColor
    }

    # 分类明细落盘（审计）
    $csvRows = $rows | ForEach-Object {
        [pscustomobject]@{
            at = $now.ToString('o'); pid = $_.S.Id; name = $_.S.Name; path = $_.S.Path
            wsMB = [math]::Round($_.S.WS / 1MB, 1); tier = $_.C.Tier; action = $_.C.Action
            need = [math]::Round($_.C.Need, 1); idle = [math]::Round($_.C.Idle, 0)
            reason = $_.C.Reason
        }
    }
    $csvRows | Export-Csv -Path (Join-Path $logDir ("classification-{0:yyyyMMdd-HHmmss}.csv" -f $now)) -NoTypeInformation -Encoding UTF8

    if ($acted -gt 0) { Write-Host ("本轮执行动作: {0} 个（详见 state\logs\actions.jsonl）" -f $acted) -ForegroundColor Yellow }
    }
    catch {
        # 单轮异常不杀死守护进程：记录后继续下一轮
        $errMsg = $_.Exception.Message
        Write-Jsonl (Join-Path $logDir 'errors.jsonl') ([pscustomobject]@{
            at = (Get-Date).ToString('o'); cycle = $cycle; error = $errMsg
        })
        Write-Host ("第 {0} 轮出错（已记录，守护进程继续运行）: {1}" -f $cycle, $errMsg) -ForegroundColor Red
    }

    # ---- 心跳（-Status 与排查问题看这个文件）----
    $procCount = 0; $tierText = ''
    if ($rows) {
        $procCount = $rows.Count
        $tierText = (($rows | Group-Object { $_.C.Tier } | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')
    }
    @{
        at       = (Get-Date).ToString('o')
        pid      = $PID
        cycle    = $cycle
        pressure = $Ctx.Pressure
        mode     = $(if ($Execute) { 'execute' } else { 'dry-run' })
        processes = $procCount
        tiers    = $tierText
        actedTotal = $actedTotal
    } | ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $StateDir 'heartbeat.json') -Encoding UTF8

    # ---- 日志轮换（保留 7 天，防止长驻运行写满磁盘）----
    if (($cycle % 12) -eq 1) {
        $cutoff = (Get-Date).AddDays(-7)
        Get-ChildItem -Path $logDir -Filter 'classification-*.csv' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $cutoff } | Remove-Item -Force -ErrorAction SilentlyContinue
    }

    if ($Loop -and ($MaxCycles -eq 0 -or $cycle -lt $MaxCycles)) {
        Start-Sleep -Seconds $intervalSeconds
    }
} while ($Loop -and ($MaxCycles -eq 0 -or $cycle -lt $MaxCycles))
