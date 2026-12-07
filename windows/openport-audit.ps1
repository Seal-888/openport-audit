<#
.SYNOPSIS
  openport-audit (Windows): find unexpectedly open TCP ports on hosts you are
  authorized to scan, using naabu. Follows docs/SPEC.md (v3).

.EXAMPLE
  .\openport-audit.ps1 -InputFile hosts.txt -OutDir .\result -Concurrency 5
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$InputFile,
    [string]$OutDir = '.\scan_result',
    [int]$Rate = 300,
    [int]$Retries = 3,
    [int]$ProbeTimeoutMs = 1000,
    [int]$HostTimeoutSec = 1800,
    [int]$Concurrency = 5,
    [int]$SynProxyThreshold = 100,
    [string]$Ports = '1-65535',
    [ValidateSet('auto', 'syn', 'connect')][string]$ScanType = 'auto',
    [switch]$RetryFailed,
    [string]$NaabuPath = 'naabu',
    [switch]$NoDiscovery,
    [string]$DiscoveryPorts = '21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,3306,3389,5432,8080,8443',
    [int]$DiscoveryTimeoutMs = 3000,
    [int]$ProgressIntervalSec = 60,
    [int]$StallTimeoutSec = 600,
    [int]$MetricsBasePort = 63636,
    [double]$BlockRetryMinutes = 5
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$MetricsPollSec = 2

function Write-Warn([string]$msg) { [Console]::Error.WriteLine("WARN: $msg") }
function Exit-Error([string]$msg, [int]$code) { [Console]::Error.WriteLine("ERROR: $msg"); exit $code }

# ---------- option validation ----------
foreach ($pair in @(@('Rate', $Rate), @('Retries', $Retries), @('ProbeTimeoutMs', $ProbeTimeoutMs),
                    @('HostTimeoutSec', $HostTimeoutSec), @('Concurrency', $Concurrency),
                    @('SynProxyThreshold', $SynProxyThreshold), @('DiscoveryTimeoutMs', $DiscoveryTimeoutMs))) {
    if ($pair[1] -lt 1) { Exit-Error "$($pair[0]) must be an integer >= 1" 2 }
}
foreach ($pair in @(@('ProgressIntervalSec', $ProgressIntervalSec), @('StallTimeoutSec', $StallTimeoutSec))) {
    if ($pair[1] -lt 0) { Exit-Error "$($pair[0]) must be an integer >= 0" 2 }
}
if ($MetricsBasePort -ne 0 -and ($MetricsBasePort -lt 1024 -or $MetricsBasePort -gt 65000)) {
    Exit-Error 'MetricsBasePort must be 0 or 1024-65000' 2
}
if ($BlockRetryMinutes -lt 0 -or $BlockRetryMinutes -gt 1440) { Exit-Error 'BlockRetryMinutes must be 0-1440' 2 }
$BlockRetrySec = [int][Math]::Floor($BlockRetryMinutes * 60 + 0.5)
$RetryRate = [Math]::Min($Rate, 50)
$DiscPortList = @()
foreach ($t in $DiscoveryPorts.Split(',')) {
    $t = $t.Trim()
    if ($t -notmatch '^\d{1,5}$' -or [int]$t -lt 1 -or [int]$t -gt 65535) { Exit-Error "invalid DiscoveryPorts entry '${t}'" 2 }
    $DiscPortList += [int]$t
}
if (-not (Test-Path -LiteralPath $InputFile -PathType Leaf)) { Exit-Error "input file not found: $InputFile" 2 }

$naabuCmd = Get-Command $NaabuPath -ErrorAction SilentlyContinue
if (-not $naabuCmd) { Exit-Error "naabu not found: $NaabuPath" 3 }
$NaabuExe = $naabuCmd.Source
if (-not $NaabuExe) { $NaabuExe = $naabuCmd.Path }

# ---------- helpers ----------
function Test-IPv4([string]$s) {
    if ($s -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $false }
    for ($i = 1; $i -le 4; $i++) {
        $o = $Matches[$i]
        if ($o.Length -gt 1 -and $o[0] -eq '0') { return $false }
        if ([int]$o -gt 255) { return $false }
    }
    return $true
}

function Get-IPKey([string]$ip) {
    $p = $ip.Split('.')
    return ([int64]$p[0] -shl 24) + ([int64]$p[1] -shl 16) + ([int64]$p[2] -shl 8) + [int64]$p[3]
}

# $set must already be sorted ascending (SortedSet or sorted array)
function Join-Ports($set) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($p in $set) { if ($sb.Length -gt 0) { [void]$sb.Append(' ') }; [void]$sb.Append($p) }
    return $sb.ToString()
}

# "22,80,443,1000-1119" from a sorted set
function Format-PortRanges($set) {
    $parts = New-Object System.Collections.Generic.List[string]
    $start = -1; $prev = -1
    foreach ($p in $set) {
        if ($start -lt 0) { $start = $p; $prev = $p; continue }
        if ($p -eq $prev + 1) { $prev = $p; continue }
        $parts.Add($(if ($start -eq $prev) { "$start" } else { "$start-$prev" }))
        $start = $p; $prev = $p
    }
    if ($start -ge 0) { $parts.Add($(if ($start -eq $prev) { "$start" } else { "$start-$prev" })) }
    return ($parts -join ',')
}

# "22,80,1000-1119" -> SortedSet[int]
function Expand-PortRanges([string]$spec) {
    $result = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($part in $spec.Split(',')) {
        if ($part -match '^(\d+)-(\d+)$') {
            for ($p = [int]$Matches[1]; $p -le [int]$Matches[2]; $p++) { [void]$result.Add($p) }
        } elseif ($part -match '^\d+$') { [void]$result.Add([int]$part) }
    }
    return ,$result
}

function Get-Epoch { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Read-OpenPorts([string]$file, [string]$ip) {
    $result = New-Object 'System.Collections.Generic.SortedSet[int]'
    if (-not (Test-Path -LiteralPath $file)) { return ,$result }
    $pattern = '^' + [regex]::Escape($ip) + ':(\d{1,5})$'
    foreach ($line in [IO.File]::ReadAllLines($file)) {
        $l = $line.Trim()
        if ($l -match $pattern) {
            $port = [int]$Matches[1]
            if ($port -ge 1 -and $port -le 65535) { [void]$result.Add($port) }
        }
    }
    return ,$result
}

function Write-FileAtomic([string]$path, [string]$content) {
    $tmp = "$path.tmp"
    [IO.File]::WriteAllText($tmp, $content, $Utf8NoBom)
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    [IO.File]::Move($tmp, $path)
}

function Write-Log([string]$msg) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $msg
    [IO.File]::AppendAllText($script:LogFile, $line + "`n", $Utf8NoBom)
    Write-Host $line
}

# ---------- read input ----------
$hosts = New-Object System.Collections.Generic.List[string]
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$dupCount = 0
$lineNo = 0
foreach ($raw in [IO.File]::ReadAllLines((Resolve-Path -LiteralPath $InputFile).Path)) {
    $lineNo++
    $s = $raw.TrimEnd("`r")
    $hashAt = $s.IndexOf('#')
    if ($hashAt -ge 0) { $s = $s.Substring(0, $hashAt) }
    $s = $s.Trim(" `t".ToCharArray())
    if ($s -eq '') { continue }
    if (-not (Test-IPv4 $s)) { Write-Warn "line ${lineNo}: invalid IPv4 '${s}'"; continue }
    if (-not $seen.Add($s)) { $dupCount++; continue }
    $hosts.Add($s)
}
if ($hosts.Count -eq 0) { Exit-Error "no valid IPv4 address in $InputFile" 2 }
$sortedHosts = @($hosts | Sort-Object { Get-IPKey $_ })

# ---------- output folders ----------
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$HostsDir = Join-Path $OutDir 'hosts'
$RawDir = Join-Path $OutDir 'raw'
foreach ($d in @($HostsDir, $RawDir)) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d | Out-Null } }
$script:LogFile = Join-Path $OutDir 'run.log'

# ---------- scan type ----------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$mode = $ScanType
if ($mode -eq 'auto') {
    if ($isAdmin) { $mode = 'syn' } else {
        $mode = 'connect'
        Write-Warn 'not running as administrator/root; phase 1 falls back to CONNECT scan'
    }
} elseif ($mode -eq 'syn' -and -not $isAdmin) {
    Write-Warn 'SYN scan requested without administrator rights; naabu may fail'
}
if ($mode -eq 'syn' -and -not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Npcap'))) {
    Write-Warn 'Npcap not found; naabu SYN scan on Windows needs Npcap (https://npcap.com/)'
}
$p1Flag = if ($mode -eq 'syn') { 's' } else { 'c' }

Write-Log ("start input=$InputFile hosts=$($hosts.Count) duplicates_skipped=$dupCount mode=$mode " +
    "rate=$Rate retries=$Retries probe_timeout_ms=$ProbeTimeoutMs host_timeout_sec=$HostTimeoutSec " +
    "concurrency=$Concurrency synproxy_threshold=$SynProxyThreshold ports=$Ports " +
    "discovery=$(if ($NoDiscovery) { 'off' } else { "on($($DiscPortList.Count) ports)" }) " +
    "stall_timeout_sec=$StallTimeoutSec metrics_base_port=$MetricsBasePort block_retry_sec=$BlockRetrySec naabu=$NaabuExe")
if ($dupCount -gt 0) { Write-Host "duplicates skipped: $dupCount" }

# ---------- naabu runner ----------
function Start-Naabu($ctx, [string]$portArgs, [string]$scanFlag, [int]$rate) {
    $ip = $ctx.IP; $phase = $ctx.Phase
    $out = Join-Path $RawDir "$ip.$phase.txt"
    $err = Join-Path $RawDir "$ip.$phase.err"
    foreach ($f in @($out, $err)) { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force } }
    $argList = "-host $ip $portArgs -s $scanFlag -rate $rate -retries $Retries -timeout $ProbeTimeoutMs -silent -nc -duc"
    if ($MetricsBasePort -gt 0) { $argList += " -mp $($MetricsBasePort + $ctx.Slot)" }
    $ctx.Packets = -1; $ctx.Total = 0; $ctx.LastProgress = [DateTime]::UtcNow
    $ctx.MetricsReq = $null; $ctx.MetricsAr = $null; $ctx.LastPoll = [DateTime]::UtcNow
    $proc = Start-Process -FilePath $NaabuExe -ArgumentList $argList -NoNewWindow -PassThru `
        -RedirectStandardOutput $out -RedirectStandardError $err
    [void]$proc.Handle   # keeps ExitCode available after exit (PowerShell 5.1 quirk)
    $ctx.Proc = $proc
}

function Stop-Tree($proc) {
    if ($null -eq $proc) { return }
    try { & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null } catch { }
    try { if (-not $proc.HasExited) { $proc.Kill() } } catch { }
    try { [void]$proc.WaitForExit(5000) } catch { }
}

# ---------- naabu metrics (async, never blocks the loop) ----------
function Update-Metrics($ctx) {
    if ($MetricsBasePort -le 0) { return }
    $now = [DateTime]::UtcNow
    if ($null -ne $ctx.MetricsAr) {
        if ($ctx.MetricsAr.IsCompleted) {
            try {
                $resp = $ctx.MetricsReq.EndGetResponse($ctx.MetricsAr)
                $sr = New-Object IO.StreamReader($resp.GetResponseStream())
                $body = $sr.ReadToEnd(); $sr.Close(); $resp.Close()
                if ($body -match '"packets"\s*:\s*"?(\d+)') {
                    $pk = [int64]$Matches[1]
                    if ($pk -ne $ctx.Packets) { $ctx.Packets = $pk; $ctx.LastProgress = $now }
                    if ($body -match '"total"\s*:\s*"?(\d+)') { $ctx.Total = [int64]$Matches[1] }
                }
            } catch { }
            $ctx.MetricsReq = $null; $ctx.MetricsAr = $null
        } elseif (($now - $ctx.LastPoll).TotalSeconds -gt 3) {
            try { $ctx.MetricsReq.Abort() } catch { }
            $ctx.MetricsReq = $null; $ctx.MetricsAr = $null
        }
        return
    }
    if (($now - $ctx.LastPoll).TotalSeconds -lt $MetricsPollSec) { return }
    $ctx.LastPoll = $now
    try {
        $req = [Net.HttpWebRequest]::Create("http://127.0.0.1:$($MetricsBasePort + $ctx.Slot)/metrics")
        $req.Proxy = $null; $req.KeepAlive = $false
        $ctx.MetricsReq = $req
        $ctx.MetricsAr = $req.BeginGetResponse($null, $null)
    } catch { $ctx.MetricsReq = $null; $ctx.MetricsAr = $null }
}

# ---------- discovery (async TCP connects) ----------
function Start-Discovery($ctx) {
    $probes = New-Object System.Collections.Generic.List[object]
    foreach ($port in $DiscPortList) {
        $c = New-Object System.Net.Sockets.TcpClient
        try { $ar = $c.BeginConnect($ctx.IP, $port, $null, $null) } catch { $c.Close(); continue }
        $probes.Add(@{ Client = $c; Ar = $ar })
    }
    $ctx.Probes = $probes
    $ctx.ProbeStart = [DateTime]::UtcNow
}

# returns 'up', 'down' or 'pending'
function Test-Discovery($ctx) {
    $allDone = $true
    foreach ($pr in $ctx.Probes) {
        if ($null -eq $pr.Ar) { continue }
        if (-not $pr.Ar.IsCompleted) { $allDone = $false; continue }
        $alive = $false
        try { $pr.Client.EndConnect($pr.Ar); $alive = $true }
        catch {
            $ex = $_.Exception
            while ($null -ne $ex -and -not ($ex -is [System.Net.Sockets.SocketException])) { $ex = $ex.InnerException }
            if ($null -ne $ex -and $ex.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) { $alive = $true }
        }
        $pr.Ar = $null
        if ($alive) { return 'up' }
    }
    if ($allDone) { return 'down' }
    if (([DateTime]::UtcNow - $ctx.ProbeStart).TotalMilliseconds -ge $DiscoveryTimeoutMs) { return 'down' }
    return 'pending'
}

function Close-Discovery($ctx) {
    if ($null -eq $ctx.Probes) { return }
    foreach ($pr in $ctx.Probes) { try { $pr.Client.Close() } catch { } }
    $ctx.Probes = $null
}

# ---------- results ----------
function Complete-Host($ctx, [string]$status, [string]$detail, $confirmed) {
    $ip = $ctx.IP
    $count = 0
    $rows = New-Object System.Text.StringBuilder
    switch ($status) {
        'SCAN_FAILED'     { [void]$rows.Append("$ip,SCAN_FAILED`n") }
        'NO_OPEN'         { [void]$rows.Append("$ip,N/A`n") }
        'HOST_DOWN'       { [void]$rows.Append("$ip,HOST_DOWN`n") }
        'BLOCK_SUSPECTED' { [void]$rows.Append("$ip,BLOCK_SUSPECTED`n") }
        default {
            foreach ($p in $confirmed) { [void]$rows.Append("$ip,$p`n"); $count++ }
        }
    }
    Write-FileAtomic (Join-Path $HostsDir "$ip.ports") $rows.ToString()
    Write-FileAtomic (Join-Path $HostsDir "$ip.status") "$ip,$status,$count,$detail`n"
    $wf = Join-Path $HostsDir "$ip.wait"
    if (Test-Path -LiteralPath $wf) { Remove-Item -LiteralPath $wf -Force }
    $script:OpenTotal += $count
    Write-Log "done $ip status=$status open=$count $detail"
}

# $retryItem: '' (no block retry), 'retry_confirmed'/'retry_failed' or a retry_* failure
function Resolve-Host($ctx, $confirmedRaw, [string]$retryItem) {
    $p1 = $ctx.P1
    $confirmed = New-Object 'System.Collections.Generic.SortedSet[int]'
    $unconfirmed = New-Object 'System.Collections.Generic.List[int]'
    foreach ($p in $p1) { if ($confirmedRaw.Contains($p)) { [void]$confirmed.Add($p) } else { $unconfirmed.Add($p) } }

    $items = New-Object System.Collections.Generic.List[string]
    if ($ctx.Fallback) { $items.Add('discovery_fallback=top_ports') }
    if ($p1.Count -ge $SynProxyThreshold) { $items.Add("phase1_open_count=$($p1.Count) threshold=$SynProxyThreshold") }
    if ($confirmed.Count -eq 0) {
        $items.Add('phase1_open=' + (Join-Ports $p1))
        $status = 'BLOCK_SUSPECTED'
    } else {
        if ($unconfirmed.Count -gt 0) { $items.Add('unconfirmed=' + (Join-Ports $unconfirmed)) }
        $status = if ($p1.Count -ge $SynProxyThreshold) { 'SYNPROXY_SUSPECTED' } else { 'OK' }
    }
    if ($retryItem -ne '') { $items.Add($retryItem) }
    Complete-Host $ctx $status ($items -join '; ') $confirmed
}

function Get-PhaseLabel($ctx) {
    switch ($ctx.Phase) {
        'p0t' { return 'phase0' }
        'p2r' { return 'retry' }
        default { return 'phase' + $ctx.Phase.Substring(1) }
    }
}

# failure of the current phase: SCAN_FAILED, except in the block retry (SPEC 4.4.1)
function Fail-Host($ctx, [string]$item) {
    if ($ctx.Phase -eq 'p2r') {
        Resolve-Host $ctx (New-Object 'System.Collections.Generic.SortedSet[int]') $item
    } else {
        Complete-Host $ctx 'SCAN_FAILED' $item @()
    }
}

# ---------- block retry wait file (SPEC 4.4.1) ----------
function Write-WaitFile($ctx) {
    $due = (Get-Epoch) + $BlockRetrySec
    $fb = if ($ctx.Fallback) { '1' } else { '0' }
    Write-FileAtomic (Join-Path $HostsDir "$($ctx.IP).wait") "due=$due`np1=$(Format-PortRanges $ctx.P1)`nfallback=$fb`n"
    return [pscustomobject]@{ IP = $ctx.IP; Due = $due; P1 = $ctx.P1; Fallback = $ctx.Fallback }
}

function Read-WaitFile([string]$ip) {
    $kv = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $HostsDir "$ip.wait"))) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $kv[$line.Substring(0, $i)] = $line.Substring($i + 1).Trim() }
    }
    if (-not ($kv.ContainsKey('due') -and $kv['due'] -match '^\d+$' -and $kv.ContainsKey('p1'))) {
        Write-Warn "${ip}: ignoring malformed wait file"; return $null
    }
    $p1 = Expand-PortRanges $kv['p1']
    if ($p1.Count -eq 0) { Write-Warn "${ip}: ignoring malformed wait file"; return $null }
    return [pscustomobject]@{ IP = $ip; Due = [int64]$kv['due']; P1 = $p1; Fallback = ($kv['fallback'] -eq '1') }
}

# start a naabu phase; on launch failure record it and return $false
function Enter-Phase($ctx, [string]$phase) {
    $ctx.Phase = $phase
    try {
        switch ($phase) {
            'p0t' { Start-Naabu $ctx '-tp 1000' $p1Flag $Rate }
            'p1'  { Start-Naabu $ctx "-p $Ports" $p1Flag $Rate }
            default {
                $pf = Join-Path $RawDir "$($ctx.IP).p2.ports"
                [IO.File]::WriteAllText($pf, (Format-PortRanges $ctx.P1) + "`n", $Utf8NoBom)
                $r = if ($phase -eq 'p2r') { $RetryRate } else { $Rate }
                Start-Naabu $ctx "-pf `"$pf`"" 'c' $r
            }
        }
        return $true
    } catch {
        Write-Warn "$($ctx.IP): cannot start naabu for $phase : $($_.Exception.Message)"
        Fail-Host $ctx "$(Get-PhaseLabel $ctx)_start_failed"
        return $false
    }
}

# ---------- resume ----------
$todo = New-Object System.Collections.Generic.Queue[string]
$waiting = New-Object System.Collections.Generic.List[object]   # hosts waiting for the block retry (SPEC 4.4.1)
$skipped = 0
foreach ($ip in $sortedHosts) {
    $statusFile = Join-Path $HostsDir "$ip.status"
    if (Test-Path -LiteralPath $statusFile) {
        $prev = [IO.File]::ReadAllText($statusFile)
        if (-not ($RetryFailed -and $prev.Split(',')[1] -eq 'SCAN_FAILED')) { $skipped++; continue }
        Remove-Item -LiteralPath $statusFile -Force
    }
    $waitFile = Join-Path $HostsDir "$ip.wait"
    if ($BlockRetrySec -gt 0 -and (Test-Path -LiteralPath $waitFile)) {
        $w = Read-WaitFile $ip
        if ($null -ne $w) { $waiting.Add($w); continue }
    }
    $todo.Enqueue($ip)
}
if ($skipped -gt 0) { Write-Log "resume: skipping $skipped finished host(s)" }
if ($waiting.Count -gt 0) { Write-Log "resume: $($waiting.Count) host(s) waiting for block retry" }

# ---------- main loop ----------
$active = New-Object System.Collections.Generic.List[object]
$slotFree = New-Object 'bool[]' $Concurrency
for ($i = 0; $i -lt $Concurrency; $i++) { $slotFree[$i] = $true }
$total = $todo.Count + $waiting.Count
$script:OpenTotal = 0
$finished = 0
$lastProgress = [DateTime]::UtcNow

function Remove-Ctx($ctx, [bool]$done = $true) {
    Close-Discovery $ctx
    $slotFree[$ctx.Slot] = $true
    [void]$active.Remove($ctx)
    if ($done) { $script:finished++ }
}

function New-Ctx([string]$ip, [int]$slot) {
    return [pscustomobject]@{
        IP = $ip; Phase = 'p0'; Slot = $slot; Started = [DateTime]::UtcNow; P1 = $null; Proc = $null; Fallback = $false
        Probes = $null; ProbeStart = $null; Packets = -1; Total = 0; LastProgress = [DateTime]::UtcNow
        MetricsReq = $null; MetricsAr = $null; LastPoll = [DateTime]::UtcNow
    }
}

function Write-Progress-Report {
    $now = [DateTime]::UtcNow
    Write-Host ("progress: {0}/{1} hosts done, confirmed open ports so far: {2}, scanning: {3}, waiting for block retry: {4}" -f `
        ($script:finished + $skipped), ($total + $skipped), $script:OpenTotal, $active.Count, $waiting.Count)
    foreach ($ctx in $active.ToArray()) {
        $line = "  {0} {1} elapsed={2}s" -f $ctx.IP, (Get-PhaseLabel $ctx), [int]($now - $ctx.Started).TotalSeconds
        if ($ctx.Phase -ne 'p0') {
            if ($ctx.Packets -ge 0) {
                $line += " packets=$($ctx.Packets)/$($ctx.Total)"
                if ($ctx.Total -gt 0) { $line += (" ({0:0.0}%)" -f ([Math]::Min(100, 100.0 * $ctx.Packets / $ctx.Total))) }
            } else { $line += ' packets=n/a' }
        }
        if ($null -ne $ctx.P1) { $line += " phase1_open=$($ctx.P1.Count)" }
        Write-Host $line
    }
    $epoch = Get-Epoch
    foreach ($w in $waiting.ToArray()) {
        Write-Host ("  {0} retry_wait remaining={1}s" -f $w.IP, [Math]::Max(0, $w.Due - $epoch))
    }
}

while ($todo.Count -gt 0 -or $active.Count -gt 0 -or $waiting.Count -gt 0) {
    while ($active.Count -lt $Concurrency) {
        # due block retries go before new hosts
        $epoch = Get-Epoch
        $w = $null
        foreach ($cand in $waiting) { if ($cand.Due -le $epoch) { $w = $cand; break } }
        if ($null -eq $w -and $todo.Count -eq 0) { break }
        $slot = [Array]::IndexOf($slotFree, $true)
        $slotFree[$slot] = $false
        if ($null -ne $w) {
            [void]$waiting.Remove($w)
            $ctx = New-Ctx $w.IP $slot
            $ctx.P1 = $w.P1; $ctx.Fallback = $w.Fallback
            $active.Add($ctx)
            Write-Log "block retry start $($w.IP) rate=$RetryRate"
            if (-not (Enter-Phase $ctx 'p2r')) { Remove-Ctx $ctx }
            continue
        }
        $ip = $todo.Dequeue()
        $ctx = New-Ctx $ip $slot
        $active.Add($ctx)
        Write-Log "start $ip"
        if ($NoDiscovery) {
            if (-not (Enter-Phase $ctx 'p1')) { Remove-Ctx $ctx }
        } else {
            Start-Discovery $ctx
        }
    }

    Start-Sleep -Milliseconds 200
    $now = [DateTime]::UtcNow

    foreach ($ctx in $active.ToArray()) {
        $elapsed = ($now - $ctx.Started).TotalSeconds

        if ($ctx.Phase -eq 'p0') {
            $d = Test-Discovery $ctx
            if ($d -eq 'pending') {
                if ($elapsed -ge $HostTimeoutSec) { Complete-Host $ctx 'SCAN_FAILED' 'phase0_timeout' @(); Remove-Ctx $ctx }
                continue
            }
            Close-Discovery $ctx
            # no answer: confirm with the top 1000 ports before HOST_DOWN (SPEC 4.2)
            $next = if ($d -eq 'down') { 'p0t' } else { 'p1' }
            if (-not (Enter-Phase $ctx $next)) { Remove-Ctx $ctx }
            continue
        }

        if (-not $ctx.Proc.HasExited) {
            Update-Metrics $ctx
            if ($elapsed -ge $HostTimeoutSec) {
                Stop-Tree $ctx.Proc
                Fail-Host $ctx "$(Get-PhaseLabel $ctx)_timeout"
                Remove-Ctx $ctx
            } elseif ($StallTimeoutSec -gt 0 -and $ctx.Packets -ge 0 -and
                      ($now - $ctx.LastProgress).TotalSeconds -ge $StallTimeoutSec) {
                Stop-Tree $ctx.Proc
                Fail-Host $ctx "$(Get-PhaseLabel $ctx)_stalled=${StallTimeoutSec}s"
                Remove-Ctx $ctx
            }
            continue
        }

        $ctx.Proc.WaitForExit()
        $code = $ctx.Proc.ExitCode
        if ($code -ne 0) {
            Fail-Host $ctx "$(Get-PhaseLabel $ctx)_exit=${code}"
            Remove-Ctx $ctx
            continue
        }
        switch ($ctx.Phase) {
            'p0t' {
                $top = Read-OpenPorts (Join-Path $RawDir "$($ctx.IP).p0t.txt") $ctx.IP
                if ($top.Count -eq 0) {
                    Complete-Host $ctx 'HOST_DOWN' "no_response_ports=$($DiscPortList.Count); top_ports_open=0" @()
                    Remove-Ctx $ctx
                } else {
                    Write-Log "$($ctx.IP): no discovery answer but $($top.Count) top port(s) open; full scan follows"
                    $ctx.Fallback = $true
                    if (-not (Enter-Phase $ctx 'p1')) { Remove-Ctx $ctx }
                }
            }
            'p1' {
                $ctx.P1 = Read-OpenPorts (Join-Path $RawDir "$($ctx.IP).p1.txt") $ctx.IP
                if ($ctx.P1.Count -eq 0) {
                    $det = if ($ctx.Fallback) { 'discovery_fallback=top_ports' } else { '' }
                    Complete-Host $ctx 'NO_OPEN' $det @()
                    Remove-Ctx $ctx
                } elseif (-not (Enter-Phase $ctx 'p2')) { Remove-Ctx $ctx }
            }
            'p2' {
                $p2 = Read-OpenPorts (Join-Path $RawDir "$($ctx.IP).p2.txt") $ctx.IP
                $hit = $false
                foreach ($p in $ctx.P1) { if ($p2.Contains($p)) { $hit = $true; break } }
                if (-not $hit -and $BlockRetrySec -gt 0) {
                    $waiting.Add((Write-WaitFile $ctx))
                    Write-Log "block retry: $($ctx.IP) in ${BlockRetrySec}s"
                    Remove-Ctx $ctx $false
                } else {
                    Resolve-Host $ctx $p2 ''
                    Remove-Ctx $ctx
                }
            }
            'p2r' {
                $p2 = Read-OpenPorts (Join-Path $RawDir "$($ctx.IP).p2r.txt") $ctx.IP
                $hit = $false
                foreach ($p in $ctx.P1) { if ($p2.Contains($p)) { $hit = $true; break } }
                Resolve-Host $ctx $p2 $(if ($hit) { 'retry_confirmed' } else { 'retry_failed' })
                Remove-Ctx $ctx
            }
        }
    }

    if ($ProgressIntervalSec -gt 0 -and ($now - $lastProgress).TotalSeconds -ge $ProgressIntervalSec) {
        $lastProgress = $now
        Write-Progress-Report
    }
}

# ---------- build final outputs ----------
$openSb = New-Object System.Text.StringBuilder
$statusSb = New-Object System.Text.StringBuilder
$recheckSb = New-Object System.Text.StringBuilder
[void]$openSb.Append("IP,Port`n")
[void]$statusSb.Append("IP,Status,OpenCount,Detail`n")
$missing = 0
foreach ($ip in $sortedHosts) {
    $sf = Join-Path $HostsDir "$ip.status"
    $pf = Join-Path $HostsDir "$ip.ports"
    if (-not (Test-Path -LiteralPath $sf) -or -not (Test-Path -LiteralPath $pf)) { $missing++; continue }
    $statusLine = [IO.File]::ReadAllText($sf)
    [void]$statusSb.Append($statusLine)
    [void]$openSb.Append([IO.File]::ReadAllText($pf))
    $f = $statusLine.TrimEnd("`n").Split(',')
    if ($f[1] -eq 'BLOCK_SUSPECTED' -or
        ($f[1] -eq 'SCAN_FAILED' -and ($f[3] -like '*_timeout*' -or $f[3] -like '*_stalled=*'))) {
        [void]$recheckSb.Append("$ip`n")
    }
}
Write-FileAtomic (Join-Path $OutDir 'open_ports.csv') $openSb.ToString()
Write-FileAtomic (Join-Path $OutDir 'host_status.csv') $statusSb.ToString()
Write-FileAtomic (Join-Path $OutDir 'recheck_targets.txt') $recheckSb.ToString()
if ($missing -gt 0) { Write-Warn "$missing host(s) have no result" }
Write-Log "finished scanned=$finished skipped=$skipped output=$OutDir"
exit 0
