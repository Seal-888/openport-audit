<#
.SYNOPSIS
Runs openport-audit on a schedule, keeps the known exposure state, and reports and mails only what changed.

.DESCRIPTION
Follows docs/SPEC.md section 12 and docs/MONITOR.md. The Linux version is linux/openport-monitor.sh;
both write byte-identical state files and reports.

Exit codes: 0 ok, 1 unapproved NEW_OPEN, 2 config or input error,
3 scan failed (state not updated), 4 another run holds the lock.

.EXAMPLE
.\openport-monitor.ps1 -Root D:\openport-monitor -Mode wellknown
#>
param(
    [string]$Root,
    [string]$Mode,
    [string]$Today
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$Utf8 = New-Object System.Text.UTF8Encoding $false
$Inv = [Globalization.CultureInfo]::InvariantCulture

function Fail-Config([string]$msg) { [Console]::Error.WriteLine("openport-monitor: $msg"); exit 2 }
function Full-Path([string]$p) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p) }

if ([string]::IsNullOrEmpty($Root) -or [string]::IsNullOrEmpty($Mode)) {
    [Console]::Error.WriteLine('Usage: openport-monitor.ps1 -Root <dir> -Mode wellknown|full [-Today yyyy-MM-dd]')
    exit 2
}
if ($Mode -cne 'wellknown' -and $Mode -cne 'full') { Fail-Config 'Mode must be wellknown or full' }
if (-not (Test-Path -LiteralPath $Root -PathType Container)) { Fail-Config "not a folder: $Root" }
$Root = (Resolve-Path -LiteralPath $Root).ProviderPath.TrimEnd('\')

function Test-Date([string]$d) {
    if ($d -cnotmatch '^\d{4}-\d{2}-\d{2}$') { return $false }
    $x = [DateTime]::MinValue
    return [DateTime]::TryParseExact($d, 'yyyy-MM-dd', $Inv, [Globalization.DateTimeStyles]::None, [ref]$x)
}
function To-Date([string]$d) { [DateTime]::ParseExact($d, 'yyyy-MM-dd', $Inv) }
function Add-Days([string]$d, [int]$n) { (To-Date $d).AddDays($n).ToString('yyyy-MM-dd', $Inv) }
if ([string]::IsNullOrEmpty($Today)) { $Today = (Get-Date).ToString('yyyy-MM-dd', $Inv) }
if (-not (Test-Date $Today)) { Fail-Config 'Today must be a valid yyyy-MM-dd date' }
$Day = $Today.Replace('-', '')

$LogFile = Join-Path $Root 'monitor.log'
function Log([string]$msg) {
    $line = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss', $Inv) + ' ' + $msg
    [IO.File]::AppendAllText($LogFile, $line + "`n", $Utf8)
    [Console]::Out.WriteLine($msg)
}
function Write-Lf([string]$path, $lines) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($l in $lines) { [void]$sb.Append($l).Append("`n") }
    [IO.File]::WriteAllText($path, $sb.ToString(), $Utf8)
}

# ---------- configuration (monitor.conf) ----------
$C = [ordered]@{
    targets = 'targets.txt'; naabu = 'naabu'; rate = '300'; concurrency = '5'; scan_type = 'auto'; discovery = 'on'
    block_retry_minutes = '5'; host_timeout = '1800'; metrics_port = '63636'; progress_interval = '60'
    wellknown_ports = '1-1023'; stale_days = '7'; runs_keep_days = '90'; reports_keep_days = '365'
    scanner_exception = 'unknown'; mail = 'none'; mail_from = ''; mail_to = ''; smtp_host = ''; smtp_port = '587'
    smtp_tls = 'starttls'; smtp_user = ''; smtp_password_env = 'OPENPORT_SMTP_PASSWORD'
    sendmail_path = 'sendmail'; mail_file_dir = 'mail_sent'
}
$ConfPath = Join-Path $Root 'monitor.conf'
if (-not (Test-Path -LiteralPath $ConfPath -PathType Leaf)) { Fail-Config "missing $ConfPath" }
$n = 0
foreach ($line in [IO.File]::ReadAllLines($ConfPath, $Utf8)) {
    $n++
    if ($line -match '^\s*(#.*)?$') { continue }
    if ($line -cnotmatch '^\s*([a-z_]+)\s*=\s*(.*?)\s*$') { Fail-Config "monitor.conf:${n}: expected key = value" }
    $k = $Matches[1]; $v = $Matches[2]
    if (-not $C.Contains($k)) { Fail-Config "monitor.conf:${n}: unknown key '$k'" }
    $C[$k] = $v
}
function Need-Int([string]$k, [int]$lo, [int]$hi) {
    $v = $C[$k]
    if ($v -cnotmatch '^\d{1,9}$' -or [int]$v -lt $lo -or [int]$v -gt $hi) { Fail-Config "monitor.conf: $k must be $lo-$hi" }
}
function Test-Ranges([string]$s) {
    if ($s -cnotmatch '^\d+(-\d+)?(,\d+(-\d+)?)*$') { return $false }
    foreach ($part in $s.Split(',')) {
        $ab = $part.Split('-'); $a = [long]$ab[0]; $b = [long]$ab[$ab.Count - 1]
        if ($a -lt 1 -or $b -gt 65535 -or $a -gt $b) { return $false }
    }
    return $true
}
Need-Int 'rate' 1 100000; Need-Int 'concurrency' 1 1000; Need-Int 'host_timeout' 1 604800
Need-Int 'progress_interval' 0 86400; Need-Int 'stale_days' 1 3650; Need-Int 'runs_keep_days' 1 36500
Need-Int 'reports_keep_days' 1 36500; Need-Int 'smtp_port' 1 65535
$mp = $C['metrics_port']
if ($mp -cnotmatch '^\d{1,5}$' -or ([int]$mp -ne 0 -and ([int]$mp -lt 1024 -or [int]$mp -gt 65000))) { Fail-Config 'monitor.conf: metrics_port must be 0 or 1024-65000' }
if ($C['block_retry_minutes'] -cnotmatch '^\d+(\.\d+)?$') { Fail-Config 'monitor.conf: block_retry_minutes must be a number' }
if (@('auto', 'syn', 'connect') -cnotcontains $C['scan_type']) { Fail-Config 'monitor.conf: scan_type must be auto, syn or connect' }
if (@('on', 'off') -cnotcontains $C['discovery']) { Fail-Config 'monitor.conf: discovery must be on or off' }
if (@('yes', 'no', 'unknown') -cnotcontains $C['scanner_exception']) { Fail-Config 'monitor.conf: scanner_exception must be yes, no or unknown' }
if (-not (Test-Ranges $C['wellknown_ports'])) { Fail-Config 'monitor.conf: wellknown_ports must be ranges like 1-1023' }
switch -CaseSensitive ($C['mail']) {
    'none' { }
    'file' { }
    'sendmail' { Fail-Config 'monitor.conf: mail = sendmail is not available on Windows (use smtp or file)' }
    'smtp' {
        if ($C['mail_from'] -eq '' -or $C['mail_to'] -eq '') { Fail-Config 'monitor.conf: mail = smtp needs mail_from and mail_to' }
        if ($C['smtp_host'] -eq '') { Fail-Config 'monitor.conf: mail = smtp needs smtp_host' }
        if (@('starttls', 'implicit', 'none') -cnotcontains $C['smtp_tls']) { Fail-Config 'monitor.conf: smtp_tls must be starttls, implicit or none' }
        if ($C['smtp_tls'] -ceq 'implicit') { Fail-Config 'monitor.conf: smtp_tls = implicit (port 465) is not supported by the Windows mail client; use starttls' }
        if ($C['smtp_password_env'] -cnotmatch '^[A-Za-z_][A-Za-z0-9_]*$') { Fail-Config 'monitor.conf: smtp_password_env must be a variable name' }
        if ($C['smtp_user'] -ne '' -and [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($C['smtp_password_env']))) {
            Fail-Config "environment variable $($C['smtp_password_env']) is empty (SMTP password)"
        }
    }
    default { Fail-Config 'monitor.conf: mail must be none, file, sendmail or smtp' }
}
function Abs-Path([string]$p) { if ([IO.Path]::IsPathRooted($p)) { return $p } return (Join-Path $Root $p) }
$Targets = Abs-Path $C['targets']
if (-not (Test-Path -LiteralPath $Targets -PathType Leaf)) { Fail-Config "targets file not found: $Targets" }
$MailDir = Abs-Path $C['mail_file_dir']

$StateDir = Join-Path $Root 'state'; $RunsDir = Join-Path $Root 'runs'
$ReportsDir = Join-Path $Root 'reports'; $Outbox = Join-Path $Root 'outbox'
$KP = Join-Path $StateDir 'known_ports.csv'; $KH = Join-Path $StateDir 'known_hosts.csv'
$LS = Join-Path $StateDir 'last_summary.txt'; $Allow = Join-Path $Root 'allowlist.csv'
$KPHead = 'IP,Port,FirstSeen,LastSeen,LastChecked,State,UnverifiedSince,Approved'
$KHHead = 'IP,Status,LastChecked'
$ALHead = 'IP,Port,Owner,Reason,Expires'
$EVHead = 'Date,IP,Port,Event,Approved,Detail'
foreach ($d in @($StateDir, $RunsDir, $ReportsDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

# ---------- input files ----------
$Known = @('OK', 'NO_OPEN', 'HOST_DOWN', 'BLOCK_SUSPECTED', 'SYNPROXY_SUSPECTED', 'SCAN_FAILED')
function Test-IPv4([string]$ip) {
    $a = $ip.Split('.')
    if ($a.Count -ne 4) { return $false }
    foreach ($o in $a) { if ($o -cnotmatch '^(0|[1-9][0-9]?[0-9]?)$' -or [int]$o -gt 255) { return $false } }
    return $true
}
function Test-Port([string]$p) { return ($p -cmatch '^[1-9][0-9]{0,4}$' -and [int]$p -le 65535) }
function Is-Full([string]$s) { return ($s -ceq 'OK' -or $s -ceq 'SYNPROXY_SUSPECTED') }
# Reads a CSV with the given header. Missing file = header only. Returns @(@{Line; Fields}) for non-empty rows.
function Read-Csv([string]$path, [string]$head, [int]$nf, [bool]$mustExist) {
    $rows = New-Object System.Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        if ($mustExist) { Fail-Input "${path}: missing" }
        return , $rows
    }
    $lines = [IO.File]::ReadAllLines($path, $Utf8)
    if ($lines.Count -eq 0 -or $lines[0] -cne $head) { Fail-Input "${path}:1: header must be $head" }
    for ($i = 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -eq '') { continue }
        $f = $lines[$i].Split(',')
        if ($nf -gt 0 -and $f.Count -ne $nf) { Fail-Input "${path}:$($i + 1): expected $nf fields" }
        $rows.Add(@{ At = "${path}:$($i + 1)"; F = $f })
    }
    return , $rows
}
$script:InputError = $false
function Fail-Input([string]$msg) { [Console]::Error.WriteLine($msg); throw 'INPUT_ERROR' }

function Load-State {
    $s = @{ AL = @{}; K = @{}; KPorts = @{}; KHost = @{}; HSt = @{} }
    foreach ($r in (Read-Csv $Allow $ALHead 0 $false)) {
        $f = $r.F
        if ($f.Count -ne 5) { Fail-Input "$($r.At): expected 5 fields (no commas inside Owner or Reason)" }
        if (-not (Test-IPv4 $f[0])) { Fail-Input "$($r.At): invalid IPv4 '$($f[0])'" }
        if (-not (Test-Port $f[1])) { Fail-Input "$($r.At): invalid port '$($f[1])'" }
        if ($f[4] -ne '' -and -not (Test-Date $f[4])) { Fail-Input "$($r.At): Expires must be empty or YYYY-MM-DD" }
        $k = "$($f[0]) $([int]$f[1])"
        if ($s.AL.ContainsKey($k)) { Fail-Input "$($r.At): duplicate entry $($f[0]),$($f[1])" }
        $s.AL[$k] = $f[4]
    }
    foreach ($r in (Read-Csv $KP $KPHead 8 $false)) {
        $f = $r.F
        if (-not (Test-IPv4 $f[0]) -or -not (Test-Port $f[1])) { Fail-Input "$($r.At): invalid IP or port" }
        if (-not (Test-Date $f[2]) -or -not (Test-Date $f[3]) -or -not (Test-Date $f[4])) { Fail-Input "$($r.At): invalid date" }
        if ($f[5] -ceq 'OPEN' -and $f[6] -ne '') { Fail-Input "$($r.At): UnverifiedSince must be empty for OPEN" }
        if ($f[5] -ceq 'UNVERIFIED' -and -not (Test-Date $f[6])) { Fail-Input "$($r.At): invalid UnverifiedSince" }
        if ($f[5] -cne 'OPEN' -and $f[5] -cne 'UNVERIFIED') { Fail-Input "$($r.At): State must be OPEN or UNVERIFIED" }
        if ($f[7] -cne 'Y' -and $f[7] -cne 'N') { Fail-Input "$($r.At): Approved must be Y or N" }
        $p = [int]$f[1]; $k = "$($f[0]) $p"
        if ($s.K.ContainsKey($k)) { Fail-Input "$($r.At): duplicate entry $($f[0]),$($f[1])" }
        $s.K[$k] = @{ First = $f[2]; Last = $f[3]; Chk = $f[4]; State = $f[5]; Since = $f[6]; Ap = $f[7] }
        if (-not $s.KPorts.ContainsKey($f[0])) { $s.KPorts[$f[0]] = New-Object System.Collections.Generic.List[int] }
        $s.KPorts[$f[0]].Add($p); $s.KHost[$f[0]] = 1
    }
    foreach ($r in (Read-Csv $KH $KHHead 3 $false)) {
        $f = $r.F
        if (-not (Test-IPv4 $f[0])) { Fail-Input "$($r.At): invalid IPv4 '$($f[0])'" }
        if ($Known -cnotcontains $f[1]) { Fail-Input "$($r.At): unknown status '$($f[1])'" }
        if (-not (Test-Date $f[2])) { Fail-Input "$($r.At): invalid date" }
        if ($s.HSt.ContainsKey($f[0])) { Fail-Input "$($r.At): duplicate host $($f[0])" }
        $s.HSt[$f[0]] = $f[1]; $s.KHost[$f[0]] = 1
    }
    return $s
}

# ---------- lock ----------
$Lock = Join-Path $Root 'monitor.lock'
function Try-Lock {
    try {
        $fs = [IO.File]::Open($Lock, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        $b = $Utf8.GetBytes("$PID`n"); $fs.Write($b, 0, $b.Length); $fs.Close()
        return $true
    } catch { return $false }
}
function Take-Lock {
    if (Try-Lock) { return $true }
    $text = ''
    try { $text = ([IO.File]::ReadAllText($Lock)).Trim() } catch { }
    if ($text -match '^\d+$' -and (Get-Process -Id ([int]$text) -ErrorAction SilentlyContinue)) { return $false }
    Log "removing stale lock (pid $(if ($text) { $text } else { 'unknown' }))"
    Remove-Item -LiteralPath $Lock -Force -ErrorAction SilentlyContinue
    return (Try-Lock)
}

try {
    $State = Load-State
} catch {
    if ("$_" -eq 'INPUT_ERROR') { exit 2 }
    throw
}

if (-not (Take-Lock)) {
    Log "skipped: another run holds $Lock"
    exit 4
}
$script:ExitCode = 0
try {
    # ---------- mail ----------
    $script:MailSeq = 0
    function Queue-Mail([string]$subject, [string]$body, [string]$attach) {
        if ($C['mail'] -ceq 'none') { return }
        New-Item -ItemType Directory -Force -Path $Outbox | Out-Null
        $script:MailSeq++
        $f = Join-Path $Outbox "$($script:RunId)_$($script:MailSeq).msg"
        $t = "Subject: $subject`n"
        if ($attach) { $t += "Attach: $attach`n" }
        [IO.File]::WriteAllText("$f.tmp", $t + "`n" + $body, $Utf8)
        Move-Item -LiteralPath "$f.tmp" -Destination $f -Force
    }
    function Send-One([string]$file) {
        if ($C['mail'] -ceq 'file') {
            New-Item -ItemType Directory -Force -Path $MailDir | Out-Null
            Move-Item -LiteralPath $file -Destination (Join-Path $MailDir (Split-Path -Leaf $file)) -Force
            return
        }
        $text = [IO.File]::ReadAllText($file, $Utf8)
        $cut = $text.IndexOf("`n`n")
        $subject = ''; $attach = ''
        foreach ($h in $text.Substring(0, $cut).Split("`n")) {
            if ($h.StartsWith('Subject: ')) { $subject = $h.Substring(9) }
            if ($h.StartsWith('Attach: ')) { $attach = $h.Substring(8) }
        }
        $m = New-Object System.Net.Mail.MailMessage
        $client = New-Object System.Net.Mail.SmtpClient($C['smtp_host'], [int]$C['smtp_port'])
        try {
            $m.From = New-Object System.Net.Mail.MailAddress($C['mail_from'])
            foreach ($to in $C['mail_to'].Split(',')) { if ($to.Trim() -ne '') { $m.To.Add($to.Trim()) } }
            $m.Subject = $subject; $m.SubjectEncoding = [Text.Encoding]::UTF8
            $m.Body = $text.Substring($cut + 2); $m.BodyEncoding = [Text.Encoding]::UTF8
            if ($attach -ne '' -and (Test-Path -LiteralPath (Join-Path $Root $attach))) {
                [void]$m.Attachments.Add((New-Object System.Net.Mail.Attachment((Join-Path $Root $attach), 'text/csv')))
            }
            $client.EnableSsl = ($C['smtp_tls'] -ceq 'starttls'); $client.Timeout = 120000
            if ($C['smtp_user'] -ne '') {
                # The password comes only from the environment and is never written anywhere.
                $client.Credentials = New-Object System.Net.NetworkCredential($C['smtp_user'], [Environment]::GetEnvironmentVariable($C['smtp_password_env']))
            }
            $client.Send($m)
        } finally { $m.Dispose(); $client.Dispose() }
        Remove-Item -LiteralPath $file -Force
    }
    function Deliver-Mail {
        if ($C['mail'] -ceq 'none' -or -not (Test-Path -LiteralPath $Outbox)) { return }
        $names = @(Get-ChildItem -LiteralPath $Outbox -Filter '*.msg' -File | ForEach-Object { $_.Name })
        [Array]::Sort($names, [StringComparer]::Ordinal)
        foreach ($nm in $names) {
            try {
                Send-One (Join-Path $Outbox $nm)
                Log "mail sent: $nm ($($C['mail']))"
            } catch {
                $err = $_.Exception.Message
                if ($_.Exception.InnerException) { $err += ' ' + $_.Exception.InnerException.Message }
                Log "mail send failed, kept in outbox for the next run: ${nm}: $($err -replace '\s+', ' ')"
                return
            }
        }
    }
    function Cleanup-Old {
        $cutRuns = (Add-Days $Today (-[int]$C['runs_keep_days'])).Replace('-', '')
        $cutReports = (Add-Days $Today (-[int]$C['reports_keep_days'])).Replace('-', '')
        foreach ($d in @(Get-ChildItem -LiteralPath $RunsDir -Directory)) {
            if ($d.Name -cmatch '^\d{8}_' -and [string]::CompareOrdinal($d.Name, $cutRuns) -lt 0) {
                Remove-Item -LiteralPath $d.FullName -Recurse -Force; Log "removed old run $($d.Name)"
            }
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $ReportsDir -File)) {
            if ($f.Name -cmatch '^\d{8}_' -and [string]::CompareOrdinal($f.Name, $cutReports) -lt 0) {
                Remove-Item -LiteralPath $f.FullName -Force; Log "removed old report $($f.Name)"
            }
        }
    }

    # ---------- run folder and scan range ----------
    $script:RunId = "${Day}_$Mode"
    $k = 1
    while (Test-Path -LiteralPath (Join-Path $RunsDir $script:RunId)) { $k++; $script:RunId = "${Day}_${Mode}_$k" }
    $RunId = $script:RunId
    $Run = Join-Path $RunsDir $RunId
    New-Item -ItemType Directory -Path $Run | Out-Null

    function Compress-Ports($set) {
        $list = New-Object System.Collections.Generic.List[int]
        foreach ($p in $set) { $list.Add([int]$p) }
        $list.Sort()
        $parts = New-Object System.Collections.Generic.List[string]
        $i = 0
        while ($i -lt $list.Count) {
            $a = $list[$i]; $b = $a
            while ($i + 1 -lt $list.Count -and $list[$i + 1] -eq $b + 1) { $i++; $b = $list[$i] }
            if ($a -eq $b) { $parts.Add("$a") } else { $parts.Add("$a-$b") }
            $i++
        }
        return ($parts -join ',')
    }
    if ($Mode -ceq 'full') {
        $Ports = '1-65535'
    } else {
        $set = New-Object 'System.Collections.Generic.HashSet[int]'
        foreach ($part in $C['wellknown_ports'].Split(',')) {
            $ab = $part.Split('-')
            for ($p = [int]$ab[0]; $p -le [int]$ab[$ab.Count - 1]; $p++) { [void]$set.Add($p) }
        }
        foreach ($kk in $State.K.Keys) { [void]$set.Add([int]$kk.Split(' ')[1]) }
        $Ports = Compress-Ports $set
    }
    $Ranges = @(foreach ($part in $Ports.Split(',')) { $ab = $part.Split('-'); , @([int]$ab[0], [int]$ab[$ab.Count - 1]) })
    function In-Scan([int]$p) { foreach ($r in $Ranges) { if ($p -ge $r[0] -and $p -le $r[1]) { return $true } } return $false }
    Log "start $RunId mode=$Mode ports=$Ports"

    function Fail-Run([string]$reason) {
        Log "MONITOR_FAILED ${RunId}: $reason (state not updated)"
        Queue-Mail '[openport] 점검 실패' ("점검 실패: $Today $Mode`n사유: $reason`n상태 파일은 갱신하지 않았습니다. 실행 폴더: runs/$RunId`n") ''
        Deliver-Mail
        Cleanup-Old
        $script:ExitCode = 3
        throw 'RUN_FAILED'
    }

    # ---------- scan ----------
    $audit = Join-Path $PSScriptRoot 'openport-audit.ps1'
    $q = { param($s) '"' + $s + '"' }
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (& $q $audit), '-InputFile', (& $q $Targets), '-OutDir', (& $q $Run),
        '-NaabuPath', (& $q $C['naabu']), '-Rate', $C['rate'], '-Concurrency', $C['concurrency'], '-ScanType', $C['scan_type'],
        '-BlockRetryMinutes', $C['block_retry_minutes'], '-HostTimeoutSec', $C['host_timeout'], '-MetricsBasePort', $C['metrics_port'],
        '-ProgressIntervalSec', $C['progress_interval'], '-Ports', $Ports)
    if ($C['discovery'] -ceq 'off') { $a += '-NoDiscovery' }
    try {
        $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $a -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput (Join-Path $Run 'audit_console.txt') -RedirectStandardError (Join-Path $Run 'audit_console.err')
        $rc = $proc.ExitCode
    } catch { $rc = -1 }
    if ($rc -ne 0) { Fail-Run "openport-audit exit code $rc" }
    foreach ($nm in @('host_status.csv', 'open_ports.csv')) { if (-not (Test-Path -LiteralPath (Join-Path $Run $nm))) { Fail-Run "missing $nm" } }
    try {
        $hsRows = Read-Csv (Join-Path $Run 'host_status.csv') 'IP,Status,OpenCount,Detail' 4 $true
        $opRows = Read-Csv (Join-Path $Run 'open_ports.csv') 'IP,Port' 2 $true
        foreach ($r in $hsRows) {
            if (-not (Test-IPv4 $r.F[0])) { Fail-Input "$($r.At): invalid IPv4 '$($r.F[0])'" }
            if ($Known -cnotcontains $r.F[1]) { Fail-Input "$($r.At): unknown status '$($r.F[1])'" }
        }
    } catch {
        if ("$_" -eq 'INPUT_ERROR') { Log 'input error (see the message above); state not updated'; $script:ExitCode = 2; throw 'RUN_FAILED' }
        throw
    }
    if ($hsRows.Count -eq 0) { Fail-Run 'no hosts in host_status.csv' }
    if (@($hsRows | Where-Object { $_.F[1] -ceq 'SCAN_FAILED' }).Count -eq $hsRows.Count) { Fail-Run 'every host is SCAN_FAILED' }

    # ---------- compare with the known state ----------
    $RSt = @{}; $Unc = @{}; $RP = @{}; $RPorts = @{}
    foreach ($r in $hsRows) {
        $ip = $r.F[0]; $RSt[$ip] = $r.F[1]; $RPorts[$ip] = New-Object System.Collections.Generic.List[int]
        foreach ($item in ($r.F[3] -split '; ')) {
            if ($item.StartsWith('unconfirmed=', [StringComparison]::Ordinal)) {
                foreach ($p in $item.Substring(12).Split(' ')) { if ($p -ne '') { $Unc["$ip $([int]$p)"] = 1 } }
            }
        }
    }
    foreach ($r in $opRows) {
        $ip = $r.F[0]
        if ((Test-Port $r.F[1]) -and $RSt.ContainsKey($ip) -and -not $RP.ContainsKey("$ip $([int]$r.F[1])")) {
            $RP["$ip $([int]$r.F[1])"] = 1; $RPorts[$ip].Add([int]$r.F[1])
        }
    }
    function Ip-Key([string]$ip, [int]$p) {
        $o = $ip.Split('.')
        return (([uint64]$o[0] * 16777216 + [uint64]$o[1] * 65536 + [uint64]$o[2] * 256 + [uint64]$o[3]) * 65536) + [uint64]$p
    }
    $Ev = New-Object System.Collections.Generic.List[object]
    $NewKP = New-Object System.Collections.Generic.List[object]
    $NewKH = New-Object System.Collections.Generic.List[object]
    $script:Unapproved = 0
    function Add-Ev([string]$ip, [int]$p, [string]$e, [string]$ap, [string]$det) {
        $ps = if ($p -eq 0) { '' } else { "$p" }
        $Ev.Add([pscustomobject]@{ Key = (Ip-Key $ip $p); Line = "$Today,$ip,$ps,$e,$ap,$det" })
        if ($e -ceq 'NEW_OPEN' -and $ap -ceq 'N') { $script:Unapproved++ }
    }
    function Add-KP([string]$ip, [int]$p, $first, $last, $chk, $st, $since, $ap) {
        $NewKP.Add([pscustomobject]@{ Key = (Ip-Key $ip $p); Line = "$ip,$p,$first,$last,$chk,$st,$since,$ap" })
    }
    function Is-Approved([string]$ip, [int]$p) {
        $k = "$ip $p"
        if (-not $State.AL.ContainsKey($k)) { return $false }
        $x = $State.AL[$k]
        return ($x -eq '' -or [string]::CompareOrdinal($x, $Today) -ge 0)
    }
    $stale = [int]$C['stale_days']
    $verified = 0; $unverifiable = 0
    foreach ($ip in @($State.KHost.Keys)) {
        if (-not $RSt.ContainsKey($ip)) {
            $prevSt = if ($State.HSt.ContainsKey($ip)) { $State.HSt[$ip] } else { 'unknown' }
            $cnt = if ($State.KPorts.ContainsKey($ip)) { $State.KPorts[$ip].Count } else { 0 }
            Add-Ev $ip 0 'MISSING_HOST' '' "previous_status=$prevSt; removed_ports=$cnt"
        }
    }
    foreach ($ip in @($RSt.Keys)) {
        $sb = $RSt[$ip]
        if (Is-Full $sb) { $verified++ } else { $unverifiable++ }
        if (-not $State.HSt.ContainsKey($ip)) { Add-Ev $ip 0 'NEW_HOST' '' "status=$sb" }
        elseif ($State.HSt[$ip] -cne $sb) { Add-Ev $ip 0 'HOST_STATUS_CHANGED' '' "previous_status=$($State.HSt[$ip]); current_status=$sb" }
        $NewKH.Add([pscustomobject]@{ Key = (Ip-Key $ip 0); Line = "$ip,$sb,$Today" })
        $all = New-Object 'System.Collections.Generic.HashSet[int]'
        if ($State.KPorts.ContainsKey($ip)) { foreach ($p in $State.KPorts[$ip]) { [void]$all.Add($p) } }
        foreach ($p in $RPorts[$ip]) { [void]$all.Add($p) }
        foreach ($p in $all) {
            $k = "$ip $p"
            $kn = $State.K.ContainsKey($k)
            $o = if ($kn) { $State.K[$k] } else { $null }
            if (-not (In-Scan $p)) {
                if ($kn) { Add-KP $ip $p $o.First $o.Last $o.Chk $o.State $o.Since $o.Ap }
                continue
            }
            $ap = if (Is-Approved $ip $p) { 'Y' } else { 'N' }
            if ($RP.ContainsKey($k)) {
                if (-not $kn) { Add-Ev $ip $p 'NEW_OPEN' $ap ''; Add-KP $ip $p $Today $Today $Today 'OPEN' '' $ap }
                elseif ($o.State -ceq 'UNVERIFIED') {
                    Add-Ev $ip $p 'REVERIFIED' $ap "unverified_since=$($o.Since)"
                    Add-KP $ip $p $o.First $Today $Today 'OPEN' '' $ap
                } else {
                    if ($o.Ap -ceq 'Y' -and $ap -ceq 'N') {
                        Add-Ev $ip $p 'NEW_OPEN' 'N' $(if ($State.AL.ContainsKey($k)) { 'approval_expired' } else { 'approval_removed' })
                    }
                    Add-KP $ip $p $o.First $Today $Today 'OPEN' '' $ap
                }
            } elseif ((Is-Full $sb) -and -not $Unc.ContainsKey($k)) {
                Add-Ev $ip $p 'CLOSED' $ap "previous_state=$($o.State)"
            } elseif ($o.State -ceq 'OPEN') {
                Add-Ev $ip $p 'UNVERIFIED' $ap $(if (Is-Full $sb) { 'unconfirmed' } else { "host_status=$sb" })
                Add-KP $ip $p $o.First $o.Last $Today 'UNVERIFIED' $Today $ap
            } else {
                $days = ((To-Date $Today) - (To-Date $o.Since)).Days
                if ($Mode -ceq 'full' -and $days -ge $stale) { Add-Ev $ip $p 'STALE' $ap "unverified_since=$($o.Since); days=$days" }
                Add-KP $ip $p $o.First $o.Last $Today 'UNVERIFIED' $o.Since $ap
            }
        }
    }
    $events = $Ev.Count
    $unapproved = $script:Unapproved
    function Sorted-Lines($list) { @($list | Sort-Object Key | ForEach-Object { $_.Line }) }

    # ---------- update the state atomically ----------
    Write-Lf "$KP.tmp" (@($KPHead) + (Sorted-Lines $NewKP))
    Write-Lf "$KH.tmp" (@($KHHead) + (Sorted-Lines $NewKH))
    Move-Item -LiteralPath "$KP.tmp" -Destination $KP -Force
    Move-Item -LiteralPath "$KH.tmp" -Destination $KH -Force
    Log "state updated: $($NewKP.Count) known port(s), $($NewKH.Count) host(s)"

    # ---------- reports ----------
    $ex = switch -CaseSensitive ($C['scanner_exception']) { 'yes' { '예' } 'no' { '아니오' } default { '모름' } }
    $limit = @('> 이 결과는 스캐너 IP에서 본 모습입니다. 스캔 탐지·차단으로 열린 포트가 결과에서 빠질 수 있어, 결과에 없는 포트가 닫힌 것은 아닙니다.',
        "> 스캐너 IP 예외 등록: $ex. 예외가 없는 구간은 방화벽 정책과 대조해야 합니다.")
    $evLines = Sorted-Lines $Ev
    $rep = Join-Path $ReportsDir "${Day}_$Mode"
    Write-Lf "$rep.csv" (@($EVHead) + $evLines)
    $md = New-Object System.Collections.Generic.List[string]
    $md.Add("# openport 점검 결과 $Today ($Mode)"); $md.Add('')
    foreach ($l in $limit) { $md.Add($l) }
    $md.Add('')
    $md.Add("- 점검 범위: $Ports")
    $md.Add("- 호스트: 확인 ${verified}대, 확인 불가 ${unverifiable}대")
    $md.Add("- 미승인 새 노출: ${unapproved}건, 그 밖의 변화: $($events - $unapproved)건")
    $newRows = New-Object System.Collections.Generic.List[string]; $otherRows = New-Object System.Collections.Generic.List[string]
    foreach ($l in $evLines) {
        $f = $l.Split(',')
        if ($f[3] -ceq 'NEW_OPEN' -and $f[4] -ceq 'N') { $newRows.Add("| $($f[1]) | $($f[2]) | $($f[5]) |") }
        else { $otherRows.Add("| $($f[1]) | $($f[2]) | $($f[3]) | $($f[4]) | $($f[5]) |") }
    }
    $md.Add(''); $md.Add('## 미승인 새 노출'); $md.Add('')
    if ($newRows.Count) { $md.Add('| IP | Port | Detail |'); $md.Add('|---|---|---|'); foreach ($l in $newRows) { $md.Add($l) } } else { $md.Add('없음') }
    $md.Add(''); $md.Add('## 그 밖의 변화'); $md.Add('')
    if ($otherRows.Count) { $md.Add('| IP | Port | Event | Approved | Detail |'); $md.Add('|---|---|---|---|---|'); foreach ($l in $otherRows) { $md.Add($l) } } else { $md.Add('없음') }
    Write-Lf "$rep.md" $md
    Log "report written: reports/${Day}_$Mode.md, unapproved NEW_OPEN $unapproved, other changes $($events - $unapproved)"

    # ---------- daily mail ----------
    if ($unapproved -gt 0) {
        Queue-Mail "[openport] 새 노출 ${unapproved}건" ([IO.File]::ReadAllText("$rep.md", $Utf8)) "reports/${Day}_$Mode.csv"
    } else {
        Queue-Mail '[openport] 이상 없음' "이상 없음: $Today $Mode, 확인 ${verified}대, 확인 불가 ${unverifiable}대, 그 밖의 변화 ${events}건 (주간 요약에 포함)`n" ''
    }

    # ---------- weekly summary (full runs) ----------
    if ($Mode -ceq 'full') {
        $since = ''
        if (Test-Path -LiteralPath $LS) { $since = ([IO.File]::ReadAllText($LS)).Split("`n")[0].TrimEnd("`r") }
        if (-not (Test-Date $since)) { $since = Add-Days $Today -7 }
        $from = Add-Days $since 1
        $names = @(Get-ChildItem -LiteralPath $ReportsDir -File | Where-Object { $_.Name -cmatch '^\d.*_(wellknown|full)\.csv$' } | ForEach-Object { $_.Name })
        [Array]::Sort($names, [StringComparer]::Ordinal)
        $wrows = New-Object System.Collections.Generic.List[string]
        foreach ($nm in $names) {
            $lines = [IO.File]::ReadAllLines((Join-Path $ReportsDir $nm), $Utf8)
            for ($i = 1; $i -lt $lines.Count; $i++) {
                $d = $lines[$i].Split(',')[0]
                if ([string]::CompareOrdinal($d, $from) -ge 0 -and [string]::CompareOrdinal($d, $Today) -le 0) { $wrows.Add($lines[$i]) }
            }
        }
        # Report files are named by date, so the rows are already in date order (same as a stable sort by Date).
        $wk = Join-Path $ReportsDir "${Day}_weekly"
        Write-Lf "$wk.csv" (@($EVHead) + $wrows)
        $cnt = @{}; $u = 0
        $table = New-Object System.Collections.Generic.List[string]
        foreach ($l in $wrows) {
            $f = $l.Split(',')
            $cnt[$f[3]] = 1 + $(if ($cnt.ContainsKey($f[3])) { $cnt[$f[3]] } else { 0 })
            if ($f[3] -ceq 'NEW_OPEN' -and $f[4] -ceq 'N') { $u++ }
            $table.Add("| $($f[0]) | $($f[1]) | $($f[2]) | $($f[3]) | $($f[4]) | $($f[5]) |")
        }
        $parts = @()
        foreach ($e in @('NEW_OPEN', 'REVERIFIED', 'CLOSED', 'UNVERIFIED', 'STALE', 'NEW_HOST', 'MISSING_HOST', 'HOST_STATUS_CHANGED')) {
            $num = if ($cnt.ContainsKey($e)) { $cnt[$e] } else { 0 }
            $parts += "$e ${num}건" + $(if ($e -ceq 'NEW_OPEN') { " (미승인 ${u}건)" } else { '' })
        }
        $wmd = New-Object System.Collections.Generic.List[string]
        $wmd.Add("# openport 주간 요약 $Today"); $wmd.Add('')
        foreach ($l in $limit) { $wmd.Add($l) }
        $wmd.Add(''); $wmd.Add("- 기간: $from ~ $Today"); $wmd.Add('- 변화: ' + ($parts -join ', '))
        $wmd.Add(''); $wmd.Add('## 변화 목록'); $wmd.Add('')
        if ($table.Count) { $wmd.Add('| Date | IP | Port | Event | Approved | Detail |'); $wmd.Add('|---|---|---|---|---|---|'); foreach ($l in $table) { $wmd.Add($l) } } else { $wmd.Add('없음') }
        Write-Lf "$wk.md" $wmd
        Write-Lf "$LS.tmp" @($Today)
        Move-Item -LiteralPath "$LS.tmp" -Destination $LS -Force
        Queue-Mail "[openport] 주간 요약 $($wrows.Count)건" ([IO.File]::ReadAllText("$wk.md", $Utf8)) "reports/${Day}_weekly.csv"
        Log "weekly summary written: reports/${Day}_weekly.md ($($wrows.Count) change(s) since $from)"
    }

    Deliver-Mail
    Cleanup-Old
    Log "done $RunId"
    $script:ExitCode = $(if ($unapproved -gt 0) { 1 } else { 0 })
} catch {
    if ("$_" -ne 'RUN_FAILED') {
        Log "error: $($_.Exception.Message)"
        $script:ExitCode = 2
    }
} finally {
    Remove-Item -LiteralPath $Lock -Force -ErrorAction SilentlyContinue
}
exit $script:ExitCode
