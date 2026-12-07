<#
.SYNOPSIS
Compares two openport-audit result folders and writes only what changed.

.DESCRIPTION
Reads host_status.csv and open_ports.csv from both folders and writes changes.csv
(IP,Port,Change,Detail). Follows docs/SPEC.md section 11. The Linux version is
linux/openport-diff.sh; both write byte-identical output.

Exit codes: 0 = no NEW_OPEN, 1 = at least one NEW_OPEN, 2 = option or input error.

.EXAMPLE
.\openport-diff.ps1 .\scan_2026-11 .\scan_2026-12
#>
param(
    [Parameter(Position = 0)][string]$Previous,
    [Parameter(Position = 1)][string]$Current,
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Fail([string]$msg) {
    [Console]::Error.WriteLine("openport-diff: $msg")
    exit 2
}
function Full-Path([string]$p) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p) }

$Known = @('OK', 'NO_OPEN', 'HOST_DOWN', 'BLOCK_SUSPECTED', 'SYNPROXY_SUSPECTED', 'SCAN_FAILED')
$NonPort = @('N/A', 'HOST_DOWN', 'SCAN_FAILED', 'BLOCK_SUSPECTED')

function Test-IPv4([string]$ip) {
    $a = $ip.Split('.')
    if ($a.Count -ne 4) { return $false }
    foreach ($o in $a) {
        if ($o -cnotmatch '^(0|[1-9][0-9]?[0-9]?)$' -or [int]$o -gt 255) { return $false }
    }
    return $true
}
function Is-Full([string]$s) { return ($s -ceq 'OK' -or $s -ceq 'SYNPROXY_SUSPECTED') }

# Reads one result folder. Returns @{ Status = ip->status; Ports = ip->sorted int list; Unc = "ip port"->1 }
function Read-Result([string]$dir) {
    $r = @{ Status = @{}; Ports = @{}; Unc = @{} }
    $hsPath = Join-Path $dir 'host_status.csv'
    $opPath = Join-Path $dir 'open_ports.csv'
    # ReadAllLines drops a UTF-8 BOM and splits on LF or CRLF.
    $enc = New-Object System.Text.UTF8Encoding $false
    $lines = [IO.File]::ReadAllLines((Full-Path $hsPath), $enc)
    if ($lines.Count -eq 0 -or $lines[0] -cne 'IP,Status,OpenCount,Detail') { Fail "${hsPath}:1: header must be IP,Status,OpenCount,Detail" }
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -eq '') { continue }
        $at = "${hsPath}:$($i + 1)"
        $f = $line.Split(',')
        if ($f.Count -ne 4) { Fail "${at}: expected 4 fields" }
        if (-not (Test-IPv4 $f[0])) { Fail "${at}: invalid IPv4 '$($f[0])'" }
        if ($Known -cnotcontains $f[1]) { Fail "${at}: unknown status '$($f[1])'" }
        if ($r.Status.ContainsKey($f[0])) { Fail "${at}: duplicate host $($f[0])" }
        $r.Status[$f[0]] = $f[1]
        $r.Ports[$f[0]] = New-Object System.Collections.Generic.List[int]
        foreach ($item in ($f[3] -split '; ')) {
            if ($item.StartsWith('unconfirmed=', [StringComparison]::Ordinal)) {
                foreach ($p in $item.Substring(12).Split(' ')) { if ($p -ne '') { $r.Unc["$($f[0]) $p"] = 1 } }
            }
        }
    }
    $lines = [IO.File]::ReadAllLines((Full-Path $opPath), $enc)
    if ($lines.Count -eq 0 -or $lines[0] -cne 'IP,Port') { Fail "${opPath}:1: header must be IP,Port" }
    $seen = @{}
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -eq '') { continue }
        $at = "${opPath}:$($i + 1)"
        $f = $line.Split(',')
        if ($f.Count -ne 2) { Fail "${at}: expected 2 fields" }
        if (-not (Test-IPv4 $f[0])) { Fail "${at}: invalid IPv4 '$($f[0])'" }
        if ($f[1] -cmatch '^[1-9][0-9]{0,4}$' -and [int]$f[1] -le 65535) {
            # Rows of hosts missing from host_status.csv are ignored (SPEC 11.1).
            if ($r.Ports.ContainsKey($f[0]) -and -not $seen.ContainsKey($line)) {
                $seen[$line] = 1
                $r.Ports[$f[0]].Add([int]$f[1])
            }
        } elseif ($NonPort -cnotcontains $f[1]) { Fail "${at}: invalid port '$($f[1])'" }
    }
    foreach ($k in @($r.Ports.Keys)) { $r.Ports[$k].Sort() }
    return $r
}

if ([string]::IsNullOrEmpty($Previous) -or [string]::IsNullOrEmpty($Current)) {
    [Console]::Error.WriteLine('Usage: openport-diff.ps1 [-Previous] <dir> [-Current] <dir> [-OutFile <file>]')
    exit 2
}
foreach ($d in @($Previous, $Current)) {
    if (-not (Test-Path -LiteralPath $d -PathType Container)) { Fail "not a folder: $d" }
    foreach ($n in @('host_status.csv', 'open_ports.csv')) {
        $p = Join-Path $d $n
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Fail "missing file: $p" }
    }
}
if ([string]::IsNullOrEmpty($OutFile)) { $OutFile = Join-Path $Current 'changes.csv' }
$pa = (Resolve-Path -LiteralPath $Previous).ProviderPath.TrimEnd('\', '/')
$pb = (Resolve-Path -LiteralPath $Current).ProviderPath.TrimEnd('\', '/')
if ($pa -ieq $pb) { [Console]::Error.WriteLine("openport-diff: warning: previous and current are the same folder: $Current") }

$A = Read-Result $Previous
$B = Read-Result $Current

$rows = New-Object System.Collections.Generic.List[object]
$count = [ordered]@{ NEW_OPEN = 0; CLOSED = 0; UNVERIFIED = 0; STATUS_CHANGED = 0; NEW_HOST = 0; MISSING_HOST = 0 }
function Emit([string]$ip, [int]$port, [string]$change, [string]$detail) {
    $o = $ip.Split('.')
    $key = (([uint64]$o[0] * 16777216 + [uint64]$o[1] * 65536 + [uint64]$o[2] * 256 + [uint64]$o[3]) * 65536) + [uint64]$port
    $p = if ($port -eq 0) { '' } else { "$port" }
    $rows.Add([pscustomobject]@{ Key = $key; Line = "$ip,$p,$change,$detail" })
    $count[$change]++
}

$allHosts = @{}
foreach ($k in $A.Status.Keys) { $allHosts[$k] = 1 }
foreach ($k in $B.Status.Keys) { $allHosts[$k] = 1 }
foreach ($ip in $allHosts.Keys) {
    if (-not $A.Status.ContainsKey($ip)) {
        Emit $ip 0 'NEW_HOST' "current_status=$($B.Status[$ip])"
        foreach ($p in $B.Ports[$ip]) { Emit $ip $p 'NEW_OPEN' 'new_host' }
        continue
    }
    $sa = $A.Status[$ip]
    if (-not $B.Status.ContainsKey($ip)) {
        Emit $ip 0 'MISSING_HOST' "previous_status=$sa; previous_open_count=$($A.Ports[$ip].Count)"
        continue
    }
    $sb = $B.Status[$ip]
    if ($sa -cne $sb) { Emit $ip 0 'STATUS_CHANGED' "previous_status=$sa; current_status=$sb" }
    foreach ($p in $B.Ports[$ip]) {
        if (-not $A.Ports[$ip].Contains($p)) {
            Emit $ip $p 'NEW_OPEN' $(if (Is-Full $sa) { '' } else { "previous_status=$sa" })
        }
    }
    foreach ($p in $A.Ports[$ip]) {
        if (-not $B.Ports[$ip].Contains($p)) {
            if (-not (Is-Full $sb)) { Emit $ip $p 'UNVERIFIED' "current_status=$sb" }
            elseif ($B.Unc.ContainsKey("$ip $p")) { Emit $ip $p 'UNVERIFIED' 'current_unconfirmed' }
            else { Emit $ip $p 'CLOSED' '' }
        }
    }
}

$sb2 = New-Object System.Text.StringBuilder
[void]$sb2.Append("IP,Port,Change,Detail`n")
foreach ($r in ($rows | Sort-Object Key)) { [void]$sb2.Append($r.Line).Append("`n") }
try {
    [IO.File]::WriteAllText((Full-Path $OutFile), $sb2.ToString(), (New-Object System.Text.UTF8Encoding $false))
} catch {
    Fail "cannot write ${OutFile}: $($_.Exception.Message)"
}

Write-Output ('changes: ' + (($count.Keys | ForEach-Object { "$_=$($count[$_])" }) -join ' '))
Write-Output "written: $OutFile"
if ($count['NEW_OPEN'] -gt 0) { exit 1 }
exit 0
