# Runs windows/openport-audit.ps1 against the fake naabu (test/fake_naabu.py) and compares
# the outputs byte-for-byte with test/expected (the same files test/run-tests.sh uses).
# Needs Python 3 as "python" on PATH.
# Usage: powershell -ExecutionPolicy Bypass -File test\run-tests.ps1
$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Here
$Script = Join-Path $Root 'windows\openport-audit.ps1'
$Fake = Join-Path $Here 'fake-naabu.cmd'
$Fix = Join-Path $Here 'fixtures'
$Expected = Join-Path $Here 'expected'
$Base = Join-Path ([IO.Path]::GetTempPath()) ('openport-audit-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Base | Out-Null

$script:Fail = 0
function Check([string]$name, [bool]$ok) {
    if ($ok) { Write-Host "PASS $name" } else { Write-Host "FAIL $name"; $script:Fail++ }
}
function Same-Bytes([string]$a, [string]$b) {
    if (-not (Test-Path -LiteralPath $a) -or -not (Test-Path -LiteralPath $b)) { return $false }
    $x = [IO.File]::ReadAllBytes($a); $y = [IO.File]::ReadAllBytes($b)
    if ($x.Length -ne $y.Length) { return $false }
    for ($i = 0; $i -lt $x.Length; $i++) { if ($x[$i] -ne $y[$i]) { return $false } }
    return $true
}
function Run-Tool([string]$hostsFile, [string]$out, [string[]]$extra) {
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Script`"", '-InputFile', "`"$hostsFile`"",
        '-OutDir', "`"$out`"", '-NaabuPath', "`"$Fake`"", '-Concurrency', '3', '-ScanType', 'connect') + $extra
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $a -NoNewWindow -Wait -PassThru `
        -RedirectStandardError "$out.stderr" -RedirectStandardOutput "$out.stdout"
    return @{ Code = $p.ExitCode; Err = [IO.File]::ReadAllText("$out.stderr"); Out = [IO.File]::ReadAllText("$out.stdout") }
}
$MainOpts = @('-NoDiscovery', '-HostTimeoutSec', '15', '-StallTimeoutSec', '4', '-MetricsBasePort', '64100', '-ProgressIntervalSec', '2', '-BlockRetryMinutes', '0.1')

try {
    # 1. main fixture set
    $out = Join-Path $Base 'main'
    $hostsFile = Join-Path $Fix 'hosts.txt'
    $r = Run-Tool $hostsFile $out $MainOpts
    Check 'exit code 0' ($r.Code -eq 0)
    Check 'open_ports.csv matches expected' (Same-Bytes (Join-Path $out 'open_ports.csv') (Join-Path $Expected 'open_ports.csv'))
    Check 'host_status.csv matches expected' (Same-Bytes (Join-Path $out 'host_status.csv') (Join-Path $Expected 'host_status.csv'))
    Check 'recheck_targets.txt matches expected' (Same-Bytes (Join-Path $out 'recheck_targets.txt') (Join-Path $Expected 'recheck_targets.txt'))
    Check 'four invalid lines warned' ((([regex]::Matches($r.Err, 'invalid IPv4')).Count) -eq 4)
    Check 'line number in warning' ($r.Err -match "line 11: invalid IPv4 '256.1.1.1'")
    Check 'duplicate counted' ($r.Out -match 'duplicates skipped: 1')
    Check 'progress report printed' ($r.Out -match 'progress: \d+/9 hosts done')
    Check 'progress shows naabu packet counter' ($r.Out -match '203\.0\.113\.9 phase1 elapsed=\d+s packets=\d+/262140')
    Check 'block retry announced' ($r.Out -match 'block retry: 198\.51\.100\.6 in 6s')
    Check 'block retry wait shown in progress' ($r.Out -match '198\.51\.100\.6 retry_wait remaining=\d+s')
    Check 'block retry runs at rate 50' ($r.Out -match 'block retry start 198\.51\.100\.6 rate=50')
    Check 'wait files removed after retry' (-not (Test-Path -LiteralPath (Join-Path $out 'hosts\198.51.100.6.wait')))

    # 2. resume: every naabu call would now fail, so unchanged output proves hosts were skipped
    $env:FAKE_NAABU_FAIL_ALL = '1'
    $r = Run-Tool $hostsFile $out $MainOpts
    Check 'resume exit code 0' ($r.Code -eq 0)
    Check 'resume keeps open_ports.csv' (Same-Bytes (Join-Path $out 'open_ports.csv') (Join-Path $Expected 'open_ports.csv'))
    Check 'resume keeps host_status.csv' (Same-Bytes (Join-Path $out 'host_status.csv') (Join-Path $Expected 'host_status.csv'))
    Check 'resume reports skipped hosts' ($r.Out -match 'skipping 9 finished host')

    # 3. -RetryFailed rescans only SCAN_FAILED hosts
    $r = Run-Tool $hostsFile $out ($MainOpts + '-RetryFailed')
    $status = [IO.File]::ReadAllText((Join-Path $out 'host_status.csv'))
    Check 'retry-failed rescans failed hosts' (([regex]::Matches($status, ',SCAN_FAILED,0,phase1_exit=9')).Count -eq 3)
    Check 'retry-failed keeps finished hosts' ($status -match '192\.0\.2\.20,OK,1,unconfirmed=8080')
    Check 'exit-code failures are not rechecked' ([IO.File]::ReadAllText((Join-Path $out 'recheck_targets.txt')) -eq "198.51.100.5`n")
    Remove-Item Env:\FAKE_NAABU_FAIL_ALL

    # 4. 60000 open ports: phase-2 list goes through a range file, not the command line
    $out = Join-Path $Base 'big'
    $r = Run-Tool (Join-Path $Fix 'hosts_big.txt') $out @('-NoDiscovery', '-ProgressIntervalSec', '0', '-MetricsBasePort', '0')
    $status = [IO.File]::ReadAllText((Join-Path $out 'host_status.csv'))
    Check 'big: synproxy status' ($status -eq "IP,Status,OpenCount,Detail`n203.0.113.60,SYNPROXY_SUSPECTED,60000,phase1_open_count=60000 threshold=100`n")
    $rows = [IO.File]::ReadAllLines((Join-Path $out 'open_ports.csv'))
    Check 'big: 60000 port rows' ($rows.Count -eq 60001 -and $rows[1] -eq '203.0.113.60,1' -and $rows[1000] -eq '203.0.113.60,1000' -and $rows[1001] -eq '203.0.113.60,1002' -and $rows[60000] -eq '203.0.113.60,60001')
    Check 'big: phase-2 range file' ([IO.File]::ReadAllText((Join-Path $out 'raw\203.0.113.60.p2.ports')) -eq "1-1000,1002-60001`n")

    # 5. discovery: 127.0.0.1 answers on a listening port, 240.0.0.1 (reserved) never answers
    $listener = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 64200)
    $listener.Start()
    try {
        $out = Join-Path $Base 'disc'
        $r = Run-Tool (Join-Path $Fix 'hosts_discovery.txt') $out @('-DiscoveryPorts', '64200', '-DiscoveryTimeoutMs', '2000', '-ProgressIntervalSec', '0')
    } finally { $listener.Stop() }
    Check 'discovery host_status.csv' (Same-Bytes (Join-Path $out 'host_status.csv') (Join-Path $Expected 'discovery_host_status.csv'))
    Check 'discovery open_ports.csv' (Same-Bytes (Join-Path $out 'open_ports.csv') (Join-Path $Expected 'discovery_open_ports.csv'))

    # 6. resume from a wait file: phases 1-2 are skipped (p1 in the file differs from the fixture)
    $out = Join-Path $Base 'wait'
    New-Item -ItemType Directory -Path (Join-Path $out 'hosts') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $out 'hosts\198.51.100.6.wait'), "due=0`np1=22`nfallback=0`n", (New-Object System.Text.UTF8Encoding($false)))
    $r = Run-Tool (Join-Path $Fix 'hosts_wait.txt') $out @('-NoDiscovery', '-ProgressIntervalSec', '0', '-MetricsBasePort', '0', '-BlockRetryMinutes', '10')
    Check 'wait resume: retry only' ([IO.File]::ReadAllText((Join-Path $out 'host_status.csv')) -eq "IP,Status,OpenCount,Detail`n198.51.100.6,OK,1,retry_confirmed`n")
    Check 'wait resume: announced' ($r.Out -match '1 host\(s\) waiting for block retry')

    # 7. bad options
    $out = Join-Path $Base 'bad'
    Check 'rate 0 rejected with exit 2' ((Run-Tool (Join-Path $Fix 'hosts.txt') $out @('-Rate', '0')).Code -eq 2)
    Check 'bad discovery port rejected' ((Run-Tool (Join-Path $Fix 'hosts.txt') $out @('-DiscoveryPorts', '80,x')).Code -eq 2)
    Check 'block retry over 1440 rejected' ((Run-Tool (Join-Path $Fix 'hosts.txt') $out @('-BlockRetryMinutes', '1441')).Code -eq 2)
}
finally {
    Remove-Item Env:\FAKE_NAABU_FAIL_ALL -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force -LiteralPath $Base -ErrorAction SilentlyContinue
}

if ($script:Fail -gt 0) { Write-Host "$($script:Fail) test(s) failed"; exit 1 }
Write-Host 'all tests passed'
exit 0
