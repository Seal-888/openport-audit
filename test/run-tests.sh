#!/usr/bin/env bash
# Runs linux/openport-audit.sh against the fake naabu (test/fake_naabu.py) and compares
# the outputs byte-for-byte with test/expected (the same files test/run-tests.ps1 uses).
# Needs Python 3.
# Usage: bash test/run-tests.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
tool=$root/linux/openport-audit.sh
fake=$here/fake-naabu.sh
fix=$here/fixtures
expected=$here/expected
base=$(mktemp -d "${TMPDIR:-/tmp}/openport-audit-test.XXXXXX")
listener_pid=
cleanup() { [ -n "$listener_pid" ] && kill "$listener_pid" 2>/dev/null; rm -rf "$base"; }
trap cleanup EXIT
py=; for c in python3 python; do command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1 && { py=$c; break; }; done
[ -n "$py" ] || { echo "python not found"; exit 1; }

fail=0
check() { if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; fail=$((fail + 1)); fi; }
# run_tool HOSTS OUT [options...]
run_tool() {
  local hosts=$1 out=$2; shift 2
  bash "$tool" -o "$out" --naabu "$fake" -c 3 --scan-type connect "$@" "$hosts" >"$out.out" 2>"$out.err"
}
main_opts=(--no-discovery --host-timeout 15 --stall-timeout 4 --metrics-port 64100 --progress-interval 2 --block-retry-minutes 0.1)

# 1. main fixture set
out=$base/main
run_tool "$fix/hosts.txt" "$out" "${main_opts[@]}"; check "exit code 0" $?
cmp -s "$out/open_ports.csv" "$expected/open_ports.csv"; check "open_ports.csv matches expected" $?
cmp -s "$out/host_status.csv" "$expected/host_status.csv"; check "host_status.csv matches expected" $?
cmp -s "$out/recheck_targets.txt" "$expected/recheck_targets.txt"; check "recheck_targets.txt matches expected" $?
[ "$(grep -c 'invalid IPv4' "$out.err")" = 4 ]; check "four invalid lines warned" $?
grep -q "line 11: invalid IPv4 '256.1.1.1'" "$out.err"; check "line number in warning" $?
grep -q 'duplicates skipped: 1' "$out.out"; check "duplicate counted" $?
grep -Eq 'progress: [0-9]+/9 hosts done' "$out.out"; check "progress report printed" $?
grep -Eq '203\.0\.113\.9 phase1 packets=[0-9]+/262140' "$out.out"; check "progress shows naabu packet counter" $?
grep -q 'block retry: 198\.51\.100\.6 in 6s' "$out.out"; check "block retry announced" $?
grep -Eq '198\.51\.100\.6 retry_wait remaining=[0-9]+s' "$out.out"; check "block retry wait shown in progress" $?
grep -q 'block retry start 198\.51\.100\.6 rate=50' "$out.out"; check "block retry runs at rate 50" $?
[ ! -e "$out/hosts/198.51.100.6.wait" ]; check "wait files removed after retry" $?

# 2. resume: every naabu call would now fail, so unchanged output proves hosts were skipped
export FAKE_NAABU_FAIL_ALL=1
run_tool "$fix/hosts.txt" "$out" "${main_opts[@]}"; check "resume exit code 0" $?
cmp -s "$out/open_ports.csv" "$expected/open_ports.csv"; check "resume keeps open_ports.csv" $?
cmp -s "$out/host_status.csv" "$expected/host_status.csv"; check "resume keeps host_status.csv" $?
grep -q 'skipping 9 finished host' "$out.out"; check "resume reports skipped hosts" $?

# 3. --retry-failed rescans only SCAN_FAILED hosts
run_tool "$fix/hosts.txt" "$out" "${main_opts[@]}" --retry-failed
[ "$(grep -c ',SCAN_FAILED,0,phase1_exit=9$' "$out/host_status.csv")" = 3 ]; check "retry-failed rescans failed hosts" $?
grep -q '^192\.0\.2\.20,OK,1,unconfirmed=8080$' "$out/host_status.csv"; check "retry-failed keeps finished hosts" $?
[ "$(cat "$out/recheck_targets.txt")" = 198.51.100.5 ]; check "exit-code failures are not rechecked" $?
unset FAKE_NAABU_FAIL_ALL

# 4. 60000 open ports: phase-2 list goes through a range file, not the command line
out=$base/big
run_tool "$fix/hosts_big.txt" "$out" --no-discovery --progress-interval 0 --metrics-port 0
[ "$(cat "$out/host_status.csv")" = "IP,Status,OpenCount,Detail
203.0.113.60,SYNPROXY_SUSPECTED,60000,phase1_open_count=60000 threshold=100" ]; check "big: synproxy status" $?
[ "$(wc -l <"$out/open_ports.csv")" -eq 60001 ] && [ "$(sed -n 2p "$out/open_ports.csv")" = 203.0.113.60,1 ] &&
  [ "$(sed -n 1001p "$out/open_ports.csv")" = 203.0.113.60,1000 ] && [ "$(sed -n 1002p "$out/open_ports.csv")" = 203.0.113.60,1002 ] &&
  [ "$(tail -n1 "$out/open_ports.csv")" = 203.0.113.60,60001 ]
check "big: 60000 port rows" $?
[ "$(cat "$out/raw/203.0.113.60.p2.ports")" = 1-1000,1002-60001 ]; check "big: phase-2 range file" $?

# 5. discovery: 127.0.0.1 answers on a listening port, 240.0.0.1 (reserved) never answers
"$py" -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 64200)); s.listen(50); time.sleep(60)' &
listener_pid=$!
sleep 1
out=$base/disc
run_tool "$fix/hosts_discovery.txt" "$out" --discovery-ports 64200 --discovery-timeout 2000 --progress-interval 0
kill "$listener_pid" 2>/dev/null; listener_pid=
cmp -s "$out/host_status.csv" "$expected/discovery_host_status.csv"; check "discovery host_status.csv" $?
cmp -s "$out/open_ports.csv" "$expected/discovery_open_ports.csv"; check "discovery open_ports.csv" $?

# 6. resume from a wait file: phases 1-2 are skipped (p1 in the file differs from the fixture)
out=$base/wait
mkdir -p "$out/hosts"
printf 'due=0\np1=22\nfallback=0\n' >"$out/hosts/198.51.100.6.wait"
run_tool "$fix/hosts_wait.txt" "$out" --no-discovery --progress-interval 0 --metrics-port 0 --block-retry-minutes 10
[ "$(cat "$out/host_status.csv")" = "IP,Status,OpenCount,Detail
198.51.100.6,OK,1,retry_confirmed" ]; check "wait resume: retry only" $?
grep -q '1 host(s) waiting for block retry' "$out.out"; check "wait resume: announced" $?

# 7. bad options
out=$base/bad
run_tool "$fix/hosts.txt" "$out" --rate 0; [ $? = 2 ]; check "rate 0 rejected with exit 2" $?
run_tool "$fix/hosts.txt" "$out" --discovery-ports 80,x; [ $? = 2 ]; check "bad discovery port rejected" $?
run_tool "$fix/hosts.txt" "$out" --block-retry-minutes 1441; [ $? = 2 ]; check "block retry over 1440 rejected" $?

# 8. openport-diff: compares two result folders (fixtures/diff)
diff_tool=$root/linux/openport-diff.sh
dfix=$fix/diff
run_diff() { bash "$diff_tool" "$@" >"$base/diff.out" 2>"$base/diff.err"; }
run_diff -o "$base/d_changes.csv" "$dfix/prev" "$dfix/cur"; [ $? = 1 ]; check "diff: NEW_OPEN gives exit 1" $?
cmp -s "$base/d_changes.csv" "$expected/diff_changes.csv"; check "diff: changes.csv matches expected" $?
grep -qx '192\.0\.2\.2,3389,UNVERIFIED,current_status=BLOCK_SUSPECTED' "$base/d_changes.csv" &&
  ! grep -q '^192\.0\.2\.2,3389,CLOSED' "$base/d_changes.csv"; check "diff: port gone under BLOCK_SUSPECTED is UNVERIFIED, not CLOSED" $?
grep -q 'changes: NEW_OPEN=3 CLOSED=2 UNVERIFIED=5 STATUS_CHANGED=5 NEW_HOST=2 MISSING_HOST=1' "$base/diff.out"; check "diff: summary counts" $?
run_diff -o "$base/d_quiet.csv" "$dfix/prev" "$dfix/quiet"; check "diff: no NEW_OPEN gives exit 0" $?
cmp -s "$base/d_quiet.csv" "$expected/diff_quiet.csv"; check "diff: quiet changes.csv matches expected" $?
mkdir -p "$base/dsame" && cp "$dfix/prev/"*.csv "$base/dsame/"
run_diff -o "$base/d_same.csv" "$dfix/prev" "$base/dsame" && [ "$(cat "$base/d_same.csv")" = 'IP,Port,Change,Detail' ]; check "diff: identical results give header only" $?
run_diff -o "$base/d_self.csv" "$dfix/prev" "$dfix/prev" && grep -q 'same folder' "$base/diff.err" &&
  [ "$(cat "$base/d_self.csv")" = 'IP,Port,Change,Detail' ]; check "diff: same folder warned" $?
# BOM + CRLF copy of cur, and the default output path <current>/changes.csv
mkdir -p "$base/dbom"
for f in host_status.csv open_ports.csv; do { printf '\357\273\277'; tr -d '\r' <"$dfix/cur/$f" | sed 's/$/\r/'; } >"$base/dbom/$f"; done
run_diff "$dfix/prev" "$base/dbom"; [ $? = 1 ] && cmp -s "$base/dbom/changes.csv" "$expected/diff_changes.csv"; check "diff: BOM/CRLF input and default output path" $?
mkdir -p "$base/dmiss" && cp "$dfix/prev/host_status.csv" "$base/dmiss/"
run_diff -o "$base/d_err.csv" "$dfix/prev" "$base/dmiss"; [ $? = 2 ]; check "diff: missing file gives exit 2" $?
mkdir -p "$base/dhdr" && cp "$dfix/prev/"*.csv "$base/dhdr/" && sed -i '1s/.*/IP,Status,Count,Detail/' "$base/dhdr/host_status.csv"
run_diff -o "$base/d_err.csv" "$dfix/prev" "$base/dhdr"; [ $? = 2 ]; check "diff: header mismatch gives exit 2" $?
mkdir -p "$base/drow" && tr -d '\r' <"$dfix/prev/open_ports.csv" >"$base/drow/open_ports.csv" &&
  { tr -d '\r' <"$dfix/prev/host_status.csv"; echo '192.0.2.99,UP,0,'; } >"$base/drow/host_status.csv"
run_diff -o "$base/d_err.csv" "$dfix/prev" "$base/drow"; [ $? = 2 ] && grep -q "host_status.csv:13: unknown status 'UP'" "$base/diff.err"; check "diff: bad row gives exit 2 with line number" $?

if [ "$fail" -gt 0 ]; then echo "$fail test(s) failed"; exit 1; fi
echo "all tests passed"
