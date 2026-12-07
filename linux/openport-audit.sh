#!/usr/bin/env bash
# openport-audit (Linux): find unexpectedly open TCP ports on hosts you are
# authorized to scan, using naabu. Follows docs/SPEC.md (v3).
#
# Usage: openport-audit.sh [options] <input_file>
set -u
export LC_ALL=C

usage() {
  cat <<'EOF'
Usage: openport-audit.sh [options] <input_file>

  -o, --out DIR               output folder (default ./scan_result)
      --rate N                packets per second per host (default 300)
      --retries N             retries (default 3)
      --probe-timeout MS      probe timeout in ms (default 1000)
      --host-timeout SEC      per-host timeout in seconds (default 1800)
  -c, --concurrency N         hosts scanned in parallel (default 5)
      --synproxy-threshold N  phase-1 open count that flags a SYN proxy (default 100)
  -p, --ports SPEC            phase-1 port range (default 1-65535)
      --scan-type TYPE        auto | syn | connect (default auto)
      --retry-failed          rescan hosts recorded as SCAN_FAILED
      --naabu PATH            naabu executable (default naabu)
      --no-discovery          scan every host even if it does not answer discovery
      --discovery-ports LIST  TCP ports tried for discovery (default: 20 common ports)
      --discovery-timeout MS  discovery wait in ms (default 3000)
      --progress-interval SEC progress report interval, 0 = off (default 60)
      --stall-timeout SEC     kill a scan whose packet counter stops, 0 = off (default 600)
      --metrics-port N        first naabu metrics port, 0 = off (default 63636)
      --block-retry-minutes M wait before re-checking BLOCK_SUSPECTED hosts, decimals allowed, 0 = off (default 5)
  -h, --help
EOF
}

warn() { printf 'WARN: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$1" >&2; exit "$2"; }

OUT_DIR=./scan_result
RATE=300
RETRIES=3
PROBE_TIMEOUT=1000
HOST_TIMEOUT=1800
CONCURRENCY=5
SYNPROXY_THRESHOLD=100
PORTS=1-65535
SCAN_TYPE=auto
RETRY_FAILED=0
NAABU=naabu
DISCOVERY=1
DISCOVERY_PORTS=21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,3306,3389,5432,8080,8443
DISCOVERY_TIMEOUT=3000
PROGRESS_INTERVAL=60
STALL_TIMEOUT=600
METRICS_BASE=63636
METRICS_POLL=2
BLOCK_RETRY_MIN=5
INPUT=

while [ $# -gt 0 ]; do
  case "$1" in
    -o|--out) OUT_DIR=${2-}; shift 2 ;;
    --rate) RATE=${2-}; shift 2 ;;
    --retries) RETRIES=${2-}; shift 2 ;;
    --probe-timeout) PROBE_TIMEOUT=${2-}; shift 2 ;;
    --host-timeout) HOST_TIMEOUT=${2-}; shift 2 ;;
    -c|--concurrency) CONCURRENCY=${2-}; shift 2 ;;
    --synproxy-threshold) SYNPROXY_THRESHOLD=${2-}; shift 2 ;;
    -p|--ports) PORTS=${2-}; shift 2 ;;
    --scan-type) SCAN_TYPE=${2-}; shift 2 ;;
    --retry-failed) RETRY_FAILED=1; shift ;;
    --naabu) NAABU=${2-}; shift 2 ;;
    --no-discovery) DISCOVERY=0; shift ;;
    --discovery-ports) DISCOVERY_PORTS=${2-}; shift 2 ;;
    --discovery-timeout) DISCOVERY_TIMEOUT=${2-}; shift 2 ;;
    --progress-interval) PROGRESS_INTERVAL=${2-}; shift 2 ;;
    --stall-timeout) STALL_TIMEOUT=${2-}; shift 2 ;;
    --metrics-port) METRICS_BASE=${2-}; shift 2 ;;
    --block-retry-minutes) BLOCK_RETRY_MIN=${2-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; die "unknown option: $1" 2 ;;
    *) [ -z "$INPUT" ] || die "only one input file is allowed" 2; INPUT=$1; shift ;;
  esac
done

[ -n "$INPUT" ] || { usage >&2; die "input file is required" 2; }
for pair in "rate:$RATE" "retries:$RETRIES" "probe-timeout:$PROBE_TIMEOUT" "host-timeout:$HOST_TIMEOUT" \
            "concurrency:$CONCURRENCY" "synproxy-threshold:$SYNPROXY_THRESHOLD" "discovery-timeout:$DISCOVERY_TIMEOUT"; do
  v=${pair#*:}
  [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -ge 1 ] || die "${pair%%:*} must be an integer >= 1" 2
done
for pair in "progress-interval:$PROGRESS_INTERVAL" "stall-timeout:$STALL_TIMEOUT"; do
  [[ "${pair#*:}" =~ ^[0-9]+$ ]] || die "${pair%%:*} must be an integer >= 0" 2
done
[[ "$METRICS_BASE" =~ ^[0-9]+$ ]] && { [ "$METRICS_BASE" -eq 0 ] || { [ "$METRICS_BASE" -ge 1024 ] && [ "$METRICS_BASE" -le 65000 ]; }; } ||
  die "metrics-port must be 0 or 1024-65000" 2
[[ "$BLOCK_RETRY_MIN" =~ ^[0-9]+(\.[0-9]+)?$ ]] && awk -v m="$BLOCK_RETRY_MIN" 'BEGIN { exit !(m <= 1440) }' ||
  die "block-retry-minutes must be 0-1440" 2
BLOCK_RETRY_SEC=$(awk -v m="$BLOCK_RETRY_MIN" 'BEGIN { printf "%d", m * 60 + 0.5 }')
RETRY_RATE=$RATE; [ "$RATE" -gt 50 ] && RETRY_RATE=50
IFS=, read -r -a DISC_PORTS <<<"$DISCOVERY_PORTS"
for i in "${!DISC_PORTS[@]}"; do
  t=$(printf '%s' "${DISC_PORTS[$i]}" | tr -d '[:space:]')
  [[ "$t" =~ ^[0-9]{1,5}$ ]] && [ "$t" -ge 1 ] && [ "$t" -le 65535 ] || die "invalid discovery-ports entry '${t}'" 2
  DISC_PORTS[$i]=$t
done
case "$SCAN_TYPE" in auto|syn|connect) ;; *) die "scan-type must be auto, syn or connect" 2 ;; esac
[ -f "$INPUT" ] || die "input file not found: $INPUT" 2
NAABU_BIN=$(command -v "$NAABU" 2>/dev/null) || die "naabu not found: $NAABU" 3
command -v timeout >/dev/null 2>&1 || die "'timeout' (coreutils) is required" 2

# ---------- helpers ----------
is_ipv4() {
  local s=$1 o
  [[ "$s" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do
    [[ ${#o} -gt 1 && ${o:0:1} == 0 ]] && return 1
    [ "$o" -le 255 ] || return 1
  done
  return 0
}

now() { date '+%Y-%m-%d %H:%M:%S'; }
log() { local line; line="$(now) $*"; printf '%s\n' "$line" >>"$LOG_FILE"; printf '%s\n' "$line"; }

# write_atomic PATH  (content from stdin)
write_atomic() { cat >"$1.tmp" && mv -f "$1.tmp" "$1"; }

# extract_ports IP FILE -> sorted unique ports, one per line
extract_ports() {
  [ -f "$2" ] || return 0
  local ip_re=${1//./\\.}
  tr -d '\r' <"$2" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' |
    sed -n -E "s/^${ip_re}:([0-9]{1,5})$/\\1/p" |
    awk '$1 >= 1 && $1 <= 65535 { print $1 + 0 }' | sort -n -u
}

# sorted ports on stdin -> "22,80,1000-1119"
port_ranges() {
  awk 'NR == 1 { s = $1; p = $1; next }
       $1 == p + 1 { p = $1; next }
       { out = out (out == "" ? "" : ",") (s == p ? s : s "-" p); s = $1; p = $1 }
       END { if (NR > 0) print out (out == "" ? "" : ",") (s == p ? s : s "-" p) }'
}

# ms -> "S.mmm" for timeout(1)
ms_to_sec() { printf '%d.%03d' $(($1 / 1000)) $(($1 % 1000)); }

# fetch_metrics PORT -> "packets total" or nothing
fetch_metrics() {
  local body pk tot
  body=$(timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/'"$1"' || exit 1
    printf "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" >&3; cat <&3' 2>/dev/null) || return 0
  pk=$(printf '%s' "$body" | sed -n -E 's/.*"packets"[[:space:]]*:[[:space:]]*"?([0-9]+).*/\1/p' | head -n1)
  [ -n "$pk" ] || return 0
  tot=$(printf '%s' "$body" | sed -n -E 's/.*"total"[[:space:]]*:[[:space:]]*"?([0-9]+).*/\1/p' | head -n1)
  echo "$pk ${tot:-0}"
}

# ---------- read input ----------
declare -A SEEN=()
HOSTS=()
DUP=0
LINE_NO=0
while IFS= read -r line || [ -n "$line" ]; do
  LINE_NO=$((LINE_NO + 1))
  line=${line%$'\r'}
  line=${line%%#*}
  line=$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
  [ -z "$line" ] && continue
  if ! is_ipv4 "$line"; then warn "line ${LINE_NO}: invalid IPv4 '${line}'"; continue; fi
  if [ -n "${SEEN[$line]+x}" ]; then DUP=$((DUP + 1)); continue; fi
  SEEN[$line]=1
  HOSTS+=("$line")
done <"$INPUT"
[ ${#HOSTS[@]} -gt 0 ] || die "no valid IPv4 address in $INPUT" 2
mapfile -t SORTED_HOSTS < <(printf '%s\n' "${HOSTS[@]}" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n)

# ---------- output folders ----------
mkdir -p "$OUT_DIR/hosts" "$OUT_DIR/raw" "$OUT_DIR/.progress" || die "cannot create $OUT_DIR" 2
HOSTS_DIR=$OUT_DIR/hosts
RAW_DIR=$OUT_DIR/raw
PROG_DIR=$OUT_DIR/.progress
LOG_FILE=$OUT_DIR/run.log

# ---------- scan type ----------
MODE=$SCAN_TYPE
if [ "$MODE" = auto ]; then
  if [ "$(id -u)" -eq 0 ]; then MODE=syn; else
    MODE=connect
    warn "not running as administrator/root; phase 1 falls back to CONNECT scan"
  fi
elif [ "$MODE" = syn ] && [ "$(id -u)" -ne 0 ]; then
  warn "SYN scan requested without root; naabu may fail"
fi
P1_FLAG=c; [ "$MODE" = syn ] && P1_FLAG=s
DISC_DESC=off; [ "$DISCOVERY" = 1 ] && DISC_DESC="on(${#DISC_PORTS[@]} ports)"

log "start input=$INPUT hosts=${#HOSTS[@]} duplicates_skipped=$DUP mode=$MODE rate=$RATE retries=$RETRIES" \
    "probe_timeout_ms=$PROBE_TIMEOUT host_timeout_sec=$HOST_TIMEOUT concurrency=$CONCURRENCY" \
    "synproxy_threshold=$SYNPROXY_THRESHOLD ports=$PORTS discovery=$DISC_DESC" \
    "stall_timeout_sec=$STALL_TIMEOUT metrics_base_port=$METRICS_BASE block_retry_sec=$BLOCK_RETRY_SEC naabu=$NAABU_BIN"
[ "$DUP" -gt 0 ] && echo "duplicates skipped: $DUP"

# ---------- per-host work (runs in a background subshell) ----------
# complete IP STATUS DETAIL [PORTS...]
complete() {
  local ip=$1 status=$2 detail=$3 count=0
  shift 3
  case "$status" in
    SCAN_FAILED) echo "$ip,SCAN_FAILED" ;;
    NO_OPEN) echo "$ip,N/A" ;;
    HOST_DOWN) echo "$ip,HOST_DOWN" ;;
    BLOCK_SUSPECTED) echo "$ip,BLOCK_SUSPECTED" ;;
    *) [ $# -gt 0 ] && printf "$ip,%s\n" "$@" ;;
  esac | write_atomic "$HOSTS_DIR/$ip.ports"
  case "$status" in OK|SYNPROXY_SUSPECTED) count=$# ;; esac
  printf '%s,%s,%s,%s\n' "$ip" "$status" "$count" "$detail" | write_atomic "$HOSTS_DIR/$ip.status"
  rm -f "$PROG_DIR/$ip" "$HOSTS_DIR/$ip.wait"
  log "done $ip status=$status open=$count $detail"
}

set_progress() { printf '%s\n' "$2" >"$PROG_DIR/$1.tmp" && mv -f "$PROG_DIR/$1.tmp" "$PROG_DIR/$1"; }

kill_naabu() {
  kill "$1" 2>/dev/null
  local i
  for i in 1 2 3 4 5; do kill -0 "$1" 2>/dev/null || break; sleep 1; done
  kill -9 "$1" 2>/dev/null
  wait "$1" 2>/dev/null
}

# discover IP -> 0 if any port connects or is refused
discover() {
  local ip=$1 p sec marker=$RAW_DIR/$1.p0.up
  sec=$(ms_to_sec "$DISCOVERY_TIMEOUT")
  rm -f "$marker"
  for p in "${DISC_PORTS[@]}"; do
    (
      out=$(timeout "$sec" bash -c "exec 3<>/dev/tcp/$ip/$p" 2>&1)
      rc=$?
      if [ $rc -eq 0 ] || [[ "$out" == *[Rr]efused* ]]; then : >"$marker"; fi
    ) &
  done
  wait
  [ -f "$marker" ] && { rm -f "$marker"; return 0; }
  return 1
}

# run_phase IP PHASE(p0t|p1|p2|p2r) LABEL SCANFLAG RATE SLOT START_EPOCH PORTARG... ; sets RESULT on failure
run_phase() {
  local ip=$1 ph=$2 label=$3 flag=$4 rate=$5 slot=$6 start=$7
  shift 7
  local out=$RAW_DIR/$ip.$ph.txt err=$RAW_DIR/$ip.$ph.err
  local -a mp=()
  [ "$METRICS_BASE" -gt 0 ] && mp=(-mp $((METRICS_BASE + slot)))
  rm -f "$out" "$err"
  "$NAABU_BIN" -host "$ip" "$@" -s "$flag" -rate "$rate" -retries "$RETRIES" -timeout "$PROBE_TIMEOUT" \
    -silent -nc -duc "${mp[@]}" >"$out" 2>"$err" </dev/null &
  local pid=$! t packets=-1 total=0 last_change last_poll=0 m pk tot
  last_change=$(date +%s)
  while kill -0 "$pid" 2>/dev/null; do
    sleep 1
    t=$(date +%s)
    if [ $((t - start)) -ge "$HOST_TIMEOUT" ]; then kill_naabu "$pid"; RESULT=${label}_timeout; return 1; fi
    if [ "$METRICS_BASE" -gt 0 ] && [ $((t - last_poll)) -ge "$METRICS_POLL" ]; then
      last_poll=$t
      m=$(fetch_metrics $((METRICS_BASE + slot)))
      if [ -n "$m" ]; then
        read -r pk tot <<<"$m"
        [ "$pk" != "$packets" ] && { packets=$pk; last_change=$t; }
        total=$tot
      fi
    fi
    if [ "$STALL_TIMEOUT" -gt 0 ] && [ "$packets" -ge 0 ] && [ $((t - last_change)) -ge "$STALL_TIMEOUT" ]; then
      kill_naabu "$pid"; RESULT="${label}_stalled=${STALL_TIMEOUT}s"; return 1
    fi
    if [ "$packets" -ge 0 ]; then set_progress "$ip" "$label packets=$packets/$total ${P1_NOTE-}"
    else set_progress "$ip" "$label packets=n/a ${P1_NOTE-}"; fi
  done
  wait "$pid"; local rc=$?
  if [ $rc -ne 0 ]; then RESULT=${label}_exit=$rc; return 1; fi
  return 0
}

# any_confirmed IP FILE -> 0 if FILE confirms at least one port of P1
any_confirmed() {
  local p
  declare -A in_p1=()
  for p in "${P1[@]}"; do in_p1[$p]=1; done
  while read -r p; do [ -n "${in_p1[$p]+x}" ] && return 0; done < <(extract_ports "$1" "$2")
  return 1
}

# resolve IP PHASE2_FILE RETRY_ITEM  (uses P1 and FALLBACK; empty file name = nothing confirmed)
resolve() {
  local ip=$1 p2file=$2 retry_item=$3 p status
  local -a p2=() confirmed=() unconfirmed=() items=()
  [ -n "$p2file" ] && mapfile -t p2 < <(extract_ports "$ip" "$p2file")
  declare -A in_p2=()
  for p in "${p2[@]}"; do in_p2[$p]=1; done
  for p in "${P1[@]}"; do
    if [ -n "${in_p2[$p]+x}" ]; then confirmed+=("$p"); else unconfirmed+=("$p"); fi
  done

  [ "$FALLBACK" = 1 ] && items+=("discovery_fallback=top_ports")
  [ ${#P1[@]} -ge "$SYNPROXY_THRESHOLD" ] && items+=("phase1_open_count=${#P1[@]} threshold=$SYNPROXY_THRESHOLD")
  if [ ${#confirmed[@]} -eq 0 ]; then
    items+=("phase1_open=${P1[*]}")
    status=BLOCK_SUSPECTED
  else
    [ ${#unconfirmed[@]} -gt 0 ] && items+=("unconfirmed=${unconfirmed[*]}")
    if [ ${#P1[@]} -ge "$SYNPROXY_THRESHOLD" ]; then status=SYNPROXY_SUSPECTED; else status=OK; fi
  fi
  [ -n "$retry_item" ] && items+=("$retry_item")
  local detail="" it
  for it in "${items[@]}"; do detail=${detail:+$detail; }$it; done
  complete "$ip" "$status" "$detail" "${confirmed[@]}"
}

# ---------- block retry wait file (SPEC 4.4.1) ----------
wait_field() { [ -f "$HOSTS_DIR/$1.wait" ] && tr -d '\r' <"$HOSTS_DIR/$1.wait" | sed -n "s/^$2=//p" | head -n1; }
expand_ranges() {
  tr ',' '\n' | awk -F- 'NF == 1 && $1 ~ /^[0-9]+$/ { print $1 + 0; next }
                          NF == 2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ { for (i = $1; i <= $2; i++) print i }' | sort -n -u
}
write_wait() {
  local ip=$1 due
  due=$(($(date +%s) + BLOCK_RETRY_SEC))
  { echo "due=$due"; echo "p1=$(printf '%s\n' "${P1[@]}" | port_ranges)"; echo "fallback=$FALLBACK"; } |
    write_atomic "$HOSTS_DIR/$ip.wait"
  rm -f "$PROG_DIR/$ip"
  log "block retry: $ip in ${BLOCK_RETRY_SEC}s"
}

scan_host() {
  local ip=$1 slot=$2 start
  start=$(date +%s)
  RESULT=
  P1_NOTE=
  FALLBACK=0
  P1=()
  if [ "$DISCOVERY" = 1 ]; then
    set_progress "$ip" "phase0"
    if ! discover "$ip"; then
      # no answer: confirm with the top 1000 ports before HOST_DOWN (SPEC 4.2)
      run_phase "$ip" p0t phase0 "$P1_FLAG" "$RATE" "$slot" "$start" -tp 1000 || { complete "$ip" SCAN_FAILED "$RESULT"; return; }
      if [ -z "$(extract_ports "$ip" "$RAW_DIR/$ip.p0t.txt")" ]; then
        complete "$ip" HOST_DOWN "no_response_ports=${#DISC_PORTS[@]}; top_ports_open=0"; return
      fi
      log "$ip: no discovery answer but top port(s) open; full scan follows"
      FALLBACK=1
    fi
  fi

  run_phase "$ip" p1 phase1 "$P1_FLAG" "$RATE" "$slot" "$start" -p "$PORTS" || { complete "$ip" SCAN_FAILED "$RESULT"; return; }
  mapfile -t P1 < <(extract_ports "$ip" "$RAW_DIR/$ip.p1.txt")
  if [ ${#P1[@]} -eq 0 ]; then
    local det=
    [ "$FALLBACK" = 1 ] && det=discovery_fallback=top_ports
    complete "$ip" NO_OPEN "$det"; return
  fi

  P1_NOTE="phase1_open=${#P1[@]}"
  local pf=$RAW_DIR/$ip.p2.ports
  printf '%s\n' "${P1[@]}" | port_ranges >"$pf"
  run_phase "$ip" p2 phase2 c "$RATE" "$slot" "$start" -pf "$pf" || { complete "$ip" SCAN_FAILED "$RESULT"; return; }
  if [ "$BLOCK_RETRY_SEC" -gt 0 ] && ! any_confirmed "$ip" "$RAW_DIR/$ip.p2.txt"; then write_wait "$ip"; return; fi
  resolve "$ip" "$RAW_DIR/$ip.p2.txt" ""
}

# block retry: phase 2 again at a lower rate, P1 from the wait file
retry_host() {
  local ip=$1 slot=$2 start
  start=$(date +%s)
  RESULT=
  FALLBACK=$(wait_field "$ip" fallback); [ "$FALLBACK" = 1 ] || FALLBACK=0
  mapfile -t P1 < <(wait_field "$ip" p1 | expand_ranges)
  P1_NOTE="phase1_open=${#P1[@]}"
  local pf=$RAW_DIR/$ip.p2.ports
  printf '%s\n' "${P1[@]}" | port_ranges >"$pf"
  if ! run_phase "$ip" p2r retry c "$RETRY_RATE" "$slot" "$start" -pf "$pf"; then resolve "$ip" "" "$RESULT"; return; fi
  if any_confirmed "$ip" "$RAW_DIR/$ip.p2r.txt"; then resolve "$ip" "$RAW_DIR/$ip.p2r.txt" retry_confirmed
  else resolve "$ip" "$RAW_DIR/$ip.p2r.txt" retry_failed; fi
}

# ---------- resume ----------
TODO=()
WAIT_IPS=()
declare -A WAIT_DUE=()
SKIPPED=0
for ip in "${SORTED_HOSTS[@]}"; do
  sf=$HOSTS_DIR/$ip.status
  if [ -f "$sf" ]; then
    prev_status=$(cut -d, -f2 <"$sf")
    if [ "$RETRY_FAILED" -eq 1 ] && [ "$prev_status" = SCAN_FAILED ]; then rm -f "$sf"; else SKIPPED=$((SKIPPED + 1)); continue; fi
  fi
  if [ "$BLOCK_RETRY_SEC" -gt 0 ] && [ -f "$HOSTS_DIR/$ip.wait" ]; then
    due=$(wait_field "$ip" due)
    if [[ "$due" =~ ^[0-9]+$ ]] && [ -n "$(wait_field "$ip" p1 | expand_ranges)" ]; then
      WAIT_IPS+=("$ip"); WAIT_DUE[$ip]=$due; continue
    fi
    warn "${ip}: ignoring malformed wait file"
  fi
  TODO+=("$ip")
done
[ "$SKIPPED" -gt 0 ] && log "resume: skipping $SKIPPED finished host(s)"
[ ${#WAIT_IPS[@]} -gt 0 ] && log "resume: ${#WAIT_IPS[@]} host(s) waiting for block retry"

# ---------- progress report ----------
declare -A START_AT=()
progress_report() {
  local done_n=0 open_n=0 ip f t
  t=$(date +%s)
  for ip in "${SORTED_HOSTS[@]}"; do
    f=$HOSTS_DIR/$ip.status
    [ -f "$f" ] || continue
    done_n=$((done_n + 1))
    open_n=$((open_n + $(cut -d, -f3 <"$f")))
  done
  local -a running=()
  for k in "${!SLOT_IP[@]}"; do [ -n "${SLOT_IP[$k]}" ] && running+=("${SLOT_IP[$k]}"); done
  echo "progress: $done_n/${#SORTED_HOSTS[@]} hosts done, confirmed open ports so far: $open_n, scanning: ${#running[@]}, waiting for block retry: ${#WAIT_IPS[@]}"
  for ip in "${running[@]}"; do
    echo "  $ip $(cat "$PROG_DIR/$ip" 2>/dev/null || echo starting) elapsed=$((t - ${START_AT[$ip]}))s"
  done
  local rem
  for ip in "${WAIT_IPS[@]}"; do
    rem=$((WAIT_DUE[$ip] - t)); [ "$rem" -lt 0 ] && rem=0
    echo "  $ip retry_wait remaining=${rem}s"
  done
}

# ---------- main loop ----------
declare -a SLOT_PID=() SLOT_IP=()
for ((k = 0; k < CONCURRENCY; k++)); do SLOT_PID[$k]=; SLOT_IP[$k]=; done
trap 'kill $(jobs -p) 2>/dev/null; exit 130' INT TERM

reap_slots() {
  local k ip
  for ((k = 0; k < CONCURRENCY; k++)); do
    if [ -n "${SLOT_PID[$k]}" ] && ! kill -0 "${SLOT_PID[$k]}" 2>/dev/null; then
      wait "${SLOT_PID[$k]}" 2>/dev/null
      ip=${SLOT_IP[$k]}
      # host left phase 2 with nothing confirmed: it now waits for the block retry
      if [ ! -f "$HOSTS_DIR/$ip.status" ] && [ -f "$HOSTS_DIR/$ip.wait" ]; then
        WAIT_IPS+=("$ip"); WAIT_DUE[$ip]=$(wait_field "$ip" due)
      fi
      SLOT_PID[$k]=; SLOT_IP[$k]=
    fi
  done
}
busy_slots() { local k n=0; for ((k = 0; k < CONCURRENCY; k++)); do [ -n "${SLOT_PID[$k]}" ] && n=$((n + 1)); done; echo $n; }

# first waiting host whose retry is due, or nothing
due_wait() {
  local ip t; t=$(date +%s)
  for ip in "${WAIT_IPS[@]}"; do [ "${WAIT_DUE[$ip]}" -le "$t" ] && { echo "$ip"; return; }; done
}
drop_wait() {
  local ip keep=()
  for ip in "${WAIT_IPS[@]}"; do [ "$ip" = "$1" ] || keep+=("$ip"); done
  WAIT_IPS=("${keep[@]}"); unset 'WAIT_DUE[$1]'
}

last_report=$(date +%s)
maybe_report() {
  [ "$PROGRESS_INTERVAL" -gt 0 ] || return 0
  local t; t=$(date +%s)
  if [ $((t - last_report)) -ge "$PROGRESS_INTERVAL" ]; then last_report=$t; progress_report; fi
}

next=0
while [ $next -lt ${#TODO[@]} ] || [ "$(busy_slots)" -gt 0 ] || [ ${#WAIT_IPS[@]} -gt 0 ]; do
  reap_slots
  for ((k = 0; k < CONCURRENCY; k++)); do
    [ -z "${SLOT_PID[$k]}" ] || continue
    ip=$(due_wait)
    if [ -n "$ip" ]; then
      drop_wait "$ip"
      log "block retry start $ip rate=$RETRY_RATE"
      START_AT[$ip]=$(date +%s)
      retry_host "$ip" "$k" &
      SLOT_PID[$k]=$!; SLOT_IP[$k]=$ip
      continue
    fi
    [ $next -lt ${#TODO[@]} ] || break
    ip=${TODO[$next]}; next=$((next + 1))
    log "start $ip"
    START_AT[$ip]=$(date +%s)
    scan_host "$ip" "$k" &
    SLOT_PID[$k]=$!; SLOT_IP[$k]=$ip
  done
  sleep 1
  maybe_report
done
wait
trap - INT TERM

# ---------- build final outputs ----------
missing=0
: >"$OUT_DIR/open_ports.csv.tmp"
: >"$OUT_DIR/recheck_targets.txt.tmp"
{
  echo "IP,Status,OpenCount,Detail"
  for ip in "${SORTED_HOSTS[@]}"; do
    sf=$HOSTS_DIR/$ip.status; pf=$HOSTS_DIR/$ip.ports
    if [ ! -f "$sf" ] || [ ! -f "$pf" ]; then missing=$((missing + 1)); continue; fi
    cat "$sf"
    cat "$pf" >>"$OUT_DIR/open_ports.csv.tmp"
    IFS=, read -r _ st _ det <"$sf"
    if [ "$st" = BLOCK_SUSPECTED ] || { [ "$st" = SCAN_FAILED ] && [[ "$det" == *_timeout* || "$det" == *_stalled=* ]]; }; then
      echo "$ip" >>"$OUT_DIR/recheck_targets.txt.tmp"
    fi
  done
} >"$OUT_DIR/host_status.csv.tmp"
{ echo "IP,Port"; cat "$OUT_DIR/open_ports.csv.tmp"; } >"$OUT_DIR/open_ports.csv.tmp2"
mv -f "$OUT_DIR/open_ports.csv.tmp2" "$OUT_DIR/open_ports.csv"; rm -f "$OUT_DIR/open_ports.csv.tmp"
mv -f "$OUT_DIR/host_status.csv.tmp" "$OUT_DIR/host_status.csv"
mv -f "$OUT_DIR/recheck_targets.txt.tmp" "$OUT_DIR/recheck_targets.txt"
rm -rf "$PROG_DIR"
[ "$missing" -gt 0 ] && warn "$missing host(s) have no result"
log "finished scanned=${#TODO[@]} skipped=$SKIPPED output=$OUT_DIR"
exit 0
