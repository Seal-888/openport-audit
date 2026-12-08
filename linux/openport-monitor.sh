#!/usr/bin/env bash
# openport-monitor: runs openport-audit on a schedule, keeps the known exposure state,
# and reports and mails only what changed. Follows docs/SPEC.md section 12 and
# docs/MONITOR.md. The Windows version is windows/openport-monitor.ps1.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
AUDIT=$HERE/openport-audit.sh

usage() {
  cat <<'EOF'
Usage: openport-monitor.sh -r ROOT -m wellknown|full [--today YYYY-MM-DD]

  -r, --root DIR    monitor folder (holds monitor.conf, targets, allowlist.csv, state/ ...)
  -m, --mode MODE   wellknown (1-1023 and every known port) or full (1-65535)
      --today DATE  run as if today were DATE (tests and reprocessing)
  -h, --help        show this help

Exit codes: 0 ok, 1 unapproved NEW_OPEN, 2 config or input error,
            3 scan failed (state not updated), 4 another run holds the lock
EOF
}
die() { echo "openport-monitor: $1" >&2; exit 2; }

ROOT= MODE= TODAY=
while [ $# -gt 0 ]; do
  case $1 in
    -r|--root) ROOT=${2-}; shift 2 ;;
    -m|--mode) MODE=${2-}; shift 2 ;;
    --today) TODAY=${2-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[ -n "$ROOT" ] && [ -n "$MODE" ] || { usage >&2; exit 2; }
case $MODE in wellknown|full) ;; *) die "mode must be wellknown or full" ;; esac
[ -d "$ROOT" ] || die "not a folder: $ROOT"
ROOT=$(cd "$ROOT" && pwd)
[ -n "$TODAY" ] || TODAY=$(date +%Y-%m-%d)

# ---------- date helpers (awk, no GNU date needed) ----------
DATE_AWK='
function dateok(d,  y, m, dd, md) {
  if (d !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) return 0
  y = substr(d, 1, 4) + 0; m = substr(d, 6, 2) + 0; dd = substr(d, 9, 2) + 0
  if (m < 1 || m > 12 || dd < 1) return 0
  md = (m == 2) ? (((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) ? 29 : 28) : ((m == 4 || m == 6 || m == 9 || m == 11) ? 30 : 31)
  return dd <= md
}
function dnum(d,  y, m, dd, era, yoe, doy) {
  y = substr(d, 1, 4) + 0; m = substr(d, 6, 2) + 0; dd = substr(d, 9, 2) + 0
  if (m <= 2) y--
  era = int(y / 400); yoe = y - era * 400
  doy = int((153 * ((m + 9) % 12) + 2) / 5) + dd - 1
  return era * 146097 + yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
}
function dstr(n,  z, era, doe, yoe, y, doy, mp, d, m) {
  z = n; era = int(z / 146097); doe = z - era * 146097
  yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
  y = yoe + era * 400; doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100))
  mp = int((5 * doy + 2) / 153); d = doy - int((153 * mp + 2) / 5) + 1
  m = (mp < 10) ? mp + 3 : mp - 9
  if (m <= 2) y++
  return sprintf("%04d-%02d-%02d", y, m, d)
}'
date_ok() { awk "$DATE_AWK"' BEGIN { exit !dateok(ARGV[1]) }' "$1"; }
date_add() { awk "$DATE_AWK"' BEGIN { print dstr(dnum(ARGV[1]) + ARGV[2]) }' "$1" "$2"; }
date_ok "$TODAY" || die "--today must be a valid YYYY-MM-DD date"
DAY=${TODAY//-/}

LOGFILE=$ROOT/monitor.log
log() { printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$*" >>"$LOGFILE"; echo "$*"; }

# ---------- configuration (monitor.conf) ----------
C_targets=targets.txt C_naabu=naabu C_rate=300 C_concurrency=5 C_scan_type=auto C_discovery=on
C_block_retry_minutes=5 C_host_timeout=1800 C_metrics_port=63636 C_progress_interval=60
C_wellknown_ports=1-1023 C_stale_days=7 C_runs_keep_days=90 C_reports_keep_days=365
C_scanner_exception=unknown C_mail=none C_mail_from= C_mail_to= C_smtp_host= C_smtp_port=587
C_smtp_tls=starttls C_smtp_user= C_smtp_password_env=OPENPORT_SMTP_PASSWORD
C_sendmail_path=sendmail C_mail_file_dir=mail_sent
KEYS=" targets naabu rate concurrency scan_type discovery block_retry_minutes host_timeout metrics_port progress_interval wellknown_ports stale_days runs_keep_days reports_keep_days scanner_exception mail mail_from mail_to smtp_host smtp_port smtp_tls smtp_user smtp_password_env sendmail_path mail_file_dir "

CONF=$ROOT/monitor.conf
[ -f "$CONF" ] || die "missing $CONF"
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  line=${line%$'\r'}
  [ "$n" = 1 ] && line=${line#$'\xef\xbb\xbf'}
  [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
  [[ "$line" =~ ^[[:space:]]*([a-z_]+)[[:space:]]*=[[:space:]]*(.*[^[:space:]])?[[:space:]]*$ ]] ||
    die "monitor.conf:$n: expected key = value"
  key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]-}
  [[ "$KEYS" == *" $key "* ]] || die "monitor.conf:$n: unknown key '$key'"
  printf -v "C_$key" '%s' "$val"
done <"$CONF"

int_ok() { [[ "$2" =~ ^[0-9]+$ ]] && [ "${#2}" -le 9 ] && [ "$2" -ge "$3" ] && [ "$2" -le "$4" ] || die "monitor.conf: $1 must be $3-$4"; }
ranges_ok() { [[ "$1" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]] && awk -v s="$1" 'BEGIN { n = split(s, a, ","); for (i = 1; i <= n; i++) { k = split(a[i], b, "-"); if (b[1] < 1 || b[k] > 65535 || b[1] > b[k]) exit 1 } }'; }
int_ok rate "$C_rate" 1 100000
int_ok concurrency "$C_concurrency" 1 1000
int_ok host_timeout "$C_host_timeout" 1 604800
int_ok progress_interval "$C_progress_interval" 0 86400
int_ok stale_days "$C_stale_days" 1 3650
int_ok runs_keep_days "$C_runs_keep_days" 1 36500
int_ok reports_keep_days "$C_reports_keep_days" 1 36500
int_ok smtp_port "$C_smtp_port" 1 65535
[[ "$C_metrics_port" =~ ^[0-9]+$ ]] && { [ "$C_metrics_port" = 0 ] || { [ "$C_metrics_port" -ge 1024 ] && [ "$C_metrics_port" -le 65000 ]; }; } ||
  die "monitor.conf: metrics_port must be 0 or 1024-65000"
[[ "$C_block_retry_minutes" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "monitor.conf: block_retry_minutes must be a number"
case $C_scan_type in auto|syn|connect) ;; *) die "monitor.conf: scan_type must be auto, syn or connect" ;; esac
case $C_discovery in on|off) ;; *) die "monitor.conf: discovery must be on or off" ;; esac
case $C_scanner_exception in yes|no|unknown) ;; *) die "monitor.conf: scanner_exception must be yes, no or unknown" ;; esac
ranges_ok "$C_wellknown_ports" || die "monitor.conf: wellknown_ports must be ranges like 1-1023"
case $C_mail in
  none|file) ;;
  sendmail|smtp)
    [ -n "$C_mail_from" ] && [ -n "$C_mail_to" ] || die "monitor.conf: mail = $C_mail needs mail_from and mail_to"
    if [ "$C_mail" = smtp ]; then
      [ -n "$C_smtp_host" ] || die "monitor.conf: mail = smtp needs smtp_host"
      case $C_smtp_tls in starttls|implicit|none) ;; *) die "monitor.conf: smtp_tls must be starttls, implicit or none" ;; esac
      [[ "$C_smtp_password_env" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "monitor.conf: smtp_password_env must be a variable name"
      if [ -n "$C_smtp_user" ] && [ -z "${!C_smtp_password_env-}" ]; then
        die "environment variable $C_smtp_password_env is empty (SMTP password)"
      fi
      command -v curl >/dev/null 2>&1 || die "mail = smtp needs curl"
    else
      command -v "$C_sendmail_path" >/dev/null 2>&1 || die "sendmail not found: $C_sendmail_path"
    fi ;;
  *) die "monitor.conf: mail must be none, file, sendmail or smtp" ;;
esac
abs() { case $1 in /*|[A-Za-z]:[\\/]*) printf '%s' "$1" ;; *) printf '%s/%s' "$ROOT" "$1" ;; esac; }
TARGETS=$(abs "$C_targets")
[ -f "$TARGETS" ] || die "targets file not found: $TARGETS"
MAILDIR=$(abs "$C_mail_file_dir")

STATE=$ROOT/state RUNS=$ROOT/runs REPORTS=$ROOT/reports OUTBOX=$ROOT/outbox
KP=$STATE/known_ports.csv KH=$STATE/known_hosts.csv LS=$STATE/last_summary.txt
ALLOW=$ROOT/allowlist.csv
KP_HEAD='IP,Port,FirstSeen,LastSeen,LastChecked,State,UnverifiedSince,Approved'
KH_HEAD='IP,Status,LastChecked'
AL_HEAD='IP,Port,Owner,Reason,Expires'
EV_HEAD='Date,IP,Port,Event,Approved,Detail'
mkdir -p "$STATE" "$RUNS" "$REPORTS" || die "cannot create folders under $ROOT"

# ---------- lock ----------
LOCK=$ROOT/monitor.lock
take_lock() {
  ( set -o noclobber; echo "$$" >"$LOCK" ) 2>/dev/null && return 0
  local pid
  pid=$(head -n 1 "$LOCK" 2>/dev/null | tr -d '\r')
  if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then return 1; fi
  log "removing stale lock (pid ${pid:-unknown})"
  rm -f "$LOCK"
  ( set -o noclobber; echo "$$" >"$LOCK" ) 2>/dev/null
}
if ! take_lock; then
  log "skipped: another run holds $LOCK"
  exit 4
fi
TMP=$(mktemp -d "${TMPDIR:-/tmp}/openport-monitor.XXXXXX") || { rm -f "$LOCK"; die "cannot create a temp folder"; }
trap 'rm -f "$LOCK"; rm -rf "$TMP"' EXIT

# ---------- mail ----------
MAILSEQ=0
# queue_mail SUBJECT BODYFILE [ATTACHMENT relative to ROOT]
queue_mail() {
  [ "$C_mail" = none ] && return 0
  mkdir -p "$OUTBOX"
  MAILSEQ=$((MAILSEQ + 1))
  local f=$OUTBOX/${RUNID}_$MAILSEQ.msg
  { printf 'Subject: %s\n' "$1"; [ -n "${3-}" ] && printf 'Attach: %s\n' "$3"; printf '\n'; cat "$2"; } >"$f.tmp" && mv -f "$f.tmp" "$f"
}
b64() { base64 | tr -d '\r'; }
build_mime() { # MSGFILE OUT
  local subject attach boundary
  subject=$(sed -n 's/^Subject: //p;/^$/q' "$1")
  attach=$(sed -n 's/^Attach: //p;/^$/q' "$1")
  boundary=openport-$(date +%s)-$$
  {
    printf 'From: %s\nTo: %s\nSubject: =?UTF-8?B?%s?=\nDate: %s\nMIME-Version: 1.0\n' \
      "$C_mail_from" "$C_mail_to" "$(printf '%s' "$subject" | base64 | tr -d '\r\n')" "$(LC_ALL=C date -R)"
    printf 'Content-Type: multipart/mixed; boundary="%s"\n\n--%s\n' "$boundary" "$boundary"
    printf 'Content-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n'
    sed '1,/^$/d' "$1" | b64
    if [ -n "$attach" ] && [ -f "$ROOT/$attach" ]; then
      local name=${attach##*/}
      printf -- '--%s\nContent-Type: text/csv; charset=UTF-8; name="%s"\nContent-Disposition: attachment; filename="%s"\nContent-Transfer-Encoding: base64\n\n' \
        "$boundary" "$name" "$name"
      b64 <"$ROOT/$attach"
    fi
    printf -- '--%s--\n' "$boundary"
  } >"$2"
}
send_one() { # MSGFILE -> 0 on success; error text in $SEND_ERR
  SEND_ERR=
  case $C_mail in
    file)
      mkdir -p "$MAILDIR" && mv -f "$1" "$MAILDIR/" 2>"$TMP/send.err" || { SEND_ERR=$(head -c 300 "$TMP/send.err"); return 1; } ;;
    sendmail)
      build_mime "$1" "$TMP/mime.eml"
      "$C_sendmail_path" -t -oi <"$TMP/mime.eml" 2>"$TMP/send.err" || { SEND_ERR=$(head -c 300 "$TMP/send.err"); return 1; }
      rm -f "$1" ;;
    smtp)
      build_mime "$1" "$TMP/mime.eml"
      local url scheme=smtp tlsopt=() rcpt=() r
      [ "$C_smtp_tls" = implicit ] && scheme=smtps
      [ "$C_smtp_tls" = starttls ] && tlsopt=(--ssl-reqd)
      url=$scheme://$C_smtp_host:$C_smtp_port
      IFS=, read -r -a rl <<<"$C_mail_to"
      for r in "${rl[@]}"; do r=$(printf '%s' "$r" | tr -d '[:space:]'); [ -n "$r" ] && rcpt+=(--mail-rcpt "$r"); done
      # The password goes to curl through its config on stdin, never on the command line or in the log.
      local pw=${!C_smtp_password_env-}
      pw=${pw//\\/\\\\}; pw=${pw//\"/\\\"}
      local cuser=${C_smtp_user//\\/\\\\}; cuser=${cuser//\"/\\\"}
      { [ -n "$C_smtp_user" ] && printf 'user = "%s:%s"\n' "$cuser" "$pw"; } |
        curl -sS --connect-timeout 20 --max-time 120 "${tlsopt[@]}" --url "$url" --mail-from "$C_mail_from" "${rcpt[@]}" \
          --upload-file "$TMP/mime.eml" --crlf -K - 2>"$TMP/send.err" ||
        { SEND_ERR=$(head -c 300 "$TMP/send.err"); return 1; }
      rm -f "$1" ;;
  esac
}
deliver_mail() {
  [ "$C_mail" = none ] && return 0
  [ -d "$OUTBOX" ] || return 0
  local f
  for f in $(cd "$OUTBOX" && ls -1 -- *.msg 2>/dev/null | LC_ALL=C sort); do
    if send_one "$OUTBOX/$f"; then
      log "mail sent: $f ($C_mail)"
    else
      log "mail send failed, kept in outbox for the next run: $f: ${SEND_ERR//$'\n'/ }"
      return 0
    fi
  done
}

# ---------- retention ----------
cleanup_old() {
  local cut_runs cut_reports d
  cut_runs=$(date_add "$TODAY" "-$C_runs_keep_days"); cut_runs=${cut_runs//-/}
  cut_reports=$(date_add "$TODAY" "-$C_reports_keep_days"); cut_reports=${cut_reports//-/}
  for d in "$RUNS"/*; do
    [ -d "$d" ] || continue
    case ${d##*/} in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]_*) ;; *) continue ;; esac
    [[ "${d##*/}" < "$cut_runs" ]] && { rm -rf "$d"; log "removed old run ${d##*/}"; }
  done
  for d in "$REPORTS"/*; do
    [ -f "$d" ] || continue
    case ${d##*/} in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]_*) ;; *) continue ;; esac
    [[ "${d##*/}" < "$cut_reports" ]] && { rm -f "$d"; log "removed old report ${d##*/}"; }
  done
}

# ---------- run folder and scan range ----------
RUNID=${DAY}_$MODE
k=1
while [ -e "$RUNS/$RUNID" ]; do k=$((k + 1)); RUNID=${DAY}_${MODE}_$k; done
RUN=$RUNS/$RUNID
mkdir -p "$RUN"

# CSV inputs: copy with header if missing, so awk always sees every file.
for pair in "$ALLOW|$AL_HEAD|allow" "$KP|$KP_HEAD|kp" "$KH|$KH_HEAD|kh"; do
  f=${pair%%|*}; rest=${pair#*|}; head=${rest%|*}; name=${rest#*|}
  if [ -f "$f" ]; then cp "$f" "$TMP/$name.csv"; else printf '%s\n' "$head" >"$TMP/$name.csv"; fi
done

compress() { sort -n -u | awk 'NR == 1 { a = b = $1; next } $1 == b + 1 { b = $1; next } { out = out (out == "" ? "" : ",") (a == b ? a : a "-" b); a = b = $1 } END { if (NR) print out (out == "" ? "" : ",") (a == b ? a : a "-" b) }'; }
if [ "$MODE" = full ]; then
  PORTS=1-65535
else
  PORTS=$({ awk -v s="$C_wellknown_ports" 'BEGIN { n = split(s, a, ","); for (i = 1; i <= n; i++) { k = split(a[i], b, "-"); for (p = b[1]; p <= b[k]; p++) print p } }'
            awk -F, 'NR > 1 && $2 ~ /^[0-9]+$/ { print $2 }' "$TMP/kp.csv"; } | compress)
fi
log "start $RUNID mode=$MODE ports=$PORTS"

fail_run() {
  log "MONITOR_FAILED $RUNID: $1 (state not updated)"
  printf '점검 실패: %s %s\n사유: %s\n상태 파일은 갱신하지 않았습니다. 실행 폴더: runs/%s\n' "$TODAY" "$MODE" "$1" "$RUNID" >"$TMP/fail.txt"
  queue_mail "[openport] 점검 실패" "$TMP/fail.txt"
  deliver_mail
  cleanup_old
  exit 3
}

# ---------- compare with the known state ----------
# compare HOST_STATUS OPEN_PORTS: writes $TMP/kp.out kh.out ev.out cnt.out, returns 2 on bad input
compare() {
awk -v today="$TODAY" -v mode="$MODE" -v scan="$PORTS" -v stale="$C_stale_days" \
    -v kpout="$TMP/kp.out" -v khout="$TMP/kh.out" -v evout="$TMP/ev.out" -v cntout="$TMP/cnt.out" "$DATE_AWK"'
function bad(msg) { printf "%s:%d: %s\n", FILENAME, FNR, msg > "/dev/stderr"; err = 1; exit 2 }
function ipok(ip,   n, a, i) {
  n = split(ip, a, ".")
  if (n != 4) return 0
  for (i = 1; i <= 4; i++) if (a[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || a[i] + 0 > 255) return 0
  return 1
}
function portok(p) { return p ~ /^[1-9][0-9]*$/ && length(p) <= 5 && p + 0 <= 65535 }
function full(s) { return s == "OK" || s == "SYNPROXY_SUSPECTED" }
function inscan(p,   i) { for (i = 1; i <= nr; i++) if (p >= lo[i] && p <= hi[i]) return 1; return 0 }
function approved(ip, p) { return ((ip, p) in al) && (al[ip, p] == "" || al[ip, p] >= today) }
function key(ip, p,   o) { split(ip, o, "."); return o[1] "\t" o[2] "\t" o[3] "\t" o[4] "\t" p }
function ev(ip, p, e, ap, det) {
  print key(ip, (p == "" ? 0 : p)) "\t" today "," ip "," p "," e "," ap "," det > evout
  if (e == "NEW_OPEN" && ap == "N") unapproved++
  events++
}
function kp(ip, p, first, last, chk, st, since, ap) { print key(ip, p) "\t" ip "," p "," first "," last "," chk "," st "," since "," ap > kpout }
BEGIN {
  FS = ","
  split("OK NO_OPEN HOST_DOWN BLOCK_SUSPECTED SYNPROXY_SUSPECTED SCAN_FAILED", t, " ")
  for (i in t) known[t[i]] = 1
  nr = split(scan, parts, ",")
  for (i = 1; i <= nr; i++) { k = split(parts[i], ab, "-"); lo[i] = ab[1] + 0; hi[i] = ab[k] + 0 }
  head[1] = "IP,Port,Owner,Reason,Expires"
  head[2] = "IP,Port,FirstSeen,LastSeen,LastChecked,State,UnverifiedSince,Approved"
  head[3] = "IP,Status,LastChecked"
  head[4] = "IP,Status,OpenCount,Detail"
  head[5] = "IP,Port"
  printf "" > kpout; printf "" > khout; printf "" > evout
}
FNR == 1 { fi++; if (substr($0, 1, 3) == "\357\273\277") $0 = substr($0, 4) }
{ sub(/\r$/, "") }
FNR == 1 { if ($0 != head[fi]) bad("header must be " head[fi]); next }
$0 == "" { next }
fi == 1 {
  if (NF != 5) bad("expected 5 fields (no commas inside Owner or Reason)")
  if (!ipok($1)) bad("invalid IPv4 \047" $1 "\047")
  if (!portok($2)) bad("invalid port \047" $2 "\047")
  if ($5 != "" && !dateok($5)) bad("Expires must be empty or YYYY-MM-DD")
  if (($1, $2 + 0) in al) bad("duplicate entry " $1 "," $2)
  al[$1, $2 + 0] = $5; next
}
fi == 2 {
  if (NF != 8) bad("expected 8 fields")
  if (!ipok($1) || !portok($2)) bad("invalid IP or port")
  if (!dateok($3) || !dateok($4) || !dateok($5)) bad("invalid date")
  if ($6 == "OPEN" && $7 != "") bad("UnverifiedSince must be empty for OPEN")
  if ($6 == "UNVERIFIED" && !dateok($7)) bad("invalid UnverifiedSince")
  if ($6 != "OPEN" && $6 != "UNVERIFIED") bad("State must be OPEN or UNVERIFIED")
  if ($8 != "Y" && $8 != "N") bad("Approved must be Y or N")
  p = $2 + 0
  if (($1, p) in kst) bad("duplicate entry " $1 "," $2)
  kst[$1, p] = $6; kfirst[$1, p] = $3; klast[$1, p] = $4; kchk[$1, p] = $5; ksince[$1, p] = $7; kap[$1, p] = $8
  kports[$1] = kports[$1] " " p; khost[$1] = 1; next
}
fi == 3 {
  if (NF != 3) bad("expected 3 fields")
  if (!ipok($1)) bad("invalid IPv4 \047" $1 "\047")
  if (!($2 in known)) bad("unknown status \047" $2 "\047")
  if (!dateok($3)) bad("invalid date")
  if ($1 in hst) bad("duplicate host " $1)
  hst[$1] = $2; khost[$1] = 1; next
}
fi == 4 {
  if (NF != 4) bad("expected 4 fields")
  if (!ipok($1)) bad("invalid IPv4 \047" $1 "\047")
  if (!($2 in known)) bad("unknown status \047" $2 "\047")
  rst[$1] = $2
  n = split($4, items, "; ")
  for (i = 1; i <= n; i++) if (substr(items[i], 1, 12) == "unconfirmed=") {
    m = split(substr(items[i], 13), up, " ")
    for (j = 1; j <= m; j++) unc[$1, up[j] + 0] = 1
  }
  next
}
fi == 5 {
  if (NF != 2) bad("expected 2 fields")
  if (portok($2) && ($1 in rst) && !(($1, $2 + 0) in rp)) { rp[$1, $2 + 0] = 1; rports[$1] = rports[$1] " " ($2 + 0) }
}
END {
  if (err) exit 2
  for (ip in khost) if (!(ip in rst))
    ev(ip, "", "MISSING_HOST", "", "previous_status=" (ip in hst ? hst[ip] : "unknown") "; removed_ports=" split(kports[ip], pl, " "))
  for (ip in rst) {
    sb = rst[ip]
    if (full(sb)) verified++; else unverifiable++
    if (!(ip in hst)) ev(ip, "", "NEW_HOST", "", "status=" sb)
    else if (hst[ip] != sb) ev(ip, "", "HOST_STATUS_CHANGED", "", "previous_status=" hst[ip] "; current_status=" sb)
    print key(ip, 0) "\t" ip "," sb "," today > khout
    split("", seen)
    n = split(kports[ip] " " rports[ip], pl, " ")
    for (i = 1; i <= n; i++) {
      p = pl[i] + 0
      if (p in seen) continue
      seen[p] = 1
      kn = ((ip, p) in kst)
      if (!inscan(p)) {
        if (kn) kp(ip, p, kfirst[ip, p], klast[ip, p], kchk[ip, p], kst[ip, p], ksince[ip, p], kap[ip, p])
        continue
      }
      ap = approved(ip, p) ? "Y" : "N"
      if ((ip, p) in rp) {
        if (!kn) { ev(ip, p, "NEW_OPEN", ap, ""); kp(ip, p, today, today, today, "OPEN", "", ap) }
        else if (kst[ip, p] == "UNVERIFIED") {
          ev(ip, p, "REVERIFIED", ap, "unverified_since=" ksince[ip, p])
          kp(ip, p, kfirst[ip, p], today, today, "OPEN", "", ap)
        } else {
          if (kap[ip, p] == "Y" && ap == "N") ev(ip, p, "NEW_OPEN", "N", ((ip, p) in al) ? "approval_expired" : "approval_removed")
          kp(ip, p, kfirst[ip, p], today, today, "OPEN", "", ap)
        }
      } else if (full(sb) && !((ip, p) in unc)) {
        ev(ip, p, "CLOSED", ap, "previous_state=" kst[ip, p])
      } else if (kst[ip, p] == "OPEN") {
        ev(ip, p, "UNVERIFIED", ap, full(sb) ? "unconfirmed" : "host_status=" sb)
        kp(ip, p, kfirst[ip, p], klast[ip, p], today, "UNVERIFIED", today, ap)
      } else {
        d = dnum(today) - dnum(ksince[ip, p])
        if (mode == "full" && d >= stale) ev(ip, p, "STALE", ap, "unverified_since=" ksince[ip, p] "; days=" d)
        kp(ip, p, kfirst[ip, p], klast[ip, p], today, "UNVERIFIED", ksince[ip, p], ap)
      }
    }
  }
  print unapproved + 0, verified + 0, unverifiable + 0, events + 0 > cntout
}' "$TMP/allow.csv" "$TMP/kp.csv" "$TMP/kh.csv" "$1" "$2"
}
# Check allowlist.csv and the state files before spending hours on a scan.
printf 'IP,Status,OpenCount,Detail
' >"$TMP/empty_hs.csv"; printf 'IP,Port
' >"$TMP/empty_op.csv"
compare "$TMP/empty_hs.csv" "$TMP/empty_op.csv" || { log "input error (see the message above); nothing scanned"; rmdir "$RUN" 2>/dev/null; exit 2; }

# ---------- scan ----------
args=(-o "$RUN" --naabu "$C_naabu" --rate "$C_rate" -c "$C_concurrency" --scan-type "$C_scan_type"
  --block-retry-minutes "$C_block_retry_minutes" --host-timeout "$C_host_timeout"
  --metrics-port "$C_metrics_port" --progress-interval "$C_progress_interval" -p "$PORTS")
[ "$C_discovery" = off ] && args+=(--no-discovery)
bash "$AUDIT" "${args[@]}" "$TARGETS" >"$RUN/audit_console.txt" 2>&1
rc=$?
[ "$rc" = 0 ] || fail_run "openport-audit exit code $rc"
for f in host_status.csv open_ports.csv; do [ -f "$RUN/$f" ] || fail_run "missing $f"; done
rows=$(awk 'NR > 1 && $0 != ""' "$RUN/host_status.csv" | wc -l)
failed=$(awk -F, 'NR > 1 && $2 == "SCAN_FAILED"' "$RUN/host_status.csv" | wc -l)
[ "$rows" -gt 0 ] || fail_run "no hosts in host_status.csv"
[ "$failed" -lt "$rows" ] || fail_run "every host is SCAN_FAILED"

compare "$RUN/host_status.csv" "$RUN/open_ports.csv" || { log "input error (see the message above); state not updated"; exit 2; }
read -r UNAPPROVED VERIFIED UNVERIFIABLE EVENTS <"$TMP/cnt.out"

ksort() { LC_ALL=C sort -t "$(printf '\t')" -k1,1n -k2,2n -k3,3n -k4,4n -k5,5n "$1" | cut -f6; }

# ---------- update the state atomically ----------
{ echo "$KP_HEAD"; ksort "$TMP/kp.out"; } >"$KP.tmp" &&
  { echo "$KH_HEAD"; ksort "$TMP/kh.out"; } >"$KH.tmp" &&
  mv -f "$KP.tmp" "$KP" && mv -f "$KH.tmp" "$KH" || { log "cannot write the state files"; exit 2; }
log "state updated: $(($(wc -l <"$KP") - 1)) known port(s), $(($(wc -l <"$KH") - 1)) host(s)"

# ---------- reports ----------
LIMIT_TEXT() {
  local ex
  case $C_scanner_exception in yes) ex=예 ;; no) ex=아니오 ;; *) ex=모름 ;; esac
  printf '> 이 결과는 스캐너 IP에서 본 모습입니다. 스캔 탐지·차단으로 열린 포트가 결과에서 빠질 수 있어, 결과에 없는 포트가 닫힌 것은 아닙니다.\n'
  printf '> 스캐너 IP 예외 등록: %s. 예외가 없는 구간은 방화벽 정책과 대조해야 합니다.\n' "$ex"
}
REP=$REPORTS/${DAY}_$MODE
{ echo "$EV_HEAD"; ksort "$TMP/ev.out"; } >"$REP.csv"
{
  printf '# openport 점검 결과 %s (%s)\n\n' "$TODAY" "$MODE"
  LIMIT_TEXT
  printf '\n- 점검 범위: %s\n- 호스트: 확인 %d대, 확인 불가 %d대\n- 미승인 새 노출: %d건, 그 밖의 변화: %d건\n' \
    "$PORTS" "$VERIFIED" "$UNVERIFIABLE" "$UNAPPROVED" "$((EVENTS - UNAPPROVED))"
  awk -F, 'NR > 1 && $4 == "NEW_OPEN" && $5 == "N" { r[++n] = "| " $2 " | " $3 " | " $6 " |" }
    NR > 1 && !($4 == "NEW_OPEN" && $5 == "N") { o[++m] = "| " $2 " | " $3 " | " $4 " | " $5 " | " $6 " |" }
    END {
      print "\n## 미승인 새 노출\n"
      if (n) { print "| IP | Port | Detail |\n|---|---|---|"; for (i = 1; i <= n; i++) print r[i] } else print "없음"
      print "\n## 그 밖의 변화\n"
      if (m) { print "| IP | Port | Event | Approved | Detail |\n|---|---|---|---|---|"; for (i = 1; i <= m; i++) print o[i] } else print "없음"
    }' "$REP.csv"
} >"$REP.md"
log "report written: reports/${DAY}_$MODE.md, unapproved NEW_OPEN $UNAPPROVED, other changes $((EVENTS - UNAPPROVED))"

# ---------- daily mail ----------
if [ "$UNAPPROVED" -gt 0 ]; then
  queue_mail "[openport] 새 노출 ${UNAPPROVED}건" "$REP.md" "reports/${DAY}_$MODE.csv"
else
  printf '이상 없음: %s %s, 확인 %d대, 확인 불가 %d대, 그 밖의 변화 %d건 (주간 요약에 포함)\n' \
    "$TODAY" "$MODE" "$VERIFIED" "$UNVERIFIABLE" "$EVENTS" >"$TMP/ok.txt"
  queue_mail "[openport] 이상 없음" "$TMP/ok.txt"
fi

# ---------- weekly summary (full runs) ----------
if [ "$MODE" = full ]; then
  since=
  [ -f "$LS" ] && since=$(head -n 1 "$LS" | tr -d '\r')
  date_ok "${since:-x}" || since=$(date_add "$TODAY" -7)
  from=$(date_add "$since" 1)
  WK=$REPORTS/${DAY}_weekly
  {
    echo "$EV_HEAD"
    for f in $(cd "$REPORTS" && ls -1 -- [0-9]*_wellknown.csv [0-9]*_full.csv 2>/dev/null | LC_ALL=C sort); do
      awk -F, -v a="$from" -v b="$TODAY" 'FNR > 1 { sub(/\r$/, "") } FNR > 1 && $1 >= a && $1 <= b' "$REPORTS/$f"
    done | LC_ALL=C sort -s -t, -k1,1
  } >"$WK.csv"
  {
    printf '# openport 주간 요약 %s\n\n' "$TODAY"
    LIMIT_TEXT
    printf '\n- 기간: %s ~ %s\n' "$from" "$TODAY"
    awk -F, 'NR > 1 { c[$4]++; if ($4 == "NEW_OPEN" && $5 == "N") u++; rows[++n] = "| " $1 " | " $2 " | " $3 " | " $4 " | " $5 " | " $6 " |" }
      END {
        split("NEW_OPEN REVERIFIED CLOSED UNVERIFIED STALE NEW_HOST MISSING_HOST HOST_STATUS_CHANGED", e, " ")
        s = "- 변화: "
        for (i = 1; i <= 8; i++) s = s (i > 1 ? ", " : "") e[i] " " (c[e[i]] + 0) "건" (i == 1 ? " (미승인 " (u + 0) "건)" : "")
        print s
        print "\n## 변화 목록\n"
        if (n) { print "| Date | IP | Port | Event | Approved | Detail |\n|---|---|---|---|---|---|"; for (i = 1; i <= n; i++) print rows[i] } else print "없음"
      }' "$WK.csv"
  } >"$WK.md"
  printf '%s\n' "$TODAY" >"$LS.tmp" && mv -f "$LS.tmp" "$LS"
  wn=$(($(wc -l <"$WK.csv") - 1))
  queue_mail "[openport] 주간 요약 ${wn}건" "$WK.md" "reports/${DAY}_weekly.csv"
  log "weekly summary written: reports/${DAY}_weekly.md ($wn change(s) since $from)"
fi

deliver_mail
cleanup_old
log "done $RUNID"
[ "$UNAPPROVED" -gt 0 ] && exit 1
exit 0
