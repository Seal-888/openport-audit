#!/usr/bin/env bash
# openport-diff: compares two openport-audit result folders and writes only what changed.
# Follows docs/SPEC.md section 11. The Windows version is windows/openport-diff.ps1.
set -u
export LC_ALL=C

usage() {
  cat <<'EOF'
Usage: openport-diff.sh [-o FILE] PREVIOUS_DIR CURRENT_DIR

Compares host_status.csv and open_ports.csv of two openport-audit result folders
and writes the changes as CSV (IP,Port,Change,Detail).

  -o FILE   output file (default CURRENT_DIR/changes.csv)
  -h        show this help

Exit codes: 0 = no NEW_OPEN, 1 = at least one NEW_OPEN, 2 = option or input error
EOF
}
die() { echo "openport-diff: $1" >&2; exit 2; }

out=
args=()
while [ $# -gt 0 ]; do
  case $1 in
    -o|--output) [ $# -ge 2 ] || die "$1 needs a file name"; out=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; args+=("$@"); break ;;
    -?*) die "unknown option: $1" ;;
    *) args+=("$1"); shift ;;
  esac
done
[ ${#args[@]} -eq 2 ] || { usage >&2; exit 2; }
prev=${args[0]}
cur=${args[1]}
for d in "$prev" "$cur"; do
  [ -d "$d" ] || die "not a folder: $d"
  for f in host_status.csv open_ports.csv; do
    [ -f "$d/$f" ] || die "missing file: $d/$f"
  done
done
[ -n "$out" ] || out=$cur/changes.csv
if [ "$(cd "$prev" && pwd -P)" = "$(cd "$cur" && pwd -P)" ]; then
  echo "openport-diff: warning: previous and current are the same folder: $cur" >&2
fi

tmp=$(mktemp "${TMPDIR:-/tmp}/openport-diff.XXXXXX") || die "cannot create a temp file"
trap 'rm -f "$tmp" "$tmp.count"' EXIT

# Rows go to $tmp as "o1<TAB>o2<TAB>o3<TAB>o4<TAB>port<TAB>csv row" (port 0 = host row) for sorting.
awk -v countfile="$tmp.count" '
function bad(msg) { printf "%s:%d: %s\n", FILENAME, FNR, msg > "/dev/stderr"; err = 1; exit 2 }
function ipok(ip,   n, a, i) {
  n = split(ip, a, ".")
  if (n != 4) return 0
  for (i = 1; i <= 4; i++) if (a[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || a[i] + 0 > 255) return 0
  return 1
}
function full(s) { return s == "OK" || s == "SYNPROXY_SUSPECTED" }
function emit(ip, port, change, detail,   o) {
  split(ip, o, ".")
  printf "%s\t%s\t%s\t%s\t%s\t%s,%s,%s,%s\n", o[1], o[2], o[3], o[4], (port == "" ? 0 : port), ip, port, change, detail
  cnt[change]++
}
BEGIN {
  FS = ","
  split("OK NO_OPEN HOST_DOWN BLOCK_SUSPECTED SYNPROXY_SUSPECTED SCAN_FAILED", t, " ")
  for (i in t) known[t[i]] = 1
}
FNR == 1 {
  fi++
  if (substr($0, 1, 3) == "\357\273\277") $0 = substr($0, 4)
}
{ sub(/\r$/, "") }
FNR == 1 {
  want = (fi % 2 == 1) ? "IP,Status,OpenCount,Detail" : "IP,Port"
  if ($0 != want) bad("header must be " want)
  next
}
$0 == "" { next }
fi % 2 == 1 {
  side = (fi == 1) ? "a" : "b"
  if (NF != 4) bad("expected 4 fields")
  if (!ipok($1)) bad("invalid IPv4 \047" $1 "\047")
  if (!($2 in known)) bad("unknown status \047" $2 "\047")
  if ((side, $1) in st) bad("duplicate host " $1)
  st[side, $1] = $2
  hosts[$1] = 1
  if (side == "b") {
    n = split($4, items, "; ")
    for (i = 1; i <= n; i++) if (substr(items[i], 1, 12) == "unconfirmed=") {
      m = split(substr(items[i], 13), up, " ")
      for (j = 1; j <= m; j++) unc[$1, up[j]] = 1
    }
  }
  next
}
{
  side = (fi == 2) ? "a" : "b"
  if (NF != 2) bad("expected 2 fields")
  if (!ipok($1)) bad("invalid IPv4 \047" $1 "\047")
  if ($2 ~ /^[1-9][0-9]*$/ && length($2) <= 5 && $2 + 0 <= 65535) {
    if (!((side, $1, $2) in pt)) { pt[side, $1, $2] = 1; ports[side, $1] = ports[side, $1] " " $2 }
  } else if ($2 !~ /^(N\/A|HOST_DOWN|SCAN_FAILED|BLOCK_SUSPECTED)$/) bad("invalid port \047" $2 "\047")
}
END {
  if (err) exit 2
  for (ip in hosts) {
    if (!(("a", ip) in st)) {
      emit(ip, "", "NEW_HOST", "current_status=" st["b", ip])
      n = split(ports["b", ip], pl, " ")
      for (i = 1; i <= n; i++) emit(ip, pl[i], "NEW_OPEN", "new_host")
      continue
    }
    sa = st["a", ip]
    if (!(("b", ip) in st)) {
      emit(ip, "", "MISSING_HOST", "previous_status=" sa "; previous_open_count=" split(ports["a", ip], pl, " "))
      continue
    }
    sb = st["b", ip]
    if (sa != sb) emit(ip, "", "STATUS_CHANGED", "previous_status=" sa "; current_status=" sb)
    n = split(ports["b", ip], pl, " ")
    for (i = 1; i <= n; i++) if (!(("a", ip, pl[i]) in pt))
      emit(ip, pl[i], "NEW_OPEN", full(sa) ? "" : "previous_status=" sa)
    n = split(ports["a", ip], pl, " ")
    for (i = 1; i <= n; i++) if (!(("b", ip, pl[i]) in pt)) {
      if (!full(sb)) emit(ip, pl[i], "UNVERIFIED", "current_status=" sb)
      else if ((ip, pl[i]) in unc) emit(ip, pl[i], "UNVERIFIED", "current_unconfirmed")
      else emit(ip, pl[i], "CLOSED", "")
    }
  }
  printf "%d %d %d %d %d %d\n", cnt["NEW_OPEN"], cnt["CLOSED"], cnt["UNVERIFIED"], cnt["STATUS_CHANGED"], cnt["NEW_HOST"], cnt["MISSING_HOST"] > countfile
}' "$prev/host_status.csv" "$prev/open_ports.csv" "$cur/host_status.csv" "$cur/open_ports.csv" >"$tmp" || exit 2

tab=$(printf '\t')
{
  echo 'IP,Port,Change,Detail'
  sort -t "$tab" -k1,1n -k2,2n -k3,3n -k4,4n -k5,5n "$tmp" | cut -f6
} >"$out" 2>/dev/null || die "cannot write $out"

read -r new_open closed unverified status_changed new_host missing_host <"$tmp.count"
echo "changes: NEW_OPEN=$new_open CLOSED=$closed UNVERIFIED=$unverified STATUS_CHANGED=$status_changed NEW_HOST=$new_host MISSING_HOST=$missing_host"
echo "written: $out"
[ "$new_open" -eq 0 ] || exit 1
exit 0
