#!/usr/bin/env bash
# Test double for naabu: runs test/fake_naabu.py (see docs/SPEC.md section 9).
# Picks the first python that actually runs (skips the Windows Store "python3" stub).
for py in python3 python; do
  command -v "$py" >/dev/null 2>&1 && "$py" -c '' >/dev/null 2>&1 && exec "$py" "$(dirname "$0")/fake_naabu.py" "$@"
done
echo "python not found" >&2
exit 127
