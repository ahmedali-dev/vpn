#!/usr/bin/env bash
# Builds all Rust tests once, then runs the test programs side by side.
# Arguments go to cargo, for example: scripts/test_fast.sh --features desktop
set -u
cd "$(dirname "$0")/.."
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
cargo test --locked --offline --no-run --message-format=json "$@" 2>"$logs/build.txt" >"$logs/build.json" || {
  python3 -c 'import json,sys
for l in open(sys.argv[1]):
    m=json.loads(l).get("message")
    if isinstance(m,dict) and m.get("level")=="error": print(m["rendered"])' "$logs/build.json"
  tail -n 5 "$logs/build.txt"
  exit 1
}
mapfile -t programs < <(python3 -c 'import json,sys
for l in open(sys.argv[1]):
    m=json.loads(l)
    if m.get("profile",{}).get("test") and m.get("executable"): print(m["executable"])' "$logs/build.json")
export CARGO_MANIFEST_DIR="$PWD"
for program in "${programs[@]}"; do
  (timeout 150 "$program" >"$logs/$(basename "$program").log" 2>&1 || echo "$program" >>"$logs/failed") &
done
wait
awk '/^test result/ {passed+=$4; failed+=$6; ignored+=$8} END {print passed" passed, "failed" failed, "ignored" ignored"}' "$logs"/*.log
if [[ -f "$logs/failed" ]]; then
  while read -r program; do
    echo "== $program"; grep "has been running" "$logs/$(basename "$program").log"; grep -E "FAILED|panicked|^error" -A4 "$logs/$(basename "$program").log"
  done <"$logs/failed"
  exit 1
fi
