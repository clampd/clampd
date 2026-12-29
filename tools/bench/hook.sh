#!/usr/bin/env bash
# Hook latency (doc 10 §11): `clampd hook claude-code` on an allowed `ls`,
# a 28 KB Write and `bash build.sh` with a 32 KB script (doc 22 S17), warm,
# baseline policy only, a fresh call id per run.
# Usage: tools/bench/hook.sh [path to clampd]   (default: target/release/clampd)
# Needs hyperfine and python3. Prints p50 and p95 per case.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="$(cd "$(dirname "${1:-target/release/clampd}")" && pwd)/$(basename "${1:-target/release/clampd}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/home" "$work/project/.git" "$work/project/src"
for kind in ls write script; do
  python3 "$here/hook-event.py" "$kind" "$work/ev.json" "$work/project"
  HOME="$work/home" hyperfine -N --warmup 5 --runs 100 \
    --prepare "python3 $here/hook-event.py $kind $work/ev.json $work/project" \
    --input "$work/ev.json" --export-json "$work/$kind.json" \
    "$bin hook claude-code" >/dev/null
  python3 - "$work/$kind.json" "$kind" <<'PY'
import json, sys
res = json.load(open(sys.argv[1]))["results"][0]
if "measurements" in res:
    t = [m["time_wall_clock"]["value"] for m in res["measurements"]]
else:
    t = res["times"]
t = sorted(x * 1000 for x in t)
print(f"{sys.argv[2]}: p50 {t[len(t) // 2]:.1f} ms, p95 {t[int(len(t) * 0.95)]:.1f} ms, runs {len(t)}")
PY
done
HOME="$work/home" "$bin" audit verify >/dev/null
