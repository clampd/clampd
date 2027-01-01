#!/usr/bin/env bash
# The engine (design doc 01) and the evidence checks (doc 29 §2, also built
# as WebAssembly) are pure: fail if any IO, async or network crate appears in
# their normal dependency trees.
set -euo pipefail
forbidden='^(tokio|tokio-util|async-std|smol|mio|reqwest|hyper|h2|tonic|redis|rusqlite|sqlx|socket2|pingora[a-z_-]*|rand|getrandom)$'
for crate in clampd-engine clampd-evidence; do
  found=$(cargo tree -p "$crate" -e normal --prefix none --format '{p}' | awk '{print $1}' | sort -u | grep -E "$forbidden" || true)
  if [ -n "$found" ]; then
    echo "error: $crate depends on forbidden crates:" >&2
    echo "$found" >&2
    exit 1
  fi
  echo "$crate dependency tree is pure"
done
