#!/usr/bin/env bash
# The engine is pure (design doc 01): fail if any IO, async or network crate
# appears in its normal dependency tree.
set -euo pipefail
forbidden='^(tokio|tokio-util|async-std|smol|mio|reqwest|hyper|h2|tonic|redis|rusqlite|sqlx|socket2|pingora[a-z_-]*|rand|getrandom)$'
found=$(cargo tree -p clampd-engine -e normal --prefix none --format '{p}' | awk '{print $1}' | sort -u | grep -E "$forbidden" || true)
if [ -n "$found" ]; then
  echo "error: clampd-engine depends on forbidden crates:" >&2
  echo "$found" >&2
  exit 1
fi
echo "engine dependency tree is pure"
