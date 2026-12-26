#!/bin/sh
# Builds examples/containers/Dockerfile (which downloads and checks the
# release binary), swaps in the clampd under test, and checks what
# docs/guide/containers.md promises. Needs docker. No model is called.
#   tools/ci/container.sh path/to/linux-musl/clampd
set -eu
bin=$1
here=$(cd "$(dirname "$0")/../.." && pwd)
ctx=$(mktemp -d)
trap 'docker volume rm -f clampd-ct-ev >/dev/null 2>&1; rm -r "$ctx"' EXIT
docker build -q -t clampd-example "$here/examples/containers" >/dev/null
cp "$bin" "$ctx/clampd"
printf 'FROM clampd-example\nUSER root\nCOPY clampd /usr/local/bin/clampd\nUSER node\nRUN clampd install >/dev/null\n' > "$ctx/Dockerfile"
docker build -q -t clampd-example-test "$ctx" >/dev/null
cp "$here/tools/ci/container-checks.sh" "$ctx/checks.sh"
docker volume rm -f clampd-ct-ev >/dev/null 2>&1 || true
run() { docker run --rm -v "$ctx/checks.sh:/checks.sh:ro" -v clampd-ct-ev:/home/node/.clampd/evidence "$@"; }
echo "== attended (dev container)"
run clampd-example-test sh /checks.sh attended
echo "== unattended job (profile mode = ci, mounted read-only)"
run -v "$here/examples/containers/profile-ci.toml:/home/node/.config/clampd/profile.toml:ro" clampd-example-test sh /checks.sh ci
echo "== evidence on the volume, read by a new container"
run clampd-example-test sh -c 'clampd audit verify'
echo "container checks passed"
