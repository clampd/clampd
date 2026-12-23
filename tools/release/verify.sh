#!/usr/bin/env bash
# Verify a clampd release before use.
#   tools/release/verify.sh <dir> [ref]
# <dir> holds the downloaded files: binaries, SBOMs, SHA256SUMS, their
# *.sigstore.json bundles and clampd-<version>.intoto.jsonl. [ref] defaults to
# any release tag; the release workflow passes its own ref for dry runs.
#
# Needs: cosign (v3+), slsa-verifier (v2.7+), sha256sum or shasum.
# Every check is pinned to Clampd's release workflow identity, not merely
# "some valid signature".
set -euo pipefail

dir=$1
ref=${2:-}
repo=github.com/clampd/clampd
workflow="https://$repo/.github/workflows/release.yml"
issuer=https://token.actions.githubusercontent.com

cd "$dir"

echo "1. checksums"
if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi

echo "2. signatures (identity: $workflow@${ref:-refs/tags/v*})"
if [ -n "$ref" ]; then id_flag=(--certificate-identity "$workflow@$ref")
else id_flag=(--certificate-identity-regexp "^$(printf '%s' "$workflow" | sed 's/[.]/\\./g')@refs/tags/v[0-9]"); fi
while read -r _ f; do
  cosign verify-blob --bundle "$f.sigstore.json" "${id_flag[@]}" --certificate-oidc-issuer "$issuer" "$f" >/dev/null
  echo "  ok  $f"
done < SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json "${id_flag[@]}" --certificate-oidc-issuer "$issuer" SHA256SUMS >/dev/null
echo "  ok  SHA256SUMS"

echo "3. SLSA provenance"
prov=$(ls clampd-*.intoto.jsonl)
src_flag=()
case "$ref" in refs/tags/*) src_flag=(--source-tag "${ref#refs/tags/}") ;; refs/heads/*) src_flag=(--source-branch "${ref#refs/heads/}") ;; esac
while read -r _ f; do
  case "$f" in *.cdx.json) continue ;; esac
  slsa-verifier verify-artifact --provenance-path "$prov" --source-uri "$repo" ${src_flag[@]+"${src_flag[@]}"} "$f" >/dev/null
  echo "  ok  $f"
done < SHA256SUMS

echo "all checks passed"
