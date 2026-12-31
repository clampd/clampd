# Releases

The release pipeline is `.github/workflows/release.yml` (design: doc 04 §9).

## What a release contains

For each target (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`):

| File | What it is |
|---|---|
| `clampd-<version>-<target>` | The binary. Linux builds are fully static. |
| `clampd-<version>-<target>.cdx.json` | CycloneDX 1.5 SBOM |
| `*.sigstore.json` | cosign keyless signature bundle, one per file |
| `SHA256SUMS` (+ `.sigstore.json`) | Checksums of all of the above |
| `clampd-<version>.intoto.jsonl` | SLSA v1.0 provenance (Build Level 3, generic generator) |

## Verify before use

Needs `cosign` (v3+) and `slsa-verifier` (v2.7+). Put all downloaded files in one folder, then run:

```sh
tools/release/verify.sh ./downloads
```

The script checks the checksums, every signature against **Clampd's release workflow identity** (not merely any valid signature), and the provenance against the source repository and tag. The release workflow runs the same script, so it is tested on every release.

## Reproducible builds

`tools/release/build.sh <target> <linker> <version> <out>` builds with `--locked`, `SOURCE_DATE_EPOCH` from the commit, path remapping and the stripped `dist` profile. The workflow's `rebuild` job builds the x86_64 Linux binary a second time from a different checkout path and fails unless it is bit-for-bit identical.

Linux targets build with `cargo-zigbuild`: Zig compiles the C in the tree (the bundled SQLite of the approval store, since M2) for musl and links statically, so one x86_64 runner builds both. `tools/release/setup-zig.sh` installs Zig 0.17.1 (checked against its published SHA-256) and `cargo-zigbuild` 0.25.1 (`--locked`); both are pinned so the rebuild check stays meaningful. macOS targets use the system toolchain.

## Cutting a release

1. Bump `version` in the workspace `Cargo.toml`, write `docs/release-notes/<version>.md`, and merge to `main`.
2. Push a signed tag `v<version>`. The workflow fails if the tag and crate version differ, or if the release notes are missing.
3. The workflow creates a **draft** release whose text is the release notes, then how to verify the files. A maintainer reviews it and publishes it by hand.

## Dry runs

*Actions → release → Run workflow* runs the full pipeline on a branch without creating a release. Tick **sign** to include signing and provenance; this writes the repository name and workflow identity to the public Sigstore transparency log (Rekor), which is why it is off by default while the repository is private.
