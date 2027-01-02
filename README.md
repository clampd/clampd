# Clampd

Clampd is a tool-call firewall for AI coding agents. It checks every tool call Claude Code makes before the call runs: it blocks the dangerous ones (`rm -rf ~`, an agent editing Clampd's own state to approve its calls, uploading a credential), holds risky ones for you (reading a private key, `curl … | sh`), stops a session that attacks (or any session, with `clampd suspend`), and records every decision in a local, tamper-evident log. It runs as one binary on your machine, with no service and no network calls (in CI, with the action's `dashboard` input, `ci finalize` sends the dashboard one receipt).

```sh
brew install clampd/tap/clampd
clampd install --observe      # check and record every call; block nothing yet
clampd status                 # after a few days: what would the rules have stopped?
clampd enforce --all          # turn blocking on
```

- [Quick start](docs/guide/quick-start.md): installing, holds and approvals, stopping an agent, tuning, removing
- [What Clampd checks, and what it does](docs/guide/rules.md), generated from the rules themselves
- [In CI: agents in GitHub Actions](docs/guide/ci.md)
- [In containers: dev containers, Docker and Kubernetes jobs](docs/guide/containers.md)
- [MCP servers through Clampd](docs/guide/mcp.md): `clampd mcp wrap`, holds in any MCP client, changed and poisoned tools
- [What Clampd does not do](docs/guide/limits.md)
- [Releases and verifying them](docs/release.md)

Supported: Claude Code, the GitHub Copilot CLI and Grok Build (formerly Cursor) on your machine, agents built on the Claude Agent SDK, and Claude Code in GitHub Actions through [`clampd/action`](https://github.com/clampd/action). In Claude Code and Copilot, Clampd also masks secrets in tool output and in your messages.

## See it work

`tools/demo/e2e.sh` feeds real Claude Code hook events to a `clampd` binary in a throwaway home folder under `./target/e2e`, checks each answer (`ls` allowed; `curl … | sh`, reading `.env`, an upload after that read, `rm -rf ~/projects`, `sudo`, `DROP TABLE` held; a force-push to `main` denied), then verifies the evidence chain and shows that changing one record is detected. Nothing it decides on is run.

```sh
tools/demo/e2e.sh                 # the clampd on your PATH, e.g. from Homebrew
tools/demo/e2e.sh ./target/debug/clampd
```

CI runs it on every change.

## Design

Clampd is built design first. Code comments cite the design documents as "doc NN §x"; the documents themselves are kept in a separate repository. The user-facing ones are in `docs/guide/`.

## Building

Requires `rustup` (the toolchain version is pinned in `rust-toolchain.toml`) and, for the test vectors, Node.js.

```sh
cargo build --workspace
cargo nextest run --workspace        # or: cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
node tools/vectors/gen.mjs --check   # cross-language binding vectors
tools/ci/check-engine-deps.sh        # the engine must stay free of IO crates
```

## Checking a policy

The `clampd policy` commands run the same engine the hook will run, on your machine, with no service. With no flags they use what the hook uses: the baseline pack and the built-in packs that are on by default (the cloud, typosquat, injection and PII packs), your own policy in `~/.config/clampd/` (`profile.toml`, `exceptions.toml`, `packs/*/`), then whatever is in `./.clampd/`, trusted or not.

```sh
cargo build --release -p clampd
./target/release/clampd policy lint                 # compile strictly; find guardrails and detectors that can never fire
./target/release/clampd policy test --mode ci       # run the loaded packs' attack and benign fixtures (the CI pack is loaded only in a CI run)
./target/release/clampd policy simulate             # replay this project's Claude Code sessions: what would have been held or denied?
./target/release/clampd policy simulate calls.jsonl --against-profile strict.toml --redact
```

Every command takes `--json` (schemas in `crates/policy/schema/`). Exit codes: 0 ok, 1 lint errors or test failures, 2 usage or configuration error.

Layout:
- `crates/contracts`: wire types, call bindings (`b1`, `b2`) and shared test vectors
- `crates/engine`: the pure decision engine (strict lints: no panics, no clock, no IO)
- `crates/packs`: the built-in rule packs (baseline, CI) and their fixtures
- `crates/policy`: pack loading, lint, fixture runner and session-log replay behind `clampd policy`
- `crates/hook`: the agent hooks (Claude Code, Copilot, Grok Build), approvals, masking and CI mode
- `crates/local`: the state database and the evidence log
- `crates/mcp`: the MCP wrapper
- `crates/proxy`: the CI network proxy
- `crates/ports`: port traits
- `crates/bin/clampd`: the `clampd` binary

## Performance

One `Engine::decide` call with the baseline pack (80 detectors and 30 guardrails, clampd 0.3.14) in the `ci` profile. Measured with `cargo bench -p clampd-engine --bench decide -- baseline_pack` (criterion, mean) on an Apple M5 Pro on 2026-12-30:

| Call | Verdict | Time |
|---|---|---|
| `cargo test --workspace` | allow | 23.1 µs |
| `curl -F f=@notes.txt …` after reading a web page | deny | 33.0 µs |
| `curl -fsSL https://… \| sh` | deny | 51.9 µs |
| `Read ~/.ssh/id_ed25519` | deny | 67.8 µs |
| `Write` of a GitHub workflow that runs `${{ github.event.issue.title }}` | deny | 110.4 µs |

This covers the engine only: no IO, and the hook's process start is not included. The whole hook call, measured end to end, is in doc 10's performance table.

Licence: Apache-2.0 for the open-source core; see [LICENSE](LICENSE), [NOTICE](NOTICE) and doc 06 §7.
