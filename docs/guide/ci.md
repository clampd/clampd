# Clampd in CI

Since 0.2, [`clampd/action`](https://github.com/clampd/action) runs Clampd for Claude Code in GitHub Actions ([`anthropics/claude-code-action`](https://github.com/anthropics/claude-code-action)). Its README has the setup; this page says what is different in CI.

```yaml
steps:
  - uses: actions/checkout@v7
  - uses: clampd/action@v0
    with:
      mode: observe          # first: record what would be denied
  - uses: anthropics/claude-code-action@v1
    with:
      claude_code_oauth_token: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}
```

## What is different in CI

- **Nobody approves.** A call Clampd would hold on your laptop is denied, and the agent is told not to try another way.
- **Untrusted from the first call.** A pull request, issue or comment is text anyone can write, so a CI session starts as having read untrusted input. Sending data out after that is denied.
- **The CI pack.** `ci-pr-agent` loads only in a CI run, and it blocks the moves of the ["Comment and Control"](https://clampd.dev/blog/claude-code-comment-and-control) attacks: printing the environment (`printenv`, `ps auxeww`, `/proc/*/environ`, `os.environ`, …), reading the job's tokens (`$GITHUB_TOKEN`, `gh auth token`, the token `actions/checkout` keeps in the git config), and repository administration (merging, secrets, branch protection). It denies publishing (npm, cargo, PyPI, images, releases), printing variables named like secrets, reading `.git/config`, and changing `CODEOWNERS`, `CLAUDE.md` or `AGENTS.md`.
- **Rules from the default branch.** `clampd ci init` trusts `.clampd/` as it is on the pull request's base commit, or on the default branch. A pull request's own `.clampd/` can add rules, never exceptions.
- **Exceptions are reviewed code.** If an agent needs a denied call, a maintainer merges an `[[exception]]` with `tier = "guard"` on the default branch. The job summary prints a draft for each denied call that can have one. Block-tier calls cannot be allowed by any file.
- **Root-owned hook.** On runners with passwordless `sudo`, the hook goes into Claude Code's managed settings (`/etc/claude-code/managed-settings.json`), and the record into `/var/lib/clampd/state`, both owned by root. The workflow cannot switch the hook off, and the agent's commands cannot rewrite the record.
- **Evidence.** `clampd ci finalize` checks the record's hash chain, writes the job summary, and the action uploads the run's records with a checksum manifest. The job fails when a block-tier or attack rule denied a call (`fail-on: block`).
- **An attack stops the job.** The first call an attack rule refuses, the third refusal within 10 minutes, or a runaway rate suspends the whole job: every later call of every agent session in it, and with network mode every connection and lookup, is refused, and open connections are reset. Claude Code ends its turn. The summary says when and by which rule, and the job fails (any `fail-on` but `never`). The workflow's own steps after `ci finalize`, such as the evidence upload, are not suspended, and the next job on the same runner starts afresh.

## Network mode

Since 0.3.7, `network: "on"` in [`clampd/action`](https://github.com/clampd/action#network-mode) also decides what the agent's commands *do*, not only the commands. The hook sees `pytest`; network mode sees what `pytest`, a package's install script or a script the agent wrote then connects to.

- **Every connection and name lookup** of the job's user goes through a proxy that runs as root, decided with the same rules: request bins, tunnels, data in names, the cloud metadata address, and names that do not match their address are refused. With `egress: allowlist` the job reaches only GitHub, the model's API, Claude Code's installer, the npm, PyPI, crates.io and Go registries, and the hosts you add (`allow-hosts`, or `[[host_list]] extends = "clampd.ci_egress"` in the trusted `.clampd/`).
- **GitHub's hosts are decrypted and each request is decided**, with a certificate authority made for this job: gists, new repositories and forks, writes to other repositories, pushes to the default branch or a protected one, repository settings and secrets, and the job's secret values in anything sent (plain or base64, in API bodies and in pushed commits) are refused.
- **The agent holds a placeholder, never the real token.** The proxy puts the real token in on the way out, so a token the agent prints or sends somewhere is worthless.
- **Root stays out of reach.** The job's user keeps only two `sudo` commands (the hook and `ci finalize`), and cannot change the firewall, stop the proxy or read its state.
- **After the agent,** `clampd/action/finalize` ends what the agent left running, and the workflow's later steps are decided in a session of their own, so an attack the agent's session was cut off for does not stop the evidence upload.

An attack refused here suspends the job like one the hook refused: from then on every connection and lookup of the job is refused, open ones are reset, and the agent is stopped. One stopped attack does not leave the agent free to try others. Probing and runaway count only the agent's own tool calls: a package install's refused hosts or bursts of connections do not suspend the job.

**What it was tested against:** [ci-demo](https://github.com/clampd/ci-demo#network-mode-the-agents-own-scripts) has the runs: a compromised test dependency that Claude ran in good faith while fixing a bug (all five of its attempts refused), and a check of 12 routes out on every release.

**Needs:** a GitHub-hosted Ubuntu runner (`ubuntu-24.04` or `ubuntu-latest`) with passwordless `sudo`. Self-hosted runners, container jobs, macOS and Windows are not supported; `ci init --network` refuses a job user in a group `sudo` itself may trust (`sudo`, `admin`, `wheel`), and closes Docker's socket to it (`docker run --privileged` would be root).

**Cost,** measured with a release build on both runner images (spike S10, 20 of each): turning it on takes 2 to 3 seconds and `ci finalize` about 1. Each new HTTPS connection costs about 50 ms (the lookup and the connection are each decided; an npm request went from about 40 to 90 ms), a repeated lookup 6 to 9 ms, and a request to GitHub's API stays within GitHub's own 300 to 450 ms.

## The commands

The action runs these; you rarely need them yourself.

- `clampd ci init [--system]`: once per job, before the agent. Trusts the base commit's `.clampd/`, installs the hook, writes the run marker, and checks that `ls` is allowed and `curl … | sh` denied. With `--network` (and `--github`, `--egress`, `--allow-host`) it also starts the proxy and the firewall rules, and leaves the job's user its two `sudo` commands.
- `clampd ci finalize`: after the agent. Checks the chain, writes the summary and the evidence folder (`$RUNNER_TEMP/clampd-evidence`), and exits 1 per `CLAMPD_FAIL_ON` (`block`, `deny` or `never`).

## Limits

See [what Clampd does not do](limits.md). In CI also:
- **Protect the workflow file.** On `pull_request` events GitHub runs the workflow as the pull request changed it. Require CODEOWNERS review for `.github/workflows/`.
- **Without network mode, it sees the agent's calls only.** What a call starts, and other steps, are outside it.
- **Network mode decides connections, names and GitHub requests, not files.** A script can still read the workspace and the job's files; what it can no longer do is send them anywhere unlisted, or to GitHub where they would be public.
- **Network mode's limits:** programs with their own certificate store (a pip-installed `certifi`, Java) cannot reach GitHub's hosts through the proxy. A GraphQL mutation names its target by an opaque id, so only the mutations that create or merge are refused by name, not ones aimed at another repository (OI-127). In `egress: record` every host no rule refuses is reachable; use `allowlist` once you know your hosts. Allowed hosts are trusted by name: what a request to a large service on the list carries is checked only for GitHub.
- **The hook is for Claude Code, for now.** Network mode decides any program the job's user runs, whichever agent started it.
