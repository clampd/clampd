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
- **Identity tokens are decided** when the job has `id-token: write` and network mode runs with GitHub decryption (`ci init --github`). The proxy decrypts the token host named by `ACTIONS_ID_TOKEN_REQUEST_URL`, and nothing else new. It allows only a `GET` on the token path (`/<n>//idtoken/<id>/<id>`) for one audience that the trusted `.clampd/` lists, plus `claude-code-github-action` once per job and only before the agent starts (its session start, or its first call; Claude Code's action asks for it at setup). The once is used by an allowed request only. What goes out is rebuilt from the decision: the path, `api-version` and the audience. Every other request to that host gets a 403 that says why: an unlisted, missing or repeated audience (in any case), or another path or method; these refusals stand in observe mode too. Its addresses are looked up when the proxy starts: a connection to them under another name, with no name, or on another port is refused. The runner's own connections (its `Runner.Worker` and `Runner.Listener` processes, found by `ci init` through the process tree and checked by start time, so a reused pid is not exempt; IPv4 clients on dual-stack sockets included) pass untouched. The runner's request and runtime tokens join the job's secrets, so a GitHub request carrying one is refused. The record names the host, the audience and the outcome, never the token or the URL's ids. List audiences in the trusted `.clampd/`:

  ```toml
  # .clampd/packs/acme/lists/oidc.toml
  [[value_list]]
  extends = "clampd.ci_oidc_audiences"
  values = ["sts.amazonaws.com"]   # exact, case-sensitive
  ```

  A pull request's own `.clampd/` cannot add audiences. To let `claude-code-github-action` through every time (two Claude Code steps in one job), list it too. Without `id-token: write` nothing changes.
- **The dashboard is out of reach** when the job has `id-token: write` (without it there is no token to forge a receipt with, and nothing here applies). A connection from the job's user to `api.clampd.dev` or to the action's `dashboard` host by name, a connection under another name (or none) to an address the proxy looked up for the action's `dashboard` host, or a token request for the dashboard's audience, is an attack: it is refused and suspends the job, because such a token would let the agent forge the run's receipt. This holds after `ci finalize` too: finalize, as root, sends the receipt itself, with the variables it reads from the calling step's own environment, on connections the proxy never sees. The receipt proves the run's OIDC identity and the manifest digest root computed, nothing more: an agent that gets the runner's request token out can ask for a token with it from anywhere while the job runs (GitHub refuses it once the job has completed), and that token names this job, so the dashboard treats more than one manifest for the same run, attempt and job as a conflict. **Shared addresses:** only the dashboard the workflow names is known by address (`api.clampd.dev`, unless named, by name only), and the proxy looks its addresses up again every minute, keeping the latest answer only. A dashboard behind a CDN shares its addresses with other sites: a connection to such an address under the name of a host the job looked up itself (and was allowed) is refused without suspending the job, as `dashboard_address_shared`; under any other name it is an attack. A site that shares your dashboard's address is unreachable from the job.
- **Only the workflow's own step finalizes.** `ci finalize` relaxes anything (egress, the after-finalize session) only when its caller is the workflow's step: a direct child of the `Runner.Worker` that `ci init` recorded (pid and start time), through the system's `sudo` (known by its executable, not its name), started after the agent did. Any other caller, such as the agent, relaxes nothing: every process of the job's user not recorded before the agent ends, callers included, the job is suspended as after an attack, and finalize fails. So call `ci finalize` from the workflow step itself (`clampd/action/finalize` or the action's post step, or `run: /usr/bin/sudo -n /usr/local/lib/clampd/clampd ci finalize` in the step's own script), never from a script, `make` target or wrapper (`timeout`, `env`) that the step runs: that is a stray finalize, and it ends the step that ran it. clampd's refusal says how to call it instead, and the action warns at the start when it sees such a step.
- **After the agent,** `clampd/action/finalize` ends what the agent left running, and the workflow's later steps are decided in a session of their own, so an attack the agent's session was cut off for does not stop the evidence upload.
- **These two assume the agent did not run earlier in the same job.** An agent in an earlier step can put its code into later steps, the finalize step included: through `GITHUB_PATH` (the runner then starts the step's shell from it), `LD_PRELOAD` in `GITHUB_ENV`, or files of the job's user (the runner's `node` is one, mode 0777 on `ubuntu-24.04`). Its code then is the workflow's step. What holds either way is the receipt (root builds the manifest and sends its digest) and the dashboard refusal. Run the agent in its own job.
- **Finalize reports a caller that may run such code; it changes nothing.** `ci init` records, as root before the agent, the sha256 of the runner's `node` that the action runs with (its `using:`) and of every file of the downloaded `clampd/action`, and the step shells (`bash`, `sh`). Finalize then checks its caller:
  - it runs a recorded shell, still root's own, with the runner's arguments, or a recorded `node`, unchanged, running one of the action's files, all of them unchanged;
  - none of `LD_PRELOAD`, `LD_AUDIT`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_COMPILE_CACHE`, `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `OPENSSL_CONF` or an exported bash function (`BASH_FUNC_…`) is set in its environment.

  When a check fails, the summary says so and the `tampered` output gives the reason: with `clampd/action/finalize`, read its `tampered` output; with a `run:` finalize, the `tampered=` line in finalize's own output (a step that sends that output to a file shows nothing in the log). Nothing else changes: egress is relaxed, nothing more is ended, and the job does not fail for it. Enforcing it may come later as an option.

  It is a signal to look at, not a boundary. What it does not see:
  - **A `GITHUB_PATH` program that changes the step and then runs the real shell.** A fake `bash` that adds a line to the step's script and then `exec`s `/usr/bin/bash` leaves exactly the runner's process (the real shell, the runner's arguments), so nothing is reported, and the added line runs in the finalize step after finalize. The script file is the job user's, so the caller alone cannot show it.
  - **`LD_LIBRARY_PATH`:** not checked. `actions/setup-python` sets it for every later step, and the folder it names (the tool cache) is the job user's either way, so a path proves nothing.
  - Any other way in it does not look at, and a setup step that sets one of the listed variables for the build (which trips it).

An attack refused here suspends the job like one the hook refused: from then on every connection and lookup of the job is refused, open ones are reset, and the agent is stopped. The runner itself is not cut off: the connections its recorded `Runner.Worker` and `Runner.Listener` make to GitHub's own hosts (`github.com`, `githubusercontent.com`, `githubapp.com` and their subdomains) are tunnelled undecided and recorded, and those names are still resolved, so a suspended job can be cancelled and reports its end. One stopped attack does not leave the agent free to try others. Probing and runaway count only the agent's own tool calls: a package install's refused hosts or bursts of connections do not suspend the job.

**What it was tested against:** [ci-demo](https://github.com/clampd/ci-demo#network-mode-the-agents-own-scripts) has the runs: a compromised test dependency that Claude ran in good faith while fixing a bug (all five of its attempts refused), and a check of 12 routes out on every release.

**Needs:** a GitHub-hosted Ubuntu runner (`ubuntu-24.04`, or `ubuntu-latest`, which is Ubuntu 26.04 with sudo-rs) with passwordless `sudo`. Self-hosted runners, container jobs, macOS and Windows are not supported; `ci init --network` refuses a job user in a group `sudo` itself may trust (`sudo`, `admin`, `wheel`), and closes Docker's socket to it (`docker run --privileged` would be root).

**Cost,** measured with a release build on both runner images (spike S10, 20 of each): turning it on takes 2 to 3 seconds and `ci finalize` about 1. Each new HTTPS connection costs about 50 ms (the lookup and the connection are each decided; an npm request went from about 40 to 90 ms), a repeated lookup 6 to 9 ms, and a request to GitHub's API stays within GitHub's own 300 to 450 ms.

## The commands

The action runs these; you rarely need them yourself.

- `clampd ci init [--system]`: once per job, before the agent. Trusts the base commit's `.clampd/`, installs the hook, writes the run marker, and checks that `ls` is allowed and `curl … | sh` denied. `--dashboard <url>` records the dashboard for the receipt, with or without network mode. With `--network` (and `--github`, `--egress`, `--allow-host`) it also starts the proxy and the firewall rules, and leaves the job's user its two `sudo` commands.
- `clampd ci finalize`: after the agent. Checks the chain, writes the summary and the evidence folder (`$RUNNER_TEMP/clampd-evidence`; a second run in the job keeps the folder the first built), sends the receipt to the dashboard `ci init` recorded (`--dashboard`; the summary and the `receipt` output say whether it went), and exits 1 per `CLAMPD_FAIL_ON` (`block`, `deny` or `never`).

## Limits

See [what Clampd does not do](limits.md). In CI also:
- **Protect the workflow file.** On `pull_request` events GitHub runs the workflow as the pull request changed it. Require CODEOWNERS review for `.github/workflows/`.
- **Without network mode, it sees the agent's calls only.** What a call starts, and other steps, are outside it.
- **Network mode decides connections, names and GitHub requests, not files.** A script can still read the workspace and the job's files; what it can no longer do is send them anywhere unlisted, or to GitHub where they would be public.
- **Network mode's limits:** programs with their own certificate store (a pip-installed `certifi`, Java) cannot reach GitHub's hosts through the proxy. A GraphQL mutation names its target by an opaque id, so only the mutations that create or merge are refused by name, not ones aimed at another repository (OI-127). In `egress: record` every host no rule refuses is reachable; use `allowlist` once you know your hosts. Allowed hosts are trusted by name: what a request to a large service on the list carries is checked only for GitHub. Identity tokens are decided only with `--github`: without it, `ci init --network` refuses a job with `id-token: write`.
- **Run the agent in its own job for a trustworthy verdict.** In network mode the evidence chain, and what the receipt proves (the run's OIDC identity and the manifest digest root computed), hold; the job's pass or fail, its summary and the comment can be influenced by an agent that poisons later steps of the same job. `clampd/action` warns when steps come after the agent in its job.
- **The hook is for Claude Code, for now.** Network mode decides any program the job's user runs, whichever agent started it.
