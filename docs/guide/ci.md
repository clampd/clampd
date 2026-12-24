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

## The commands

The action runs these; you rarely need them yourself.

- `clampd ci init [--system]`: once per job, before the agent. Trusts the base commit's `.clampd/`, installs the hook, writes the run marker, and checks that `ls` is allowed and `curl … | sh` denied.
- `clampd ci finalize`: after the agent. Checks the chain, writes the summary and the evidence folder (`$RUNNER_TEMP/clampd-evidence`), and exits 1 per `CLAMPD_FAIL_ON` (`block`, `deny` or `never`).

## Limits

See [what Clampd does not do](limits.md). In CI also:
- **Protect the workflow file.** On `pull_request` events GitHub runs the workflow as the pull request changed it. Require CODEOWNERS review for `.github/workflows/`.
- **It sees the agent's calls only.** Other steps, and what a call starts, are outside it.
- **Claude Code only, for now.**
