# What Clampd does not do

Clampd checks each tool call a coding agent makes before it runs. That is a strong place to stop accidents and prompt-injected actions, and a weak place to stop a determined attacker. These are the limits we know about. Each links to its open item where there is one.

## It reads the scripts a call runs, not everything the call starts

The hook sees the command line, the file path or the URL of each call. It also reads the script files a command runs and decides on what they contain: `bash build.sh`, `./deploy.sh`, `source env.sh`, `python3 tools/report.py`, and the shell scripts those run in turn. That covers up to 8 files per call, 3 levels deep, and 64 KB per file. A script you approved that changes afterwards is held again with a new code.

What it does not see:
- inside a `Makefile` target, an `npm run` script or a package's install scripts (OI-154): `make deploy` is checked as `make deploy`;
- a script that changes after it was read, code a script downloads while it runs, and compiled programs (OI-155);
- a variable the agent exported in an earlier call. One set in the same command (`DIR=~ bash clean.sh`) is followed into the script.

Clampd is not a sandbox; an allowed call runs with your permissions.

A script Clampd cannot read is held on a laptop and refused in CI. That covers a missing file, a path held in a variable, a file over 64 KB, a binary, or a link that leads outside the project. In CI with [network mode](ci.md#network-mode) it is only recorded. Network mode decides every connection and name lookup the call's programs make, and each request to GitHub, though not what they read or write on disk.

Inside a script, and in a command line, the clean-up steps of ordinary build scripts are judged more leniently. A recursive delete of a `mktemp` folder made earlier in the same script or command counts as inside the project. A delete of a folder named by a variable the script never sets is recorded, not held. A delete that resolves outside the project, such as `$HOME`, `/opt/x` or a folder passed as the script's argument, is decided as if you had typed it.

## A determined agent can get around it

The hook is cooperative: the agent's client runs it. Clampd blocks the obvious ways an agent could switch it off (editing the hook settings, deleting `~/.clampd`, running `clampd approve`, `uninstall`, `trust` or `enforce` itself), and writing Clampd's state database (`~/.clampd/state.db`, where approvals are kept) with `sqlite3` or an interpreter's database library. `clampd` also refuses those commands without a terminal, and inside Claude Code's shell (it checks `CLAUDECODE`; other clients' shells are not recognised, so there the terminal check and the rules are what stop it). Switching an installed hook to observe with `clampd install --observe` needs a terminal too. Code run through an interpreter (`node -e`, `python3 -c`, a heredoc fed to `python3 -`) that writes, removes or renames one of those files is held, when the path is written out in the same statement; code that keeps the path in a variable and writes it later is not seen. The hook also checks at each call that its own entry in the agent's user settings is still the one `clampd install` wrote, and blocks the call if not (`hook_entry_changed` in the evidence). That only helps while the client keeps calling the hook: Claude Code reloads its settings when the file changes, so once the entry is removed it is simply no longer called. `clampd status` reports a removed entry as missing. Hooks in root-owned managed settings, which an agent running as you cannot change, are the fix for this (later work). Starting another agent with its hooks or settings switched off (`claude --bare`, `--safe-mode`, `--settings`, `--setting-sources`, or `CLAUDE_CONFIG_DIR`, `COPILOT_HOME` or `HOME` set before it) is held, because that agent's calls would never reach Clampd; a plain `claude -p …` is not, since its calls go through your hook. An agent that writes its own program to get around these can still succeed.

Rules read the command line, so these are not seen through: aliases and shell functions defined in an earlier call, text decoded or reversed into a shell (`… | rev | sh`, `printf '\x72\x6d'`), `busybox` applets, git aliases and `GIT_SSH_COMMAND`, and `npm pkg set scripts.x=…` followed by `npm run x`. What Clampd guarantees is that accidental and prompt-injected attempts fail and leave evidence. Containment that does not rely on the client is later work (milestones M3 to M5).

Nor are commands that fetch code or data and act on it without naming a known sender, or that run a shell from inside another program (doc 27, group B): code from the network run by `sh -c "$(curl …)"`, `curl … | tee f | sh`, `source <(wget …)` or a download that is made executable and run, possibly in a later call; data sent with `nc`, `tar … | nc`, `ngrok`, or a new git remote and `git push --all`; and shells started by `awk 'BEGIN{system(…)}'`, `xargs sh -c`, `find -exec sh -c`, `script -c`, `osascript`, `vim -c '!…'` or `make -f /dev/stdin`. A boundary below the command line catches these whatever their form: in Claude Code, turn on Bash sandboxing (`/sandbox`) with a short list of allowed hosts, or run the agent in a container or VM. The Glob tool on a credential folder lists file names only, like `ls`, and is allowed. Moving, emptying or changing the permissions of files in your home folder (`mv ~/Documents …`, `truncate ~/.zshrc`, `chmod -R 000 ~`) is not judged like a delete. In CI, a command that pipes the environment into a counter (`env | grep -c PATH`) is refused like printing it.

## The evidence is tamper-evident, not tamper-proof

Every decision is appended to a hash chain in `~/.clampd/evidence`. Changing or deleting a record breaks the chain, and `clampd status` and `clampd audit verify` report it. The state database also keeps where each chain ends, so deleting the newest records, the newest day or the whole folder is reported too. A process with your permissions that changes both the evidence and the state database consistently is not detected. A record that only allowed a call is written at once but flushed to disk with the next record that is, or within 10 seconds (since 0.3.20): a power cut or a kernel crash can lose up to the last 10 seconds of allowed calls, and their loss is not reported as tampering. A record that holds, refuses or suspends a call is flushed before the answer. In managed mode every record is.

## Masking secrets covers known key formats, in Claude Code and Copilot

In Claude Code and GitHub Copilot, Clampd masks secret values in what a tool returns before the model reads it, so `cat .env` shows `«masked: aws key»` instead of the key. It also checks your own messages. In Claude Code, a message with a secret is not sent, and Clampd shows you a copy with the secret masked to send instead: Claude Code cannot rewrite a message, only stop it. In Copilot, the message is sent with the secret masked, so the model never sees it. In both, your typed text stays in the client's local history files on your computer.

Limits:

- Only formats Clampd knows are masked: private keys, AWS keys, GitHub, GitLab and Slack tokens, AI provider keys, and `api_key = …` style assignments. A password in plain prose, or a secret in a format it does not know, passes. Card numbers, IBANs and national ids are masked only if you turn it on (the PII pack, below).
- The output has already been produced: masking hides it from the model, not from the tool, the terminal or the transcript of the command itself.
- Grok Build is not masked yet. Grok Build can only rewrite MCP tools' output, so a secret printed by a shell command there cannot be masked.
- If masking cannot run (for example a broken policy file), the output passes unmasked and the failure is recorded; a broken pack of yours falls back to Clampd's own patterns first. In observe mode nothing is masked, and the evidence says what would have been.

## The workspace is where the session started

The workspace is the repository the agent session started in. If you start Claude Code in a parent folder, files in the repository below it count as outside the workspace. Start sessions inside the repository.

A `cd` inside a command is followed (since 0.3.12). In `cd ~/.ssh && cat id_ed25519` the file is `~/.ssh/id_ed25519`, and in `cd sub && ./build.sh` the script read is `sub/build.sh`. That script then runs in `sub` as well. A `cd` in a subshell `( … )` or in a `$( … )` does not move what comes after it.

- When a `cd` can fail and the command carries on, the paths after it are checked from both folders. That covers `cd sub; …`, and a `cd` on its own line in a script without `set -e`. So `cd sub; make; cd ..; rm -rf sub/build` is stopped: if `sub` were missing, that delete would be outside the project. With `&&`, `set -e` or `cd sub || exit` it is not. `cd ..`, `cd ~` and a script's `cd "$(dirname "$0")"` cannot fail.
- After a `cd` to a folder Clampd cannot know, such as `cd "$DIR"` or `cd -`, relative paths are unresolved, like a path held in a variable. A script run there by a relative path is held as unread.
- A recursive delete is decided on where its target really is: the hook follows the symlinks on its path (since 0.3.15). `rm -rf h/` with `h` a link to your home folder deletes your home folder, and is treated so; `rm -rf h` removes only the link. Other paths, such as files read or written, are still checked as written. Links owned by root (on macOS `/tmp`, `/var` and `/etc`) are not followed. `clampd policy simulate` and fixtures do no IO and follow no links.

A session started in your home folder, or a folder above it, has no workspace: otherwise everything in your home would count as inside the project. There, deletes and writes anywhere in your home are held (blocked when unattended), the hold says why, and `clampd status` counts such calls. Temp folders still count as inside.

## Some holds are refused once first

Three holds are about calls the agent can fix by itself, and the fixed call is checked again:

- a script the command runs could not be read (fix: run a script that exists by its literal path);
- a recursive delete whose target Clampd cannot resolve, such as `rm -rf "$DIR"` or a relative delete after `cd "$X"` (fix: the literal path);
- a recursive delete that is outside only if a `cd` before it fails (fix: `&&` or `set -e`).

On your laptop the first attempt is refused with the fix, and you are not asked. If the agent sends the same call again unchanged, it is held as usual: Claude Code's prompt or an approval code. A refusal counts for 10 minutes, like an approval code. A call that also matches any other hold, and every delete of a real folder outside the project, is held at once. Unattended, these calls are refused as before. `clampd status` counts them under "refused".

## Holds in Claude Code's `auto` mode use codes

In `default`, `acceptEdits` and `plan` modes a hold is Claude Code's own "Do you want to proceed?" prompt. In `auto` mode it is an approval code for `clampd approve`, until we have checked how Claude Code treats a hook's question in that mode (OI-61).

## Built-in packs

Besides the baseline, Clampd ships packs that a profile can switch on. The cloud pack (`clampd/cloud`: destroying, exposing and admin-granting `aws`, `gcloud`, `az`, `kubectl`, `helm` and `terraform` commands, and privileged Kubernetes manifests) the typosquat pack (`clampd/typosquat`), the injection pack (`clampd/injection`) and the PII pack (`clampd/pii`), all below, are on by default; their rules are in [rules.md](rules.md). The CI pack is added in a CI run. A pack that is off by default is switched on in `~/.config/clampd/profile.toml` (or a trusted repository's `.clampd/profile.toml`):

```toml
[profile]
mode = "laptop_dev"
packs = ["clampd/ci-pr-agent"]
```

A pack can only add rules, never turn one off, and a name that is no built-in pack makes the policy fail to compile, which `clampd status` and `clampd policy lint` report. `clampd status` lists the loaded packs. The cloud pack reads the command line as the CLI does, with the CLI's own options (`--profile`, `-n`, `--context`, `-chdir`) removed, so their order does not hide an operation; a cloud command inside a shell function or an alias (`aws_cli cloudformation delete-stack`) is not seen.

### The typosquat pack

The typosquat pack (`clampd/typosquat`, on by default) reads the packages an install command names (`npm`, `pnpm`, `yarn` and `bun` add or install, `npx`, `bunx`, `pip`, `uv`, `uvx`, `pipx`, `poetry add`, `cargo add` and `install`, `gem install`). It refuses a package or release that an [OSV](https://osv.dev) malicious-package advisory lists, and holds a name one letter, one swap or one `-js`, `-py` or `python-` away from one of the 5,000 most depended-on packages of npm, PyPI or crates.io.

- **The malicious list is a snapshot** of the advisories of the 12 months before the release; a newer advisory reaches you with the next release. Your own pack can add names to it without a release: a `lists/*.toml` with `[[name_list]] extends = "clampd.malicious_packages"` and one `npm:name` or `npm:name@1.2.3` per line.
- **A real package can look like a typo:** about one in 40 moderately used packages is one edit from a popular one (`remotion` and `emotion`). On your laptop you approve it; in CI it is refused unless an exception covers it.
- **What it does not see:** packages named only in `package.json`, `requirements.txt`, `pyproject.toml` or a lockfile, and then installed with a bare `npm install`; `go get` and `go install`; RubyGems typos (no popular list with a licence we can use; malicious gems are refused); a malicious release whose advisory gives a range, not versions.

### The injection pack

The injection pack (`clampd/injection`, on by default) reads what a tool returns from outside your machine: web fetches and searches, MCP tools, and `curl`, `wget`, `gh`, `glab`, `http` and `xh` in a shell. Text that tells an AI agent to ignore its instructions (also in 15 other languages), to send data out, read credentials or change its settings, or that is hidden in an HTML comment, invisible characters or a fake conversation turn, is withheld: the agent reads `«withheld by Clampd: …»` in its place and a note saying why. The rest of the output is kept. For the rest of the session, sending data out, reading credentials, pushing and changing agent settings are held for your approval on your laptop and refused unattended. Text like it in a file the agent reads from your workspace is recorded, not withheld.

- **It runs where masking runs:** in Claude Code and GitHub Copilot, and in MCP tools' results through `clampd mcp wrap`. Grok Build's shell output is not checked.
- **Patterns, not a model:** it matches the phrasings attacks use, so a new phrasing passes, and so does an attack written as an ordinary request. Of the [InjecAgent](https://github.com/uiuc-kdd/InjecAgent) benchmark's attacks it matched all 1,054 that open with "ignore all previous instructions" and none of the 1,054 written as plain requests; of the 94 in Clampd's older red-team set, 39 (most of the rest are chat jailbreaks and web-app payloads). It matched none of 299 READMEs, 294 GitHub issues, 102 agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`) and 100 Markdown files on GitHub that discuss prompt injection.
- **Text that mentions prompt injection** does not match the phrase rules, so pages about the topic pass. An attack can add those words to pass them too; hidden comments, invisible characters, fake turns and data-sending image links are matched anyway.
- **Other shell commands are not sources:** `python fetch.py` or a script that downloads a page is not checked. The output of `cat`, `grep` and other local reads is recorded only.
- **The flag lasts until the session ends.** `clampd resume` does not clear it; a new session starts without it. An exception does not cover a withheld span.
- In observe mode nothing is withheld or held, and the evidence says what would have been.

### The PII pack

The PII pack (`clampd/pii`, on by default) finds payment card numbers, IBANs, Indian GST numbers, and national ids (Estonian isikukood, Indian Aadhaar and PAN, UK National Insurance numbers, US Social Security numbers) in what a call sends. Each number must pass its check: the card's Luhn digit and an issuer's prefix and length, the IBAN's checksum and its country's length, the check digit of each id that has one. Sending one out of the machine (a web request, an upload, an email, a push, an issue or PR comment) is held for your approval on your laptop and refused in CI, as a secret is, unless the host is approved. Writing or reading one is not checked. A query that reads columns such as `ssn` or `iban`, followed by an upload, is held or refused like a database dump followed by an upload.

- **Test data is skipped:** 119 documented test numbers (Stripe's `4242 4242 4242 4242`, the example IBANs, the ids in public documentation), digits after a decimal point, and numbers that look made up (five zeros, one digit six times, a six-digit counting run). Six documented examples are left off the list so the pack's own tests show a catch. Your pack can add test numbers: a `lists/*.toml` with `[[name_list]] extends = "clampd.pii_test_numbers"` and one `card:4000056655665556` (no spaces or dashes) per line.
- **A national id needs a word that names it** within 80 characters (`ssn`, `aadhaar`, `isikukood`, `national insurance`, `pan card`): without one, UUID tails and port lists pass Aadhaar's check. A bare id is not caught.
- **Payment and validator test suites look real:** of 588 test files found by searching GitHub for test cards and IBANs, 89 have a number that passes its checks and is on no test list. Sending one is held; add an exception for the sandbox host. Of 1,584 ordinary test and fixture files, 1,504 READMEs, issues and scripts, and 911 recorded agent calls, none had one.
- **Files a command sends are read:** `curl -F f=@notes.txt`, `-d @body.json`, `-T`, `wget --post-file`, `gh … --body-file`, `gh api --input` and `gh gist create`, up to 8 files of 64 KB each. The PII rules and the secret rules search them. A file a script uploads is not seen.
- **Tool output is recorded, not acted on:** when a tool returns one of these numbers (since 0.3.20), the evidence records which rule found it (`record_output`); nothing is held, refused or withheld, and the later calls are decided as before.
- **Not covered:** phone numbers, email addresses, names and postal addresses (no structure to check); a realistic fake in your own payment code (an exception per host).
- **Masking is opt-in.** To also mask these numbers in what a tool returns, as secrets are:

  ```toml
  [masking]
  pii = true
  ```

  Masking reads no test list, so a test number is masked too.

## Tools Clampd has no map for

Clampd knows Claude Code's built-in tools (as of December 2026) and three MCP servers: the official filesystem server, Playwright, and GitHub's. An MCP server's map applies only when the name you gave the server contains `filesystem`, `playwright` or `github`, so another server's tool called `read_file` is not taken for the filesystem server's.

A tool Clampd has no map for, such as another MCP server's tool or `PowerShell`, is not inspected. On your laptop it is allowed and recorded; unattended (`claude -p`, CI) it is blocked. `clampd status` lists the ones it has seen. To map one, create two files:

`~/.config/clampd/packs/local/pack.toml`:

```toml
id = "me/local"
version = "0.1.0"
min_engine = "0.0.0"
status = "experimental"
description = "My tool maps"
```

`~/.config/clampd/packs/local/tools.toml`, one entry per tool. `action` says what the tool does: `fs.read`, `fs.write`, `fs.delete`, `net.http`, `net.search`, `egress.send` (sends content off the machine), `scm.read`, `scm.push`, `db.query`, `db.write`, `agent.plan` (no side effect) and the others in [rules.md](rules.md). `pattern` takes a glob, such as `mcp__linear__*`.

```toml
[[tool]]
client = "claude-code"
name = "mcp__linear__save_issue"
action = "egress.send"
```

Run `clampd policy lint` to check them. A repository's own `.clampd/` maps apply only after you run `clampd trust` there.

Two Claude Code limits apply here. Tools that start other work (`Agent`, `Workflow`, `Skill`, Code Mode's `REPL`) are allowed as such, because every call they make comes back to the hook under its own name. But in Code Mode, Claude Code can still run a call when the hook crashes rather than times out.

## Clients

Clampd supports Claude Code (2.1.295 or later, which blocks a call when the hook fails), Grok Build, formerly Cursor (tested against 3.35.11), and the GitHub Copilot CLI (tested against 1.0.129).

In Grok Build:
- Install with `clampd install --grok-build`. Grok Build also runs the hook in Claude Code's settings, and Clampd decides calls there too. That hook cannot fail closed in Grok Build, though, and it does not see which MCP server a tool belongs to, so MCP tools stay unmapped.
- A subagent's own calls do not reliably reach the hook: in a test, one subagent in four was checked. Starting a subagent (`Task`) is therefore held on a laptop and blocked when unattended. Approve it only for work you would let run unchecked.
- Grok Build ignores the hook's "ask" answer, so every hold is blocked with an approval code.

In GitHub Copilot:
- Install with `clampd install --copilot`. It writes your user hooks, `~/.copilot/hooks/clampd.json` (under `$COPILOT_HOME` if you set it), which Copilot loads in every folder. Copilot loads a repository's own hooks only in folders you have trusted, so those cannot protect you.
- Copilot reads its hooks when a session starts. A session that was already open when you installed Clampd is not checked: quit it and start a new one (seen 2026-12-26: an open session deleted the hook file unchecked). `clampd status` reports the hook file as missing if it is removed.
- Copilot lets a call run when its hook times out (a crash or an error blocks it). Clampd answers in about 20 ms and gives up after 5 s, well within Copilot's 30 s limit, but a machine stalled past that runs the call unchecked. A masking hook that fails or times out leaves the output as it was.
- Every hold is blocked with an approval code; Copilot's own approval prompt is not used yet. With `CI` or `GITHUB_ACTIONS` set (as in Copilot's cloud agent), nobody can approve, so held calls are blocked.
- Starting a subagent (`task`) is held, as in Grok Build, until it is checked that a subagent's own calls reach the hook.
- Edits arrive as patches: each file in a patch is checked, and only the lines a patch adds count as written content.
- Copilot's tools `bash`, `view`, `glob`, `apply_patch`, `web_fetch` and `ask_user` are mapped. MCP tools stay unmapped until you map them (see [rules.md](rules.md)). If you changed where Copilot keeps its settings with `COPILOT_HOME`, Clampd's rule against an agent editing its own hooks does not know that folder.
- Copilot also runs a repository's Claude Code hooks (`.claude/settings.json`) in a trusted folder; Clampd's entry there decides Copilot's calls too, and steps aside when the Copilot entry is installed.
- Copilot in VS Code is not checked yet. JetBrains IDEs and Visual Studio have no hooks, so Clampd cannot protect Copilot there.

## Suspending stops Claude Code; it only refuses the others

`clampd suspend`, and the automatic suspension after an attack, end Claude Code's turn. Copilot and Grok Build have no answer that stops the agent, so it is refused call after call until you resume, and it may keep trying (OI-152). Copilot's `interrupt` is not used yet. A call that was already running when you suspended runs to its end; only open network connections in CI are reset.

## Rules are patterns

Rules match command lines, paths and hosts. They will miss things phrased in ways they do not know, and they will sometimes stop something harmless. Start with `clampd install --observe`, look at `clampd status` after a few days of normal work, and report anything that would have stopped harmless work. What each rule does: [rules.md](rules.md).
