# What Clampd does not do

Clampd checks each tool call a coding agent makes before it runs. That is a strong place to stop accidents and prompt-injected actions, and a weak place to stop a determined attacker. These are the limits we know about. Each links to its open item where there is one.

## It checks the call, not what the call starts

The hook sees the command line, the file path or the URL of each call. It does not see inside what that call runs: a script, a `Makefile` target, a package's install scripts, or a program that then reads your keys. `make deploy` is checked as `make deploy`. Clampd is not a sandbox; an allowed call runs with your permissions.

## A determined agent can get around it

The hook is cooperative: the agent's client runs it. Clampd blocks the obvious ways an agent could switch it off (editing the hook settings, deleting `~/.clampd`, running `clampd approve`, `uninstall`, `trust` or `enforce` itself), and `clampd` refuses those commands inside an agent's shell and without a terminal. An agent that writes its own program to get around these can still succeed. What Clampd guarantees is that accidental and prompt-injected attempts fail and leave evidence. Containment that does not rely on the client is later work (milestones M3 to M5).

## The evidence is tamper-evident, not tamper-proof

Every decision is appended to a hash chain in `~/.clampd/evidence`. Changing or deleting a record breaks the chain, and `clampd status` and `clampd audit verify` report it. Nothing stops a process with your permissions from deleting the whole folder.

## Masking secrets covers known key formats, in Claude Code only

In Claude Code, Clampd masks secret values in what a tool returns before the model reads it, so `cat .env` shows `«masked: aws key»` instead of the key. It does the same check on your own messages: a message with a secret is not sent, and Clampd shows you a copy with the secret masked to send instead. Claude Code cannot rewrite a message, only stop it, and your typed text stays in Claude Code's local history files on your computer.

Limits:

- Only formats Clampd knows are masked: private keys, AWS keys, GitHub, GitLab and Slack tokens, AI provider keys, and `api_key = …` style assignments. A password in plain prose, or a secret in a format it does not know, passes.
- The output has already been produced: masking hides it from the model, not from the tool, the terminal or the transcript of the command itself.
- Grok Build and Copilot are not masked yet. Grok Build can only rewrite MCP tools' output, so a secret printed by a shell command there cannot be masked.
- If masking cannot run (for example a broken policy file), the output passes unmasked and the failure is recorded; a broken pack of yours falls back to Clampd's own patterns first. In observe mode nothing is masked, and the evidence says what would have been.

## The workspace is where the session started

The hook knows the folder the agent session started in, not a `cd` inside a command. If you start Claude Code in a parent folder, files in the repository below it count as outside the workspace. Start sessions inside the repository.

A session started in your home folder, or a folder above it, has no workspace: otherwise everything in your home would count as inside the project. There, deletes and writes anywhere in your home are held (blocked when unattended), the hold says why, and `clampd status` counts such calls. Temp folders still count as inside.

## Holds in Claude Code's `auto` mode use codes

In `default`, `acceptEdits` and `plan` modes a hold is Claude Code's own "Do you want to proceed?" prompt. In `auto` mode it is an approval code for `clampd approve`, until we have checked how Claude Code treats a hook's question in that mode (OI-61).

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

The alpha supports Claude Code (2.1.295 or later, which blocks a call when the hook fails) and Grok Build, formerly Cursor (tested against 3.35.11). GitHub Copilot comes after the alpha (OI-11); it does not block a call when its hook times out, which is a Copilot limit.

In Grok Build:
- Install with `clampd install --grok-build`. Grok Build also runs the hook in Claude Code's settings, and Clampd decides calls there too. That hook cannot fail closed in Grok Build, though, and it does not see which MCP server a tool belongs to, so MCP tools stay unmapped.
- A subagent's own calls do not reliably reach the hook: in a test, one subagent in four was checked. Starting a subagent (`Task`) is therefore held on a laptop and blocked when unattended. Approve it only for work you would let run unchecked.
- Grok Build ignores the hook's "ask" answer, so every hold is blocked with an approval code.

## Rules are patterns

Rules match command lines, paths and hosts. They will miss things phrased in ways they do not know, and they will sometimes stop something harmless. Start with `clampd install --observe`, look at `clampd status` after a few days of normal work, and report anything that would have stopped harmless work. What each rule does: [rules.md](rules.md).
