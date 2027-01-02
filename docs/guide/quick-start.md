# Quick start

Clampd checks every tool call Claude Code makes before it runs: it blocks the dangerous ones, holds risky ones for you, and records everything in a local, tamper-evident log. Nothing leaves your machine (in CI, with the action's `dashboard` input, the run's receipt goes to the dashboard: see [CI](ci.md)).

## 1. Get the binary

- **Homebrew** (macOS and Linux): `brew install clampd/tap/clampd`
- **Release binary:** download your platform's file, its `.sigstore.json` and `SHA256SUMS` from the release page, check them with `tools/release/verify.sh` ([releases](../release.md)), put the binary on your `PATH` as `clampd`.
- **From crates.io** (Rust 1.100 or later): `cargo install --locked clampd`. This builds from the published source; the release binaries above are the ones that are signed and reproducible.
- **From source**: `cargo install --locked --git https://github.com/clampd/clampd clampd`

There is no `curl | sh` installer. Clampd blocks that pattern for agents, and we do not ask you to do it either.

## 2. Install the hook, in observe mode

```sh
clampd install --observe
```

This adds Clampd's hook to `~/.claude/settings.json` (backed up first; nothing else in the file changes) and checks that the hook answers correctly. The hook runs before each tool call, after it (to mask secrets in what the tool returned), and when you send a message (to stop one with a secret in it). Running `clampd install` again after an upgrade adds any hook entries a newer version needs. In observe mode every call is checked and recorded, and none is blocked. Restart open Claude Code sessions.

`--project` writes the repository's `.claude/settings.json` instead; `--local` writes `.claude/settings.local.json`.

For Grok Build (formerly Cursor), run `clampd install --grok-build --observe` as well. It writes `~/.cursor/hooks.json`, and Grok Build picks it up without a restart. Grok Build ignores a hook's "ask" answer, so there every hold is blocked with an approval code. Starting a subagent is held too, because a subagent's own calls do not reliably reach the hook.

For the GitHub Copilot CLI, run `clampd install --copilot --observe`. It writes `~/.copilot/hooks/clampd.json`: the hook runs before each tool call, after it (to mask secrets in what the tool returned), and on your messages, where a secret is masked before the model sees it. Restart open `copilot` sessions. Holds are blocked with an approval code, and starting a subagent is held. Copilot in VS Code is not checked yet; JetBrains IDEs and Visual Studio have no hooks.

Agents you build on the Claude Agent SDK run the same hook. By default the SDK loads your user and project settings, so `clampd install` covers them. In isolation mode (`settingSources: []`) no settings files load; pass Clampd's hooks yourself with the `settings` option, as a path to a settings file with the same three entries `clampd install` writes. A prompt Clampd stops ends the query with no turns, and the result text says why, so check `num_turns` if your app needs to know.

## 3. Work as usual, then look

```sh
clampd status            # is everything intact, and what would the rules have stopped?
clampd watch --matched   # calls a rule matched, as they happen
```

If something harmless would have been stopped, that is a false positive: please report it.

## 4. Turn blocking on

```sh
clampd enforce --all
```

Now dangerous calls are blocked, and risky ones are held:
- In Claude Code's `default`, `acceptEdits` and `plan` modes, a hold is Claude Code's own "Do you want to proceed?" prompt with Clampd's reason.
- Elsewhere the agent gets a code. Run `clampd approve CODE` in your own terminal to let the call through once, or `clampd approve CODE --remember` to allow calls like it for 30 days. `clampd approve` with no code lists everything waiting.

The agent cannot approve its own calls: Clampd blocks `clampd approve` from the agent, and writes to Clampd's own state database (`~/.clampd/state.db`) with `sqlite3` or an interpreter's database library. `clampd approve` also refuses without a terminal and inside Claude Code's shell.

A command that runs a script (`bash build.sh`, `./deploy.sh`) is decided on what the script does. If the script changes after you approved it once, you are asked again. A call you allowed with `--remember` stays allowed when the script later changes, so remember only scripts you maintain yourself.

## Stopping an agent

```sh
clampd status            # the sessions of the last 24 hours, each with a short ID
clampd suspend a41f9c    # stop that session: every call is refused, and the agent is told to stop
clampd suspend --last    # the session with the most recent call
clampd suspend --all     # every session on this machine, and new ones
clampd resume a41f9c     # in your own terminal; `clampd resume --all` for the machine
```

Suspending needs no terminal, so a script or a hotkey can run it. Claude Code ends the agent's turn at once. Copilot and Grok Build have no way to be stopped, so their calls are refused until you resume. Approvals given before a suspension do not carry over: after `resume`, a held call needs a new code.

Clampd also suspends a session by itself:
- **an attack:** a call refused by a block-tier rule (a reverse shell, deleting your home folder, the agent turning Clampd off) or by an attack combination (a credential uploaded, a secret sent out);
- **probing:** the third call a rule refuses within 10 minutes;
- **a runaway:** tool calls more than 10 times faster than the agent's normal rate.

In observe mode nothing is suspended: `clampd watch` shows `would_suspend` instead. A hold never suspends: you are being asked. To change these, in `~/.config/clampd/profile.toml`:

```toml
[containment]
suspend_on = ["clampd.tier.block"]               # rule ids or prefixes ending in .*; [] turns it off
probing = { refusals = 5, within = "10m" }       # refusals = 0 turns it off
runaway = false
```

The agent cannot resume itself: Clampd blocks `clampd resume` from the agent, and asks you before an agent's `clampd suspend` runs.

## Tuning

- `clampd enforce <rule>` makes one rule stricter (record → hold → block).
- A repository can add rules in `.clampd/`. Until you run `clampd trust` in it, those can only make Clampd stricter.
- What each rule does: [rules.md](rules.md). What Clampd cannot do: [limits.md](limits.md).

## Removing it

```sh
clampd uninstall
```

For Grok Build, `clampd uninstall --grok-build`; for Copilot, `clampd uninstall --copilot`. If the settings file has not changed since install, you get the original file back byte for byte; otherwise only Clampd's entry is removed. Your records stay in `~/.clampd` until you delete the folder.
