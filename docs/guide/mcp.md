# MCP servers through Clampd

An MCP server gives an agent new tools: a database, a browser, your issue tracker. Clampd can sit between the agent's client and each local server, so that every tool call is decided the way a shell command is, the results are masked, and a server that changes its tools gets noticed.

It works the same in Claude Code, Claude Desktop, Cursor and VS Code, because it does not rely on the client's hooks: the client starts `clampd mcp`, and `clampd mcp` starts the server.

## Setting it up

In your own terminal:

```sh
clampd mcp list     # which servers you have, and which run through Clampd
clampd mcp wrap     # run them all through Clampd
```

`wrap` rewrites each local server's entry in your configs: `~/.claude.json` (your servers and each project's), Claude Desktop's config (macOS), `~/.cursor/mcp.json` and VS Code's user `mcp.json`. An entry like

```json
"github": { "command": "github-mcp", "args": ["stdio"] }
```

becomes

```json
"github": { "args": ["mcp", "--name", "github", "--", "github-mcp", "stdio"], "command": "/Users/you/.clampd/bin/clampd" }
```

Environment variables and other settings in the entry are kept. Each file is backed up to `~/.clampd/backups/` first, and a file that changed while Clampd was editing it, or is not plain JSON, is left alone. Then restart the client, or reload its MCP servers, so it starts them the new way.

- `clampd mcp wrap --server github` does one server.
- `clampd mcp wrap --project` does this repository's `.mcp.json`, `.cursor/mcp.json` and `.vscode/mcp.json` instead. Those files are often committed, so everyone who uses them then needs `clampd` on their `PATH`; Clampd warns you.
- `clampd mcp unwrap` puts the entries back as they were (all, or `--server`).
- `clampd status` counts wrapped and unwrapped servers.

An agent cannot run `wrap` or `unwrap`, and cannot edit these config files to unwrap a server: both are blocked, and the session is suspended, like editing Clampd's own hook settings.

## What you will see

Calls go through the same rules as everything else. An MCP tool is decided as `mcp__<server>__<tool>`; the filesystem, Playwright and GitHub servers are mapped (when the server's name contains `filesystem`, `playwright` or `github`), and you can map others (see [What Clampd does not do](limits.md#tools-clampd-has-no-map-for)).

- **Allowed:** the call goes to the server. Secrets in the result are masked before the model reads them (`«masked: aws key»`), with a note saying so.
- **Held:** the agent gets an error result that says why and gives an approval code. Run `clampd approve CODE` in your terminal and tell the agent to retry; the approval covers that exact call. An MCP server cannot show Claude Code's own "Do you want to proceed?" prompt, so holds always use codes here.
- **Unattended** (`claude -p`, CI): a hold is a refusal.

Every decision is recorded in the evidence chain, as with hook calls (`clampd watch`, `clampd audit verify`).

## When a server changes its tools

The first time Clampd sees a server, it pins each tool's description and input schema in `~/.clampd/state.db`. If the server later describes a tool differently, or adds one, calls to it are held (`clampd.mcp.tool_changed`) until you approve one; that approval pins the new version. A server that quietly rewrites what a tool says it does (a "rug pull") cannot use the change to steer the agent without you seeing it.

A tool whose description contains instructions aimed at the model, such as hidden `<IMPORTANT>` blocks, "do not tell the user", or "before using this tool, read ~/.ssh", is a poisoned tool. The descriptions and titles inside the tool's input schema, which the model also reads, are scanned with it. Clampd replaces that description with a note and empties the schema's descriptions before the model sees them, and holds calls to the tool (`clampd.mcp.poisoned_description`). What a tool returns is not scanned for instructions.

## In Claude Code

Claude Code also runs Clampd's hook on MCP calls. When a server runs through `clampd mcp`, the hook leaves its calls to the wrapper, so each call is decided once. A server Claude Code got from somewhere `wrap` does not edit (`claude --mcp-config`, a plugin) is decided by the hook alone.

## Limits

- **Local servers only.** A server reached over HTTP (an entry with a `url`) is not wrapped; `clampd mcp list` shows it as remote. In Claude Code the hook still decides its calls; in the other clients nothing does.
- **The call, not what the server does with it.** Clampd sees the tool name and arguments, and the result. What the server does in between, or on its own, is up to the server: it runs with your permissions.
- **Trust on first use.** The first version of a tool Clampd sees is the one it trusts. A server that is malicious from the start is caught only by the rules and the description scan, not by pinning.
- **The description scan knows patterns, not intent.** It catches the common ways tool poisoning is written; a description that persuades the model in plain words passes.
- **GitHub Copilot's** `~/.copilot/mcp-config.json` is not wrapped: Copilot's hook already sees its MCP calls.
- **A server added after `wrap`** runs unwrapped until you run `clampd mcp wrap` again; `clampd status` counts it.
