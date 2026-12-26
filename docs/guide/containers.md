# Coding agents in containers

Clampd works the same inside a container as on a laptop: the hook is installed for the user the agent runs as, every tool call is checked, and decisions go to `~/.clampd/evidence`. This page covers a dev container you work in and an unattended job (a Kubernetes Job, a `docker run` in a pipeline). The example files are in [`examples/containers`](../../examples/containers) and are tested in CI by `tools/ci/container.sh`.

Supported: Claude Code and the Copilot CLI on Linux (`x86_64` and `arm64`), in any image with a normal user.

## The image

[`examples/containers/Dockerfile`](../../examples/containers/Dockerfile) starts from `node:22-slim` and:

1. downloads the clampd release binary and checks its SHA-256 before using it (the checksums are in the file; change them with the version, from that release's `SHA256SUMS`);
2. installs Claude Code at a pinned version;
3. switches to the image's ordinary user (`node`) and runs `clampd install`, which adds the hook to that user's `~/.claude/settings.json`.

```sh
docker build -t agent-clampd examples/containers
```

Run the agent as that user, never as root: rules about your home folder, keys and Clampd's own files assume the agent is not root.

For the Copilot CLI, install it in the same image (`npm install -g @github/copilot`) and run `clampd install --copilot` as the user. Copilot has no system-wide hooks file on Linux, so its hook is always a user hook.

## A dev container you work in

The quickest way is the dev container feature, which downloads clampd, checks its checksum and installs the hook for the container's user:

```json
"features": { "ghcr.io/clampd/devcontainer-features/clampd:1": {} }
```

Options: `copilot: true` for the Copilot CLI hook too, `unattended: true` for `mode = "ci"`. See [clampd/devcontainer-features](https://github.com/clampd/devcontainer-features). Or build from the example image:

[`devcontainer.json`](../../examples/containers/devcontainer.json) builds the image and keeps the evidence in a named volume, so it survives a rebuild. A session you type in is attended, as on a laptop: risky calls are held, and the agent tells you a code. Approve it from a second terminal in the same container (`docker exec -it <container> clampd approve CODE`, or a new VS Code terminal). `clampd status` and `clampd watch` work as usual.

## An unattended job

An agent with no person watching must not wait for an approval nobody will give. Two things make Clampd treat the job as unattended:

- `claude -p …` tells the hook it is not attended, so held calls are already blocked there.
- The profile [`profile-ci.toml`](../../examples/containers/profile-ci.toml) (`mode = "ci"`) makes it explicit for any way the agent is started. Mount it **read-only** at `~/.config/clampd/profile.toml`, so the agent cannot change it.

```sh
docker run --rm \
  -e CLAUDE_CODE_OAUTH_TOKEN \
  -v "$PWD/examples/containers/profile-ci.toml:/home/node/.config/clampd/profile.toml:ro" \
  -v clampd-evidence:/home/node/.clampd/evidence \
  -v "$PWD:/work" \
  agent-clampd claude -p "Run the tests and fix the first failing one." --allowedTools "Bash,Read,Edit,Write"
```

Pass the token by name (`-e CLAUDE_CODE_OAUTH_TOKEN`, from `claude setup-token`) or as an orchestrator secret; never bake it into the image.

### Kubernetes

[`job.yaml`](../../examples/containers/job.yaml) is a Job with the profile in a ConfigMap (mounted read-only), the token from a Secret, the pod running as user 1000, and a volume for results. At the end it runs `clampd audit verify` and copies the evidence out next to the agent's output. The manifest is checked as YAML; it has not been run on a cluster by our CI.

## Evidence

- Keep it on a volume: mount one at `~/.clampd/evidence` (not over all of `~/.clampd`, which also holds the hook's copy of the binary), or copy the folder out at the end of the job as `job.yaml` does.
- Several containers can share one volume: each container has its own device id and its own chain, and `clampd audit verify` checks them all (tested with two containers writing at once on one host; network volumes are not tested).
- A copy that went through a pod being killed may end early; `audit verify` reports a broken or short chain rather than hiding it.

## What the agent user could still do

The hook is in the agent user's own settings, so that user can remove it. Clampd's rules stop the obvious ways (editing the settings file, deleting `~/.clampd`, starting another agent with `--bare` or other settings, rewriting the file from a `node -e` or `python3 -c` one-liner), and `clampd status` reports a removed hook as missing. Code written to get around those can succeed; then, in Claude Code, Clampd is no longer called for the rest of the session (see [limits](limits.md)).

A managed install, where the hook is in root-owned files the agent cannot change, is designed and on the roadmap (`clampd install --managed`). Until then, treat Clampd in a container as it is on a laptop: it stops accidents and prompt-injected actions and records them; the container itself is what limits a determined agent.
