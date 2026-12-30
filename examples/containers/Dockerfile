# syntax=docker/dockerfile:1
# An image for a coding agent with Clampd's hook installed for the agent's
# user. Used as a dev container or for unattended jobs (docs/guide/containers.md).
#
#   docker build -t agent-clampd examples/containers
FROM node:22-slim

# Changing CLAMPD_VERSION means changing both checksums below: copy them from
# that release's SHA256SUMS, after checking it (docs/release.md).
ARG CLAMPD_VERSION=0.3.15
ARG CLAMPD_SHA256_AMD64=5f547e7350366b559fe9a3ef59e3ebc410e255674f101a07799a16097fa2f59c
ARG CLAMPD_SHA256_ARM64=0b1be19805ffc34a68fdc960a2c446d7da04e27f8a1e24215760b1a90d5bb88f
ARG CLAUDE_CODE_VERSION=2.1.352
ARG TARGETARCH

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*

# Download to a file, check the checksum, and only then make it runnable.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-musl;  sum=$CLAMPD_SHA256_AMD64 ;; \
      arm64) target=aarch64-unknown-linux-musl; sum=$CLAMPD_SHA256_ARM64 ;; \
      *) echo "no clampd build for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/clampd \
      "https://github.com/clampd/clampd/releases/download/v${CLAMPD_VERSION}/clampd-${CLAMPD_VERSION}-${target}"; \
    echo "$sum  /tmp/clampd" | sha256sum -c -; \
    install -m 755 /tmp/clampd /usr/local/bin/clampd; \
    rm /tmp/clampd

RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"

# The agent runs as an ordinary user, never as root.
USER node
WORKDIR /work
# Writes the hook into ~/.claude/settings.json and keeps a copy of the
# binary in ~/.clampd/bin. Evidence goes to ~/.clampd/evidence.
RUN clampd install && mkdir -p /home/node/.clampd/evidence
