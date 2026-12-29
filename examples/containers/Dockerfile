# syntax=docker/dockerfile:1
# An image for a coding agent with Clampd's hook installed for the agent's
# user. Used as a dev container or for unattended jobs (docs/guide/containers.md).
#
#   docker build -t agent-clampd examples/containers
FROM node:22-slim

# Changing CLAMPD_VERSION means changing both checksums below: copy them from
# that release's SHA256SUMS, after checking it (docs/release.md).
ARG CLAMPD_VERSION=0.3.10
ARG CLAMPD_SHA256_AMD64=56aabd445879401c6445cae4278a5958c2b09947ee1448237d13e36596d62b3c
ARG CLAMPD_SHA256_ARM64=9b6cf003fe4bf753b43abba5e1e1490ff6eb8722262a9861644fd10066e958f4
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
