#!/bin/sh
# Docker HEALTHCHECK for both modes: `rdockr agent` serves only the mTLS socket proxy, no web API.
set -eu
if tr '\0' '\n' </proc/1/cmdline | grep -qx agent; then
  # Read the listener from /proc instead of connecting: AGENT_ALLOW would refuse and log a probe.
  listen=${AGENT_LISTEN:-[::]:9001}
  port=$(printf ':%04X' "${listen##*:}")
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null |
    awk -v p="$port" '$4 == "0A" && substr($2, length($2) - 4) == p { up = 1 } END { exit !up }'
  # The agent is only useful while the Docker socket it proxies answers.
  exec curl -fsS -o /dev/null --unix-socket "${AGENT_DOCKER_SOCK:-/var/run/docker.sock}" http://localhost/_ping
fi
addr=${RDOCKR_ADDR:-0.0.0.0:9000}
exec curl -fsS -o /dev/null "http://127.0.0.1:${addr##*:}/api/status"
