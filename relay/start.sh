#!/usr/bin/env bash
# Start the Agent DevTools Bridge relay in the foreground.
set -euo pipefail
cd "$(dirname "$0")"
if [ -z "${BRIDGE_TOKEN:-}" ] && [ -z "${BRIDGE_TOKENS:-}" ]; then
  echo "Set BRIDGE_TOKEN (single token) or BRIDGE_TOKENS (name:token pairs) first" >&2
  exit 1
fi
export BRIDGE_PORT="${BRIDGE_PORT:-8791}"
exec python3 server.py
