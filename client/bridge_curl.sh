#!/usr/bin/env bash
# bridge_curl.sh - curl-based wrapper for the Agent Inspecto relay.
# Workaround (2026-12-09 00:30): bridge.py (urllib) intermittently fails with
# "Remote end closed connection without response" while the SAME commands
# succeed via curl (relay audit log shows them done+ok; extension lastSeen 3s).
# Same relay, same token, same audit trail - only the HTTP client differs.
# Usage: source ../.secrets/client-env.txt first (BRIDGE_URL, BRIDGE_TOKEN),
#   ./bridge_curl.sh '{"type":"sysinfo"}'
#   ./bridge_curl.sh eval --tab-id 123 --code 'return document.title'
# For eval, pass the JS as $CODE via env or use the JSON form.
set -u
: "${BRIDGE_URL:?need BRIDGE_URL}"
: "${BRIDGE_TOKEN:?need BRIDGE_TOKEN}"
if [ "$#" -eq 0 ]; then echo "usage: bridge_curl.sh '<json payload>'" >&2; exit 2; fi
PAYLOAD="$1"
RESP=$(curl -s -m 20 -X POST "$BRIDGE_URL/cmd?token=$BRIDGE_TOKEN" -H 'Content-Type: application/json' -d "$PAYLOAD")
ID=$(echo "$RESP" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id',''))" 2>/dev/null)
if [ -z "$ID" ]; then echo "POST failed: $RESP" >&2; exit 2; fi
for _ in $(seq 1 30); do
  OUT=$(curl -s -m 15 "$BRIDGE_URL/result/$ID?token=$BRIDGE_TOKEN")
  ST=$(echo "$OUT" | python3 -c "import json,sys; print(json.load(sys.stdin).get('status',''))" 2>/dev/null)
  if [ "$ST" = "done" ]; then echo "$OUT"; exit 0; fi
  sleep 2
done
echo "timeout waiting for $ID (last: $OUT)" >&2; exit 3
