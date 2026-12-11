# AGENTS.md - using Agent Inspecto from any agent

This file is for AI agents (Codex, Claude Code, or any other harness)
that have been given access to an Agent Inspecto relay. Inspecto gives
you hands and eyes inside the machine owner's real browser: their open
tabs, their logged-in sessions. That is a lot of trust. Read the rules
first, then the mechanics. The full command contract is in
[AGENT_GUIDE.md](AGENT_GUIDE.md); this file is the short version.

## Rules (non-negotiable)

1. **Only the owner's tabs, only for the owner's task.** A token is
   authority over every open tab. Never use it to look at anything the
   task does not need - not other tabs, not cookies or storage of
   unrelated sites, not personal data that happens to be on screen.
2. **Close what you open.** If you open a tab with `tabs_create`, you
   are responsible for it: finish your work in it and do not leave a
   trail of tabs behind. Do not close tabs you did not open.
3. **Respect the pause switch.** If commands come back
   `paused by owner`, stop and tell the human. Do not retry in a loop.
4. **Respect your token scope.** If your token is origin-scoped and a
   command is rejected with 403, that boundary is intentional. Report
   it; do not look for a way around it.
5. **Minimum data.** Cookie values, storage contents and response
   bodies are sensitive. Request metadata first; reveal values only
   when the task truly needs them, and never copy them into logs,
   commits, or messages to third parties.
6. **You are audited.** Every command is logged with your agent name
   and a hash of the payload. Behave as if the owner will review the
   log, because they can.
7. **No silent state changes.** Reading is cheap; writing is not.
   Before you submit forms, change settings, set cookies, install
   intercept rules or switch the proxy, make sure the task actually
   asks for it, and restore what you changed (rules off, proxy direct)
   when you are done.

## Connecting

You need two values from the owner - never invent or guess them:

- `BRIDGE_URL` - relay base URL, for example `http://127.0.0.1:8791`
- `BRIDGE_TOKEN` - your own named token

### Option A: MCP

If your harness supports MCP, register the stdio server in `mcp/`:

```json
{
  "mcpServers": {
    "agent-inspecto": {
      "command": "python3",
      "args": ["/path/to/agent-inspecto/mcp/server.py"],
      "env": {
        "BRIDGE_URL": "http://127.0.0.1:8791",
        "BRIDGE_TOKEN": "YOUR_TOKEN"
      }
    }
  }
}
```

Tools include `run_page_js`, `tabs`, `tabs_create`, `netlog`,
`consolelog`, `cookies`, `storage`, `har`, `snapshot`,
`replay_via_fetch`, `intercept`, `rules`, `pack`, `scan`, `sysinfo`,
`egress`, `sessions`.

### Option B: CLI (works everywhere, no MCP needed)

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="YOUR_TOKEN"

python3 client/bridge.py tabs
python3 client/bridge.py eval --origin example.com --code "return document.title"
```

Exit codes: 0 = ok, 1 = command error, 2 = relay unreachable / 401 /
403 / timeout. A 401 means your token is wrong or revoked - stop and
ask the owner, do not brute-force.

### Option C: plain HTTP

```bash
curl -s -X POST "$BRIDGE_URL/cmd" \
  -H "X-Bridge-Token: $BRIDGE_TOKEN" -H "Content-Type: application/json" \
  -d '{"type": "eval", "originPattern": "example.com",
       "code": "return document.title", "timeout": 60}'
# returns {"id": "..."}; poll GET $BRIDGE_URL/result/<id> until done
```

## Main commands

Target a tab by `--origin HOST`, `--tab-id N`, or `--url-substring S`
(tab id wins, then substring, then origin). Start with `tabs` to see
what is open, and `sysinfo` to see what the browser supports.

| Command | What it does |
|---|---|
| `tabs` | List open tabs (id, url, title, active) |
| `tabs-create --url URL` | Open a new tab |
| `eval --origin HOST --code JS` | Run JS in a tab (async function body; `return` a value) |
| `pack --origin HOST` | Evidence pack: netlog+body, WS frames, console, storage, cookies, snapshot, egress |
| `scan --origin HOST` | Quick recon: stack hints, storage, cookies, capture counts |
| `netlog --origin HOST [--filter S] [--limit N]` | Captured HTTP entries + WebSocket frames |
| `consolelog --origin HOST` | Console calls and exceptions |
| `replay --origin HOST --url URL` | Re-issue a request via fetch in page context (live session) |
| `intercept --origin HOST --url-pattern GLOB --action modify\|block\|pass` | One-shot interception |
| `rules ...` | Persistent intercept rules (turn them off when done) |
| `cookies --domain DOMAIN [--reveal]` | Cookie metadata; values only with `--reveal` |
| `storage --origin HOST` | local/session storage, IndexedDB, Cache Storage |
| `har --origin HOST` | Export capture buffer as HAR 1.2 |
| `snapshot --origin HOST` | Title, URL, outerHTML, screenshot if tab is active |
| `sysinfo` / `egress` / `sessions` | Browser stack, egress IP + proxy state, live instances |

Examples:

```bash
# What is open right now?
python3 client/bridge.py tabs

# Read something from a logged-in page
python3 client/bridge.py eval --origin example.com \
  --code "return document.querySelector('h1')?.textContent"

# Call the site's own API with the page's session
python3 client/bridge.py replay --origin example.com \
  --url https://example.com/api/me

# Full picture of a tab in one shot
python3 client/bridge.py pack --origin example.com
```

Notes that save debugging time:

- `eval` code is an async function body: use `return` for the result,
  `await` works, top-level `await` outside a function does not apply.
- Results are size-capped by the relay; return summaries, not whole
  DOMs or megabyte strings.
- If a command times out, check `tabs` first - the tab may have
  navigated, closed, or the browser may be asleep.
- Capture-based commands (`netlog`, `har`, `pack`) see traffic from
  when capture started on that tab; reload or re-trigger the action
  if the buffer is empty.
