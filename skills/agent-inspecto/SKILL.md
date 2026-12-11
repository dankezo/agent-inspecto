---
name: agent-inspecto
description: Drive the machine owner's real, logged-in browser through Agent Inspecto - list tabs, run page JS, capture network/console/cookies/storage, replay requests with the live session, snapshot pages. Use when a task needs a browser that is already logged in, DevTools-grade evidence from an open tab, or actions inside the owner's Chrome/Edge/Firefox. Requires the Inspecto relay + extension running on the owner's machine and a BRIDGE_TOKEN from the owner.
---

# Agent Inspecto

Inspecto gives any agent (Codex, Claude Code, or any other harness)
hands and eyes inside the owner's real browser: open tabs, logged-in
sessions, network capture, console, cookies, storage. That is a lot
of trust. Follow the safety rules first, then the mechanics.

Project: https://github.com/dankezo/agent-inspecto
Full command contract: `AGENT_GUIDE.md` in that repo. Short version
for agents: `AGENTS.md` in that repo.

## Safety rules (non-negotiable)

1. Only the owner's tabs, only for the owner's task. Never inspect
   unrelated tabs, cookies, storage, or personal data on screen.
2. Close what you open. Tabs you create with `tabs-create` are yours
   to finish in; do not leave a trail, do not close tabs you did not
   open.
3. Respect the pause switch. `paused by owner` means stop and tell
   the human. Do not retry in a loop.
4. Respect your token scope. A 403 on an origin-scoped token is an
   intentional boundary. Report it; never work around it.
5. Minimum data. Cookie values, storage, and response bodies are
   sensitive. Metadata first; reveal values only when the task truly
   needs them; never copy them into logs, commits, or messages to
   third parties.
6. You are audited. Every command is logged with your agent name and
   a payload hash.
7. No silent state changes. Before submitting forms, changing
   settings, setting cookies, installing intercept rules, or switching
   the proxy, make sure the task asks for it, and restore what you
   changed when done.

## Setup

You need two values from the owner - never invent or guess them:

- `BRIDGE_URL` - relay base URL, usually `http://127.0.0.1:8791`
- `BRIDGE_TOKEN` - your own named token

If the relay is not running yet, the owner starts it from a clone of
the repo and loads the extension unpacked:

```bash
git clone https://github.com/dankezo/agent-inspecto
cd agent-inspecto/relay
BRIDGE_TOKEN=$(openssl rand -hex 24) python3 server.py
# then: chrome://extensions -> Developer mode -> Load unpacked -> extension/
# click the Inspecto icon, set relay URL + token
```

## Option A: MCP (preferred when your harness supports it)

Register the stdio MCP server. No clone needed, via npm:

```json
{
  "mcpServers": {
    "agent-inspecto": {
      "command": "npx",
      "args": ["-y", "-p", "agent-inspecto", "agent-inspecto-mcp"],
      "env": {
        "BRIDGE_URL": "http://127.0.0.1:8791",
        "BRIDGE_TOKEN": "YOUR_TOKEN"
      }
    }
  }
}
```

From a clone instead: `"command": "python3", "args":
["/path/to/agent-inspecto/mcp/server.py"]` with the same env.

22 tools: `run_page_js`, `tabs`, `tabs_create`, `netlog`,
`netlog_start`, `netlog_stop`, `consolelog`, `cookies`,
`cookie_set`, `cookie_delete`, `storage`, `har`, `snapshot`,
`replay_via_fetch`, `intercept`, `rules`, `pack`, `scan`, `sysinfo`,
`egress`, `proxy`, `sessions`.

## Option B: CLI (works everywhere)

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="YOUR_TOKEN"

npx -y agent-inspecto tabs
npx -y agent-inspecto eval --origin example.com \
  --code "return document.title"
npx -y agent-inspecto pack --origin example.com
```

From a clone, replace `npx -y agent-inspecto` with
`python3 client/bridge.py`.

Exit codes: 0 = ok, 1 = command error, 2 = relay unreachable / 401 /
403 / timeout. A 401 means your token is wrong or revoked - stop and
ask the owner, do not brute-force.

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

## Examples

```bash
# What is open right now?
npx -y agent-inspecto tabs

# Read something from a logged-in page
npx -y agent-inspecto eval --origin example.com \
  --code "return document.querySelector('h1')?.textContent"

# Call the site's own API with the page's session
npx -y agent-inspecto replay --origin example.com \
  --url https://example.com/api/me

# Full picture of a tab in one shot
npx -y agent-inspecto pack --origin example.com
```

## Notes that save debugging time

- `eval` code is an async function body: use `return` for the result,
  `await` works.
- Results are size-capped by the relay; return summaries, not whole
  DOMs or megabyte strings.
- If a command times out, check `tabs` first - the tab may have
  navigated or closed, or the browser may be asleep.
- Capture-based commands (`netlog`, `har`, `pack`) see traffic from
  when capture started on that tab; reload or re-trigger the action
  if the buffer is empty.
- The CLI and MCP server need Python 3 on PATH (zero dependencies).
