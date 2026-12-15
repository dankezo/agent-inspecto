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

## Setup (agent does it A-Z)

When the owner asks you to set Inspecto up, run this exact
procedure - it is the same prompt the extension popup, the project
Pages site, the README and `AGENTS.md` hand out, word for word
except the relay URL and token values. Do not ask the owner
technical questions.

```text
Set up Agent Inspecto for me, end to end. Do not ask me technical questions.

Relay URL: http://127.0.0.1:8791
Token: YOUR_TOKEN

1. Relay: if nothing answers at the relay URL, get it from
   https://github.com/dankezo/agent-inspecto (clone, or the relay zip
   from Releases) and run:  BRIDGE_TOKEN=YOUR_TOKEN python3 relay/server.py
   Keep it running in the background.
2. MCP: register this server in your own config, then reload it:
   {"mcpServers":{"agent-inspecto":{"command":"npx","args":["-y","-p","agent-inspecto","agent-inspecto-mcp"],
   "env":{"BRIDGE_URL":"http://127.0.0.1:8791","BRIDGE_TOKEN":"YOUR_TOKEN"}}}}
3. Extension:
   - If you have browser or computer-use control of my machine, do it
     all yourself: open the browser extensions page, enable developer
     mode, load the unpacked extension/ folder from the repo (or the
     release zip), open the Inspecto popup, paste the relay URL and
     token above, click Save, and confirm the popup says connected.
     I should not have to touch anything.
   - Only if you have no browser/computer use, tell me exactly these
     2 steps and nothing else: (a) load the Inspecto extension from
     the repo/release zip in my browser, (b) open its popup, paste
     the relay URL and token above, click Save.
4. Verify with the tabs tool (or: BRIDGE_URL=http://127.0.0.1:8791 BRIDGE_TOKEN=YOUR_TOKEN npx -y agent-inspecto tabs).
   When it lists my open tabs, report one line: connected, plus how
   many tabs you can see. If it fails, fix it yourself first; only
   come back to me with the exact error and the one click you need.
```

Notes on the steps:

- Token: never invent one silently and never guess the owner's.
  Either the owner pastes the prompt from the popup's **Copy agent
  setup** button (it already carries their relay URL and token,
  minting one if needed), or the relay prints a generated token on
  first start with no `BRIDGE_TOKEN` set and the owner pastes it
  into the popup. In the template above, replace `YOUR_TOKEN` (and
  the relay URL, if theirs differs) with those real values.
- Step 3 is the branch that matters: with browser/computer-use
  control you load the extension and paste relay/token yourself;
  without it, the owner gets exactly the 2 steps and nothing else.
- Step 4 is the proof: no `tabs` listing, no "connected". Report
  the tab count in one line. On failure, debug relay, token and
  extension state yourself before asking the owner for one click.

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

## v3.10.0

Current version: 3.10.0. Adds leap oracles, receipt grounding,
MemoryKernel, the verification-code channel (`otp_fill` - codes fill
in-extension and never transit relay/chat/logs), hand-step queue,
version manifest, and CLI/MCP parity for the journey pack. See
`AGENT_GUIDE.md` and `PROTOCOL.md` in the repo for the full contract.
