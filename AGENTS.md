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

## Setting Inspecto up for the owner (A-Z)

If the owner asks you to set Inspecto up, run this exact procedure -
the same prompt the extension popup's **Copy agent setup** button,
the project Pages site, the README and the agent skill
(`skills/agent-inspecto/SKILL.md`) hand out, word for word except
the relay URL and token values. Replace `YOUR_TOKEN` (and the relay
URL, if theirs differs) with the real values; never guess a token
the owner already has.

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

## Connecting

You need two values from the owner - never invent or guess them:

- `BRIDGE_URL` - relay base URL, for example `http://127.0.0.1:8791`
- `BRIDGE_TOKEN` - your own named token

### Option A: MCP

If your harness supports MCP, register the stdio server from npm
(no clone needed; Python 3 on PATH):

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

Tools include `run_page_js`, `tabs`, `tabs_create`, `netlog`,
`consolelog`, `cookies`, `storage`, `har`, `snapshot`,
`replay_via_fetch`, `intercept`, `rules`, `pack`, `scan`, `sysinfo`,
`egress`, `sessions`.

### Option B: CLI (works everywhere, no MCP needed)

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="YOUR_TOKEN"

npx -y agent-inspecto tabs
npx -y agent-inspecto eval --origin example.com --code "return document.title"
```

From a clone, replace `npx -y agent-inspecto` with
`python3 client/bridge.py`. Exit codes: 0 = ok, 1 = command error, 2 = relay unreachable / 401 /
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
npx -y agent-inspecto tabs

# Read something from a logged-in page
python3 client/bridge.py eval --origin example.com \
  --code "return document.querySelector('h1')?.textContent"

# Call the site's own API with the page's session
npx -y agent-inspecto replay --origin example.com \
  --url https://example.com/api/me

# Full picture of a tab in one shot
npx -y agent-inspecto pack --origin example.com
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

## v3.10.0 additions

Leap oracles (`diff_oracle`, `replay_compile`, `verifier_kill`,
`invariant_mine`, `seed_distill`), receipt grounding with
`pack-verify`, MemoryKernel target memory, verification-code channel
(`otp_fill`, `magic_link`, `otp_sms`, TOTP vault), hand-step queue,
version manifest / `version_check`, download wait + sha256 handoff,
`print_pdf`, `device_emulate`, and isolated A/B profiles. Full
contract: [AGENT_GUIDE.md](AGENT_GUIDE.md) and
[PROTOCOL.md](PROTOCOL.md). Lab numbers and their limits are stated
plainly in [CHANGELOG.md](CHANGELOG.md).
