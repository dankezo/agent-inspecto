<p align="center">
  <img src="docs/assets/banner.png" alt="Agent Inspecto - F12 for agents" width="100%">
</p>

# Agent Inspecto

**F12 for agents: give any AI agent hands and eyes inside your real,
already-logged-in browser.**

![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-3.2.12-blue)
![Chrome](https://img.shields.io/badge/Chrome-supported-brightgreen)
![Edge](https://img.shields.io/badge/Edge-supported-brightgreen)
![Firefox](https://img.shields.io/badge/Firefox-experimental-yellow)
![Dependencies](https://img.shields.io/badge/dependencies-zero-lightgrey)

**[Project site](https://dankezo.github.io/agent-inspecto/)** -
[npm](https://www.npmjs.com/package/agent-inspecto) -
[Latest release](https://github.com/dankezo/agent-inspecto/releases/latest) -
[Watch the demo](https://youtu.be/TU_Bn6TPl30)

Inspecto lets an agent - Codex, Claude Code, or a plain shell script -
work inside the tabs you already have open: run JavaScript in the page,
watch network traffic and WebSocket frames, read console output,
inspect cookies and storage, replay requests with the page's live
session, intercept and rewrite requests, and open new tabs. You stay in
control through per-agent tokens, optional origin scoping, a global
pause switch, and a full audit log.

## Why

Browser automation usually means a fresh, empty browser: Playwright or
raw CDP driving a profile that is logged into nothing. That is the
right tool for CI and scraping. It is the wrong tool when the thing
you need is *your* session - the internal dashboard behind SSO, the
admin panel only your account can see, the bug that only reproduces
with your data.

Inspecto flips it around:

| | Playwright / raw CDP | Agent Inspecto |
|---|---|---|
| Browser | Fresh automated profile | Your real Chrome/Edge, your tabs |
| Login state | None, or scripted login | Already logged in as you |
| Agent sees | DOM it drives itself | Network + bodies, WS frames, console, cookies, storage - DevTools depth |
| Setup | Driver, browser download, login scripts | Load unpacked extension, run one Python file |
| Control | The script owns the browser | You do: tokens, pause switch, audit log |

If an agent needs to verify what a site does in a real session, debug
a page only you can see, or test your own app while logged in,
Inspecto is the shortest path there.

![Inspecto live console: running code on the left, command stream on the right](docs/assets/dashboard.png)

*The relay dashboard, with demo data. Every command an agent runs is
visible live, with its code, result, and duration.*

## Architecture

Three small pieces, no build step, zero dependencies (Python standard
library only):

```mermaid
flowchart LR
    A[Any agent<br/>Codex, Claude Code, scripts] -->|MCP stdio| M[mcp/server.py]
    A -->|CLI| C[client/bridge.py]
    A -->|plain HTTP| R
    M --> R[relay/server.py<br/>token auth + audit log]
    C --> R
    R <-->|long poll / results| E[extension<br/>Manifest V3]
    E --> T[Your open tabs<br/>real logged-in sessions]
```

- `extension/` - Manifest V3 extension (Chrome, Edge, experimental
  Firefox variant). Long-polls the relay, executes commands against
  your open tabs.
- `relay/` - tiny token-authenticated HTTP relay. Agents POST
  commands, the extension polls and POSTs results. Every command lands
  in a JSONL audit log as a payload hash, never the payload.
- `client/bridge.py` and `mcp/server.py` - thin CLI and MCP wrappers
  over the relay REST API. Anything that can make an HTTP request can
  drive Inspecto.

## Features

| Command | What the agent gets |
|---|---|
| `eval` | Arbitrary JS in a tab (async body), targeted by origin, tab id, or URL substring |
| `pack` | One-shot evidence pack: netlog with bodies, WS frames, console, storage, cookies, DOM snapshot, egress |
| `scan` | Quick recon: stack hints, storage, cookies, capture counts |
| `netlog` / `consolelog` | Captured HTTP entries, WebSocket frames, console calls, exceptions |
| `replay` | Re-issue a request via `fetch()` in page context - carries the live session |
| `intercept` / `rules` | One-shot and persistent request interception: modify headers/body, block, pass |
| `cookies` | Cookie metadata by default, values only on explicit reveal; set/delete too |
| `storage` | local/session storage, IndexedDB, Cache Storage |
| `har` | Export the capture buffer as HAR 1.2 |
| `tabs` / `tabs-create` | List open tabs, open a new one |
| `snapshot` | Title, URL, outerHTML, screenshot of the active tab |
| `sysinfo` / `egress` / `sessions` | Browser stack, egress IP + proxy state, live instances (A/B) |

Plus the control plane:

- **Per-agent named tokens**, optionally scoped to an origin allowlist;
  out-of-scope commands are rejected by the relay, fail closed
- **Global pause switch** in the extension popup - while paused, every
  command returns `paused by owner`
- **Floating eye** - the living eye pinned to every page corner:
  click it for relay status, last command, stats, pause and the
  Live Console; drag to move, double-click to shrink, toggle it
  in the popup
- **Sidebar** - right-click any page (or the popup's Sidebar
  button) for the living eye, command stats and the live command
  stream, next to the floating eye
- **Live Console token gate** - the popup and floating eye hand
  the token to the dashboard in the URL fragment. Browsers never
  send fragments to a server, so the token stays out of logs and
  referrers; the dashboard scrubs the address bar and shows its
  entry screen with that token auto-filled and editable - never a
  silent sign-in. A Change token button in the dashboard header
  reopens the gate to switch tokens
- **Audit log** of every command (agent name + payload hash)
- **Fail-safe proxy**: the optional egress proxy is off by default,
  cleared on every worker start, and turns itself off if its gateway
  stops answering - it can never hold your browser hostage

## Quickstart

**Fastest: let your agent do it.** Load the extension once, click
the Inspecto icon, hit **Copy agent setup**, and paste that prompt
to any agent. It carries your relay URL and token; the agent starts
the relay, registers the MCP server, and - if it has browser or
computer-use control - even loads the extension and pastes the
relay/token itself. You touch nothing. Without computer use it
walks you through exactly 2 clicks.

No extension yet, or setting up for someone else? Paste this same
prompt to the agent yourself - replace `YOUR_TOKEN` with a token you
choose (the popup's **Generate** button mints one) and the relay URL
if yours differs. This is the identical text the popup copies, and
the one on the [project Pages site](https://dankezo.github.io/agent-inspecto/#agents)
and in [AGENTS.md](AGENTS.md) and the
[agent skill](skills/agent-inspecto/SKILL.md):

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

You never invent a token. Inspecto mints it for you, and it travels
one of two ways between your browser and your agent. Pick either.

**Direction A - extension first (token goes into your agent)**

1. Install the extension: open `chrome://extensions` (or
   `edge://extensions`), enable Developer mode, "Load unpacked",
   select `extension/`.
2. Click the Inspecto icon, hit **Generate** next to the Token field.
   The token is saved in the extension immediately. Hit **Copy**.
3. Start the relay with that token, and give the same value to your
   agent as `BRIDGE_TOKEN`:

```bash
cd relay
BRIDGE_TOKEN=<paste the copied token> python3 server.py
# port 8791 by default (BRIDGE_PORT to change)
```

**Direction B - relay first (token goes into the extension)**

1. Start the relay with no token at all:

```bash
cd relay
python3 server.py
```

2. It generates a token and prints it, plus a ready-to-paste MCP
   config for your agent. Paste the token into the extension popup
   (Inspecto icon, Token field, Save), and paste the MCP config into
   your agent. Note: a generated token dies when the relay stops -
   use Direction A for a token that survives restarts.

One named, optionally origin-scoped token per agent is also supported:

```bash
BRIDGE_TOKENS="agent-a:<token-a>,agent-b:<token-b>@example.com,*.example.org" \
  python3 server.py
```

**Drive it**

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="<the same token as above>"

python3 client/bridge.py tabs
python3 client/bridge.py eval --origin example.com \
  --code "return document.title"
python3 client/bridge.py pack --origin example.com
```

No clone on the agent side? The CLI and MCP server are on npm
(Python 3 still required on PATH, zero other dependencies):

```bash
npx -y agent-inspecto tabs
npx -y agent-inspecto pack --origin example.com
```

### HTTPS (only when the relay is not on localhost)

On localhost, plain `http://127.0.0.1:8791` is enough: the traffic
never leaves your machine, and the token still gates every command.
HTTPS matters when the relay runs on a different machine than the
browser or the agent, so the token and command payloads are not
readable on the wire.

```bash
cd relay
BRIDGE_TLS=1 python3 server.py        # or: python3 server.py --tls
```

The relay serves `https://127.0.0.1:8791` with a self-signed
certificate for `127.0.0.1`/`localhost`, generated once with openssl
into `~/.agent-inspecto/tls/` (`BRIDGE_TLS_DIR` moves it;
`BRIDGE_TLS_CERT` + `BRIDGE_TLS_KEY` bring your own pair, for example
a real certificate for a hostname). Two one-time steps come with
self-signed:

1. **Browser:** open `https://127.0.0.1:8791` once and accept the
   certificate warning, then set the popup Relay field to the
   `https://` address. Until the browser accepts the certificate,
   the extension cannot reach the relay.
2. **Agent:** point `BRIDGE_URL` at the `https://` address and either
   pin the certificate with `BRIDGE_CA_CERT=~/.agent-inspecto/tls/cert.pem`
   (CLI and MCP server both honour it) or, for a relay you control,
   set `BRIDGE_TLS_INSECURE=1` to skip verification.

If openssl is missing, the relay refuses to start in TLS mode and
prints the exact command to create a certificate yourself - it never
silently falls back to plain HTTP when TLS was requested.

## Examples

```bash
# Full picture of a logged-in tab in one shot
python3 client/bridge.py pack --origin example.com

# Quick recon before deciding where to dig
python3 client/bridge.py scan --origin example.com

# Call the site's own API with the page's session
python3 client/bridge.py replay --origin example.com \
  --url https://example.com/api/me

# Watch what the page actually requests
python3 client/bridge.py netlog --origin example.com --limit 20
```

## Use with any agent

Inspecto is agent-agnostic. The contract for agents lives in
[AGENTS.md](AGENTS.md) (short version + safety rules) and
[AGENT_GUIDE.md](AGENT_GUIDE.md) (full command reference).

### MCP

Any MCP client that launches stdio servers can use the MCP server,
straight from npm:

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
Registry metadata lives in [`server.json`](server.json); agent skill
in [`skills/agent-inspecto/SKILL.md`](skills/agent-inspecto/SKILL.md).

22 tools: `run_page_js`, `tabs`, `tabs_create`, `netlog`,
`netlog_start`, `netlog_stop`, `consolelog`, `cookies`, `cookie_set`,
`cookie_delete`, `storage`, `har`, `snapshot`, `replay_via_fetch`,
`intercept`, `rules`, `pack`, `scan`, `sysinfo`, `egress`, `proxy`,
`sessions`.

### CLI (no MCP needed)

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="YOUR_TOKEN"
python3 client/bridge.py tabs-create --url https://example.com/
python3 client/bridge.py eval --origin example.com \
  --code "return document.querySelector('h1')?.textContent"
```

Exit codes: 0 = ok, 1 = command error, 2 = relay unreachable / 401 /
403 / timeout.

### Plain HTTP

```bash
curl -s -X POST "$BRIDGE_URL/cmd" \
  -H "X-Bridge-Token: $BRIDGE_TOKEN" -H "Content-Type: application/json" \
  -d '{"type": "eval", "originPattern": "example.com",
       "code": "return document.title", "timeout": 60}'
# -> {"id": "..."}  then poll GET $BRIDGE_URL/result/<id>
```

## Security

**A valid token is full control of your browser.** `eval` runs
arbitrary JavaScript in any open tab, with that tab's logged-in
session. A token holder can read cookies and storage and act as you on
sites you are logged into. Treat tokens like passwords to your whole
browsing life.

- Only install Inspecto on your own machine and your own browser.
- One named token per agent; scope it to the origins it needs; revoke
  by removing it from the relay config.
- Never expose the relay to the internet without authentication in
  front of it. Beyond localhost, enable its built-in HTTPS
  (`BRIDGE_TLS=1`, see Quickstart) behind a reverse proxy you control,
  or keep it on a private network (VPN, Tailscale, SSH tunnel).
- Use the popup pause switch whenever agents should not act.
- Review the audit log if you ever wonder what an agent did.

## Browser support

- **Chrome / Edge** - supported, live-proven. Full feature set,
  including debugger-protocol capture and interception.
- **Firefox** - experimental. A Firefox manifest ships in the repo
  (`./package.sh` builds all three zips) and the scripting route works
  in the harness, but it is not yet live-proven in a real Firefox;
  capture/interception features report themselves unavailable in
  `sysinfo` there.

## Tests

```bash
tests/run_all.sh
```

Relay tests, extension harness tests, and a mutation check.
`tests/FINDINGS.md` documents the failure modes these guard against;
`tools/qa_gate.py` is the release gate.

## Roadmap

- `tabs_close` - let agents close the tabs they opened, completing the
  tab lifecycle
- Firefox live verification in a real browser profile
- Multi-instance hardening (two browsers / two roles, one agent)
- Heartbeat self-healing so a sleeping service worker recovers without
  owner intervention

## Layout

```
extension/      MV3 extension (Chrome/Edge + Firefox manifest)
relay/          token-authenticated HTTP relay + live dashboard
client/         bridge.py CLI (+ curl wrapper)
mcp/            stdio MCP server
tests/          relay + extension tests, mutation check
tools/          qa_gate.py release gate
AGENTS.md       instructions for AI agents using Inspecto
AGENT_GUIDE.md  full command contract and trust model
package.sh      builds chrome/edge/firefox extension zips
```

## Changelog and security

Release history lives in [CHANGELOG.md](CHANGELOG.md). Found a
security issue in Inspecto itself? See [SECURITY.md](SECURITY.md) -
please report it privately, not in a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Issues and PRs welcome - the
test suite is fast and dependency-free.

## License

MIT - see [LICENSE](LICENSE).
