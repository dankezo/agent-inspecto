# Agent Inspecto

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-dankezo-agent-inspecto-8c269654/badge.svg)](https://www.tensorblock.co/mcp/servers/github-dankezo-agent-inspecto-8c269654)

Version 3.10.1. See [CHANGELOG.md](CHANGELOG.md).

[![Listed on MCP Collection](https://img.shields.io/badge/Listed%20on-MCP%20Collection-blue)](https://mcpcollection.com/server/agent-inspecto)

A personal bridge that lets agents work inside pages on the owner's own
Chrome or Microsoft Edge, using the owner's live signed-in sessions, for
authorized security testing. 

Install: [Firefox (Mozilla Add-ons)](https://addons.mozilla.org/addon/agent-inspecto/) - Chrome/Edge: load the extension unpacked as described below.

**Any agent can use it**: external app agents, Codex,
browser-use agents, other agent chats, or plain scripts. Agents should
read [AGENT_GUIDE.md](AGENT_GUIDE.md) - it is the public contract (REST
endpoints, MCP tools, tab selection, etiquette).

**Inspecto is the eye; [Inspecto Wand](https://github.com/dankezo/inspecto-wand)
is the hand.** Wand is the native companion in its own repository: it
gives the same agent a machine layer (allowlisted jobs, labs, red-team
tools) over the shared contract in [PROTOCOL.md](PROTOCOL.md).
Identity rule: Inspecto's iris stays plain by default and upgrades to
a green galaxy only while Wand is connected; Wand's green gem carries
its galaxy always.

## What v3.10.1 adds

- Vault fill only enters real password fields, OTP fill always uses
  the newest code, commands queue per tab instead of globally, and
  netlog filters by host/method/status.
- Cookie-jar hardening: session-cookie metadata carries a risk
  summary, values and raw network/storage output require explicit
  session-export confirmation and are redacted by default.

## What v3.10.0 adds

- **Leap oracles**: `diff_oracle`, `replay_compile`, `verifier_kill`,
  `invariant_mine`, `seed_distill` (lab: 30 planted cases, naive 9/30,
  differential 26/30, +verifier FP 0/15, +invariant 30/30 FP 0;
  self-made lab, real-target rate not yet proven).
- **Receipt grounding + POE**: `proven` only when the verbatim excerpt
  matches pack evidence; `pack-verify` re-checks independently.
- **MemoryKernel**, coordinator/verifier roles, encrypted vault
  backup/export, 7-tab dashboard, galaxy iris only while Wand is
  connected.
- **Journey pack**: `otp_fill` verification-code channel (codes fill
  in-extension, never transit relay/chat/logs), `magic_link`,
  `otp_sms`, TOTP vault, hand-step queue, version manifest,
  download wait + sha256 handoff, `print_pdf`, `device_emulate`,
  isolated A/B profiles. CLI + MCP parity.
- **Latency**: median local command 1009ms to 6.1ms in the house lab.

Default relay is local: `http://127.0.0.1:8791` (editable in the
popup). Run your own relay; no hosted endpoint is baked in.

## What v3 adds over v2

- **Rebrand**: Agent Inspecto, new icon set (16/32/48/128 + SVG + favicon).
- **Storage inspection** (`storage`): localStorage, sessionStorage,
  IndexedDB database list and Cache Storage names/counts for the page
  origin, in one command (REST, CLI and MCP).
- **HAR export** (`har`): a HAR 1.2 document built from the capture
  buffer; the CLI can write it straight to a `.har` file.
- **Stack detection** (`sysinfo`): browser family and version, engine
  (Blink/Gecko/WebKit), OS, language, and a capability matrix - so an
  agent knows up front whether CDP capture/intercept exists on this
  browser or only the scripting route.
- **Live dashboard**: the relay serves `/dashboard`, a realtime console
  showing every command as it runs (agent, type, origin, the code
  itself with line numbers, status, duration, result preview), plus
  stats and a one-click stack detection panel. Feed data is in-memory
  only and token-gated; `/feed` is the JSON behind it.
- **Firefox package**: `package.sh` now builds chrome, edge and
  firefox zips. The Firefox build swaps in `manifest.firefox.json`
  (background scripts, gecko id). Eval/storage/tabs/cookies work via
  the scripting route; CDP capture/intercept report unavailable.

## What v2 adds over v1

v1 could only evaluate JavaScript in a tab. v2 keeps that path intact
and adds a proper DevTools surface:

- **Network capture** (Burp-lite history): per-tab ring buffer of the
  last 300 HTTP requests with method, URL, status, request headers,
  POST body, response headers, and the response body for JSON/text
  responses (each body capped at about 50 KB), plus WebSocket frames.
- **One-shot request interception** via the DevTools Fetch domain:
  arm a rule, and the NEXT matching request on the tab can be modified
  (headers and/or body), blocked, or just observed, then the rule
  disarms itself.
- **Console capture**: console calls and uncaught exceptions per tab.
- **Cookies**: list ALL cookies for a domain, including HttpOnly ones
  (metadata only by default; values only on explicit request), plus
  set/delete for session tests.
- **Tab management**: list all tabs; open a NEW tab at a given URL
  (`tabs_create`, v3.2.5); target commands by tab id or URL
  substring, not just by origin.
- **Snapshots**: title, URL, full outerHTML (capped) and a JPEG
  screenshot when the tab is active.
- **Per-token origin scoping** on the relay: a token can be restricted
  to an allowlist of origins; out-of-scope commands get HTTP 403.
- **Microsoft Edge support**: the same extension package loads in Edge
  (see the Edge section below).
- The popup now comes prefilled with the local relay URL
  (`http://127.0.0.1:8791`, still editable).

## How it works

```
Agent (REST client or MCP) --POST /cmd-->  Relay (relay/server.py)
                                                  |  long poll GET /poll
                                                  v
                            Browser extension (background worker)
                                                  |  chrome.debugger
                                                  v
                            Open tab (page context, live session)
                                                  |
                                  result  <--POST /result--  extension
Agent  <--GET /result/<id>--  Relay
```

Pieces:

1. **extension/** - a Manifest V3 extension, loaded unpacked (Chrome
   and Edge use the identical package). Its background service worker
   long-polls the relay and dispatches typed commands:
   - `eval` evaluates code in the tab with `chrome.debugger`
     (`Runtime.evaluate`, `awaitPromise`, `returnByValue`). The
     debugger route runs in the real page context and is not blocked
     by the page Content Security Policy. If debugger attach fails, it
     falls back to `chrome.scripting.executeScript` in the MAIN world
     via `new Function` (a strict page CSP can block the fallback,
     which is why the debugger route is primary). Results are
     JSON-serialized, capped at about 200 KB (larger results come back
     as `{truncated: true, fullLength, preview}`).
   - Capture commands keep a debugger session attached to the tab and
     collect `Network.*`, `Runtime.consoleAPICalled` and
     `Runtime.exceptionThrown` events into per-tab ring buffers held
     in the worker's memory.
   - `intercept` enables the Fetch domain with a one-shot pattern;
     the next matching request is paused, acted on, and released.
   - `cookies`, `cookie_set`, `cookie_delete` use `chrome.cookies`;
     `tabs` uses `chrome.tabs`; `snapshot` uses an eval for the HTML
     plus `chrome.tabs.captureVisibleTab` for the screenshot.

2. **relay/** - a tiny Python 3 HTTP server, standard library only.
   Token-authenticated queue: `POST /cmd`, `GET /poll` (25 s long
   poll), `POST /result`, `GET /result/<id>`. Binds 0.0.0.0, port from
   `BRIDGE_PORT` (default 8791). Supports **named multi-agent tokens**
   with optional origin scoping (see below) and writes a JSONL
   **audit log** of every accepted command:
   `{ts, agent, type, originPattern, codeHash}` - the sha256 of the
   code (eval) or of the canonical params JSON (other types), never
   the payload itself. Log path: `BRIDGE_AUDIT_LOG` or
   `audit.log.jsonl` next to `server.py`.

3. **client/bridge.py** - a CLI for calling the bridge from a shell
   (legacy `--origin/--code` form plus v2 subcommands).

4. **mcp/server.py** - a dependency-free MCP server (stdio, JSON-RPC)
   exposing the bridge as tools over the same relay.

For `eval`, the `code` string is an async function body: `return`
sends a value back and `await` works. `window`, `document`, `fetch`
and the page session (cookies included) are naturally available
because the code runs in the page itself.

## Commands

All commands are POSTed to `/cmd` as JSON with a `type`. Tab-targeted
commands select their tab with `originPattern` (v1 rule), `tabId`, or
`urlSubstring` - in that priority order.

| Type | Params | Result |
| --- | --- | --- |
| `eval` | `code` (top level) | the value the code returned |
| `netlog_start` | - | `{capturing: true}` |
| `netlog_stop` | - | `{capturing: false, captured: {http, ws, console}}` |
| `netlog` | `filter?`, `limit?` | `{autoStarted, counts, entries}` - HTTP entries (`type: "http"`, plus `"ws-handshake"` for WebSocket handshakes) merged with WebSocket frames (`type: "ws"`) in time order. Starts capture automatically if it is off. |
| `consolelog` | `limit?` | `{autoStarted, entries}` - `{level, text, timestamp}` |
| `intercept` | `urlPattern`, `action` (`modify`/`block`/`pass`), `modifyHeaders?`, `modifyBody?` | posted when the next matching request fires: `{status: "intercepted", action, request}`; on timeout `{status: "timeout"}` comes back as an error with a note |
| `cookies` | `domain`, `reveal?` | `{domain, count, cookies}` - name, domain, path, httpOnly, secure, sameSite, expirationDate, hostOnly, session; `value` only when `reveal: true` |
| `cookie_set` | `url`, `name`, `value`, optional `domain`, `path`, `secure`, `httpOnly`, `sameSite`, `expirationDate` | `{set: true, name, domain, path}` |
| `cookie_delete` | `url`, `name` | `{removed, name, url}` |
| `tabs` | - | `{tabs: [{id, url, title, active, windowId}]}` |
| `tabs_create` | `url` (http/https, required), `active?`, `windowId?` | `{id, url, title, active, windowId}` of the NEW tab opened via `chrome.tabs.create`. For scoped tokens the URL host is the scope target. |
| `snapshot` | - | `{title, url, html, htmlTruncated, screenshot, screenshotNote}` - screenshot is a JPEG data URL, only when the tab is the active tab of its window |

## Trust model (plain version)

- **Any holder of a valid token can run code in any open tab** unless
  the token is origin-scoped (below). A token is full authority over
  the owner's open tabs, so tokens are issued per agent and treated
  like passwords.
- The owner keeps two controls: **who gets a token** (and revoking one
  is just removing it from the relay config), and a **global PAUSE
  switch** in the extension popup. While paused, every command returns
  `ok: false` with error `"paused by owner"` and nothing executes. The
  pause state is re-read at execution time, so it bites immediately.
- The popup also shows relay status and the last command/result
  summary.
- Commands never run on `chrome://` / `edge://` pages, extension
  pages, or other non-http(s) tabs. That is a hard technical limit of
  the browser, not a setting.
- The browser shows a "started debugging this browser" banner while a
  debugger session is attached. With capture running, the session (and
  the banner) stays attached until `netlog_stop` or the tab closes.
- Only expose the relay on a trusted network (private VPN or LAN), and
  remember the audit log shows which agent ran what, where, and when.

## Tokens: one per agent, optionally origin-scoped

```bash
# Single token (named "default"):
export BRIDGE_TOKEN="paste-a-long-random-token-here"

# Named tokens for several agents (v1 form, unscoped):
export BRIDGE_TOKENS="rem:TOKEN_FOR_REM,codex:TOKEN_FOR_CODEX"

# Scoped tokens: append @origin1,origin2 to restrict an agent.
# The scoped agent may only target those hosts (or their subdomains):
export BRIDGE_TOKENS="rem:TOKEN_FOR_REM,scout:TOKEN_FOR_SCOUT@example.com,api.test.dev"
```

Rules:

- An allowlist entry may be a bare host (`example.com`) or a full
  origin (`https://example.com`); matching is by host: the target host
  must equal an entry host or be a subdomain of it.
- The check applies to the command's `originPattern`; for `cookies`
  it applies to the cookie `domain`, and for `cookie_set` /
  `cookie_delete` to the host of the cookie `url`.
- A scoped command outside the allowlist is rejected by the relay
  with **HTTP 403** and never reaches the browser (and is not
  audit-logged, since it was never accepted).
- A scoped token sending a tab command with only `tabId` or
  `urlSubstring` (nothing the relay can check) is also rejected with
  403 - scoped agents must name their origin. The `tabs` command has
  no target and is allowed for any valid token.
- Tokens must not contain `@` or `,` characters (hex tokens are fine).
- The extension itself also uses one of the tokens (put any valid one
  in its popup); the per-command agent name comes from the token that
  posted the command. Polling and result posts are not scope-checked.

## Setup

### 1. Start the relay

```bash
export BRIDGE_TOKENS="rem:TOKEN_FOR_REM,codex:TOKEN_FOR_CODEX"
cd relay
./start.sh            # foreground, port 8791
```

Or as a service: edit `relay/agent-bridge-relay.service` (user, paths,
tokens), copy it to `/etc/systemd/system/`, then
`sudo systemctl enable --now agent-bridge-relay`.

Note the relay base URL the extension and the agents will use. The
default deployment is `http://127.0.0.1:8791`,
which is also the extension's built-in default (prefilled in the
popup, and used by the worker when nothing else is saved).

### 2. Load the extension

**Chrome:**

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder
   (or unzip `agent-inspecto-extension.zip` from `package.sh`
   somewhere first and select that folder).
4. Click the extension icon to open the popup.
5. The **Relay URL** field is prefilled with the production relay;
   fill in **Token** (any one valid relay token) and click **Save**.
   The status line should turn to "connected to relay" within a few
   seconds.
6. Leave the **PAUSE** switch off (running). Flip it on any time to
   stop all agents instantly.

**Microsoft Edge:** the same package works unchanged - Edge is
Chromium-based and supports the MV3 `chrome.*` APIs this extension
uses (`debugger`, `scripting`, `cookies`, `tabs`, `storage`,
`alarms`). No code changes and no separate build are needed;
`package.sh` emits the identical zip as
`agent-inspecto-edge.zip` purely for convenience.

1. Open `edge://extensions`.
2. Turn on **Developer mode** (bottom left).
3. Click **Load unpacked** and select the unzipped folder from
   `agent-inspecto-edge.zip` (or the `extension/` folder).
   ("Allow extensions from other stores" is NOT needed - that setting
   is only for installing from the Chrome Web Store; unpacked
   extensions load directly.)
4. Continue with the popup steps 4-6 above, exactly as in Chrome.

### 3. Use the REST client

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="TOKEN_FOR_REM"

# v1 form, unchanged:
python3 client/bridge.py --origin phongvu.vn --code "return document.title"
python3 client/bridge.py --origin phongvu.vn \
  --code "return await fetch('/api/profile').then(r => r.text())"

# v2 subcommands:
python3 client/bridge.py tabs
python3 client/bridge.py netlog --origin phongvu.vn --filter /api/ --limit 50
python3 client/bridge.py consolelog --origin phongvu.vn
python3 client/bridge.py snapshot --origin phongvu.vn
python3 client/bridge.py cookies --domain phongvu.vn            # metadata only
python3 client/bridge.py cookies --domain phongvu.vn --reveal   # include values
python3 client/bridge.py cookie-set --url https://phongvu.vn/ --name test --value 1
python3 client/bridge.py cookie-delete --url https://phongvu.vn/ --name test
python3 client/bridge.py intercept --origin phongvu.vn --url-pattern /api/ \
  --action modify --modify-headers '{"X-Debug": "1"}'
python3 client/bridge.py replay --origin phongvu.vn \
  --url https://phongvu.vn/api/profile --method GET
```

Exit codes: 0 = command ok, 1 = the command ran but returned an error
(for example no matching tab, or the bridge is paused), 2 = relay
unreachable, refused (401/403), or timeout.

### 4. Use it from an MCP client (for example Codex)

The MCP server exposes these tools over the same relay: `run_page_js`,
`replay_via_fetch`, `netlog`, `consolelog`, `cookies`, `tabs`,
`tabs_create`, `snapshot`. Sample config:

```json
{
  "mcpServers": {
    "agent-inspecto": {
      "command": "python3",
      "args": ["/home/hatch/workspace/agent-inspecto/mcp/server.py"],
      "env": {
        "BRIDGE_URL": "http://127.0.0.1:8791",
        "BRIDGE_TOKEN": "TOKEN_FOR_CODEX"
      }
    }
  }
}
```

Give each MCP client its own named token in `BRIDGE_TOKENS` so the
audit log can tell agents apart, and scope tokens for agents that only
need one site.

## Smoke test

1. Start the relay, load the extension, set relay URL and token in the
   popup (status: "connected to relay", pause switch off).
2. Open any normal tab, for example `https://example.com`, and click
   around so it makes some requests.
3. Run:

```bash
python3 client/bridge.py --origin example.com --code "return document.title"
python3 client/bridge.py netlog --origin example.com --limit 5
python3 client/bridge.py tabs
```

Expected: the eval ends with `"ok": true`, `"result": "Example
Domain"`, and a `"tab"` field naming the tab used; netlog returns the
tab's recent requests; tabs lists the open tabs. Then flip the popup
PAUSE switch on and run the eval again: it should fail with
`"paused by owner"`. Flip it back off. That confirms the happy path,
the capture path, and the owner's kill switch.

## Files

```
extension/manifest.json   MV3 manifest (scripting, debugger, storage, tabs, alarms, cookies)
extension/background.js   poll loop, command dispatch, capture buffers, interception
extension/popup.html      popup UI (config, relay status, PAUSE switch, last command)
extension/popup.js        popup logic (production relay URL prefilled)
relay/server.py           the relay (stdlib only, named + scoped tokens, audit log)
relay/start.sh            foreground start script
relay/agent-bridge-relay.service   systemd unit template
client/bridge.py          REST CLI (legacy form + v2 subcommands)
mcp/server.py             MCP server (stdio, stdlib only)
AGENT_GUIDE.md            public contract for any agent
package.sh                builds agent-inspecto-extension.zip (Chrome)
                          and agent-inspecto-edge.zip (Edge, identical code)
```

## Limits to know (honest list)

- **Interception is one-shot and one-at-a-time per tab.** An armed
  rule waits for the next matching request, acts once, and disarms.
  While armed, matching requests pause until acted on; if the
  extension worker dies while a request is paused, the request waits
  for the browser's own timeout. Arming is non-blocking: other
  commands keep flowing while a rule is armed. The Fetch domain was
  verified against a stubbed protocol harness, not yet against a live
  browser (see the verification notes in the v2 delivery report).
- **Capture buffers live in worker memory.** If Chrome/Edge restarts
  the service worker, the buffers are gone and capture must be
  restarted (`netlog` restarts it automatically and says so via
  `autoStarted`). Ring sizes: 300 HTTP entries, 100 WebSocket frames,
  200 console entries per tab.
- **Response bodies** are captured only for JSON/text-like responses
  and capped at about 50 KB each. Binary bodies are skipped. A body
  can also be missing if the browser evicted it before the worker
  asked for it.
- **Screenshots** only work when the target tab is the active tab of
  its window (`captureVisibleTab` cannot see background tabs), and a
  snapshot's total result budget is about 500 KB: an oversized
  screenshot is dropped (with a note) before the HTML is trimmed.
- **One command at a time per browser** for everything except arming
  an intercept: the worker handles commands in arrival order, across
  all agents.
- The debugger route cannot attach if DevTools is already open and
  attached to that same tab; close DevTools on the target tab or let
  the scripting fallback try (eval only - capture and interception
  need the debugger session).
- `cookie_set` cannot set every cookie Chrome itself would reject
  (for example a `Secure` cookie from an insecure URL); a rejection
  comes back as an error.
- Service workers sleep when idle; an alarm every 30 seconds restarts
  the poll loop if the browser killed it, and each long poll also
  keeps it awake.
- Results are capped at about 200 KB by design (snapshots: about
  500 KB). Fetch big payloads in slices from the page code if you
  need more.

## Troubleshooting (ghi chú vận hành 09/12/2026)
- If the relay stops answering, restart it and retry.
- File `.secrets/client-env.txt` viết dạng `KEY = value` (có khoảng trắng quanh dấu =). Script nào tự parse file này phải strip() cả key lẫn value; nạp bằng shell (set -a; . file) thì bình thường.
- Lệnh `cookies --domain` khớp theo chuỗi domain: cookie đặt trên `.ticketbox.vn` chỉ hiện khi query đúng `.ticketbox.vn`, query `ticketbox.vn` trả 0.


Scope mode: Scope fence is warn-and-log by default (loosest setting): empty scope allows everything, a provided scope list only adds scopeWarnings for out-of-scope targets, and blocking happens only with explicit scopeMode strict. Rate caps and audit logging stay.
