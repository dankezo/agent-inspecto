# Agent Guide: Agent Inspecto

Public contract for ANY agent that wants to work inside the owner's
open browser tabs (Chrome or Microsoft Edge): Codex, Claude Code, browser-use
agents, other Muse chats, or a plain script. Two ways in: the REST
API below, or the MCP tools (same capabilities, easier for MCP
clients). This is v3.0.0 of Agent Inspecto (formerly Agent DevTools Bridge); the v1 `eval`-only contract
still works exactly as before. New in v3: `storage`, `har` and `sysinfo` commands, a live dashboard at the relay's `/dashboard` path, and a Firefox package.

## Trust model (read this first)

- A token is authority over the owner's open tabs. Unless your token
  is **origin-scoped** (see below), there is **no per-site gate**: any
  holder of a valid token can run code in ANY open http/https tab,
  with the tab's live signed-in session, read its network traffic and
  cookies, and intercept requests. Do not share your token.
- The owner controls two things: who gets a token, and a global
  **PAUSE switch** in the extension popup. When paused, every command
  comes back with `ok: false` and error `"paused by owner"`. If you
  see that, stop and tell the human; do not retry around it.
- Commands never run on `chrome://` / `edge://` pages, extension
  pages, or other non-http(s) tabs. That is a hard technical limit,
  not a policy.
- Every accepted command is audit-logged on the relay as
  `{ts, agent, type, originPattern, codeHash}` where `agent` is the
  name bound to your token and `codeHash` is the sha256 of your code
  (for `eval`) or of your params (other types). The payload itself is
  not stored. Behave as if the owner will review the log, because
  they can.

## Scoped tokens

Your token may be restricted to an origin allowlist
(`name:token@origin1,origin2` on the relay). If it is:

- Tab commands must carry an `originPattern` inside your allowlist
  (host match: the target host must equal an allowlist host or be a
  subdomain of it). Out-of-scope commands are rejected by the relay
  with **HTTP 403** and never reach the browser.
- `cookies` is checked against its `domain`; `cookie_set` and
  `cookie_delete` against the host of their `url`.
- Commands targeted only by `tabId` or `urlSubstring` cannot be
  checked, so a scoped token gets 403 for them. Use `originPattern`.
- `tabs` has no target and works for every valid token.
- `tabs_create` is checked against the host of its `url`, exactly
  like a cookie URL.

## Base URL and auth

- Base URL: the owner gives you the actual relay URL (default local:
  `http://127.0.0.1:8791`).
- Auth on every request: header `X-Bridge-Token: <your token>`
  (a `?token=<your token>` query parameter also works).
- Tokens are named per agent, for example `agent-a`, `agent-b`. The relay
  records the name with every command and result. A wrong or missing
  token gets HTTP 401.

## REST endpoints

### POST /cmd - queue a command

```bash
curl -s -X POST "$BRIDGE_URL/cmd" \
  -H "X-Bridge-Token: $BRIDGE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type": "eval", "originPattern": "example.com", "code": "return document.title", "timeout": 60}'
# -> {"id": "9f2c..."}
```

Common fields:

- `type` (optional for eval): one of `eval`, `netlog_start`,
  `netlog_stop`, `netlog`, `consolelog`, `intercept`, `cookies`,
  `cookie_set`, `cookie_delete`, `tabs`, `tabs_create`, `snapshot`, `storage`, `har`, `sysinfo`. Omitting `type`
  with a `code` field means `eval` (v1 behaviour).
- Tab targeting (all tab commands): `originPattern`, `tabId`, or
  `urlSubstring`, in that priority order. `originPattern`: a bare host
  (`example.com`) matches that host and its subdomains; a full origin
  (`https://example.com`) matches exactly. If several tabs match, the
  **most recently active** one is used, and the result tells you
  which tab it was.
- `params` (object): type-specific fields (below). The same fields
  are also accepted flat at the top level.
- `timeout` (optional, seconds): how long the caller is willing to
  wait; for `intercept` it is the arm window.

### Command types

**eval** - `code` (top level): an async JavaScript function body that
runs in the page itself. `return` sends a JSON-serializable value
back; `await` works; `window`, `document`, `fetch` and the page's
cookies/session are the real ones.

**netlog_start / netlog_stop** - start or stop network + console
capture on the target tab. Capture uses a DevTools debugger session
that stays attached to the tab. `netlog_stop` returns the captured
counts. Buffers are per tab, held in memory: 300 HTTP entries, 100
WebSocket frames, 200 console entries; they are lost if the browser
restarts the extension worker.

**netlog** - `{filter?, limit?}`: returns
`{autoStarted, counts: {http, ws}, entries}`. HTTP entries look like
`{type: "http", method, url, status, requestHeaders, postData?,
responseHeaders, mimeType, responseBody?}` - `postData` and
`responseBody` (JSON/text only) are capped at about 50 KB each.
WebSocket frames come back in the same list as
`{type: "ws", direction, url, opcode, payload}` with the payload
preview capped at 500 chars. Entries are merged in time order,
newest last; `limit` keeps the newest N. If capture is off, netlog
starts it and reports `autoStarted: true` (the buffer will be empty
or only hold traffic from that moment).

**consolelog** - `{limit?}`: returns `{autoStarted, entries}` of
`{level, text, timestamp}` from console calls and uncaught
exceptions on the target tab. Starts capture if needed, like netlog.

**intercept** - `{urlPattern, action, modifyHeaders?, modifyBody?}`:
arms a ONE-SHOT rule on the target tab. The next request whose URL
matches `urlPattern` (a Fetch-domain glob; a plain substring without
`*` is wrapped in `*...*`) is paused and:
- `action: "block"` - failed immediately (`BlockedByClient`);
- `action: "modify"` - released with headers merged per
  `modifyHeaders` (a header set to `null` is removed; matching is
  case-insensitive) and/or the body replaced by `modifyBody`;
- `action: "pass"` - released untouched (pure observation).

The command's result is posted when the request fires:
`{status: "intercepted", action, request: {url, method, headers,
postDataPreview, resourceType}}`. If nothing matches within the
command `timeout`, the result is an error carrying
`{status: "timeout", note}` and the rule disarms. Only one rule can
be armed per tab at a time. Use this sparingly: while a rule is
armed, matching requests genuinely pause, and a paused request whose
worker dies waits for the browser timeout.

**cookies** - `{domain, reveal?}`: lists ALL cookies for the domain
via `chrome.cookies`, including HttpOnly ones. Default result is
metadata only: `{name, domain, path, httpOnly, secure, sameSite,
expirationDate, hostOnly, session}`. Cookie **values are included
only when you pass `reveal: true`** - do that only when the task
genuinely needs a value.

**cookie_set** - `{url, name, value, domain?, path?, secure?,
httpOnly?, sameSite?, expirationDate?}`: sets one cookie. Returns
`{set: true, name, domain, path}`; a cookie the browser rejects
comes back as an error.

**cookie_delete** - `{url, name}`: removes one cookie. Returns
`{removed, name, url}`.

**tabs** - no target. Returns `{tabs: [{id, url, title, active,
windowId}]}` for every open tab.

**tabs_create** - `{url, active?, windowId?}`: opens a NEW tab at
`url` (http/https only; anything else is rejected by both the relay
and the extension) and returns the created tab `{id, url, title,
active, windowId}`. `active` defaults to true; pass `active: false`
to open in the background. No tab target - the URL IS the target:
for origin-scoped tokens its host must be inside the allowlist.
Use this when a command fails with "no open tab matches ..." -
open the tab first, then target it by the returned id.

**snapshot** - returns `{title, url, html, htmlTruncated,
screenshot, screenshotNote}`: the page's `outerHTML` capped at about
150 KB, and a JPEG screenshot as a data URL **only when the target
tab is the active tab of its window** (otherwise `screenshot` is
null and `screenshotNote` says why). The snapshot result budget is
about 500 KB; an oversized screenshot is dropped before the HTML is
trimmed.

### GET /result/<id> - fetch the result

```bash
curl -s "$BRIDGE_URL/result/9f2c..." -H "X-Bridge-Token: $BRIDGE_TOKEN"
# while running:  {"status": "pending", "agent": "agent-a"}
# when finished:  {"status": "done", "agent": "agent-a", "ok": true,
#                  "result": "Example Domain", "error": null,
#                  "tab": {"url": "https://example.com/", "title": "Example Domain"}}
```

Poll this once a second until `status` is `done`. `tab` names the
exact tab the command ran on (null for `tabs` and cookie commands).
Common errors (`ok: false`):

- `"paused by owner"` - the owner paused the bridge. Stop, tell the human.
- `"no open tab matches originPattern: X"` - open the site yourself
  with `tabs_create`, or check the pattern.
- Page errors: if your eval code throws, `error` carries the page
  exception text. A debugger-attach failure also explains itself.

### GET /poll and POST /result - extension-facing

These two exist for the browser extension (long poll for commands,
post results back). Agents normally never call them; they are listed
so the full surface is documented. Same auth, no scope checks.

## Result size cap

General results are capped at about 200 KB (snapshots at about
500 KB). A larger return value comes back as:

```json
{"truncated": true, "fullLength": 1234567, "preview": "<first ~200 KB of the JSON>"}
```

If you need more, slice the data inside your page code (for example
return one page of a list at a time).

## MCP tools

`mcp/server.py` is a dependency-free MCP server (stdio, JSON-RPC)
exposing the bridge over the same relay:

- **run_page_js** `{origin, code, timeout_seconds, tabId?,
  urlSubstring?}` - same semantics as the `eval` command.
- **replay_via_fetch** `{origin, url, method?, headers?, body?}` -
  re-issues a request with `fetch` in the page (live session,
  credentials included) and returns `{status, url, headers, body}`
  with the body preview capped at 20000 chars.
- **netlog** `{origin, filter?, limit?}` - the `netlog` command.
- **consolelog** `{origin, limit?}` - the `consolelog` command.
- **cookies** `{domain, reveal?}` - the `cookies` command.
- **tabs** `{}` - the `tabs` command.
- **tabs_create** `{url, active?}` - the `tabs_create` command.
- **snapshot** `{origin}` - the `snapshot` command.

Each returns the same JSON shape as GET /result/<id> (including
`tab`), with `isError` set when the command failed, timed out, was
refused (401/403), or the bridge is paused. Point any MCP client at
it with env `BRIDGE_URL` and `BRIDGE_TOKEN`. A config snippet lives
in the project README.

## Etiquette

- Only run code on tabs and sites the current task actually needs.
  Having a token is not a reason to look around.
- Do not exfiltrate page data beyond what the task requires. Return
  the minimum slice that answers the question. Prefer metadata-only
  cookie reads; use `reveal: true` only when a value is truly needed.
- Prefer read-only probes. If a test must write (change a field,
  submit a form, set a cookie, intercept a request), use test data
  and restore what you changed. Interception pauses a real request:
  arm it only when you know the request is coming.
- Never try to defeat the pause switch, swap tokens with another
  agent, exceed your token's origin scope, or run on chrome:// /
  edge:// or extension pages.
- One command at a time per browser: the extension works through the
  queue in order. Keep commands small and give them a sane timeout.

## v3.2.0 (All-in-One, 2026-12-08)

New command types: `scan` (one-shot recon), `pack` (evidence pack: netlog
with text bodies + WS frames, console, storage, cookies metadata, snapshot,
egress, rules - one JSON), `replay` (native in-page fetch replay with
method/header/body overrides), `rules` (persistent intercept rules:
list/add/remove/set_enabled/clear; actions modify, block, mock,
modify-response; stage request|response; pattern = substring or *glob*).
`proxy` gains action `lane` (params.lane = gateway|direct) which switches
the gateway selector through the local Clash API while the PAC stays on.
Every command accepts a top-level `instance` field: the relay routes it to
the extension instance with that label (popup field, default "main");
GET /sessions lists live instances. Results carry meta {instance, lane,
proxyMode, version} and the dashboard feed shows them. Popup gains the
instance label field and an auto-capture toggle (capture starts on every
navigation). Dashboard is a no-scroll live stage: running code on the left,
command stream flowing on the right, lane buttons in the header.

## v3.2.3 - QA-gated hardening (2026-12-08)

- All worker fetches are time-bounded (poll 40s, result 15s, clash 1.5s,
  egress probes 6s) and every command runs under an execution budget, so a
  half-open connection or a never-resolving page promise can no longer
  freeze the poll loop.
- Intercept arming no longer races its own placeholder; a failed rules
  load continues the paused request instead of wedging it.
- CLI: `--instance` targeting works (it was read but never declared).
- MCP: 21 tools - netlog_start, netlog_stop, intercept, cookie_set and
  cookie_delete added; proxy schema exposes action=lane; sessions no
  longer reports as an error.
- Relay: flat top-level params now include lane/method/headers/body/rule/
  id/enabled; result previews for the dashboard raised to 12000 chars.
- RELEASE RULE: run `python3 tools/qa_gate.py` before shipping any new
  version. It checks syntax, undefined calls, version alignment across
  manifest/relay/CLI/MCP/popup, gateway-config contract strings,
  command-type parity across relay/extension/CLI/MCP, CLI argparse
  coverage, and fetch timeouts. FAIL blocks the release.

## v3.2.5 - tabs_create (2026-12-09)

- New command type `tabs_create` across relay, extension, CLI
  (`tabs-create`) and MCP (`tabs_create`): opens a NEW tab at an
  http(s) URL via `chrome.tabs.create` and returns the created tab.
  Root cause it fixes: agents could only drive tabs the owner already
  had open (`window.open` from eval is popup-blocked), so hunts
  stalled on any site with no tab open.
- URL scheme is enforced at BOTH ends (relay 400, extension error):
  only `http://` / `https://` - a relay command can never open
  `chrome://` or `javascript:` pages. For origin-scoped tokens the
  URL host is the scope target (403 outside the allowlist).
- Test floor: relay 24 tests, extension 29 tests, mutation spot-check
  14/14 killed (new mutants M-R7, M-E7 cover the new validation and
  the create call). NOTE: the relay change must be deployed to the
  production relay host before v3.2.4 extensions' peers can use it -
  an old relay rejects `tabs_create` as an unknown type.

## v3.2.6 - fail-safe proxy (2026-12-09)

Extension-only release (the production relay stays at v3.2.5; the
wire protocol is unchanged and `tools/qa_gate.py` now pins the relay
version at its deployed value instead of demanding equality - type
parity remains the compatibility gate).

Incident behind it: the gateway process was stopped while the
extension's PAC pointed every page at 127.0.0.1:18080, Edge showed
ERR_PROXY_CONNECTION_FAILED for everything, and turning the proxy off
in browser settings did not stick because the extension's stored
settings kept being the effective ones. The owner had to disable the
extension to use his machine. The proxy is now fail-safe by design:

- **Off by default, always.** Every service-worker start clears any
  proxy settings a previous lifetime left behind and never re-applies
  a stored config. Lane state lives in worker memory only; a lane
  exists solely after an explicit `proxy` command in the current
  worker lifetime.
- **Fail-open PAC.** `FindProxyForURL` returns DIRECT for external
  hosts once the health deadline baked into the PAC text passes
  (last successful gateway probe + 60s). Even a dead worker cannot
  strand the browser on a dead gateway for more than a minute.
- **Watchdog.** A `proxy-watchdog` alarm (30s) probes the gateway
  (Clash API) while a lane is active: success refreshes the PAC
  deadline; 2 consecutive failures clear the proxy settings and
  record `lastProxyFailsafe` {at, reason, version}, visible in the
  popup, in `proxy`/`egress` results and in `sysinfo.proxy`.
- **Activation is probe-gated.** `proxy on` / `proxy lane` refuse to
  apply any PAC when the gateway does not answer a health probe
  (`gateway health probe failed - proxy NOT enabled (fail-safe)`).
  `lane` now switches the Clash selector BEFORE applying the PAC.
- **Popup kill switch.** The popup shows the proxy state (off / lane
  / gateway health / last failsafe) and a red **Turn proxy OFF**
  button that clears the browser settings immediately and stamps a
  storage kill key so the worker stands down too.
- Trade-off, stated plainly: this gives up the old kill-switch
  property (traffic leaking direct when the gateway dies) in favour
  of never breaking the owner's browsing. Availability of the
  browser wins; the lane is a tool, not a cage.

Test floor: relay 24 tests (unchanged), extension 36 tests (+7
fail-safe tests: startup clear, PAC fail-open, dead-gateway refusal,
healthy lane activation, watchdog deadline refresh, watchdog
failsafe trip, off path), mutation spot-check 18/18 killed (new
mutants M-E8..M-E11 cover the four safety branches).
