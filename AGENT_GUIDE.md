# Agent Guide: Agent Inspecto

Public contract for ANY agent that wants to work inside the owner's
open browser tabs (Chrome or Microsoft Edge): Rem, Codex, browser-use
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

- Base URL: the owner gives you the actual relay URL (production:
  `http://127.0.0.1:8791`).
- Auth on every request: header `X-Bridge-Token: <your token>`
  (a `?token=<your token>` query parameter also works).
- Tokens are named per agent, for example `rem`, `codex`. The relay
  records the name with every command and result. A wrong or missing
  token gets HTTP 401.

## REST endpoints

### POST /cmd - queue a command

```bash
curl -s -X POST "$BRIDGE_URL/cmd" \
  -H "X-Bridge-Token: $BRIDGE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"type": "eval", "originPattern": "phongvu.vn", "code": "return document.title", "timeout": 60}'
# -> {"id": "9f2c..."}
```

Common fields:

- `type` (optional for eval): one of `eval`, `netlog_start`,
  `netlog_stop`, `netlog`, `consolelog`, `intercept`, `cookies`,
  `cookie_set`, `cookie_delete`, `tabs`, `tabs_create`, `snapshot`, `storage`, `har`, `sysinfo`. Omitting `type`
  with a `code` field means `eval` (v1 behaviour).
- Tab targeting (all tab commands): `originPattern`, `tabId`, or
  `urlSubstring`, in that priority order. `originPattern`: a bare host
  (`phongvu.vn`) matches that host and its subdomains; a full origin
  (`https://phongvu.vn`) matches exactly. If several tabs match, the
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
# long-poll form (preferred): GET /result/<id>?wait=25 parks until
# done/cancelled - one round trip, no 1s poll floor. Every result
# carries a latency receipt: "timing": {queueMs, ackMs, execMs,
# totalMs, queuedAt, deliveredAt, ackedAt, doneAt}.
# while running:  {"status": "pending", "agent": "rem"}
# when finished:  {"status": "done", "agent": "rem", "ok": true,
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
`proxy` gains action `lane` (params.lane = exit-vm|direct) which switches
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

## v3.3-v3.6 commands (Tiers 1-6, 2026-12-13)

North-star: the owner touches nothing except captcha. All commands below are
available via CLI subcommand (kebab-case), MCP tool (snake_case), and raw
relay `/cmd`. Target with `tabId` or `urlIncludes`; route with `instance`.

### Tier 1 reliability
- `tabs_close` / `tabs_activate` {tabId|urlIncludes}: only tabs the
  extension created and tagged. Owner tabs are refused by construction.
  `tabs_create` accepts `idleCloseMinutes` (opt-in auto-close).
- `focus` {action: emulate|status|activate|restore}: CDP focus emulation
  on a task tab without stealing owner focus; idle-guarded activation with
  previous-tab restore as fallback.
- Every command carries `deadlineMs`; the extension acks on receipt
  (`POST /ack`), heartbeat reports handler state, `/sessions` flags `hung`,
  `POST /cancel {id}` cancels queued or acked work. A stuck async handler
  self-heals with one rate-limited `chrome.runtime.reload()`.

### Tier 2 interaction parity
- `ax_snapshot` returns interactive elements with refs (e1, e2, ...).
  `click_ref` {ref}, `type_ref` {ref, text, clear, submit},
  `select_ref` {ref, value} act through CDP Input at live coordinates;
  stale refs fail loudly, never guess.
- `wait_for` {kind: selector|text|predicate|navigation|network_idle,
  selector|text|code|urlIncludes|quietMs, timeoutMs}: kind may be omitted
  and is inferred from the params present ({text} -> text, {code} or
  {predicate: "<js expr>"} -> predicate, {networkIdle} -> network_idle,
  {urlIncludes} -> navigation); ambiguous/missing shapes error clearly
  instead of timing out. Text search covers document title + body.
  Returns structured `lastSeen` on timeout; the wake restore never
  freezes the tab (frozen hangs later async page work).
- `dialog` {action: arm|disarm|status, policy: accept|dismiss, promptText},
  `upload` {selector, fileName, base64, mimeType} (DataTransfer method,
  reported honestly), `download` {action: arm|status, downloadPath},
  `screenshot` {fullPage|ref|selector} works on background tabs.

### Tier 3 handoff and capture
- `needs_hand` {reason, successSelector, timeoutMs, bringToFront}: branded
  in-page toast + highlight; the only hand-touch left is captcha.
- `session_check` {domain|url, identityUrl}: cookie presence heuristic +
  status-only identity probe. `ws_send` {url, message, timeoutMs}.
- `ws_page` {action: hook|unhook|list|send|recv|replay|close|frames,
  socketId|urlSubstring, message|messageBase64, waitReplyMs, waitMs,
  sinceIndex, replace:{from,to}, reload}: control the page's OWN
  WebSocket. `hook` wraps window.WebSocket (sockets created after
  the hook become addressable by id); `hook`+`reload:true` installs
  via Page.addScriptToEvaluateOnNewDocument before page scripts, so
  page-load sockets are caught. `send` waits for a reply frame,
  `replay` resends a captured sent frame (optional replace),
  `frames` reads CDP-observed frames. Sockets created before any
  hook are frames-only - CDP has no send-on-existing-socket API,
  and the result says so instead of pretending.
- `batch` {steps:[{type, originPattern|tabId|urlSubstring, code,
  params}], stopOnError}: 1-20 commands in ONE relay round trip,
  sequential in the worker, per-step {ok,result|error,ms}. Steps
  inherit the batch tab targeting. Prefer batch for read bundles
  (tabs+sysinfo+netlog+...) - one latency floor instead of N.
- `capture_extra` {kind: idb|cache|sw}. `macro_record`
  {action: start|stop|status} records selectors only, never input values;
  `macro_replay` {steps, values}.

### Tier 4 VIP PRO
- `vault` {action: status|list|set|delete|allow|set_pin|unlock|lock|export|import|ack_count_drop,
  name, kind: password|card|profile, value, domain, mode:
  auto|approve|never}: agent-enrollable encrypted vault; values never
  appear in results or logs. Card value: {number, exp, cvc, name}.
  Room 2 backup (2026-12-14): `export` {passphrase >=10 chars} returns
  an `inspecto-vault-backup` v1 envelope (PBKDF2-HMAC-SHA256 x210k ->
  AES-256-GCM, AAD-bound; entries+allowlist, never the PIN) to store
  away from the browser; `import` {backup, passphrase, mode:
  merge|replace, confirmCountDrop, allowLoosen} restores it - wrong
  passphrase changes nothing, replace that would drop the entry count
  refuses without confirmCountDrop, and an imported allowlist never
  loosens a local approve/never unless allowLoosen. `status` carries
  peakCount, countDropWarning (live count below remembered peak, or
  corrupted) and backup health (lastBackupAt, changedSinceBackup,
  stale); `ack_count_drop` re-baselines after a deliberate delete.
  Export/set/delete refuse on a corrupted vault (set/delete accept
  force:true); import is the recovery path.
- `vault_fill` {tabId, entries: [names], otpCode, submitSelector}:
  allowlisted-domain only, precise CDP entry, result carries kinds and
  counts only. Filling is automatic; committing a purchase still passes
  platform purchase approval.
- `otp_fill` {tabId|originPattern, params}: verification-code channel
  (2026-12-14). The code resolves INSIDE the extension and never
  transits the relay, chat, audit log, dashboard history or the result
  (result carries codeLength only, never a code hash). Raw code params
  (`code`/`otpCode`/`value`) are refused by relay and extension.
  Sources: `gmail` {gmailQuery | senderIncludes | subjectIncludes,
  accountIndex, waitMs, notBefore, codePattern} opens a background
  Gmail tab in the owner's session, searches, extracts in-page, fills
  the target tab (single field or split digit boxes), closes the Gmail
  tab; `vault` {vaultName} fills a vault entry by name; `fetch`
  {fetchUrl (https, http localhost only), fetchField} lets the
  extension fetch an owner SMS-relay endpoint itself. `ref`
  {credentialRef: "[credential:<uuid>]"} fails closed: platform
  protected references resolve only inside a platform browser task,
  never in Inspecto or the relay - use source gmail instead.
  Guards: `expectHost` site binding, `expiresAt` epoch ms (max 15
  min), one-time `requestId` (replay is 409), `selector` /
  `submitSelector`, `keepGmailTab`. CLI: `bridge.py otp-fill
  --origin-pattern <host> --params '{...}'`.
- `magic_link` {params}: newest matching Gmail sign-in link opened
  inside the extension; token-bearing URL never returned (host +
  redacted path + landing host only). Raw link params refused.
- `otp_sms` {params}: Telnyx-style SMS endpoint polled inside the
  extension until a fresh message (notBefore), code filled in-page,
  result codeLength only. `companion_otp_sms` is the Wand wait-only
  variant (fresh bool + codeLength, never the code).
- `print_pdf` {params}: CDP Page.printToPDF evidence capture.
- `device_emulate` {action: set|clear|status, preset, width, height,
  userAgent, timezone, locale, geolocation}: per-tab CDP emulation.
- `hand_queue` {action: list|focus|clear}: pending needs_hand steps
  across tabs; relay GET/POST /hand-queue mirrors it for dashboard.
- `version_check`: relay GET /version-manifest vs extension version;
  popup/dashboard/Wand show stale-build notice, never silently stale.
- `download` {action: arm|status|wait|hash, guid|filenameIncludes|
  urlIncludes, waitMs}: arm tries CDP setDownloadBehavior and falls back
  to chrome.downloads polling (Edge returns -32601 for Browser.*);
  wait polls the downloads API (guid resolves via filename/url) and
  returns done + sha256 (file read, else in-page fetch for blob: URLs).
  `companion_download` verifies hash inside the Wand fence.
- `companion_profile` {action: launch|list|status|stop, name: a|b}:
  isolated A/B browser profiles with separate user-data dirs; relay
  POST/GET /profiles registry (labels only, no secrets/paths).
- `autobuy` {action: list|add|remove|enable|disable|kill|check, rule,
  ruleId, priceText}: bounded rules the owner approves once (merchantHost,
  maxTotal, quantity, expiry, dailyBudget, itemUrlIncludes,
  priceSelector, checkoutSelector). Inside spec: fill card + checkout,
  receipt logged. Outside spec: stop with reason. Global kill switch in
  the popup and via action kill.
- `bola` {tabIdA, tabIdB, includeWrite, maxRequests, ratePerSecond}:
  replays A's captured requests as B, flags both-2xx diffs as leads.
  Null statuses always carry errorA/errorB explaining why.
- `profile_seed` {cookies}, `session_recover` {tabId},
  `screenshot_marks` {tabId}, `click_mark` {mark|ref}.
- `pack` results carry a sha256-chain `signature` over canonical sections.
- `GET /events` streams relay feed changes (SSE); CLI `watch` prints them.

### Tier 5 companion (machine layer)
Companion instances poll with kind=companion; the relay kind fence keeps
extension and companion commands apart. Types: `companion_exec`,
`companion_job` (setup recipes + steps + artifact bundle + progress at
`GET /progress/<id>`), `companion_file`, `companion_lab`
(docker|hyperv|virtualbox|process, dryRun plans), `companion_sysinfo`.
Exec is allowlist-profile + fence-directory gated, default deny. See
the Inspecto Wand repo (`../inspecto-wand`, github.com/dankezo/inspecto-wand).

### Tier 6 cloud fleet
`/sessions` is the registry (kind, capabilities, hung, age).
`inspecto-wand/tools/fleet.py` (Wand repo) picks an instance by need (realSession, companion, geo,
cost class - clean work avoids the owner's machine) and generates cost-capped,
TTL self-terminating spawn configs for ephemeral cloud instances
(headless Chromium + extension + companion, no vault, no real session).

## v3.7.0 Tier 7 + Inspecto Wand (2026-12-13)

Deep inspection:
- `cdp` {method, params}: raw CDP passthrough on a tab (house build).
- `api_map` {filter}: endpoints inferred from netlog, ids normalized to
  path templates, body shapes are keys+types only (no values), GraphQL
  operations extracted, JSON + markdown summary.
- `framework_probe` {resolveStacks}: React/Vue/Angular/Svelte/Next/Nuxt
  detection, React fiber component names+depth (capped), script
  source-map presence, recent exception stacks resolved to original
  source when maps are fetchable.
- `re_probe` {action: probe|install_wasm_hook, maxScripts=20,
  maxWasm=10, maxAnalyzeBytes=2MB, maxWasmBytes=4MB, maxEndpoints=100,
  maxSourceNames=30, fetchBundles, fetchSourceMaps, guessSourceMaps,
  fetchWasm, includeFiber, installWasmHook}: one RE aggregate.
  Bundles from DOM scripts + modulepreload/preload + script
  performance entries, fetched capped (5-way parallel) and mined in
  the worker: measured bytes, endpoint templates (ids/uuids/tokens
  templated, query keys only), secret-pattern fingerprints (kind +
  fnv1a hash + length; raw secrets NEVER returned, placeholders
  skipped). Source maps discovered via header, trailing
  sourceMappingURL comment, inline data URI, or guessed sibling
  `.map`; summary is sourcesCount + capped source names +
  namesCount + hasSourcesContent/sourcesContentCount -
  sourcesContent itself is never returned. Framework section reuses
  framework_probe detection, summarised to detected + fiber node
  count/max depth + top components. WASM: `.wasm` performance
  entries fetched capped and section-parsed for import/export names
  (no compile), plus the instantiate-hook registry; the hook only
  sees instantiations after installation, so run
  {action: install_wasm_hook} (or installWasmHook: true), reload or
  interact, then probe again. All reported URLs have query values
  stripped (keys kept). CLI: `bridge.py re-probe --tab-id N
  --params '{...}'`.
- `timeline` {action: start|stop|status|query, types, sinceMono,
  untilMono, limit}: unified network/console/navigation/DOM-mutation
  timeline, monotonic timestamps; included in `pack` (signature chain
  covers it; pack-verify handles pre-3.7 packs).
- `security_audit`: CSP parse + weakness flags, security headers,
  cookie flags, mixed content, insecure forms, TLS details captured
  from Network securityDetails, OAuth/SAML redirect chain, scored
  findings. Evidence-based only.

Super-automation:
- Self-healing refs: `ax_snapshot` stores element fingerprints;
  `click_ref`/`type_ref`/`select_ref` re-find moved elements by
  fingerprint score and report `healed` + `healScore`; below the
  confidence threshold they fail loudly, never guess.
- `intent_login` {successSelector|successText|urlIncludes, submitSelector}:
  vault fill + submit + wait-for-success with evidence.
- `intent_fill_form` {values|profileName, submitSelector}: fields mapped
  by name/autocomplete/label; result carries keys only.
- `intent_paginate` {itemSelector, nextSelector, maxPages}: deduped
  item collection until exhausted. `intent_extract_table` {selector}:
  headers + rows + objects JSON.
- `proxy` {action: on|off|status|lane, lane, timeoutMs}: one-toggle
  orchestration, same as the popup switch. `on`/`lane` measure the
  direct IP, enqueue `companion_proxy {action:on}` to Wand
  (instance `companion-main`) through the relay to start the local
  gateway, re-probe it, apply the fail-open PAC, and verify the
  exit IP changed - any failure rolls back to direct with a
  one-line error. Result carries directIp/exitIp/phase/companion.
  `off` clears the PAC first (direct immediately), then asks Wand
  to stop the gateway best-effort (companionOff/companionError).
  Default Wand wait 90s; CLI `proxy --timeout` defaults to 120.
  Direct `companion-proxy` CLI/MCP exists for gateway-only control
  but does not touch the browser PAC - prefer `proxy`.
- `tab_proxy` {action: on|off|status, lane, egressUrl,
  includePatterns, excludePatterns, resourceTypes, methods,
  bypassStatic, egressTimeoutMs, breakerThreshold,
  breakerCooldownMs}: per-tab traffic reroute. MV3 has no per-tab
  proxy API; this is Fetch-domain interception on one tab through
  the relay `/egress-fetch` endpoint (or a Wand tunnel URL),
  fail-open per tab, other tabs untouched. Filters keep static/CDN
  traffic off the egress; a circuit breaker (default 3 consecutive
  egress failures -> 30s cooldown) makes a dead egress fail open
  fast instead of taxing every request with the egress timeout.
  Duplicate response headers (Set-Cookie) survive via headersList.
  Status reports routed/failed/bypassed/breakerTrips. Limits:
  WebSocket traffic is not rerouted (use ws_page), TLS fingerprint
  is the egress point's. Relay refuses private/loopback hosts.
- `watcher` {action: add|list|remove|enable|disable|check|triggers|
  clear_triggers, watcher:{kind: text|price|restock|change, url,
  selector, pattern, threshold, intervalSec, webhookUrl}}: persisted
  watchers checked on the alarm cadence; triggers POST to relay
  `/events`, pollable at `GET /triggers`.
- `needs_hand` gains `notify: true | {webhookUrl}`: relay event +
  optional webhook with single-use expiring approve/deny links
  (`GET /approve/<token>?action=approve|deny`, status at
  `GET /notify/<id>`). Captcha itself is still solved by the owner in page.

Inspecto Wand (companion renamed on display surfaces; wire names
unchanged) + red-team:
- `companion_tools` {action: list|detect|install|run, tool, targets,
  scope, ratePerSec, wordlist, artifactName}: tool manager + profiles
  for nuclei, httpx, subfinder, katana, ffuf, naabu, dalfox. Fixed argv
  templates, rate cap baked into argv, structured finding parsers,
  install via winget/choco/go recipes. Every run requires an explicit
  per-lane `scope` allowlist; out-of-scope targets are refused before
  exec. Audit per run: tool, targets, argv hash, exit, finding count.
  Authorized bounty/Tier A work only; the fence is the safety model.
- `companion_cron` {action: list|add|remove|enable|disable|run_due,
  entry}: scheduled argv/tool jobs run between polls without an agent
  awake; tool entries require scope.
- `redteam_probe` {action: js_mine|jwt|cors|graphql, targets, scope}:
  in-browser probes. JS mining returns endpoints/routes and secret
  pattern fingerprints only (never raw values). JWT analysis reports
  header/claims/expiry/alg flags, no cracking or forging. CORS and
  GraphQL introspection probes require explicit targets inside the
  `scope` fence. Extension probes, Wand executes.
- Galaxy eye: when a companion-kind instance heartbeats fresh on the
  relay (`wandAwake` in heartbeat response and `/sessions`), every
  Inspecto iris (floating eye, popup, dashboard, Wand setup GUI)
  swirls with a green galaxy. Wand offline = plain iris.
  prefers-reduced-motion gets a static galaxy.

Tier 8 steal-list (v3.8.0):
- `companion_oast` {action: register|list|poll|detect, domain, lane,
  probeId, target, scope, interactions, logFile}: OAST registry in
  Wand. Register mints a unique callback subdomain per probe under
  the owner's OAST domain (params.domain or config oastDomain) with dns/
  http/smtp payloads; probe targets follow scope mode. Poll
  parses interactsh-client JSON lines (or a fenced log file) and
  correlates each interaction back to the exact probe. Detect checks
  for interactsh-client via the tool manager. No callback server is
  deployed by Inspecto; domain/server setup is the owner's.
- `authz_watch` {action: arm|disarm|run_once|status, tabIdB, tabId}:
  continuous Autorize-style replay. While armed, captured requests
  from tab A replay as B and anon, deduped by method+path template,
  rate-capped, flagging only real status/body-shape deltas with a
  bypassed/enforced/review verdict. Own test accounts only.
- `injection_scan` {text, hiddenBlocks}: agent self-defense. Scans
  page/tool content for instruction-impersonation patterns and hidden
  text (display:none, offscreen, tiny font, aria-hidden); snapshot
  results carry an untrustedContent provenance wrapper with a
  quarantine list. Evidence is never silently altered; flags ride
  alongside the original.
- `ai_probe` {endpoint, probes, scope}: canary-based tests of target
  AI features - prompt injection, system-prompt leakage,
  excessive-agency boundary, model-output XSS handling. Own accounts,
  rate-capped, scope-fenced, evidence per probe.
- `companion_race` {url, scope, count, method, headers, body,
  stateUrl} + extension `race_burst` {url, count}: parallel burst
  with barrier release, timing stats, before/after state diff.
  Honestly labeled: singlePacket is false; this is a barrier-released
  burst, not HTTP/2 single-packet. Scope fence mandatory, own
  accounts only.
- `companion_parser` {baseUrl, scope} + extension `parser_probe`
  {baseUrl, scope}: parser-differential detection - duplicate JSON
  keys, double Authorization, URL/charset differentials, cache and
  smuggling indicators. Detection only, non-destructive, confidence
  labels, scope-fenced.
- Validator oracle: packs may carry validator {assertions}; client
  `pack-verify` evaluates them and reports PASS/FAIL/INCONCLUSIVE.
  The proven label requires a passing validator; no assertions means
  INCONCLUSIVE and proven stays false.


## v3.8.6 Tier 9 - excavate, triage/coverage, scope import (2026-12-13)

Ideas adapted from the reels review (event-typed excavation, triage
gate, fail-closed scope import); all implementation is original, no
third-party code or payloads. Baseline UI untouched.

- `excavate` {filter?, maxEntries?, maxBodyBytes?, maxEvents?}:
  passive extraction over the captured netlog ring - sends no
  requests. Emits typed, deduplicated events with provenance
  {entry, method, endpoint, status, source} and occurrence counts:
  - `WEB_PARAMETER` {name, location: query|form|json|form-field,
    method, endpoint (path template), sensitive, valueShape
    {type, length}, reflected} - raw values are never emitted;
    `reflected` means the request value (length >= 4) appears in the
    response body. Also returned as the flat `parameters` list.
  - `URL` mined from response bodies: origin + path template +
    query key names only (values dropped).
  - `JWT_SHAPE` {fingerprint (sha256 prefix), alg, claimKeys,
    hasExpiry, flags} - the raw token never leaves the worker.
  - `CSP` {origin, reportOnly, directives, flags} from response
    headers (script-unsafe-inline/eval/wildcard, missing-default-src).
  - `ERROR` {kind: stack-trace|python-traceback|php-error|sql-error|
    framework-error|exception-name|http-5xx, snippet} - snippets are
    redacted (long tokens, JWTs, emails) and capped at 160 chars.
  Caps: maxEntries <= 300, maxBodyBytes <= 65536 (default 32768),
  maxEvents <= 2000 (default 500); `stats` reports scanned/skipped
  entries, truncated bodies, deduped count, per-type counts.
  `api_map` endpoints now carry the same extraction as `parameters`
  [{name, location, sensitive, valueShape, count}] and list them in
  the markdown.
- `triage` {finding?, coverageCells?, timing?, maxAgeDays?}: pure
  computation, no tab needed.
  - Seven questions, machine-checked wherever the finding carries
    the evidence: in-scope (against `finding.scopeConfig` or
    `finding.scope`), reproducible (`request {method,url}`),
    impact-measured (`impact {summary, measured}`), not-duplicate
    (`duplicateCheck {checkedAgainst, duplicateOf}`),
    evidence-fresh (`capturedAt`, default limit 30 days),
    severity-justified (`severity` + `severityRationale` >= 20
    chars), fix-clear (`remediation` >= 20 chars). Uncheckable is
    INCONCLUSIVE, never a silent PASS.
  - Fast-kill classes (never submit alone): missing security
    headers, TLS 1.0/1.1 alone, self-XSS, version disclosure,
    clickjacking, unchained open redirect, non-auth rate-limit
    absence, directory listing. A recorded `chain` to real impact
    lifts the fast-kill.
  - FP traps from `finding.evidence`: marker-discipline (marker
    >= 8 chars and absent from baseline), body-diff (status-only
    differences fail; body hashes must differ), timing-2sigma
    (interleaved trials, >= 10 pairs, mean paired difference must
    clear 2 sigma of the mean), negative-control (control must stay
    negative), layer-ordering (a validation-layer error does not
    prove an authz bypass).
  - Coverage ledger from `coverageCells`
    [{id, role, object, action, status: clean|finding|blocked|
    untested, evidenceRef, testedAt, reason}]: clean cells are
    recorded with their evidence so they are not re-dug; closure
    PASS needs every cell resolved, blocked cells need a reason,
    duplicate ids FAIL, untested or unevidenced-clean cells are
    INCONCLUSIVE with caveats listed.
  - Standalone `timing {a, b, interleaved}` returns the 2-sigma
    verdict helper on its own.
- `scope_import` {data|text, programHandle?, source?,
  sourceTimestamp?, existingConfig?, checkUrls?}: fail-closed scope
  import, pure computation (the agent supplies the dump; the
  extension fetches nothing). Accepted shapes: bounty-targets-data
  dumps (array of programs with targets.in_scope/out_of_scope - a
  multi-program dump requires programHandle and imports nothing
  without one), HackerOne connector payloads (structured_scopes
  data/attributes, eligible_for_submission false becomes an
  exclusion), Intigriti domains [{endpoint, type}], plain
  {in_scope, out_of_scope} objects, string arrays, and text lines
  ("!" or "- " prefix = out of scope, "#" = comment).
  Only unambiguous assets become anchored rules: exact host
  (pattern ^host$), *.wildcard (subdomains only, never the apex;
  base needs 2+ labels so *.example stays manual), URL (exact host
  plus optional pathPrefix), IP, CIDR v4/v6. Everything else -
  prose, app ids, non-web asset_type, regex-looking patterns,
  malformed hosts - lands in `needsManualReview` with a reason and
  never becomes a rule. Re-import replaces generated rules and
  preserves `origin: "manual"` rules from `existingConfig`.
  The output config is `{kind: "inspecto-scope-config", version: 1,
  scopeMode: "warn", rules, exclusions, needsManualReview, counts}`.
  Pass it as `params.scopeConfig` to any scope-checked command
  (extension probes and Wand tools alike): matching warns by
  distance - 0 exact/url/ip/cidr, 1 wildcard subdomain, 2 near
  (parent/sibling/apex of a rule host), 3 unrelated; exclusions
  always warn. Warn-and-log stays the default; blocking happens
  only with explicit `scopeMode: "strict"`. `checkUrls` returns the
  match result per URL without running anything.
- Pack integration: `pack` now always carries `excavate` (from the
  pack netlog) and, when supplied via params, `triage` (params.triage
  is the finding) and `coverage` (params.coverageCells). All three
  sections are inside the sha256 signature chain; `pack-verify`
  verifies old packs (sections absent) and new ones, surfaces
  triageVerdict/coverageVerdict, and a triage or coverage FAIL
  strips the proven label even when validator assertions pass
  (`provenBlockedBy` says why). Validator assertions can address
  the new sections by path, e.g. `triage.verdict` equals `PASS`.

## Scope mode

Scope fence is warn-and-log by default (loosest setting): empty scope allows everything, a provided scope list only adds scopeWarnings for out-of-scope targets, and blocking happens only with explicit scopeMode strict. Rate caps and audit logging stay. An imported scope config (params.scopeConfig, from scope_import) warns by match distance 0-3 with exclusions always warning; same strict-only blocking, on both Inspecto probes and Wand tools.

## Tier 10 (v3.8.6): gates, recon chain, memory, planner
- `integrity_check`: fail-closed malformed/truncated target + host/port budgets; enforced before race/parser/replay/redteam/ai_probe/bola.
- `api_gate`: BBOT-style policy (429 not failure, shared backoff, key rotation, auto-disable, quota soft-fail).
- `exec_monitor`: anti-loop + done/ask barrier. `pattern_pack`
  {class|lane|skill}: 32 vuln classes with signals/tests/FP traps/
  operator notes/lightfuzz groups; generic lanes (ecommerce, saas,
  fintech, api, auth, cms, ai) return an ordered hunt route, and six
  lane skills distilled from real hunt lanes (marketplace_buyer,
  mcp_data_platform, crm_portal, review_widget_app,
  dev_store_platform, seo_analytics_saas) add stage-0 gates, FP
  traps, matrix cells with clean/finding verdicts and evidence bars.
  `toolchain_plan`:
  approval-gated plan. `lab_telemetry`: Windows defensive checklist.
  `capability_registry`: one-executor picker.
- `fp_eval` {tool: scan|security_audit|injection_scan, fixtures,
  includeBuiltins} (Room 6): FP-trap oracle - known clean/vuln
  fixtures run through the shipped detectors, measured
  precision/recall/FP rate per tool, per lane (byLane, lane-tagged
  fixtures) and per finding id, failures
  listed, calibration map out. Feed calibration into
  `security_audit` {calibration} to annotate findings
  trust/verify-first (never dropped). House fixtures are a measured
  floor; add lane fixtures via params.fixtures.
- `lightfuzz` {targets:[{url,method,headers,body,parameters:
  [{name,location:query|json|form,value}]}] | source:"netlog",
  groups, maxRequests<=300, maxParams, ratePerSec<=5, scope,
  scopeMode, includeWrite, includeSensitive} (Room 11): parameter
  probing in the real logged-in session across 9 groups
  (type-confusion, boundary, encoding, reflection-marker,
  error-trigger, id-neighbor, param-pollution, content-type-switch,
  hidden-param), baseline-diff signals as leads, coverageCells +
  triageStubs out. Netlog seeding reuses excavate parameter
  extraction. GET/HEAD by default, DELETE never, sensitive-named
  params skipped by default, scope warn/strict.
- Leap oracles (v3.10.0, all pure - no tab, no requests sent):
  `diff_oracle` {graphs:{anon/A/B:{nodes:[{id,owner,type,
  requiredRole}],edges:[{from,to,kind,method,status}]}}, owners,
  maxCandidates} - ranked BOLA/broken-access candidates with
  evidence; observed cross-owner > asymmetry leads; denied edges
  never candidate. `replay_compile` {receipt:{steps}|steps,
  otherObjectId|swapIds, roles, maxVariants} - baseline + typed
  swap-id/role/reorder/skip variants with oracles; executes
  nothing, sensitive fields redacted. `verifier_kill` {finding,
  controls} - attempts benign explanations (public, owner-is-actor,
  marker-in-baseline, identical-body, negative-control, cache,
  error-page, validation-layer, timing, duplicate); SURVIVES only
  with positive proof + a refuted control, else KILLED (unproven
  kills). `seed_distill` {samples, maxSeeds} - type-aware seeds
  per field (values, enums, typed mutations) from values/objects/
  URLs/netlog entries; sensitive/JWT/raw-email never emitted.
  `invariant_mine` {samples, mutated, ordered} - learns required/
  type/range/enum/constant/pattern/length/sum/ordering/conditional
  invariants from legit records and flags mutated violations.
- Relay: `POST/GET /memory` target-memory SQLite, `GET /capabilities`, `POST /dedup` claim-once.
- Wand `companion_recon`: preset light/standard/deep event-graph chain, event budget, dryRun/showResolved, anti-logout blacklist, dnsx profile.

## v3.8.7 UI upgrade (2026-12-13)
- Dashboard ops strip: live session cards (heartbeat age, hung state),
  capability registry chips with filter (GET /capabilities), target
  memory search with triage verdict bar (GET /memory). Command stream
  gains All/Running/Failed/Wand filter chips and DONE/FAILED/QUEUED
  status chips. Mobile horizontal overflow fixed. Polling pauses
  while the tab is hidden.
- Popup health row (relay / Wand / proxy) and motion polish; sidebar
  health chips, All/Errors log filter, per-entry status chip and
  latency bar, throughput bars, latency sparkline with error dots.
- Inspecto Wand v3.8.4 GUI: Setup step pills + status card, Monitor
  health cards + activity chart + tool status chips, Tools installed
  summary with progress bar and card rows with status pills.

## Rooms cluster A (2026-12-14): receipt, MemoryKernel, dual-graph, compile gate
- Room 1 receipt grounding + POE: `pack` params.finding (or params.triage)
  with evidence.excerpt (12+ chars, optional evidence.url/source anchor).
  The excerpt must occur verbatim (CRLF-normalized only) in a captured
  netlog/snapshot/console body in the same pack; claim sections never
  count as evidence. Pack gains signed `finding` + `receipt` sections
  (verdict + anchor source/index/url/offset/line span). Fail-closed
  proven: a pack carrying a finding is proven only with receipt PASS
  plus validator PASS and no triage/coverage FAIL. `pack-verify`
  recomputes grounding independently and flags receiptMismatch.
  `triage` accepts params.evidenceBodies [{url,body}] for the same gate.
- Room 4 MemoryKernel (relay SQLite, unscoped tokens only): every
  mutation bumps a monotonic revision in-transaction with a transition
  row. `POST /memory` {target,kind,summary,data,expectedRevision?} ->
  {id,revision}; stale expectedRevision -> 409 STALE_REVISION.
  `GET /memory` returns {revision,events}. `POST/GET/DELETE /lease`
  {key,owner,ttlSec}: one executor per key, same-owner renew, expired
  lease stealable, non-owner cannot release. `POST /dedup` is now a
  durable lease (default 24h). Clean-cell ledger: `POST /memory/cells`
  {target,cells:[{id,role,object,action,status,evidenceRef,testedAt,
  reason}]} - clean without evidenceRef/testedAt and blocked without
  reason are rejected; `GET /memory/cells?target=` -> cells + counts.
- Room 8 dual-graph lite: `POST/GET /graph/assets` {nodes:[{id,kind,
  label,target,data}],edges:[{src,dst,rel}]} and
  `POST/GET /graph/exploration` {nodes:[{id,assetId,kind,label,status,
  evidenceRef,excerpt,evidenceBody}],edges}. Edge endpoints and
  assetId must exist. Finding nodes are POE-gated at write time:
  excerpt must occur verbatim in evidenceBody or the batch is rejected
  (only excerpt + evidence hash stored); clean nodes need evidenceRef.
  `GET /graph/coverage?target=` -> per-asset status counts, unexplored
  assets, groundedFindings.
- Room 10 compile gate: extension/MCP/CLI `compile_plan`
  params.plan {goal,scope|scopeConfig,budget{maxSteps,maxHosts,
  maxPorts},approvedTools,approvedArgvPrefixes,decided_by,steps:[{id,
  tool,target|targets,argv,dependsOn,decided_by}]}. Schema-locked keys,
  unscoped targeted plans, unapproved tool/argv prefix, budget breach,
  dependency cycle/unknown dep, and missing decided_by all FAIL.
  Relay `POST /plan/compile` {plan} re-checks server-side, audits every
  decision (`GET /plan/decisions`, decided_by + planHash + issues),
  invalidates stale plans (plan.expectedRevision != memory revision),
  and with plan.leaseKey atomically claim-once leases the unit on PASS
  (FAIL claims nothing; renewal via POST /lease).
- Multi-agent lite (2026-12-14, selective patch 3/3): exactly two
  roles, coordinator + verifier, relay-native (unscoped tokens only;
  role names are decided_by strings, an audit/coordination device
  like plan decided_by, not an authz boundary vs token holders).
  `POST /agents/tasks` {id?,title,decided_by,budget{coordinator,
  verifier}} (defaults 20/5); `POST /agents/tasks/claim` {taskId,
  decided_by,ttlSec?,renew?} is claim-once on the durable lease
  table (live lease rejects even the holder, explicit renew extends
  free, expired lease re-claimable by the coordinator of record;
  fresh claim charges 1 coordinator unit); `POST /agents/tasks/
  release` back to open, no refund; `POST /agents/tasks/spend`
  {taskId,role,decided_by,units,purpose?} charges a per-role budget,
  over-budget rejected whole; `POST /agents/tasks/verify` {taskId,
  decided_by,pack} requires a verifier different from the
  coordinator, a live lease and verifier budget (charges 1), and
  rechecks chain + validator + receipt grounding server-side - only
  that recheck grants the proven label (terminal), never the pack's
  own receipt/proven claims. `GET /agents/tasks[/<id>]`,
  `GET /agents/decisions?taskId=` (decided_by audit incl. rejected
  attempts). CLI: agent-task-create/claim/release/spend/verify,
  agent-tasks, agent-task, agent-decisions. MCP: agent_task_create/
  claim/release/spend/verify, agent_tasks, agent_decisions.
