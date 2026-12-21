# Changelog

All notable changes to Agent Inspecto. Versions before the public
release were developed privately; dates are the original release
dates.

## 3.10.1 - 2026-12-21

- **Vault fill safety**: passwords only ever enter a real
  `input[type=password]`; text/email fields that merely mention
  "password" in autocomplete are rejected, hidden/disabled/readonly
  fields are skipped, and the type is re-checked right before insert
  (`password:type-mismatch` recorded in skipped).
- **OTP fill freshness**: Gmail thread reading uses only the newest
  message body; extraction prefers the latest code, and a code older
  than `notBefore` keeps waiting for a fresh mail instead of filling
  a stale one.
- **Per-tab command queues**: a long command (otp_fill, wait_for) no
  longer blocks eval on other tabs; same-tab FIFO is preserved.
- **Netlog filters**: `host` (exact host or subdomain), `method` and
  `status` filters.
- **Cookie-jar hardening**: session cookies are bearer credentials
  that do not age; `cookies` metadata carries `sessionRisk`, values
  require `reveal` + `confirmSessionExport`. `netlog`/`har`/`storage`
  redact Cookie/Set-Cookie/Authorization headers and token-like
  storage values by default; raw output needs `revealSecrets` +
  `confirmSessionExport`. CLI `--reveal`/`--reveal-secrets` is the
  explicit confirmation; MCP gained `confirmSessionExport`.
- Behavioural tests for all four fixes (181 extension tests pass).
  Store submission pending owner smoke test on a real browser.

## 3.10.0 - 2026-12-15


- **Counter cap + reset**: every counter display (dashboard, popup,
  sidebar, floating eye badge/box) caps at `9999+` past 9999 - display
  only, the stored count keeps counting. Small Reset buttons zero the
  counters: popup/sidebar/floating reset the extension
  `activityStats` through the background worker (recent command list
  kept, persists in storage); the dashboard header reset (two-step
  confirm) calls relay `POST /counters/reset` (full token only),
  clearing the feed history the dashboard counters derive from -
  audit log, target memory, tokens and queue untouched.

- **Ultimate journey pack**: `magic_link` opener (token URL never
  returned), `otp_sms` Telnyx poll in-extension + Wand wait-only
  variant, TOTP vault (RFC 6238, split-box fill), hand-step queue
  (extension storage + relay /hand-queue + dashboard panel),
  version manifest + stale-build notices (popup/dashboard/Wand),
  download wait + sha256 handoff verify, `print_pdf`,
  `device_emulate` presets, isolated A/B profiles via Wand +
  relay /profiles registry. CLI + MCP parity for all nine types.

- **Verification-code channel (`otp_fill`)**: email/SMS codes resolve
  inside the extension (background Gmail tab in the owner's session,
  vault entry by name, or owner fetch endpoint) and fill the target
  tab without the code ever transiting the relay, chat, audit log or
  result. Raw code params refused; one-time requestId, 15-minute
  expiry cap, expectHost site binding; platform credential references
  fail closed with guidance (they resolve only in a platform browser
  task).

The leap release. Honest headline list, each measured in the house lab:

- **Leap oracles**: `diff_oracle` (anon/A/B differential graph ranks BOLA
  candidates with evidence), `replay_compile` (receipt to id-swap,
  role-swap, step-drop, reorder variants), `verifier_kill` (ten innocent
  explanations must die before a finding is reported), `invariant_mine`
  (learns invariants from legitimate flows, flags violations),
  `seed_distill` (typed seeds from the real session).
  Lab: 30 planted cases, naive 9/30, differential 26/30, +verifier
  FP 0/15, +invariant 30/30 FP 0. Lab is self-made; real-target rate
  is not yet proven.
- **Receipt grounding + POE**: a finding is `proven` only when its
  verbatim excerpt matches evidence inside the pack; `pack-verify`
  re-checks independently. Fabricated excerpt strips proven.
- **MemoryKernel**: revision + lease target memory, stale revision 409,
  clean-cell ledger, dedup leases survive restart.
- **Latency floor cut**: median local command 1009ms to 6.1ms
  (long-poll results, parallel read dispatch lanes).
- **Recon breadth**: 15 Wand tool profiles in a recursive event-graph
  with scope_distance, budget, rate caps, auto-disable on error.
- **Knowledge depth**: 32 pattern classes, 13 lane skills from real
  hunts, FP-trap eval (recall 1.0, fpRate 0.20 stated plainly).
- **Coordinator / verifier roles**: lease claim-once, per-role budgets,
  verifier must differ from coordinator and re-checks pack receipts
  before proven, `decided_by` audit on every attempt.
- **Vault**: encrypted passphrase backup/export, corruption reported
  honestly, count-drop warning.
- **Identity**: galaxy iris GIF + slight green veins only while Wand is
  connected; plain green eye otherwise. Wand gem carries its galaxy
  always.
- **Dashboard**: 7 tabs (Overview, Vault, Logs, Tokens, Sessions,
  Target Memory, Process), one-viewport Overview, pentest process
  diagram with real relay numbers only.

Version note: The owner chose 3.10, not 4.0. Inspecto and Wand both ship
3.10.0 on one version line.

## 3.2.12 - 2026-12-12

- Live Console always opens on its token gate: the popup token is
  auto-filled and editable instead of silently signing in, and a
  Change token button in the dashboard header reopens the gate
  prefilled to switch tokens
- Dashboard proxy buttons (Exit Gateway / Direct / Proxy off /
  Check IP) now show queued/failed feedback instead of failing
  silently
- Sidebar is back (side panel + right-click menu + popup button),
  next to the floating eye - living eye, stats, live command stream
- Popup proxy control can turn the proxy ON (green when active);
  the worker probes the gateway first and the proxy stays OFF with
  a plain explanation when the gateway is not answering
- Floating eye is injected into already-open tabs on install,
  worker startup and toggle-on, not only on page load

## 3.2.11 - 2026-12-11

- One canonical agent setup prompt everywhere: Pages "For agents"
  section with one-tap copy, agent skill A-Z procedure, README and
  AGENTS.md carry the identical text the popup copies (placeholder
  relay/token), MCP config and npx verify command included
- AGENTS.md connecting options now lead with npm (npx CLI + MCP),
  clone paths kept as the alternative

## 3.2.10 - 2026-12-11

- Copy agent setup button: one lean prompt with relay + token for
  any agent; agents with browser/computer use do everything A-Z,
  others walk the user through exactly 2 steps
- Live Console opens signed in via #token= fragment handoff
  (never sent to a server, scrubbed from the address bar)

## 3.2.9 - 2026-12-11

- Floating eye replaces the sidebar: living eye on every page,
  click for status box (relay, last command, stats, pause, Live
  Console), drag to move, double-click to shrink, popup toggle
- Sidebar removed entirely (button, panel, sidePanel/contextMenus
  permissions) - one door, no browser sidebar quirks

## 3.2.8 - 2026-12-11

- Relay HTTPS (opt-in): BRIDGE_TLS=1 or --tls, self-signed cert for
  127.0.0.1/localhost, BRIDGE_TLS_CERT/KEY for your own pair; plain
  HTTP stays the localhost default
- Version alignment across extension, relay, CLI, MCP and popup

## 3.2.7 - 2026-12-11

- Green-black dashboard, popup and live sidebar with the living eye
- Two-way token flow: Generate/Copy in the popup, relay mints and prints MCP config
- Fast hover tooltips, token show/hide, clipboard fix

## 3.2.6 - 2026-12-09

Extension-only release; the relay stays at 3.2.5 and the wire
protocol is unchanged.

- Fail-safe egress proxy: off by default, cleared on every service
  worker start, and it turns itself off if its gateway stops
  answering. The proxy can never hold your browser hostage.
- `sysinfo` reports the proxy state.

## 3.2.5 - 2026-12-09

- `tabs_create` across relay, extension, CLI (`tabs-create`) and MCP:
  agents can open a new tab instead of only driving tabs the owner
  already had open.
- URL scheme enforced at both ends: only `http://` / `https://`.
  Origin-scoped tokens are checked against the URL host.

## 3.2.3 - 2026-12-08

- QA-gated hardening: every worker fetch is time-bounded and every
  command runs under an execution budget, so a half-open connection
  or a never-resolving page promise cannot freeze the poll loop.
- Intercept arming no longer races its own placeholder.
- MCP tool set completed (netlog start/stop, intercept, cookie
  set/delete, proxy lanes, sessions).
- `tools/qa_gate.py` release gate: syntax, version alignment,
  command-type parity across relay/extension/CLI/MCP, fetch timeouts.

## 3.2.0 - 2026-12-08

The all-in-one release.

- `pack`: one-shot evidence pack - netlog with bodies, WebSocket
  frames, console, storage, cookie metadata, DOM snapshot, egress.
- `scan`: one-shot recon. `replay`: native in-page fetch replay with
  method/header/body overrides.
- `rules`: persistent intercept rules (modify, block, mock,
  modify-response).
- Multi-instance routing: commands carry an instance label, the
  relay routes them to the matching browser; `sessions` lists live
  instances.
- Live dashboard: running code on the left, command stream on the
  right, egress controls in the header.

## 3.0.0

- Renamed from Agent DevTools Bridge to Agent Inspecto.
- Per-agent named tokens with optional origin scoping, global pause
  switch, JSONL audit log (payload hashes, never payloads).
- Capture: network log with bodies, WebSocket frames, console,
  cookies, storage, HAR export, DOM snapshot.
