# Inspecto Protocol - shared contract

This file is the contract between **Agent Inspecto** (browser extension,
relay, client, MCP server) and **Inspecto Wand** (native companion).
An identical twin lives in the other repository. Any change to this
contract must land in both repositories in the same pass, with the
version pairing rule below respected. If the two copies differ, the
contract is broken until they match again.

## Transport

- One relay rendezvous. Instances connect outbound only; no inbound
  ports on the owner's machine, ever.
- Base URL is configured per instance (Wand config key `relay`).
- All bodies are JSON. Command payloads are never written to audit
  logs; audit entries carry hashes only.

## Headers (every request)

| Header | Meaning |
|---|---|
| `X-Bridge-Token` | Per-agent relay token. Never in config files, argv, or logs. Wand reads it from env `INSPECTO_TOKEN`. |
| `X-Inspecto-Instance` | Instance label, e.g. `main`, `companion-main`. Routing key. |
| `X-Inspecto-Kind` | `extension` or `companion`. Drives the kind fence. |
| `X-Inspecto-Version` | Sender version, e.g. `3.10.0`. |

## Endpoints

| Endpoint | Who | Purpose |
|---|---|---|
| `POST /cmd` | agent | Typed command `{type, instance, params, timeout}` returns `{id}`. |
| `GET /poll` | instance | Long poll (25s) for the next command addressed to this instance. |
| `POST /ack` | instance | `{id}` receipt ack; response may carry `cancelled`. |
| `POST /result` | instance | `{id, ok, result\|error}` stores the outcome. |
| `GET /result/<id>` | agent | `{status: pending\|acked\|done\|cancelled, hung, ...}`. |
| `POST /cancel` | agent | `{id}` cancels a queued or acked command. |
| `POST /heartbeat` | instance | `{instance, kind, handler, capabilities}` honest liveness state. |
| `GET /sessions` | agent | Instance registry: kind, age, hung flag, capabilities. |
| `POST /progress` | instance | `{id, step, status, line}` streaming job progress. |
| `GET /progress/<id>` | agent | Progress lines for a running job. |
| `GET /events`, `POST /events` | both | Watcher triggers and notifications (SSE/poll). |

## Kind fence (fail closed, both ways)

- Companion command types are delivered only to instances polling with
  `X-Inspecto-Kind: companion`. Extension types are never delivered to
  a companion, and companion types are never delivered to an extension.
- Companion types: `companion_exec`, `companion_job`, `companion_file`,
  `companion_lab`, `companion_sysinfo`, `companion_tools`,
  `companion_cron`, `companion_oast`, `companion_race`,
  `companion_parser`, `companion_recon`, `companion_profile`,
  `companion_download`, `companion_otp_sms`, `companion_proxy`.
- Extension types are enumerated in the relay (`KNOWN_TYPES` in
  `relay/server.py` in the Inspecto repository).

## Heartbeat

- Every ~15 seconds. Extension heartbeat carries handler state (queue
  depth, oldest command age, last completed, uptime, reload counter).
- Wand heartbeat carries kind `companion`, capabilities (host, OS,
  tools detected, lab providers), and owner idle seconds on Windows so
  schedulers can defer heavy jobs while the owner is active.
- Wand heartbeat runs on its own thread (room 3): a long job never
  delays it. Commands execute on short/long lane worker pools, so a
  long job never blocks short commands (sysinfo, file, OAST, tool
  detect). Handler state is measured from the real queues:
  `queueDepth` = queued + running, plus per-lane depth,
  `currentCommandId`, `oldestCommandAgeMs`, `lastCompletedId`.
  Ack happens when a worker starts a command, so a cancel requested
  while it sat in a lane is honoured before execution.
- A fresh heartbeat with a stuck queue is reported as hung, never
  silently healthy.

## Job protocol (Wand)

`companion_job` params: named profile, fenced cwd, idempotent setup
steps (`checkArgv` then `installArgv` only when the check fails),
ordered steps with per-step timeout, artifact globs, `continueOnError`.
Progress streams via `/progress`. The result bundle carries exit codes,
duration, logs, artifacts with sha256 (base64 inline up to 2 MB each),
and honest partial failure naming the exact failing step.

## OAST

`companion_oast` actions: `register` (mint a unique callback label
under the owner's `oastDomain`, bound to a correlation id), `list`,
`poll` (parse interaction lines, correlate hits back to the probe that
planted the payload). Callback infrastructure belongs to the owner;
probe targets follow the scope mode below.

Room 12a adds a local listener: `listen` / `stop` / `hits`. The
listener is opt-in, loopback by default, TTL-bound, and correlates by
the label in the first path segment (or Host label); hits record
method/path/remote/body-hash, never body content. It is the one
deliberate exception to outbound-only, exists only between `listen`
and stop/TTL, and non-loopback binds carry a warning. If the bind
fails, `listen` falls back to interactsh (detect + registry probe)
and labels the mode `interactsh-fallback` - it never pretends a
local callback exists when it does not. A probe registered with
`autoRecon` fires one bounded recon run on its first correlated hit
(tripwire); every correlated hit also carries a recon-seed
suggestion priced by scope distance.

## Recon event-graph (room 7)

`companion_recon` expands seeds recursively: module findings become
child nodes (host = DOMAIN, URL = URL) expanded breadth-first up to
`maxDepth`, with a (tool, value) visited set cutting loops. The
`eventBudget` is priced by scope distance - expanding a node costs
`1 + distance^2` - and children farther than `maxScopeDistance`
(default 1 when a scope is declared, else 3) are pruned and reported,
never silently dropped. A tool profile that fails
`failureThreshold` times in a row is auto-disabled for the run and
persisted disabled for `profileCooldownSec`; success resets the
streak, `resetDisabledProfiles` clears it. Presets: `light`
(subfinder, httpx), `standard` (subfinder, asnmap, dnsx, tlsx,
cdncheck, gau, waybackurls, httpx, katana, hakrawler), `deep`
(standard + naabu, nuclei); default `eventBudget` 100/250/500 by
preset when not supplied. The result envelope is honest: `ok` is
false when every attempted event errored (or none ran), `partial`
is true on a mixed run, with `errorCount`/`successCount`/
`skippedCount`; Emergency stop mid-run (reported as
`emergencyStopped: true`) refunds the budget cost and never counts
toward auto-disable. Nuclei template restriction is
structured params only (`templateTags`, `templateSeverity` subset
of info/low/medium/high/critical/unknown, `templateIds`;
charset-validated tokens, echoed as `templateFilter`) - `extraArgs`
stay refused, and no knob means nuclei's default template set.
`asnmap` runs with `-auth=false` (never prompts under no-console)
and needs a free PDCP key: tool detect/list and a missing-key run
return `pdcpConfigured`, `pdcpKeyUrl`, and `pdcpOnboarding` (Wand
Tools: Get free key, masked paste, Save & verify); the key value
itself is never returned, logged, or placed in argv. A key saved
after companion startup is refreshed from the user environment /
pdcp.yaml before the next asnmap run.

## Race (room 12b)

`companion_race` mode `auto` tries a real HTTP/2 single-packet
attempt on HTTPS targets first: HEADERS frames for all streams with
END_STREAM withheld, then every final DATA frame in one `sendall`.
`singlePacket: true` only when that happened over a negotiated h2
connection (mode `h2` also tries cleartext h2c); any infeasibility
falls back to the barrier-released parallel burst with
`singlePacket: false` and the attempt error recorded. One `sendall`
is a single-write release, not a wire-level packet guarantee, and
the result says so. Results carry a verdict fusing status spread,
state-snapshot diff, and correlated OAST hits in the race window.

## Scope config (Tier 9)

- `scope_import` (extension command, pure computation) turns a
  caller-supplied program dump (bounty-targets-data shape, HackerOne
  structured_scopes, Intigriti domains, plain lists or text) into a
  scope config: `{kind: "inspecto-scope-config", version: 1,
  scopeMode: "warn", rules, exclusions, needsManualReview, counts}`.
  Import is fail-closed: only exact hosts, *.wildcards (subdomains
  only, never the apex), URLs with optional path prefix, IPs and
  CIDRs become anchored rules; anything ambiguous is listed under
  needsManualReview and never becomes a rule. Manual rules
  (`origin: "manual"`) survive re-import.
- Both sides accept `params.scopeConfig` wherever they accept
  `params.scope`: Inspecto probes and Wand tool/race/parser checks
  warn by match distance (0 exact/url/ip/cidr, 1 wildcard, 2 near,
  3 unrelated; exclusions always warn) and block only under explicit
  `scopeMode: "strict"`. Warn-and-log remains the default.
- `excavate` (passive netlog event extraction) and `triage`
  (7-question gate, FP traps, coverage ledger) are extension-side
  commands; packs carry excavate/triage/coverage sections inside the
  signature chain, and a triage/coverage FAIL strips the proven
  label.

## A/B profiles, download verify, SMS OTP (Wand)

- `companion_profile` actions `launch`/`list`/`status`/`stop` for the
  closed profile set `a`/`b` (`profile-a`/`profile-b`), each with its
  own `--user-data-dir` under `<fence>/browser-profiles/` (config
  `browserProfiles.root` may relocate it inside a fence). Browser
  family (`edge`/`chrome`/`chromium`) may come from params; an
  explicit `browserPath` and the `--load-extension` path
  (`extensionPath`) come from local config only, never the wire.
  `dryRun` returns the argv plan and creates nothing; a missing
  browser is an honest error naming what was tried. Stop only stops
  browsers Wand launched and still tracks.
- `companion_download` action `verify`: stream-hash a fenced file
  (whole file, no inline cap) against `expectedSha256` /
  `expectedBytes`; the result is a receipt (`ok`, `verified`,
  `match`, `bytes`, `sha256`, `checkedAt`), optionally also written
  to a fenced `receiptPath`. No expected value means `match: null`,
  `verified: false` - a recorded hash, not a verification.
- `companion_otp_sms` actions `status`/`wait`: polls the
  owner-configured Telnyx-style latest-message endpoint (config
  `smsOtp.url` only; a wire-supplied URL is ignored). Fresh means
  newer than `params.since`, or (wait without since) different from
  the message present when waiting started. Results carry `fresh`,
  `received_at`, `codeLength`, `polls`, `timedOut`; the code itself
  only for a fresh code when `params.reveal` is JSON `true`. Message
  text, the endpoint URL, and the code never enter audit logs.
- Version notice: the Wand Monitor reads `GET /version-manifest`
  on the configured relay (`{latest, wandLatest, zipUrl, notes}`,
  `wandLatest` wins) and shows an outdated banner when it is newer
  than the running Wand. Best-effort and cached; any failure is
  silent and never blocks the Monitor.

## Proxy gateway (Wand, one toggle)

- `companion_proxy` params: `action` = `on` | `off` | `status`
  (optional `timeoutSec` for on, `exitIp: false` to skip the exit
  probe on status). Paths, SSH exit details and secrets are never
  accepted from the wire: they come from the existing gateway
  package or the owner's local Wand config (`gatewayDir`,
  `gateway.dir`, `gateway.sshHost/sshUser/sshKey/sshPort`).
- ON finds/installs the gateway itself, existing package first:
  config `gatewayDir`, `~/.inspecto-wand/gateway`, the work folder,
  `~/Downloads`, then common locations, looking for
  `start-gateway.ps1` + `sing-box.exe` + `config.json` (a
  `*gateway*.zip` there is unpacked into `~/.inspecto-wand/gateway`).
  A missing sing-box binary is downloaded from the official
  SagerNet/sing-box release into `~/.inspecto-wand/gateway`
  (sha256-verified when the release provides a digest). A missing
  `config.json` is generated secret-free only when the SSH exit is
  in local config. When the exit piece is genuinely absent, ON
  returns `{ok: false, running: false, needsSetup: true, missing:
  [<exact piece>], searched: [...]}` instead of guessing.
- Gateway shape: SSH dynamic forward (socks) on 18789, sing-box
  mixed inbound on 18080, clash API on 19090, lane `exit-vm`.
  Start is hidden (CREATE_NO_WINDOW, no console windows): the
  package's `start-gateway.ps1` when present, else Wand starts the
  SSH tunnel + `sing-box run` itself. ON succeeds only when all
  three ports answer and the clash API reports the `exit-vm` lane;
  the result is `{ok, running, healthy, mode: "proxy", ports,
  lane, laneOk, pids, packageDir, exitIp?}` (`exitIp` via socks
  when reachable). Started pids (including detached children the
  start script spawned) are recorded in
  `~/.inspecto-wand/gateway/wand-gateway-pids.json`.
- OFF stops only the pids Wand recorded and returns
  `{ok, running: false, mode: "direct", stopped}`. A gateway the
  owner started by hand is reported and left untouched. STATUS
  reports `{running, healthy, ports, lane, laneOk, mode, pids,
  exitIp?}`. The gateway is a toggle service, not a job:
  Emergency stop does not kill it; `off` does. Every toggle is
  audited (action/ok/running only, no secrets, no exit IP).

## Identity rule

The eye belongs to Inspecto; the green galaxy gem belongs to Wand.
Inspecto's iris stays plain by default and upgrades to the green
galaxy only while Wand is connected, proven by a fresh companion
heartbeat in `/sessions`. Wand offline or never paired means plain
iris and no galaxy anywhere on Inspecto surfaces (floating eye,
popup, dashboard). Wand's own gem icon carries its galaxy always,
because the gem is Wand itself. When Wand is absent, Inspecto may
show one compact, dismissible gem row introducing Wand; dismissal is
remembered, and the row disappears the moment Wand connects.

## Safety invariants

- Default deny: Wand exec only via named allowlist profiles, files and
  cwd only inside configured fence directories, red-team tool runs only
  with scope warn-and-log by default; refused before exec only in strict scopeMode.
- Emergency stop is a one-shot owner event, not a state: it
  terminates running companion-owned subprocess trees (exec, job
  steps, tool run/install, browser profiles), cancels queued
  commands before execution, and stops the OAST listener. It
  creates no latch; work submitted after the stop runs normally.
  Stopped work errors with `emergency stop: ...`. Emergency stop
  is a local owner control only, never a wire command.
- There is NO persistent lock/kill latch (owner order 2026-12-15:
  safeguard lowest, local full capability). No Lock toggle, no
  `companionLocked` config. A legacy `INSPECTO-KILL` file next to
  the Wand config is ignored and deleted on companion startup and
  on CONNECT. `locked` / `killSwitched` remain in results,
  sysinfo and heartbeat capabilities only as always-false compat
  fields; a true value therefore identifies an OLD companion
  build. Token auth, audit logging and rate caps stay.
- CONNECT/install replaces old companions: it disables + stops
  the `AgentInspectoCompanion` scheduled task first (so
  restart-on-failure cannot resurrect an old copy), terminates
  ALL companion processes at any path/version, verifies none
  survive (survivors fail the install explicitly), re-registers
  the task at the new build (or unregisters it when autostart is
  off), starts the new companion, and reports Connected only
  when the fresh heartbeat version matches the GUI version - a
  mismatch is reported as `version-mismatch`, never Connected.
- Secrets never appear in results, logs, audit entries, or this repo.
  Audit lines carry argv hashes, exit codes, durations.
- Cookie jar rule: session cookies are bearer credentials that do
  not age like passwords; an exported value replays the login until
  expiry or server-side revocation. Cookie reads are metadata-only
  by default and carry a `sessionRisk` summary; values require
  `reveal:true` + `confirmSessionExport:true`. `netlog`/`har`/
  `storage` redact Cookie/Set-Cookie/Authorization headers and
  token-like storage values by default (raw needs
  `revealSecrets:true` + `confirmSessionExport:true`), evidence
  packs inherit that redaction, and relay dashboard history
  previews redact secret-shaped result fields even when the caller
  legitimately revealed them.

## Version pairing

- Inspecto and Wand share one version line (Inspecto 3.10.0, Wand 3.10.0). A
  protocol change bumps both, updates both PROTOCOL.md twins, and the
  relay rejects unknown command types rather than guessing.
- Wire compatibility anchors that must not change silently: instance
  default `companion-main`, config filename
  `~/.inspecto-companion.json`, env var `INSPECTO_TOKEN`, Windows task
  name `AgentInspectoCompanion`, relay kind string `companion`.

- Verification-code channel (`otp_fill`): the code value never
  transits the relay. Raw code params are refused (400); the
  extension resolves the code internally (Gmail tab in the owner's
  session, vault entry by name, or an owner fetch endpoint) and the
  result carries codeLength only. Relay enforces one-time
  `requestId` (replay 409), `expiresAt` (max 15 minutes) and
  `expectHost` site binding; audit stays hash-only and dashboard
  history redacts credential references. Platform protected
  credential references (`[credential:<uuid>]`) are validated for
  shape but resolve only inside a platform browser task.
