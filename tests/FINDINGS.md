# Inspecto test floor - findings

Produced by the behavioral test floor in this folder (`bash
tests/run_all.sh`). No production file was modified while building it;
the bugs below are recorded, not fixed, and each is pinned by a test.

## Real bugs found

### F1 - Glob patterns do not escape `?` (extension, rule matcher) - FIXED in v3.2.4

Fix: `globToRegExp` now escapes `?` (only `*` is special in a glob).
The pinning xfail was converted to a regular regression test and the
property test alphabet now includes `?` fragments.

`globToRegExp` in `extension/background.js` escapes
`[.+^${}()|[\]\\]` but not `?`. A glob pattern containing `?` therefore
behaves like a regex quantifier instead of a literal question mark:

- rule `{pattern: "a?c*", enabled: true}` vs URL `"a?cdef"` -
  documented glob semantics say match (literal `?`); production
  returns **false**.
- same rule vs URL `"ac"` - production returns **true** (the `a`
  became optional), semantics say false.

Impact: any persistent rule or one-shot pattern containing `?` (easy to
hit when copying a URL with a query string into a pattern) matches the
wrong requests - it can fail to block/mock what the owner intended, or
pause requests it should not touch.

Pinned by: regression test `ruleMatches: '?' in a glob pattern is a
literal, not a quantifier` in `tests/ext/test_extension.js` (was a
strict xfail until the v3.2.4 fix).

### F2 - Capture start does not arm Fetch patterns for existing rules (extension) - FIXED in v3.2.4

Fix: `startCapture()` now calls `refreshFetch()` after enabling
Network/Runtime, so attaching a tab arms the Fetch patterns of rules
that already exist. The pinning xfail was converted to a regular
regression test.

`startCapture()` (used by `netlog_start`, `netlog`, `pack`, `scan`)
attaches the debugger and enables Network/Runtime, but never calls
`refreshFetch()`. `refreshFetchAll()` only re-arms tabs that are
*already attached* when a rule changes. Net effect: on a tab attached
after rules were created, persistent rules are silently not enforced -
no `Fetch.enable` with the rule patterns is ever sent for that tab -
until a navigation happens with auto-capture enabled (that path does
call `refreshFetch`, `background.js` webNavigation handler) or a
one-shot intercept is armed (`armIntercept` calls it).

Reproduction (harness): add a block rule, then run `netlog_start` on a
tab - the recorded `chrome.debugger.sendCommand` log contains
`Network.enable` but no `Fetch.enable` carrying the rule pattern.

Pinned by: regression test `netlog_start arms Fetch with the
persistent rule patterns` in `tests/ext/test_extension.js` (was a
strict xfail until the v3.2.4 fix). The Fetch-paused behavior tests in the
suite fire debugger events directly, as the browser would once Fetch
is armed; they cover `handlePausedV2` behavior, not the arming step.

### F3 - Persisted PAC + stopped gateway breaks the whole browser (extension proxy) - FIXED in v3.2.6

Found in production, not by the harness (2026-12-09 incident): the
v3.1 egress design set a PAC with NO direct fallback for external
hosts and the setting persisted at browser level. When the owner
stopped the local gateway process, every page in Edge failed with
ERR_PROXY_CONNECTION_FAILED; turning the proxy off in browser
settings did not stick, and the browser only recovered when the
extension was disabled entirely. A tool that can hold the owner's
browser hostage is worse than no tool.

Fix (v3.2.6, extension only - relay untouched): proxy is off by
default and cleared on every worker start; lane state lives in
worker memory only and needs an explicit command plus a successful
gateway health probe; the generated PAC fails open to DIRECT 60s
after the last successful probe; a 30s watchdog clears the settings
after 2 consecutive failed probes and records `lastProxyFailsafe`;
the popup gained a state display and a "Turn proxy OFF" kill button.

Pinned by: the seven `v3.2.6 ...` tests in
`tests/ext/test_extension.js` (startup clear, PAC fail-open,
dead-gateway refusal, healthy activation, watchdog deadline refresh,
watchdog failsafe trip, off path) and mutants M-E8..M-E11.

## Mutation spot-check (tests/mutation_check.py)

18 hand mutants on copies of the two hottest logic sites; suites run
against each mutated copy. Baseline (unmutated copies) green for both
suites before mutating.

| Mutant | Site | Breakage | Result |
|---|---|---|---|
| M-R1 | relay proxy validation | `lane` dropped from allowed actions | KILLED |
| M-R2 | relay scope check | `endswith(eh)` instead of `endswith("." + eh)` | KILLED |
| M-R3 | relay PARAM_KEYS | flat-field merge drops `lane` | KILLED |
| M-R4 | relay instance routing | `==` flipped to `!=` | KILLED |
| M-R5 | relay scoped exemptions | `sysinfo` removed from exempt list | KILLED |
| M-R6 | relay result storage | stored `ok` hard-coded `True` | KILLED |
| M-R7 | relay tabs_create validation | https dropped from allowed URL schemes | KILLED |
| M-E1 | ext glob | case-insensitive flag removed | KILLED |
| M-E2 | ext ruleMatches | `enabled` check dropped | KILLED |
| M-E3 | ext glob | `*` becomes `.` (single char) | KILLED |
| M-E4 | ext ruleMatches | substring becomes startsWith | KILLED |
| M-E5 | ext Fetch stage filter | request stage only matches response rules | KILLED |
| M-E6 | ext glob | `^...$` anchors dropped | KILLED |
| M-E7 | ext tabs_create | opens a different URL than requested | KILLED |
| M-E8 | ext proxy startup | startup reset (clear leftover settings) skipped | KILLED |
| M-E9 | ext proxy watchdog | failsafe threshold `>=` becomes `>` (trips one failure late) | KILLED |
| M-E10 | ext PAC | fail-open deadline check inverted (PAC never turns DIRECT) | KILLED |
| M-E11 | ext proxy activation | health-probe guard disabled (PAC applied to a dead gateway) | KILLED |

Score: **18/18 killed, 0 survived** (run 2026-12-09, node v24.22.1,
python 3.12.3, `python3 tests/mutation_check.py`).

## Coverage notes and honest limits

- Relay: 24 integration tests over real HTTP against a subprocess
  relay (own port/tokens/audit file). Covers lifecycle, instance
  routing, long-poll wakeup, auth, per-type validation (incl.
  `tabs_create` URL-scheme validation and its scoped-token host
  check), flat-field merge precedence, /feed + /sessions shapes,
  scoped-token allowlist (incl. subdomain + suffix-lookalike
  rejection), and the audit log's hash-only guarantee.
- Extension: 36 passing tests. Reachable and covered:
  load surface, HANDLERS parity, `ruleMatches` (units + 2000-case
  property test vs an independent oracle), `mergeHeaders`, command
  flow through `handleCommand` (tabs, sysinfo, unknown type, PAUSE),
  `tabs_create` through a behavioral `chrome.tabs.create` fake (the
  created tab joins the stub tab strip; exact URL/active asserted;
  missing and non-http(s) URLs rejected with nothing created), the
  full rules CRUD flow, and `handlePausedV2` via fired
  `Fetch.requestPaused` events (block, pass-through, modify-response,
  stage isolation, disabled rules, hit recording), replay, egress,
  and the v3.2.6 proxy fail-safe contract against a behavioral
  `chrome.proxy.settings` fake (set/clear really move the effective
  config and are call-logged) plus a generated-PAC evaluator that
  runs `FindProxyForURL` with a frozen clock.
- Not covered, deliberately:
  - Real-browser behavior (CDP timing, Edge/Firefox differences,
    service-worker lifecycle). The harness fires debugger events
    synthetically; F2 is exactly the class of gap this cannot fully
    prove end-to-end.
  - Handlers that need a live page DOM (`eval`, `snapshot`, `storage`,
    `har`, `scan`, `pack` internals) are only smoke-reachable through
    the scripting stub; their in-page functions are not executed here.
  - `client/bridge.py` and `mcp/server.py` have no behavioral tests in
    this floor (the relay contract they speak is covered from the
    relay side only).
  - The one-shot `intercept` arm/pause race and the poll loop's
    long-poll timing are not exercised; the poll loop stays dormant in
    the harness (no token configured), which is also why the worker
    never busy-loops the fetch stub.
  - Relay: token parsing edge cases (`_parse_tokens` grammar) are
    covered only through the two fixture tokens the suite boots with.
  - Popup code (`popup.js`/`popup.html`) has no behavioral harness:
    the v3.2.6 "Turn proxy OFF" button is covered only by qa_gate
    (syntax + undefined-call scan) and code review. The worker half
    of the kill switch (`proxyOffInternal`) IS harness-tested; the
    `chrome.storage.onChanged` wiring is guarded and untested
    because the harness storage fake has no onChanged surface.
  - The gateway health probe targets the Clash API (the gateway
    package is one process group: sing-box serves both the mixed
    inbound and the API). A hypothetical state where the API lives
    but the proxy inbound is dead would read as "healthy"; the PAC
    deadline + watchdog bound the damage of the reverse case, which
    is the one that actually happened.
