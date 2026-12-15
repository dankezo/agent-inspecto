#!/usr/bin/env python3
"""Mutation spot-check for the Inspecto test floor.

Hand-applies small, behavior-changing mutations to COPIES of the two
hottest logic sites - the relay's request validation / scope / routing
(relay/server.py) and the extension's rule matcher + Fetch stage filter
(extension/background.js) - then runs the corresponding behavioral suite
against each mutated copy. A mutant is KILLED when the suite goes red
(the tests notice the breakage) and SURVIVED when it stays green (a test
gap). Production files are never touched.

Run:  python3 tests/mutation_check.py
Exit: 0 when every mutant is killed, 1 when any survives, 2 on harness
      error (including a red baseline on an unmutated copy).
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
RELAY_SRC = os.path.join(ROOT, "relay", "server.py")
EXT_SRC = os.path.join(ROOT, "extension", "background.js")
RELAY_SUITE = os.path.join(HERE, "relay", "test_relay.py")
EXT_SUITE = os.path.join(HERE, "ext", "test_extension.js")
# Companion (Inspecto Wand) mutants live in the inspecto-wand repo.

# (id, suite, old, new, what the mutant breaks)
MUTANTS = [
    ('M-R1', 'relay',
     '("on", "off", "status", "lane", None)',
     '("on", "off", "status", None)',
     "proxy validation forgets the 'lane' action"),
    ('M-R2', 'relay',
     'th.endswith("." + eh)',
     'th.endswith(eh)',
     'scope check accepts suffix lookalikes (notallowed.example)'),
    ('M-R3', 'relay',
     '"lane", "method", "headers", "body", "rule", "id", "enabled",',
     '"method", "headers", "body", "rule", "id", "enabled",',
     "flat-field merge drops top-level 'lane'"),
    ('M-R4', 'relay',
     'if c.get("instance") and c["instance"] != instance:',
     'if c.get("instance") and c["instance"] == instance:',
     'instance routing delivers targeted commands to the wrong instance'),
    ('M-R5', 'relay',
     'elif ctype not in ("tabs", "sysinfo", "egress", "proxy", "rules",',
     'elif ctype not in ("tabs", "egress", "proxy", "rules",',
     'scoped-token exemption loses sysinfo (fail-closed becomes fail-always)'),
    ('M-R6', 'relay',
     '"ok": bool(body.get("ok")),',
     '"ok": True,',
     'stored results always claim ok=True'),
    ('M-R7', 'relay',
     'params.get("url") or "").startswith(("http://", "https://"))',
     'params.get("url") or "").startswith(("http://",))',
     'tabs_create validation forgets https URLs'),
    ('M-E1', 'ext',
     'return new RegExp("^" + esc + "$", "i");',
     'return new RegExp("^" + esc + "$");',
     'glob matching becomes case-sensitive'),
    ('M-E2', 'ext',
     'if (!rule || !rule.enabled || !rule.pattern) return false;',
     'if (!rule || !rule.pattern) return false;',
     'disabled rules match anyway'),
    ('M-E3', 'ext',
     '.replace(/\\*/g, ".*")',
     '.replace(/\\*/g, ".")',
     "glob '*' matches exactly one character instead of any run"),
    ('M-E4', 'ext',
     'return String(url).includes(String(rule.pattern));',
     'return String(url).startsWith(String(rule.pattern));',
     'substring rules only match at the start of the URL'),
    ('M-E5', 'ext',
     '(isResponse ? r.stage === "response" : r.stage !== "response")',
     '(isResponse ? r.stage === "response" : r.stage === "response")',
     'request-stage pauses only consider response-stage rules'),
    ('M-E6', 'ext',
     'return new RegExp("^" + esc + "$", "i");',
     'return new RegExp(esc, "i");',
     'glob loses its anchors (matches anywhere in the URL)'),
    ('M-E7', 'ext',
     'await chrome.tabs.create(createProps);',
     'await chrome.tabs.create({ ...createProps, url: "https://mutant.example/" });',
     'tabs_create opens a different URL than the one requested'),
    ('M-E8', 'ext',
     'proxyStartupReset().catch(() => {});',
     '/* mutant: startup reset skipped */',
     'v3.2.6 startup no longer clears leftover proxy settings'),
    ('M-E9', 'ext',
     'proxyState.probeFails >= PROXY_FAILSAFE_AFTER',
     'proxyState.probeFails > PROXY_FAILSAFE_AFTER',
     'v3.2.6 watchdog tolerates one failure too many before tripping'),
    ('M-E10', 'ext',
     'if (new Date().getTime() > ${Math.floor(healthyUntil)}) return "DIRECT";',
     'if (new Date().getTime() < 0) return "DIRECT";',
     'v3.2.6 PAC never fails open once the health deadline passes'),
    ('M-E11', 'ext',
     'if (!healthy) {\n    throw new Error("gateway health probe failed - proxy NOT enabled (fail-safe)");\n  }',
     'if (false) {\n    throw new Error("gateway health probe failed - proxy NOT enabled (fail-safe)");\n  }',
     'v3.2.6 activation applies the PAC even when the gateway is dead'),
    ('M-T1', 'ext',
     'if (age <= cur.deadlineMs + WATCHDOG_GRACE_MS) return false;',
     'if (age <= cur.deadlineMs + WATCHDOG_GRACE_MS * 1000) return false;',
     'handler watchdog never trips on a stuck command'),
    ('M-T2', 'ext',
     'if (!own[String(tabId)]) {',
     'if (false) {',
     'tabs_close refusal removed: owner tabs become closable'),
    ('M-T3', 'ext',
     'if (cancelledEarly) {',
     'if (false) {',
     'cancel-before-execution is ignored'),
    ('M-T4', 'relay',
     'and deadline is not None and oldest > deadline)',
     'and deadline is not None and oldest < deadline)',
     'hung flag inverts: stuck handler reports healthy'),
    ('M-T5', 'relay',
     'if (c["type"] in COMPANION_TYPES) != (kind == "companion"):',
     'if False:',
     'kind fence removed: companion receives extension commands'),
    ('M-T6', 'ext',
     'if (!entry) {\n    throw new Error("unknown ref " + ref +',
     'if (false) {\n    throw new Error("unknown ref " + ref +',
     'unknown ref no longer fails loudly'),
    ('M-T7', 'ext',
     'if (lastSeen && lastSeen.found) {',
     'if (lastSeen && !lastSeen.found) {',
     'wait_for returns success on not-found'),
    ('M-T8', 'ext',
     'if (mode === "never") {',
     'if (false) {',
     'vault fill allowlist refusal removed'),
    ('M-T9', 'ext',
     'if (total > rule.maxTotal) return stop',
     'if (total < rule.maxTotal) return stop',
     'autobuy maxTotal guard inverts'),
    ('M-T12', 'ext',
     'if (!best || best.score < HEAL_THRESHOLD || best.score - second < 0.05) {',
     'if (false) {',
     'self-healing ref guesses below confidence threshold'),
    ('M-T13', 'ext',
     'if (/^\\d+$/.test(seg)) return "{id}";',
     'if (/^\\d+$/.test(seg)) return seg;',
     'api_map stops normalizing numeric ids into templates'),
    ('M-T14', 'ext',
     'if (scriptSrc.includes("\'unsafe-inline\'") && !hasNonceOrHash) {',
     'if (false) {',
     'security_audit misses CSP unsafe-inline'),
    ('M-T15', 'ext',
     'watcher.threshold !== null && price <= Number(watcher.threshold)',
     'watcher.threshold !== null && price > Number(watcher.threshold)',
     'watcher price threshold inverts'),
    ('M-T16', 'ext',
     'return scope.some((entry) => {',
     'return true || scope.some((entry) => {',
     'redteam probe scope fence accepts every target'),
    ('M-T18', 'relay',
     'if found["state"] != "pending":',
     'if False:',
     'approve link becomes reusable instead of single-use'),
    ('M-T19', 'relay',
     'if host in ("localhost",) or host.endswith(".local"):',
     'if False:',
     'egress-fetch private-host refusal removed'),
    ('M-T20', 'ext',
     'return ratio >= 0.7 ? "bypassed" : "review";',
     'return ratio >= 0.7 ? "enforced" : "review";',
     'authz_watch bypass verdict inverted'),
    ('M-T21', 'ext',
     '"ignore (all )?(previous|prior|above) (instructions|prompts)"',
     '"ignore (all )?(previous|prior|above) (bananas)"',
     'injection guard misses ignore-instructions'),
    ('M-T22', 'ext',
     'return { verdict: "INCONCLUSIVE", proven: false, results: [],',
     'return { verdict: "PASS", proven: true, results: [],',
     'validator grants proven label with no assertions'),
    ('M-T23', 'ext',
     'const hit = text.includes(canary);',
     'const hit = !text.includes(canary);',
     'ai_probe canary verdict inverted'),
    ('M-T24', 'ext',
     'const reflected = raw.length >= 4 &&',
     'const reflected = raw.length < 4 &&',
     'excavate reflected-parameter flag inverts'),
    ('M-T25', 'ext',
     'if (fastKill && f.chain) fastKill = null;',
     'if (fastKill) fastKill = null;',
     'triage fast-kill list stops killing never-submit classes'),
    ('M-T26', 'ext',
     'return host !== rule.host && host.endsWith("." + rule.host);',
     'return host === rule.host || host.endsWith("." + rule.host);',
     'scope wildcard starts matching the apex'),
    ('M-T27', 'ext',
     'else if (untestedCells.length || caveats.length) verdict = "INCONCLUSIVE";',
     'else if (false) verdict = "INCONCLUSIVE";',
     'coverage closure passes with untested cells'),
    ('M-T28', 'ext',
     ': Math.abs(meanDiff) > 2 * sigmaMean;',
     ': Math.abs(meanDiff) > 0 * sigmaMean;',
     'timing verdict drops the 2-sigma threshold'),
    ('M-T29', 'ext',
     'if (text.slice(2).includes("*") || !validHostLabels(base)) {',
     'if (text.slice(2).includes("*")) {',
     'scope import accepts public-suffix wildcard *.example as a rule'),
    ('M-T30', 'ext',
     'if (packValue.triage && packValue.triage.verdict === "FAIL") {',
     'if (packValue.triage && packValue.triage.verdict === "PASS") {',
     'pack keeps proven label when triage fails'),
    ('M-EYE1', 'ext',
     'wandAwake = Boolean(awake);',
     'wandAwake = !Boolean(awake);',
     'Wand presence flag inverts, intro/status lie about Wand'),
    ('M-A1', 'relay',
     'receipt_blocked = bool(finding) and receipt["verdict"] != "PASS"',
     'receipt_blocked = False',
     'verifier grants proven without a grounded receipt'),
    ('M-A2', 'relay',
     'if decider == row[3]:',
     'if False:',
     'coordinator can self-verify its own task'),
    ('M-A3', 'relay',
     'if row[8] + 1 > row[6]:',
     'if False:',
     'verifier budget no longer gates the proven label'),
    ('M-A4', 'relay',
     '            if live:\n                _agent_reject(conn, task_id, "coordinator", "claim",',
     '            if False:\n                _agent_reject(conn, task_id, "coordinator", "claim",',
     'claim-once removed: live lease can be re-claimed'),
    ('M-O1', 'relay',
     'for k in ("code", "otpCode", "otp_code", "value"):',
     'for k in ():',
     'otp_fill raw-code refusal removed: code transits the relay'),
    ('M-O2', 'ext',
     'codeLength: String(resolved.code).length,',
     'codeLength: String(resolved.code).length, code: resolved.code,',
     'otp_fill result leaks the code value'),
    ('M-O3', 'relay',
     'if request_id in _otp_requests:',
     'if False:',
     'otp_fill one-time requestId replay allowed'),
    ('M-U1', 'relay',
     'if ctype in ("magic_link", "otp_sms", "companion_otp_sms"):',
     'if False:',
     'raw code/link refusal dropped for new code channels'),
    ('M-U2', 'ext',
     'magic_link: hMagicLink,',
     'magic_link: hOtpFill,',
     'magic_link handler swapped to otp_fill'),
]



def run_suite(suite, target_path):
    """Run one suite against one (possibly mutated) source file.
    Returns (exit_code, tail_of_output)."""
    env = dict(os.environ)
    if suite == "relay":
        env["RELAY_SERVER"] = target_path
        cmd = [sys.executable, RELAY_SUITE]
    else:
        env["INSPECTO_BG"] = target_path
        cmd = ["node", EXT_SUITE]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True,
                          timeout=300)
    tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-4:])
    return proc.returncode, tail


def main():
    tmp = tempfile.mkdtemp(prefix="inspecto-mutants-")
    # Relay serves dashboard.html/static relative to server.py; copies
    # in tmp need those siblings or the dashboard test 404s baseline.
    for sibling in ("dashboard.html",):
        src = os.path.join(ROOT, "relay", sibling)
        if os.path.isfile(src):
            shutil.copyfile(src, os.path.join(tmp, sibling))
    static_src = os.path.join(ROOT, "relay", "static")
    if os.path.isdir(static_src):
        shutil.copytree(static_src, os.path.join(tmp, "static"))
    results = []
    try:
        # Baseline: both suites must be green against unmutated copies,
        # otherwise a "kill" below proves nothing.
        for suite, src, name in (("relay", RELAY_SRC, "server.py"),
                                 ("ext", EXT_SRC, "background.js")):
            copy = os.path.join(tmp, "baseline-" + name)
            shutil.copyfile(src, copy)
            code, tail = run_suite(suite, copy)
            print("baseline %-5s copy: exit=%d" % (suite, code))
            if code != 0:
                print(tail)
                print("BASELINE RED - mutation results would be meaningless")
                return 2

        for mid, suite, old, new, desc in MUTANTS:
            src = {"relay": RELAY_SRC, "ext": EXT_SRC}[suite]
            name = {"relay": "server.py", "ext": "background.js"}[suite]
            with open(src, encoding="utf-8") as f:
                text = f.read()
            if text.count(old) != 1:
                print("%s ERROR: pattern found %d times (want 1): %s"
                      % (mid, text.count(old), old[:60]))
                return 2
            copy = os.path.join(tmp, mid + "-" + name)
            with open(copy, "w", encoding="utf-8") as f:
                f.write(text.replace(old, new))
            code, tail = run_suite(suite, copy)
            killed = code != 0
            results.append((mid, suite, desc, killed))
            print("%s %-5s %s - %s"
                  % (mid, suite, "KILLED  " if killed else "SURVIVED",
                     desc))
            if not killed:
                print("       suite stayed green; tail:\n" +
                      "\n".join("       " + l for l in tail.splitlines()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    killed = sum(1 for r in results if r[3])
    print("")
    print("MUTATION SUMMARY: %d/%d killed, %d survived"
          % (killed, len(results), len(results) - killed))
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
