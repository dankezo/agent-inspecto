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

# (id, suite, old, new, what the mutant breaks)
MUTANTS = [
    # ---- relay ----
    ("M-R1", "relay",
     '("on", "off", "status", "lane", None)',
     '("on", "off", "status", None)',
     "proxy validation forgets the 'lane' action"),
    ("M-R2", "relay",
     'th.endswith("." + eh)',
     "th.endswith(eh)",
     "scope check accepts suffix lookalikes (notallowed.example)"),
    ("M-R3", "relay",
     '"lane", "method", "headers", "body", "rule", "id", "enabled",',
     '"method", "headers", "body", "rule", "id", "enabled",',
     "flat-field merge drops top-level 'lane'"),
    ("M-R4", "relay",
     'if not c.get("instance") or c["instance"] == instance:',
     'if not c.get("instance") or c["instance"] != instance:',
     "instance routing delivers targeted commands to the wrong instance"),
    ("M-R5", "relay",
     'elif ctype not in ("tabs", "sysinfo", "egress", "proxy", "rules"):',
     'elif ctype not in ("tabs", "egress", "proxy", "rules"):',
     "scoped-token exemption loses sysinfo (fail-closed becomes fail-always)"),
    ("M-R6", "relay",
     '"ok": bool(body.get("ok")),',
     '"ok": True,',
     "stored results always claim ok=True"),
    ("M-R7", "relay",
     'params.get("url") or "").startswith(("http://", "https://"))',
     'params.get("url") or "").startswith(("http://",))',
     "tabs_create validation forgets https URLs"),
    # ---- extension ----
    ("M-E1", "ext",
     'return new RegExp("^" + esc + "$", "i");',
     'return new RegExp("^" + esc + "$");',
     "glob matching becomes case-sensitive"),
    ("M-E2", "ext",
     "if (!rule || !rule.enabled || !rule.pattern) return false;",
     "if (!rule || !rule.pattern) return false;",
     "disabled rules match anyway"),
    ("M-E3", "ext",
     '.replace(/\\*/g, ".*")',
     '.replace(/\\*/g, ".")',
     "glob '*' matches exactly one character instead of any run"),
    ("M-E4", "ext",
     "return String(url).includes(String(rule.pattern));",
     "return String(url).startsWith(String(rule.pattern));",
     "substring rules only match at the start of the URL"),
    ("M-E5", "ext",
     '(isResponse ? r.stage === "response" : r.stage !== "response")',
     '(isResponse ? r.stage === "response" : r.stage === "response")',
     "request-stage pauses only consider response-stage rules"),
    ("M-E6", "ext",
     'return new RegExp("^" + esc + "$", "i");',
     'return new RegExp(esc, "i");',
     "glob loses its anchors (matches anywhere in the URL)"),
    ("M-E7", "ext",
     "await chrome.tabs.create(createProps);",
     'await chrome.tabs.create({ ...createProps, url: "https://mutant.example/" });',
     "tabs_create opens a different URL than the one requested"),
    ("M-E8", "ext",
     "proxyStartupReset().catch(() => {});",
     "/* mutant: startup reset skipped */",
     "v3.2.6 startup no longer clears leftover proxy settings"),
    ("M-E9", "ext",
     "proxyState.probeFails >= PROXY_FAILSAFE_AFTER",
     "proxyState.probeFails > PROXY_FAILSAFE_AFTER",
     "v3.2.6 watchdog tolerates one failure too many before tripping"),
    ("M-E10", "ext",
     'if (new Date().getTime() > ${Math.floor(healthyUntil)}) return "DIRECT";',
     'if (new Date().getTime() < 0) return "DIRECT";',
     "v3.2.6 PAC never fails open once the health deadline passes"),
    ("M-E11", "ext",
     'if (!healthy) {\n    throw new Error("gateway health probe failed - proxy NOT enabled (fail-safe)");\n  }',
     'if (false) {\n    throw new Error("gateway health probe failed - proxy NOT enabled (fail-safe)");\n  }',
     "v3.2.6 activation applies the PAC even when the gateway is dead"),
]


def stage_relay_assets(copy_path):
    """The relay serves dashboard.html and static/ relative to its own
    file, so a bare server.py copy would 404 its shell assets and turn
    the baseline red for a harness reason, not a code reason."""
    dest = os.path.dirname(copy_path)
    relay_dir = os.path.dirname(RELAY_SRC)
    shutil.copyfile(os.path.join(relay_dir, "dashboard.html"),
                    os.path.join(dest, "dashboard.html"))
    shutil.copytree(os.path.join(relay_dir, "static"),
                    os.path.join(dest, "static"), dirs_exist_ok=True)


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
    results = []
    try:
        # Baseline: both suites must be green against unmutated copies,
        # otherwise a "kill" below proves nothing.
        for suite, src, name in (("relay", RELAY_SRC, "server.py"),
                                 ("ext", EXT_SRC, "background.js")):
            copy = os.path.join(tmp, "baseline-" + name)
            shutil.copyfile(src, copy)
            if suite == "relay":
                stage_relay_assets(copy)
            code, tail = run_suite(suite, copy)
            print("baseline %-5s copy: exit=%d" % (suite, code))
            if code != 0:
                print(tail)
                print("BASELINE RED - mutation results would be meaningless")
                return 2

        for mid, suite, old, new, desc in MUTANTS:
            src = RELAY_SRC if suite == "relay" else EXT_SRC
            name = "server.py" if suite == "relay" else "background.js"
            with open(src, encoding="utf-8") as f:
                text = f.read()
            if text.count(old) != 1:
                print("%s ERROR: pattern found %d times (want 1): %s"
                      % (mid, text.count(old), old[:60]))
                return 2
            copy = os.path.join(tmp, mid + "-" + name)
            with open(copy, "w", encoding="utf-8") as f:
                f.write(text.replace(old, new))
            if suite == "relay":
                stage_relay_assets(copy)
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
