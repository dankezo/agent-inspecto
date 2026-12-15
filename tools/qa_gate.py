#!/usr/bin/env python3
"""Agent Inspecto pre-ship QA gate.

Codifies the defect classes that actually bit us in the v3.2 rollout:
phantom function calls, version drift, contract-string mismatch with the
gateway config, missing CLI argparse declarations, MCP schema gaps, and
unbounded fetches in the service worker. Run before EVERY release:

    python3 tools/qa_gate.py

Exit code 0 = gate passed. Any FAIL blocks the release.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
fails = []
warns = []


def check(ok, label, detail=""):
    print(("PASS " if ok else "FAIL ") + label + ((" - " + detail) if detail else ""))
    if not ok:
        fails.append(label)


def warn(ok, label, detail=""):
    print(("PASS " if ok else "WARN ") + label + ((" - " + detail) if detail else ""))
    if not ok:
        warns.append(label)


bg = (ROOT / "extension/background.js").read_text()
popup_js = (ROOT / "extension/popup.js").read_text()
relay = (ROOT / "relay/server.py").read_text()
client = (ROOT / "client/bridge.py").read_text()
mcp = (ROOT / "mcp/server.py").read_text()
# The egress gateway config is maintainer-local (it carries machine
# addresses) and is not part of the public tree. When it is absent,
# the gateway-contract checks below are skipped, not failed.
_gw_path = ROOT / "egress/windows/config.json"
gw = json.loads(_gw_path.read_text()) if _gw_path.exists() else None

# 1. syntax
for f, cmd in [("extension/background.js", ["node", "--check"]),
               ("extension/popup.js", ["node", "--check"])]:
    r = subprocess.run(cmd + [str(ROOT / f)], capture_output=True)
    check(r.returncode == 0, "syntax " + f)
for f in ("relay/server.py", "client/bridge.py", "mcp/server.py"):
    r = subprocess.run([sys.executable, "-m", "py_compile", str(ROOT / f)],
                       capture_output=True)
    check(r.returncode == 0, "py_compile " + f)

# 2. no calls to undefined functions in background.js / popup.js
BUILTINS = set("""setTimeout clearTimeout setInterval clearInterval fetch btoa atob
escape unescape encodeURIComponent decodeURIComponent isNaN isFinite parseInt
parseFloat require Promise Map Set WeakMap WeakSet Error TypeError RangeError
Date Number String Boolean RegExp URL URLSearchParams Function Array Object
JSON Math Reflect Proxy Symbol BigInt ArrayBuffer DataView Uint8Array TextEncoder
TextDecoder AbortSignal AbortController Event CustomEvent Blob FormData Headers
Request Response crypto navigator document window location indexedDB caches
isInNet isPlainHostName dnsResolve myIpAddress shExpMatch weekdayRange
dateRange timeRange localHostOrDomainIs isResolvable isInNetEx""".split())


def strip_noise(src):
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"(?<!:)//[^\n]*", " ", src)
    src = re.sub(r"`(?:\\.|[^`\\])*`", "``", src)
    # Double-quoted first: an apostrophe inside a "..." string must not
    # start a fake single-quoted span that eats real code.
    src = re.sub(r'"(?:\\.|[^"\\])*"', '""', src)
    src = re.sub(r"'(?:\\.|[^'\\])*'", "''", src)
    return src


for name, src0 in (("background.js", bg), ("popup.js", popup_js)):
    src = strip_noise(src0)
    defined = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)", src))
    defined |= set(re.findall(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", src))
    # Destructured bindings: const { wake, release } = await ...
    for group in re.findall(r"(?:const|let|var)\s*\{([^}]*)\}\s*=", src):
        defined |= set(re.findall(r"([A-Za-z_$][\w$]*)\s*(?:,|$)", group))
    for plist in re.findall(r"\(([^()]*)\)\s*=>", src):
        defined |= set(re.findall(r"([A-Za-z_$][\w$]*)", plist))
    for plist in re.findall(r"function\s*\w*\s*\(([^()]*)\)", src):
        defined |= set(re.findall(r"([A-Za-z_$][\w$]*)", plist))
    defined |= {"async"}
    called = set(re.findall(r"(?<![\w$.])([a-z][\w$]*)\s*\(", src))
    missing = sorted(c for c in called - defined - BUILTINS
                     if c not in ("if", "for", "while", "switch", "catch",
                                  "function", "return", "typeof", "new", "of"))
    check(not missing, "no undefined calls in " + name,
          "missing: " + ", ".join(missing) if missing else "")

# 3. version alignment everywhere
mv = json.loads((ROOT / "extension/manifest.json").read_text())["version"]
mf = json.loads((ROOT / "extension/manifest.firefox.json").read_text())["version"]
check(mv == mf, "manifest versions agree", mv + " vs " + mf)
for label, src in (("client VERSION", client), ("mcp VERSION", mcp)):
    m = re.search(r'VERSION = "([\d.]+)"', src)
    check(m and m.group(1) == mv, label + " == " + mv,
          "found " + (m.group(1) if m else "none"))
# Relay source moved to 3.8.0 with Tier 1 (ack/cancel/heartbeat are
# wire additions; old extensions keep working because /poll and
# /result shapes are unchanged). It is NOT deployed: production relay
# still runs its deployed version until the owner verifies on real Edge
# and orders the deploy. This pin makes that deliberate: if the relay
# version moves again without a release decision recorded here, the
# gate fails.
# Pin tracks relay SOURCE version (3.10.0 leap oracles);
# production deploy still needs owner verification + order.
DEPLOYED_RELAY_VERSION = "3.10.0"
m = re.search(r'VERSION = "([\d.]+)"', relay)
check(m and m.group(1) == DEPLOYED_RELAY_VERSION,
      "relay VERSION pinned at source " + DEPLOYED_RELAY_VERSION,
      "found " + (m.group(1) if m else "none"))
check("getManifest().version" in bg, "extension VERSION comes from manifest")
check(('v' + mv) in (ROOT / "extension/popup.html").read_text(),
      "popup label shows v" + mv)
stale = re.findall(r'"3\.\d+\.\d+"', bg)
check(not stale, "no hardcoded version literals in background.js",
      str(stale) if stale else "")

# 4. contract strings vs gateway config (skipped without local config)
if gw is None:
    print("SKIP gateway contract checks - egress/windows/config.json "
          "not present (maintainer-local file)")
else:
    sel = next(o for o in gw["outbounds"] if o.get("type") == "selector")
    check(("/proxies/" + sel["tag"]) in bg, "clash group name matches config",
          "config tag=" + sel["tag"])
    check(gw["experimental"]["clash_api"]["external_controller"] in bg,
          "clash API address matches config")
    inb = next(i for i in gw["inbounds"] if i.get("listen_port"))
    check(("127.0.0.1:" + str(inb["listen_port"])) in bg,
          "gateway address matches config inbound")

# 5. command-type parity: relay KNOWN_TYPES == extension HANDLERS+intercept
known = set(re.findall(r'"(\w+)"', re.search(
    r"KNOWN_TYPES = \{(.*?)\}", relay, re.S).group(1)))
hblock = re.search(r"const HANDLERS = \{(.*?)\};", bg, re.S).group(1)
handlers = set(re.findall(r"^\s*(\w+):\s*h\w+,?$", hblock, re.M)) | {"intercept"}
check(known == handlers, "relay types == extension handlers",
      "diff: " + str(known ^ handlers) if known != handlers else
      str(len(known)) + " types")
# Relay-native subcommands (no extension command type): sessions/
# cancel/watch/pack-verify, plus multi-agent lite agent-* (/agents/*).
cli_subs = set(re.findall(r'add_parser\("([\w-]+)"', client)) - {
    "sessions", "cancel", "watch", "pack-verify",
    "agent-task-create", "agent-task-claim", "agent-task-release",
    "agent-task-spend", "agent-task-verify", "agent-tasks",
    "agent-task", "agent-decisions"}
for loop in re.finditer(r"for name in \(([^)]*)\):\s*\n\s*p = sub\.add_parser\(name", client):
    cli_subs |= set(re.findall(r'"([\w-]+)"', loop.group(1)))
companion = set(re.findall(r'"(\w+)"', re.search(
    r"COMPANION_TYPES = \{(.*?)\}", relay, re.S).group(1)))
cli_types = {x.replace("-", "_") for x in cli_subs}
check(known | companion == cli_types, "CLI subcommands == relay types",
      "diff: " + str((known | companion) ^ cli_types)
      if known | companion != cli_types else "")
mcp_types = set(re.findall(r'"type": "(\w+)"', mcp))
check(known | companion <= mcp_types, "MCP covers every command type",
      "missing: " + str(sorted((known | companion) - mcp_types))
      if (known | companion) - mcp_types else "")

# 6. every args.X read in bridge.py main() is declared in argparse
declared = set(re.findall(r'dest="(\w+)"', client))
declared |= {a.replace("-", "_") for a in
             re.findall(r'add_argument\("--([\w-]+)"', client)}
read = set(re.findall(r"args\.(\w+)", client))
missing = sorted(r for r in read - declared
                 if r not in ("sub",))
check(not missing, "bridge.py: every args.* read is declared",
      "undeclared: " + ", ".join(missing) if missing else "")

# 7. worker fetches are bounded (no unbounded relay/localhost fetch)
for pat, label in ((r'fetch\(cfg\.relayUrl \+ "/poll"', "poll fetch"),
                   (r'fetch\(cfg\.relayUrl \+ "/result"', "result fetch"),
                   (r'fetch\(CLASH_API', "clash fetch"),
                   (r'fetch\("https://api\.ipify', "ipify fetch")):
    m = re.search(pat, bg)
    seg = bg[m.start():m.start() + 220] if m else ""
    check(bool(m) and "AbortSignal.timeout" in seg, label + " has a timeout")

print()
if fails:
    print("QA GATE: FAIL (" + str(len(fails)) + " blockers)")
    sys.exit(1)
print("QA GATE: PASS" + (" (" + str(len(warns)) + " warnings)" if warns else ""))
