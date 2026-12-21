#!/usr/bin/env python3
"""Client CLI for the Agent Inspecto (v3.6.0).

Legacy form (unchanged from v1):
  python3 bridge.py --origin phongvu.vn --code "return document.title"

Subcommands (v2):
  python3 bridge.py eval         --origin HOST --code JS [--tab-id N] [--url-substring S]
  python3 bridge.py tabs
  python3 bridge.py tabs-create --url URL [--background] [--window-id N]
  python3 bridge.py netlog       --origin HOST [--filter SUBSTR] [--limit N]
  python3 bridge.py netlog-start --origin HOST
  python3 bridge.py netlog-stop  --origin HOST
  python3 bridge.py consolelog   --origin HOST [--limit N]
  python3 bridge.py snapshot     --origin HOST
  python3 bridge.py cookies      --domain DOMAIN [--reveal]
  python3 bridge.py cookie-set   --url URL --name N --value V [--domain D] [--path P]
                                 [--secure] [--http-only] [--same-site S] [--expires EPOCH]
  python3 bridge.py cookie-delete --url URL --name N
  python3 bridge.py intercept    --origin HOST --url-pattern GLOB --action modify|block|pass
                                 [--modify-headers JSON] [--modify-body TEXT]
  python3 bridge.py replay       --origin HOST --url URL [--method M]
  python3 bridge.py storage      --origin HOST
  python3 bridge.py har          --origin HOST [--filter SUBSTR] [--out FILE.har]
  python3 bridge.py sysinfo
                                 [--headers JSON] [--body TEXT]

Targeting: every tab command accepts --origin, --tab-id or
--url-substring (the extension resolves tabId first, then substring,
then origin).

Env:
  BRIDGE_URL    relay base URL (default http://127.0.0.1:8791)
  BRIDGE_TOKEN  one of the relay tokens (required)

Exit codes: 0 = command ok, 1 = command ran but returned an error,
2 = relay unreachable, refused (401/403), or timeout.
"""
import argparse
import json
import os
import sys
import time
import http.client
import urllib.error
import urllib.parse
import urllib.request

VERSION = "3.10.1"


_CONNS = {}


def request(method, url, token, body=None, timeout=30):
    """One HTTP request over a cached keep-alive connection.

    Reusing the connection for POST /cmd + the result long-poll
    removes a TCP+TLS handshake per hop (the relay speaks HTTP/1.1
    with Content-Length everywhere). A stale cached connection is
    retried once on a fresh one; HTTP errors raise RuntimeError.
    """
    parts = urllib.parse.urlsplit(url)
    key = (parts.scheme, parts.hostname, parts.port)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-Bridge-Token": token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    last = None
    for attempt in range(2):
        conn = _CONNS.get(key)
        reused = conn is not None
        if conn is None:
            cls = (http.client.HTTPSConnection if parts.scheme == "https"
                   else http.client.HTTPConnection)
            conn = cls(parts.hostname, parts.port, timeout=timeout)
            _CONNS[key] = conn
        try:
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            conn.request(method, path, body=data, headers=headers)
            res = conn.getresponse()
            raw = res.read()
            if res.status >= 400:
                raise RuntimeError("relay HTTP " + str(res.status) + ": "
                                   + raw.decode("utf-8", "replace"))
            return json.loads(raw.decode("utf-8"))
        except RuntimeError:
            raise
        except Exception as e:
            last = e
            _CONNS.pop(key, None)
            try:
                conn.close()
            except Exception:
                pass
            if not reused:
                raise
    raise last

INSTANCE = None


def run_command(base, token, payload, timeout):
    """POST a typed command and poll for its result. Returns (exit, dict)."""
    if INSTANCE:
        payload.setdefault("instance", INSTANCE)
    try:
        posted = request("POST", base + "/cmd", token, payload)
    except Exception as e:
        return 2, {"error": "could not post command: " + str(e)}
    cid = posted["id"]
    deadline = time.time() + timeout + 30  # poll grace over command timeout
    while time.time() < deadline:
        wait = max(0.0, min(25.0, deadline - time.time()))
        started = time.time()
        try:
            # Long-poll: relay parks until done/cancelled (notify),
            # so a short command returns in one round trip instead
            # of waiting out a fixed 1s poll interval.
            res = request("GET", base + "/result/" + cid
                          + "?wait=" + str(wait), token,
                          timeout=wait + 10)
        except Exception as e:
            return 2, {"error": "poll failed: " + str(e)}
        if res.get("status") == "done":
            return (0 if res.get("ok") else 1), res
        if res.get("status") == "cancelled":
            return 1, res
        # Old relay without ?wait answers pending instantly; pace
        # re-polls at 50ms so we neither spin nor add a 1s floor.
        elapsed = time.time() - started
        if elapsed < 0.05:
            time.sleep(0.05 - elapsed)
    return 2, {"status": "timeout", "id": cid}


def emit(code, res):
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return code


def target_args(p):
    p.add_argument("--origin", help="Origin or host pattern, e.g. phongvu.vn")
    p.add_argument("--tab-id", type=int, help="Target this exact tab id")
    p.add_argument("--url-substring", help="Target the most recent tab whose URL contains this")


def target_payload(args):
    payload = {}
    if getattr(args, "origin", None):
        payload["originPattern"] = args.origin
    if getattr(args, "tab_id", None) is not None:
        payload["tabId"] = args.tab_id
    if getattr(args, "url_substring", None):
        payload["urlSubstring"] = args.url_substring
    return payload


def build_parser():
    ap = argparse.ArgumentParser(
        description="Agent Inspecto client v" + VERSION +
        ". With no subcommand, --origin/--code run page JS (v1 form).")
    sub = ap.add_subparsers(dest="command")

    p = sub.add_parser("eval", help="run JS in a tab (same as the legacy form)")
    target_args(p)
    p.add_argument("--code", required=True, help="JS function body; return sends a value back")
    p.add_argument("--timeout", type=int, default=90)

    p = sub.add_parser("tabs", help="list all open tabs")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("tabs-create", help="open a new tab at an http(s) URL")
    p.add_argument("--url", required=True, help="http(s) URL to open")
    p.add_argument("--background", action="store_true",
                   help="open without focusing (default: the new tab is active)")
    p.add_argument("--window-id", type=int, help="window to open the tab in")
    p.add_argument("--timeout", type=int, default=30)

    for name in ("netlog", "netlog-start", "netlog-stop", "consolelog", "snapshot"):
        p = sub.add_parser(name, help=name + " on a tab")
        target_args(p)
        p.add_argument("--timeout", type=int, default=60)
        if name == "netlog":
            p.add_argument("--filter", help="only entries whose URL contains this")
            p.add_argument("--limit", type=int, help="max entries (newest last)")
            p.add_argument("--reveal-secrets", action="store_true",
                           help="include raw Cookie/Authorization headers "
                                "(default: redacted; exported sessions "
                                "replay until revoked)")
        if name == "consolelog":
            p.add_argument("--limit", type=int, help="max entries (newest last)")

    p = sub.add_parser("cookies", help="list cookies for a domain (metadata only)")
    p.add_argument("--domain", required=True)
    p.add_argument("--reveal", action="store_true",
                   help="include cookie VALUES (default: metadata only)")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("cookie-set", help="set one cookie")
    p.add_argument("--url", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--value", required=True)
    p.add_argument("--domain")
    p.add_argument("--path")
    p.add_argument("--secure", action="store_true")
    p.add_argument("--http-only", action="store_true")
    p.add_argument("--same-site", choices=["unspecified", "no_restriction", "lax", "strict"])
    p.add_argument("--expires", type=float, help="expirationDate as epoch seconds")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("cookie-delete", help="delete one cookie")
    p.add_argument("--url", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("intercept", help="one-shot interception of the next matching request")
    target_args(p)
    p.add_argument("--url-pattern", required=True,
                   help="Fetch urlPattern glob; a plain substring is wrapped in *...*")
    p.add_argument("--action", required=True, choices=["modify", "block", "pass"])
    p.add_argument("--modify-headers",
                   help="JSON object of header changes for action=modify (null value removes)")
    p.add_argument("--modify-body", help="replacement request body for action=modify")
    p.add_argument("--timeout", type=int, default=120,
                   help="arm window in seconds (default 120)")

    p = sub.add_parser("storage", help="inspect local/session storage, IndexedDB and Cache Storage")
    target_args(p)
    p.add_argument("--reveal-secrets", action="store_true",
                   help="include raw token-like storage values "
                        "(default: redacted)")
    p.add_argument("--timeout", type=int, default=60)

    p = sub.add_parser("har", help="export the capture buffer as HAR 1.2")
    target_args(p)
    p.add_argument("--filter", help="only entries whose URL contains this")
    p.add_argument("--reveal-secrets", action="store_true",
                   help="include raw Cookie/Authorization headers "
                        "(default: redacted)")
    p.add_argument("--out", help="write the HAR JSON to this file instead of stdout")
    p.add_argument("--timeout", type=int, default=60)

    p = sub.add_parser("egress", help="show the browser's current egress IP and proxy state")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("proxy", help="control the Egress Engine gateway proxy")
    p.add_argument("--action", required=True, choices=["on", "off", "status", "lane"])
    p.add_argument("--lane", choices=["exit-vm", "direct"], help="lane for --action lane")
    p.add_argument("--timeout", type=int, default=120,
                   help="on/lane orchestrate Wand gateway start + exit-IP "
                        "verify in the extension (default 120)")

    p = sub.add_parser("sysinfo", help="detect the browser stack the extension runs on")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("rules", help="manage persistent intercept rules")
    p.add_argument("action", choices=["list", "add", "remove", "enable", "disable", "clear"])
    p.add_argument("--id", help="rule id (remove/enable/disable)")
    p.add_argument("--pattern", help="URL substring or *glob* (add)")
    p.add_argument("--stage", choices=["request", "response"], default="request")
    p.add_argument("--rule-action", dest="rule_action",
                   choices=["modify", "block", "mock", "modify-response"], default="modify")
    p.add_argument("--headers", help="JSON object of headers (add)")
    p.add_argument("--body", help="body for mock/modify (add)")
    p.add_argument("--status", type=int, help="status for mock/modify-response (add)")
    p.add_argument("--name", help="rule name (add)")
    p.add_argument("--timeout", type=int, default=30)
    target_args(p)

    p = sub.add_parser("pack", help="build an evidence pack from a tab and write a case folder")
    target_args(p)
    p.add_argument("--out", help="output folder (default ./inspecto-pack-<timestamp>)")
    p.add_argument("--timeout", type=int, default=90)

    p = sub.add_parser("scan", help="one-shot recon: stack hints, storage, cookies, capture counts")
    target_args(p)
    p.add_argument("--timeout", type=int, default=45)

    # Tier 1+ generic commands: target args + --params JSON. The loop
    # tuple is also what qa_gate reads for CLI/relay type parity.
    for name in ("tabs-close", "tabs-activate", "focus",
                 "ax-snapshot", "click-ref", "type-ref", "select-ref", "wait-for", "dialog", "upload", "download", "screenshot",
                 "needs-hand", "session-check", "ws-send", "capture-extra", "macro-record", "macro-replay",
                 "vault", "vault-fill", "autobuy", "bola", "profile-seed", "session-recover", "screenshot-marks", "click-mark",
                 "companion-exec", "companion-job", "companion-file", "companion-lab", "companion-sysinfo",
                 "cdp", "api-map", "framework-probe", "re-probe", "timeline", "security-audit",
                 "intent-login", "intent-fill-form", "intent-paginate", "intent-extract-table",
                 "tab-proxy", "watcher", "redteam-probe", "authz-watch",
                 "injection-scan", "ai-probe", "race-burst",
                 "parser-probe", "companion-oast", "companion-race",
                 "companion-parser", "excavate", "triage", "scope-import",
                 "companion-tools", "companion-cron", "integrity-check", "api-gate",
                 "exec-monitor", "pattern-pack", "toolchain-plan",
                 "lab-telemetry", "capability-registry", "compile-plan", "companion-recon",
                 "ws-page", "batch", "fp-eval", "lightfuzz",
                 "diff-oracle", "replay-compile", "verifier-kill",
                 "seed-distill", "invariant-mine", "otp-fill", "magic-link",
                 "otp-sms", "print-pdf", "device-emulate", "hand-queue",
                 "version-check", "companion-profile",
                 "companion-download", "companion-otp-sms", "companion-proxy"):
        p = sub.add_parser(name, help=name + " (Tier 1 reliability)")
        target_args(p)
        p.add_argument("--params", help="JSON object of command params")
        long_cmds = {"companion-proxy": 120,
                     "companion-recon": 900, "companion-job": 900,
                     "companion-exec": 600, "companion-tools": 900,
                     "companion-race": 300, "companion-parser": 300,
                     "race-burst": 300, "bola": 300, "ai-probe": 300, "re-probe": 180,
                     "redteam-probe": 300, "lightfuzz": 600, "macro-replay": 300,
                     "wait-for": 180, "needs-hand": 600, "otp-fill": 240,
                     "magic-link": 240, "otp-sms": 240,
                     "companion-otp-sms": 240}
        p.add_argument("--timeout", type=int,
                       default=long_cmds.get(name, 60))

    p = sub.add_parser("cancel", help="cancel a queued/acked command by id")
    p.add_argument("--id", required=True, help="command id to cancel")
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("watch", help="stream relay feed events (SSE)")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("pack-verify", help="verify a pack.json sha256-chain signature")
    p.add_argument("--file", required=True, help="path to pack.json")

    p = sub.add_parser("sessions", help="list live extension instances (A/B)")
    p.add_argument("--timeout", type=int, default=15)

    # Multi-agent lite (relay-native, no extension command): exactly
    # two roles, coordinator + verifier. See relay /agents/*.
    p = sub.add_parser("agent-task-create",
                       help="coordinator creates a task with per-role budgets")
    p.add_argument("--title", required=True)
    p.add_argument("--decided-by", required=True,
                   help="coordinator identity (decided_by audit)")
    p.add_argument("--id", help="task id (default: generated)")
    p.add_argument("--budget-coordinator", type=int)
    p.add_argument("--budget-verifier", type=int)
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("agent-task-claim",
                       help="coordinator claim-once lease on a task")
    p.add_argument("--task-id", required=True)
    p.add_argument("--decided-by", required=True)
    p.add_argument("--ttl-sec", type=int, help="lease TTL seconds")
    p.add_argument("--renew", action="store_true",
                   help="extend a live lease instead of claiming")
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("agent-task-release",
                       help="coordinator releases the task lease")
    p.add_argument("--task-id", required=True)
    p.add_argument("--decided-by", required=True)
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("agent-task-spend",
                       help="spend per-role task budget units")
    p.add_argument("--task-id", required=True)
    p.add_argument("--role", required=True,
                   choices=["coordinator", "verifier"])
    p.add_argument("--decided-by", required=True)
    p.add_argument("--units", type=int, required=True)
    p.add_argument("--purpose")
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("agent-task-verify",
                       help="verifier rechecks a pack receipt; only "
                            "this grants the proven label")
    p.add_argument("--task-id", required=True)
    p.add_argument("--decided-by", required=True,
                   help="verifier identity (must differ from coordinator)")
    p.add_argument("--file", required=True, help="path to pack.json")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("agent-tasks", help="list multi-agent tasks")
    p.add_argument("--status", choices=["open", "claimed", "proven"])
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("agent-task", help="show one multi-agent task")
    p.add_argument("--task-id", required=True)
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("agent-decisions",
                       help="decided_by audit for multi-agent tasks")
    p.add_argument("--task-id")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--timeout", type=int, default=15)

    p = sub.add_parser("replay", help="re-issue a request with fetch in the page context")
    target_args(p)
    p.add_argument("--url", required=True)
    p.add_argument("--method", default="GET")
    p.add_argument("--headers", help="JSON object of request headers")
    p.add_argument("--body", help="request body (for POST/PUT/PATCH)")
    p.add_argument("--timeout", type=int, default=60)

    ap.add_argument("--instance",
                    help="target a specific extension instance label (A/B testing)")
    # Legacy v1 form: no subcommand.
    ap.add_argument("--origin", help="(legacy) origin or host pattern")
    ap.add_argument("--code", help="(legacy) JS function body")
    ap.add_argument("--timeout", type=int, default=90,
                    help="(legacy) seconds to wait (default 90)")
    return ap


def evaluate_pack_validator(pack):
    """Validator oracle: PASS/FAIL/INCONCLUSIVE. No validator, no proven."""
    validator = pack.get("validator") or {}
    assertions = validator.get("assertions") or []
    if not assertions:
        return {"verdict": "INCONCLUSIVE", "proven": False, "results": [],
                "reason": "no validator assertions"}
    results = []
    for a in assertions:
        cur = pack
        for part in str(a.get("path", "")).split("."):
            if not isinstance(cur, (dict, list)):
                cur = None
                break
            cur = cur.get(part) if isinstance(cur, dict) else None
        op, expected = a.get("op"), a.get("value")
        if op == "exists":
            passed = cur is not None
        elif op == "equals":
            passed = cur == expected
        elif op == "contains":
            passed = cur is not None and str(expected) in str(cur)
        elif op == "status":
            passed = cur is not None and int(cur) == int(expected)
        elif op == "gte":
            passed = cur is not None and float(cur) >= float(expected)
        else:
            passed = False
        results.append({"path": a.get("path"), "op": op,
                        "expected": expected, "actual": cur,
                        "pass": passed})
    all_pass = all(r["pass"] for r in results)
    return {"verdict": "PASS" if all_pass else "FAIL",
            "proven": all_pass, "results": results}



def ground_pack_receipt(pack):
    """Independent receipt audit (room 1): recompute grounding from
    the pack's capture sections; never trust pack.receipt's verdict.
    Excerpt must occur verbatim (CRLF-normalized only) in a netlog /
    snapshot / console body - never in finding/triage/validator, so a
    claim cannot ground itself."""
    finding = pack.get("finding")
    if not finding:
        return {"verdict": "INCONCLUSIVE", "grounded": False,
                "reason": "no finding in pack", "anchor": None}
    ev = finding.get("evidence") or {}
    excerpt = ev.get("excerpt") or finding.get("excerpt")
    if not excerpt:
        return {"verdict": "INCONCLUSIVE", "grounded": False,
                "reason": "finding carries no evidence.excerpt",
                "anchor": None}
    needle = str(excerpt).replace("\r\n", "\n").replace("\r", "\n")
    if len(needle.strip()) < 12:
        return {"verdict": "INCONCLUSIVE", "grounded": False,
                "reason": "excerpt shorter than 12 chars",
                "anchor": None}
    bodies = []
    for i, e in enumerate((pack.get("netlog") or {}).get("entries") or []):
        for field in ("responseBody", "bodyPreview", "body"):
            if isinstance(e.get(field), str) and e[field]:
                bodies.append(("netlog", i, e.get("url"), e[field]))
                break
    snap = pack.get("snapshot") or {}
    for field in ("html", "text", "bodyPreview"):
        if isinstance(snap.get(field), str) and snap[field]:
            bodies.append(("snapshot", None,
                           (pack.get("tab") or {}).get("url"), snap[field]))
            break
    for i, e in enumerate((pack.get("console") or {}).get("entries") or []):
        text = e.get("text") or e.get("message")
        if isinstance(text, str) and text:
            bodies.append(("console", i, e.get("url"), text))
    want_url = ev.get("url") or ev.get("sourceUrl")
    want_source = ev.get("source")
    searched = 0
    for source, index, url, body in bodies:
        if want_source and source != want_source:
            continue
        if want_url and url != want_url:
            continue
        searched += 1
        haystack = body.replace("\r\n", "\n").replace("\r", "\n")
        offset = haystack.find(needle)
        if offset != -1:
            line = haystack[:offset].count("\n") + 1
            return {"verdict": "PASS", "grounded": True,
                    "reason": "excerpt verbatim in " + source + " body",
                    "anchor": {"source": source, "index": index,
                               "url": url, "offset": offset,
                               "lineStart": line,
                               "lineEnd": line + needle.count("\n")}}
    return {"verdict": "FAIL", "grounded": False,
            "reason": "excerpt not found verbatim in %d evidence "
                      "bodies" % searched, "anchor": None}


def agent_call(base, token, method, path, body, timeout):
    """Relay-native /agents/* call. Returns (exit, dict): 0 ok,
    1 relay verdict (409 claim/budget, 403 role, 404 task),
    2 transport/auth failure."""
    try:
        return 0, request(method, base + path, token, body,
                          timeout=timeout)
    except RuntimeError as e:
        text = str(e)
        # request() raises "relay HTTP <status>: <json body>".
        status = None
        payload = {"error": text}
        if text.startswith("relay HTTP "):
            head, _, tail = text.partition(": ")
            try:
                status = int(head.rsplit(" ", 1)[1])
                payload = json.loads(tail)
            except Exception:
                pass
        return (1 if status in (400, 403, 404, 409, 413) else 2), payload
    except Exception as e:
        return 2, {"error": "agents call failed: " + str(e)}


def main():
    global INSTANCE
    args = build_parser().parse_args()
    INSTANCE = getattr(args, "instance", None)
    base = os.environ.get("BRIDGE_URL", "http://127.0.0.1:8791").rstrip("/")
    token = os.environ.get("BRIDGE_TOKEN", "")
    if not token and getattr(args, "command", None) != "pack-verify":
        print(json.dumps({"error": "BRIDGE_TOKEN env not set"}))
        return 2

    cmd = args.command
    if cmd is None:
        # Legacy v1 invocation: --origin/--code at the top level.
        if not args.origin or not args.code:
            print(json.dumps({"error": "give a subcommand, or --origin and --code"}))
            return 2
        payload = {"type": "eval", "originPattern": args.origin,
                   "code": args.code, "timeout": args.timeout}
        code_, res = run_command(base, token, payload, args.timeout)
        return emit(code_, res)

    if cmd == "eval":
        payload = {"type": "eval", "code": args.code, "timeout": args.timeout}
        payload.update(target_payload(args))
    elif cmd == "tabs":
        payload = {"type": "tabs", "timeout": args.timeout}
    elif cmd == "tabs-create":
        params = {"url": args.url, "active": not args.background}
        if args.window_id is not None:
            params["windowId"] = args.window_id
        payload = {"type": "tabs_create", "timeout": args.timeout,
                   "params": params}
    elif cmd in ("netlog", "netlog-start", "netlog-stop", "consolelog", "snapshot"):
        ctype = {"netlog-start": "netlog_start", "netlog-stop": "netlog_stop"}.get(cmd, cmd)
        payload = {"type": ctype, "timeout": args.timeout}
        payload.update(target_payload(args))
        params = {}
        if getattr(args, "filter", None):
            params["filter"] = args.filter
        if getattr(args, "limit", None):
            params["limit"] = args.limit
        if getattr(args, "reveal_secrets", False):
            params["revealSecrets"] = True
            params["confirmSessionExport"] = True
        if params:
            payload["params"] = params
    elif cmd == "cookies":
        payload = {"type": "cookies", "timeout": args.timeout,
                   "params": {"domain": args.domain,
                              "reveal": bool(args.reveal),
                              # --reveal on the CLI is the explicit
                              # session-export confirmation.
                              "confirmSessionExport": bool(args.reveal)}}
    elif cmd == "cookie-set":
        params = {"url": args.url, "name": args.name, "value": args.value}
        if args.domain:
            params["domain"] = args.domain
        if args.path:
            params["path"] = args.path
        if args.secure:
            params["secure"] = True
        if args.http_only:
            params["httpOnly"] = True
        if args.same_site:
            params["sameSite"] = args.same_site
        if args.expires:
            params["expirationDate"] = args.expires
        payload = {"type": "cookie_set", "timeout": args.timeout, "params": params}
    elif cmd == "cookie-delete":
        payload = {"type": "cookie_delete", "timeout": args.timeout,
                   "params": {"url": args.url, "name": args.name}}
    elif cmd == "intercept":
        params = {"urlPattern": args.url_pattern, "action": args.action}
        if args.modify_headers:
            try:
                params["modifyHeaders"] = json.loads(args.modify_headers)
            except Exception as e:
                print(json.dumps({"error": "--modify-headers is not valid JSON: " + str(e)}))
                return 2
        if args.modify_body is not None:
            params["modifyBody"] = args.modify_body
        payload = {"type": "intercept", "timeout": args.timeout, "params": params}
        payload.update(target_payload(args))
        # Wait a little longer than the arm window so the result can land.
        code_, res = run_command(base, token, payload, args.timeout + 15)
        return emit(code_, res)
    elif cmd == "egress":
        payload = {"type": "egress", "timeout": args.timeout}
    elif cmd == "proxy":
        params = {"action": args.action}
        if getattr(args, "lane", None):
            params["lane"] = args.lane
        payload = {"type": "proxy", "timeout": args.timeout, "params": params}
    elif cmd in ("storage", "sysinfo"):
        payload = {"type": cmd, "timeout": args.timeout}
        if getattr(args, "reveal_secrets", False):
            payload["params"] = {"revealSecrets": True,
                                 "confirmSessionExport": True}
        payload.update(target_payload(args))
    elif cmd == "har":
        payload = {"type": "har", "timeout": args.timeout}
        payload.update(target_payload(args))
        har_params = {}
        if getattr(args, "filter", None):
            har_params["filter"] = args.filter
        if getattr(args, "reveal_secrets", False):
            har_params["revealSecrets"] = True
            har_params["confirmSessionExport"] = True
        if har_params:
            payload["params"] = har_params
        code_, res = run_command(base, token, payload, args.timeout)
        if code_ == 0 and getattr(args, "out", None):
            har = (res.get("result") or {}).get("har")
            if har is not None:
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(har, f, ensure_ascii=False, indent=2)
                return emit(0, {"written": args.out,
                                "entries": len(har.get("log", {}).get("entries", []))})
        return emit(code_, res)
    elif cmd == "replay":
        params = {"url": args.url, "method": args.method}
        if args.headers:
            try:
                params["headers"] = json.loads(args.headers)
            except Exception as e:
                print(json.dumps({"error": "--headers is not valid JSON: " + str(e)}))
                return 2
        if args.body is not None:
            params["body"] = args.body
        payload = {"type": "replay", "timeout": args.timeout, "params": params}
        payload.update(target_payload(args))
    elif cmd == "rules":
        params = {"action": {"enable": "set_enabled", "disable": "set_enabled"}.get(args.action, args.action)}
        if args.action in ("enable", "disable"):
            params["id"] = args.id
            params["enabled"] = args.action == "enable"
        if args.action == "remove":
            params["id"] = args.id
        if args.action == "add":
            rule = {"pattern": args.pattern, "stage": args.stage,
                    "action": args.rule_action, "name": args.name}
            if args.headers:
                try:
                    rule["headers"] = json.loads(args.headers)
                except Exception as e:
                    print(json.dumps({"error": "--headers is not valid JSON: " + str(e)}))
                    return 2
            if args.body is not None:
                rule["body"] = args.body
            if args.status is not None:
                rule["status"] = args.status
            params["rule"] = rule
        payload = {"type": "rules", "timeout": args.timeout, "params": params}
        payload.update(target_payload(args))
    elif cmd == "scan":
        payload = {"type": "scan", "timeout": args.timeout}
        payload.update(target_payload(args))
    elif cmd in ("tabs-close", "tabs-activate", "focus",
                 "ax-snapshot", "click-ref", "type-ref", "select-ref", "wait-for", "dialog", "upload", "download", "screenshot",
                 "needs-hand", "session-check", "ws-send", "capture-extra", "macro-record", "macro-replay",
                 "vault", "vault-fill", "autobuy", "bola", "profile-seed", "session-recover", "screenshot-marks", "click-mark",
                 "companion-exec", "companion-job", "companion-file", "companion-lab", "companion-sysinfo",
                 "cdp", "api-map", "framework-probe", "re-probe", "timeline", "security-audit",
                 "intent-login", "intent-fill-form", "intent-paginate", "intent-extract-table",
                 "tab-proxy", "watcher", "redteam-probe", "authz-watch",
                 "injection-scan", "ai-probe", "race-burst",
                 "parser-probe", "companion-oast", "companion-race",
                 "companion-parser", "excavate", "triage", "scope-import",
                 "companion-tools", "companion-cron", "integrity-check", "api-gate",
                 "exec-monitor", "pattern-pack", "toolchain-plan",
                 "lab-telemetry", "capability-registry", "compile-plan", "companion-recon",
                 "ws-page", "batch", "fp-eval", "lightfuzz",
                 "diff-oracle", "replay-compile", "verifier-kill",
                 "seed-distill", "invariant-mine", "otp-fill", "magic-link",
                 "otp-sms", "print-pdf", "device-emulate", "hand-queue",
                 "version-check", "companion-profile",
                 "companion-download", "companion-otp-sms", "companion-proxy"):
        params = {}
        if getattr(args, "params", None):
            try:
                params = json.loads(args.params)
            except Exception as e:
                print(json.dumps({"error": "--params is not valid JSON: " + str(e)}))
                return 2
            if not isinstance(params, dict):
                print(json.dumps(
                    {"error": "--params must be a JSON object"}))
                return 2
        if cmd in ("companion-recon", "companion-job", "companion-exec",
                   "companion-tools"):
            params.setdefault("timeout", args.timeout)
        if cmd == "hand-queue" and not params.get("action") \
                and not params.get("message"):
            # Bare `hand-queue` means list (the extension default);
            # say so explicitly instead of relying on every layer
            # defaulting the same way. list/resolve never need a
            # message - only create does.
            params["action"] = "list"
        payload = {"type": cmd.replace("-", "_"), "timeout": args.timeout,
                   "params": params}
        payload.update(target_payload(args))
    elif cmd == "cancel":
        try:
            res = request("POST", base + "/cancel", token,
                          {"id": args.id}, timeout=args.timeout)
        except Exception as e:
            print(json.dumps({"error": "cancel failed: " + str(e)}))
            return 2
        return emit(0, res)
    elif cmd == "watch":
        req = urllib.request.Request(base + "/events", method="GET")
        req.add_header("X-Bridge-Token", token)
        try:
            with urllib.request.urlopen(req, timeout=args.timeout) as res:
                for line in res:
                    text = line.decode("utf-8", "replace").rstrip()
                    if text.startswith("data: "):
                        print(text[6:], flush=True)
        except Exception as e:
            print(json.dumps({"error": "watch ended: " + str(e)}))
            return 0
        return 0
    elif cmd == "pack-verify":
        import hashlib as _hashlib
        with open(args.file, encoding="utf-8") as fh:
            pack = json.load(fh)
        sig = pack.get("signature") or {}
        chain = "inspecto-pack-v1"
        sections = ("tab", "netlog", "console", "storage",
                    "cookies", "snapshot", "rules")
        if "timeline" in pack:
            sections = ("tab", "netlog", "console", "storage",
                        "cookies", "snapshot", "timeline", "rules")
        for extra in ("excavate", "triage", "coverage"):
            if extra in pack:
                sections = sections + (extra,)
        if "validator" in pack:
            sections = sections + ("validator",)
        for extra in ("finding", "receipt"):
            if extra in pack:
                sections = sections + (extra,)
        for section in sections:
            canonical = json.dumps(pack.get(section),
                                   separators=(",", ":"),
                                   ensure_ascii=False)
            chain = _hashlib.sha256(
                (chain + ":" + section + ":" + canonical).encode()
            ).hexdigest()
        ok = bool(sig.get("chain")) and chain == sig.get("chain")
        validator = evaluate_pack_validator(pack)
        triage = pack.get("triage") or {}
        coverage = pack.get("coverage") or {}
        gate_blocked = triage.get("verdict") == "FAIL" or \
            coverage.get("verdict") == "FAIL"
        receipt = ground_pack_receipt(pack)
        claimed = (pack.get("receipt") or {}).get("verdict")
        receipt_mismatch = bool(claimed) and claimed != receipt["verdict"]
        # Fail-closed: a pack carrying a finding is proven only with
        # an independently grounded receipt.
        receipt_blocked = bool(pack.get("finding")) and \
            receipt["verdict"] != "PASS"
        return emit(0 if ok else 1,
                    {"ok": ok, "algo": sig.get("algo"),
                     "signedAt": sig.get("signedAt"),
                     "validator": validator,
                     "triageVerdict": triage.get("verdict"),
                     "coverageVerdict": coverage.get("verdict"),
                     "receipt": receipt,
                     "receiptMismatch": receipt_mismatch,
                     "proven": bool(ok and validator["proven"]
                                    and not gate_blocked
                                    and not receipt_blocked),
                     "note": "no validator, no proven label; a finding "
                             "also needs a grounded receipt excerpt; "
                             "canonical "
                             "JSON matches JS JSON.stringify for pack "
                             "section shapes"})
    elif cmd == "sessions":
        try:
            res = request("GET", base + "/sessions", token, timeout=args.timeout)
        except Exception as e:
            print(json.dumps({"error": "sessions failed: " + str(e)}))
            return 2
        return emit(0, res)
    elif cmd in ("agent-task-create", "agent-task-claim",
                 "agent-task-release", "agent-task-spend",
                 "agent-task-verify", "agent-tasks", "agent-task",
                 "agent-decisions"):
        if cmd == "agent-task-create":
            body = {"title": args.title, "decided_by": args.decided_by}
            if args.id:
                body["id"] = args.id
            budget = {}
            if args.budget_coordinator is not None:
                budget["coordinator"] = args.budget_coordinator
            if args.budget_verifier is not None:
                budget["verifier"] = args.budget_verifier
            if budget:
                body["budget"] = budget
            code_, res = agent_call(base, token, "POST", "/agents/tasks",
                                    body, args.timeout)
        elif cmd == "agent-task-claim":
            body = {"taskId": args.task_id,
                    "decided_by": args.decided_by}
            if args.ttl_sec is not None:
                body["ttlSec"] = args.ttl_sec
            if args.renew:
                body["renew"] = True
            code_, res = agent_call(base, token, "POST",
                                    "/agents/tasks/claim", body,
                                    args.timeout)
        elif cmd == "agent-task-release":
            code_, res = agent_call(
                base, token, "POST", "/agents/tasks/release",
                {"taskId": args.task_id,
                 "decided_by": args.decided_by}, args.timeout)
        elif cmd == "agent-task-spend":
            body = {"taskId": args.task_id, "role": args.role,
                    "decided_by": args.decided_by, "units": args.units}
            if args.purpose:
                body["purpose"] = args.purpose
            code_, res = agent_call(base, token, "POST",
                                    "/agents/tasks/spend", body,
                                    args.timeout)
        elif cmd == "agent-task-verify":
            with open(args.file, encoding="utf-8") as fh:
                pack = json.load(fh)
            code_, res = agent_call(
                base, token, "POST", "/agents/tasks/verify",
                {"taskId": args.task_id,
                 "decided_by": args.decided_by, "pack": pack},
                args.timeout)
            # A completed recheck that does not prove is a verdict,
            # not a success: exit 1 so scripts cannot miss it.
            if code_ == 0 and not res.get("proven"):
                code_ = 1
        elif cmd == "agent-tasks":
            qs = "?limit=" + str(args.limit)
            if args.status:
                qs += "&status=" + args.status
            code_, res = agent_call(base, token, "GET",
                                    "/agents/tasks" + qs, None,
                                    args.timeout)
        elif cmd == "agent-task":
            code_, res = agent_call(base, token, "GET",
                                    "/agents/tasks/" + args.task_id,
                                    None, args.timeout)
        else:  # agent-decisions
            qs = "?limit=" + str(args.limit)
            if args.task_id:
                qs += "&taskId=" + args.task_id
            code_, res = agent_call(base, token, "GET",
                                    "/agents/decisions" + qs, None,
                                    args.timeout)
        return emit(code_, res)
    elif cmd == "pack":
        payload = {"type": "pack", "timeout": args.timeout}
        payload.update(target_payload(args))
        code_, res = run_command(base, token, payload, args.timeout)
        if code_ == 0:
            pack = res.get("result") or {}
            out_dir = args.out or ("inspecto-pack-" + time.strftime("%Y%m%d-%H%M%S"))
            os.makedirs(out_dir, exist_ok=True)
            with open(os.path.join(out_dir, "pack.json"), "w", encoding="utf-8") as f:
                json.dump(pack, f, ensure_ascii=False, indent=2)
            snap = pack.get("snapshot") or {}
            if snap.get("html"):
                with open(os.path.join(out_dir, "page.html"), "w", encoding="utf-8") as f:
                    f.write(snap["html"])
            if snap.get("screenshot"):
                import base64 as _b64
                data = snap["screenshot"].split(",", 1)[-1]
                with open(os.path.join(out_dir, "screenshot.png"), "wb") as f:
                    f.write(_b64.b64decode(data))
            net = pack.get("netlog") or {}
            lines = ["# Inspecto evidence pack", "",
                     "- Tab: " + str((pack.get("tab") or {}).get("url")),
                     "- Title: " + str((pack.get("tab") or {}).get("title")),
                     "- Generated: " + str(pack.get("generatedAt")),
                     "- Egress: " + json.dumps(pack.get("egress")),
                     "- HTTP entries: " + str(len(net.get("entries", []))),
                     "- Console entries: " + str(len((pack.get("console") or {}).get("entries", []))),
                     "- Cookies (metadata): " + str((pack.get("cookies") or {}).get("count")),
                     "- Active rules: " + str(len(pack.get("rules") or [])),
                     "- Excavated events: " + str(
                         (pack.get("excavate") or {}).get("stats", {})
                         .get("eventsEmitted", 0)),
                     "- Triage verdict: " + str(
                         (pack.get("triage") or {}).get("verdict")),
                     "- Coverage verdict: " + str(
                         (pack.get("coverage") or {}).get("verdict")),
                     "- Receipt verdict: " + str(
                         (pack.get("receipt") or {}).get("verdict")),
                     "- Proven: " + str(pack.get("proven")), ""]
            with open(os.path.join(out_dir, "SUMMARY.md"), "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            return emit(0, {"written": out_dir,
                            "files": sorted(os.listdir(out_dir))})
        return emit(code_, res)
    else:  # argparse prevents this
        print(json.dumps({"error": "unknown subcommand: " + str(cmd)}))
        return 2

    code_, res = run_command(base, token, payload, args.timeout)
    return emit(code_, res)


if __name__ == "__main__":
    sys.exit(main())
