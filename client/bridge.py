#!/usr/bin/env python3
"""Client CLI for the Agent Inspecto (v3.2.12).

Legacy form (unchanged from v1):
  python3 bridge.py --origin example.com --code "return document.title"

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
  BRIDGE_CA_CERT / BRIDGE_TLS_INSECURE=1
                for an https relay with a self-signed certificate

Exit codes: 0 = command ok, 1 = command ran but returned an error,
2 = relay unreachable, refused (401/403), or timeout.
"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

VERSION = "3.2.12"

def _ssl_context():
    """TLS for an https relay: BRIDGE_CA_CERT pins a cert file (the
    relay's self-signed cert works), BRIDGE_TLS_INSECURE=1 skips
    verification for a self-signed relay you control."""
    ca = os.environ.get("BRIDGE_CA_CERT", "")
    if ca:
        return ssl.create_default_context(cafile=ca)
    if os.environ.get("BRIDGE_TLS_INSECURE", "").strip().lower() in (
            "1", "true", "yes", "on"):
        return ssl._create_unverified_context()
    return None


SSL_CONTEXT = _ssl_context()


def request(method, url, token, body=None, timeout=30):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("X-Bridge-Token", token)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CONTEXT) as res:
            return json.loads(res.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        raise RuntimeError("relay HTTP " + str(e.code) + ": " + detail) from e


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
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            res = request("GET", base + "/result/" + cid, token)
        except Exception as e:
            return 2, {"error": "poll failed: " + str(e)}
        if res.get("status") == "done":
            return (0 if res.get("ok") else 1), res
        time.sleep(1)
    return 2, {"status": "timeout", "id": cid}


def emit(code, res):
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return code


def target_args(p):
    p.add_argument("--origin", help="Origin or host pattern, e.g. example.com")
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
    p.add_argument("--timeout", type=int, default=60)

    p = sub.add_parser("har", help="export the capture buffer as HAR 1.2")
    target_args(p)
    p.add_argument("--filter", help="only entries whose URL contains this")
    p.add_argument("--out", help="write the HAR JSON to this file instead of stdout")
    p.add_argument("--timeout", type=int, default=60)

    p = sub.add_parser("egress", help="show the browser's current egress IP and proxy state")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("proxy", help="control the Egress Engine gateway proxy")
    p.add_argument("--action", required=True, choices=["on", "off", "status", "lane"])
    p.add_argument("--lane", choices=["gateway", "direct"], help="lane for --action lane")
    p.add_argument("--timeout", type=int, default=30)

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

    p = sub.add_parser("sessions", help="list live extension instances (A/B)")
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


def main():
    global INSTANCE
    args = build_parser().parse_args()
    INSTANCE = getattr(args, "instance", None)
    base = os.environ.get("BRIDGE_URL", "http://127.0.0.1:8791").rstrip("/")
    token = os.environ.get("BRIDGE_TOKEN", "")
    if not token:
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
        if params:
            payload["params"] = params
    elif cmd == "cookies":
        payload = {"type": "cookies", "timeout": args.timeout,
                   "params": {"domain": args.domain, "reveal": bool(args.reveal)}}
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
        payload.update(target_payload(args))
    elif cmd == "har":
        payload = {"type": "har", "timeout": args.timeout}
        payload.update(target_payload(args))
        if getattr(args, "filter", None):
            payload["params"] = {"filter": args.filter}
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
    elif cmd == "sessions":
        try:
            res = request("GET", base + "/sessions", token, timeout=args.timeout)
        except Exception as e:
            print(json.dumps({"error": "sessions failed: " + str(e)}))
            return 2
        return emit(0, res)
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
                     "- Active rules: " + str(len(pack.get("rules") or [])), ""]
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
