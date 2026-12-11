#!/usr/bin/env python3
"""Agent Inspecto MCP server (stdio, zero dependencies), v3.2.10.

Speaks JSON-RPC over stdin/stdout and exposes the bridge as MCP tools,
all forwarded to the relay REST API as typed commands:

  run_page_js       {origin, code, timeout_seconds}
                    Runs `code` (an async JS function body) in the open
                    browser tab whose URL matches `origin`.
  replay_via_fetch  {origin, url, method, headers, body}
                    Re-issues a request with fetch() in the page context
                    (the page's live session) and returns status,
                    response headers and a body preview.
  netlog            {origin, filter, limit}
                    Returns captured HTTP entries and WebSocket frames
                    for the tab (starts capture on the tab if needed).
  consolelog        {origin, limit}
                    Returns captured console calls and exceptions.
  cookies           {domain, reveal}
                    Lists cookies for a domain via chrome.cookies:
                    metadata only, values included only with reveal.
  tabs              {}
                    Lists all open tabs (id, url, title, active).
  tabs_create       {url, active}
                    Opens a NEW tab at an http(s) URL and returns the
                    created tab (id, url, title, active, windowId).
  snapshot          {origin}
                    Title, URL, outerHTML (capped) and a screenshot
                    (only when the tab is the active tab of its window).

Any MCP client can use it (Codex, Muse, other agent harnesses).
Config via env:
  BRIDGE_URL    relay base URL (default http://127.0.0.1:8791)
  BRIDGE_TOKEN  one of the relay tokens (required; may be origin-scoped,
                in which case out-of-scope commands come back as errors)
  BRIDGE_CA_CERT / BRIDGE_TLS_INSECURE=1
                for an https relay with a self-signed certificate
"""
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

VERSION = "3.2.10"
BASE = os.environ.get("BRIDGE_URL", "http://127.0.0.1:8791").rstrip("/")
TOKEN = os.environ.get("BRIDGE_TOKEN", "")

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


def _target_props():
    return {
        "origin": {
            "type": "string",
            "description": "Host or origin pattern selecting the tab, e.g. example.com",
        },
        "tabId": {
            "type": "number",
            "description": "Optional exact tab id (wins over origin)",
        },
        "urlSubstring": {
            "type": "string",
            "description": "Optional: select the tab whose URL contains this",
        },
        "timeout_seconds": {
            "type": "number",
            "description": "Max seconds to wait for the result (default 90)",
            "default": 90,
        },
        "instance": {
            "type": "string",
            "description": "Optional extension instance label for A/B testing (default: any instance)",
        },
    }


TOOLS = [
    {
        "name": "run_page_js",
        "description": (
            "Run JavaScript in an open tab on the owner's browser, using "
            "the tab's live signed-in session. `code` is an async function "
            "body: use `return` to send a JSON-serializable value back, "
            "`await` is allowed, and fetch/window/document are the page's "
            "own. `origin` selects the tab by host (example.com) or full "
            "origin (https://example.com); tabId or urlSubstring can "
            "target a specific tab instead. If several tabs match, the "
            "most recently active one is used and the result names the "
            "tab. Fails with a clear error if no matching tab is open or "
            "the owner has paused the bridge."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "code": {
                    "type": "string",
                    "description": "Async JS function body to run in the page",
                },
            },
            "required": ["origin", "code"],
        },
    },
    {
        "name": "replay_via_fetch",
        "description": (
            "Re-issue an HTTP request with fetch() inside the target tab "
            "(credentials included, so the page's live session applies) "
            "and return the status, response headers and the first 20000 "
            "characters of the body. Useful for replaying a captured API "
            "call with modified headers or body."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "url": {"type": "string", "description": "Request URL (absolute or page-relative)"},
                "method": {"type": "string", "description": "HTTP method (default GET)", "default": "GET"},
                "headers": {"type": "object", "description": "Request headers as a JSON object"},
                "body": {"type": "string", "description": "Request body for POST/PUT/PATCH"},
            },
            "required": ["origin", "url"],
        },
    },
    {
        "name": "netlog",
        "description": (
            "Return the network capture buffer for the target tab: HTTP "
            "requests (method, URL, status, request/response headers, "
            "POST body, JSON/text response body) and WebSocket frames "
            "(type: ws). Capture starts automatically on the tab if it "
            "is not already running. Optional filter is a URL substring."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "filter": {"type": "string", "description": "Only entries whose URL contains this"},
                "limit": {"type": "number", "description": "Max entries to return (newest last)"},
            },
            "required": ["origin"],
        },
    },
    {
        "name": "consolelog",
        "description": (
            "Return the captured console calls (log/warn/error/...) and "
            "uncaught exceptions for the target tab. Capture starts "
            "automatically on the tab if it is not already running."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "limit": {"type": "number", "description": "Max entries to return (newest last)"},
            },
            "required": ["origin"],
        },
    },
    {
        "name": "cookies",
        "description": (
            "List cookies for a domain using chrome.cookies, including "
            "HttpOnly cookies. Returns metadata only (name, domain, "
            "path, httpOnly, secure, sameSite, expirationDate) unless "
            "reveal is true, in which case values are included too."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Cookie domain, e.g. example.com"},
                "reveal": {"type": "boolean", "description": "Include cookie values (default false)", "default": False},
                "timeout_seconds": {"type": "number", "default": 30},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "tabs",
        "description": "List all open tabs: id, url, title, and which one is active.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
        },
    },
    {
        "name": "tabs_create",
        "description": (
            "Open a NEW tab in the owner's browser at the given http(s) "
            "URL and return the created tab: id, url, title, active and "
            "windowId. Use this to start work on a site that has no tab "
            "open yet, instead of failing with 'no matching tab'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "http(s) URL to open in the new tab"},
                "active": {"type": "boolean", "description": "Focus the new tab (default true)", "default": True},
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
            "required": ["url"],
        },
    },
    {
        "name": "storage",
        "description": (
            "Inspect the page storage of the target tab: localStorage, "
            "sessionStorage (values capped), the IndexedDB database list "
            "and Cache Storage names with entry counts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {**_target_props()},
            "required": ["origin"],
        },
    },
    {
        "name": "har",
        "description": (
            "Export the tab capture buffer as a HAR 1.2 document "
            "(log.entries built from the captured HTTP entries). Starts "
            "capture on the tab if it is not already running."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "filter": {"type": "string", "description": "Only entries whose URL contains this"},
            },
            "required": ["origin"],
        },
    },
    {
        "name": "sysinfo",
        "description": (
            "Detect the stack the extension runs on: browser family and "
            "version, engine (Blink/Gecko/WebKit), OS, language, and a "
            "capability matrix (CDP debugger, scripting, cookies, tabs)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
        },
    },
    {
        "name": "egress",
        "description": (
            "Show the egress the owner's browser is using right now: "
            "public IP, country/city/org (best effort) and the proxy "
            "state of the Egress Engine (mode, gateway, WebRTC policy)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
        },
    },
    {
        "name": "proxy",
        "description": (
            "Control the Egress Engine: action=on points the browser at "
            "the local gateway (127.0.0.1:18080) via a PAC script with "
            "no direct fallback and locks WebRTC; action=off clears it; "
            "action=status reports the current proxy state; "
            "action=lane switches the gateway exit lane (gateway|direct)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["on", "off", "status", "lane"]},
                "lane": {"type": "string", "enum": ["gateway", "direct"],
                         "description": "Exit lane for action=lane"},
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
            "required": ["action"],
        },
    },
    {
        "name": "snapshot",
        "description": (
            "Snapshot the target tab: title, URL, the page outerHTML "
            "(capped at about 150 KB) and a JPEG screenshot as a data "
            "URL when the tab is the active tab of its window (null "
            "otherwise, with a note explaining why)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {**_target_props()},
            "required": ["origin"],
        },
    },
    {
        "name": "rules",
        "description": (
            "Manage persistent intercept rules stored in the extension. "
            "Actions: list, add (rule: {pattern, stage request|response, "
            "action modify|block|mock|modify-response, headers, body, "
            "status, name, enabled}), remove (id), set_enabled (id, "
            "enabled), clear. Rules apply to every attached tab and "
            "survive until removed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "action": {"type": "string", "description": "list|add|remove|set_enabled|clear"},
                "rule": {"type": "object", "description": "Rule object for add"},
                "id": {"type": "string", "description": "Rule id for remove/set_enabled"},
                "enabled": {"type": "boolean", "description": "For set_enabled"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "pack",
        "description": (
            "Build an evidence pack for a tab in one call: network log "
            "(with text response bodies), WebSocket frames, console log, "
            "storage, cookies metadata, page snapshot, egress state and "
            "active rules. The full pack JSON is returned; save it as the "
            "case file for a security test."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {**_target_props()},
            "required": ["origin"],
        },
    },
    {
        "name": "scan",
        "description": (
            "One-shot recon of a tab: framework hints, meta tags, script "
            "hosts, storage key counts, capture counts and egress state. "
            "The first 30 seconds of any web security test case."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {**_target_props()},
            "required": ["origin"],
        },
    },
    {
        "name": "sessions",
        "description": "List live extension instances (label, browser version, lane, last seen) for A/B testing.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "netlog_start",
        "description": "Start network/console capture on the target tab (auto-starts on netlog reads too).",
        "inputSchema": {
            "type": "object",
            "properties": {**_target_props()},
            "required": ["origin"],
        },
    },
    {
        "name": "netlog_stop",
        "description": "Stop capture on the target tab and report captured counts.",
        "inputSchema": {
            "type": "object",
            "properties": {**_target_props()},
            "required": ["origin"],
        },
    },
    {
        "name": "intercept",
        "description": (
            "One-shot interception: arm on the target tab and wait for the "
            "next request whose URL contains urlPattern, then modify its "
            "headers/body, block it, or let it pass unchanged (action)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                **_target_props(),
                "urlPattern": {"type": "string"},
                "action": {"type": "string", "enum": ["modify", "block", "pass"],
                           "default": "modify"},
                "modifyHeaders": {"type": "object",
                                  "description": "Header name -> value map (action=modify)"},
                "modifyBody": {"type": "string",
                               "description": "Replacement request body (action=modify)"},
            },
            "required": ["origin", "urlPattern"],
        },
    },
    {
        "name": "cookie_set",
        "description": "Set a cookie in the browser via chrome.cookies (url + name + value required).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "name": {"type": "string"},
                "value": {"type": "string"},
                "domain": {"type": "string"},
                "path": {"type": "string"},
                "secure": {"type": "boolean"},
                "httpOnly": {"type": "boolean"},
                "sameSite": {"type": "string",
                             "enum": ["unspecified", "no_restriction", "lax", "strict"]},
                "expirationDate": {"type": "number",
                                   "description": "Epoch seconds"},
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
            "required": ["url", "name", "value"],
        },
    },
    {
        "name": "cookie_delete",
        "description": "Delete a cookie by url + name via chrome.cookies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "name": {"type": "string"},
                "instance": {"type": "string", "description": "Optional extension instance label (A/B)"},
                "timeout_seconds": {"type": "number", "default": 30},
            },
            "required": ["url", "name"],
        },
    }
]


def http(method, path, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("X-Bridge-Token", TOKEN)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30, context=SSL_CONTEXT) as res:
            return json.loads(res.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        raise RuntimeError("relay HTTP " + str(e.code) + ": " + detail) from e


def run_command(payload, timeout_seconds):
    posted = http("POST", "/cmd", payload)
    cid = posted["id"]
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        res = http("GET", "/result/" + cid)
        if res.get("status") == "done":
            return res
        time.sleep(1)
    return {"status": "timeout", "id": cid}


def _targeting(args, payload):
    if args.get("instance"):
        payload["instance"] = args["instance"]
    if args.get("origin"):
        payload["originPattern"] = args["origin"]
    if args.get("tabId") is not None:
        payload["tabId"] = args["tabId"]
    if args.get("urlSubstring"):
        payload["urlSubstring"] = args["urlSubstring"]
    return payload


def _timeout(args, default=90):
    try:
        return float(args.get("timeout_seconds") or default)
    except Exception:
        return float(default)


def tool_run_page_js(args):
    if not args.get("origin") or not args.get("code"):
        raise ValueError("origin and code are required")
    payload = {"type": "eval", "code": args["code"]}
    return run_command(_targeting(args, payload), _timeout(args))


def tool_replay_via_fetch(args):
    if not args.get("origin") or not args.get("url"):
        raise ValueError("origin and url are required")
    params = {"url": args["url"], "method": args.get("method") or "GET",
              "headers": args.get("headers") or {}}
    if args.get("body") is not None:
        params["body"] = args["body"]
    payload = {"type": "replay", "params": params}
    return run_command(_targeting(args, payload), _timeout(args))


def tool_rules(args):
    params = {"action": args.get("action") or "list"}
    if args.get("rule"):
        params["rule"] = args["rule"]
    if args.get("id"):
        params["id"] = args["id"]
    if args.get("enabled") is not None:
        params["enabled"] = bool(args["enabled"])
    payload = {"type": "rules", "params": params}
    return run_command(_targeting(args, payload), _timeout(args, 30))


def tool_pack(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    payload = {"type": "pack"}
    return run_command(_targeting(args, payload), _timeout(args, 120))


def tool_scan(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    payload = {"type": "scan"}
    return run_command(_targeting(args, payload), _timeout(args, 60))


def tool_netlog_start(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    return run_command(_targeting(args, {"type": "netlog_start"}),
                       _timeout(args, 30))


def tool_netlog_stop(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    return run_command(_targeting(args, {"type": "netlog_stop"}),
                       _timeout(args, 30))


def tool_intercept(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    if not args.get("urlPattern"):
        raise ValueError("urlPattern is required")
    action = args.get("action") or "modify"
    if action not in ("modify", "block", "pass"):
        raise ValueError("action must be modify, block or pass")
    params = {"urlPattern": args["urlPattern"], "action": action}
    if args.get("modifyHeaders"):
        params["modifyHeaders"] = args["modifyHeaders"]
    if args.get("modifyBody") is not None:
        params["modifyBody"] = args["modifyBody"]
    payload = {"type": "intercept", "params": params}
    return run_command(_targeting(args, payload), _timeout(args, 90))


def tool_cookie_set(args):
    params = {}
    for key in ("url", "name", "value", "domain", "path", "secure",
                "httpOnly", "sameSite", "expirationDate"):
        if args.get(key) is not None:
            params[key] = args[key]
    if not (params.get("url") and params.get("name")
            and params.get("value") is not None):
        raise ValueError("url, name and value are required")
    payload = {"type": "cookie_set", "params": params}
    return run_command(_targeting(args, payload), _timeout(args, 30))


def tool_cookie_delete(args):
    if not (args.get("url") and args.get("name")):
        raise ValueError("url and name are required")
    payload = {"type": "cookie_delete",
               "params": {"url": args["url"], "name": args["name"]}}
    return run_command(_targeting(args, payload), _timeout(args, 30))


def tool_sessions(args):
    return {"status": "done", "ok": True, "result": http("GET", "/sessions")}


def tool_netlog(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    params = {}
    if args.get("filter"):
        params["filter"] = args["filter"]
    if args.get("limit"):
        params["limit"] = args["limit"]
    payload = {"type": "netlog", "params": params}
    return run_command(_targeting(args, payload), _timeout(args))


def tool_consolelog(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    params = {}
    if args.get("limit"):
        params["limit"] = args["limit"]
    payload = {"type": "consolelog", "params": params}
    return run_command(_targeting(args, payload), _timeout(args))


def tool_cookies(args):
    if not args.get("domain"):
        raise ValueError("domain is required")
    payload = {"type": "cookies",
               "params": {"domain": args["domain"],
                          "reveal": bool(args.get("reveal"))}}
    return run_command(payload, _timeout(args, 30))


def tool_tabs(args):
    return run_command(_targeting(args, {"type": "tabs"}), _timeout(args, 30))


def tool_tabs_create(args):
    if not args.get("url"):
        raise ValueError("url is required")
    params = {"url": args["url"], "active": args.get("active", True) is not False}
    payload = {"type": "tabs_create", "params": params}
    return run_command(_targeting(args, payload), _timeout(args, 30))


def tool_storage(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    payload = {"type": "storage"}
    return run_command(_targeting(args, payload), _timeout(args))


def tool_har(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    params = {}
    if args.get("filter"):
        params["filter"] = args["filter"]
    payload = {"type": "har", "params": params}
    return run_command(_targeting(args, payload), _timeout(args))


def tool_sysinfo(args):
    return run_command(_targeting(args, {"type": "sysinfo"}), _timeout(args, 30))


def tool_egress(args):
    return run_command(_targeting(args, {"type": "egress"}), _timeout(args, 30))


def tool_proxy(args):
    if args.get("action") not in ("on", "off", "status", "lane"):
        raise ValueError("action must be on, off, status or lane")
    params = {"action": args["action"]}
    if args.get("lane"):
        params["lane"] = args["lane"]
    return run_command(_targeting(args, {"type": "proxy", "params": params}),
                       _timeout(args, 30))


def tool_snapshot(args):
    if not args.get("origin"):
        raise ValueError("origin is required")
    payload = {"type": "snapshot"}
    return run_command(_targeting(args, payload), _timeout(args))


TOOL_FUNCS = {
    "run_page_js": tool_run_page_js,
    "replay_via_fetch": tool_replay_via_fetch,
    "netlog": tool_netlog,
    "consolelog": tool_consolelog,
    "cookies": tool_cookies,
    "tabs": tool_tabs,
    "tabs_create": tool_tabs_create,
    "snapshot": tool_snapshot,
    "storage": tool_storage,
    "egress": tool_egress,
    "proxy": tool_proxy,
    "har": tool_har,
    "sysinfo": tool_sysinfo,
    "rules": tool_rules,
    "pack": tool_pack,
    "scan": tool_scan,
    "sessions": tool_sessions,
    "netlog_start": tool_netlog_start,
    "netlog_stop": tool_netlog_stop,
    "intercept": tool_intercept,
    "cookie_set": tool_cookie_set,
    "cookie_delete": tool_cookie_delete,
}


def _result(mid, obj):
    return {"jsonrpc": "2.0", "id": mid, "result": obj}


def _error(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _tool_result(mid, payload, is_error):
    return _result(mid, {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": is_error,
    })


def handle(msg):
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        return _result(mid, {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "agent-inspecto", "version": VERSION},
        })
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None  # notifications get no response
    if method == "ping":
        return _result(mid, {})
    if method == "tools/list":
        return _result(mid, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        func = TOOL_FUNCS.get(name)
        if func is None:
            return _error(mid, -32602, "unknown tool: " + str(name))
        args = params.get("arguments") or {}
        if not TOKEN:
            return _tool_result(mid, {"error": "BRIDGE_TOKEN env not set on the MCP server"}, True)
        try:
            res = func(args)
        except ValueError as e:
            return _tool_result(mid, {"error": str(e)}, True)
        except Exception as e:
            return _tool_result(mid, {"error": "relay call failed: " + str(e)}, True)
        is_error = not (res.get("status") == "done" and res.get("ok"))
        return _tool_result(mid, res, is_error)
    if mid is None:
        return None  # unknown notification, ignore
    return _error(mid, -32601, "method not found: " + str(method))


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
