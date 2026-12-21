#!/usr/bin/env python3
"""Agent Inspecto MCP server (stdio, zero dependencies), v3.6.0.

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
"""
import json
import os
import sys
import time
import http.client as http_client  # alias: def http() below shadows the module name
import urllib.error
import urllib.parse
import urllib.request

VERSION = "3.10.1"
BASE = os.environ.get("BRIDGE_URL", "http://127.0.0.1:8791").rstrip("/")
TOKEN = os.environ.get("BRIDGE_TOKEN", "")


def _target_props():
    return {
        "origin": {
            "type": "string",
            "description": "Host or origin pattern selecting the tab, e.g. phongvu.vn",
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
            "own. `origin` selects the tab by host (phongvu.vn) or full "
            "origin (https://phongvu.vn); tabId or urlSubstring can "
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
            "reveal is true AND confirmSessionExport is true, in "
            "which case values are included too. Exported session "
            "cookies replay the login until expiry or server-side "
            "revocation - metadata first, values only when needed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Cookie domain, e.g. phongvu.vn"},
                "reveal": {"type": "boolean", "description": "Include cookie values (default false; requires confirmSessionExport)", "default": False},
                "confirmSessionExport": {"type": "boolean", "description": "Explicit confirmation that exporting live session values is intended", "default": False},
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
            "action=lane switches the gateway exit lane (exit-vm|direct)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["on", "off", "status", "lane"]},
                "lane": {"type": "string", "enum": ["exit-vm", "direct"],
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
    },
    {
        "name": "tabs_close",
        "description": "Close a tab Inspecto itself created (Tier 1). Refuses the owner's own tabs. Requires tabId.",
        "inputSchema": {"type": "object", "properties": {**_target_props()},
                        "required": ["tabId"]},
    },
    {
        "name": "tabs_activate",
        "description": "Activate a tab Inspecto itself created (Tier 1). Requires tabId.",
        "inputSchema": {"type": "object", "properties": {**_target_props()},
                        "required": ["tabId"]},
    },
    {
        "name": "focus",
        "description": "Focus emulation on a task tab (Tier 1): action on/off/status/activate/restore. Emulation lets background SSO/timers behave as foreground without stealing the owner's focus; activate is idle-guarded.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "action": {"type": "string", "enum": ["on", "off", "status", "activate", "restore"]},
                                       "force": {"type": "boolean"}},
                        "required": ["action"]},
    },
    {
        "name": "ax_snapshot",
        "description": "Inspecto ax_snapshot command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "click_ref",
        "description": "Inspecto click_ref command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "type_ref",
        "description": "Inspecto type_ref command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "select_ref",
        "description": "Inspecto select_ref command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "wait_for",
        "description": "Inspecto wait_for command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "dialog",
        "description": "Inspecto dialog command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "upload",
        "description": "Inspecto upload command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "download",
        "description": "Inspecto download command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "screenshot",
        "description": "Inspecto screenshot command (Tier 2). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "needs_hand",
        "description": "Inspecto needs_hand command (Tier 3). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "session_check",
        "description": "Inspecto session_check command (Tier 3). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "ws_send",
        "description": "Inspecto ws_send command (Tier 3). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "capture_extra",
        "description": "Inspecto capture_extra command (Tier 3). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "macro_record",
        "description": "Inspecto macro_record command (Tier 3). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "macro_replay",
        "description": "Inspecto macro_replay command (Tier 3). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "vault",
        "description": "Inspecto vault command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "vault_fill",
        "description": "Inspecto vault_fill command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "autobuy",
        "description": "Inspecto autobuy command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "bola",
        "description": "Inspecto bola command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "profile_seed",
        "description": "Inspecto profile_seed command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "session_recover",
        "description": "Inspecto session_recover command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "screenshot_marks",
        "description": "Inspecto screenshot_marks command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "click_mark",
        "description": "Inspecto click_mark command (Tier 4). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_exec",
        "description": "Inspecto companion_exec command (Tier 5 companion). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_job",
        "description": "Inspecto companion_job command (Tier 5 companion). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_file",
        "description": "Inspecto companion_file command (Tier 5 companion). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_lab",
        "description": "Inspecto companion_lab command (Tier 5 companion). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_sysinfo",
        "description": "Inspecto companion_sysinfo command (Tier 5 companion). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "cdp",
        "description": "Inspecto cdp command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "api_map",
        "description": "Inspecto api_map command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "framework_probe",
        "description": "Inspecto framework_probe command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "re_probe",
        "description": "Inspecto re_probe command: RE aggregate - JS bundle mining (URLs, measured sizes), source-map discovery (names+counts only, no sourcesContent), framework fiber summary, WASM modules (performance entries + instantiate-hook events + parsed import/export names), endpoint templates and secret-pattern fingerprints only (never raw secrets, query values stripped). Params: action probe|install_wasm_hook, maxScripts, maxWasm, maxAnalyzeBytes, maxWasmBytes, maxEndpoints, maxSourceNames, fetchBundles, fetchSourceMaps, guessSourceMaps, fetchWasm, includeFiber, installWasmHook.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "timeline",
        "description": "Inspecto timeline command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "security_audit",
        "description": "Inspecto security_audit command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "intent_login",
        "description": "Inspecto intent_login command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "intent_fill_form",
        "description": "Inspecto intent_fill_form command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "intent_paginate",
        "description": "Inspecto intent_paginate command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "intent_extract_table",
        "description": "Inspecto intent_extract_table command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "tab_proxy",
        "description": "Inspecto tab_proxy command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "watcher",
        "description": "Inspecto watcher command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "redteam_probe",
        "description": "Inspecto redteam_probe command (Tier 7). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "authz_watch",
        "description": "Inspecto authz_watch command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "injection_scan",
        "description": "Inspecto injection_scan command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "ai_probe",
        "description": "Inspecto ai_probe command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "race_burst",
        "description": "Inspecto race_burst command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "parser_probe",
        "description": "Inspecto parser_probe command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "excavate",
        "description": "Passive excavation of captured netlog traffic into typed events: WEB_PARAMETER (query/form/json/form-field, reflected flag, value shapes only), URL, JWT_SHAPE (fingerprint only), CSP directives+flags, ERROR fingerprints. Params: filter, maxEntries/maxBodyBytes/maxEvents caps. Sends no requests.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "triage",
        "description": "7-question triage gate + false-positive traps (marker discipline, body-diff not status-diff, interleaved timing 2-sigma, negative control, layer-ordering) + coverage ledger with clean cells. Params: finding, coverageCells, timing. Pure computation, no tab needed.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "scope_import",
        "description": "Fail-closed scope import from bounty-targets-data dumps, HackerOne structured_scopes, Intigriti domains, plain lists or text lines. Ambiguous assets go to needsManualReview, never become rules. Output config defaults to warn-and-log; strict only when a caller sets scopeMode strict. Params: data|text, programHandle, existingConfig, checkUrls.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "integrity_check",
        "description": "Tier 10 integrity_check. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "api_gate",
        "description": "Tier 10 api_gate. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "exec_monitor",
        "description": "Tier 10 exec_monitor. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "pattern_pack",
        "description": "Tier 10 pattern_pack. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "toolchain_plan",
        "description": "Tier 10 toolchain_plan. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "lab_telemetry",
        "description": "Tier 10 lab_telemetry. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "capability_registry",
        "description": "Tier 10 capability_registry. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "compile_plan",
        "description": "Compile gate for a whole unit plan: schema-locked keys, scope, budget, argv-prefix approval, dependency acyclicity, decided_by required per plan/step. Params: {plan:{goal,scope|scopeConfig,budget,approvedTools,approvedArgvPrefixes,decided_by,steps:[{id,tool,target|targets,argv,dependsOn,decided_by}]}}. FAIL = run nothing. Relay POST /plan/compile audits the decision and can lease the unit atomically.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "ws_page",
        "description": "Page WebSocket control: params {action: hook|list|send|recv|replay|close|frames, socketId|urlSubstring, message, waitReplyMs, reload}. hook installs a MAIN-world WebSocket registry (future sockets; reload:true catches page-load sockets), send/recv use the page's own socket, frames reads CDP-captured frames.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "batch",
        "description": "Run 1-20 extension commands in ONE relay round trip: params {steps:[{type,originPattern|tabId|urlSubstring,code,params}], stopOnError}. Each step returns {type,ok,result|error,ms}. Cuts N latency floors to one.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "fp_eval",
        "description": "FP-trap eval oracle (Room 6): runs known clean/vuln fixtures through the shipped scan, security_audit and injection_scan detectors and reports measured precision/recall/FP rate per tool and per finding id, plus a calibration map for security_audit params.calibration. Params: {tool, fixtures, includeBuiltins}. Pure computation, no tab needed.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "lightfuzz",
        "description": "Lightfuzz parameters on the real logged-in session (Room 11): 9 probe groups (type-confusion, boundary, encoding, reflection-marker, error-trigger, id-neighbor, param-pollution, content-type-switch, hidden-param), baseline-diff signals as leads, coverageCells + triageStubs out. Params: {targets:[{url,method,headers,body,parameters:[{name,location,value}]}] | source:'netlog', groups, maxRequests (<=300), maxParams, ratePerSec (<=5), scope, scopeMode warn|strict, includeWrite, includeSensitive}. GET/HEAD by default, DELETE never, sensitive params skipped by default.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },

    {
        "name": "diff_oracle",
        "description": "Dual-Graph Differential Oracle (pure, no tab): params {graphs:{anon:{nodes:[{id,owner,type,requiredRole}],edges:[{from,to,kind,method,status}]},A:{...},B:{...}}, owners:{A:ownerId,B:ownerId}, maxCandidates}. Returns ranked BOLA/broken-access candidates with evidence; observed cross-owner access outranks asymmetry leads. Denied edges never candidate.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "replay_compile",
        "description": "Receipt Replay Compiler (pure, executes nothing): params {receipt:{steps:[{id,name,method,url,headers,body,actor,dependsOn}]} | steps, otherObjectId|swapIds, roles, maxVariants}. Returns baseline + typed swap-id/role/reorder/skip variants, each a full step list with an oracle. Sensitive headers/body fields redacted.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "verifier_kill",
        "description": "Verifier-Kills-First (pure): params {finding:{title,class,actor,owner,visibility,evidence:{status,canaryInTest,markerInBaseline,baselineBodyHash,testBodyHash,bodyContainsOwnerData,validationErrorOnly,timing}}, controls:{negativeControl,publicByDesign,ownerIsActor,cache:{servedFromCache,cacheBustStillSucceeds},duplicateOf,errorPage}}. Attempts every benign explanation; verdict SURVIVES only with positive proof + a refuted control, else KILLED (unproven kills).",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "seed_distill",
        "description": "Excavate Seed Distillation (pure): params {samples:[values|objects|URLs|{url,postData,responseBody}], maxSeeds}. Returns type-aware seeds per field (observed values, enum sets, typed neighbor/boundary/type-confusion mutations) ranked id-first. Sensitive fields, JWTs and raw emails never emitted.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "invariant_mine",
        "description": "Invariant Mining (pure): params {samples:[legit records], mutated: record|[records], ordered}. Learns required/type/range/enum/constant/pattern/length/sum/ordering/conditional invariants with support+confidence, and reports which invariants the mutated sample violates.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "otp_fill",
        "description": "Verification-code channel: the code resolves INSIDE the extension and never transits the relay/chat/logs. Params {source: gmail|vault|fetch|ref, gmailQuery/senderIncludes/subjectIncludes, accountIndex, vaultName, fetchUrl, credentialRef, expectHost, requestId (one-time), expiresAt (epoch ms, <=15min), notBefore, waitMs, selector, submitSelector, codePattern}. Raw code params are refused. Result carries codeLength only. source=ref fails closed: platform protected references resolve only in a platform browser task; use source=gmail.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "magic_link",
        "description": "Magic-link opener: newest matching Gmail link opened inside extension, token URL never returned. Params {senderIncludes,subjectIncludes,linkTextIncludes,linkHrefIncludes,notBefore,waitMs,openIn}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "otp_sms",
        "description": "SMS OTP via Telnyx-style endpoint polled inside extension, code never in result. Params {endpointUrl,notBefore,waitMs,pollMs,selector,submitSelector}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "print_pdf",
        "description": "CDP Page.printToPDF evidence capture. Params {landscape,printBackground,scale,paperWidth,paperHeight}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "device_emulate",
        "description": "CDP device emulation per tab. Params {action:set|clear|status,preset:iphone|android|desktop,width,height,userAgent,timezone,locale,geolocation}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "hand_queue",
        "description": "Pending hand-step queue. Params {action:list|focus|clear,id}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "version_check",
        "description": "Check relay version manifest vs extension version, stale-build notice.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_profile",
        "description": "Wand isolated A/B browser profiles. Params {action:list|launch|stop|status,name,dryRun}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_download",
        "description": "Wand download handoff hash verify inside fence. Params {path,expectedSha256}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_otp_sms",
        "description": "Wand SMS OTP fresh-message wait, codeLength only. Params {endpointUrl,notBefore,waitMs}.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_proxy",
        "description": "Wand gateway start/stop for the one-toggle proxy. Params {action: on|off|status, lane}. Prefer the extension proxy command, which orchestrates this plus PAC and exit-IP verification.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_recon",
        "description": "Tier 10 companion_recon. Params object passed through.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_oast",
        "description": "Inspecto companion_oast command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_race",
        "description": "Inspecto companion_race command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_parser",
        "description": "Inspecto companion_parser command (Tier 8). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_tools",
        "description": "Inspecto companion_tools command (Tier 7 Wand). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "companion_cron",
        "description": "Inspecto companion_cron command (Tier 7 Wand). Params pass through as documented in AGENT_GUIDE.",
        "inputSchema": {"type": "object",
                        "properties": {**_target_props(),
                                       "params": {"type": "object"}}},
    },
    {
        "name": "agent_task_create",
        "description": "Multi-agent lite (2 roles only): coordinator creates a task with per-role budgets {coordinator, verifier}. Args: {title, decided_by (coordinator identity), id?, budget?}. Relay POST /agents/tasks; every attempt is decided_by-audited.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "decided_by": {"type": "string"},
                            "id": {"type": "string"},
                            "budget": {"type": "object"}},
                        "required": ["title", "decided_by"]},
    },
    {
        "name": "agent_task_claim",
        "description": "Coordinator claim-once lease on a task (durable, expiry; a live lease rejects even the holder - pass renew:true to extend). Charges 1 coordinator budget unit. Args: {taskId, decided_by, ttlSec?, renew?}.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "taskId": {"type": "string"},
                            "decided_by": {"type": "string"},
                            "ttlSec": {"type": "integer"},
                            "renew": {"type": "boolean"}},
                        "required": ["taskId", "decided_by"]},
    },
    {
        "name": "agent_task_release",
        "description": "Coordinator releases the task lease (spend is not refunded). Args: {taskId, decided_by}.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "taskId": {"type": "string"},
                            "decided_by": {"type": "string"}},
                        "required": ["taskId", "decided_by"]},
    },
    {
        "name": "agent_task_spend",
        "description": "Spend per-role task budget units (role: coordinator|verifier; over-budget is rejected whole). Args: {taskId, role, decided_by, units, purpose?}.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "taskId": {"type": "string"},
                            "role": {"type": "string",
                                     "enum": ["coordinator", "verifier"]},
                            "decided_by": {"type": "string"},
                            "units": {"type": "integer"},
                            "purpose": {"type": "string"}},
                        "required": ["taskId", "role", "decided_by",
                                     "units"]},
    },
    {
        "name": "agent_task_verify",
        "description": "Verifier gate: decided_by must differ from the coordinator. Relay independently rechecks the pack signature chain, validator oracle and receipt grounding (excerpt verbatim in capture bodies) and only then grants the proven label; the pack's own receipt/proven claims are never trusted. Charges 1 verifier unit. Args: {taskId, decided_by, pack}.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "taskId": {"type": "string"},
                            "decided_by": {"type": "string"},
                            "pack": {"type": "object"}},
                        "required": ["taskId", "decided_by", "pack"]},
    },
    {
        "name": "agent_tasks",
        "description": "List multi-agent tasks (or one with taskId): status, coordinator/verifier, budget/spent/remaining per role, lease liveness, proven label, stored receipt summary. Args: {taskId?, status?, limit?}.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "taskId": {"type": "string"},
                            "status": {"type": "string"},
                            "limit": {"type": "integer"}}},
    },
    {
        "name": "agent_decisions",
        "description": "decided_by audit trail for multi-agent tasks, including rejected attempts (claim conflicts, budget, self-verify). Args: {taskId?, limit?}.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "taskId": {"type": "string"},
                            "limit": {"type": "integer"}}},
    },
]


_CONNS = {}


def http(method, path, body=None, timeout=30):
    """Keep-alive request to the relay (one TCP+TLS handshake per
    process, not per hop); stale cached connection retried once."""
    url = BASE + path
    parts = urllib.parse.urlsplit(url)
    key = (parts.scheme, parts.hostname, parts.port)
    full = parts.path or "/"
    if parts.query:
        full += "?" + parts.query
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-Bridge-Token": TOKEN}
    if data is not None:
        headers["Content-Type"] = "application/json"
    last = None
    for attempt in range(2):
        conn = _CONNS.get(key)
        reused = conn is not None
        if conn is None:
            cls = (http_client.HTTPSConnection if parts.scheme == "https"
                   else http_client.HTTPConnection)
            conn = cls(parts.hostname, parts.port, timeout=timeout)
            _CONNS[key] = conn
        try:
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            conn.request(method, full, body=data, headers=headers)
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


def run_command(payload, timeout_seconds):
    posted = http("POST", "/cmd", payload)
    cid = posted["id"]
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        wait = max(0.0, min(25.0, deadline - time.time()))
        started = time.time()
        res = http("GET", "/result/" + cid + "?wait=" + str(wait),
                   timeout=wait + 10)
        if res.get("status") in ("done", "cancelled"):
            return res
        elapsed = time.time() - started
        if elapsed < 0.05:  # old relay: pace, never spin, no 1s floor
            time.sleep(0.05 - elapsed)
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
                          "reveal": bool(args.get("reveal")),
                          "confirmSessionExport":
                              bool(args.get("confirmSessionExport"))}}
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


def tool_tabs_close(args):
    return run_command(_targeting(args, {"type": "tabs_close"}), _timeout(args, 30))


def tool_tabs_activate(args):
    return run_command(_targeting(args, {"type": "tabs_activate"}), _timeout(args, 30))


def tool_focus(args):
    params = {"action": args.get("action") or "status"}
    if args.get("force"):
        params["force"] = True
    return run_command(_targeting(args, {"type": "focus", "params": params}),
                       _timeout(args, 30))


def tool_ax_snapshot(args):
    return run_command(_targeting(args, {"type": "ax_snapshot",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_click_ref(args):
    return run_command(_targeting(args, {"type": "click_ref",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_type_ref(args):
    return run_command(_targeting(args, {"type": "type_ref",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_select_ref(args):
    return run_command(_targeting(args, {"type": "select_ref",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_wait_for(args):
    return run_command(_targeting(args, {"type": "wait_for",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_dialog(args):
    return run_command(_targeting(args, {"type": "dialog",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_upload(args):
    return run_command(_targeting(args, {"type": "upload",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_download(args):
    return run_command(_targeting(args, {"type": "download",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_screenshot(args):
    return run_command(_targeting(args, {"type": "screenshot",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_needs_hand(args):
    return run_command(_targeting(args, {"type": "needs_hand",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_session_check(args):
    return run_command(_targeting(args, {"type": "session_check",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_ws_send(args):
    return run_command(_targeting(args, {"type": "ws_send",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_capture_extra(args):
    return run_command(_targeting(args, {"type": "capture_extra",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_macro_record(args):
    return run_command(_targeting(args, {"type": "macro_record",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_macro_replay(args):
    return run_command(_targeting(args, {"type": "macro_replay",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_vault(args):
    return run_command(_targeting(args, {"type": "vault",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_vault_fill(args):
    return run_command(_targeting(args, {"type": "vault_fill",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_autobuy(args):
    return run_command(_targeting(args, {"type": "autobuy",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_bola(args):
    return run_command(_targeting(args, {"type": "bola",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_profile_seed(args):
    return run_command(_targeting(args, {"type": "profile_seed",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_session_recover(args):
    return run_command(_targeting(args, {"type": "session_recover",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_screenshot_marks(args):
    return run_command(_targeting(args, {"type": "screenshot_marks",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_click_mark(args):
    return run_command(_targeting(args, {"type": "click_mark",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))


def tool_companion_exec(args):
    return run_command(_targeting(args, {"type": "companion_exec",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 300))


def tool_companion_job(args):
    return run_command(_targeting(args, {"type": "companion_job",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 300))


def tool_companion_file(args):
    return run_command(_targeting(args, {"type": "companion_file",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 300))


def tool_companion_lab(args):
    return run_command(_targeting(args, {"type": "companion_lab",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 300))


def tool_companion_sysinfo(args):
    return run_command(_targeting(args, {"type": "companion_sysinfo",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 300))



def tool_cdp(args):
    return run_command(_targeting(args, {"type": "cdp",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_api_map(args):
    return run_command(_targeting(args, {"type": "api_map",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_framework_probe(args):
    return run_command(_targeting(args, {"type": "framework_probe",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_re_probe(args):
    return run_command(_targeting(args, {"type": "re_probe",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_timeline(args):
    return run_command(_targeting(args, {"type": "timeline",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_security_audit(args):
    return run_command(_targeting(args, {"type": "security_audit",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_intent_login(args):
    return run_command(_targeting(args, {"type": "intent_login",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_intent_fill_form(args):
    return run_command(_targeting(args, {"type": "intent_fill_form",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_intent_paginate(args):
    return run_command(_targeting(args, {"type": "intent_paginate",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_intent_extract_table(args):
    return run_command(_targeting(args, {"type": "intent_extract_table",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_tab_proxy(args):
    return run_command(_targeting(args, {"type": "tab_proxy",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_watcher(args):
    return run_command(_targeting(args, {"type": "watcher",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_redteam_probe(args):
    return run_command(_targeting(args, {"type": "redteam_probe",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_authz_watch(args):
    return run_command(_targeting(args, {"type": "authz_watch",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_injection_scan(args):
    return run_command(_targeting(args, {"type": "injection_scan",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_ai_probe(args):
    return run_command(_targeting(args, {"type": "ai_probe",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_race_burst(args):
    return run_command(_targeting(args, {"type": "race_burst",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_parser_probe(args):
    return run_command(_targeting(args, {"type": "parser_probe",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_excavate(args):
    return run_command(_targeting(args, {"type": "excavate",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_triage(args):
    return run_command(_targeting(args, {"type": "triage",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_scope_import(args):
    return run_command(_targeting(args, {"type": "scope_import",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 180))


def tool_companion_oast(args):
    return run_command(_targeting(args, {"type": "companion_oast",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_companion_race(args):
    return run_command(_targeting(args, {"type": "companion_race",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_companion_parser(args):
    return run_command(_targeting(args, {"type": "companion_parser",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_companion_tools(args):
    return run_command(_targeting(args, {"type": "companion_tools",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_companion_cron(args):
    return run_command(_targeting(args, {"type": "companion_cron",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_integrity_check(args):
    return run_command(_targeting(args, {"type": "integrity_check",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_api_gate(args):
    return run_command(_targeting(args, {"type": "api_gate",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_exec_monitor(args):
    return run_command(_targeting(args, {"type": "exec_monitor",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_pattern_pack(args):
    return run_command(_targeting(args, {"type": "pattern_pack",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_toolchain_plan(args):
    return run_command(_targeting(args, {"type": "toolchain_plan",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_lab_telemetry(args):
    return run_command(_targeting(args, {"type": "lab_telemetry",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_capability_registry(args):
    return run_command(_targeting(args, {"type": "capability_registry",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_compile_plan(args):
    return run_command(_targeting(args, {"type": "compile_plan",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_ws_page(args):
    return run_command(_targeting(args, {"type": "ws_page",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_batch(args):
    return run_command(_targeting(args, {"type": "batch",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 300))


def tool_fp_eval(args):
    return run_command(_targeting(args, {"type": "fp_eval",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_lightfuzz(args):
    return run_command(_targeting(args, {"type": "lightfuzz",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


def tool_diff_oracle(args):
    return run_command(_targeting(args, {"type": "diff_oracle",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_replay_compile(args):
    return run_command(_targeting(args, {"type": "replay_compile",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_verifier_kill(args):
    return run_command(_targeting(args, {"type": "verifier_kill",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_seed_distill(args):
    return run_command(_targeting(args, {"type": "seed_distill",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))


def tool_invariant_mine(args):
    return run_command(_targeting(args, {"type": "invariant_mine",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))



def tool_otp_fill(args):
    return run_command(_targeting(args, {"type": "otp_fill",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 240))

def tool_magic_link(args):
    return run_command(_targeting(args, {"type": "magic_link",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 240))

def tool_otp_sms(args):
    return run_command(_targeting(args, {"type": "otp_sms",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 240))

def tool_print_pdf(args):
    return run_command(_targeting(args, {"type": "print_pdf",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))

def tool_device_emulate(args):
    return run_command(_targeting(args, {"type": "device_emulate",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))

def tool_hand_queue(args):
    return run_command(_targeting(args, {"type": "hand_queue",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))

def tool_version_check(args):
    return run_command(_targeting(args, {"type": "version_check",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 60))

def tool_companion_profile(args):
    return run_command(_targeting(args, {"type": "companion_profile",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))

def tool_companion_download(args):
    return run_command(_targeting(args, {"type": "companion_download",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))

def tool_companion_otp_sms(args):
    return run_command(_targeting(args, {"type": "companion_otp_sms",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 240))

def tool_companion_proxy(args):
    return run_command(_targeting(args, {"type": "companion_proxy",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 120))

def tool_companion_recon(args):
    return run_command(_targeting(args, {"type": "companion_recon",
                                         "params": args.get("params") or {}}),
                       _timeout(args, 600))


# Multi-agent lite: relay-native /agents/* (no extension command).
# Wrapped in the sessions shape so MCP isError stays truthful.
def _agent_relay(method, path, body=None):
    return {"status": "done", "ok": True,
            "result": http(method, path, body)}


def _agent_body(args, keys):
    return {k: args[k] for k in keys if args.get(k) is not None}


def tool_agent_task_create(args):
    return _agent_relay("POST", "/agents/tasks", _agent_body(
        args, ("id", "title", "goal", "decided_by", "budget")))


def tool_agent_task_claim(args):
    return _agent_relay("POST", "/agents/tasks/claim", _agent_body(
        args, ("taskId", "decided_by", "ttlSec", "renew")))


def tool_agent_task_release(args):
    return _agent_relay("POST", "/agents/tasks/release", _agent_body(
        args, ("taskId", "decided_by")))


def tool_agent_task_spend(args):
    return _agent_relay("POST", "/agents/tasks/spend", _agent_body(
        args, ("taskId", "role", "decided_by", "units", "purpose")))


def tool_agent_task_verify(args):
    return _agent_relay("POST", "/agents/tasks/verify", _agent_body(
        args, ("taskId", "decided_by", "pack")))


def tool_agent_tasks(args):
    if args.get("taskId"):
        return _agent_relay("GET", "/agents/tasks/" + str(args["taskId"]))
    qs = "?limit=" + str(int(args.get("limit") or 100))
    if args.get("status"):
        qs += "&status=" + str(args["status"])
    return _agent_relay("GET", "/agents/tasks" + qs)


def tool_agent_decisions(args):
    qs = "?limit=" + str(int(args.get("limit") or 50))
    if args.get("taskId"):
        qs += "&taskId=" + str(args["taskId"])
    return _agent_relay("GET", "/agents/decisions" + qs)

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
    "tabs_close": tool_tabs_close,
    "tabs_activate": tool_tabs_activate,
    "focus": tool_focus,
    "ax_snapshot": tool_ax_snapshot,
    "click_ref": tool_click_ref,
    "type_ref": tool_type_ref,
    "select_ref": tool_select_ref,
    "wait_for": tool_wait_for,
    "dialog": tool_dialog,
    "upload": tool_upload,
    "download": tool_download,
    "screenshot": tool_screenshot,
    "needs_hand": tool_needs_hand,
    "session_check": tool_session_check,
    "ws_send": tool_ws_send,
    "capture_extra": tool_capture_extra,
    "macro_record": tool_macro_record,
    "macro_replay": tool_macro_replay,
    "vault": tool_vault,
    "vault_fill": tool_vault_fill,
    "autobuy": tool_autobuy,
    "bola": tool_bola,
    "profile_seed": tool_profile_seed,
    "session_recover": tool_session_recover,
    "screenshot_marks": tool_screenshot_marks,
    "click_mark": tool_click_mark,
    "companion_exec": tool_companion_exec,
    "companion_job": tool_companion_job,
    "companion_file": tool_companion_file,
    "companion_lab": tool_companion_lab,
    "companion_sysinfo": tool_companion_sysinfo,
    "cdp": tool_cdp,
    "api_map": tool_api_map,
    "framework_probe": tool_framework_probe,
    "re_probe": tool_re_probe,
    "timeline": tool_timeline,
    "security_audit": tool_security_audit,
    "intent_login": tool_intent_login,
    "intent_fill_form": tool_intent_fill_form,
    "intent_paginate": tool_intent_paginate,
    "intent_extract_table": tool_intent_extract_table,
    "tab_proxy": tool_tab_proxy,
    "watcher": tool_watcher,
    "redteam_probe": tool_redteam_probe,
    "authz_watch": tool_authz_watch,
    "injection_scan": tool_injection_scan,
    "ai_probe": tool_ai_probe,
    "race_burst": tool_race_burst,
    "parser_probe": tool_parser_probe,
    "excavate": tool_excavate,
    "triage": tool_triage,
    "scope_import": tool_scope_import,
    "companion_oast": tool_companion_oast,
    "companion_race": tool_companion_race,
    "companion_parser": tool_companion_parser,
    "companion_tools": tool_companion_tools,
    "companion_cron": tool_companion_cron,
    "integrity_check": tool_integrity_check,
    "api_gate": tool_api_gate,
    "exec_monitor": tool_exec_monitor,
    "pattern_pack": tool_pattern_pack,
    "toolchain_plan": tool_toolchain_plan,
    "lab_telemetry": tool_lab_telemetry,
    "capability_registry": tool_capability_registry,
    "compile_plan": tool_compile_plan,
    "ws_page": tool_ws_page,
    "batch": tool_batch,
    "fp_eval": tool_fp_eval,
    "lightfuzz": tool_lightfuzz,
    "diff_oracle": tool_diff_oracle,
    "replay_compile": tool_replay_compile,
    "verifier_kill": tool_verifier_kill,
    "seed_distill": tool_seed_distill,
    "invariant_mine": tool_invariant_mine,
    "otp_fill": tool_otp_fill,
    "magic_link": tool_magic_link,
    "otp_sms": tool_otp_sms,
    "print_pdf": tool_print_pdf,
    "device_emulate": tool_device_emulate,
    "hand_queue": tool_hand_queue,
    "version_check": tool_version_check,
    "companion_profile": tool_companion_profile,
    "companion_download": tool_companion_download,
    "companion_otp_sms": tool_companion_otp_sms,
    "companion_proxy": tool_companion_proxy,
    "companion_recon": tool_companion_recon,
    "agent_task_create": tool_agent_task_create,
    "agent_task_claim": tool_agent_task_claim,
    "agent_task_release": tool_agent_task_release,
    "agent_task_spend": tool_agent_task_spend,
    "agent_task_verify": tool_agent_task_verify,
    "agent_tasks": tool_agent_tasks,
    "agent_decisions": tool_agent_decisions,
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
