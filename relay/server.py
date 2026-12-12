#!/usr/bin/env python3
"""Agent Inspecto relay (v3.2.10).

Tiny token-authenticated HTTP relay between agents (client/bridge.py, the
MCP server, plain scripts) and the Chrome/Edge extension. Python standard
library only, no pip dependencies.

Endpoints:
  POST /cmd            typed command -> {id}
  GET  /poll           long poll (25s) -> {command: {...}} or {}
  POST /result         {id, ok, result|error, tab} -> {stored: true}
  GET  /result/<id>    -> {status: pending} or {status: done, agent, ok, result|error, tab}

Command shape (v2):
  {"type": "eval", "originPattern": "example.com", "code": "...", "timeout": 60}
  - "type" defaults to "eval" when omitted and "code" is present
    (v1 clients keep working unchanged).
  - Known types: eval, netlog_start, netlog_stop, netlog, consolelog,
    intercept, cookies, cookie_set, cookie_delete, tabs, tabs_create,
    snapshot, storage, har, sysinfo, egress, proxy, rules, replay,
    pack, scan.
  - "tabs_create" opens a NEW tab in the owner's browser:
    {"type": "tabs_create", "params": {"url": "https://...", "active": true}}.
    For scoped tokens the URL's host is the scope target (fail closed,
    exactly like a cookie URL).
  - Type-specific fields go in "params" (flat top-level fields with the
    same names are also accepted and merged into params).
  - Tab targeting: "originPattern", or "tabId", or "urlSubstring"
    (tabId/urlSubstring may also live in params).

Auth: header "X-Bridge-Token: <token>" or query "?token=<token>".
Tokens: BRIDGE_TOKENS accepts comma-separated entries:
  name:token                      unscoped (all origins, v1 behaviour)
  name:token@origin1,origin2      scoped to those origins only
BRIDGE_TOKEN alone still works and is named "default" (unscoped).
A scoped token's command is rejected with HTTP 403 when its target
(originPattern, or the cookie domain / cookie URL host) is outside the
allowlist. Commands with no checkable target from a scoped token are
also rejected (fail closed), except "tabs", which carries no target.
Tokens must not contain "@" or "," (hex tokens are fine).
Runtime tokens: an unscoped token can register more unscoped tokens
from the dashboard (POST /tokens {name, token}); they persist to
BRIDGE_TOKENS_FILE (default tokens.json next to this file, mode 600)
and merge with env tokens at startup. GET /tokens lists names only;
DELETE /tokens {name} revokes a file token (never env, never self).
Scoped tokens get 403 on all three.

Every command is appended to a JSONL audit log as
{ts, agent, type, originPattern, codeHash} where codeHash is the sha256
of the code (eval) or of the canonical JSON params (other types). The
payload itself is never stored in the log.

Config: BRIDGE_PORT (env, default 8791), BRIDGE_AUDIT_LOG (env, default
audit.log.jsonl next to this file). Binds 0.0.0.0.

HTTPS (opt-in): BRIDGE_TLS=1 or --tls serves https://127.0.0.1:8791
with a self-signed certificate for 127.0.0.1/localhost, generated once
with openssl into ~/.agent-inspecto/tls/ (BRIDGE_TLS_DIR to move it,
BRIDGE_TLS_CERT + BRIDGE_TLS_KEY to bring your own pair). Default stays
plain HTTP: on localhost the traffic never leaves the machine. Turn TLS
on when the relay lives on another machine than the browser/agent.
"""
import hashlib
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "3.2.10"
PORT = int(os.environ.get("BRIDGE_PORT", "8791"))
POLL_WAIT_SECONDS = 25
TOKENS_FILE = os.environ.get("BRIDGE_TOKENS_FILE") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "tokens.json"
)
AUDIT_PATH = os.environ.get("BRIDGE_AUDIT_LOG") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "audit.log.jsonl"
)

KNOWN_TYPES = {
    "eval", "netlog_start", "netlog_stop", "netlog", "consolelog",
    "intercept", "cookies", "cookie_set", "cookie_delete", "tabs",
    "tabs_create", "snapshot", "storage", "har", "sysinfo", "egress",
    "proxy", "rules", "replay", "pack", "scan",
}

# Flat top-level fields that are merged into params when present.
PARAM_KEYS = (
    "domain", "url", "name", "value", "filter", "limit", "reveal",
    "urlPattern", "action", "modifyHeaders", "modifyBody",
    "path", "secure", "httpOnly", "sameSite", "expirationDate",
    "lane", "method", "headers", "body", "rule", "id", "enabled",
    "active", "windowId",
)


_ENTRY_START = re.compile(r"^[A-Za-z0-9_.\-]+:[^:/@\s]+(@.*)?$")


def _load_file_tokens():
    """{name: token} persisted by POST /tokens; {} when absent/bad."""
    try:
        with open(TOKENS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()
                    if _valid_token_name(str(k)) and _valid_token_value(str(v))}
    except Exception:
        pass
    return {}


def _valid_token_name(name):
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name or ""))


def _valid_token_value(tok):
    return (16 <= len(tok or "") <= 256
            and not any(c in tok for c in "@,")
            and not any(c.isspace() for c in tok))


def _save_file_tokens(mapping):
    """Atomic write, mode 600 (the file holds live secrets)."""
    tmp = TOKENS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(mapping, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, TOKENS_FILE)
    try:
        os.chmod(TOKENS_FILE, 0o600)
    except OSError:
        pass


def _load_tokens():
    """token -> {"name", "origins": None (all) or [..], "source"}"""
    agents = _parse_tokens(os.environ.get("BRIDGE_TOKENS", ""))
    for info in agents.values():
        info["source"] = "env"
    single = os.environ.get("BRIDGE_TOKEN", "")
    if single:
        agents[single] = {"name": "default", "origins": None,
                          "source": "env"}
    for name, tok in _load_file_tokens().items():
        # Env wins on collision: a file entry can never shadow env.
        agents.setdefault(tok, {"name": name, "origins": None,
                                "source": "file"})
    generated = None
    if not agents:
        # No token configured: mint one for this run. The user never
        # has to invent a token - main() prints it with a paste-ready
        # agent config and the two lines for the extension popup.
        generated = secrets.token_hex(32)
        agents[generated] = {"name": "default", "origins": None,
                             "source": "generated"}
    return agents, generated


def _parse_tokens(raw):
    """Parse BRIDGE_TOKENS.

    Grammar: entries are separated by commas, BUT a scoped entry's
    allowlist is also comma separated (name:token@o1,o2). Disambiguation:
    a chunk starts a new entry only when it looks like name:token (word
    characters, a colon, then a token with no "/" or ":" in it); any
    other chunk (a bare host, or a full URL such as https://a.com) is a
    continuation of the previous entry's allowlist.
    """
    agents = {}
    chunks = [c.strip() for c in raw.split(",") if c.strip()]
    entries = []  # list of [head, [extra origins]]
    for chunk in chunks:
        if _ENTRY_START.match(chunk):
            entries.append([chunk, []])
        elif entries:
            entries[-1][1].append(chunk)
        # a leading chunk that is not an entry start is ignored
    for head, extra_origins in entries:
        name, _, rest = head.partition(":")
        tok, at, first_origin = rest.partition("@")
        origins = None
        if at:
            origins = [o.strip() for o in [first_origin] + extra_origins
                       if o.strip()]
        tok = tok.strip()
        if tok:
            agents[tok] = {"name": name.strip() or "unnamed",
                           "origins": origins}
    return agents


TOKENS, GENERATED_TOKEN = _load_tokens()

_lock = threading.Condition()
_audit_lock = threading.Lock()
_queue = []      # pending command dicts, FIFO
_results = {}    # id -> stored result dict
_commands = {}   # id -> {"agent": name, "type": str, "originPattern": str}
_instances = {}  # (agent, instance) -> {agent, instance, lastSeen, version, lane}
_history = []    # dashboard feed: newest last, capped at HISTORY_CAP entries.
                 # In-memory only (never written to disk): the eval code and a
                 # short result preview live here so the owner dashboard at
                 # /dashboard can show code runs live. Token-gated like /cmd.
HISTORY_CAP = 200
DASHBOARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def _host_of(value):
    value = (value or "").strip().lower()
    if "://" in value:
        return urlparse(value).hostname or ""
    return value.split("/")[0].split(":")[0]


def _origin_allowed(target, origins):
    """True when target host equals an allowlist host or is its subdomain."""
    th = _host_of(target)
    if not th:
        return False
    for entry in origins:
        eh = _host_of(entry)
        if eh and (th == eh or th.endswith("." + eh)):
            return True
    return False


def _audit(agent, ctype, origin_pattern, payload_for_hash):
    entry = {
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "agent": agent,
        "type": ctype,
        "originPattern": origin_pattern,
        "codeHash": hashlib.sha256(payload_for_hash.encode("utf-8")).hexdigest(),
    }
    try:
        with _audit_lock:
            with open(AUDIT_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
    except Exception:
        pass  # auditing must never break the relay


def _read_json(handler):
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length) if length else b"{}"
    return json.loads(raw.decode("utf-8"))


def _route_path(path):
    """Accept an optional /bridge mount prefix.

    The dashboard page calls /bridge/feed, /bridge/sessions and
    /bridge/cmd so it also works behind a reverse proxy that mounts
    the relay under /bridge. Standalone, those same paths must route
    to the bare endpoints instead of 404ing.
    """
    if path == "/bridge":
        return "/"
    if path.startswith("/bridge/"):
        return path[len("/bridge"):]
    return path


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep logs quiet
        pass

    def _agent(self, parsed):
        qs = parse_qs(parsed.query)
        given = self.headers.get("X-Bridge-Token") or (qs.get("token") or [None])[0]
        if given is None:
            return None
        for tok, info in list(TOKENS.items()):
            if secrets.compare_digest(given, tok):
                return dict(info, _token=tok)
        return None

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path, content_type):
        try:
            with open(path, "rb") as f:
                body = f.read()
        except Exception:
            return self._send_json(404, {"error": "not found"})
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = _route_path(parsed.path)
        # Public shell assets (no data in them): the dashboard page and icons.
        # All data endpoints below stay token-gated.
        if path in ("/dashboard", "/"):
            return self._send_file(DASHBOARD_PATH, "text/html; charset=utf-8")
        if path == "/favicon.ico":
            return self._send_file(os.path.join(STATIC_DIR, "favicon.ico"), "image/x-icon")
        if path == "/icon.png":
            return self._send_file(os.path.join(STATIC_DIR, "icon128.png"), "image/png")
        agent = self._agent(parsed)
        if agent is None:
            return self._send_json(401, {"error": "bad token"})
        if path == "/poll":
            return self._poll(agent)
        if path == "/sessions":
            return self._sessions()
        if path == "/feed":
            return self._feed()
        if path == "/tokens":
            return self._tokens_list(agent)
        if path.startswith("/result/"):
            return self._get_result(path[len("/result/"):])
        return self._send_json(404, {"error": "not found"})

    def _feed(self):
        with _lock:
            items = [{k: v for k, v in item.items() if not k.startswith("_")}
                     for item in reversed(_history)]
            queued = len(_queue)
        done = [i for i in items if i["status"] == "done"]
        ok_count = sum(1 for i in done if i["ok"])
        self._send_json(200, {
            "version": VERSION, "name": "Agent Inspecto",
            "serverTime": datetime.now().astimezone().isoformat(timespec="seconds"),
            "queued": queued,
            "stats": {"total": len(items), "done": len(done),
                      "ok": ok_count, "failed": len(done) - ok_count},
            "items": items,
        })

    def do_POST(self):
        parsed = urlparse(self.path)
        path = _route_path(parsed.path)
        agent = self._agent(parsed)
        if agent is None:
            return self._send_json(401, {"error": "bad token"})
        try:
            body = _read_json(self)
        except Exception as e:
            return self._send_json(400, {"error": "bad json: " + str(e)})
        if path == "/cmd":
            return self._cmd(agent, body)
        if path == "/result":
            return self._store_result(body)
        if path == "/tokens":
            return self._tokens_add(agent, body)
        return self._send_json(404, {"error": "not found"})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = _route_path(parsed.path)
        agent = self._agent(parsed)
        if agent is None:
            return self._send_json(401, {"error": "bad token"})
        try:
            body = _read_json(self)
        except Exception as e:
            return self._send_json(400, {"error": "bad json: " + str(e)})
        if path == "/tokens":
            return self._tokens_revoke(agent, body)
        return self._send_json(404, {"error": "not found"})

    # -- runtime token registry (dashboard-managed) ----------------
    def _tokens_guard(self, agent):
        if agent.get("origins") is not None:
            self._send_json(403, {"error": "scoped tokens cannot manage tokens"})
            return False
        return True

    def _tokens_list(self, agent):
        if not self._tokens_guard(agent):
            return
        out = [{"name": info["name"],
                "scoped": info.get("origins") is not None,
                "source": info.get("source", "env")}
               for info in TOKENS.values()]
        out.sort(key=lambda x: x["name"])
        self._send_json(200, {"tokens": out})

    def _tokens_add(self, agent, body):
        if not self._tokens_guard(agent):
            return
        name = str(body.get("name") or "").strip()
        tok = str(body.get("token") or "").strip()
        if not _valid_token_name(name):
            return self._send_json(400, {"error": "name must be 1-32 chars: letters, digits, - or _"})
        if not _valid_token_value(tok):
            return self._send_json(400, {"error": "token must be 16-256 chars, no @, comma or spaces"})
        with _lock:
            if tok in TOKENS:
                return self._send_json(409, {"error": "that token is already registered"})
            if any(i["name"] == name for i in TOKENS.values()):
                return self._send_json(409, {"error": "a token named " + name + " already exists"})
            mapping = _load_file_tokens()
            mapping[name] = tok
            try:
                _save_file_tokens(mapping)
            except OSError as e:
                return self._send_json(500, {"error": "could not persist token: " + str(e)})
            TOKENS[tok] = {"name": name, "origins": None, "source": "file"}
        _audit(agent["name"], "token_add", name, name)
        self._send_json(200, {"ok": True, "name": name})

    def _tokens_revoke(self, agent, body):
        if not self._tokens_guard(agent):
            return
        name = str(body.get("name") or "").strip()
        with _lock:
            target = None
            for tok, info in TOKENS.items():
                if info["name"] == name:
                    target = (tok, info)
                    break
            if target is None:
                return self._send_json(404, {"error": "no token named " + name})
            tok, info = target
            if tok == agent.get("_token"):
                return self._send_json(400, {"error": "cannot revoke the token you are using"})
            if info.get("source") != "file":
                return self._send_json(400, {"error": "env tokens cannot be revoked here - remove them from the relay config"})
            mapping = _load_file_tokens()
            mapping.pop(name, None)
            try:
                _save_file_tokens(mapping)
            except OSError as e:
                return self._send_json(500, {"error": "could not persist revoke: " + str(e)})
            TOKENS.pop(tok, None)
        _audit(agent["name"], "token_revoke", name, name)
        self._send_json(200, {"ok": True, "name": name})

    def _sessions(self):
        now = datetime.now().timestamp()
        with _lock:
            out = [dict(v) for v in _instances.values()]
        for v in out:
            v["ageSeconds"] = int(now - v.pop("lastSeenTs"))
        self._send_json(200, {"instances": out})

    def _poll(self, agent):
        instance = self.headers.get("X-Inspecto-Instance") or "main"
        key = (agent["name"], instance)
        with _lock:
            _instances[key] = {
                "agent": agent["name"], "instance": instance,
                "lastSeen": datetime.now().astimezone().isoformat(timespec="seconds"),
                "lastSeenTs": datetime.now().timestamp(),
                "version": _instances.get(key, {}).get("version"),
                "lane": _instances.get(key, {}).get("lane"),
            }
            if not _queue:
                _lock.wait(timeout=POLL_WAIT_SECONDS)
            cmd = None
            for i, c in enumerate(_queue):
                if not c.get("instance") or c["instance"] == instance:
                    cmd = _queue.pop(i)
                    break
        self._send_json(200, {"command": cmd} if cmd else {})

    def _scope_target(self, ctype, origin_pattern, params):
        """The host-ish value a scoped token is checked against."""
        if origin_pattern:
            return origin_pattern
        if ctype == "cookies":
            return params.get("domain", "")
        if ctype in ("cookie_set", "cookie_delete"):
            return _host_of(params.get("url", ""))
        if ctype == "tabs_create":
            return _host_of(params.get("url", ""))
        return ""

    def _cmd(self, agent, body):
        ctype = body.get("type") or ("eval" if body.get("code") else None)
        if not ctype:
            return self._send_json(400, {"error": "type or code is required"})
        if ctype not in KNOWN_TYPES:
            return self._send_json(400, {"error": "unknown type: " + str(ctype)})
        params = dict(body.get("params") or {})
        for key in PARAM_KEYS:
            if key in body and key not in params:
                params[key] = body[key]
        origin_pattern = body.get("originPattern", "") or ""
        tab_id = body.get("tabId", params.get("tabId"))
        url_substring = body.get("urlSubstring", params.get("urlSubstring"))

        # --- validation per type ---
        if ctype == "eval" and not body.get("code"):
            return self._send_json(400, {"error": "code is required for eval"})
        if ctype == "proxy" and params.get("action") not in ("on", "off", "status", "lane", None):
            return self._send_json(400, {"error": "params.action must be on, off, status or lane for proxy"})
        if ctype == "cookies" and not params.get("domain"):
            return self._send_json(400, {"error": "params.domain is required for cookies"})
        if ctype == "cookie_set" and not (
                params.get("url") and params.get("name")
                and params.get("value") is not None):
            return self._send_json(
                400, {"error": "params.url, params.name and params.value are required for cookie_set"})
        if ctype == "cookie_delete" and not (params.get("url") and params.get("name")):
            return self._send_json(
                400, {"error": "params.url and params.name are required for cookie_delete"})
        if ctype == "tabs_create" and not str(
                params.get("url") or "").startswith(("http://", "https://")):
            return self._send_json(
                400, {"error": "params.url must start with http:// or "
                               "https:// for tabs_create"})
        targeted = {"eval", "netlog_start", "netlog_stop", "netlog",
                    "consolelog", "intercept", "snapshot", "storage", "har",
                    "replay", "pack", "scan"}
        if ctype in targeted and not (origin_pattern or tab_id or url_substring):
            return self._send_json(
                400, {"error": "originPattern, tabId or urlSubstring is required for " + ctype})

        # --- per-token origin scoping ---
        origins = agent["origins"]
        if origins is not None:
            target = self._scope_target(ctype, origin_pattern, params)
            if target:
                if not _origin_allowed(target, origins):
                    return self._send_json(
                        403, {"error": "origin outside token allowlist: " + target})
            elif ctype not in ("tabs", "sysinfo", "egress", "proxy", "rules"):
                return self._send_json(
                    403, {"error": "scoped token requires an originPattern "
                                   "or cookie domain inside its allowlist"})

        cmd = {
            "id": uuid.uuid4().hex,
            "type": ctype,
            "originPattern": origin_pattern,
            "code": body.get("code", ""),
            "params": params,
            "tabId": tab_id,
            "urlSubstring": url_substring,
            "timeout": body.get("timeout", 60),
            "agent": agent["name"],
            "instance": body.get("instance") or None,
        }
        with _lock:
            _queue.append(cmd)
            _commands[cmd["id"]] = {
                "agent": agent["name"], "type": ctype,
                "originPattern": origin_pattern,
                "instance": cmd["instance"],
            }
            _lock.notify_all()
        if ctype == "eval":
            payload_for_hash = cmd["code"]
        else:
            payload_for_hash = json.dumps(params, sort_keys=True, default=str)
        _audit(agent["name"], ctype, origin_pattern, payload_for_hash)
        with _lock:
            _history.append({
                "id": cmd["id"], "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                "agent": agent["name"], "type": ctype,
                "originPattern": origin_pattern,
                "code": cmd["code"] if ctype == "eval" else "",
                "params": params if ctype != "eval" else {},
                "status": "queued", "ok": None, "durationMs": None,
                "instance": cmd["instance"], "lane": None, "proxyMode": None,
                "tab": None, "error": None, "resultPreview": None,
                "_t0": datetime.now().timestamp(),
            })
            del _history[:-HISTORY_CAP]
        self._send_json(200, {"id": cmd["id"]})

    def _store_result(self, body):
        cid = body.get("id")
        if not cid:
            return self._send_json(400, {"error": "id is required"})
        with _lock:
            _results[cid] = {
                "ok": bool(body.get("ok")),
                "result": body.get("result"),
                "error": body.get("error"),
                "tab": body.get("tab"),
                "meta": body.get("meta"),
            }
            meta_in = body.get("meta") or {}
            if meta_in.get("instance"):
                for key, v in _instances.items():
                    if key[1] == meta_in["instance"]:
                        v["version"] = meta_in.get("version")
                        v["lane"] = meta_in.get("lane")
                        v["lastSeenTs"] = datetime.now().timestamp()
            for item in _history:
                if item["id"] == cid:
                    item["status"] = "done"
                    item["ok"] = bool(body.get("ok"))
                    item["durationMs"] = int((datetime.now().timestamp() - item.pop("_t0", datetime.now().timestamp())) * 1000)
                    item["tab"] = body.get("tab")
                    item["error"] = body.get("error")
                    if meta_in:
                        item["lane"] = meta_in.get("lane")
                        item["proxyMode"] = meta_in.get("proxyMode")
                        if meta_in.get("instance"):
                            item["instance"] = meta_in["instance"]
                    try:
                        preview = json.dumps(body.get("result"), ensure_ascii=False, default=str)
                    except Exception:
                        preview = str(body.get("result"))
                    item["resultPreview"] = preview[:12000] if preview else None
                    break
            _lock.notify_all()
        self._send_json(200, {"stored": True})

    def _get_result(self, cid):
        with _lock:
            stored = _results.get(cid)
            meta = _commands.get(cid)
        if stored is not None:
            out = {"status": "done", **stored}
            if meta:
                out["agent"] = meta["agent"]
            return self._send_json(200, out)
        if meta is not None:
            return self._send_json(200, {"status": "pending", "agent": meta["agent"]})
        return self._send_json(404, {"status": "unknown"})


def _tls_enabled():
    if "--tls" in sys.argv[1:]:
        return True
    if "--no-tls" in sys.argv[1:]:
        return False
    return os.environ.get("BRIDGE_TLS", "").strip().lower() in (
        "1", "true", "yes", "on")


TLS = _tls_enabled()
SCHEME = "https" if TLS else "http"


def _tls_paths():
    cert = os.environ.get("BRIDGE_TLS_CERT", "")
    key = os.environ.get("BRIDGE_TLS_KEY", "")
    if cert or key:
        if not (cert and key):
            raise SystemExit(
                "BRIDGE_TLS_CERT and BRIDGE_TLS_KEY must be set together.")
        return cert, key, False
    tls_dir = os.environ.get("BRIDGE_TLS_DIR") or os.path.join(
        os.path.expanduser("~"), ".agent-inspecto", "tls")
    return (os.path.join(tls_dir, "cert.pem"),
            os.path.join(tls_dir, "key.pem"), True)


def _ensure_self_signed(cert, key):
    """Mint a self-signed cert for 127.0.0.1/localhost once, via openssl."""
    if os.path.exists(cert) and os.path.exists(key):
        return
    openssl = shutil.which("openssl")
    if not openssl:
        raise SystemExit(
            "BRIDGE_TLS needs a certificate and openssl was not found to "
            "generate one.\nInstall openssl, or create a pair yourself:\n"
            "  openssl req -x509 -newkey rsa:2048 -nodes -days 825 \\\n"
            "    -keyout key.pem -out cert.pem -subj /CN=localhost \\\n"
            "    -addext subjectAltName=IP:127.0.0.1,DNS:localhost\n"
            "then restart with BRIDGE_TLS_CERT=cert.pem "
            "BRIDGE_TLS_KEY=key.pem.\n"
            "Refusing to fall back to plain HTTP when TLS was requested.")
    os.makedirs(os.path.dirname(cert), exist_ok=True)
    cmd = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-days", "825", "-keyout", key, "-out", cert,
           "-subj", "/CN=localhost",
           "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        # Older openssl without -addext: retry via a temp config file.
        cfg = cert + ".cnf"
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\n"
                     "[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
        proc = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "825", "-keyout", key, "-out", cert,
             "-subj", "/CN=localhost", "-config", cfg],
            capture_output=True, text=True)
        try:
            os.remove(cfg)
        except OSError:
            pass
    if proc.returncode != 0:
        raise SystemExit("openssl failed to generate a certificate:\n"
                         + (proc.stderr or proc.stdout).strip())
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    print("Generated a self-signed TLS certificate at " + cert
          + " (valid for 127.0.0.1 and localhost).", flush=True)


def _wrap_tls(server):
    cert, key, managed = _tls_paths()
    if managed:
        _ensure_self_signed(cert, key)
    elif not (os.path.exists(cert) and os.path.exists(key)):
        raise SystemExit("BRIDGE_TLS_CERT/BRIDGE_TLS_KEY point at missing "
                         "files: " + cert + " / " + key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return cert


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    if TLS:
        _wrap_tls(server)
    names = sorted({info["name"] for info in TOKENS.values()})
    print("Agent Inspecto relay v" + VERSION
          + " listening on " + SCHEME + "://0.0.0.0:" + str(PORT)
          + " for agents: " + ", ".join(names), flush=True)
    if TLS:
        print("Self-signed certificate: open " + SCHEME + "://127.0.0.1:"
              + str(PORT) + " in the browser once and accept the "
              "certificate warning, or the extension cannot reach the "
              "relay. Agents using the CLI/MCP against this relay need "
              "BRIDGE_TLS_INSECURE=1 (or BRIDGE_CA_CERT=<cert path>).",
              flush=True)
    _print_setup_help()
    server.serve_forever()


def _print_setup_help():
    """Token flow, both directions, printed once at startup.

    The user is an agent user: the token either travels from the
    extension into the agent, or from here into the extension popup.
    When we minted the token, print it with a paste-ready MCP config.
    When the owner configured it via env, never echo it back.
    """
    url = SCHEME + "://127.0.0.1:" + str(PORT)
    if GENERATED_TOKEN:
        mcp = {
            "mcpServers": {
                "agent-inspecto": {
                    "command": "npx",
                    "args": ["-y", "-p", "agent-inspecto", "agent-inspecto-mcp"],
                    "env": dict(
                        {"BRIDGE_URL": url, "BRIDGE_TOKEN": GENERATED_TOKEN},
                        **({"BRIDGE_TLS_INSECURE": "1"} if TLS else {})),
                }
            }
        }
        print("\nNo BRIDGE_TOKEN was set, so one was generated for this run:\n"
              "\n  " + GENERATED_TOKEN + "\n"
              "\n1. Paste it into the extension: Inspecto icon -> Token field -> Save.\n"
              "2. Give it to your agent - paste this into its MCP config:\n\n"
              + json.dumps(mcp, indent=2) + "\n"
              "\nThis token dies when the relay stops. To keep one token across\n"
              "restarts, start the relay with BRIDGE_TOKEN set to a value you\n"
              "generated in the extension popup (Generate -> Copy), or reuse\n"
              "the token above.\n", flush=True)
    else:
        print("Token configured via environment (not echoed). The same value\n"
              "must be in the extension popup (Inspecto icon -> Token -> Save)\n"
              "and in your agent config as BRIDGE_TOKEN, with BRIDGE_URL=" + url + ".\n"
              "No token handy? Open the popup, hit Generate, then Copy it into\n"
              "your agent and restart this relay with BRIDGE_TOKEN set to it.\n",
              flush=True)


if __name__ == "__main__":
    main()
