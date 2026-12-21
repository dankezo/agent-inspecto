#!/usr/bin/env python3
"""Agent Inspecto relay (v3.10.0, leap oracles: diff/replay/
verifier/seed/invariant).

Tiny token-authenticated HTTP relay between agents (client/bridge.py, the
MCP server, plain scripts) and the Chrome/Edge extension. Python standard
library only, no pip dependencies.

Endpoints:
  POST /cmd            typed command -> {id}
  GET  /poll           long poll (25s) -> {command: {...}} or {}
  POST /result         {id, ok, result|error, tab} -> {stored: true}
  GET  /result/<id>    -> {status: pending|acked|done|cancelled, hung,
                           timing:{queueMs,ackMs,execMs,totalMs,...}}
                           ?wait=<sec<=25> long-polls until done/cancelled
  POST /ack            {id} extension receipt ack -> {acked, cancelled}
  POST /cancel         {id} agent cancels a queued/acked command
  otp_fill command     verification-code channel: code resolves
                       inside the extension (gmail/vault/fetch),
                       raw code params refused, one-time
                       requestId + expiry + site binding here
  POST /heartbeat      {instance, handler:{...}} honest handler state
  GET  /version-manifest  {latest, minSupported, zipUrl, notes,
                           wandLatest} update check (token-gated)
  POST /hand-queue     register/update a pending hand step
  GET  /hand-queue     pending hand steps, oldest first (stale expire)
  POST /hand-queue/<id>/resolve  mark a hand step resolved
  POST/GET /profiles   A/B isolated profile registry (labels only,
                       never secrets or full user-data-dir paths)
  MemoryKernel (unscoped tokens only): GET/POST /memory (revisioned,
  expectedRevision -> 409 STALE_REVISION), GET/POST /memory/cells
  (clean-cell ledger), POST/GET/DELETE /lease, POST /dedup (durable
  lease), GET/POST /graph/assets + /graph/exploration (dual-graph;
  finding nodes are POE-gated), GET /graph/coverage,
  POST /plan/compile (compile gate + decided_by audit + optional
  atomic lease), GET /plan/decisions
  Multi-agent lite (2 roles only, coordinator + verifier):
  POST/GET /agents/tasks, GET /agents/tasks/<id>,
  POST /agents/tasks/claim|release|spend|verify,
  GET /agents/decisions (decided_by audit for every attempt).
  Claim is claim-once on the durable lease table with expiry;
  budgets are per role per task (claim charges coordinator 1,
  verify charges verifier 1, spend charges explicit units);
  verify rechecks the pack receipt server-side and only then
  grants the proven label. Role names are decided_by strings
  (coordination/audit, like plan decided_by - not an authz
  boundary against an unscoped token holder).

Command shape (v2):
  {"type": "eval", "originPattern": "phongvu.vn", "code": "...", "timeout": 60}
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

Every command is appended to a JSONL audit log as
{ts, agent, type, originPattern, codeHash} where codeHash is the sha256
of the code (eval) or of the canonical JSON params (other types). The
payload itself is never stored in the log.

Config: BRIDGE_PORT (env, default 8791), BRIDGE_AUDIT_LOG (env, default
audit.log.jsonl next to this file). Binds 0.0.0.0.
"""
import hashlib
import json
import os
import re
import secrets
import base64
import ipaddress
import threading
import time
import traceback
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "3.10.1"
# Update manifest: latest tracks this relay build; minSupported is the
# oldest extension/Wand build the relay contract still serves. zipUrl
# stays null until a public package URL is published - clients must
# treat null as "no direct download", never guess a URL.
MIN_SUPPORTED_VERSION = "3.10.0"
VERSION_NOTES = ("Inspecto 3.10.0: version manifest, hand-step queue, "
                 "A/B profile registry, magic-link / SMS-OTP channels "
                 "(raw codes and links never transit the relay).")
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
    "tabs_close", "tabs_activate", "focus",
    "ax_snapshot", "click_ref", "type_ref", "select_ref", "wait_for", "dialog", "upload", "download", "screenshot",
    "needs_hand", "session_check", "ws_send", "capture_extra", "macro_record", "macro_replay",
    "vault", "vault_fill", "autobuy", "bola", "profile_seed", "session_recover", "screenshot_marks", "click_mark",
    "cdp", "api_map", "framework_probe", "re_probe", "timeline", "security_audit",
    "intent_login", "intent_fill_form", "intent_paginate",
    "intent_extract_table", "tab_proxy", "ws_page", "watcher", "redteam_probe",
    "authz_watch", "injection_scan", "ai_probe", "race_burst",
    "parser_probe", "excavate", "triage", "scope_import",
    "integrity_check", "api_gate", "exec_monitor", "pattern_pack",
    "toolchain_plan", "lab_telemetry", "capability_registry", "compile_plan",
    "ws_page", "batch", "fp_eval", "lightfuzz",
    "diff_oracle", "replay_compile", "verifier_kill",
    "seed_distill", "invariant_mine", "otp_fill",
    "magic_link", "otp_sms", "print_pdf", "device_emulate",
    "hand_queue", "version_check",
}

# Companion-kind command types (Tier 5). Delivered only to instances
# that poll with X-Inspecto-Kind: companion; extension types are never
# delivered to a companion and vice versa (fail closed both ways).
COMPANION_TYPES = {"companion_exec", "companion_job", "companion_file", "companion_lab", "companion_sysinfo", "companion_tools", "companion_cron",
                   "companion_oast", "companion_race", "companion_parser", "companion_recon",
                   "companion_profile", "companion_download", "companion_otp_sms",
                   "companion_proxy"}

# Flat top-level fields that are merged into params when present.
PARAM_KEYS = (
    "domain", "url", "name", "value", "filter", "limit", "reveal",
    "urlPattern", "action", "modifyHeaders", "modifyBody",
    "path", "secure", "httpOnly", "sameSite", "expirationDate",
    "lane", "method", "headers", "body", "rule", "id", "enabled",
    "active", "windowId", "idleCloseMinutes",
    "holdMs", "fallbackActivate", "force",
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
    """token -> {"name": str, "origins": None (all) or [origin, ...]}"""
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
    if not agents:
        tok = secrets.token_hex(16)
        agents[tok] = {"name": "default", "origins": None,
                       "source": "generated"}
        print("WARNING: no BRIDGE_TOKEN/BRIDGE_TOKENS set; generated token "
              "for this run: " + tok, flush=True)
    return agents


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


TOKENS = _load_tokens()

_lock = threading.Condition()
_audit_lock = threading.Lock()
_queue = []      # pending command dicts, FIFO
_results = {}    # id -> stored result dict
_commands = {}   # id -> {"agent": name, "type": str, "originPattern": str}
_instances = {}  # (agent, instance) -> {agent, instance, lastSeen, version, lane, kind, handler}
INSTANCE_TTL_SECONDS = float(os.environ.get(
    "BRIDGE_INSTANCE_TTL_SECONDS", "3600"))


def _prune_instances_locked(now):
    """Drop registry rows silent for over an hour. A deleted Wand
    must age live -> stale -> gone, never linger as a live-looking
    registry ghost. Caller holds _lock."""
    dead = [key for key, value in _instances.items()
            if now - value.get("lastSeenTs", 0) > INSTANCE_TTL_SECONDS]
    for key in dead:
        _instances.pop(key, None)
    return len(dead)
_progress = {}   # command id -> [progress events] (companion streaming)
_notifications = {}  # id -> needs-hand phone handoff record
_triggers = []       # watcher trigger records, newest last, capped
_otp_requests = {}   # otp_fill requestId -> expiry ts (one-time handoff)
_hand_queue = {}     # id -> pending hand-step record (in-memory; a relay
                     # restart drops it, like _notifications - the agent
                     # re-registers, nothing durable is promised)
_profiles = {}       # name -> A/B profile registry record (labels only)
HAND_QUEUE_CAP = 200
PROFILE_KINDS = ("profile-a", "profile-b")
_history = []    # dashboard feed: newest last, capped at HISTORY_CAP entries.
                 # In-memory only (never written to disk): the eval code and a
                 # short result preview live here so the owner dashboard at
                 # /dashboard can show code runs live. Token-gated like /cmd.
HISTORY_CAP = 200

_SENSITIVE_PARAM = re.compile(
    r"value|pin|password|passwd|secret|token|otp|cvc|cvv|authorization"
    r"|api[-_]?key|cookie|credential|magic[-_]?link", re.I)


def _redact_params(obj):
    """History copy of command params with secrets stripped.

    The queued command keeps real params (the extension needs the
    vault value to store it); the dashboard feed history must never
    carry them - vault values, PINs, cookie values, auth headers.
    """
    if isinstance(obj, list):
        return [_redact_params(v) for v in obj]
    if isinstance(obj, dict):
        return {k: ("[redacted]" if _SENSITIVE_PARAM.search(str(k))
                    else _redact_params(v)) for k, v in obj.items()}
    return obj
DASHBOARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def _host_of(value):
    value = str(value or "").strip().lower()
    if "://" in value:
        try:
            return urlparse(value).hostname or ""
        except ValueError:
            # e.g. an invalid IPv6 literal: no host, never an exception
            # escaping the handler (that drops the connection with no
            # JSON response at all - fullscale 2026-12-15).
            return ""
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
    if length < 0:
        raise ValueError("negative Content-Length")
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



# --- Rooms 4 + 8 + 10: MemoryKernel, dual-graph lite, compile gate ---
# One SQLite file is the durable brain: monotonic revision, leases,
# clean-cell ledger, asset graph, exploration graph, plan decisions.
# Every mutation bumps the revision inside the same transaction and
# appends a transition row, so a writer holding a stale revision is
# rejected instead of silently overwriting a peer agent's work
# (PentestGPT MemoryKernel), coverage is queryable per asset instead
# of living in a feed (ARTEX dual-graph), and plan decisions are
# audited with their decider (ARTEX decided_by).
import sqlite3 as _sqlite3
_MEMORY_PATH = os.environ.get("INSPECTO_MEMORY_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "target-memory.db"))


class StaleRevisionError(Exception):
    def __init__(self, current):
        super().__init__("stale revision; current is %d" % current)
        self.current = current


class KernelError(Exception):
    def __init__(self, message, status=400, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


def _kernel_conn():
    conn = _sqlite3.connect(_MEMORY_PATH)
    conn.isolation_level = None  # explicit BEGIN IMMEDIATE per mutation
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, "
                 "ts TEXT, target TEXT, kind TEXT, summary TEXT, data TEXT)")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(events)")]
    if "revision" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN revision INTEGER")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_target "
                 "ON events(target, kind)")
    conn.execute("CREATE TABLE IF NOT EXISTS kernel_state "
                 "(key TEXT PRIMARY KEY, value INTEGER)")
    conn.execute("INSERT OR IGNORE INTO kernel_state(key,value) "
                 "VALUES('revision',0)")
    conn.execute("CREATE TABLE IF NOT EXISTS transitions "
                 "(revision INTEGER PRIMARY KEY, ts TEXT, op TEXT, detail TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS leases "
                 "(key TEXT PRIMARY KEY, owner TEXT, acquired_at REAL, "
                 "expires_at REAL)")
    conn.execute("CREATE TABLE IF NOT EXISTS clean_cells "
                 "(target TEXT, cell_id TEXT, role TEXT, object TEXT, "
                 "action TEXT, status TEXT, evidence_ref TEXT, "
                 "tested_at TEXT, reason TEXT, revision INTEGER, "
                 "PRIMARY KEY(target, cell_id))")
    conn.execute("CREATE TABLE IF NOT EXISTS asset_nodes "
                 "(id TEXT PRIMARY KEY, kind TEXT, label TEXT, target TEXT, "
                 "data TEXT, revision INTEGER, updated_at TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS asset_edges "
                 "(src TEXT, dst TEXT, rel TEXT, PRIMARY KEY(src,dst,rel))")
    conn.execute("CREATE TABLE IF NOT EXISTS exploration_nodes "
                 "(id TEXT PRIMARY KEY, asset_id TEXT, kind TEXT, label TEXT, "
                 "status TEXT, evidence_ref TEXT, excerpt TEXT, "
                 "evidence_hash TEXT, data TEXT, revision INTEGER, "
                 "updated_at TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS exploration_edges "
                 "(src TEXT, dst TEXT, rel TEXT, PRIMARY KEY(src,dst,rel))")
    conn.execute("CREATE TABLE IF NOT EXISTS plan_decisions "
                 "(id INTEGER PRIMARY KEY, ts TEXT, agent TEXT, "
                 "decided_by TEXT, verdict TEXT, plan_hash TEXT, "
                 "issues TEXT, lease_key TEXT, revision INTEGER)")
    # Multi-agent lite: exactly two roles per task. The coordinator
    # owns/claims the unit and its budget; the verifier (a different
    # decided_by) rechecks evidence before any proven label.
    conn.execute("CREATE TABLE IF NOT EXISTS agent_tasks "
                 "(id TEXT PRIMARY KEY, title TEXT, status TEXT, "
                 "coordinator TEXT, verifier TEXT, "
                 "budget_coordinator INTEGER, budget_verifier INTEGER, "
                 "spent_coordinator INTEGER, spent_verifier INTEGER, "
                 "lease_key TEXT, pack_hash TEXT, receipt TEXT, "
                 "proven INTEGER, created_at TEXT, updated_at TEXT, "
                 "revision INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS agent_decisions "
                 "(id INTEGER PRIMARY KEY, ts TEXT, task_id TEXT, "
                 "role TEXT, action TEXT, agent TEXT, decided_by TEXT, "
                 "outcome TEXT, units INTEGER, detail TEXT, "
                 "revision INTEGER)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_decisions_task "
                 "ON agent_decisions(task_id, id)")
    return conn


def _now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _current_revision(conn):
    return conn.execute(
        "SELECT value FROM kernel_state WHERE key='revision'").fetchone()[0]


def _check_revision(conn, expected):
    if expected is not None and int(expected) != _current_revision(conn):
        raise StaleRevisionError(_current_revision(conn))


def _bump(conn, op, detail):
    rev = _current_revision(conn) + 1
    conn.execute("UPDATE kernel_state SET value=? WHERE key='revision'",
                 (rev,))
    conn.execute("INSERT INTO transitions(revision,ts,op,detail) "
                 "VALUES(?,?,?,?)",
                 (rev, _now_iso(), op, str(detail)[:500]))
    return rev


def memory_revision():
    with _lock:
        conn = _kernel_conn()
        try:
            return _current_revision(conn)
        finally:
            conn.close()


def memory_add(target, kind, summary, data, expected_revision=None):
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            _check_revision(conn, expected_revision)
            rev = _bump(conn, "memory_add", "%s/%s" % (target, kind))
            cur = conn.execute(
                "INSERT INTO events(ts,target,kind,summary,data,revision) "
                "VALUES(?,?,?,?,?,?)",
                (_now_iso(), str(target)[:200], str(kind)[:60],
                 str(summary)[:500],
                 json.dumps(data)[:20000] if data is not None else None,
                 rev))
            conn.commit()
            return cur.lastrowid, rev
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def memory_query(target=None, kind=None, limit=100):
    q = "SELECT id,ts,target,kind,summary,data,revision FROM events WHERE 1=1"
    args = []
    if target:
        q += " AND target=?"; args.append(str(target))
    if kind:
        q += " AND kind=?"; args.append(str(kind))
    q += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(1000, int(limit))))
    with _lock:
        conn = _kernel_conn()
        try:
            rows = conn.execute(q, args).fetchall()
            rev = _current_revision(conn)
        finally:
            conn.close()
    return rev, [{"id": r[0], "ts": r[1], "target": r[2], "kind": r[3],
                  "summary": r[4],
                  "data": json.loads(r[5]) if r[5] else None,
                  "revision": r[6]} for r in rows]


# -- leases: one executor per key, expiry makes a dead holder stealable --
def lease_acquire(key, owner, ttl_sec=3600, allow_renew=True):
    key, owner = str(key)[:200], str(owner)[:100]
    if not key or not owner:
        raise KernelError("lease key and owner are required")
    ttl = max(1, min(7 * 86400, int(ttl_sec or 3600)))
    now = time.time()
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT owner,expires_at FROM leases "
                               "WHERE key=?", (key,)).fetchone()
            if row and row[1] > now and (row[0] != owner
                                          or not allow_renew):
                conn.rollback()
                return {"claimed": False, "key": key, "owner": row[0],
                        "expiresAt": row[1]}
            conn.execute(
                "INSERT INTO leases(key,owner,acquired_at,expires_at) "
                "VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                "owner=excluded.owner, acquired_at=excluded.acquired_at, "
                "expires_at=excluded.expires_at",
                (key, owner, now, now + ttl))
            rev = _bump(conn, "lease_acquire", key)
            conn.commit()
            return {"claimed": True, "key": key, "owner": owner,
                    "expiresAt": now + ttl, "revision": rev,
                    "renewed": bool(row and row[0] == owner
                                    and row[1] > now)}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def lease_release(key, owner):
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT owner FROM leases WHERE key=?",
                               (str(key),)).fetchone()
            if row is None:
                conn.rollback()
                return {"released": False, "reason": "no such lease"}
            if row[0] != str(owner):
                conn.rollback()
                return {"released": False,
                        "reason": "held by " + row[0]}
            conn.execute("DELETE FROM leases WHERE key=?", (str(key),))
            rev = _bump(conn, "lease_release", str(key))
            conn.commit()
            return {"released": True, "key": str(key), "revision": rev}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def lease_list():
    now = time.time()
    with _lock:
        conn = _kernel_conn()
        try:
            rows = conn.execute(
                "SELECT key,owner,acquired_at,expires_at FROM leases "
                "WHERE expires_at>? ORDER BY key", (now,)).fetchall()
            rev = _current_revision(conn)
        finally:
            conn.close()
    return rev, [{"key": r[0], "owner": r[1], "acquiredAt": r[2],
                  "expiresAt": r[3]} for r in rows]


# -- clean-cell ledger: negative results are durable, evidenced rows --
_CELL_STATUSES = {"clean", "finding", "blocked", "untested"}


def cells_upsert(target, cells, expected_revision=None):
    target = str(target or "")[:200]
    if not target:
        raise KernelError("target is required")
    if not isinstance(cells, list) or not cells:
        raise KernelError("cells must be a non-empty list")
    prepared = []
    for cell in cells:
        cell = cell or {}
        cid = str(cell.get("id") or ":".join(
            str(cell.get(k)) for k in ("role", "object", "action")
            if cell.get(k)))
        if not cid:
            raise KernelError("cell without id/role/object/action")
        status = str(cell.get("status") or "untested").lower()
        if status not in _CELL_STATUSES:
            raise KernelError("bad cell status: " + status)
        if status == "clean" and not (cell.get("evidenceRef")
                                      and cell.get("testedAt")):
            raise KernelError(
                "clean cell %s lacks evidenceRef/testedAt; a negative "
                "result must still be evidenced" % cid)
        if status == "blocked" and not cell.get("reason"):
            raise KernelError("blocked cell %s has no reason" % cid)
        prepared.append((cid, cell, status))
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            _check_revision(conn, expected_revision)
            rev = _bump(conn, "cells_upsert",
                        "%s x%d" % (target, len(prepared)))
            for cid, cell, status in prepared:
                conn.execute(
                    "INSERT INTO clean_cells(target,cell_id,role,object,"
                    "action,status,evidence_ref,tested_at,reason,revision) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(target,cell_id) DO UPDATE SET "
                    "role=excluded.role, object=excluded.object, "
                    "action=excluded.action, status=excluded.status, "
                    "evidence_ref=excluded.evidence_ref, "
                    "tested_at=excluded.tested_at, reason=excluded.reason, "
                    "revision=excluded.revision",
                    (target, cid, cell.get("role"), cell.get("object"),
                     cell.get("action"), status, cell.get("evidenceRef"),
                     cell.get("testedAt"), cell.get("reason"), rev))
            conn.commit()
            return {"target": target, "upserted": len(prepared),
                    "revision": rev}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def cells_query(target):
    with _lock:
        conn = _kernel_conn()
        try:
            rows = conn.execute(
                "SELECT cell_id,role,object,action,status,evidence_ref,"
                "tested_at,reason,revision FROM clean_cells "
                "WHERE target=? ORDER BY cell_id", (str(target),)).fetchall()
            rev = _current_revision(conn)
        finally:
            conn.close()
    cells = [{"id": r[0], "role": r[1], "object": r[2], "action": r[3],
              "status": r[4], "evidenceRef": r[5], "testedAt": r[6],
              "reason": r[7], "revision": r[8]} for r in rows]
    counts = {s: sum(1 for c in cells if c["status"] == s)
              for s in sorted(_CELL_STATUSES)}
    return rev, cells, counts


# -- dual-graph lite: what exists (assets) vs what was tried ----------
def _graph_upsert(table_nodes, table_edges, nodes, edges, node_sql,
                  prepare, expected_revision, op):
    if not isinstance(nodes, list) or not nodes:
        raise KernelError("nodes must be a non-empty list")
    edges = edges or []
    if not isinstance(edges, list):
        raise KernelError("edges must be a list")
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            _check_revision(conn, expected_revision)
            rev = _bump(conn, op, "nodes x%d edges x%d"
                        % (len(nodes), len(edges)))
            for node in nodes:
                conn.execute(node_sql, prepare(conn, node, rev))
            known = {r[0] for r in conn.execute(
                "SELECT id FROM " + table_nodes)}
            for edge in edges:
                src = str((edge or {}).get("src") or "")
                dst = str((edge or {}).get("dst") or "")
                rel = str((edge or {}).get("rel") or "related")[:60]
                if src not in known or dst not in known:
                    raise KernelError(
                        "edge endpoint unknown: %s -> %s" % (src, dst))
                conn.execute(
                    "INSERT OR IGNORE INTO %s(src,dst,rel) VALUES(?,?,?)"
                    % table_edges, (src, dst, rel))
            conn.commit()
            return {"upserted": len(nodes), "edges": len(edges),
                    "revision": rev}
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def assets_upsert(nodes, edges, expected_revision=None):
    def prepare(conn, node, rev):
        node = node or {}
        nid = str(node.get("id") or "")
        if not nid:
            raise KernelError("asset node without id")
        return (nid[:300], str(node.get("kind") or "asset")[:60],
                str(node.get("label") or nid)[:300],
                str(node.get("target") or "")[:200] or None,
                json.dumps(node.get("data"))[:20000]
                if node.get("data") is not None else None,
                rev, _now_iso())
    return _graph_upsert(
        "asset_nodes", "asset_edges", nodes, edges,
        "INSERT INTO asset_nodes(id,kind,label,target,data,revision,"
        "updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
        "kind=excluded.kind, label=excluded.label, target=excluded.target, "
        "data=excluded.data, revision=excluded.revision, "
        "updated_at=excluded.updated_at",
        prepare, expected_revision, "assets_upsert")


_EXPL_STATUSES = {"untested", "testing", "clean", "finding", "blocked"}


def _receipt_check(excerpt, body):
    """Verbatim excerpt in evidence body; only CRLF is normalized.
    Returns (offset, evidence_hash) or raises KernelError."""
    if not excerpt or len(str(excerpt).strip()) < 12:
        raise KernelError("finding node needs an excerpt of 12+ chars")
    if not body:
        raise KernelError("finding node needs the evidence body the "
                          "excerpt was taken from")
    needle = str(excerpt).replace("\r\n", "\n").replace("\r", "\n")
    haystack = str(body).replace("\r\n", "\n").replace("\r", "\n")
    offset = haystack.find(needle)
    if offset == -1:
        raise KernelError("excerpt not found verbatim in evidence body; "
                          "a finding node cannot be asserted, only "
                          "grounded")
    return offset, hashlib.sha256(
        str(body).encode("utf-8")).hexdigest()


def exploration_upsert(nodes, edges, expected_revision=None):
    # Invention (rooms 1+8 fused): a finding node in the exploration
    # graph is POE-gated at write time. The excerpt must occur
    # verbatim in the supplied evidence body or the whole batch is
    # rejected; only the excerpt + body hash are stored, so the graph
    # carries proof anchors without warehousing response bodies.
    def prepare(conn, node, rev):
        node = node or {}
        nid = str(node.get("id") or "")
        if not nid:
            raise KernelError("exploration node without id")
        status = str(node.get("status") or "untested").lower()
        if status not in _EXPL_STATUSES:
            raise KernelError("bad exploration status: " + status)
        asset_id = node.get("assetId") or node.get("asset_id")
        if asset_id and not conn.execute(
                "SELECT 1 FROM asset_nodes WHERE id=?",
                (str(asset_id),)).fetchone():
            raise KernelError("exploration node %s references unknown "
                              "asset %s" % (nid, asset_id))
        excerpt = evidence_hash = None
        ev = node.get("evidence") or {}
        if status == "finding":
            excerpt = node.get("excerpt") or ev.get("excerpt")
            body = node.get("evidenceBody") or ev.get("body")
            _, evidence_hash = _receipt_check(excerpt, body)
        if status == "clean" and not node.get("evidenceRef"):
            raise KernelError("clean exploration node %s lacks "
                              "evidenceRef" % nid)
        return (nid[:300], str(asset_id)[:300] if asset_id else None,
                str(node.get("kind") or "check")[:60],
                str(node.get("label") or nid)[:300], status,
                node.get("evidenceRef"),
                str(excerpt)[:2000] if excerpt else None, evidence_hash,
                json.dumps(node.get("data"))[:20000]
                if node.get("data") is not None else None,
                rev, _now_iso())
    return _graph_upsert(
        "exploration_nodes", "exploration_edges", nodes, edges,
        "INSERT INTO exploration_nodes(id,asset_id,kind,label,status,"
        "evidence_ref,excerpt,evidence_hash,data,revision,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
        "asset_id=excluded.asset_id, kind=excluded.kind, "
        "label=excluded.label, status=excluded.status, "
        "evidence_ref=excluded.evidence_ref, excerpt=excluded.excerpt, "
        "evidence_hash=excluded.evidence_hash, data=excluded.data, "
        "revision=excluded.revision, updated_at=excluded.updated_at",
        prepare, expected_revision, "exploration_upsert")


def graph_query(which, target=None, kind=None, asset_id=None, status=None,
                limit=500):
    limit = max(1, min(2000, int(limit)))
    with _lock:
        conn = _kernel_conn()
        try:
            rev = _current_revision(conn)
            if which == "assets":
                q = ("SELECT id,kind,label,target,data,revision,"
                     "updated_at FROM asset_nodes WHERE 1=1")
                args = []
                if target:
                    q += " AND target=?"; args.append(str(target))
                if kind:
                    q += " AND kind=?"; args.append(str(kind))
                rows = conn.execute(q + " ORDER BY id LIMIT ?",
                                    args + [limit]).fetchall()
                nodes = [{"id": r[0], "kind": r[1], "label": r[2],
                          "target": r[3],
                          "data": json.loads(r[4]) if r[4] else None,
                          "revision": r[5], "updatedAt": r[6]}
                         for r in rows]
                edge_rows = conn.execute(
                    "SELECT src,dst,rel FROM asset_edges").fetchall()
            else:
                q = ("SELECT id,asset_id,kind,label,status,evidence_ref,"
                     "excerpt,evidence_hash,data,revision,updated_at "
                     "FROM exploration_nodes WHERE 1=1")
                args = []
                if asset_id:
                    q += " AND asset_id=?"; args.append(str(asset_id))
                if status:
                    q += " AND status=?"; args.append(str(status))
                if kind:
                    q += " AND kind=?"; args.append(str(kind))
                rows = conn.execute(q + " ORDER BY id LIMIT ?",
                                    args + [limit]).fetchall()
                nodes = [{"id": r[0], "assetId": r[1], "kind": r[2],
                          "label": r[3], "status": r[4],
                          "evidenceRef": r[5], "excerpt": r[6],
                          "evidenceHash": r[7],
                          "data": json.loads(r[8]) if r[8] else None,
                          "revision": r[9], "updatedAt": r[10]}
                         for r in rows]
                edge_rows = conn.execute(
                    "SELECT src,dst,rel FROM exploration_edges").fetchall()
        finally:
            conn.close()
    ids = {n["id"] for n in nodes}
    edges = [{"src": r[0], "dst": r[1], "rel": r[2]} for r in edge_rows
             if r[0] in ids and r[1] in ids]
    return rev, nodes, edges


def graph_coverage(target=None):
    with _lock:
        conn = _kernel_conn()
        try:
            rev = _current_revision(conn)
            q = "SELECT id,kind,label,target FROM asset_nodes"
            args = []
            if target:
                q += " WHERE target=?"; args.append(str(target))
            assets = conn.execute(q + " ORDER BY id", args).fetchall()
            per_asset = []
            unexplored = []
            totals = {s: 0 for s in sorted(_EXPL_STATUSES)}
            for aid, akind, label, atarget in assets:
                rows = conn.execute(
                    "SELECT status,COUNT(*) FROM exploration_nodes "
                    "WHERE asset_id=? GROUP BY status", (aid,)).fetchall()
                counts = {s: 0 for s in sorted(_EXPL_STATUSES)}
                for st, n in rows:
                    counts[st] = n
                    totals[st] += n
                explored = sum(counts.values()) - counts["untested"]
                if explored == 0:
                    unexplored.append(aid)
                per_asset.append({"assetId": aid, "kind": akind,
                                  "label": label, "target": atarget,
                                  "counts": counts,
                                  "explored": explored})
        finally:
            conn.close()
    return {"revision": rev, "target": target, "assets": per_asset,
            "unexplored": unexplored, "totals": totals,
            "groundedFindings": totals["finding"],
            "note": "finding counts only POE-grounded nodes; "
                    "unexplored = no non-untested exploration node"}


# -- compile gate (server-side twin of extension compilePlan) ---------
_PLAN_TOP_KEYS = {"goal", "scope", "scopeConfig", "budget",
                  "approvedTools", "approvedArgvPrefixes", "decided_by",
                  "steps", "expectedRevision", "leaseKey"}
_PLAN_STEP_KEYS = {"id", "tool", "type", "target", "targets", "url",
                   "argv", "args", "decided_by", "dependsOn", "purpose"}


def _host_allowed(scope, target):
    host = _host_of(str(target))
    if not host:
        return False
    for entry in scope or []:
        e = str(entry).lower().replace("*.", "", 1) \
            if str(entry).startswith("*.") else str(entry).lower()
        e = _host_of(e)
        if host == e or host.endswith("." + e):
            return True
    return False


def _scope_config_allowed(config, target):
    host = _host_of(str(target))
    path = "/"
    if "://" in str(target):
        path = urlparse(str(target)).path or "/"
    def matches(rule):
        kind = (rule or {}).get("kind")
        rhost = str((rule or {}).get("host") or "").lower()
        if kind == "exact":
            return host == rhost
        if kind == "wildcard":
            return host != rhost and host.endswith("." + rhost)
        if kind == "url":
            prefix = (rule or {}).get("pathPrefix") or ""
            return host == rhost and path.startswith(prefix)
        if kind == "ip":
            return host == str((rule or {}).get("ip") or "")
        if kind == "cidr":
            try:
                return ipaddress.ip_address(host) in \
                    ipaddress.ip_network(str(rule.get("cidr")),
                                         strict=False)
            except ValueError:
                return False
        return False
    if any(matches(r) for r in (config or {}).get("exclusions") or []):
        return False
    return any(matches(r) for r in (config or {}).get("rules") or [])


def compile_plan(plan):
    plan = plan or {}
    issues = []
    for k in plan:
        if k not in _PLAN_TOP_KEYS:
            issues.append("unknown plan key: " + str(k))
    plan_decider = str(plan.get("decided_by") or "").strip() or None
    if not plan_decider:
        issues.append("decided_by is required (who decided this plan)")
    budget = plan.get("budget") or {}
    max_steps = max(1, int(budget.get("maxSteps") or 50))
    max_hosts = max(1, int(budget.get("maxHosts") or 64))
    max_ports = max(1, int(budget.get("maxPorts") or 1024))
    steps = plan.get("steps") if isinstance(plan.get("steps"), list) else []
    if not steps:
        issues.append("plan has no steps")
    if len(steps) > max_steps:
        issues.append("step budget exceeded: %d > %d"
                      % (len(steps), max_steps))
    approved = plan.get("approvedTools")
    prefixes = plan.get("approvedArgvPrefixes")
    scope = plan.get("scope")
    config = plan.get("scopeConfig")
    has_scope = bool(scope) or bool(
        isinstance(config, dict) and config.get("rules"))
    ids = {}
    compiled = []
    for i, step in enumerate(steps):
        st = step or {}
        sid = str(st.get("id") or ("step-%d" % (i + 1)))
        if sid in ids:
            issues.append("duplicate step id: " + sid)
        ids[sid] = st
        for k in st:
            if k not in _PLAN_STEP_KEYS:
                issues.append("%s: unknown step key: %s" % (sid, k))
        tool = str(st.get("tool") or st.get("type") or "")
        if not tool:
            issues.append(sid + ": tool/type is required")
        if isinstance(approved, list) and tool and \
                tool not in [str(a) for a in approved]:
            issues.append("%s: tool not approved: %s" % (sid, tool))
        decider = str(st.get("decided_by") or "").strip() or plan_decider
        if not decider:
            issues.append(sid + ": no decided_by (step or plan)")
        raw_targets = st.get("targets") or st.get("target") \
            or st.get("url") or []
        targets = raw_targets if isinstance(raw_targets, list) \
            else [raw_targets]
        if targets and not has_scope:
            issues.append(sid + ": targets present but plan has no "
                          "scope (unscoped plans do not compile)")
        if len(targets) > max_hosts:
            issues.append("%s: host budget exceeded: %d > %d"
                          % (sid, len(targets), max_hosts))
        for t in targets:
            ts = str(t)
            if re.search(r"(\.\.\.|…|\[truncated)", ts) or \
                    re.search(r"\s", ts):
                issues.append("%s: truncated/whitespace target: %s"
                              % (sid, ts[:60]))
            m = re.search(r":(\d+)-(\d+)(?:/|$)", ts)
            if m and int(m.group(2)) - int(m.group(1)) + 1 > max_ports:
                issues.append("%s: port budget exceeded: %s"
                              % (sid, ts[:60]))
            if has_scope:
                allowed = _scope_config_allowed(config, ts) \
                    if isinstance(config, dict) and config.get("rules") \
                    else _host_allowed(scope, ts)
                if not allowed:
                    issues.append("%s: target outside scope: %s"
                                  % (sid, ts))
        argv_prefix = None
        argv = st.get("argv")
        if isinstance(argv, list) and argv:
            argv_prefix = str(argv[0])
            if not isinstance(prefixes, list):
                issues.append(sid + ": argv present but plan has no "
                              "approvedArgvPrefixes (prefix approval "
                              "required)")
            elif argv_prefix not in [str(x) for x in prefixes]:
                issues.append("%s: argv prefix not approved: %s"
                              % (sid, argv_prefix))
            if any(a == "" or a is None for a in argv):
                issues.append(sid + ": empty argv element")
        deps = st.get("dependsOn") or []
        compiled.append({"id": sid, "tool": tool,
                         "targets": [str(t) for t in targets],
                         "decided_by": decider,
                         "argvPrefix": argv_prefix,
                         "dependsOn": [str(d) for d in
                                       (deps if isinstance(deps, list)
                                        else [deps])]})
    for c in compiled:
        for dep in c["dependsOn"]:
            if dep not in ids:
                issues.append("%s: dependsOn unknown step: %s"
                              % (c["id"], dep))
            if dep == c["id"]:
                issues.append(c["id"] + ": depends on itself")
    by_id = {c["id"]: c for c in compiled}
    visiting, visited = set(), set()
    def visit(sid, trail):
        if sid in visited:
            return
        if sid in visiting:
            issues.append("dependency cycle: "
                          + " -> ".join(trail + [sid]))
            return
        visiting.add(sid)
        for dep in by_id.get(sid, {}).get("dependsOn", []):
            if dep in by_id:
                visit(dep, trail + [sid])
        visiting.discard(sid)
        visited.add(sid)
    for c in compiled:
        visit(c["id"], [])
    return {"kind": "inspecto-compile-plan",
            "verdict": "FAIL" if issues else "PASS",
            "issues": issues, "decided_by": plan_decider,
            "goal": plan.get("goal"), "steps": compiled}


def plan_decisions(limit=50):
    with _lock:
        conn = _kernel_conn()
        try:
            rows = conn.execute(
                "SELECT id,ts,agent,decided_by,verdict,plan_hash,issues,"
                "lease_key,revision FROM plan_decisions "
                "ORDER BY id DESC LIMIT ?",
                (max(1, min(500, int(limit))),)).fetchall()
            rev = _current_revision(conn)
        finally:
            conn.close()
    return rev, [{"id": r[0], "ts": r[1], "agent": r[2],
                  "decided_by": r[3], "verdict": r[4],
                  "planHash": r[5],
                  "issues": json.loads(r[6]) if r[6] else [],
                  "leaseKey": r[7], "revision": r[8]} for r in rows]



# -- multi-agent lite: coordinator + verifier, nothing else ---------
# Deliberately NOT a swarm: one coordinator claims a task once
# (durable lease + expiry, same table as /lease), spends against a
# per-role budget, and a verifier with a different decided_by must
# independently recheck the evidence pack receipt before the task
# earns the proven label. Every attempt - including rejected ones -
# lands in agent_decisions with its decided_by and the token agent.
_AGENT_ROLES = ("coordinator", "verifier")
_AGENT_TASK_ID = re.compile(r"[A-Za-z0-9_.\-]{1,80}$")
_AGENT_DEFAULT_BUDGET = {"coordinator": 20, "verifier": 5}
_AGENT_PACK_MAX_BYTES = 10 * 1024 * 1024


def _agent_decider(body):
    decider = str((body or {}).get("decided_by") or "").strip()
    if not decider or len(decider) > 100:
        raise KernelError("decided_by is required (1-100 chars)")
    return decider


def _agent_keys(body, allowed):
    for k in (body or {}):
        if k not in allowed:
            raise KernelError("unknown key: " + str(k))


def _agent_int(value, what, lo, hi):
    if isinstance(value, bool) or not isinstance(value, int) \
            or not lo <= value <= hi:
        raise KernelError("%s must be an integer %d..%d" % (what, lo, hi))
    return value


def _agent_audit(conn, rev, task_id, role, action, agent, decided_by,
                 outcome, units=0, detail=""):
    conn.execute(
        "INSERT INTO agent_decisions(ts,task_id,role,action,agent,"
        "decided_by,outcome,units,detail,revision) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (_now_iso(), task_id, role, action, agent, decided_by, outcome,
         int(units or 0), str(detail)[:500], rev))


def _agent_task_row(conn, task_id):
    return conn.execute(
        "SELECT id,title,status,coordinator,verifier,"
        "budget_coordinator,budget_verifier,spent_coordinator,"
        "spent_verifier,lease_key,pack_hash,receipt,proven,"
        "created_at,updated_at,revision FROM agent_tasks WHERE id=?",
        (task_id,)).fetchone()


def _agent_task_view(conn, row, now=None):
    now = time.time() if now is None else now
    lease = conn.execute(
        "SELECT owner,expires_at FROM leases WHERE key=?",
        (row[9],)).fetchone() if row[9] else None
    return {
        "id": row[0], "title": row[1], "status": row[2],
        "coordinator": row[3], "verifier": row[4],
        "budget": {"coordinator": row[5], "verifier": row[6]},
        "spent": {"coordinator": row[7], "verifier": row[8]},
        "remaining": {"coordinator": row[5] - row[7],
                      "verifier": row[6] - row[8]},
        "lease": ({"key": row[9], "owner": lease[0],
                   "expiresAt": lease[1],
                   "live": lease[1] > now} if lease else None),
        "packHash": row[10],
        "receipt": json.loads(row[11]) if row[11] else None,
        "proven": bool(row[12]),
        "createdAt": row[13], "updatedAt": row[14],
        "revision": row[15],
    }


def _agent_reject(conn, task_id, role, action, agent, decided_by,
                  message, status, code):
    """Audit a rejected attempt (like a FAIL plan decision), commit,
    then raise. Caller must hold _lock inside BEGIN IMMEDIATE."""
    rev = _bump(conn, "agent_" + action, "%s %s" % (task_id, code))
    _agent_audit(conn, rev, task_id, role, action, agent, decided_by,
                 "rejected", 0, code + ": " + message)
    conn.commit()
    raise KernelError(message, status=status, code=code)


def agent_task_create(agent, body):
    body = body or {}
    _agent_keys(body, {"id", "title", "goal", "decided_by", "budget"})
    coordinator = _agent_decider(body)
    title = str(body.get("title") or body.get("goal") or "").strip()
    if not title or len(title) > 300:
        raise KernelError("title is required (1-300 chars)")
    task_id = str(body.get("id") or "").strip() \
        or ("task-" + uuid.uuid4().hex[:12])
    if not _AGENT_TASK_ID.match(task_id):
        raise KernelError("task id must be 1-80 chars: letters, "
                          "digits, dot, dash, underscore")
    budget = body.get("budget") or {}
    if not isinstance(budget, dict):
        raise KernelError("budget must be an object")
    _agent_keys(budget, set(_AGENT_ROLES))
    budgets = {role: _agent_int(
        budget.get(role, _AGENT_DEFAULT_BUDGET[role]),
        "budget." + role, 0, 100000) for role in _AGENT_ROLES}
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if _agent_task_row(conn, task_id):
                _agent_reject(conn, task_id, "coordinator", "create",
                              agent, coordinator,
                              "task already exists: " + task_id,
                              409, "TASK_EXISTS")
            rev = _bump(conn, "agent_create", task_id)
            conn.execute(
                "INSERT INTO agent_tasks(id,title,status,coordinator,"
                "verifier,budget_coordinator,budget_verifier,"
                "spent_coordinator,spent_verifier,lease_key,pack_hash,"
                "receipt,proven,created_at,updated_at,revision) "
                "VALUES(?,?, 'open', ?,NULL,?,?,0,0,?,NULL,NULL,0,?,?,?)",
                (task_id, title, coordinator, budgets["coordinator"],
                 budgets["verifier"], "agents:task:" + task_id,
                 _now_iso(), _now_iso(), rev))
            _agent_audit(conn, rev, task_id, "coordinator", "create",
                         agent, coordinator, "created", 0, title)
            view = _agent_task_view(conn, _agent_task_row(conn, task_id))
            conn.commit()
            return {"ok": True, "task": view, "revision": rev}
        except KernelError:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _agent_load(conn, body, action, agent, decided_by, role):
    task_id = str((body or {}).get("taskId") or "").strip()
    if not task_id:
        raise KernelError("taskId is required")
    row = _agent_task_row(conn, task_id)
    if row is None:
        raise KernelError("no such task: " + task_id, status=404,
                          code="TASK_NOT_FOUND")
    return task_id, row


def agent_task_claim(agent, body):
    """Claim-once: a live lease rejects every further claim, even
    from the coordinator who holds it (renewal is explicit). An
    expired lease is stealable by the coordinator of record only.
    A fresh claim charges 1 coordinator budget unit."""
    body = body or {}
    _agent_keys(body, {"taskId", "decided_by", "ttlSec", "renew"})
    decider = _agent_decider(body)
    ttl = _agent_int(body.get("ttlSec", 3600), "ttlSec", 1, 7 * 86400) \
        if body.get("ttlSec") is not None else 3600
    renew = bool(body.get("renew"))
    now = time.time()
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            task_id, row = _agent_load(conn, body, "claim", agent,
                                       decider, "coordinator")
            if decider != row[3]:
                _agent_reject(conn, task_id, "coordinator", "claim",
                              agent, decider,
                              "only the coordinator of record (%s) can "
                              "claim this task" % row[3],
                              403, "ROLE_MISMATCH")
            if row[2] == "proven":
                _agent_reject(conn, task_id, "coordinator", "claim",
                              agent, decider,
                              "task is already proven; proven is terminal",
                              409, "ALREADY_PROVEN")
            lease = conn.execute(
                "SELECT owner,expires_at FROM leases WHERE key=?",
                (row[9],)).fetchone()
            live = bool(lease and lease[1] > now)
            if renew:
                if not live or lease[0] != decider:
                    _agent_reject(conn, task_id, "coordinator", "claim",
                                  agent, decider,
                                  "no live lease to renew; claim again",
                                  409, "LEASE_EXPIRED")
                rev = _bump(conn, "agent_claim", task_id + " renew")
                conn.execute(
                    "UPDATE leases SET expires_at=? WHERE key=?",
                    (now + ttl, row[9]))
                conn.execute(
                    "UPDATE agent_tasks SET updated_at=?,revision=? "
                    "WHERE id=?", (_now_iso(), rev, task_id))
                _agent_audit(conn, rev, task_id, "coordinator", "claim",
                             agent, decider, "renewed", 0,
                             "lease extended %ds" % ttl)
                view = _agent_task_view(
                    conn, _agent_task_row(conn, task_id), now)
                conn.commit()
                return {"ok": True, "claimed": True, "renewed": True,
                        "task": view, "revision": rev}
            if live:
                _agent_reject(conn, task_id, "coordinator", "claim",
                              agent, decider,
                              "task already claimed by " + lease[0]
                              + " until lease expiry (claim-once; "
                              "renew explicitly)",
                              409, "CLAIM_CONFLICT")
            if row[7] + 1 > row[5]:
                _agent_reject(conn, task_id, "coordinator", "claim",
                              agent, decider,
                              "coordinator budget exhausted (%d/%d)"
                              % (row[7], row[5]),
                              409, "BUDGET_EXCEEDED")
            rev = _bump(conn, "agent_claim", task_id)
            conn.execute(
                "INSERT INTO leases(key,owner,acquired_at,expires_at) "
                "VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                "owner=excluded.owner, acquired_at=excluded.acquired_at, "
                "expires_at=excluded.expires_at",
                (row[9], decider, now, now + ttl))
            conn.execute(
                "UPDATE agent_tasks SET status='claimed',"
                "spent_coordinator=spent_coordinator+1,updated_at=?,"
                "revision=? WHERE id=?", (_now_iso(), rev, task_id))
            _agent_audit(conn, rev, task_id, "coordinator", "claim",
                         agent, decider, "claimed", 1,
                         "lease %ds" % ttl)
            view = _agent_task_view(
                conn, _agent_task_row(conn, task_id), now)
            conn.commit()
            return {"ok": True, "claimed": True, "renewed": False,
                    "task": view, "revision": rev}
        except KernelError:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def agent_task_release(agent, body):
    body = body or {}
    _agent_keys(body, {"taskId", "decided_by"})
    decider = _agent_decider(body)
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            task_id, row = _agent_load(conn, body, "release", agent,
                                       decider, "coordinator")
            if decider != row[3]:
                _agent_reject(conn, task_id, "coordinator", "release",
                              agent, decider,
                              "only the coordinator of record can release",
                              403, "ROLE_MISMATCH")
            if row[2] == "proven":
                _agent_reject(conn, task_id, "coordinator", "release",
                              agent, decider,
                              "task is already proven; proven is terminal",
                              409, "ALREADY_PROVEN")
            lease = conn.execute(
                "SELECT owner FROM leases WHERE key=?",
                (row[9],)).fetchone()
            if lease is None:
                _agent_reject(conn, task_id, "coordinator", "release",
                              agent, decider, "no lease to release",
                              409, "LEASE_EXPIRED")
            rev = _bump(conn, "agent_release", task_id)
            conn.execute("DELETE FROM leases WHERE key=?", (row[9],))
            conn.execute(
                "UPDATE agent_tasks SET status='open',updated_at=?,"
                "revision=? WHERE id=?", (_now_iso(), rev, task_id))
            _agent_audit(conn, rev, task_id, "coordinator", "release",
                         agent, decider, "released", 0,
                         "budget spend is not refunded")
            view = _agent_task_view(conn, _agent_task_row(conn, task_id))
            conn.commit()
            return {"ok": True, "released": True, "task": view,
                    "revision": rev}
        except KernelError:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def agent_task_spend(agent, body):
    """Explicit budget spend per role. No partial charges: an
    over-budget spend is rejected whole and audited."""
    body = body or {}
    _agent_keys(body, {"taskId", "role", "decided_by", "units",
                       "purpose"})
    decider = _agent_decider(body)
    role = str(body.get("role") or "")
    if role not in _AGENT_ROLES:
        raise KernelError("role must be coordinator or verifier "
                          "(multi-agent lite has exactly two roles)")
    units = _agent_int(body.get("units"), "units", 1, 100000)
    purpose = str(body.get("purpose") or "")[:200]
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            task_id, row = _agent_load(conn, body, "spend", agent,
                                       decider, role)
            if row[2] == "proven":
                _agent_reject(conn, task_id, role, "spend", agent,
                              decider,
                              "task is already proven; proven is terminal",
                              409, "ALREADY_PROVEN")
            if role == "coordinator" and decider != row[3]:
                _agent_reject(conn, task_id, role, "spend", agent,
                              decider,
                              "coordinator budget is spent only by the "
                              "coordinator of record (%s)" % row[3],
                              403, "ROLE_MISMATCH")
            if role == "verifier" and decider == row[3]:
                _agent_reject(conn, task_id, role, "spend", agent,
                              decider,
                              "the coordinator cannot spend the "
                              "verifier budget (self-verification)",
                              403, "SELF_VERIFY")
            if role == "verifier" and row[4] and decider != row[4]:
                _agent_reject(conn, task_id, role, "spend", agent,
                              decider,
                              "verifier role is held by " + row[4],
                              403, "ROLE_MISMATCH")
            budget, spent = (row[5], row[7]) if role == "coordinator" \
                else (row[6], row[8])
            if spent + units > budget:
                _agent_reject(conn, task_id, role, "spend", agent,
                              decider,
                              "%s budget exceeded: %d+%d > %d"
                              % (role, spent, units, budget),
                              409, "BUDGET_EXCEEDED")
            rev = _bump(conn, "agent_spend", "%s %s %d"
                        % (task_id, role, units))
            col = "spent_coordinator" if role == "coordinator" \
                else "spent_verifier"
            # First verifier spend appoints the verifier of record,
            # so the role cannot change hands mid-task.
            appoint = ",verifier=?" if role == "verifier" \
                and not row[4] else ""
            conn.execute(
                "UPDATE agent_tasks SET %s=%s+?%s,updated_at=?,"
                "revision=? WHERE id=?" % (col, col, appoint),
                (units,) + ((decider,) if appoint else ())
                + (_now_iso(), rev, task_id))
            _agent_audit(conn, rev, task_id, role, "spend", agent,
                         decider, "spent", units, purpose)
            view = _agent_task_view(conn, _agent_task_row(conn, task_id))
            conn.commit()
            return {"ok": True, "task": view, "revision": rev}
        except KernelError:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _pack_recheck(pack):
    """Server-side twin of client pack-verify: recompute chain,
    validator oracle and receipt grounding from capture sections.
    The pack's own receipt/proven claims are never trusted; the
    excerpt must occur verbatim (CRLF-normalized only) in a netlog /
    snapshot / console body - never in finding/triage/validator, so
    a claim cannot ground itself (room 1 POE)."""
    pack = pack if isinstance(pack, dict) else {}
    sections = ("tab", "netlog", "console", "storage", "cookies",
                "snapshot", "rules")
    if "timeline" in pack:
        sections = ("tab", "netlog", "console", "storage", "cookies",
                    "snapshot", "timeline", "rules")
    for extra in ("excavate", "triage", "coverage", "validator",
                  "finding", "receipt"):
        if extra in pack and extra not in sections:
            sections = sections + (extra,)
    chain = "inspecto-pack-v1"
    for section in sections:
        canonical = json.dumps(pack.get(section),
                               separators=(",", ":"),
                               ensure_ascii=False)
        chain = hashlib.sha256(
            (chain + ":" + section + ":" + canonical).encode()
        ).hexdigest()
    sig = pack.get("signature") or {}
    chain_ok = bool(sig.get("chain")) and chain == sig.get("chain")
    # Validator oracle: no assertions, no proven.
    assertions = (pack.get("validator") or {}).get("assertions") or []
    results = []
    for a in assertions if isinstance(assertions, list) else []:
        a = a if isinstance(a, dict) else {}
        cur = pack
        for part in str(a.get("path", "")).split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        op, expected = a.get("op"), a.get("value")
        try:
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
        except (TypeError, ValueError):
            passed = False
        results.append({"path": a.get("path"), "op": op,
                        "expected": expected, "actual": cur,
                        "pass": passed})
    validator = {
        "verdict": ("INCONCLUSIVE" if not results else
                    "PASS" if all(r["pass"] for r in results) else "FAIL"),
        "proven": bool(results) and all(r["pass"] for r in results),
        "results": results}
    # Receipt grounding.
    finding = pack.get("finding") if isinstance(
        pack.get("finding"), dict) else None
    receipt = {"verdict": "INCONCLUSIVE", "grounded": False,
               "reason": "no finding in pack", "anchor": None}
    if finding:
        ev = finding.get("evidence") or {}
        ev = ev if isinstance(ev, dict) else {}
        excerpt = ev.get("excerpt") or finding.get("excerpt")
        if not excerpt:
            receipt["reason"] = ("finding carries no evidence.excerpt; "
                                 "an unquoted claim cannot be proven")
        elif len(str(excerpt).replace("\r\n", "\n")
                 .replace("\r", "\n").strip()) < 12:
            receipt["reason"] = "excerpt shorter than 12 chars"
        else:
            needle = str(excerpt).replace("\r\n", "\n") \
                .replace("\r", "\n")
            bodies = []
            netlog = pack.get("netlog") or {}
            for i, e in enumerate(netlog.get("entries") or []
                                  if isinstance(netlog, dict) else []):
                if not isinstance(e, dict):
                    continue
                for field in ("responseBody", "bodyPreview", "body"):
                    if isinstance(e.get(field), str) and e[field]:
                        bodies.append(("netlog", i, e.get("url"),
                                       e[field]))
                        break
            snap = pack.get("snapshot") or {}
            if isinstance(snap, dict):
                for field in ("html", "text", "bodyPreview"):
                    if isinstance(snap.get(field), str) and snap[field]:
                        bodies.append(("snapshot", None,
                                       (pack.get("tab") or {}).get("url")
                                       if isinstance(pack.get("tab"), dict)
                                       else None, snap[field]))
                        break
            console = pack.get("console") or {}
            for i, e in enumerate(console.get("entries") or []
                                  if isinstance(console, dict) else []):
                if not isinstance(e, dict):
                    continue
                text = e.get("text") or e.get("message")
                if isinstance(text, str) and text:
                    bodies.append(("console", i, e.get("url"), text))
            want_url = ev.get("url") or ev.get("sourceUrl")
            want_source = ev.get("source")
            searched = 0
            for source, index, url, body_text in bodies:
                if want_source and source != want_source:
                    continue
                if want_url and url != want_url:
                    continue
                searched += 1
                haystack = body_text.replace("\r\n", "\n") \
                    .replace("\r", "\n")
                offset = haystack.find(needle)
                if offset != -1:
                    line = haystack[:offset].count("\n") + 1
                    receipt = {
                        "verdict": "PASS", "grounded": True,
                        "reason": "excerpt verbatim in " + source + " body",
                        "anchor": {"source": source, "index": index,
                                   "url": url, "offset": offset,
                                   "lineStart": line,
                                   "lineEnd": line + needle.count("\n")}}
                    break
            else:
                receipt = {
                    "verdict": "FAIL", "grounded": False,
                    "reason": "excerpt not found verbatim in %d "
                              "evidence bodies" % searched,
                    "anchor": None}
    claimed = (pack.get("receipt") or {}).get("verdict") \
        if isinstance(pack.get("receipt"), dict) else None
    gate_blocked = (pack.get("triage") or {}).get("verdict") == "FAIL" \
        or (pack.get("coverage") or {}).get("verdict") == "FAIL"
    receipt_blocked = bool(finding) and receipt["verdict"] != "PASS"
    proven = bool(chain_ok and validator["proven"] and not gate_blocked
                  and finding and not receipt_blocked)
    blocked_by = []
    if not chain_ok:
        blocked_by.append("pack signature chain mismatch")
    if not validator["proven"]:
        blocked_by.append("validator " + validator["verdict"])
    if gate_blocked:
        blocked_by.append("triage/coverage FAIL")
    if not finding:
        blocked_by.append("no finding in pack")
    elif receipt_blocked:
        blocked_by.append("receipt " + receipt["verdict"] + ": "
                          + receipt["reason"])
    return {"chainOk": chain_ok, "validator": validator,
            "receipt": receipt,
            "receiptMismatch": bool(claimed)
            and claimed != receipt["verdict"],
            "claimedReceipt": claimed, "proven": proven,
            "blockedBy": blocked_by}


def agent_task_verify(agent, body):
    """Verifier gate: a different decided_by than the coordinator
    rechecks the pack; the proven label is granted here and only
    here, after chain + validator + grounded receipt all pass.
    Charges 1 verifier unit per completed recheck, pass or fail."""
    body = body or {}
    _agent_keys(body, {"taskId", "decided_by", "pack"})
    decider = _agent_decider(body)
    pack = body.get("pack")
    if not isinstance(pack, dict):
        raise KernelError("pack object is required")
    if pack.get("kind") not in (None, "inspecto-evidence-pack"):
        raise KernelError("pack.kind must be inspecto-evidence-pack")
    pack_json = json.dumps(pack, sort_keys=True, default=str)
    if len(pack_json.encode("utf-8")) > _AGENT_PACK_MAX_BYTES:
        raise KernelError("pack too large for relay verify (10 MB cap); "
                          "verify locally with pack-verify",
                          status=413, code="PACK_TOO_LARGE")
    pack_hash = hashlib.sha256(pack_json.encode("utf-8")).hexdigest()
    recheck = _pack_recheck(pack)  # pure; state rechecked under lock
    now = time.time()
    with _lock:
        conn = _kernel_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            task_id, row = _agent_load(conn, body, "verify", agent,
                                       decider, "verifier")
            if decider == row[3]:
                _agent_reject(conn, task_id, "verifier", "verify",
                              agent, decider,
                              "the coordinator cannot verify its own "
                              "task; a verifier with a different "
                              "decided_by must recheck the pack",
                              403, "SELF_VERIFY")
            if row[4] and decider != row[4]:
                _agent_reject(conn, task_id, "verifier", "verify",
                              agent, decider,
                              "verifier role is held by " + row[4],
                              403, "ROLE_MISMATCH")
            if row[2] == "proven":
                _agent_reject(conn, task_id, "verifier", "verify",
                              agent, decider,
                              "task is already proven; proven is terminal",
                              409, "ALREADY_PROVEN")
            lease = conn.execute(
                "SELECT owner,expires_at FROM leases WHERE key=?",
                (row[9],)).fetchone()
            if row[2] != "claimed" or not lease or lease[1] <= now:
                _agent_reject(conn, task_id, "verifier", "verify",
                              agent, decider,
                              "task has no live coordinator lease; "
                              "claim (or renew) before verification",
                              409, "LEASE_EXPIRED")
            if row[8] + 1 > row[6]:
                _agent_reject(conn, task_id, "verifier", "verify",
                              agent, decider,
                              "verifier budget exhausted (%d/%d); "
                              "proven label not granted"
                              % (row[8], row[6]),
                              409, "BUDGET_EXCEEDED")
            proven = recheck["proven"]
            receipt_store = {
                "verdict": recheck["receipt"]["verdict"],
                "grounded": recheck["receipt"]["grounded"],
                "reason": recheck["receipt"]["reason"],
                "anchor": recheck["receipt"]["anchor"],
                "receiptMismatch": recheck["receiptMismatch"],
                "validatorVerdict": recheck["validator"]["verdict"],
                "chainOk": recheck["chainOk"],
                "blockedBy": recheck["blockedBy"]}
            rev = _bump(conn, "agent_verify",
                        "%s %s" % (task_id,
                                   "PROVEN" if proven else "unproven"))
            conn.execute(
                "UPDATE agent_tasks SET verifier=?,"
                "spent_verifier=spent_verifier+1,pack_hash=?,"
                "receipt=?,proven=?,status=?,updated_at=?,revision=? "
                "WHERE id=?",
                (decider, pack_hash, json.dumps(receipt_store),
                 1 if proven else 0,
                 "proven" if proven else "claimed",
                 _now_iso(), rev, task_id))
            _agent_audit(conn, rev, task_id, "verifier", "verify",
                         agent, decider,
                         "proven" if proven else "unproven", 1,
                         "pack " + pack_hash[:16] + " receipt "
                         + receipt_store["verdict"]
                         + ("; blocked: " + "; ".join(
                             recheck["blockedBy"]) if not proven else ""))
            view = _agent_task_view(
                conn, _agent_task_row(conn, task_id), now)
            conn.commit()
            return {"ok": True, "proven": proven, "task": view,
                    "recheck": {"chainOk": recheck["chainOk"],
                                "validator": recheck["validator"],
                                "receipt": recheck["receipt"],
                                "receiptMismatch":
                                    recheck["receiptMismatch"],
                                "blockedBy": recheck["blockedBy"]},
                    "packHash": pack_hash, "revision": rev,
                    "note": "proven is granted only by this verifier "
                            "recheck; the pack's own receipt/proven "
                            "claims are never trusted"}
        except KernelError:
            raise
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def agent_tasks_list(status=None, limit=100):
    with _lock:
        conn = _kernel_conn()
        try:
            q = "SELECT id FROM agent_tasks"
            args = []
            if status:
                q += " WHERE status=?"; args.append(str(status))
            ids = [r[0] for r in conn.execute(
                q + " ORDER BY created_at,id LIMIT ?",
                args + [max(1, min(500, int(limit)))]).fetchall()]
            now = time.time()
            tasks = [_agent_task_view(conn, _agent_task_row(conn, i), now)
                     for i in ids]
            rev = _current_revision(conn)
        finally:
            conn.close()
    return rev, tasks


def agent_task_get(task_id):
    with _lock:
        conn = _kernel_conn()
        try:
            row = _agent_task_row(conn, str(task_id))
            if row is None:
                raise KernelError("no such task: " + str(task_id),
                                  status=404, code="TASK_NOT_FOUND")
            view = _agent_task_view(conn, row)
            rev = _current_revision(conn)
        finally:
            conn.close()
    return rev, view


def agent_decisions(task_id=None, limit=50):
    q = ("SELECT id,ts,task_id,role,action,agent,decided_by,outcome,"
         "units,detail,revision FROM agent_decisions WHERE 1=1")
    args = []
    if task_id:
        q += " AND task_id=?"; args.append(str(task_id))
    q += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(500, int(limit))))
    with _lock:
        conn = _kernel_conn()
        try:
            rows = conn.execute(q, args).fetchall()
            rev = _current_revision(conn)
        finally:
            conn.close()
    return rev, [{"id": r[0], "ts": r[1], "taskId": r[2], "role": r[3],
                  "action": r[4], "agent": r[5], "decided_by": r[6],
                  "outcome": r[7], "units": r[8], "detail": r[9],
                  "revision": r[10]} for r in rows]


# --- Ultimate relay state: version manifest, hand queue, profiles ---
def _version_manifest():
    return {"latest": VERSION, "latestVersion": VERSION,
            "minSupported": MIN_SUPPORTED_VERSION, "zipUrl": None,
            "notes": VERSION_NOTES, "wandLatest": VERSION}


def _hand_expire_locked(now):
    """Expire stale pending hand steps; prune old terminal records.
    Caller must hold _lock."""
    for rec in _hand_queue.values():
        if rec["status"] == "pending" and rec["expiresAt"] <= now:
            rec["status"] = "expired"
            rec["updatedAt"] = now
    terminal = [r for r in _hand_queue.values()
                if r["status"] != "pending"]
    if len(_hand_queue) > HAND_QUEUE_CAP and terminal:
        terminal.sort(key=lambda r: r["updatedAt"])
        for rec in terminal[:len(_hand_queue) - HAND_QUEUE_CAP]:
            _hand_queue.pop(rec["id"], None)


def _hand_view(rec, now):
    return {"id": rec["id"], "status": rec["status"],
            "agent": rec["agent"], "instance": rec["instance"],
            "host": rec["host"], "url": rec["url"],
            "message": rec["message"], "focusHint": rec["focusHint"],
            "kind": rec["kind"], "createdAt": rec["createdAt"],
            "updatedAt": rec["updatedAt"], "expiresAt": rec["expiresAt"],
            "ageSeconds": max(0, int(now - rec["createdAt"])),
            "resolvedAt": rec.get("resolvedAt"),
            "resolution": rec.get("resolution")}


def _profile_view(rec):
    return {"name": rec["name"], "kind": rec["kind"],
            "browser": rec["browser"],
            "userDataDirLabel": rec["userDataDirLabel"],
            "instance": rec["instance"], "agent": rec["agent"],
            "createdAt": rec["createdAt"], "updatedAt": rec["updatedAt"],
            "lastSeen": rec["lastSeen"]}


def _profile_label(value):
    """A user-data-dir LABEL only: reduce any path to its last segment
    so a full local path (username, layout) never lands on the relay."""
    raw = str(value or "").strip().replace("\\", "/").rstrip("/")
    label = raw.rsplit("/", 1)[-1] if raw else ""
    return label[:80]


def _register_profile_locked(agent_name, body, now):
    """Validate + upsert one profile record. Caller holds _lock.
    Returns (record, None) or (None, error_message)."""
    body = body or {}
    for k in body:
        if _SENSITIVE_PARAM.search(str(k)):
            return None, ("profiles refuse secret fields (" + str(k) +
                          "); register labels only")
    name = str(body.get("name") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}", name):
        return None, "profile name must be 1-64 chars: letters, digits, dot, dash, underscore"
    kind = str(body.get("kind") or "").strip().lower()
    kind = {"a": "profile-a", "b": "profile-b"}.get(kind, kind)
    if kind not in PROFILE_KINDS:
        return None, "profile kind must be profile-a or profile-b"
    browser = str(body.get("browser") or "").strip().lower()[:32]
    if browser and not re.fullmatch(r"[a-z0-9][a-z0-9 .\-]{0,31}", browser):
        return None, "browser must be a short label"
    label = _profile_label(body.get("userDataDirLabel")
                           or body.get("userDataDir")
                           or body.get("label"))
    instance = str(body.get("instance") or "").strip()[:80] or None
    cur = _profiles.get(name)
    rec = {"name": name, "kind": kind,
           "browser": browser or (cur or {}).get("browser") or "",
           "userDataDirLabel": label or (cur or {}).get(
               "userDataDirLabel") or "",
           "instance": instance or (cur or {}).get("instance"),
           "agent": agent_name,
           "createdAt": (cur or {}).get("createdAt", now),
           "updatedAt": now,
           "lastSeen": datetime.now().astimezone().isoformat(
               timespec="seconds")}
    _profiles[name] = rec
    return rec, None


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
        self._response_started = True
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _send_file(self, path, content_type):
        try:
            with open(path, "rb") as f:
                body = f.read()
        except Exception:
            return self._send_json(404, {"error": "not found"})
        self._response_started = True
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _guarded(self, handler):
        """Run one request; never drop the connection silently.

        An unhandled exception in a handler used to close the socket
        with no response at all (fullscale 2026-12-15: hand-queue
        create stored the item, then the client got RemoteDisconnected
        and could not tell whether it had worked). Now the client
        always gets a JSON verdict: 500 when nothing was sent yet,
        a clean close when the response already started (SSE)."""
        self._response_started = False
        try:
            handler()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as e:
            self.close_connection = True
            traceback.print_exc()
            if not self._response_started:
                try:
                    self._send_json(500, {
                        "error": "internal relay error ("
                                 + type(e).__name__ + ")"})
                except Exception:
                    pass

    def do_GET(self):
        self._guarded(self._handle_get)

    def _handle_get(self):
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
        if path == "/galaxy-iris.gif":
            return self._send_file(os.path.join(STATIC_DIR, "galaxy-iris.gif"), "image/gif")
        if path == "/galaxy-iris.png":
            return self._send_file(os.path.join(STATIC_DIR, "galaxy-iris.png"), "image/png")
        if path.startswith("/approve/"):
            return self._approve(path[len("/approve/"):], parsed)
        agent = self._agent(parsed)
        if agent is None:
            return self._send_json(401, {"error": "bad token"})
        if path == "/triggers":
            with _lock:
                items = list(_triggers)
            return self._send_json(200, {"triggers": items})
        if path.startswith("/notify/"):
            return self._notify_status(path[len("/notify/"):])
        if path == "/poll":
            return self._poll(agent, parsed)
        if path == "/tokens":
            return self._tokens_list(agent)
        if path == "/sessions":
            return self._sessions()
        if path == "/version-manifest":
            return self._send_json(200, _version_manifest())
        if path == "/hand-queue":
            return self._hand_queue_list(agent)
        if path == "/profiles":
            return self._profiles_list()
        if path in ("/agents/tasks", "/agents/decisions") \
                or path.startswith("/agents/tasks/"):
            if not self._kernel_guard(agent):
                return
            qs = parse_qs(parsed.query)
            one = lambda k: (qs.get(k) or [None])[0]
            try:
                if path == "/agents/tasks":
                    rev, tasks = agent_tasks_list(
                        one("status"), int(one("limit") or "100"))
                    return self._send_json(200, {
                        "revision": rev, "tasks": tasks,
                        "roles": list(_AGENT_ROLES)})
                if path == "/agents/decisions":
                    rev, decisions = agent_decisions(
                        one("taskId"), int(one("limit") or "50"))
                    return self._send_json(200, {
                        "revision": rev, "decisions": decisions})
                rev, task = agent_task_get(path[len("/agents/tasks/"):])
                return self._send_json(200, {"revision": rev,
                                             "task": task})
            except (KernelError, ValueError) as e:
                return self._send_json(
                    getattr(e, "status", 400),
                    {"error": str(e),
                     **({"code": e.code} if getattr(e, "code", None)
                        else {})})
        if path in ("/memory", "/memory/cells", "/graph/assets",
                    "/graph/exploration", "/graph/coverage", "/lease",
                    "/plan/decisions"):
            if not self._kernel_guard(agent):
                return
            qs = parse_qs(parsed.query)
            one = lambda k: (qs.get(k) or [None])[0]
            try:
                if path == "/memory":
                    rev, events = memory_query(
                        one("target"), one("kind"),
                        int(one("limit") or "100"))
                    return self._send_json(
                        200, {"revision": rev, "events": events})
                if path == "/memory/cells":
                    if not one("target"):
                        return self._send_json(
                            400, {"error": "target is required"})
                    rev, cells, counts = cells_query(one("target"))
                    return self._send_json(200, {
                        "revision": rev, "target": one("target"),
                        "cells": cells, "counts": counts})
                if path in ("/graph/assets", "/graph/exploration"):
                    rev, nodes, edges = graph_query(
                        "assets" if path.endswith("assets")
                        else "exploration",
                        target=one("target"), kind=one("kind"),
                        asset_id=one("assetId"), status=one("status"),
                        limit=int(one("limit") or "500"))
                    return self._send_json(200, {
                        "revision": rev, "nodes": nodes, "edges": edges})
                if path == "/graph/coverage":
                    return self._send_json(
                        200, graph_coverage(one("target")))
                if path == "/lease":
                    rev, leases = lease_list()
                    return self._send_json(
                        200, {"revision": rev, "leases": leases})
                rev, decisions = plan_decisions(
                    int(one("limit") or "50"))
                return self._send_json(200, {"revision": rev,
                                             "decisions": decisions})
            except (KernelError, ValueError) as e:
                return self._send_json(getattr(e, "status", 400),
                                       {"error": str(e)})
        if path == "/capabilities":
            return self._capabilities()
        if path == "/feed":
            return self._feed()
        if path == "/events":
            return self._events()
        if path.startswith("/result/"):
            return self._get_result(path[len("/result/"):], parsed)
        if path.startswith("/progress/"):
            cid = path[len("/progress/"):]
            with _lock:
                events = list(_progress.get(cid, []))
            return self._send_json(200, {"id": cid, "events": events})
        return self._send_json(404, {"error": "not found"})

    def _feed(self):
        with _lock:
            items = [{k: v for k, v in item.items() if not k.startswith("_")}
                     for item in reversed(_history)]
            queued = len(_queue)
        done = [i for i in items if i["status"] == "done"]
        ok_count = sum(1 for i in done if i["ok"])
        self._send_json(200, {
            "version": VERSION, "latestVersion": VERSION,
            "name": "Agent Inspecto",
            "serverTime": datetime.now().astimezone().isoformat(timespec="seconds"),
            "queued": queued,
            "stats": {"total": len(items), "done": len(done),
                      "ok": ok_count, "failed": len(done) - ok_count},
            "items": items,
        })

    def _counters_reset(self, agent):
        """Owner reset for the dashboard counters.

        Every dashboard counter is derived from the in-memory feed
        history, so resetting means clearing that history - and only
        that: the queue, stored results, target memory, tokens and
        the on-disk audit log are untouched. The history spans every
        agent, so an origin-scoped token may not clear it (fail
        closed, like token management). The cleared state is the
        relay's own, so it persists across dashboard reloads; new
        commands count up from zero.
        """
        if agent.get("origins") is not None:
            return self._send_json(403, {
                "error": "scoped tokens cannot reset dashboard counters"})
        with _lock:
            cleared = len(_history)
            _history.clear()
            _lock.notify_all()
        _audit(agent["name"], "counters_reset", "", str(cleared))
        return self._send_json(200, {"ok": True, "cleared": cleared})

    def _events(self):
        """Server-sent events stream of feed changes (Tier 4 streaming).

        Stdlib-only SSE: pushes the feed JSON whenever history or the
        queue changes, with a 15s heartbeat comment. Token-gated like
        every data endpoint."""
        import time as _time
        body = None
        self._response_started = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        last_sig = None
        try:
            while True:
                with _lock:
                    items = [{k: v for k, v in item.items()
                              if not k.startswith("_")}
                             for item in reversed(_history)]
                    queued = len(_queue)
                sig = (len(items), queued,
                       items[0]["id"] + items[0]["status"] if items else "")
                if sig != last_sig:
                    last_sig = sig
                    payload = json.dumps({"queued": queued, "items": items})
                    self.wfile.write(("data: " + payload + "\n\n").encode())
                    self.wfile.flush()
                else:
                    with _lock:
                        _lock.wait(timeout=15)
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            return

    def do_POST(self):
        self._guarded(self._handle_post)

    def _handle_post(self):
        parsed = urlparse(self.path)
        path = _route_path(parsed.path)
        agent = self._agent(parsed)
        if agent is None:
            return self._send_json(401, {"error": "bad token"})
        try:
            body = _read_json(self)
        except Exception as e:
            return self._send_json(400, {"error": "bad json: " + str(e)})
        if not isinstance(body, dict):
            # Every handler reads body.get(...); a JSON list/string
            # used to raise AttributeError and drop the connection.
            return self._send_json(400, {
                "error": "json body must be an object"})
        if path == "/cmd":
            return self._cmd(agent, body)
        if path == "/result":
            return self._store_result(body)
        if path == "/ack":
            return self._ack(body)
        if path == "/cancel":
            return self._cancel(agent, body)
        if path == "/heartbeat":
            return self._heartbeat(agent, body)
        if path == "/hand-queue":
            return self._hand_queue_upsert(agent, body)
        if path.startswith("/hand-queue/") and path.endswith("/resolve"):
            return self._hand_queue_resolve(
                agent, path[len("/hand-queue/"):-len("/resolve")], body)
        if path == "/profiles":
            return self._profiles_upsert(agent, body)
        if path == "/progress":
            return self._post_progress(body)
        if path == "/notify":
            return self._notify(agent, body)
        if path == "/events":
            return self._post_event(agent, body)
        if path == "/tokens":
            return self._tokens_add(agent, body)
        if path in ("/memory", "/memory/cells", "/graph/assets",
                    "/graph/exploration", "/lease", "/dedup",
                    "/plan/compile", "/agents/tasks",
                    "/agents/tasks/claim", "/agents/tasks/release",
                    "/agents/tasks/spend", "/agents/tasks/verify"):
            if not self._kernel_guard(agent):
                return
            return self._kernel_post(agent, path, body)
        if path == "/counters/reset":
            return self._counters_reset(agent)
        if path == "/egress-fetch":
            return self._egress_fetch(agent, body)
        return self._send_json(404, {"error": "not found"})

    def do_DELETE(self):
        self._guarded(self._handle_delete)

    def _handle_delete(self):
        parsed = urlparse(self.path)
        path = _route_path(parsed.path)
        agent = self._agent(parsed)
        if agent is None:
            return self._send_json(401, {"error": "bad token"})
        try:
            body = _read_json(self)
        except Exception as e:
            return self._send_json(400, {"error": "bad json: " + str(e)})
        if not isinstance(body, dict):
            return self._send_json(400, {
                "error": "json body must be an object"})
        if path == "/tokens":
            return self._tokens_revoke(agent, body)
        if path == "/lease":
            if not self._kernel_guard(agent):
                return
            return self._send_json(200, lease_release(
                body.get("key", ""),
                body.get("owner") or agent["name"]))
        return self._send_json(404, {"error": "not found"})

    # -- MemoryKernel / dual-graph / compile-gate routes ----------
    def _kernel_guard(self, agent):
        # Kernel state spans every target; an origin-scoped token must
        # not read or write it (fail closed, like token management).
        if agent.get("origins") is not None:
            self._send_json(403, {"error": "scoped tokens cannot use "
                                   "memory/graph/lease/plan/agents APIs"})
            return False
        return True

    def _kernel_post(self, agent, path, body):
        try:
            if path == "/memory":
                rid, rev = memory_add(
                    body.get("target", ""), body.get("kind", "event"),
                    body.get("summary", ""), body.get("data"),
                    expected_revision=body.get("expectedRevision"))
                return self._send_json(200, {"ok": True, "id": rid,
                                             "revision": rev})
            if path == "/memory/cells":
                out = cells_upsert(body.get("target"), body.get("cells"),
                                   body.get("expectedRevision"))
                return self._send_json(200, {"ok": True, **out})
            if path == "/graph/assets":
                out = assets_upsert(body.get("nodes"), body.get("edges"),
                                    body.get("expectedRevision"))
                return self._send_json(200, {"ok": True, **out})
            if path == "/graph/exploration":
                out = exploration_upsert(body.get("nodes"),
                                         body.get("edges"),
                                         body.get("expectedRevision"))
                return self._send_json(200, {"ok": True, **out})
            if path == "/lease":
                out = lease_acquire(body.get("key", ""),
                                    body.get("owner") or agent["name"],
                                    body.get("ttlSec") or 3600)
                return self._send_json(200, out)
            if path == "/dedup":
                # Legacy dedup, now a durable lease (default 24h) so a
                # relay restart cannot resurrect a claimed unit.
                out = lease_acquire(
                    "dedup:" + str(body.get("key", "")),
                    body.get("owner") or agent["name"],
                    body.get("ttlSec") or 86400)
                return self._send_json(200, {
                    "claimed": out["claimed"], "owner": out["owner"],
                    "expiresAt": out["expiresAt"]})
            if path == "/plan/compile":
                return self._plan_compile(agent, body)
            if path.startswith("/agents/"):
                fn = {"/agents/tasks": agent_task_create,
                      "/agents/tasks/claim": agent_task_claim,
                      "/agents/tasks/release": agent_task_release,
                      "/agents/tasks/spend": agent_task_spend,
                      "/agents/tasks/verify": agent_task_verify}[path]
                out = fn(agent["name"], body)
                _audit(agent["name"], path.strip("/").replace("/", "_"),
                       str(body.get("taskId")
                           or (out.get("task") or {}).get("id") or ""),
                       json.dumps(body, sort_keys=True, default=str)
                       if path != "/agents/tasks/verify" else
                       str(out.get("packHash") or ""))
                return self._send_json(200, out)
        except StaleRevisionError as e:
            return self._send_json(409, {
                "error": str(e), "code": "STALE_REVISION",
                "currentRevision": e.current})
        except KernelError as e:
            return self._send_json(
                e.status, {"error": str(e),
                           **({"code": e.code} if e.code else {})})
        return self._send_json(404, {"error": "not found"})

    def _plan_compile(self, agent, body):
        # Inventions (rooms 4+10 fused): (a) stale-plan invalidation -
        # a plan drafted against an old memory revision does not
        # compile once the world has moved; (b) atomic compile+lease -
        # a PASS plan with a leaseKey claims the unit in the same
        # request, a FAIL plan claims nothing, so two agents cannot
        # both compile-and-run the same unit. Every decision, pass or
        # fail, is audited with decided_by.
        plan = body.get("plan") if isinstance(body.get("plan"), dict) \
            else body
        result = compile_plan(plan)
        expected = plan.get("expectedRevision",
                            body.get("expectedRevision"))
        current = memory_revision()
        if expected is not None and int(expected) != current:
            result["issues"].append(
                "stale plan: drafted at revision %s, memory is at %d; "
                "re-read state and recompile" % (expected, current))
            result["verdict"] = "FAIL"
        lease_key = plan.get("leaseKey") or body.get("leaseKey")
        lease_out = None
        if result["verdict"] == "PASS" and lease_key:
            # Claim-once: even the same decider recompiling cannot
            # silently re-claim; renewal goes through POST /lease.
            lease_out = lease_acquire(
                "plan:" + str(lease_key),
                result["decided_by"] or agent["name"],
                body.get("leaseTtlSec") or 3600, allow_renew=False)
            if not lease_out["claimed"]:
                result["issues"].append(
                    "unit already leased by " + lease_out["owner"])
                result["verdict"] = "FAIL"
        plan_hash = hashlib.sha256(json.dumps(
            plan, sort_keys=True, default=str).encode()).hexdigest()
        with _lock:
            conn = _kernel_conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                rev = _bump(conn, "plan_compile",
                            "%s %s" % (result["verdict"],
                                       result["decided_by"]))
                cur = conn.execute(
                    "INSERT INTO plan_decisions(ts,agent,decided_by,"
                    "verdict,plan_hash,issues,lease_key,revision) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (_now_iso(), agent["name"], result["decided_by"],
                     result["verdict"], plan_hash,
                     json.dumps(result["issues"]),
                     str(lease_key) if lease_key else None, rev))
                decision_id = cur.lastrowid
                conn.commit()
            finally:
                conn.close()
        _audit(agent["name"], "plan_compile",
               result["decided_by"] or "", plan_hash)
        return self._send_json(200, {
            **result, "planHash": plan_hash, "decisionId": decision_id,
            "revision": rev, "lease": lease_out,
            "note": "PASS + lease claimed = this decider owns the unit; "
                    "FAIL = run nothing, fix and recompile"})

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
            _prune_instances_locked(now)
            out = [dict(v) for v in _instances.values()]
        for v in out:
            v["ageSeconds"] = int(now - v.pop("lastSeenTs"))
            handler = v.get("handler") or {}
            oldest = handler.get("oldestCommandAgeMs")
            deadline = handler.get("currentDeadlineMs")
            # Honest hung signal: a command older than its own deadline
            # while heartbeat stays fresh is work-dead, not busy.
            v["hung"] = bool(
                handler.get("currentCommandId") and oldest is not None
                and deadline is not None and oldest > deadline)
        wand_awake = any(v.get("kind") == "companion"
                         and v.get("ageSeconds", 999) < 60 for v in out)
        with _lock:
            _hand_expire_locked(now)
            profiles = [_profile_view(r) for r in sorted(
                _profiles.values(),
                key=lambda r: (r["kind"], r["name"]))]
            hand_pending = sum(1 for r in _hand_queue.values()
                               if r["status"] == "pending")
        self._send_json(200, {"instances": out, "wandAwake": wand_awake,
                              "latestVersion": VERSION,
                              "profiles": profiles,
                              "handPending": hand_pending})


    def _capabilities(self):
        caps = {"extension": ["browser", "eval", "netlog", "vault", "excavate", "triage"],
                "companion": ["exec", "jobs", "labs", "tools", "recon", "oast"]}
        now = datetime.now().timestamp()
        with _lock:
            _prune_instances_locked(now)
            out = [dict(v) for v in _instances.values()]
        rows = []
        for v in out:
            age = int(now - v.get("lastSeenTs", now))
            handler = v.get("handler") or {}
            oldest = handler.get("oldestCommandAgeMs")
            deadline = handler.get("currentDeadlineMs")
            hung = bool(handler.get("currentCommandId")
                        and oldest is not None and deadline is not None
                        and oldest > deadline)
            rows.append({"instance": v.get("instance"), "kind": v.get("kind", "extension"),
                         "version": v.get("version"),
                         "ageSeconds": age, "hung": hung,
                         "capabilities": v.get("capabilities") or caps.get(v.get("kind", "extension"), [])})
        self._send_json(200, {"instances": rows})

    def _heartbeat(self, agent, body):
        instance = body.get("instance") or "main"
        key = (agent["name"], instance)
        handler = body.get("handler") if isinstance(body.get("handler"), dict) else {}
        with _lock:
            cur = _instances.get(key, {})
            _instances[key] = {
                "agent": agent["name"], "instance": instance,
                "lastSeen": datetime.now().astimezone().isoformat(timespec="seconds"),
                "lastSeenTs": datetime.now().timestamp(),
                "version": body.get("version") or cur.get("version"),
                "lane": cur.get("lane"),
                "kind": body.get("kind") or cur.get("kind") or "extension",
                "handler": handler,
                "capabilities": body.get("capabilities") or cur.get("capabilities"),
            }
            # A heartbeat may announce its isolated A/B profile; the
            # registry keeps labels only (see _register_profile_locked).
            profile = body.get("profile")
            if isinstance(profile, dict) and profile.get("name"):
                merged = dict(profile)
                merged.setdefault("instance", instance)
                _register_profile_locked(agent["name"], merged, time.time())
        now = datetime.now().timestamp()
        with _lock:
            wand_awake = any(
                v.get("kind") == "companion"
                and now - v.get("lastSeenTs", 0) < 60
                for v in _instances.values())
        self._send_json(200, {"stored": True, "wandAwake": wand_awake,
                              "latestVersion": VERSION})

    # -- hand-step queue + A/B profile registry ---------------------
    def _hand_queue_upsert(self, agent, body):
        body = body or {}
        now = time.time()
        hid = str(body.get("id") or "").strip()
        if hid and not re.fullmatch(r"[A-Za-z0-9_.\-]{1,80}", hid):
            return self._send_json(400, {
                "error": "hand-queue id must be 1-80 chars: letters, "
                         "digits, dot, dash, underscore"})
        host = _host_of(str(body.get("host") or body.get("originPattern")
                            or body.get("url") or ""))
        # Scoped tokens fail closed: a hand step names its host and
        # that host must sit inside the token allowlist.
        if agent.get("origins") is not None:
            if not host or not _origin_allowed(host, agent["origins"]):
                return self._send_json(403, {
                    "error": "scoped token hand step requires a host "
                             "inside its allowlist"})
        # Compute the verdict under the lock, send it after releasing:
        # writing to a slow/dead client must not hold _lock, and the
        # create response must always go out as JSON (fullscale
        # 2026-12-15: item stored, connection closed, no verdict).
        with _lock:
            status, payload = self._hand_queue_upsert_locked(
                agent, body, hid, host, now)
        if status == 200:
            _audit(agent["name"], "hand_queue",
                   payload["item"]["host"], payload["item"]["id"])
        return self._send_json(status, payload)

    def _hand_queue_upsert_locked(self, agent, body, hid, host, now):
        """Caller holds _lock. Returns (status, payload); never sends."""
        _hand_expire_locked(now)
        cur = _hand_queue.get(hid) if hid else None
        if cur is not None and agent.get("origins") is not None \
                and cur["agent"] != agent["name"]:
            return 404, {"error": "unknown hand-queue id"}
        message = str(body.get("message") or body.get("reason")
                      or (cur or {}).get("message") or "").strip()
        if not message:
            return 400, {"error": "message is required for a hand step"}
        try:
            ttl = int(body.get("expiresSec") or body.get("ttlSec")
                      or 3600)
        except (TypeError, ValueError):
            return 400, {"error": "expiresSec must be an integer"}
        ttl = max(1, min(86400, ttl))
        rec = {
            "id": hid or uuid.uuid4().hex,
            "status": "pending",
            "agent": (cur or {}).get("agent") or agent["name"],
            "instance": str(body.get("instance")
                            or (cur or {}).get("instance")
                            or "")[:80] or None,
            "host": host or (cur or {}).get("host") or "",
            "url": str(body.get("url")
                       or (cur or {}).get("url") or "")[:500] or None,
            "message": message[:500],
            "focusHint": str(body.get("focusHint")
                             or body.get("focus_hint")
                             or body.get("hint")
                             or (cur or {}).get("focusHint")
                             or "")[:300] or None,
            "kind": str(body.get("kind")
                        or (cur or {}).get("kind")
                        or "needs-hand")[:40],
            "createdAt": (cur or {}).get("createdAt", now),
            "updatedAt": now,
            "expiresAt": now + ttl,
            "resolvedAt": None, "resolution": None,
        }
        _hand_queue[rec["id"]] = rec
        _hand_expire_locked(now)
        return 200, {"ok": True, "created": cur is None,
                     "item": _hand_view(rec, now)}

    def _hand_queue_list(self, agent):
        now = time.time()
        with _lock:
            _hand_expire_locked(now)
            rows = [r for r in _hand_queue.values()
                    if r["status"] == "pending"]
            if agent.get("origins") is not None:
                rows = [r for r in rows if r["agent"] == agent["name"]]
            rows.sort(key=lambda r: r["createdAt"])  # oldest first
            items = [_hand_view(r, now) for r in rows]
        return self._send_json(200, {"items": items,
                                     "pending": len(items),
                                     "latestVersion": VERSION})

    def _hand_queue_resolve(self, agent, hid, body):
        now = time.time()
        with _lock:
            _hand_expire_locked(now)
            rec = _hand_queue.get(hid)
            if rec is None or (agent.get("origins") is not None
                               and rec["agent"] != agent["name"]):
                status, payload = 404, {
                    "error": "unknown hand-queue id"}
            elif rec["status"] == "expired":
                status, payload = 410, {
                    "error": "hand step already expired",
                    "item": _hand_view(rec, now)}
            else:
                if rec["status"] != "resolved":
                    rec["status"] = "resolved"
                    rec["resolvedAt"] = now
                    rec["updatedAt"] = now
                    rec["resolution"] = str(
                        (body or {}).get("resolution")
                        or (body or {}).get("note") or "")[:300] or None
                status, payload = 200, {
                    "ok": True, "item": _hand_view(rec, now)}
        if status == 200:
            _audit(agent["name"], "hand_queue_resolve",
                   payload["item"]["host"], hid)
        return self._send_json(status, payload)

    def _profiles_list(self):
        with _lock:
            rows = [_profile_view(r) for r in sorted(
                _profiles.values(), key=lambda r: (r["kind"], r["name"]))]
        return self._send_json(200, {"profiles": rows,
                                     "latestVersion": VERSION})

    def _profiles_upsert(self, agent, body):
        # Machine-level registry: scoped (origin-bound) tokens must not
        # register profiles, same fence as token management.
        if agent.get("origins") is not None:
            return self._send_json(403, {
                "error": "scoped tokens cannot register profiles"})
        with _lock:
            rec, err = _register_profile_locked(
                agent["name"], body or {}, time.time())
            if err:
                return self._send_json(400, {"error": err})
            out = _profile_view(rec)
        _audit(agent["name"], "profile_register", out["kind"],
               out["name"])
        return self._send_json(200, {"ok": True, "profile": out})

    def _post_progress(self, body):
        cid = body.get("id")
        if not cid:
            return self._send_json(400, {"error": "id is required"})
        event = {"ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                 "step": body.get("step"), "status": body.get("status"),
                 "line": str(body.get("line") or "")[:2000]}
        with _lock:
            _progress.setdefault(cid, []).append(event)
            del _progress[cid][:-500]
        self._send_json(200, {"stored": True})

    def _ack(self, body):
        cid = body.get("id")
        if not cid:
            return self._send_json(400, {"error": "id is required"})
        with _lock:
            meta = _commands.get(cid)
            if meta is None:
                return self._send_json(404, {"error": "unknown command id"})
            if meta.get("state") == "queued":
                meta["state"] = "acked"
                meta["ackedAt"] = datetime.now().timestamp()
            cancelled = bool(meta.get("cancelRequested"))
            for item in _history:
                if item["id"] == cid and item["status"] == "queued":
                    item["status"] = "acked"
            _lock.notify_all()
        self._send_json(200, {"acked": True, "cancelled": cancelled})

    def _cancel(self, agent, body):
        cid = body.get("id")
        if not cid:
            return self._send_json(400, {"error": "id is required"})
        with _lock:
            meta = _commands.get(cid)
            if meta is None:
                return self._send_json(404, {"error": "unknown command id"})
            if cid in _results:
                return self._send_json(200, {"cancelled": False,
                                              "reason": "already done"})
            meta["cancelRequested"] = True
            was_queued = any(c["id"] == cid for c in _queue)
            if was_queued:
                _queue[:] = [c for c in _queue if c["id"] != cid]
                meta["state"] = "cancelled"
            for item in _history:
                if item["id"] == cid and item["status"] in ("queued", "acked"):
                    item["status"] = "cancelled"
            _lock.notify_all()
        _audit(agent["name"], "cancel", "", cid)
        self._send_json(200, {"cancelled": True, "wasQueued": was_queued})


    # -- Tier 7: phone handoff, watcher triggers, egress fetch ------
    def _notify(self, agent, body):
        nid = uuid.uuid4().hex
        token = secrets.token_urlsafe(24)
        expires = time.time() + min(3600, max(30, int(
            body.get("expiresSec") or 600)))
        host = self.headers.get("Host") or "localhost"
        base = "https://" + host
        record = {
            "id": nid, "kind": body.get("kind") or "needs-hand",
            "message": str(body.get("message") or "")[:500],
            "url": body.get("url"), "state": "pending",
            "expiresAt": expires, "_token": token,
            "approveUrl": base + "/bridge/approve/" + token + "?action=approve",
            "denyUrl": base + "/bridge/approve/" + token + "?action=deny",
        }
        with _lock:
            _notifications[nid] = record
        _audit(agent["name"], "notify", "", nid)
        webhook = body.get("webhookUrl")
        if webhook:
            payload = json.dumps({
                "kind": record["kind"], "message": record["message"],
                "url": record["url"], "approveUrl": record["approveUrl"],
                "denyUrl": record["denyUrl"],
                "expiresAt": expires}).encode()

            def _send():
                try:
                    req = urllib.request.Request(
                        webhook, data=payload,
                        headers={"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=10).read()
                except Exception:
                    pass  # webhook is best-effort; toast still shows

            threading.Thread(target=_send, daemon=True).start()
        self._send_json(200, {"id": nid, "state": "pending",
                              "approveUrl": record["approveUrl"],
                              "denyUrl": record["denyUrl"],
                              "expiresAt": expires})

    def _notify_status(self, nid):
        with _lock:
            record = _notifications.get(nid)
            if record is None:
                return self._send_json(404, {"error": "unknown notify id"})
            state = record["state"]
            if state == "pending" and time.time() > record["expiresAt"]:
                state = "expired"
                record["state"] = state
            out = {"id": nid, "state": state,
                   "expiresAt": record["expiresAt"]}
        self._send_json(200, out)

    def _approve(self, token, parsed):
        action = (parse_qs(parsed.query).get("action") or ["approve"])[0]
        if action not in ("approve", "deny"):
            return self._send_json(400, {"error": "bad action"})
        found = None
        with _lock:
            for record in _notifications.values():
                if secrets.compare_digest(record["_token"], token):
                    found = record
                    break
            if found is None:
                return self._send_json(404, {"error": "unknown link"})
            if found["state"] != "pending":
                return self._send_json(410, {
                    "error": "link already used or expired",
                    "state": found["state"]})
            if time.time() > found["expiresAt"]:
                found["state"] = "expired"
                return self._send_json(410, {"error": "link expired"})
            found["state"] = "approved" if action == "approve" else "denied"
            # single-use: state check above rejects any second tap
            state = found["state"]
        page = ("<!doctype html><meta charset=utf-8>"
                "<title>Inspecto Wand</title>"
                "<body style='font-family:system-ui;background:#07130c;"
                "color:#d7ffe2;text-align:center;padding:48px'>"
                "<h1>Inspecto Wand</h1><p>Hand-off " + state +
                ". You can close this tab.</p></body>").encode()
        self._response_started = True
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def _post_event(self, agent, body):
        trigger = body.get("trigger") if isinstance(
            body.get("trigger"), dict) else body
        record = {"kind": body.get("kind") or "event",
                  "trigger": trigger,
                  "at": datetime.now().astimezone().isoformat(
                      timespec="seconds")}
        with _lock:
            _triggers.append(record)
            del _triggers[:-200]
            _lock.notify_all()
        _audit(agent["name"], "event", "",
               json.dumps(record, sort_keys=True, default=str))
        self._send_json(200, {"stored": True})

    def _egress_fetch(self, agent, body):
        """Per-tab proxy reroute target. Token-gated, audit hash-only.
        Private/loopback/link-local literal hosts are refused so the
        relay cannot be used to reach the owner's LAN through a tab."""
        url = str(body.get("url") or "")
        parsed_url = urlparse(url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
            return self._send_json(400, {"error": "url must be http(s)"})
        host = parsed_url.hostname.lower()
        if host in ("localhost",) or host.endswith(".local"):
            return self._send_json(403, {"error": "private host refused"})
        try:
            addr = ipaddress.ip_address(host)
            if addr.is_private or addr.is_loopback or addr.is_link_local \
                    or addr.is_reserved or addr.is_multicast:
                return self._send_json(403, {"error": "private host refused"})
        except ValueError:
            pass  # hostname, not an IP literal
        data = None
        if body.get("bodyBase64"):
            try:
                data = base64.b64decode(body["bodyBase64"])
            except Exception:
                return self._send_json(400, {"error": "bad bodyBase64"})
        headers = {str(k): str(v) for k, v in
                   (body.get("headers") or {}).items()
                   if str(k).lower() not in ("host", "content-length",
                                              "connection")}
        req = urllib.request.Request(
            url, data=data, headers=headers,
            method=str(body.get("method") or "GET").upper())
        _audit(agent["name"], "egress-fetch", host, url)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read(2_000_001)
                status = resp.status
                resp_headers = {k: v for k, v in resp.headers.items()
                                if k.lower() not in (
                                    "content-length", "transfer-encoding",
                                    "connection", "content-encoding")}
                resp_headers_list = [[k, v] for k, v in resp.headers.items()
                                     if k.lower() not in (
                                         "content-length", "transfer-encoding",
                                         "connection", "content-encoding")]
        except urllib.error.HTTPError as exc:
            raw = exc.read(2_000_001)
            status = exc.code
            resp_headers = {k: v for k, v in exc.headers.items()
                            if k.lower() not in (
                                "content-length", "transfer-encoding",
                                "connection", "content-encoding")}
            resp_headers_list = [[k, v] for k, v in exc.headers.items()
                                 if k.lower() not in (
                                     "content-length", "transfer-encoding",
                                     "connection", "content-encoding")]
        except Exception as exc:
            return self._send_json(502, {"error": "egress failed: " + str(exc)})
        self._send_json(200, {
            "status": status, "headers": resp_headers,
            "headersList": resp_headers_list,
            "bodyBase64": base64.b64encode(raw[:2_000_000]).decode(),
            "truncated": len(raw) > 2_000_000, "lane": body.get("lane")})

    def _poll(self, agent, parsed=None):
        instance = self.headers.get("X-Inspecto-Instance") or "main"
        kind = self.headers.get("X-Inspecto-Kind") or "extension"
        key = (agent["name"], instance)
        with _lock:
            cur = _instances.get(key, {})
            _instances[key] = {
                "agent": agent["name"], "instance": instance,
                "lastSeen": datetime.now().astimezone().isoformat(timespec="seconds"),
                "lastSeenTs": datetime.now().timestamp(),
                "version": cur.get("version"),
                "lane": cur.get("lane"),
                "kind": kind,
                "handler": cur.get("handler"),
                "capabilities": cur.get("capabilities"),
            }
            wait_s = POLL_WAIT_SECONDS
            if parsed is not None:
                try:
                    wait_s = min(POLL_WAIT_SECONDS,
                                 max(0.0, float(parse_qs(parsed.query)
                                                .get("wait", [POLL_WAIT_SECONDS])[0])))
                except (TypeError, ValueError):
                    wait_s = POLL_WAIT_SECONDS
            # Wait until a command deliverable to THIS instance/kind
            # exists or the deadline passes. The old single wait
            # returned {} instantly when the queue held only another
            # instance's/kind's work; the extension then slept 1s
            # before re-polling - a needless latency floor.
            deadline = time.time() + wait_s
            cmd = None
            while True:
                for i, c in enumerate(_queue):
                    if c.get("instance") and c["instance"] != instance:
                        continue
                    if (c["type"] in COMPANION_TYPES) != (kind == "companion"):
                        continue
                    cmd = _queue.pop(i)
                    break
                if cmd is not None:
                    break
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                _lock.wait(timeout=remaining)
            if cmd is not None:
                meta = _commands.get(cmd["id"])
                if meta is not None and meta.get("state") == "queued":
                    meta["deliveredAt"] = datetime.now().timestamp()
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
        if ctype == "hand_queue":
            return _host_of(params.get("host", "") or origin_pattern)
        return ""

    def _cmd(self, agent, body):
        ctype = body.get("type") or ("eval" if body.get("code") else None)
        if not ctype:
            return self._send_json(400, {"error": "type or code is required"})
        if ctype not in KNOWN_TYPES and ctype not in COMPANION_TYPES:
            return self._send_json(400, {"error": "unknown type: " + str(ctype)})
        if body.get("params") is not None \
                and not isinstance(body.get("params"), dict):
            return self._send_json(400, {
                "error": "params must be a JSON object"})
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
        if ctype == "companion_proxy":
            # One-toggle proxy: the extension enqueues this for Wand
            # (instance companion-main) to start/stop the local
            # gateway; the extension owns PAC + exit-IP verification.
            if params.get("action") not in ("on", "off", "status"):
                return self._send_json(400, {
                    "error": "params.action must be on, off or status "
                             "for companion_proxy"})
            lane = params.get("lane")
            if lane is not None and not (
                    isinstance(lane, str) and len(lane) <= 64):
                return self._send_json(400, {
                    "error": "params.lane must be a short string or null "
                             "for companion_proxy"})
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
        if ctype in ("tabs_close", "tabs_activate") and not (
                tab_id or params.get("tabId")):
            return self._send_json(
                400, {"error": "tabId is required for " + ctype})
        if ctype == "focus" and params.get("action") not in (
                "on", "off", "status", "activate", "restore", None):
            return self._send_json(
                400, {"error": "params.action must be on, off, status, "
                               "activate or restore for focus"})
        if ctype == "batch":
            steps = params.get("steps")
            if not isinstance(steps, list) or not 1 <= len(steps) <= 20:
                return self._send_json(400, {
                    "error": "batch requires params.steps (1-20 steps)"})
            for step in steps:
                st = step.get("type") if isinstance(step, dict) else None
                if st not in KNOWN_TYPES or st in ("batch", "intercept"):
                    return self._send_json(400, {
                        "error": "batch step type must be a known "
                                 "extension type (not batch/intercept): "
                                 + str(st)})
                # Batch must not become a side door for raw codes or
                # magic links (same refusal as the top-level types).
                if st in ("otp_fill", "otp_sms", "magic_link"):
                    sp = step.get("params") or {}
                    for k in ("code", "otpCode", "otp_code", "value",
                              "token", "magicLink", "magic_link", "link"):
                        if sp.get(k) is not None:
                            return self._send_json(400, {
                                "error": st + " refuses raw code/link "
                                         "params (" + k + "); the value "
                                         "resolves inside the extension"})
        if ctype in ("magic_link", "otp_sms", "companion_otp_sms"):
            # Same channel discipline as otp_fill: a raw SMS code or a
            # magic sign-in link must NEVER transit the relay (history
            # and audit would carry a live credential). The extension /
            # Wand resolves it internally from source + query hints.
            if body.get("code"):
                return self._send_json(400, {
                    "error": ctype + " refuses raw code params (code); "
                             "the value resolves inside the extension"})
            for k in ("code", "otpCode", "otp_code", "value", "token",
                      "magicLink", "magic_link", "link"):
                if params.get(k) is not None:
                    return self._send_json(400, {
                        "error": ctype + " refuses raw code/link params ("
                                 + k + "); use source/query hints so the "
                                 "value resolves inside the extension"})
            source = params.get("source")
            if source is not None and source not in (
                    "gmail", "vault", "fetch", "ref", "sms", "telnyx",
                    "wand", "companion"):
                return self._send_json(400, {
                    "error": ctype + " source must be gmail, vault, "
                             "fetch, ref, sms, telnyx, wand or companion"})
        if ctype == "hand_queue":
            # Only creating a hand step needs a message. list (the
            # extension default when action is omitted), clear/remove,
            # focus and resolve act on existing steps and must not
            # demand one (fullscale 2026-12-15: CLI {action:list}
            # was relay-400ed for a missing message).
            action = str(params.get("action") or "").strip().lower()
            if action:
                params["action"] = action  # extension matches exact
            if action in ("", "list", "clear", "remove", "focus",
                          "resolve"):
                pass
            elif action in ("create", "add", "register", "upsert"):
                if not (params.get("message") or params.get("reason")
                        or params.get("host") or origin_pattern):
                    return self._send_json(400, {
                        "error": "hand_queue create requires "
                                 "params.message (or reason/host) so "
                                 "the hand step says what Danny "
                                 "must do"})
            else:
                return self._send_json(400, {
                    "error": "hand_queue params.action must be list, "
                             "clear, remove, focus, resolve or create"})
        if ctype == "otp_fill":
            # Verification-code channel: the code value must NEVER
            # transit the relay (it would land in history/audit).
            # Fail closed on raw code params; the extension resolves
            # the code internally (gmail/vault/fetch). One-time
            # requestId + expiry + site binding are enforced here;
            # audit stays hash-only via the generic path below.
            for k in ("code", "otpCode", "otp_code", "value"):
                if params.get(k) is not None:
                    return self._send_json(400, {
                        "error": "otp_fill refuses raw code params (" + k +
                                 "); use source gmail|vault|fetch so the "
                                 "code resolves inside the extension"})
            source = params.get("source") or "gmail"
            if source not in ("gmail", "vault", "fetch", "ref"):
                return self._send_json(400, {
                    "error": "otp_fill source must be gmail, vault, "
                             "fetch or ref"})
            if source == "gmail" and not (
                    params.get("gmailQuery") or
                    params.get("senderIncludes") or
                    params.get("subjectIncludes")):
                return self._send_json(400, {
                    "error": "otp_fill gmail requires gmailQuery, "
                             "senderIncludes or subjectIncludes"})
            if source == "fetch" and not str(
                    params.get("fetchUrl") or "").startswith(
                    ("https://", "http://127.0.0.1", "http://localhost")):
                return self._send_json(400, {
                    "error": "otp_fill fetch requires an https "
                             "fetchUrl (http localhost only)"})
            if source == "ref":
                ref = str(params.get("credentialRef") or "")
                if not re.fullmatch(
                        r"(\[credential:)?[0-9a-fA-F-]{36}\]?", ref):
                    return self._send_json(400, {
                        "error": "otp_fill ref requires credentialRef "
                                 "as [credential:<uuid>]"})
            expires_at = params.get("expiresAt")
            now_ms = int(time.time() * 1000)
            if expires_at is not None:
                try:
                    expires_at = int(expires_at)
                except (TypeError, ValueError):
                    return self._send_json(400, {
                        "error": "otp_fill expiresAt must be epoch ms"})
                if expires_at <= now_ms:
                    return self._send_json(400, {
                        "error": "otp_fill request already expired"})
                if expires_at > now_ms + 15 * 60 * 1000:
                    return self._send_json(400, {
                        "error": "otp_fill expiresAt too far out "
                                 "(max 15 minutes)"})
            expect_host = str(params.get("expectHost") or "")
            if expect_host and origin_pattern:
                want = _host_of(expect_host)
                have = _host_of(origin_pattern)
                if want and have and not (
                        have == want or have.endswith("." + want) or
                        want.endswith("." + have)):
                    return self._send_json(400, {
                        "error": "otp_fill site binding: expectHost " +
                                 want + " does not match originPattern " +
                                 have})
            request_id = params.get("requestId")
            if request_id is not None:
                request_id = str(request_id)
                if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", request_id):
                    return self._send_json(400, {
                        "error": "otp_fill requestId must be "
                                 "8-128 word chars"})
                with _lock:
                    for rid, exp in list(_otp_requests.items()):
                        if exp <= now_ms:
                            del _otp_requests[rid]
                    if request_id in _otp_requests:
                        return self._send_json(409, {
                            "error": "otp_fill requestId already used "
                                     "(one-time handoff)"})
                    _otp_requests[request_id] = (
                        expires_at or now_ms + 15 * 60 * 1000)
        targeted = {"eval", "netlog_start", "netlog_stop", "netlog",
                    "consolelog", "intercept", "snapshot", "storage", "har",
                    "replay", "pack", "scan", "focus",
                    "ax_snapshot", "click_ref", "type_ref", "select_ref", "wait_for", "dialog", "upload", "download", "screenshot",
                    "needs_hand", "ws_send", "capture_extra", "macro_record", "macro_replay",
                    "vault_fill", "bola", "session_recover", "screenshot_marks", "click_mark",
                    "cdp", "api_map", "framework_probe", "re_probe", "timeline", "security_audit",
                    "intent_login", "intent_fill_form", "intent_paginate",
                    "intent_extract_table", "tab_proxy", "redteam_probe", "ws_page",
                    "authz_watch", "ai_probe", "race_burst",
                    "parser_probe", "excavate", "lightfuzz", "otp_fill",
                    "magic_link", "otp_sms", "print_pdf",
                    "device_emulate"}
        if ctype in targeted and not (origin_pattern or tab_id or url_substring):
            return self._send_json(
                400, {"error": "originPattern, tabId or urlSubstring is required for " + ctype})

        # --- per-token origin scoping ---
        origins = agent["origins"]
        if origins is not None and ctype == "batch":
            for step in params.get("steps") or []:
                sp = step.get("params") or {}
                starget = self._scope_target(
                    step.get("type"), step.get("originPattern")
                    or origin_pattern, sp)
                if starget:
                    if not _origin_allowed(starget, origins):
                        return self._send_json(403, {
                            "error": "batch step origin outside token "
                                     "allowlist: " + starget})
                elif step.get("type") not in (
                        "tabs", "sysinfo", "egress", "proxy", "rules",
                        "tabs_close", "tabs_activate", "session_check",
                        "watcher", "triage", "scope_import",
                        "integrity_check", "api_gate", "exec_monitor",
                        "pattern_pack", "toolchain_plan", "lab_telemetry",
                        "capability_registry", "compile_plan", "fp_eval",
                        "diff_oracle", "replay_compile",
                        "verifier_kill", "seed_distill",
                        "invariant_mine", "hand_queue",
                        "version_check"):
                    return self._send_json(403, {
                        "error": "scoped batch step requires an "
                                 "originPattern inside its allowlist"})
        elif origins is not None:
            target = self._scope_target(ctype, origin_pattern, params)
            if target:
                if not _origin_allowed(target, origins):
                    return self._send_json(
                        403, {"error": "origin outside token allowlist: " + target})
            elif ctype not in ("tabs", "sysinfo", "egress", "proxy", "rules",
                                   "tabs_close", "tabs_activate", "session_check",
                                   "watcher", "triage", "scope_import", "integrity_check", "api_gate",
                                   "exec_monitor", "pattern_pack", "toolchain_plan",
                                   "lab_telemetry", "capability_registry", "compile_plan", "fp_eval",
                        "diff_oracle", "replay_compile",
                        "verifier_kill", "seed_distill",
                        "invariant_mine", "hand_queue",
                        "version_check"):
                return self._send_json(
                    403, {"error": "scoped token requires an originPattern "
                                   "or cookie domain inside its allowlist"})

        try:
            timeout_s = float(body.get("timeout", 60) or 60)
        except (TypeError, ValueError):
            return self._send_json(400, {
                "error": "timeout must be a number of seconds"})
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
            "deadlineMs": int(max(5, timeout_s) * 1000),
            "queuedAt": datetime.now().timestamp(),
        }
        with _lock:
            _queue.append(cmd)
            _commands[cmd["id"]] = {
                "agent": agent["name"], "type": ctype,
                "originPattern": origin_pattern,
                "instance": cmd["instance"],
                "state": "queued",
                "queuedAt": cmd["queuedAt"],
                "deadlineMs": cmd["deadlineMs"],
                "ackedAt": None,
                "cancelRequested": False,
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
                "params": _redact_params(params) if ctype != "eval" else {},
                "status": "queued", "ok": None, "durationMs": None,
                "instance": cmd["instance"], "lane": None, "proxyMode": None,
                "tab": None, "error": None, "resultPreview": None,
                "_t0": datetime.now().timestamp(),
            })
            del _history[:-HISTORY_CAP]
        self._send_json(200, {"id": cmd["id"], "deadlineMs": cmd["deadlineMs"]})

    def _store_result(self, body):
        cid = body.get("id")
        if not cid:
            return self._send_json(400, {"error": "id is required"})
        with _lock:
            if cid in _commands:
                _commands[cid]["state"] = "done"
                _commands[cid]["doneAt"] = datetime.now().timestamp()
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
                        # History preview is a dashboard surface: never
                        # let cookie/session values land in it, even
                        # when the caller legitimately revealed them.
                        preview = json.dumps(
                            _redact_params(body.get("result")),
                            ensure_ascii=False, default=str)
                    except Exception:
                        preview = str(body.get("result"))
                    item["resultPreview"] = preview[:12000] if preview else None
                    break
            _lock.notify_all()
        self._send_json(200, {"stored": True})

    def _get_result(self, cid, parsed=None):
        # Long-poll form: ?wait=<sec> (cap 25) parks on the shared
        # condition until done/cancelled; _store_result/_cancel/_ack
        # notify_all. Removes the client's old fixed 1s poll floor.
        wait_s = 0.0
        if parsed is not None:
            try:
                wait_s = min(25.0, max(0.0, float(
                    parse_qs(parsed.query).get("wait", [0])[0])))
            except (TypeError, ValueError):
                wait_s = 0.0
        deadline = time.time() + wait_s
        while True:
            with _lock:
                stored = _results.get(cid)
                meta = dict(_commands[cid]) if cid in _commands else None
                terminal = stored is not None or (
                    meta is not None and meta.get("state") == "cancelled")
                if terminal or meta is None:
                    break
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                _lock.wait(timeout=remaining)
        timing = None
        if meta:
            q, d = meta.get("queuedAt"), meta.get("deliveredAt")
            a, done = meta.get("ackedAt"), meta.get("doneAt")
            def _ms(x, y):
                return int((y - x) * 1000) if x and y else None
            # Latency receipt: each result names its slow segment
            # (post->delivered->ack->done) instead of guessing.
            timing = {"queuedAt": q, "deliveredAt": d, "ackedAt": a,
                      "doneAt": done, "queueMs": _ms(q, d),
                      "ackMs": _ms(d, a), "execMs": _ms(a or d, done),
                      "totalMs": _ms(q, done)}
        if stored is not None:
            out = {"status": "done", **stored, "timing": timing}
            if meta:
                out["agent"] = meta["agent"]
            return self._send_json(200, out)
        if meta is not None:
            now = datetime.now().timestamp()
            state = meta.get("state") or "queued"
            started = meta.get("ackedAt") or meta.get("deliveredAt") or meta.get("queuedAt")
            age_ms = int((now - started) * 1000) if started else None
            hung = bool(state in ("queued", "acked") and age_ms is not None
                        and age_ms > meta.get("deadlineMs", 60000))
            status = {"queued": "pending", "acked": "acked",
                      "cancelled": "cancelled"}.get(state, "pending")
            return self._send_json(200, {
                "status": status, "agent": meta["agent"], "hung": hung,
                "ageMs": age_ms, "deadlineMs": meta.get("deadlineMs"),
                "timing": timing,
                "cancelRequested": bool(meta.get("cancelRequested"))})
        return self._send_json(404, {"status": "unknown"})


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def main():
    server = _Server(("0.0.0.0", PORT), Handler)
    names = sorted({info["name"] for info in TOKENS.values()})
    print("Agent Inspecto relay v" + VERSION
          + " listening on 0.0.0.0:" + str(PORT)
          + " for agents: " + ", ".join(names), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
