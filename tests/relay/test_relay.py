#!/usr/bin/env python3
"""Behavioral integration tests for the Agent Inspecto relay.

Starts relay/server.py as a subprocess on a scratch port with throwaway
tokens and a throwaway audit log (test_work_isolation: own port, own
tokens, own files, clean shutdown), then exercises the real HTTP surface.

Run:  python3 tests/relay/test_relay.py [-v]
Env:  RELAY_SERVER - path to the server.py under test
      (default: ../../relay/server.py relative to this file; the mutation
      harness points it at mutated copies).
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.environ.get(
    "RELAY_SERVER",
    os.path.join(HERE, "..", "..", "relay", "server.py"))

TESTER = "testertokenaaa"          # unscoped agent "tester"
SCOPED = "scopedtokenbbb"          # scoped agent "scoped": allowed.example, other.example


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Relay:
    """One relay subprocess with isolated env, plus a tiny HTTP client."""

    def __init__(self):
        self.port = free_port()
        self.base = "http://127.0.0.1:%d" % self.port
        self.tmp = tempfile.mkdtemp(prefix="inspecto-relay-test-")
        self.audit = os.path.join(self.tmp, "audit.jsonl")
        env = dict(os.environ)
        env.pop("BRIDGE_TOKEN", None)
        env["BRIDGE_PORT"] = str(self.port)
        env["BRIDGE_TOKENS"] = (
            "tester:%s,scoped:%s@allowed.example,other.example"
            % (TESTER, SCOPED))
        env["BRIDGE_AUDIT_LOG"] = self.audit
        self.tokens_file = os.path.join(self.tmp, "tokens.json")
        env["BRIDGE_TOKENS_FILE"] = self.tokens_file
        self.proc = subprocess.Popen(
            [sys.executable, SERVER], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self._wait_ready()

    def _wait_ready(self):
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out = self.proc.stdout.read() if self.proc.stdout else ""
                raise RuntimeError("relay exited early:\n" + out)
            try:
                status, _ = self.raw("GET", "/feed", TESTER)
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError("relay did not become ready on " + self.base)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()

    def raw(self, method, path, token=None, body=None, instance=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if token is not None:
            req.add_header("X-Bridge-Token", token)
        if instance is not None:
            req.add_header("X-Inspecto-Instance", instance)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                return res.status, json.loads(res.read().decode())
        except urllib.error.HTTPError as e:
            payload = e.read().decode()
            try:
                return e.code, json.loads(payload)
            except ValueError:
                return e.code, {"raw": payload}

    # Convenience wrappers -------------------------------------------------
    def cmd(self, body, token=TESTER):
        return self.raw("POST", "/cmd", token, body)

    def poll(self, instance="main", token=TESTER):
        status, data = self.raw("GET", "/poll", token, instance=instance)
        assert status == 200, "poll failed: %s %s" % (status, data)
        return data.get("command")

    def enqueue(self, body, token=TESTER):
        """POST /cmd expecting success; returns the command id."""
        status, data = self.cmd(body, token)
        assert status == 200, "cmd rejected: %s %s (%s)" % (status, data, body)
        return data["id"]


class RelayTest(unittest.TestCase):
    """Shared server for the whole class.

    Queue discipline: every command a test enqueues with a 200 is either
    consumed by that same test or parked on a unique trash instance, so
    tests never eat each other's commands.
    """

    @classmethod
    def setUpClass(cls):
        cls.relay = Relay()

    @classmethod
    def tearDownClass(cls):
        cls.relay.stop()

    # -- lifecycle ---------------------------------------------------------

    def test_full_command_lifecycle(self):
        r = self.relay
        cid = r.enqueue({"type": "eval", "code": "1+1",
                         "originPattern": "example.com"})
        status, pending = r.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(status, 200)
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(pending["agent"], "tester")

        cmd = r.poll("main")
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["type"], "eval")
        self.assertEqual(cmd["code"], "1+1")
        self.assertEqual(cmd["originPattern"], "example.com")
        self.assertEqual(cmd["agent"], "tester")
        self.assertIsNone(cmd["instance"])

        status, stored = r.raw("POST", "/result", TESTER, {
            "id": cid, "ok": True, "result": {"answer": 2},
            "tab": {"url": "https://example.com/", "title": "Ex"},
            "meta": {"instance": "main", "version": "9.9",
                     "lane": "gateway", "proxyMode": "pac_script"}})
        self.assertEqual(status, 200)
        self.assertEqual(stored, {"stored": True})

        status, done = r.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(status, 200)
        self.assertEqual(done["status"], "done")
        self.assertIs(done["ok"], True)
        self.assertEqual(done["result"], {"answer": 2})
        self.assertEqual(done["agent"], "tester")
        self.assertEqual(done["tab"]["url"], "https://example.com/")
        self.assertEqual(done["meta"]["version"], "9.9")

    def test_result_ok_false_is_preserved(self):
        r = self.relay
        cid = r.enqueue({"type": "tabs", "instance": "okfalse"})
        cmd = r.poll("okfalse")
        self.assertEqual(cmd["id"], cid)
        r.raw("POST", "/result", TESTER,
              {"id": cid, "ok": False, "error": "boom", "result": None})
        status, done = r.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(status, 200)
        self.assertIs(done["ok"], False)
        self.assertEqual(done["error"], "boom")

    def test_result_unknown_and_missing_id(self):
        r = self.relay
        status, data = r.raw("GET", "/result/does-not-exist", TESTER)
        self.assertEqual(status, 404)
        self.assertEqual(data["status"], "unknown")
        status, data = r.raw("POST", "/result", TESTER, {"ok": True})
        self.assertEqual(status, 400)

    # -- instance routing ----------------------------------------------------

    def test_instance_routing(self):
        r = self.relay
        cid = r.enqueue({"type": "tabs", "instance": "B"})
        # A different instance must NOT receive it (queue non-empty, so
        # this poll returns immediately rather than long-polling).
        self.assertIsNone(r.poll("A"))
        cmd = r.poll("B")
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["instance"], "B")
        # Untargeted commands go to whoever polls.
        cid2 = r.enqueue({"type": "tabs", "instance": "trash-routing"})
        cmd2 = r.poll("trash-routing")
        self.assertEqual(cmd2["id"], cid2)
        cid3 = r.enqueue({"type": "tabs"})
        cmd3 = r.poll("whoever")
        self.assertEqual(cmd3["id"], cid3)

    def test_long_poll_wakes_on_new_command(self):
        # Needs a pristine relay: the long poll only blocks server-side
        # when the queue is completely empty, which the shared server
        # never is (other tests park trash-instance commands in it).
        r = Relay()
        try:
            box = {}

            def waiter():
                box["cmd"] = r.poll("sleeper")

            t = threading.Thread(target=waiter, daemon=True)
            t.start()
            time.sleep(0.4)  # let the poll actually block server-side
            cid = r.enqueue({"type": "tabs", "instance": "sleeper"})
            t.join(timeout=10)
            self.assertFalse(t.is_alive(), "long poll did not wake up")
            self.assertEqual(box["cmd"]["id"], cid)
        finally:
            r.stop()

    # -- auth ------------------------------------------------------------------

    def test_auth_required(self):
        r = self.relay
        self.assertEqual(r.raw("GET", "/feed")[0], 401)
        self.assertEqual(r.raw("GET", "/feed", "wrongtoken")[0], 401)
        self.assertEqual(r.raw("POST", "/cmd", None, {"type": "tabs"})[0], 401)
        self.assertEqual(r.raw("GET", "/result/x", "wrongtoken")[0], 401)
        self.assertEqual(r.raw("GET", "/nope", TESTER)[0], 404)

    # -- validation --------------------------------------------------------------

    def test_unknown_and_missing_type(self):
        r = self.relay
        status, data = r.cmd({"type": "bogus"})
        self.assertEqual(status, 400)
        self.assertIn("unknown type", data["error"])
        status, _ = r.cmd({})
        self.assertEqual(status, 400)
        # type omitted but code present -> defaults to eval (v1 compat)
        cid = r.enqueue({"code": "2+2", "originPattern": "example.com",
                         "instance": "trash-v1"})
        self.assertTrue(cid)

    def test_eval_requires_code(self):
        status, data = self.relay.cmd(
            {"type": "eval", "originPattern": "example.com"})
        self.assertEqual(status, 400)
        self.assertIn("code is required", data["error"])

    def test_proxy_action_validation(self):
        r = self.relay
        status, data = r.cmd({"type": "proxy", "params": {"action": "bogus"}})
        self.assertEqual(status, 400)
        self.assertIn("action", data["error"])
        for action in ("on", "off", "status", "lane"):
            status, _ = r.cmd({"type": "proxy",
                               "params": {"action": action},
                               "instance": "trash-proxy"})
            self.assertEqual(status, 200, "action %r rejected" % action)

    def test_cookie_validation(self):
        r = self.relay
        # cookie_set: url+name+value required; empty-string value is valid.
        self.assertEqual(r.cmd({"type": "cookie_set", "instance": "trash-ck",
                                "params": {"url": "https://a.com/",
                                           "name": "n"}})[0], 400)
        self.assertEqual(r.cmd({"type": "cookie_set", "instance": "trash-ck",
                                "params": {"name": "n", "value": "v"}})[0], 400)
        self.assertEqual(r.cmd({"type": "cookie_set", "instance": "trash-ck",
                                "params": {"url": "https://a.com/",
                                           "name": "n", "value": ""}})[0], 200)
        # cookie_delete: url+name required.
        self.assertEqual(r.cmd({"type": "cookie_delete", "instance": "trash-ck",
                                "params": {"url": "https://a.com/"}})[0], 400)
        self.assertEqual(r.cmd({"type": "cookie_delete", "instance": "trash-ck",
                                "params": {"url": "https://a.com/",
                                           "name": "n"}})[0], 200)
        # cookies: domain required.
        self.assertEqual(r.cmd({"type": "cookies", "instance": "trash-ck"})[0],
                         400)
        self.assertEqual(r.cmd({"type": "cookies", "instance": "trash-ck",
                                "params": {"domain": "a.com"}})[0], 200)

    def test_tabs_create_validation_and_delivery(self):
        r = self.relay
        # params.url is required and must be http(s): a relay command
        # must never become a route to browser-internal pages.
        self.assertEqual(r.cmd({"type": "tabs_create"})[0], 400)
        self.assertEqual(r.cmd({"type": "tabs_create",
                                "params": {"url": "chrome://extensions"}})[0],
                         400)
        self.assertEqual(r.cmd({"type": "tabs_create",
                                "params": {"url": "example.com"}})[0], 400)
        cid = r.enqueue({"type": "tabs_create",
                         "params": {"url": "https://allowed.example/x",
                                    "active": False},
                         "instance": "tabscreate"})
        cmd = r.poll("tabscreate")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["type"], "tabs_create")
        self.assertEqual(cmd["params"]["url"], "https://allowed.example/x")
        self.assertIs(cmd["params"]["active"], False)

    def test_tabs_create_flat_fields_merge_into_params(self):
        r = self.relay
        cid = r.enqueue({"type": "tabs_create", "url": "https://flat.example/",
                         "active": True, "instance": "tabsflat"})
        cmd = r.poll("tabsflat")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["params"]["url"], "https://flat.example/")
        self.assertIs(cmd["params"]["active"], True)

    def test_scoped_tabs_create_scope_is_the_url_host(self):
        r = self.relay
        self.assertEqual(r.cmd(
            {"type": "tabs_create", "instance": "trash-stc",
             "params": {"url": "https://allowed.example/x"}},
            token=SCOPED)[0], 200)
        self.assertEqual(r.cmd(
            {"type": "tabs_create", "instance": "trash-stc",
             "params": {"url": "https://sub.allowed.example/x"}},
            token=SCOPED)[0], 200)
        status, data = r.cmd(
            {"type": "tabs_create",
             "params": {"url": "https://evil.com/x"}}, token=SCOPED)
        self.assertEqual(status, 403)
        self.assertIn("allowlist", data["error"])

    def test_targeted_types_require_a_target(self):
        r = self.relay
        self.assertEqual(r.cmd({"type": "snapshot"})[0], 400)
        self.assertEqual(r.cmd({"type": "snapshot", "tabId": 5,
                                "instance": "trash-tgt"})[0], 200)
        self.assertEqual(r.cmd({"type": "scan",
                                "urlSubstring": "example",
                                "instance": "trash-tgt"})[0], 200)

    # -- flat-field PARAM_KEYS merge ----------------------------------------------

    def test_flat_fields_merge_into_params(self):
        r = self.relay
        cid = r.enqueue({"type": "proxy", "action": "lane",
                         "lane": "gateway", "instance": "flatA"})
        cmd = r.poll("flatA")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["params"]["action"], "lane")
        self.assertEqual(cmd["params"]["lane"], "gateway")

        cid = r.enqueue({"type": "replay", "originPattern": "example.com",
                         "method": "POST", "body": "abc",
                         "headers": {"X-T": "1"}, "instance": "flatB"})
        cmd = r.poll("flatB")
        self.assertEqual(cmd["params"]["method"], "POST")
        self.assertEqual(cmd["params"]["body"], "abc")
        self.assertEqual(cmd["params"]["headers"], {"X-T": "1"})

    def test_nested_params_win_over_flat_fields(self):
        r = self.relay
        cid = r.enqueue({"type": "replay", "originPattern": "example.com",
                         "method": "POST",
                         "params": {"method": "GET"}, "instance": "flatC"})
        cmd = r.poll("flatC")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["params"]["method"], "GET")

    # -- /feed and /sessions shapes -------------------------------------------------

    def test_feed_shape_and_status_transition(self):
        r = self.relay
        cid = r.enqueue({"type": "eval", "code": "feedprobe",
                         "originPattern": "feed.example",
                         "instance": "feedinst"})
        status, feed = r.raw("GET", "/feed", TESTER)
        self.assertEqual(status, 200)
        self.assertEqual(feed["name"], "Agent Inspecto")
        self.assertIsInstance(feed["version"], str)
        self.assertTrue(feed["version"])
        self.assertIsInstance(feed["queued"], int)
        for key in ("total", "done", "ok", "failed"):
            self.assertIn(key, feed["stats"])
        item = next(i for i in feed["items"] if i["id"] == cid)
        self.assertEqual(item["status"], "queued")
        self.assertEqual(item["code"], "feedprobe")
        self.assertNotIn("_t0", item)  # internal fields stay private

        cmd = r.poll("feedinst")
        self.assertEqual(cmd["id"], cid)
        r.raw("POST", "/result", TESTER,
              {"id": cid, "ok": True, "result": {"seen": "yes"}})
        _, feed2 = r.raw("GET", "/feed", TESTER)
        item2 = next(i for i in feed2["items"] if i["id"] == cid)
        self.assertEqual(item2["status"], "done")
        self.assertIs(item2["ok"], True)
        self.assertIn("seen", item2["resultPreview"])
        self.assertIsInstance(item2["durationMs"], int)

    def test_sessions_shape(self):
        r = self.relay
        cid = r.enqueue({"type": "tabs", "instance": "sessA"})
        cmd = r.poll("sessA")
        self.assertEqual(cmd["id"], cid)
        status, data = r.raw("GET", "/sessions", TESTER)
        self.assertEqual(status, 200)
        mine = [i for i in data["instances"] if i["instance"] == "sessA"]
        self.assertEqual(len(mine), 1)
        entry = mine[0]
        self.assertEqual(entry["agent"], "tester")
        self.assertIn("lastSeen", entry)
        self.assertIn("version", entry)
        self.assertIn("lane", entry)
        self.assertIsInstance(entry["ageSeconds"], int)
        self.assertGreaterEqual(entry["ageSeconds"], 0)
        self.assertNotIn("lastSeenTs", entry)

    def test_bridge_mount_prefix_alias(self):
        # The dashboard page calls /bridge/feed, /bridge/sessions and
        # /bridge/cmd (so it works behind a /bridge reverse-proxy
        # mount). Standalone relay must route those, not 404.
        r = self.relay
        for path in ("/bridge/feed", "/bridge/sessions"):
            status, _ = r.raw("GET", path, TESTER)
            self.assertEqual(status, 200, path)
        status, data = r.raw("POST", "/bridge/cmd", TESTER,
                             {"type": "tabs", "instance": "prefixinst"})
        self.assertEqual(status, 200)
        self.assertIn("id", data)
        with urllib.request.urlopen(r.base + "/bridge/icon.png",
                                    timeout=10) as res:
            self.assertEqual(res.status, 200)
            self.assertTrue(res.read().startswith(b"\x89PNG"))

    # -- scoped tokens -----------------------------------------------------------------

    def test_scoped_allows_listed_origins_and_subdomains(self):
        r = self.relay
        for origin in ("allowed.example", "app.allowed.example",
                       "other.example", "https://allowed.example/path"):
            status, data = r.cmd({"type": "eval", "code": "1",
                                  "originPattern": origin,
                                  "instance": "trash-scoped"}, token=SCOPED)
            self.assertEqual(status, 200, "%s -> %s %s" % (origin, status, data))

    def test_scoped_rejects_unlisted_and_lookalike_origins(self):
        r = self.relay
        for origin in ("evil.com", "notallowed.example",
                       "allowed.example.evil.com", "sub.other.example.evil.com"):
            status, data = r.cmd({"type": "eval", "code": "1",
                                  "originPattern": origin}, token=SCOPED)
            self.assertEqual(status, 403, "%s -> %s" % (origin, status))
            self.assertIn("allowlist", data["error"])

    def test_scoped_cookie_targets(self):
        r = self.relay
        self.assertEqual(r.cmd(
            {"type": "cookies", "params": {"domain": "allowed.example"},
             "instance": "trash-sck"}, token=SCOPED)[0], 200)
        self.assertEqual(r.cmd(
            {"type": "cookies", "params": {"domain": "evil.com"}},
            token=SCOPED)[0], 403)
        self.assertEqual(r.cmd(
            {"type": "cookie_set", "instance": "trash-sck",
             "params": {"url": "https://allowed.example/x", "name": "n",
                        "value": "v"}}, token=SCOPED)[0], 200)
        self.assertEqual(r.cmd(
            {"type": "cookie_set",
             "params": {"url": "https://evil.com/x", "name": "n",
                        "value": "v"}}, token=SCOPED)[0], 403)

    def test_scoped_exempt_types_need_no_target(self):
        r = self.relay
        for body in ({"type": "tabs"}, {"type": "sysinfo"},
                     {"type": "egress"},
                     {"type": "proxy", "params": {"action": "status"}},
                     {"type": "rules", "params": {"action": "list"}}):
            body = dict(body, instance="trash-exempt")
            status, data = r.cmd(body, token=SCOPED)
            self.assertEqual(status, 200, "%s -> %s %s" % (body, status, data))

    def test_scoped_target_via_url_substring_is_not_a_scope_target(self):
        # urlSubstring is a target for validation but NOT a scope target:
        # _scope_target only sees originPattern/cookie hosts, so a scoped
        # token using only urlSubstring fails closed with 403.
        status, _ = self.relay.cmd(
            {"type": "snapshot", "urlSubstring": "allowed"}, token=SCOPED)
        self.assertEqual(status, 403)

    # -- audit log ------------------------------------------------------------------------

    def test_token_registry_add_list_revoke(self):
        r = self.relay
        new_tok = "newtokenvalue0123456789"
        status, data = r.raw("POST", "/bridge/tokens", TESTER,
                             {"name": "danny", "token": new_tok})
        self.assertEqual(status, 200, data)
        # New token works immediately.
        status, _ = r.raw("GET", "/feed", new_tok)
        self.assertEqual(status, 200)
        # List shows names only, never values.
        status, data = r.raw("GET", "/tokens", TESTER)
        self.assertEqual(status, 200)
        names = {t["name"]: t for t in data["tokens"]}
        self.assertIn("danny", names)
        self.assertFalse(names["danny"]["scoped"])
        self.assertEqual(names["danny"]["source"], "file")
        self.assertTrue(names["scoped"]["scoped"])
        self.assertNotIn(new_tok, json.dumps(data))
        # Persisted file: mode 600, holds the mapping.
        self.assertEqual(os.stat(r.tokens_file).st_mode & 0o777, 0o600)
        with open(r.tokens_file) as f:
            self.assertEqual(json.load(f)["danny"], new_tok)
        # Duplicate name / token rejected.
        status, _ = r.raw("POST", "/tokens", TESTER,
                          {"name": "danny", "token": "othertoken0123456789"})
        self.assertEqual(status, 409)
        # Revoke, then it stops working.
        status, _ = r.raw("DELETE", "/tokens", TESTER, {"name": "danny"})
        self.assertEqual(status, 200)
        status, _ = r.raw("GET", "/feed", new_tok)
        self.assertEqual(status, 401)

    def test_token_registry_guards(self):
        r = self.relay
        # Scoped token: 403 on all three.
        for method, body in (("GET", None),
                             ("POST", {"name": "x1", "token": "a" * 20}),
                             ("DELETE", {"name": "tester"})):
            status, _ = r.raw(method, "/tokens", SCOPED, body)
            self.assertEqual(status, 403, method)
        # Bad input.
        for body in ({"name": "bad name!", "token": "a" * 20},
                     {"name": "ok", "token": "short"},
                     {"name": "ok", "token": "has@at0123456789ab"},
                     {"name": "ok", "token": "has space0123456789"},
                     {"name": "", "token": "a" * 20}):
            status, _ = r.raw("POST", "/tokens", TESTER, body)
            self.assertEqual(status, 400, body)
        # Cannot revoke env token or self.
        status, _ = r.raw("DELETE", "/tokens", TESTER, {"name": "scoped"})
        self.assertEqual(status, 400)
        status, _ = r.raw("DELETE", "/tokens", TESTER, {"name": "tester"})
        self.assertEqual(status, 400)
        status, _ = r.raw("DELETE", "/tokens", TESTER, {"name": "ghost"})
        self.assertEqual(status, 404)

    def test_token_registry_persistence_reload(self):
        # Fresh relay process with only env tester + a pre-seeded file.
        r2 = Relay.__new__(Relay)
        r2.port = free_port()
        r2.base = "http://127.0.0.1:%d" % r2.port
        r2.tmp = tempfile.mkdtemp(prefix="inspecto-relay-test-")
        r2.audit = os.path.join(r2.tmp, "audit.jsonl")
        r2.tokens_file = os.path.join(r2.tmp, "tokens.json")
        with open(r2.tokens_file, "w") as f:
            json.dump({"persisted": "persistedtoken0123456"}, f)
        env = dict(os.environ)
        env.pop("BRIDGE_TOKEN", None)
        env["BRIDGE_PORT"] = str(r2.port)
        env["BRIDGE_TOKENS"] = "tester:%s" % TESTER
        env["BRIDGE_AUDIT_LOG"] = r2.audit
        env["BRIDGE_TOKENS_FILE"] = r2.tokens_file
        r2.proc = subprocess.Popen(
            [sys.executable, SERVER], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            r2._wait_ready()
            status, _ = r2.raw("GET", "/feed", "persistedtoken0123456")
            self.assertEqual(status, 200, "file token survives restart")
            status, _ = r2.raw("GET", "/feed", TESTER)
            self.assertEqual(status, 200, "env token still works")
        finally:
            r2.stop()

    def test_audit_log_hashes_payload_and_stores_no_code(self):
        r = self.relay
        secret_code = "AUDIT_PROBE_CODE_7f3"
        r.enqueue({"type": "eval", "code": secret_code,
                   "originPattern": "audit.example", "instance": "trash-audit"})
        # give the (synchronous) writer a moment, then inspect the file
        time.sleep(0.2)
        with open(r.audit, encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn(secret_code, content)
        digest = hashlib.sha256(secret_code.encode()).hexdigest()
        lines = [json.loads(l) for l in content.splitlines() if l.strip()]
        mine = [e for e in lines if e["codeHash"] == digest]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["agent"], "tester")
        self.assertEqual(mine[0]["type"], "eval")
        self.assertEqual(mine[0]["originPattern"], "audit.example")
        self.assertEqual(set(mine[0]), {"ts", "agent", "type",
                                        "originPattern", "codeHash"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
