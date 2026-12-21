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
import http.client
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

    def __init__(self, instance_ttl=None):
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
        env["INSPECTO_MEMORY_DB"] = os.path.join(self.tmp, "memory.db")
        env["BRIDGE_TOKENS_FILE"] = os.path.join(self.tmp, "tokens.json")
        if instance_ttl is not None:
            env["BRIDGE_INSTANCE_TTL_SECONDS"] = str(instance_ttl)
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

    def raw(self, method, path, token=None, body=None, instance=None, kind=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if token is not None:
            req.add_header("X-Bridge-Token", token)
        if instance is not None:
            req.add_header("X-Inspecto-Instance", instance)
        if kind is not None:
            req.add_header("X-Inspecto-Kind", kind)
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
                     "lane": "exit-vm", "proxyMode": "pac_script"}})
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
        # A different instance must NOT receive it. wait=0: a normal
        # poll now long-waits for deliverable work instead of
        # returning {} instantly (that instant return cost the
        # extension a 1s sleep before re-polling).
        status, data = r.raw("GET", "/poll?wait=0", TESTER, instance="A")
        self.assertEqual(status, 200)
        self.assertIsNone(data.get("command"))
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

    def test_companion_proxy_validation_and_kind_fence(self):
        r = self.relay
        # action is required and closed; lane is capped.
        for params in ({}, {"action": "bogus"},
                       {"action": "on", "lane": "x" * 65},
                       {"action": "on", "lane": 7}):
            status, data = r.cmd({"type": "companion_proxy",
                                  "params": params,
                                  "instance": "trash-cproxy"})
            self.assertEqual(status, 400, (params, data))
        cid = r.enqueue({"type": "companion_proxy",
                         "params": {"action": "on", "lane": "exit-vm",
                                    "gateway": "127.0.0.1:18080",
                                    "source": "popup"},
                         "instance": "companion-main"})
        self.assertTrue(cid)
        # Kind fence: an extension polling companion-main must not
        # receive it; the companion does, params intact.
        status, data = r.raw("GET", "/poll?wait=1", TESTER,
                             instance="companion-main", kind="extension")
        self.assertEqual(status, 200)
        self.assertIsNone(data.get("command"))
        status, data = r.raw("GET", "/poll?wait=2", TESTER,
                             instance="companion-main", kind="companion")
        self.assertEqual(status, 200)
        cmd = data.get("command")
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["type"], "companion_proxy")
        self.assertEqual(cmd["params"]["action"], "on")
        self.assertEqual(cmd["params"]["lane"], "exit-vm")
        r.raw("POST", "/result", TESTER,
              {"id": cid, "ok": True,
               "result": {"action": "on", "running": True,
                          "gatewayHealthy": True,
                          "gateway": "127.0.0.1:18080",
                          "lane": "exit-vm",
                          "exitIp": "198.51.100.23"},
               "tab": None})
        status, data = r.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(data["status"], "done")
        self.assertTrue(data["ok"])
        self.assertEqual(data["result"]["exitIp"], "198.51.100.23")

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
                         "lane": "exit-vm", "instance": "flatA"})
        cmd = r.poll("flatA")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["params"]["action"], "lane")
        self.assertEqual(cmd["params"]["lane"], "exit-vm")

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

    def test_history_preview_redacts_session_values(self):
        r = self.relay
        cid = r.enqueue({"type": "cookies", "instance": "jarinst",
                         "params": {"domain": "app.example",
                                    "reveal": True,
                                    "confirmSessionExport": True}})
        cmd = r.poll("jarinst")
        self.assertEqual(cmd["id"], cid)
        r.raw("POST", "/result", TESTER,
              {"id": cid, "ok": True,
               "result": {"cookies": [{"name": "session_id",
                                       "value": "sess-secret-xyz"}],
                          "requestHeaders":
                              {"Cookie": "session_id=sess-secret-xyz"}}})
        _, feed = r.raw("GET", "/feed", TESTER)
        item = next(i for i in feed["items"] if i["id"] == cid)
        self.assertNotIn("sess-secret-xyz", item["resultPreview"])
        self.assertIn("[redacted]", item["resultPreview"])

    def test_counters_reset_clears_history_only(self):
        r = self.relay
        cid = r.enqueue({"type": "eval", "code": "counterprobe",
                         "originPattern": "counter.example",
                         "instance": "counterinst"})
        _, feed = r.raw("GET", "/feed", TESTER)
        self.assertGreaterEqual(feed["stats"]["total"], 1)
        # Unauthenticated and origin-scoped tokens cannot reset:
        # the history spans every agent.
        status, _ = r.raw("POST", "/counters/reset", None, {})
        self.assertEqual(status, 401)
        status, _ = r.raw("POST", "/counters/reset", SCOPED, {})
        self.assertEqual(status, 403)
        _, feed = r.raw("GET", "/feed", TESTER)
        self.assertTrue(any(i["id"] == cid for i in feed["items"]),
                        "refused resets leave the history intact")
        # Full token via the /bridge mount the dashboard uses.
        status, out = r.raw("POST", "/bridge/counters/reset", TESTER, {})
        self.assertEqual(status, 200)
        self.assertIs(out["ok"], True)
        self.assertGreaterEqual(out["cleared"], 1)
        _, feed = r.raw("GET", "/feed", TESTER)
        self.assertEqual(feed["items"], [])
        self.assertEqual(feed["stats"],
                         {"total": 0, "done": 0, "ok": 0, "failed": 0})
        # The queue is untouched: the pending command still polls.
        cmd = r.poll("counterinst")
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd["id"], cid)
        # New commands count up from zero again.
        cid2 = r.enqueue({"type": "eval", "code": "afterreset",
                          "originPattern": "counter.example",
                          "instance": "counterinst"})
        _, feed = r.raw("GET", "/feed", TESTER)
        self.assertEqual(feed["stats"]["total"], 1)
        self.assertEqual(r.poll("counterinst")["id"], cid2)

    def test_feed_redacts_vault_value_but_poll_delivers_it(self):
        r = self.relay
        secret = "vault-secret-value-12345"
        cid = r.enqueue({"type": "vault", "instance": "vaultinst",
                         "params": {"action": "set", "name": "shop-login",
                                    "kind": "password", "value": secret,
                                    "pin": "9988",
                                    "headers": {"Authorization": "Bearer x"}}})
        status, feed = r.raw("GET", "/feed", TESTER)
        self.assertEqual(status, 200)
        item = next(i for i in feed["items"] if i["id"] == cid)
        self.assertEqual(item["params"]["value"], "[redacted]")
        self.assertEqual(item["params"]["pin"], "[redacted]")
        self.assertEqual(item["params"]["headers"]["Authorization"],
                         "[redacted]")
        self.assertEqual(item["params"]["name"], "shop-login")
        self.assertNotIn(secret, json.dumps(feed))
        cmd = r.poll("vaultinst")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["params"]["value"], secret,
                         "extension still receives the real vault value")
        r.raw("POST", "/result", TESTER,
              {"id": cid, "ok": True,
               "result": {"value": {"action": "set",
                                    "stored": "shop-login",
                                    "kind": "password"}}})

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


    # -- Tier 1: ack / cancel / heartbeat / hung ----------------------

    def test_ack_lifecycle_and_deadline(self):
        cid = self.relay.enqueue({"type": "tabs", "instance": "t1-ack",
                                  "timeout": 30})
        status, data = self.relay.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(data["status"], "pending")
        self.assertEqual(data["deadlineMs"], 30000)
        self.assertFalse(data["hung"])
        cmd = self.relay.poll(instance="t1-ack")
        self.assertEqual(cmd["id"], cid)
        self.assertEqual(cmd["deadlineMs"], 30000)
        status, data = self.relay.raw("POST", "/ack", TESTER, {"id": cid})
        self.assertEqual(status, 200)
        self.assertTrue(data["acked"])
        self.assertFalse(data["cancelled"])
        status, data = self.relay.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(data["status"], "acked")
        self.relay.raw("POST", "/result", TESTER,
                       {"id": cid, "ok": True, "result": {}, "tab": None})
        status, data = self.relay.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(data["status"], "done")

    def test_cancel_queued_removes_and_marks(self):
        cid = self.relay.enqueue({"type": "tabs", "instance": "t1-cancel"})
        status, data = self.relay.raw("POST", "/cancel", TESTER, {"id": cid})
        self.assertTrue(data["cancelled"])
        self.assertTrue(data["wasQueued"])
        status, data = self.relay.raw("GET", "/result/" + cid, TESTER)
        self.assertEqual(data["status"], "cancelled")
        # Poll must not deliver the cancelled command. Poll on the same
        # instance in a thread with a short wait via a fresh command:
        cid2 = self.relay.enqueue({"type": "tabs", "instance": "t1-cancel"})
        cmd = self.relay.poll(instance="t1-cancel")
        self.assertEqual(cmd["id"], cid2)
        self.relay.raw("POST", "/result", TESTER,
                       {"id": cid2, "ok": True, "result": {}, "tab": None})

    def test_cancel_after_ack_reports_cancelled_to_extension(self):
        cid = self.relay.enqueue({"type": "tabs", "instance": "t1-cack"})
        cmd = self.relay.poll(instance="t1-cack")
        self.assertEqual(cmd["id"], cid)
        status, data = self.relay.raw("POST", "/cancel", TESTER, {"id": cid})
        self.assertTrue(data["cancelled"])
        self.assertFalse(data["wasQueued"])
        status, data = self.relay.raw("POST", "/ack", TESTER, {"id": cid})
        self.assertTrue(data["cancelled"])

    def test_heartbeat_handler_state_and_hung_flag(self):
        handler = {"queueDepth": 1, "currentCommandId": "hung-1",
                   "currentType": "eval", "oldestCommandAgeMs": 200000,
                   "currentDeadlineMs": 60000, "reloadCount": 2}
        status, _ = self.relay.raw(
            "POST", "/heartbeat", TESTER,
            {"instance": "t1-hb", "kind": "extension",
             "version": "3.2.13", "handler": handler})
        self.assertEqual(status, 200)
        status, data = self.relay.raw("GET", "/sessions", TESTER)
        inst = [i for i in data["instances"] if i["instance"] == "t1-hb"]
        self.assertEqual(len(inst), 1)
        self.assertTrue(inst[0]["hung"])
        self.assertEqual(inst[0]["handler"]["reloadCount"], 2)
        # Healthy heartbeat clears hung.
        handler["oldestCommandAgeMs"] = 1000
        self.relay.raw("POST", "/heartbeat", TESTER,
                       {"instance": "t1-hb", "handler": handler})
        status, data = self.relay.raw("GET", "/sessions", TESTER)
        inst = [i for i in data["instances"] if i["instance"] == "t1-hb"][0]
        self.assertFalse(inst["hung"])

    def test_tabs_close_activate_validation(self):
        status, _ = self.relay.cmd({"type": "tabs_close", "params": {}})
        self.assertEqual(status, 400)
        cid = self.relay.enqueue({"type": "tabs_close", "tabId": 4242,
                                  "instance": "t1-tabs"})
        cmd = self.relay.poll(instance="t1-tabs")
        self.assertEqual(cmd["id"], cid)
        self.relay.raw("POST", "/result", TESTER,
                       {"id": cid, "ok": True, "result": {}, "tab": None})
        status, _ = self.relay.cmd(
            {"type": "focus", "originPattern": "x.example",
             "params": {"action": "bogus"}})
        self.assertEqual(status, 400)

    def test_kind_fence_companion_never_gets_extension_types(self):
        cid = self.relay.enqueue({"type": "tabs", "instance": "t1-kind"})
        # A companion polling the same instance label must not receive
        # the extension command; it long-polls, so run it in a thread
        # and then let the extension poll take the command.
        got = {}
        def companion_poll():
            status, data = self.relay.raw(
                "GET", "/poll?wait=2", TESTER, instance="t1-kind", kind="companion")
            got["command"] = data.get("command")
        t = threading.Thread(target=companion_poll, daemon=True)
        t.start()
        time.sleep(0.5)
        cmd = self.relay.poll(instance="t1-kind")
        self.assertEqual(cmd["id"], cid)
        self.relay.raw("POST", "/result", TESTER,
                       {"id": cid, "ok": True, "result": {}, "tab": None})
        t.join(timeout=10)
        self.assertIsNone(got.get("command"))


    def test_sessions_and_cancel_answer_while_poll_long_waits(self):
        # Tier 2.4: relay is threaded; a long-poll in flight must not
        # block control endpoints (sessions/cancel) - measure it.
        cid = self.relay.enqueue({"type": "tabs", "instance": "t2-conc"})
        def long_poll():
            self.relay.raw("GET", "/poll?wait=5", TESTER,
                           instance="t2-conc-other")
        t = threading.Thread(target=long_poll, daemon=True)
        t.start()
        time.sleep(0.3)
        started = time.time()
        status, _ = self.relay.raw("GET", "/sessions", TESTER)
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertLess(elapsed, 1.0)
        status, data = self.relay.raw("POST", "/cancel", TESTER, {"id": cid})
        self.assertTrue(data["cancelled"])
        t.join(timeout=10)


    def test_events_sse_streams_feed(self):
        import urllib.request as u
        req = u.Request(self.relay.base + "/events", method="GET")
        req.add_header("X-Bridge-Token", TESTER)
        with u.urlopen(req, timeout=5) as res:
            self.assertEqual(res.status, 200)
            first = res.readline().decode()
            self.assertTrue(first.startswith("data: "), first[:80])
            payload = json.loads(first[6:])
            self.assertIn("items", payload)



    def test_tier7_notify_approve_single_use_and_status(self):
        status, data = self.relay.raw("POST", "/notify", TESTER, {
            "kind": "needs-hand", "message": "solve captcha",
            "url": "https://allowed.example/login", "expiresSec": 600})
        self.assertEqual(status, 200, data)
        nid = data["id"]
        status, st = self.relay.raw("GET", "/notify/" + nid, TESTER)
        self.assertEqual(st["state"], "pending")
        # approve link is public (token in path), one tap
        approve_path = data["approveUrl"].split("/bridge", 1)[1]
        with urllib.request.urlopen(
                self.relay.base + approve_path, timeout=5) as res:
            self.assertEqual(res.status, 200)
            self.assertIn("approved", res.read().decode())
        status, st = self.relay.raw("GET", "/notify/" + nid, TESTER)
        self.assertEqual(st["state"], "approved")
        # single-use: second tap is gone
        status, again = self.relay.raw("GET", approve_path, token=None)
        self.assertEqual(status, 410, again)

    def test_tier7_watcher_trigger_intake_and_poll(self):
        status, data = self.relay.raw("POST", "/events", TESTER, {
            "kind": "watcher-trigger",
            "trigger": {"watcherId": "w1", "reason": "price dropped"}})
        self.assertEqual(status, 200, data)
        status, data = self.relay.raw("GET", "/triggers", TESTER)
        self.assertEqual(status, 200)
        self.assertTrue(any(
            t["trigger"].get("watcherId") == "w1"
            for t in data["triggers"]))

    def test_tier7_egress_fetch_refuses_private_hosts(self):
        for url in ("http://127.0.0.1:8791/feed",
                    "http://192.168.1.1/admin",
                    "http://localhost:8080/",
                    "file:///etc/passwd"):
            status, data = self.relay.raw("POST", "/egress-fetch", TESTER,
                                          {"url": url, "method": "GET"})
            self.assertIn(status, (400, 403), (url, status, data))

    def test_tier7_heartbeat_reports_wand_awake(self):
        status, data = self.relay.raw("POST", "/heartbeat", TESTER, {
            "instance": "companion-main", "kind": "companion",
            "version": "3.8.0", "handler": {}})
        self.assertEqual(status, 200)
        self.assertTrue(data["wandAwake"])
        status, data = self.relay.raw("GET", "/sessions", TESTER)
        self.assertTrue(data["wandAwake"])

    def test_silent_instance_registry_pruned(self):
        relay = Relay(instance_ttl=0.01)
        try:
            status, data = relay.raw("POST", "/heartbeat", TESTER, {
                "instance": "companion-main", "kind": "companion",
                "version": "3.8.5", "handler": {}})
            self.assertEqual(status, 200)
            time.sleep(0.03)
            status, data = relay.raw("GET", "/sessions", TESTER)
            self.assertEqual(status, 200)
            self.assertFalse(data["wandAwake"])
            self.assertNotIn("companion-main", [
                row["instance"] for row in data["instances"]])
            status, data = relay.raw("GET", "/capabilities", TESTER)
            self.assertEqual(status, 200)
            self.assertNotIn("companion-main", [
                row["instance"] for row in data["instances"]])
        finally:
            relay.stop()

    def test_tier7_new_types_accepted_and_targeted(self):
        for ctype in ("cdp", "api_map", "security_audit", "tab_proxy",
                      "redteam_probe", "intent_login"):
            status, data = self.relay.cmd(
                {"type": ctype, "params": {}, "instance": "trash-t7"})
            self.assertEqual(status, 400, (ctype, data))
            self.assertIn("required", data["error"])
        cid = self.relay.enqueue(
            {"type": "watcher", "params": {"action": "list"},
             "instance": "trash-t7"})
        self.assertTrue(cid)
        cid = self.relay.enqueue(
            {"type": "companion_tools", "params": {"action": "list"},
             "instance": "trash-t7"})
        self.assertTrue(cid)

    def test_tier8_new_types_accepted(self):
        for ctype in ("authz_watch", "ai_probe",
                      "race_burst", "parser_probe"):
            status, data = self.relay.cmd(
                {"type": ctype, "params": {}, "instance": "trash-t8"})
            self.assertEqual(status, 400, (ctype, data))
            self.assertIn("required", data["error"])
        cid = self.relay.enqueue(
            {"type": "injection_scan",
             "params": {"text": "hello"}, "instance": "trash-t8"})
        self.assertTrue(cid)
        for ctype in ("companion_oast", "companion_race",
                      "companion_parser"):
            cid = self.relay.enqueue(
                {"type": ctype, "params": {}, "instance": "trash-t8"})
            self.assertTrue(cid)


    def test_tier9_new_types_accepted(self):
        # excavate is tab-targeted; triage/scope_import are pure
        # computation and need no target (scoped tokens included).
        status, data = self.relay.cmd(
            {"type": "excavate", "params": {}, "instance": "trash-t9"})
        self.assertEqual(status, 400, data)
        self.assertIn("required", data["error"])
        cid = self.relay.enqueue(
            {"type": "excavate", "originPattern": "app.example",
             "params": {}, "instance": "trash-t9"})
        self.assertTrue(cid)
        for ctype in ("triage", "scope_import"):
            cid = self.relay.enqueue(
                {"type": ctype, "params": {}, "instance": "trash-t9"})
            self.assertTrue(cid, ctype)
            status, data = self.relay.cmd(
                {"type": ctype, "params": {}, "instance": "trash-t9"},
                token=SCOPED)
            self.assertEqual(status, 200, (ctype, data))


    # -- rooms 4/8/10: MemoryKernel, dual-graph, compile gate ---------
    def test_memory_revision_monotonic_and_stale_write_rejected(self):
        r = self.relay
        st, d1 = r.raw("POST", "/memory", TESTER, {
            "target": "rev.example", "kind": "note", "summary": "one"})
        self.assertEqual(st, 200, d1)
        st, d2 = r.raw("POST", "/memory", TESTER, {
            "target": "rev.example", "kind": "note", "summary": "two",
            "expectedRevision": d1["revision"]})
        self.assertEqual(st, 200, d2)
        self.assertGreater(d2["revision"], d1["revision"])
        # A writer still holding the old revision is rejected, and the
        # rejected write must not land.
        st, stale = r.raw("POST", "/memory", TESTER, {
            "target": "rev.example", "kind": "note", "summary": "stale",
            "expectedRevision": d1["revision"]})
        self.assertEqual(st, 409, stale)
        self.assertEqual(stale["code"], "STALE_REVISION")
        self.assertEqual(stale["currentRevision"], d2["revision"])
        st, got = r.raw("GET", "/memory?target=rev.example", TESTER)
        self.assertEqual(got["revision"], d2["revision"])
        summaries = [e["summary"] for e in got["events"]]
        self.assertEqual(summaries, ["two", "one"])
        # Scoped tokens cannot touch cross-target kernel state.
        st, denied = r.raw("GET", "/memory", SCOPED)
        self.assertEqual(st, 403, denied)

    def test_lease_dedup_expiry_and_release(self):
        r = self.relay
        st, a = r.raw("POST", "/lease", TESTER, {
            "key": "unit-lease-1", "owner": "agent-a", "ttlSec": 60})
        self.assertTrue(a["claimed"], a)
        st, b = r.raw("POST", "/lease", TESTER, {
            "key": "unit-lease-1", "owner": "agent-b", "ttlSec": 60})
        self.assertFalse(b["claimed"])
        self.assertEqual(b["owner"], "agent-a")
        # Same owner renews; non-owner cannot release.
        st, renew = r.raw("POST", "/lease", TESTER, {
            "key": "unit-lease-1", "owner": "agent-a", "ttlSec": 60})
        self.assertTrue(renew["claimed"] and renew["renewed"])
        st, rel = r.raw("DELETE", "/lease", TESTER, {
            "key": "unit-lease-1", "owner": "agent-b"})
        self.assertFalse(rel["released"])
        st, rel = r.raw("DELETE", "/lease", TESTER, {
            "key": "unit-lease-1", "owner": "agent-a"})
        self.assertTrue(rel["released"])
        # Expired lease is stealable (dead holder cannot wedge a unit).
        r.raw("POST", "/lease", TESTER, {
            "key": "unit-lease-2", "owner": "agent-a", "ttlSec": 1})
        time.sleep(1.2)
        st, steal = r.raw("POST", "/lease", TESTER, {
            "key": "unit-lease-2", "owner": "agent-b", "ttlSec": 60})
        self.assertTrue(steal["claimed"], steal)
        # Legacy /dedup is the same durable lease machinery.
        st, d1 = r.raw("POST", "/dedup", TESTER, {"key": "dup-1"})
        st, d2 = r.raw("POST", "/dedup", TESTER, {
            "key": "dup-1", "owner": "someone-else"})
        self.assertTrue(d1["claimed"])
        self.assertFalse(d2["claimed"])

    def test_clean_cell_ledger_requires_evidence(self):
        r = self.relay
        st, bad = r.raw("POST", "/memory/cells", TESTER, {
            "target": "cells.example",
            "cells": [{"id": "A:order:read", "status": "clean"}]})
        self.assertEqual(st, 400, bad)
        st, ok = r.raw("POST", "/memory/cells", TESTER, {
            "target": "cells.example", "cells": [
                {"id": "A:order:read", "role": "A", "object": "order",
                 "action": "read", "status": "clean",
                 "evidenceRef": "pack-1",
                 "testedAt": "2026-12-14T00:00:00Z"},
                {"id": "B:order:read", "status": "blocked",
                 "reason": "no B account yet"}]})
        self.assertEqual(st, 200, ok)
        st, got = r.raw(
            "GET", "/memory/cells?target=cells.example", TESTER)
        self.assertEqual(got["counts"]["clean"], 1)
        self.assertEqual(got["counts"]["blocked"], 1)
        self.assertEqual(got["cells"][0]["evidenceRef"], "pack-1")
        # Upsert moves the cell; it does not duplicate it.
        r.raw("POST", "/memory/cells", TESTER, {
            "target": "cells.example", "cells": [
                {"id": "B:order:read", "status": "clean",
                 "evidenceRef": "pack-2",
                 "testedAt": "2026-12-14T01:00:00Z"}]})
        st, got = r.raw(
            "GET", "/memory/cells?target=cells.example", TESTER)
        self.assertEqual(len(got["cells"]), 2)
        self.assertEqual(got["counts"]["clean"], 2)

    def test_dual_graph_and_poe_gated_finding_nodes(self):
        r = self.relay
        st, out = r.raw("POST", "/graph/assets", TESTER, {"nodes": [
            {"id": "asset-orders", "kind": "endpoint",
             "label": "GET /api/orders/{id}", "target": "graph.example"},
            {"id": "asset-admin", "kind": "endpoint",
             "label": "GET /admin", "target": "graph.example"}],
            "edges": [{"src": "asset-orders", "dst": "asset-admin",
                       "rel": "shares-auth"}]})
        self.assertEqual(st, 200, out)
        st, bad = r.raw("POST", "/graph/assets", TESTER, {
            "nodes": [{"id": "asset-x", "target": "graph.example"}],
            "edges": [{"src": "asset-x", "dst": "ghost", "rel": "r"}]})
        self.assertEqual(st, 400, bad)
        body = '{"order": 7, "owner": "victim-account-42"}'
        # Invented excerpt: the finding node must be rejected whole.
        st, bad = r.raw("POST", "/graph/exploration", TESTER, {"nodes": [
            {"id": "expl-fake", "assetId": "asset-orders",
             "kind": "bola", "status": "finding",
             "excerpt": "owner is attacker-account-99",
             "evidenceBody": body}]})
        self.assertEqual(st, 400, bad)
        self.assertIn("verbatim", bad["error"])
        # No excerpt at all: also rejected (asserted != grounded).
        st, bad = r.raw("POST", "/graph/exploration", TESTER, {"nodes": [
            {"id": "expl-bare", "assetId": "asset-orders",
             "status": "finding"}]})
        self.assertEqual(st, 400, bad)
        # Verbatim excerpt grounds it; clean needs an evidence ref.
        st, out = r.raw("POST", "/graph/exploration", TESTER, {"nodes": [
            {"id": "expl-bola", "assetId": "asset-orders",
             "kind": "bola", "status": "finding",
             "excerpt": '"owner": "victim-account-42"',
             "evidenceBody": body},
            {"id": "expl-anon", "assetId": "asset-orders",
             "kind": "anon", "status": "clean",
             "evidenceRef": "pack-9"}]})
        self.assertEqual(st, 200, out)
        st, cov = r.raw(
            "GET", "/graph/coverage?target=graph.example", TESTER)
        self.assertEqual(cov["groundedFindings"], 1)
        self.assertEqual(cov["unexplored"], ["asset-admin"])
        orders = [a for a in cov["assets"]
                  if a["assetId"] == "asset-orders"][0]
        self.assertEqual(orders["counts"]["clean"], 1)
        st, got = r.raw(
            "GET", "/graph/exploration?assetId=asset-orders", TESTER)
        finding = [n for n in got["nodes"]
                   if n["id"] == "expl-bola"][0]
        self.assertTrue(finding["evidenceHash"])
        self.assertIn("victim-account-42", finding["excerpt"])

    def test_compile_gate_decided_by_audit_and_atomic_lease(self):
        r = self.relay
        good = {"goal": "bola sweep", "scope": ["app.example"],
                "budget": {"maxSteps": 5, "maxHosts": 4},
                "approvedTools": ["bola", "replay"],
                "approvedArgvPrefixes": ["nuclei"],
                "decided_by": "rem", "leaseKey": "unit-compile-1",
                "steps": [
                    {"id": "s1", "tool": "bola",
                     "target": "https://app.example/api/orders/7"},
                    {"id": "s2", "tool": "replay",
                     "target": "https://app.example/api/orders/8",
                     "dependsOn": ["s1"], "decided_by": "danny"}]}
        st, out = r.raw("POST", "/plan/compile", TESTER,
                        {"plan": good})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["verdict"], "PASS", out)
        self.assertTrue(out["lease"]["claimed"])
        self.assertEqual(out["steps"][1]["decided_by"], "danny")
        # Second compile of the same unit cannot also claim it.
        st, again = r.raw("POST", "/plan/compile", TESTER,
                          {"plan": good})
        self.assertEqual(again["verdict"], "FAIL")
        self.assertTrue(any("already leased" in i
                            for i in again["issues"]))
        # Out-of-scope, unapproved argv, cycle, missing decider, and
        # unknown keys each fail the gate; FAIL claims no lease.
        variants = []
        v = json.loads(json.dumps(good)); v["leaseKey"] = "unit-bad-1"
        v["steps"][0]["target"] = "https://evil.example/x"
        variants.append(v)
        v = json.loads(json.dumps(good)); v["leaseKey"] = "unit-bad-2"
        v["steps"][0]["argv"] = ["rm", "-rf", "/"]
        variants.append(v)
        v = json.loads(json.dumps(good)); v["leaseKey"] = "unit-bad-3"
        v["steps"][0]["dependsOn"] = ["s2"]
        variants.append(v)
        v = json.loads(json.dumps(good)); v["leaseKey"] = "unit-bad-4"
        del v["decided_by"]; del v["steps"][1]["decided_by"]
        variants.append(v)
        v = json.loads(json.dumps(good)); v["leaseKey"] = "unit-bad-5"
        v["surprise"] = True
        variants.append(v)
        for plan in variants:
            st, out = r.raw("POST", "/plan/compile", TESTER,
                            {"plan": plan})
            self.assertEqual(out["verdict"], "FAIL", out)
            self.assertIsNone(out["lease"])
        st, leases = r.raw("GET", "/lease", TESTER)
        keys = [l["key"] for l in leases["leases"]]
        self.assertNotIn("plan:unit-bad-1", keys)
        # Stale-plan invalidation: drafted at an old revision.
        st, mem = r.raw("GET", "/memory", TESTER)
        stale_plan = json.loads(json.dumps(good))
        stale_plan["leaseKey"] = "unit-compile-stale"
        stale_plan["expectedRevision"] = mem["revision"] - 1
        st, out = r.raw("POST", "/plan/compile", TESTER,
                        {"plan": stale_plan})
        self.assertEqual(out["verdict"], "FAIL")
        self.assertTrue(any("stale plan" in i for i in out["issues"]))
        # Every decision above is in the audit list with its decider.
        st, dec = r.raw("GET", "/plan/decisions?limit=50", TESTER)
        verdicts = [d["verdict"] for d in dec["decisions"]]
        self.assertIn("PASS", verdicts)
        self.assertGreaterEqual(verdicts.count("FAIL"), 7)
        self.assertTrue(any(d["decided_by"] == "rem"
                            for d in dec["decisions"]))
        self.assertTrue(all(d["planHash"] for d in dec["decisions"]))


    # -- multi-agent lite: coordinator + verifier -------------------
    def _agent_pack(self, excerpt='"owner":"victim-42"',
                    claimed="PASS", sign=True):
        sections = ("tab", "netlog", "console", "storage", "cookies",
                    "snapshot", "timeline", "rules", "excavate",
                    "triage", "coverage", "validator", "finding",
                    "receipt")
        pack = {
            "kind": "inspecto-evidence-pack",
            "tab": {"url": "https://app.example/orders/7"},
            "netlog": {"entries": [{
                "url": "https://app.example/api/orders/7", "status": 200,
                "responseBody": '{"order":7,"owner":"victim-42"}'}]},
            "console": {"entries": []}, "storage": None,
            "cookies": None, "snapshot": None, "timeline": [],
            "rules": [], "excavate": None, "triage": None,
            "coverage": None,
            "validator": {"assertions": [
                {"path": "tab.url", "op": "contains",
                 "value": "app.example"}]},
            "finding": {"title": "IDOR", "class": "bola",
                        "evidence": {"excerpt": excerpt}},
            "receipt": {"verdict": claimed, "grounded": True},
            "proven": True,
        }
        if sign:
            chain = "inspecto-pack-v1"
            for section in sections:
                canonical = json.dumps(
                    pack.get(section), separators=(",", ":"),
                    ensure_ascii=False)
                chain = hashlib.sha256(
                    (chain + ":" + section + ":" + canonical).encode()
                ).hexdigest()
            pack["signature"] = {"algo": "sha256-chain", "chain": chain}
        return pack

    def _agent_sign(self, pack):
        sections = ("tab", "netlog", "console", "storage", "cookies",
                    "snapshot", "timeline", "rules", "excavate",
                    "triage", "coverage", "validator", "finding",
                    "receipt")
        chain = "inspecto-pack-v1"
        for section in sections:
            chain = hashlib.sha256(
                (chain + ":" + section + ":" + json.dumps(
                    pack.get(section), separators=(",", ":"),
                    ensure_ascii=False)).encode()).hexdigest()
        pack["signature"] = {"algo": "sha256-chain", "chain": chain}
        return pack

    def _agent_task(self, task_id, coord="coord-a", budget=None):
        body = {"id": task_id, "title": "unit " + task_id,
                "decided_by": coord}
        if budget is not None:
            body["budget"] = budget
        st, out = self.relay.raw("POST", "/agents/tasks", TESTER, body)
        self.assertEqual(st, 200, out)
        return out["task"]

    def test_agents_lifecycle_proven_only_via_verifier_recheck(self):
        r = self.relay
        task = self._agent_task(
            "agents-life", budget={"coordinator": 3, "verifier": 3})
        self.assertEqual(task["status"], "open")
        self.assertEqual(task["remaining"],
                         {"coordinator": 3, "verifier": 3})
        # Duplicate id, missing decider, third role: all rejected.
        st, out = r.raw("POST", "/agents/tasks", TESTER, {
            "id": "agents-life", "title": "dup", "decided_by": "coord-a"})
        self.assertEqual((st, out["code"]), (409, "TASK_EXISTS"))
        st, _ = r.raw("POST", "/agents/tasks", TESTER,
                      {"title": "no decider"})
        self.assertEqual(st, 400)
        st, _ = r.raw("POST", "/agents/tasks", TESTER, {
            "title": "swarm", "decided_by": "coord-a",
            "budget": {"worker": 9}})
        self.assertEqual(st, 400)
        # Only the coordinator of record claims; claim charges 1.
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-life", "decided_by": "coord-b"})
        self.assertEqual((st, out["code"]), (403, "ROLE_MISMATCH"))
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-life", "decided_by": "coord-a",
            "ttlSec": 300})
        self.assertEqual(st, 200, out)
        self.assertTrue(out["claimed"])
        self.assertEqual(out["task"]["spent"]["coordinator"], 1)
        self.assertTrue(out["task"]["lease"]["live"])
        # Claim-once: even the holder cannot re-claim; renew is free.
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-life", "decided_by": "coord-a"})
        self.assertEqual((st, out["code"]), (409, "CLAIM_CONFLICT"))
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-life", "decided_by": "coord-a",
            "ttlSec": 300, "renew": True})
        self.assertEqual(st, 200, out)
        self.assertTrue(out["renewed"])
        self.assertEqual(out["task"]["spent"]["coordinator"], 1)
        # Budget: over-spend rejected whole, no partial charge.
        st, out = r.raw("POST", "/agents/tasks/spend", TESTER, {
            "taskId": "agents-life", "role": "coordinator",
            "decided_by": "coord-a", "units": 3})
        self.assertEqual((st, out["code"]), (409, "BUDGET_EXCEEDED"))
        st, out = r.raw("GET", "/agents/tasks/agents-life", TESTER)
        self.assertEqual(out["task"]["spent"]["coordinator"], 1)
        # Coordinator cannot spend the verifier budget or self-verify.
        st, out = r.raw("POST", "/agents/tasks/spend", TESTER, {
            "taskId": "agents-life", "role": "verifier",
            "decided_by": "coord-a", "units": 1})
        self.assertEqual((st, out["code"]), (403, "SELF_VERIFY"))
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-life", "decided_by": "coord-a",
            "pack": self._agent_pack()})
        self.assertEqual((st, out["code"]), (403, "SELF_VERIFY"))
        # Invented excerpt, pack claims receipt PASS + proven: the
        # verifier recheck earns no proven label (room 1 POE).
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-life", "decided_by": "verifier-a",
            "pack": self._agent_pack(excerpt='"owner":"attacker-99"')})
        self.assertEqual(st, 200, out)
        self.assertFalse(out["proven"])
        self.assertEqual(out["recheck"]["receipt"]["verdict"], "FAIL")
        self.assertTrue(out["recheck"]["receiptMismatch"])
        self.assertEqual(out["task"]["status"], "claimed")
        self.assertEqual(out["task"]["spent"]["verifier"], 1)
        self.assertEqual(out["task"]["verifier"], "verifier-a")
        # A second verifier cannot take the role over.
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-life", "decided_by": "verifier-b",
            "pack": self._agent_pack()})
        self.assertEqual((st, out["code"]), (403, "ROLE_MISMATCH"))
        # Grounded pack: proven, terminal, receipt anchor stored.
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-life", "decided_by": "verifier-a",
            "pack": self._agent_pack()})
        self.assertEqual(st, 200, out)
        self.assertTrue(out["proven"], out)
        self.assertEqual(out["task"]["status"], "proven")
        self.assertEqual(out["task"]["receipt"]["anchor"]["source"],
                         "netlog")
        self.assertEqual(out["task"]["spent"]["verifier"], 2)
        for path, body in (
                ("/agents/tasks/claim",
                 {"taskId": "agents-life", "decided_by": "coord-a"}),
                ("/agents/tasks/spend",
                 {"taskId": "agents-life", "role": "coordinator",
                  "decided_by": "coord-a", "units": 1}),
                ("/agents/tasks/verify",
                 {"taskId": "agents-life", "decided_by": "verifier-a",
                  "pack": self._agent_pack()})):
            st, out = r.raw("POST", path, TESTER, body)
            self.assertEqual((st, out["code"]),
                             (409, "ALREADY_PROVEN"), (path, out))
        # decided_by audit covers successes AND rejections.
        st, out = r.raw(
            "GET", "/agents/decisions?taskId=agents-life&limit=50",
            TESTER)
        self.assertEqual(st, 200)
        outcomes = [(d["action"], d["decided_by"], d["outcome"])
                    for d in out["decisions"]]
        for expected in (("create", "coord-a", "created"),
                         ("claim", "coord-a", "claimed"),
                         ("claim", "coord-a", "rejected"),
                         ("verify", "coord-a", "rejected"),
                         ("verify", "verifier-a", "unproven"),
                         ("verify", "verifier-a", "proven")):
            self.assertIn(expected, outcomes)
        self.assertTrue(all(d["agent"] == "tester"
                            for d in out["decisions"]))
        self.assertTrue(all(d["role"] in ("coordinator", "verifier")
                            for d in out["decisions"]))

    def test_agents_budget_gates_claim_and_proven(self):
        r = self.relay
        self._agent_task("agents-budget0",
                         budget={"coordinator": 0, "verifier": 1})
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-budget0", "decided_by": "coord-a"})
        self.assertEqual((st, out["code"]), (409, "BUDGET_EXCEEDED"))
        # Verifier budget 0: even a grounded pack earns no label.
        self._agent_task("agents-vbudget0",
                         budget={"coordinator": 2, "verifier": 0})
        r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-vbudget0", "decided_by": "coord-a"})
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-vbudget0", "decided_by": "verifier-a",
            "pack": self._agent_pack()})
        self.assertEqual((st, out["code"]), (409, "BUDGET_EXCEEDED"))
        st, out = r.raw("GET", "/agents/tasks/agents-vbudget0", TESTER)
        self.assertFalse(out["task"]["proven"])
        self.assertEqual(out["task"]["status"], "claimed")
        # Exact-remaining spend passes; one more unit fails.
        st, out = r.raw("POST", "/agents/tasks/spend", TESTER, {
            "taskId": "agents-vbudget0", "role": "coordinator",
            "decided_by": "coord-a", "units": 1, "purpose": "sweep"})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["task"]["remaining"]["coordinator"], 0)
        st, out = r.raw("POST", "/agents/tasks/spend", TESTER, {
            "taskId": "agents-vbudget0", "role": "coordinator",
            "decided_by": "coord-a", "units": 1})
        self.assertEqual((st, out["code"]), (409, "BUDGET_EXCEEDED"))
        # First verifier spend appoints the verifier of record.
        st, out = r.raw("POST", "/agents/tasks/spend", TESTER, {
            "taskId": "agents-budget0", "role": "verifier",
            "decided_by": "verifier-a", "units": 1})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["task"]["verifier"], "verifier-a")
        st, out = r.raw("POST", "/agents/tasks/spend", TESTER, {
            "taskId": "agents-budget0", "role": "verifier",
            "decided_by": "verifier-b", "units": 1})
        self.assertEqual((st, out["code"]), (403, "ROLE_MISMATCH"))
        # Third role and fractional units are schema-rejected.
        for body in ({"taskId": "agents-vbudget0", "role": "worker",
                      "decided_by": "coord-a", "units": 1},
                     {"taskId": "agents-vbudget0", "role": "verifier",
                      "decided_by": "verifier-a", "units": 1.5}):
            st, _ = r.raw("POST", "/agents/tasks/spend", TESTER, body)
            self.assertEqual(st, 400, body)

    def test_agents_lease_expiry_release_and_reclaim(self):
        r = self.relay
        self._agent_task("agents-lease",
                         budget={"coordinator": 5, "verifier": 5})
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-lease", "decided_by": "coord-a",
            "ttlSec": 1})
        self.assertEqual(st, 200, out)
        time.sleep(1.2)
        # Expired lease blocks verification until re-claimed.
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-lease", "decided_by": "verifier-a",
            "pack": self._agent_pack()})
        self.assertEqual((st, out["code"]), (409, "LEASE_EXPIRED"))
        st, out = r.raw("GET", "/agents/tasks/agents-lease", TESTER)
        self.assertFalse(out["task"]["lease"]["live"])
        # Renew cannot resurrect an expired lease; claim can.
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-lease", "decided_by": "coord-a",
            "renew": True})
        self.assertEqual((st, out["code"]), (409, "LEASE_EXPIRED"))
        st, out = r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-lease", "decided_by": "coord-a",
            "ttlSec": 300})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["task"]["spent"]["coordinator"], 2)
        # Release: coordinator only, back to open, no refund.
        st, out = r.raw("POST", "/agents/tasks/release", TESTER, {
            "taskId": "agents-lease", "decided_by": "verifier-a"})
        self.assertEqual((st, out["code"]), (403, "ROLE_MISMATCH"))
        st, out = r.raw("POST", "/agents/tasks/release", TESTER, {
            "taskId": "agents-lease", "decided_by": "coord-a"})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["task"]["status"], "open")
        self.assertIsNone(out["task"]["lease"])
        self.assertEqual(out["task"]["spent"]["coordinator"], 2)
        st, out = r.raw("POST", "/agents/tasks/release", TESTER, {
            "taskId": "agents-lease", "decided_by": "coord-a"})
        self.assertEqual(st, 409, out)
        st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
            "taskId": "agents-lease", "decided_by": "verifier-a",
            "pack": self._agent_pack()})
        self.assertEqual((st, out["code"]), (409, "LEASE_EXPIRED"))

    def test_agents_concurrent_claim_exactly_one_wins(self):
        r = self.relay
        self._agent_task("agents-race",
                         budget={"coordinator": 9, "verifier": 1})
        results = []
        def claim():
            results.append(r.raw("POST", "/agents/tasks/claim", TESTER, {
                "taskId": "agents-race", "decided_by": "coord-a",
                "ttlSec": 300})[0])
        threads = [threading.Thread(target=claim) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(sorted(results), [200] + [409] * 7)
        st, out = r.raw("GET", "/agents/tasks/agents-race", TESTER)
        self.assertEqual(out["task"]["spent"]["coordinator"], 1,
                         "losing claims must not charge budget")

    def test_agents_verify_gates_chain_validator_excerpt(self):
        r = self.relay
        self._agent_task("agents-gates",
                         budget={"coordinator": 2, "verifier": 9})
        r.raw("POST", "/agents/tasks/claim", TESTER, {
            "taskId": "agents-gates", "decided_by": "coord-a",
            "ttlSec": 300})
        def verify(pack):
            st, out = r.raw("POST", "/agents/tasks/verify", TESTER, {
                "taskId": "agents-gates", "decided_by": "verifier-a",
                "pack": pack})
            self.assertEqual(st, 200, out)
            return out
        # No excerpt: inconclusive, unproven.
        pack = self._agent_pack()
        pack["finding"] = {"title": "IDOR", "class": "bola"}
        pack = self._agent_sign(pack)
        out = verify(pack)
        self.assertFalse(out["proven"])
        self.assertEqual(out["recheck"]["receipt"]["verdict"],
                         "INCONCLUSIVE")
        # Tampered after signing: chain mismatch blocks proven even
        # with a grounded excerpt.
        pack = self._agent_pack()
        pack["finding"]["title"] = "tampered"
        out = verify(pack)
        self.assertFalse(out["proven"])
        self.assertFalse(out["recheck"]["chainOk"])
        # Validator failure blocks proven.
        pack = self._agent_pack()
        pack["validator"] = {"assertions": [
            {"path": "tab.url", "op": "contains", "value": "nope"}]}
        pack = self._agent_sign(pack)
        out = verify(pack)
        self.assertFalse(out["proven"])
        self.assertEqual(out["recheck"]["validator"]["verdict"], "FAIL")
        self.assertEqual(out["recheck"]["receipt"]["verdict"], "PASS")
        # Triage FAIL strips proven even with a grounded receipt.
        pack = self._agent_pack()
        pack["triage"] = {"verdict": "FAIL"}
        pack = self._agent_sign(pack)
        out = verify(pack)
        self.assertFalse(out["proven"])
        self.assertIn("triage/coverage FAIL", out["recheck"]["blockedBy"])
        # Clean pack finally proves; each recheck charged 1.
        out = verify(self._agent_pack())
        self.assertTrue(out["proven"], out)
        self.assertEqual(out["task"]["spent"]["verifier"], 5)
        # Scoped tokens and unknown tasks fail closed.
        st, _ = r.raw("GET", "/agents/tasks", SCOPED)
        self.assertEqual(st, 403)
        st, out = r.raw("GET", "/agents/tasks/agents-ghost", TESTER)
        self.assertEqual((st, out["code"]), (404, "TASK_NOT_FOUND"))
        st, out = r.raw("GET", "/agents/tasks?status=proven", TESTER)
        self.assertIn("agents-gates",
                      [t["id"] for t in out["tasks"]])
        self.assertEqual(out["roles"], ["coordinator", "verifier"])

    def test_agents_cli_and_mcp_parity(self):
        r = self.relay
        root = os.path.join(HERE, "..", "..")
        env = dict(os.environ, BRIDGE_URL=r.base, BRIDGE_TOKEN=TESTER)
        def cli(*argv):
            out = subprocess.run(
                [sys.executable, os.path.join(root, "client", "bridge.py")]
                + list(argv), capture_output=True, text=True,
                timeout=30, env=env)
            return out.returncode, json.loads(out.stdout)
        code, out = cli("agent-task-create", "--id", "agents-cli",
                        "--title", "cli unit", "--decided-by", "coord-a",
                        "--budget-coordinator", "3",
                        "--budget-verifier", "3")
        self.assertEqual(code, 0, out)
        code, out = cli("agent-task-claim", "--task-id", "agents-cli",
                        "--decided-by", "coord-a", "--ttl-sec", "300")
        self.assertEqual(code, 0, out)
        code, out = cli("agent-task-claim", "--task-id", "agents-cli",
                        "--decided-by", "coord-a")
        self.assertEqual(code, 1, out)
        self.assertEqual(out["code"], "CLAIM_CONFLICT")
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump(self._agent_pack(
                excerpt='"owner":"attacker-99"'), fh)
            bad_pack = fh.name
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump(self._agent_pack(), fh)
            good_pack = fh.name
        try:
            code, out = cli("agent-task-verify", "--task-id",
                            "agents-cli", "--decided-by", "verifier-a",
                            "--file", bad_pack)
            self.assertEqual(code, 1, out)
            self.assertFalse(out["proven"])
            code, out = cli("agent-task-verify", "--task-id",
                            "agents-cli", "--decided-by", "verifier-a",
                            "--file", good_pack)
            self.assertEqual(code, 0, out)
            self.assertTrue(out["proven"])
        finally:
            os.unlink(bad_pack)
            os.unlink(good_pack)
        code, out = cli("agent-task", "--task-id", "agents-cli")
        self.assertEqual(out["task"]["status"], "proven")
        code, out = cli("agent-decisions", "--task-id", "agents-cli")
        self.assertTrue(any(d["outcome"] == "proven"
                            for d in out["decisions"]))
        # MCP: tools/list carries the parity tools; calls hit relay.
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "agent_task_create", "arguments": {
                 "id": "agents-mcp", "title": "mcp unit",
                 "decided_by": "coord-a",
                 "budget": {"coordinator": 2, "verifier": 2}}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "agent_task_claim", "arguments": {
                 "taskId": "agents-mcp", "decided_by": "coord-a",
                 "ttlSec": 300}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "agent_task_verify", "arguments": {
                 "taskId": "agents-mcp", "decided_by": "verifier-a",
                 "pack": self._agent_pack()}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "agent_tasks", "arguments": {
                 "taskId": "agents-mcp"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
             "params": {"name": "agent_task_claim", "arguments": {
                 "taskId": "agents-mcp", "decided_by": "coord-a"}}},
        ]
        out = subprocess.run(
            [sys.executable, os.path.join(root, "mcp", "server.py")],
            input="\n".join(json.dumps(m) for m in msgs),
            capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        replies = {json.loads(line)["id"]: json.loads(line)
                   for line in out.stdout.splitlines() if line.strip()}
        names = [t["name"] for t in replies[1]["result"]["tools"]]
        for name in ("agent_task_create", "agent_task_claim",
                     "agent_task_release", "agent_task_spend",
                     "agent_task_verify", "agent_tasks",
                     "agent_decisions"):
            self.assertIn(name, names)
        def payload(mid):
            return json.loads(
                replies[mid]["result"]["content"][0]["text"])
        self.assertFalse(replies[2]["result"]["isError"], replies[2])
        self.assertTrue(payload(3)["result"]["claimed"])
        self.assertTrue(payload(4)["result"]["proven"])
        self.assertEqual(payload(5)["result"]["task"]["status"],
                         "proven")
        # Claim after proven surfaces as an MCP error, not silence.
        self.assertTrue(replies[6]["result"]["isError"], replies[6])


    def test_result_long_poll_wakes_on_store_with_timing(self):
        r = Relay()
        try:
            cid = r.enqueue({"type": "tabs", "instance": "lp"})
            box = {}
            def waiter():
                t0 = time.time()
                status, data = r.raw("GET", "/result/%s?wait=10" % cid,
                                     TESTER)
                box["elapsed"] = time.time() - t0
                box["data"] = data
            th = threading.Thread(target=waiter)
            th.start()
            time.sleep(0.2)
            cmd = r.poll("lp")
            self.assertEqual(cmd["id"], cid)
            r.raw("POST", "/ack", TESTER, {"id": cid})
            r.raw("POST", "/result", TESTER,
                  {"id": cid, "ok": True, "result": {"x": 1}})
            th.join(5)
            self.assertFalse(th.is_alive(), "result long-poll hung")
            # Woke on store, not on the 10s wait or a 1s poll tick.
            self.assertLess(box["elapsed"], 2.0)
            self.assertEqual(box["data"]["status"], "done")
            timing = box["data"]["timing"]
            for key in ("queueMs", "ackMs", "execMs", "totalMs"):
                self.assertIsNotNone(timing[key], key)
            self.assertGreaterEqual(timing["totalMs"], 150)
        finally:
            r.stop()

    def test_poll_waits_for_deliverable_kind(self):
        r = Relay()
        try:
            cid = r.enqueue({"type": "companion_exec",
                             "instance": "wand1",
                             "params": {"argv": ["true"]}})
            box = {}
            def ext_poll():
                t0 = time.time()
                status, data = r.raw("GET", "/poll?wait=1", TESTER,
                                     instance="ext1")
                box["elapsed"] = time.time() - t0
                box["data"] = data
            th = threading.Thread(target=ext_poll)
            th.start()
            th.join(5)
            # Extension poll waited the full second instead of
            # bouncing instantly off companion-only queue contents,
            # and never received the companion command.
            self.assertGreaterEqual(box["elapsed"], 0.9)
            self.assertIsNone(box["data"].get("command"))
            cmd = r.raw("GET", "/poll?wait=0", TESTER,
                        instance="wand1", kind="companion")[1]["command"]
            self.assertEqual(cmd["id"], cid)
        finally:
            r.stop()

    def test_ws_page_and_batch_validation_and_scope(self):
        r = self.relay
        status, data = r.cmd({"type": "ws_page", "params": {},
                              "instance": "trash-d"})
        self.assertEqual(status, 400)  # tab-targeted
        cid = r.enqueue({"type": "ws_page", "originPattern": "app.example",
                         "params": {"action": "list"},
                         "instance": "trash-d"})
        self.assertTrue(cid)
        for bad in ({"steps": []},
                    {"steps": [{"type": "batch"}]},
                    {"steps": [{"type": "nope"}]},
                    {"steps": [{"type": "tabs"}] * 21}):
            status, data = r.cmd({"type": "batch", "params": bad,
                                  "instance": "trash-d"})
            self.assertEqual(status, 400, (bad, data))
        cid = r.enqueue({"type": "batch", "instance": "trash-d",
                         "params": {"steps": [{"type": "tabs"}]}})
        self.assertTrue(cid)
        # Scoped token: every batch step is scope-checked.
        status, data = r.cmd(
            {"type": "batch", "params": {"steps": [
                {"type": "eval", "originPattern": "evil.example",
                 "code": "return 1"}]}}, token=SCOPED)
        self.assertEqual(status, 403, data)
        status, data = r.cmd(
            {"type": "batch", "params": {"steps": [
                {"type": "eval", "originPattern": "allowed.example",
                 "code": "return 1"}]}}, token=SCOPED)
        self.assertEqual(status, 200, data)

    def test_otp_fill_channel_guards(self):
        r = self.relay
        base = {"type": "otp_fill", "originPattern": "hostinger.example",
                "instance": "trash-otp"}
        # Raw code params refused: code must never transit the relay.
        for k in ("code", "otpCode", "value"):
            status, data = r.cmd({**base, "params": {
                "source": "gmail", "senderIncludes": "hostinger",
                k: "483920"}})
            self.assertEqual(status, 400, (k, data))
            self.assertIn("refuses raw code", data["error"])
        # Gmail source needs a selector for the message.
        status, data = r.cmd({**base, "params": {"source": "gmail"}})
        self.assertEqual(status, 400, data)
        # Ref shape validated; value redacted from dashboard history.
        status, data = r.cmd({**base, "params": {
            "source": "ref", "credentialRef": "not-a-ref"}})
        self.assertEqual(status, 400, data)
        # Expiry: past and too-far-out both refused.
        now_ms = int(time.time() * 1000)
        for exp in (now_ms - 1000, now_ms + 60 * 60 * 1000):
            status, data = r.cmd({**base, "params": {
                "source": "vault", "expiresAt": exp}})
            self.assertEqual(status, 400, (exp, data))
        # Site binding mismatch refused.
        status, data = r.cmd({**base, "params": {
            "source": "vault", "expectHost": "evil.example"}})
        self.assertEqual(status, 400, data)
        self.assertIn("site binding", data["error"])
        # Happy path + one-time requestId: second use is 409.
        body = {**base, "params": {
            "source": "gmail", "senderIncludes": "hostinger",
            "expectHost": "hostinger.example",
            "requestId": "otp-req-20261214-a",
            "expiresAt": now_ms + 5 * 60 * 1000}}
        cid = r.enqueue(body)
        self.assertTrue(cid)
        status, data = r.cmd(body)
        self.assertEqual(status, 409, data)
        # Audit log carries hash only: no sender query plaintext code,
        # and the queued command params contain no code field.
        with open(r.audit, encoding="utf-8") as f:
            audit = f.read()
        self.assertNotIn("483920", audit)
        self.assertIn('"type": "otp_fill"', audit)
        # Dashboard history redacts credentialRef.
        cid = r.enqueue({**base, "params": {
            "source": "ref",
            "credentialRef":
                "[credential:123e4567-e89b-12d3-a456-426614174000]"}})
        status, feed = r.raw("GET", "/feed", TESTER)
        self.assertEqual(status, 200)
        blob = json.dumps(feed)
        self.assertNotIn("123e4567", blob)
        self.assertIn("[redacted]", blob)
        # Scoped token: otp_fill outside allowlist is 403.
        status, data = r.cmd(
            {"type": "otp_fill", "originPattern": "hostinger.example",
             "params": {"source": "vault"}}, token=SCOPED)
        self.assertEqual(status, 403, data)

    # -- ultimate: version manifest / hand queue / profiles ---------
    def test_version_manifest_shape_auth_and_latest_version(self):
        r = self.relay
        self.assertEqual(r.raw("GET", "/version-manifest")[0], 401)
        self.assertEqual(r.raw("GET", "/version-manifest", "wrong")[0], 401)
        status, data = r.raw("GET", "/version-manifest", TESTER)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["latest"], "3.10.1")
        self.assertEqual(data["latestVersion"], data["latest"])
        self.assertEqual(data["wandLatest"], data["latest"])
        self.assertTrue(data["minSupported"])
        self.assertIsNone(data["zipUrl"])
        self.assertTrue(data["notes"])
        # /bridge mount prefix routes the same way.
        status, bridged = r.raw("GET", "/bridge/version-manifest", TESTER)
        self.assertEqual((status, bridged["latest"]), (200, "3.10.1"))
        # Heartbeat + sessions carry latestVersion for update checks.
        status, hb = r.raw("POST", "/heartbeat", TESTER, {
            "instance": "ult-hb", "kind": "extension",
            "version": "3.10.0", "handler": {}})
        self.assertEqual((status, hb["latestVersion"]), (200, "3.10.1"))
        status, sess = r.raw("GET", "/sessions", TESTER)
        self.assertEqual(sess["latestVersion"], "3.10.1")
        self.assertIn("profiles", sess)
        self.assertIn("handPending", sess)

    def test_hand_queue_lifecycle_oldest_first_update_resolve(self):
        r = self.relay
        self.assertEqual(r.raw("GET", "/hand-queue")[0], 401)
        status, data = r.raw("POST", "/hand-queue", TESTER,
                             {"host": "ult.example"})
        self.assertEqual(status, 400, data)  # message required
        status, first = r.raw("POST", "/hand-queue", TESTER, {
            "id": "ult-hand-1", "host": "ult.example",
            "message": "solve the captcha", "focusHint": "login tab",
            "instance": "ult-inst", "expiresSec": 600})
        self.assertEqual(status, 200, first)
        self.assertTrue(first["created"])
        self.assertEqual(first["item"]["status"], "pending")
        self.assertEqual(first["item"]["focusHint"], "login tab")
        time.sleep(0.05)
        status, second = r.raw("POST", "/hand-queue", TESTER, {
            "id": "ult-hand-2", "url": "https://ult.example/2fa",
            "message": "approve the 2FA push", "expiresSec": 600})
        self.assertEqual(second["item"]["host"], "ult.example")
        # Update keeps identity + createdAt (queue position), edits text.
        status, upd = r.raw("POST", "/hand-queue", TESTER, {
            "id": "ult-hand-1", "message": "solve the captcha (retry)",
            "expiresSec": 600})
        self.assertFalse(upd["created"])
        self.assertEqual(upd["item"]["createdAt"],
                         first["item"]["createdAt"])
        self.assertEqual(upd["item"]["host"], "ult.example")
        status, listed = r.raw("GET", "/hand-queue", TESTER)
        mine = [i for i in listed["items"]
                if i["id"] in ("ult-hand-1", "ult-hand-2")]
        self.assertEqual([i["id"] for i in mine],
                         ["ult-hand-1", "ult-hand-2"])  # oldest first
        self.assertGreaterEqual(mine[0]["ageSeconds"], 0)
        # Resolve removes it from pending; unknown id is 404.
        status, done = r.raw("POST", "/hand-queue/ult-hand-1/resolve",
                             TESTER, {"resolution": "done by Danny"})
        self.assertEqual(status, 200, done)
        self.assertEqual(done["item"]["status"], "resolved")
        self.assertEqual(done["item"]["resolution"], "done by Danny")
        status, listed = r.raw("GET", "/hand-queue", TESTER)
        self.assertNotIn("ult-hand-1",
                         [i["id"] for i in listed["items"]])
        self.assertEqual(
            r.raw("POST", "/hand-queue/nope-404/resolve", TESTER, {})[0],
            404)
        r.raw("POST", "/hand-queue/ult-hand-2/resolve", TESTER, {})

    def test_hand_queue_expiry_and_scoped_fence(self):
        r = self.relay
        status, data = r.raw("POST", "/hand-queue", TESTER, {
            "id": "ult-hand-exp", "host": "ult.example",
            "message": "short lived", "expiresSec": 1})
        self.assertEqual(status, 200, data)
        time.sleep(1.2)
        status, listed = r.raw("GET", "/hand-queue", TESTER)
        self.assertNotIn("ult-hand-exp",
                         [i["id"] for i in listed["items"]])
        self.assertEqual(
            r.raw("POST", "/hand-queue/ult-hand-exp/resolve",
                  TESTER, {})[0], 410)
        # Scoped token: host outside allowlist (or missing) is 403,
        # inside is fine, and its list never shows other agents' steps.
        status, _ = r.raw("POST", "/hand-queue", SCOPED, {
            "host": "evil.example", "message": "x"})
        self.assertEqual(status, 403)
        status, _ = r.raw("POST", "/hand-queue", SCOPED,
                          {"message": "no host"})
        self.assertEqual(status, 403)
        status, own = r.raw("POST", "/hand-queue", SCOPED, {
            "id": "ult-hand-scoped", "host": "allowed.example",
            "message": "scoped step", "expiresSec": 600})
        self.assertEqual(status, 200, own)
        r.raw("POST", "/hand-queue", TESTER, {
            "id": "ult-hand-other", "host": "ult.example",
            "message": "tester step", "expiresSec": 600})
        status, listed = r.raw("GET", "/hand-queue", SCOPED)
        ids = [i["id"] for i in listed["items"]]
        self.assertIn("ult-hand-scoped", ids)
        self.assertNotIn("ult-hand-other", ids)
        self.assertEqual(r.raw(
            "POST", "/hand-queue/ult-hand-other/resolve", SCOPED, {})[0],
            404)
        r.raw("POST", "/hand-queue/ult-hand-scoped/resolve", SCOPED, {})
        r.raw("POST", "/hand-queue/ult-hand-other/resolve", TESTER, {})

    def test_hand_queue_actions_without_message_and_json_verdicts(self):
        """Fullscale 2026-12-15: CLI {action:list} was relay-400ed for
        a missing message, and POST /hand-queue create closed the
        connection with no response though the item was created.
        list/resolve (and clear/remove/focus) act on existing steps:
        no message. Every verdict is JSON, never a dropped socket."""
        r = self.relay
        for action in ("list", "clear", "remove", "focus", "resolve"):
            status, data = r.cmd({
                "type": "hand_queue", "params": {"action": action},
                "instance": "trash-hand"})
            self.assertEqual(status, 200, (action, data))
            self.assertIn("id", data)
        # Scoped list with no host/message also passes the fence.
        status, data = r.cmd({
            "type": "hand_queue", "params": {"action": "list"},
            "instance": "trash-hand"}, token=SCOPED)
        self.assertEqual(status, 200, data)
        # Create still requires a message; unknown actions fail fast.
        status, data = r.cmd({
            "type": "hand_queue", "params": {"action": "create"},
            "instance": "trash-hand"})
        self.assertEqual(status, 400, data)
        self.assertIn("message", data["error"])
        status, data = r.cmd({
            "type": "hand_queue",
            "params": {"action": "create", "message": "captcha"},
            "instance": "trash-hand"})
        self.assertEqual(status, 200, data)
        for params in ({"action": "bogus"}, {"action": ["list"]}):
            status, data = r.cmd({
                "type": "hand_queue", "params": params,
                "instance": "trash-hand"})
            self.assertEqual(status, 400, (params, data))
            self.assertIn("action", data["error"])
        # Non-object JSON bodies / params / bad timeout: JSON 400,
        # never RemoteDisconnected (raw() would raise on a drop).
        for body in (["not", "a", "dict"], "hello", 42):
            status, data = r.raw("POST", "/hand-queue", TESTER, body)
            self.assertEqual(status, 400, (body, data))
            self.assertIn("object", data["error"])
        status, data = r.cmd({"type": "hand_queue",
                              "params": ["action", "list"]})
        self.assertEqual(status, 400, data)
        status, data = r.cmd({"type": "tabs", "timeout": "abc"})
        self.assertEqual(status, 400, data)
        self.assertIn("timeout", data["error"])
        # Invalid IPv6 URL used to raise inside _host_of and drop the
        # connection; now it is a normal JSON verdict.
        status, data = r.raw("POST", "/hand-queue", TESTER, {
            "id": "ult-hand-badurl", "url": "https://[::1",
            "message": "check the tab", "expiresSec": 600})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["item"]["host"], "")
        r.raw("POST", "/hand-queue/ult-hand-badurl/resolve", TESTER, {})
        status, data = r.raw("POST", "/hand-queue", SCOPED, {
            "url": "https://[::1", "message": "x"})
        self.assertEqual(status, 403, data)  # scoped fence fails closed
        # An unhandled handler error still returns a JSON verdict
        # (guard), not a closed connection.
        status, data = r.raw("POST", "/egress-fetch", TESTER,
                             {"url": "https://[::1"})
        self.assertIn(status, (400, 500), data)
        self.assertIn("error", data)
        # Create/list/resolve over ONE keep-alive connection: every
        # response framed and readable, in order.
        conn = http.client.HTTPConnection("127.0.0.1", r.port, timeout=10)
        try:
            for method, path, body in (
                    ("POST", "/hand-queue",
                     {"id": "ult-hand-ka", "host": "ult.example",
                      "message": "keepalive", "expiresSec": 600}),
                    ("GET", "/hand-queue", None),
                    ("POST", "/hand-queue/ult-hand-ka/resolve", {}),
                    ("GET", "/hand-queue", None)):
                conn.request(
                    method, path,
                    body=json.dumps(body) if body is not None else None,
                    headers={"X-Bridge-Token": TESTER,
                             "Content-Type": "application/json"})
                res = conn.getresponse()
                payload = json.loads(res.read().decode())
                self.assertEqual(res.status, 200, (method, path, payload))
                if path == "/hand-queue" and method == "POST":
                    self.assertTrue(payload["created"])
                    self.assertEqual(payload["item"]["id"], "ult-hand-ka")
        finally:
            conn.close()

    def test_profiles_registry_labels_only_and_sessions(self):
        r = self.relay
        self.assertEqual(r.raw("GET", "/profiles")[0], 401)
        status, data = r.raw("POST", "/profiles", TESTER, {
            "name": "ult-a", "kind": "profile-a", "browser": "edge",
            "userDataDir": "C:\\Users\\danny\\inspecto\\profile-a-dir",
            "instance": "ult-inst-a"})
        self.assertEqual(status, 200, data)
        # Full local path reduced to its label segment, never stored.
        self.assertEqual(data["profile"]["userDataDirLabel"],
                         "profile-a-dir")
        self.assertNotIn("danny", json.dumps(data))
        status, data = r.raw("POST", "/profiles", TESTER, {
            "name": "ult-b", "kind": "b", "browser": "chrome",
            "userDataDirLabel": "profile-b-dir",
            "instance": "ult-inst-b"})
        self.assertEqual(data["profile"]["kind"], "profile-b")
        # Bad kind, secret fields, scoped registration: all refused.
        self.assertEqual(r.raw("POST", "/profiles", TESTER, {
            "name": "ult-c", "kind": "profile-c"})[0], 400)
        status, data = r.raw("POST", "/profiles", TESTER, {
            "name": "ult-a", "kind": "profile-a",
            "password": "hunter2"})
        self.assertEqual(status, 400)
        self.assertIn("labels only", data["error"])
        self.assertEqual(r.raw("POST", "/profiles", SCOPED, {
            "name": "ult-scoped", "kind": "profile-a"})[0], 403)
        # Update in place: same name, browser changes, no duplicate.
        r.raw("POST", "/profiles", TESTER, {
            "name": "ult-a", "kind": "profile-a", "browser": "chrome"})
        status, listed = r.raw("GET", "/profiles", TESTER)
        mine = [p for p in listed["profiles"]
                if p["name"] in ("ult-a", "ult-b")]
        self.assertEqual(len(mine), 2)
        self.assertEqual(mine[0]["kind"], "profile-a")  # A before B
        self.assertEqual(mine[0]["browser"], "chrome")
        self.assertEqual(mine[0]["userDataDirLabel"], "profile-a-dir")
        # Sessions carries the registry; heartbeat can announce one.
        status, sess = r.raw("GET", "/sessions", TESTER)
        self.assertIn("ult-a", [p["name"] for p in sess["profiles"]])
        r.raw("POST", "/heartbeat", TESTER, {
            "instance": "ult-inst-hb", "kind": "companion",
            "handler": {},
            "profile": {"name": "ult-hb-profile", "kind": "profile-b",
                        "browser": "edge",
                        "userDataDir": "/home/danny/prof-hb"}})
        status, listed = r.raw("GET", "/profiles", TESTER)
        hb = [p for p in listed["profiles"]
              if p["name"] == "ult-hb-profile"]
        self.assertEqual(len(hb), 1)
        self.assertEqual(hb[0]["instance"], "ult-inst-hb")
        self.assertEqual(hb[0]["userDataDirLabel"], "prof-hb")

    def test_ultimate_new_types_and_raw_refusal(self):
        r = self.relay
        # Tab-targeted types require a target, then enqueue fine.
        for ctype in ("magic_link", "otp_sms", "print_pdf",
                      "device_emulate"):
            status, data = r.cmd({"type": ctype, "params": {},
                                  "instance": "trash-ult"})
            self.assertEqual(status, 400, (ctype, data))
            self.assertIn("required", data["error"])
            cid = r.enqueue({"type": ctype,
                             "originPattern": "ult.example",
                             "params": {"source": "gmail"},
                             "instance": "trash-ult"})
            self.assertTrue(cid, ctype)
        # Raw code/link params refused, top-level and in batch steps.
        for ctype, key in (("magic_link", "magicLink"),
                           ("magic_link", "link"),
                           ("otp_sms", "code"), ("otp_sms", "value"),
                           ("companion_otp_sms", "otpCode")):
            status, data = r.cmd({
                "type": ctype, "originPattern": "ult.example",
                "params": {key: "live-secret-123"},
                "instance": "trash-ult"})
            self.assertEqual(status, 400, (ctype, key, data))
            self.assertIn("refuses raw", data["error"])
        status, data = r.cmd({
            "type": "batch", "originPattern": "ult.example",
            "params": {"steps": [{"type": "magic_link",
                                  "params": {"link": "https://x/?t=1"}}]},
            "instance": "trash-ult"})
        self.assertEqual(status, 400, data)
        self.assertIn("refuses raw", data["error"])
        # hand_queue / version_check need no tab target, scoped included.
        # No action defaults to list in the extension, so no message
        # is required (fullscale 2026-12-15).
        status, data = r.cmd({"type": "hand_queue", "params": {},
                              "instance": "trash-ult"})
        self.assertEqual(status, 200, data)
        for body in ({"type": "hand_queue",
                      "params": {"message": "captcha on login"}},
                     {"type": "version_check", "params": {}}):
            body = dict(body, instance="trash-ult")
            self.assertEqual(r.cmd(body)[0], 200, body)
            self.assertEqual(r.cmd(body, token=SCOPED)[0], 200, body)
        # Scoped hand_queue naming an outside host still fails closed.
        status, _ = r.cmd({"type": "hand_queue",
                           "params": {"message": "x",
                                      "host": "evil.example"},
                           "instance": "trash-ult"}, token=SCOPED)
        self.assertEqual(status, 403)
        # Companion types fence to companion pollers only.
        cid = r.enqueue({"type": "companion_profile",
                         "params": {"action": "list"},
                         "instance": "ult-comp"})
        status, data = r.raw("GET", "/poll?wait=0", TESTER,
                             instance="ult-comp")
        self.assertIsNone(data.get("command"))
        status, data = r.raw("GET", "/poll?wait=0", TESTER,
                             instance="ult-comp", kind="companion")
        self.assertEqual(data["command"]["id"], cid)
        for ctype in ("companion_download", "companion_otp_sms"):
            cid = r.enqueue({"type": ctype, "params": {},
                             "instance": "trash-ult-comp"})
            self.assertTrue(cid, ctype)

    def test_dashboard_ultimate_panels_no_wand_banner(self):
        with urllib.request.urlopen(
                self.relay.base + "/dashboard", timeout=5) as res:
            html = res.read().decode()
        # Still exactly the 7 tabs; hand queue lives in Process,
        # profiles in Sessions, Overview untouched.
        self.assertEqual(html.count('class="tabbtn'), 7)
        self.assertIn('id="handQueue"', html)
        self.assertIn("Hand Queue", html)
        self.assertIn('id="profilesGrid"', html)
        self.assertIn("A/B Profiles", html)
        self.assertIn("/bridge/hand-queue", html)
        self.assertIn("/bridge/profiles", html)
        self.assertIn("/bridge/version-manifest", html)
        # capList fix intact; Wand banner can never show.
        self.assertIn("const capList = (r) =>", html)
        self.assertNotIn('wandIntro").classList.toggle("show"', html)
        self.assertIn('wandIntro").classList.remove("show")', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
