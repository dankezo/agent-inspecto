#!/usr/bin/env python3
"""Client hand-queue defaults (fullscale 2026-12-15).

Bare `bridge.py hand-queue` means list and must say so explicitly;
list/resolve never get a dummy message injected, and --params must
be a JSON object.
Run: python3 tests/client/test_hand_queue_client.py
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BRIDGE = os.path.join(HERE, "..", "..", "client", "bridge.py")


def load_bridge():
    spec = importlib.util.spec_from_file_location("bridge_client", BRIDGE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HandQueueClient(unittest.TestCase):
    def run_cli(self, argv):
        mod = load_bridge()
        captured = {}

        def fake_run_command(base, token, payload, timeout):
            captured["payload"] = payload
            return 0, {"status": "done", "ok": True, "result": {}}

        mod.run_command = fake_run_command
        old_argv, old_env = sys.argv, dict(os.environ)
        sys.argv = ["bridge.py"] + argv
        os.environ["BRIDGE_TOKEN"] = "test-token"
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = mod.main()
        finally:
            sys.argv = old_argv
            os.environ.clear()
            os.environ.update(old_env)
        return code, captured.get("payload"), out.getvalue()

    def test_bare_hand_queue_defaults_to_list_without_message(self):
        code, payload, _ = self.run_cli(["hand-queue"])
        self.assertEqual(code, 0)
        self.assertEqual(payload["type"], "hand_queue")
        self.assertEqual(payload["params"], {"action": "list"})

    def test_resolve_params_pass_through_without_message(self):
        code, payload, _ = self.run_cli(
            ["hand-queue", "--params",
             json.dumps({"action": "resolve", "id": "hand-1"})])
        self.assertEqual(code, 0)
        self.assertEqual(payload["params"],
                         {"action": "resolve", "id": "hand-1"})

    def test_message_params_not_forced_to_list(self):
        code, payload, _ = self.run_cli(
            ["hand-queue", "--params",
             json.dumps({"message": "solve the captcha"})])
        self.assertEqual(code, 0)
        self.assertEqual(payload["params"],
                         {"message": "solve the captcha"})

    def test_non_object_params_rejected(self):
        code, payload, out = self.run_cli(
            ["hand-queue", "--params", '["list"]'])
        self.assertEqual(code, 2)
        self.assertIsNone(payload)
        self.assertIn("JSON object", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
