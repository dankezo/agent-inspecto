#!/usr/bin/env python3
"""Room 1 behavioral tests for client pack-verify receipt audit.

The verifier must recompute grounding from capture sections and
never trust the pack's own receipt verdict: a pack that claims
receipt PASS over an invented excerpt (re-signed, since the chain is
unkeyed) still earns no proven label.
Run: python3 tests/client/test_pack_verify.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BRIDGE = os.path.join(HERE, "..", "..", "client", "bridge.py")
SECTIONS = ("tab", "netlog", "console", "storage", "cookies",
            "snapshot", "timeline", "rules", "excavate", "triage",
            "coverage", "validator", "finding", "receipt")


def sign(pack):
    chain = "inspecto-pack-v1"
    for section in SECTIONS:
        canonical = json.dumps(pack.get(section),
                               separators=(",", ":"), ensure_ascii=False)
        chain = hashlib.sha256(
            (chain + ":" + section + ":" + canonical).encode()).hexdigest()
    pack["signature"] = {"algo": "sha256-chain", "chain": chain,
                         "signedAt": "2026-12-14T00:00:00Z"}
    return pack


def make_pack(excerpt, claimed_receipt):
    return sign({
        "kind": "inspecto-evidence-pack",
        "tab": {"url": "https://app.example/orders/7", "title": "x"},
        "netlog": {"entries": [{
            "url": "https://app.example/api/orders/7", "status": 200,
            "responseBody": '{"order":7,"owner":"victim-42"}'}]},
        "console": {"entries": []}, "storage": None, "cookies": None,
        "snapshot": None, "timeline": [], "rules": [],
        "excavate": None, "triage": None, "coverage": None,
        "validator": {"assertions": [
            {"path": "tab.url", "op": "contains", "value": "app.example"}]},
        "finding": {"title": "IDOR", "class": "bola",
                    "evidence": {"excerpt": excerpt}},
        "receipt": {"verdict": claimed_receipt, "grounded": True},
    })


class PackVerifyReceipt(unittest.TestCase):
    def verify(self, pack):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump(pack, fh)
            path = fh.name
        try:
            out = subprocess.run(
                [sys.executable, BRIDGE, "pack-verify", "--file", path],
                capture_output=True, text=True, timeout=30)
            return out.returncode, json.loads(out.stdout)
        finally:
            os.unlink(path)

    def test_grounded_excerpt_earns_proven(self):
        code, out = self.verify(make_pack('"owner":"victim-42"', "PASS"))
        self.assertEqual(code, 0, out)
        self.assertTrue(out["ok"])
        self.assertEqual(out["receipt"]["verdict"], "PASS")
        self.assertEqual(out["receipt"]["anchor"]["source"], "netlog")
        self.assertTrue(out["proven"])

    def test_invented_excerpt_no_proven_even_if_pack_claims_pass(self):
        code, out = self.verify(make_pack('"owner":"attacker-99"', "PASS"))
        self.assertTrue(out["ok"], "chain itself is valid")
        self.assertEqual(out["receipt"]["verdict"], "FAIL")
        self.assertTrue(out["receiptMismatch"])
        self.assertFalse(out["proven"])

    def test_no_excerpt_is_inconclusive_and_unproven(self):
        pack = make_pack('"owner":"victim-42"', "PASS")
        pack["finding"] = {"title": "IDOR", "class": "bola"}
        sign(pack)
        code, out = self.verify(pack)
        self.assertEqual(out["receipt"]["verdict"], "INCONCLUSIVE")
        self.assertFalse(out["proven"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
