#!/usr/bin/env python3
"""Latency segment probe (room 5): instant fake extension vs relay.

Measures post -> delivered -> ack -> done -> polled for a short
command, old client behaviour (fixed 1s result poll) vs new
(?wait= long-poll). Run: python3 tests/relay/test_latency.py
Exits 1 if the new median total is >= 1000ms.
"""
import json, os, socket, statistics, subprocess, sys, threading
import time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close(); return port

def run(mode, trials=12):
    port = free_port(); base = "http://127.0.0.1:%d" % port
    tok = "latency-probe-token"
    env = dict(os.environ, BRIDGE_PORT=str(port),
               BRIDGE_TOKENS="probe:" + tok,
               BRIDGE_AUDIT_LOG="/tmp/latency-probe-audit.jsonl")
    proc = subprocess.Popen([sys.executable, "relay/server.py"], cwd=ROOT,
                            env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    def req(method, path, body=None, timeout=30):
        r = urllib.request.Request(
            base + path,
            data=json.dumps(body).encode() if body is not None else None,
            method=method)
        r.add_header("X-Bridge-Token", tok)
        if body is not None:
            r.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(r, timeout=timeout) as x:
            return json.loads(x.read())
    try:
        for _ in range(100):
            try:
                req("GET", "/feed"); break
            except Exception:
                time.sleep(0.05)
        rows = []
        for _ in range(trials):
            seg = {}
            def ext():
                d = req("GET", "/poll")
                cmd = d.get("command")
                if not cmd:
                    return
                seg["delivered"] = time.perf_counter()
                req("POST", "/ack", {"id": cmd["id"]})
                seg["acked"] = time.perf_counter()
                req("POST", "/result",
                    {"id": cmd["id"], "ok": True, "result": {"x": 1}})
                seg["done"] = time.perf_counter()
            th = threading.Thread(target=ext); th.start()
            time.sleep(0.05)  # poll parked server-side
            t0 = time.perf_counter()
            cid = req("POST", "/cmd", {"type": "tabs", "timeout": 30})["id"]
            seg["post_ms"] = (time.perf_counter() - t0) * 1000
            polls = 0
            while True:
                polls += 1
                path = "/result/" + cid + ("?wait=25" if mode == "new" else "")
                res = req("GET", path)
                if res.get("status") == "done":
                    break
                time.sleep(0.05 if mode == "new" else 1)
            polled_at = time.perf_counter()
            th.join(5)
            seg["total_ms"] = (polled_at - t0) * 1000
            seg["polls"] = polls
            seg["polled_after_done_ms"] = (polled_at - seg["done"]) * 1000
            seg["timing"] = res.get("timing")
            rows.append(seg)
        return rows
    finally:
        proc.terminate()

if __name__ == "__main__":
    for mode in ("old", "new"):
        rows = run(mode)
        med = lambda k: statistics.median(r[k] for r in rows)
        print("%s: total median %.1fms min %.1f max %.1f | post %.1fms | "
              "polled-after-done %.1fms | polls %s" % (
                  mode, med("total_ms"),
                  min(r["total_ms"] for r in rows),
                  max(r["total_ms"] for r in rows), med("post_ms"),
                  med("polled_after_done_ms"),
                  [r["polls"] for r in rows]))
        if mode == "new":
            print("new timing receipt sample:", rows[0]["timing"])
            if med("total_ms") >= 1000:
                print("FAIL: short-command floor still >= 1s")
                sys.exit(1)
    print("LATENCY OK: new floor well under 1s (local, instant handler)")
