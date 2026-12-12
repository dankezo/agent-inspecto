"use strict";
/* Behavioral tests for extension/background.js, driven through the vm
 * harness (tests/ext/harness.js) with stubbed chrome.* APIs.
 *
 * Run:  node tests/ext/test_extension.js
 * Env:  INSPECTO_BG - path to the background.js under test
 *       (default: ../../extension/background.js; the mutation harness
 *       points it at mutated copies).
 *
 * xfail() marks a test that documents a KNOWN bug (see FINDINGS.md):
 * it is expected to fail today, and the suite goes red if it starts
 * passing - forcing the finding to be revisited.
 */
const path = require("path");
const assert = require("assert");
const { load, MANIFEST_VERSION } = require("./harness");

const BG = process.env.INSPECTO_BG ||
  path.join(__dirname, "..", "..", "extension", "background.js");

const results = { pass: 0, fail: 0, xfail: 0, xpass: 0, failures: [] };

async function test(name, fn) {
  try {
    await fn();
    results.pass++;
    console.log("ok    - " + name);
  } catch (e) {
    results.fail++;
    results.failures.push(name + ": " + (e && e.message));
    console.log("FAIL  - " + name + " :: " + (e && e.message));
  }
}

async function xfail(name, fn, findingRef) {
  try {
    await fn();
    results.xpass++;
    results.failures.push(name + ": XPASS (known bug fixed? update FINDINGS.md)");
    console.log("XPASS - " + name + " (expected failure per " + findingRef + ")");
  } catch (e) {
    results.xfail++;
    console.log("xfail - " + name + " (" + findingRef + ")");
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* Deterministic PRNG so property failures replay exactly. */
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/* Independent oracle for rule matching, written from the documented
 * semantics (AGENT_GUIDE: pattern is a substring, or a *glob* where *
 * matches any run of characters and every other character is literal;
 * globs are anchored and case-insensitive). Deliberately NOT copied
 * from the implementation: the glob is built by splitting on "*" and
 * fully regex-escaping each literal chunk.
 */
function oracleRuleMatches(rule, url) {
  if (!rule || !rule.enabled || !rule.pattern) return false;
  const pat = String(rule.pattern);
  if (pat.includes("*")) {
    const esc = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp("^" + pat.split("*").map(esc).join(".*") + "$", "i");
    return re.test(String(url));
  }
  return String(url).includes(pat);
}

async function main() {
  /* ---------- load ---------- */
  let api;
  await test("background.js loads under stubbed chrome.* without throwing", () => {
    api = load(BG);
    assert.ok(api, "no api");
  });
  if (!api) throw new Error("cannot continue without a loaded worker");

  await test("VERSION comes from the manifest", () => {
    assert.strictEqual(api.run("VERSION"), MANIFEST_VERSION);
  });

  await test("HANDLERS covers exactly the 20 non-intercept command types", () => {
    // join() sidesteps the vm realm's different Array prototype.
    const keys = api.run("Object.keys(HANDLERS).sort().join(',')");
    assert.strictEqual(keys, [
      "consolelog", "cookie_delete", "cookie_set", "cookies", "egress",
      "eval", "har", "netlog", "netlog_start", "netlog_stop", "pack",
      "proxy", "replay", "rules", "scan", "snapshot", "storage",
      "sysinfo", "tabs", "tabs_create",
    ].join(","));
  });

  await test("keepalive + watchdog alarms and lifecycle listeners are registered", () => {
    const names = api.state.alarmsCreated.map((a) => a.name).sort();
    assert.deepStrictEqual(names, ["bridge-keepalive", "proxy-watchdog"]);
    for (const a of api.state.alarmsCreated) {
      assert.ok(a.info.periodInMinutes <= 0.5,
                a.name + " period must be 30s or less");
    }
    assert.strictEqual(api.state.listeners.installed.length, 1);
    assert.strictEqual(api.state.listeners.dbgEvent.length, 1);
  });

  const ruleMatches = (rule, url) =>
    api.run(`ruleMatches(${JSON.stringify(rule)}, ${JSON.stringify(url)})`);
  const R = (pattern, extra = {}) => ({ pattern, enabled: true, ...extra });

  /* ---------- ruleMatches: unit semantics ---------- */
  await test("ruleMatches: null/disabled/patternless rules never match", () => {
    assert.strictEqual(ruleMatches(null, "https://x.example/"), false);
    assert.strictEqual(ruleMatches(R("api", { enabled: false }),
                                   "https://x.example/api"), false);
    assert.strictEqual(ruleMatches({ enabled: true }, "https://x.example/"), false);
    assert.strictEqual(ruleMatches(R(""), "https://x.example/"), false);
  });

  await test("ruleMatches: substring match anywhere, case-sensitive", () => {
    assert.strictEqual(ruleMatches(R("/api/v1/"), "https://h.example/api/v1/users"), true);
    assert.strictEqual(ruleMatches(R("/api/v1/"), "https://h.example/API/V1/users"), false);
    assert.strictEqual(ruleMatches(R("users"), "https://h.example/api/users"), true);
    assert.strictEqual(ruleMatches(R("orders"), "https://h.example/api/users"), false);
  });

  await test("ruleMatches: glob is anchored at both ends", () => {
    assert.strictEqual(ruleMatches(R("api*"), "https://h.example/api"), false);
    assert.strictEqual(ruleMatches(R("*api"), "https://h.example/api"), true);
    assert.strictEqual(ruleMatches(R("*api*"), "https://h.example/xapix"), true);
    assert.strictEqual(ruleMatches(R("https://h.example/*"),
                                   "https://h.example/anything/deep"), true);
    assert.strictEqual(ruleMatches(R("https://h.example/*"),
                                   "http://h.example/anything"), false);
  });

  await test("ruleMatches: glob is case-insensitive, dots are literal", () => {
    assert.strictEqual(ruleMatches(R("*/API/*"), "https://h.example/api/x"), true);
    assert.strictEqual(ruleMatches(R("*.example.com"),
                                   "https://a.example.com"), true);
    assert.strictEqual(ruleMatches(R("*.example.com"),
                                   "https://aXexample.com"), false);
    assert.strictEqual(ruleMatches(R("a.c*"), "abc"), false);
    assert.strictEqual(ruleMatches(R("a.c*"), "a.cdef"), true);
  });

  await test("ruleMatches: multiple stars and empty-star edges", () => {
    assert.strictEqual(ruleMatches(R("**"), "anything at all"), true);
    assert.strictEqual(ruleMatches(R("*"), ""), true);
    assert.strictEqual(ruleMatches(R("a**b"), "ab"), true);
    assert.strictEqual(ruleMatches(R("a**b"), "aXYZb"), true);
    assert.strictEqual(ruleMatches(R("a**b"), "aXYZc"), false);
  });

  await test("ruleMatches: '?' in a glob pattern is a literal, not a quantifier",
    () => {
      // Spec: only "*" is special in a glob; "?" is a literal character.
      // (Was FINDINGS F1: globToRegExp did not escape "?" - fixed v3.2.4.)
      assert.strictEqual(ruleMatches(R("a?c*"), "a?cdef"), true);
      assert.strictEqual(ruleMatches(R("a?c*"), "ac"), false);
    });

  /* ---------- ruleMatches: property test vs oracle ---------- */
  await test("property: ruleMatches agrees with independent oracle (2000 cases)",
    () => {
      const rnd = mulberry32(0xC0FFEE);
      const fragments = ["api", "v1", "users", ".json", "EXAMPLE", "example",
                         "a.b", "x/y", "-", "_", "%20", "A", "z", ".", "/",
                         "?", "a?b", "?x=1"];
      const hosts = ["example.com", "EXAMPLE.com", "api.example.com", "h.test"];
      const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
      const buildPattern = () => {
        const n = 1 + Math.floor(rnd() * 4);
        let p = "";
        for (let i = 0; i < n; i++) {
          p += pick(fragments);
          if (rnd() < 0.45) p += "*";
        }
        if (rnd() < 0.25) p = "*" + p;
        return p;
      };
      const buildUrl = () => {
        const n = 1 + Math.floor(rnd() * 4);
        let path = "";
        for (let i = 0; i < n; i++) path += pick(fragments);
        return "https://" + pick(hosts) + "/" + path;
      };
      let mismatches = 0;
      let first = null;
      for (let i = 0; i < 2000; i++) {
        const rule = { pattern: buildPattern(), enabled: rnd() < 0.85 };
        if (rnd() < 0.03) rule.pattern = "";
        const url = buildUrl();
        const got = ruleMatches(rule, url);
        const want = oracleRuleMatches(rule, url);
        if (got !== want) {
          mismatches++;
          if (!first) first = { rule, url, got, want };
        }
      }
      assert.strictEqual(mismatches, 0,
        "first mismatch: " + JSON.stringify(first));
    });

  /* ---------- mergeHeaders (pure helper) ---------- */
  await test("mergeHeaders replaces case-insensitively and keeps others", () => {
    const out = api.run(`mergeHeaders(
      {"X-A": "1", "Content-Type": "text/plain"},
      {"content-type": "application/json", "X-B": "2", "X-A": null})`);
    const map = {};
    for (const h of out) map[h.name.toLowerCase()] = h.value;
    assert.strictEqual(map["content-type"], "application/json");
    assert.strictEqual(map["x-b"], "2");
    assert.ok(!("x-a" in map), "null value must delete the header");
    assert.strictEqual(out.length, 2);
  });

  /* ---------- command flow through handleCommand ---------- */
  await test("tabs command posts the tab list to the relay", async () => {
    const posted = await api.command({ type: "tabs" });
    assert.ok(posted, "no result posted");
    assert.strictEqual(posted.ok, true);
    const urls = posted.result.tabs.map((t) => t.url);
    assert.ok(urls.includes("https://app.allowed.example/dashboard"));
  });

  await test("tabs_create opens a new tab at the given URL", async () => {
    const before = api.state.tabs.length;
    const posted = await api.command({ type: "tabs_create",
      params: { url: "https://newtab.example/landing" } });
    assert.ok(posted, "no result posted");
    assert.strictEqual(posted.ok, true);
    // chrome.tabs.create received exactly the requested URL, active
    // by default.
    assert.strictEqual(api.state.createdTabs.length, 1);
    assert.strictEqual(api.state.createdTabs[0].url,
                       "https://newtab.example/landing");
    assert.strictEqual(api.state.createdTabs[0].active, true);
    // The created tab really joined the tab strip and the posted
    // result names it.
    assert.strictEqual(api.state.tabs.length, before + 1);
    const created = api.state.tabs[api.state.tabs.length - 1];
    assert.strictEqual(created.url, "https://newtab.example/landing");
    assert.strictEqual(posted.result.id, created.id);
    assert.strictEqual(posted.result.url, "https://newtab.example/landing");
    assert.strictEqual(posted.result.active, true);
    assert.strictEqual(posted.tab.url, "https://newtab.example/landing");
    // ... and the tabs command can see it afterwards.
    const list = await api.command({ type: "tabs" });
    assert.ok(list.result.tabs.some((t) => t.id === created.id));
  });

  await test("tabs_create honours active:false (background tab)", async () => {
    const posted = await api.command({ type: "tabs_create",
      params: { url: "https://newtab.example/bg", active: false } });
    assert.strictEqual(posted.ok, true);
    const call = api.state.createdTabs[api.state.createdTabs.length - 1];
    assert.strictEqual(call.url, "https://newtab.example/bg");
    assert.strictEqual(call.active, false);
    assert.strictEqual(posted.result.active, false);
  });

  await test("tabs_create rejects missing and non-http(s) URLs, " +
             "creating nothing", async () => {
    const before = api.state.createdTabs.length;
    const tabsBefore = api.state.tabs.length;
    for (const params of [{}, { url: "" }, { url: "chrome://extensions" },
                          { url: "javascript:alert(1)" },
                          { url: "ftp://x.example/f" },
                          { url: "example.com/no-scheme" }]) {
      const posted = await api.command({ type: "tabs_create", params });
      assert.strictEqual(posted.ok, false, JSON.stringify(params));
      assert.match(posted.error, /tabs_create requires params\.url/);
    }
    assert.strictEqual(api.state.createdTabs.length, before);
    assert.strictEqual(api.state.tabs.length, tabsBefore);
  });

  await test("sysinfo reports the stubbed Edge/Blink stack", async () => {
    const posted = await api.command({ type: "sysinfo" });
    assert.strictEqual(posted.ok, true);
    assert.strictEqual(posted.result.browser, "Microsoft Edge");
    assert.strictEqual(posted.result.engine, "Blink");
    assert.strictEqual(posted.result.os, "Windows");
    assert.strictEqual(posted.result.version, MANIFEST_VERSION);
    assert.strictEqual(posted.result.capabilities.cdpDebugger, true);
  });

  await test("unknown command type posts an error result", async () => {
    const posted = await api.command({ type: "bogus" });
    assert.strictEqual(posted.ok, false);
    assert.match(posted.error, /unknown command type: bogus/);
  });

  await test("PAUSE switch makes every command fail closed", async () => {
    await api.state.storage.set({ paused: true });
    try {
      const posted = await api.command({ type: "tabs" });
      assert.strictEqual(posted.ok, false);
      assert.match(posted.error, /paused by owner/);
    } finally {
      await api.state.storage.set({ paused: false });
    }
  });

  /* ---------- rules engine through commands + Fetch events ---------- */
  const appTab = { originPattern: "allowed.example" };

  await test("rules add validates pattern and normalizes the rule", async () => {
    const bad = await api.command({ type: "rules",
      params: { action: "add", rule: {} } });
    assert.strictEqual(bad.ok, false);
    assert.match(bad.error, /rule\.pattern is required/);

    const good = await api.command({ type: "rules", params: {
      action: "add",
      rule: { pattern: "*blocked*", action: "block", name: "blocker" } } });
    assert.strictEqual(good.ok, true);
    assert.strictEqual(good.result.added.pattern, "*blocked*");
    assert.strictEqual(good.result.added.action, "block");
    assert.strictEqual(good.result.added.stage, "request");
    assert.strictEqual(good.result.added.enabled, true);
    assert.strictEqual(good.result.total, 1);
  });

  await test("netlog_start arms Fetch with the persistent rule patterns",
    async () => {
      const posted = await api.command({ type: "netlog_start", ...appTab });
      assert.strictEqual(posted.ok, true);
      const enables = api.dbgCallsFor("Fetch.enable");
      assert.ok(enables.length >= 1, "Fetch.enable never called");
      const pats = enables[enables.length - 1].params.patterns;
      assert.ok(pats.some((p) => p.urlPattern === "*blocked*" &&
                                 p.requestStage === "Request"),
                "rule pattern not armed: " + JSON.stringify(pats));
    });

  await test("netlog_start attaches the debugger session", async () => {
    const posted = await api.command({ type: "netlog_start", ...appTab });
    assert.strictEqual(posted.ok, true);
    assert.ok(api.dbgCallsFor("Network.enable").length >= 1);
    // NOTE: the Fetch-paused tests below fire debugger events directly,
    // as the browser would once Fetch is armed. The arming gap itself is
    // pinned by the F2 regression test above.
  });

  await test("Fetch paused: block rule fails the request, others continue",
    async () => {
      api.clearDbgCalls();
      api.fireDebuggerEvent(1, "Fetch.requestPaused", {
        requestId: "req-block",
        request: { url: "https://app.allowed.example/blocked/thing",
                   method: "GET", headers: {} },
        resourceType: "XHR",
      });
      await sleep(80);
      const fails = api.dbgCallsFor("Fetch.failRequest");
      assert.strictEqual(fails.length, 1);
      assert.strictEqual(fails[0].params.requestId, "req-block");
      assert.strictEqual(fails[0].params.errorReason, "BlockedByClient");

      api.clearDbgCalls();
      api.fireDebuggerEvent(1, "Fetch.requestPaused", {
        requestId: "req-pass",
        request: { url: "https://app.allowed.example/innocent",
                   method: "GET", headers: {} },
        resourceType: "XHR",
      });
      await sleep(80);
      const conts = api.dbgCallsFor("Fetch.continueRequest");
      assert.strictEqual(conts.length, 1);
      assert.strictEqual(conts[0].params.requestId, "req-pass");
      assert.strictEqual(api.dbgCallsFor("Fetch.failRequest").length, 0);
    });

  await test("rule hits are recorded and listed per tab", async () => {
    const posted = await api.command({ type: "rules",
      params: { action: "list" }, ...appTab });
    assert.strictEqual(posted.ok, true);
    assert.strictEqual(posted.result.rules.length, 1);
    const hits = posted.result.hits;
    assert.ok(hits.length >= 1, "no hits recorded");
    assert.strictEqual(hits[hits.length - 1].action, "block");
    assert.strictEqual(hits[hits.length - 1].url,
                       "https://app.allowed.example/blocked/thing");
  });

  await test("response-stage modify-response rule fulfills with new status",
    async () => {
      const add = await api.command({ type: "rules", params: {
        action: "add",
        rule: { pattern: "*api*", stage: "response",
                action: "modify-response", status: 201,
                headers: { "X-Inspecto": "yes" } } } });
      assert.strictEqual(add.ok, true);

      api.clearDbgCalls();
      api.fireDebuggerEvent(1, "Fetch.requestPaused", {
        requestId: "req-resp",
        request: { url: "https://app.allowed.example/api/data",
                   method: "GET", headers: {} },
        resourceType: "XHR",
        responseStatusCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "text/plain" }],
      });
      await sleep(80);
      const fulfills = api.dbgCallsFor("Fetch.fulfillRequest");
      assert.strictEqual(fulfills.length, 1);
      assert.strictEqual(fulfills[0].params.requestId, "req-resp");
      assert.strictEqual(fulfills[0].params.responseCode, 201);
      const bodyText = Buffer.from(fulfills[0].params.body, "base64")
        .toString("utf8");
      assert.strictEqual(bodyText, "original-body");
    });

  await test("stage isolation: response rule ignores request-stage pauses " +
             "and request rule ignores response-stage pauses", async () => {
    api.clearDbgCalls();
    // Request-stage pause on an /api URL: the response rule must not fire.
    api.fireDebuggerEvent(1, "Fetch.requestPaused", {
      requestId: "req-stage1",
      request: { url: "https://app.allowed.example/api/data",
                 method: "GET", headers: {} },
      resourceType: "XHR",
    });
    await sleep(80);
    assert.strictEqual(api.dbgCallsFor("Fetch.fulfillRequest").length, 0);
    assert.strictEqual(
      api.dbgCallsFor("Fetch.continueRequest")
        .filter((c) => c.params.requestId === "req-stage1").length, 1);

    api.clearDbgCalls();
    // Response-stage pause on a /blocked URL: the request-stage block
    // rule must not fire; the request continues at the response stage.
    api.fireDebuggerEvent(1, "Fetch.requestPaused", {
      requestId: "req-stage2",
      request: { url: "https://app.allowed.example/blocked/thing",
                 method: "GET", headers: {} },
      resourceType: "XHR",
      responseStatusCode: 200,
      responseHeaders: [],
    });
    await sleep(80);
    assert.strictEqual(api.dbgCallsFor("Fetch.failRequest").length, 0);
    assert.strictEqual(
      api.dbgCallsFor("Fetch.continueResponse")
        .filter((c) => c.params.requestId === "req-stage2").length, 1);
  });

  await test("disabled rules stop matching; remove and clear work", async () => {
    const list = await api.command({ type: "rules",
      params: { action: "list" } });
    const blockRule = list.result.rules.find((r) => r.action === "block");
    const off = await api.command({ type: "rules", params: {
      action: "set_enabled", id: blockRule.id, enabled: false } });
    assert.strictEqual(off.ok, true);
    assert.strictEqual(
      ruleMatches({ pattern: "*blocked*", enabled: false },
                  "https://app.allowed.example/blocked/x"), false);

    api.clearDbgCalls();
    api.fireDebuggerEvent(1, "Fetch.requestPaused", {
      requestId: "req-disabled",
      request: { url: "https://app.allowed.example/blocked/thing",
                 method: "GET", headers: {} },
      resourceType: "XHR",
    });
    await sleep(80);
    assert.strictEqual(api.dbgCallsFor("Fetch.failRequest").length, 0);

    const rm = await api.command({ type: "rules", params: {
      action: "remove", id: blockRule.id } });
    assert.strictEqual(rm.result.removed, 1);
    const clear = await api.command({ type: "rules",
      params: { action: "clear" } });
    assert.strictEqual(clear.result.cleared, 1); // the response rule remained
    const empty = await api.command({ type: "rules",
      params: { action: "list" } });
    assert.strictEqual(empty.result.rules.length, 0);
  });

  await test("replay returns the in-page fetch result", async () => {
    const api2 = load(BG, { scriptResult: {
      status: 200, statusText: "OK", headers: {}, bodyPreview: "hi",
      bodyBytes: 2, ms: 5, finalUrl: "https://app.allowed.example/api" } });
    const posted = await api2.command({ type: "replay",
      params: { url: "https://app.allowed.example/api", method: "POST",
                body: "x=1" }, ...appTab });
    assert.strictEqual(posted.ok, true);
    assert.strictEqual(posted.result.status, 200);
    assert.strictEqual(posted.result.bodyPreview, "hi");
  });

  await test("egress reports the stubbed public IP and direct proxy mode",
    async () => {
      const posted = await api.command({ type: "egress" });
      assert.strictEqual(posted.ok, true);
      assert.strictEqual(posted.result.ip, "203.0.113.7");
      assert.strictEqual(posted.result.country, "Testland");
      assert.strictEqual(posted.result.proxy.mode, "direct");
    });

  /* ---------- v3.2.6: proxy fail-safe ----------
   * Written after the 2026-12-09 incident (dead gateway + persisted
   * PAC = every page ERR_PROXY_CONNECTION_FAILED). Each test below
   * pins one clause of the safety contract; removing the clause from
   * background.js must turn the suite red (see mutation_check.py
   * M-E8..M-E11). Fresh loads isolate the in-memory proxy state. */

  // Evaluate a generated PAC exactly as the browser would: PAC helper
  // functions stubbed, Date frozen at nowMs.
  function evalPac(pacData, url, host, nowMs) {
    const ip2n = (s) => String(s).split(".")
      .reduce((a, p) => a * 256 + Number(p), 0);
    const sandbox = {
      isPlainHostName: (h) => !String(h).includes("."),
      isInNet: (h, net, mask) => {
        if (!/^\d+\.\d+\.\d+\.\d+$/.test(String(h))) return false;
        const m = ip2n(mask);
        return (ip2n(h) & m) === (ip2n(net) & m);
      },
    };
    // Frozen clock for the PAC: new Date().getTime() === nowMs.
    sandbox.Date = class extends Date {
      constructor() { super(nowMs); }
      static now() { return nowMs; }
      getTime() { return nowMs; }
    };
    const vm = require("vm");
    const ctx = vm.createContext(sandbox);
    vm.runInContext(pacData, ctx);
    return vm.runInContext(
      `FindProxyForURL(${JSON.stringify(url)}, ${JSON.stringify(host)})`, ctx);
  }

  await test("v3.2.6 startup: leftover proxy settings are cleared, " +
             "nothing is re-applied", async () => {
    const leftover = { mode: "pac_script",
      pacScript: { data: "function FindProxyForURL(){return 'PROXY x';}" } };
    const a = load(BG, { proxyValue: leftover });
    await sleep(60); // startup reset is fire-and-forget async
    assert.ok(a.state.proxyClearCalls >= 1,
              "startup never cleared the leftover proxy settings");
    assert.strictEqual(a.state.proxySetCalls.length, 0,
                       "startup re-applied a proxy config");
    assert.strictEqual(a.state.proxyValue, null);
    assert.strictEqual(a.run("proxyState.active"), false);
    const st = await a.command({ type: "proxy",
      params: { action: "status" } });
    assert.strictEqual(st.result.mode, "direct");
    assert.strictEqual(st.result.proxyActive, false);
  });

  await test("v3.2.6 PAC fails open: DIRECT once the health deadline " +
             "is stale, PROXY only while it is fresh", () => {
    const now = Date.now();
    const stale = api.run("buildPacData(0)");
    assert.strictEqual(
      evalPac(stale, "https://example.com/", "example.com", now), "DIRECT");
    const fresh = api.run("buildPacData(" + (now + 60000) + ")");
    assert.strictEqual(
      evalPac(fresh, "https://example.com/", "example.com", now),
      "PROXY 127.0.0.1:18080");
    // Past the deadline the SAME pac text turns direct on its own.
    assert.strictEqual(
      evalPac(fresh, "https://example.com/", "example.com", now + 61000),
      "DIRECT");
    // Private / plain hosts are direct regardless of the deadline.
    assert.strictEqual(
      evalPac(fresh, "http://192.168.1.5/", "192.168.1.5", now), "DIRECT");
    assert.strictEqual(
      evalPac(fresh, "http://intranet/", "intranet", now), "DIRECT");
    // The relay host gets no exemption: it too goes direct when stale.
    assert.strictEqual(
      evalPac(stale, "http://127.0.0.1:8791",
              "relay.example.com", now), "DIRECT");
  });

  await test("v3.2.6 proxy on refuses a dead gateway and sets nothing",
    async () => {
      const a = load(BG, { gatewayDown: true });
      await sleep(30);
      const posted = await a.command({ type: "proxy",
        params: { action: "on" } });
      assert.strictEqual(posted.ok, false);
      assert.match(posted.error, /health probe failed/);
      assert.strictEqual(a.state.proxySetCalls.length, 0,
                         "PAC was applied toward a dead gateway");
      assert.strictEqual(a.state.proxyValue, null);
      assert.strictEqual(a.run("proxyState.active"), false);
    });

  await test("v3.2.6 explicit lane activation works when the gateway " +
             "is healthy", async () => {
    const a = load(BG);
    await sleep(30);
    const posted = await a.command({ type: "proxy",
      params: { action: "lane", lane: "gateway" } });
    assert.strictEqual(posted.ok, true);
    assert.strictEqual(posted.result.mode, "pac_script");
    assert.strictEqual(posted.result.lane, "gateway");
    assert.strictEqual(posted.result.proxyActive, true);
    assert.strictEqual(posted.result.gatewayHealthy, true);
    assert.ok(a.state.proxySetCalls.length >= 1, "PAC never applied");
    const pac = a.state.proxyValue.pacScript.data;
    assert.strictEqual(
      evalPac(pac, "https://example.com/", "example.com", Date.now()),
      "PROXY 127.0.0.1:18080");
    // ... and proxy off clears it again through the same command.
    const off = await a.command({ type: "proxy",
      params: { action: "off" } });
    assert.strictEqual(off.ok, true);
    assert.strictEqual(a.state.proxyValue, null);
    assert.strictEqual(a.run("proxyState.active"), false);
  });

  await test("v3.2.6 watchdog: healthy probes refresh the PAC health " +
             "deadline", async () => {
    const a = load(BG);
    await sleep(30);
    const on = await a.command({ type: "proxy",
      params: { action: "on" } });
    assert.strictEqual(on.ok, true);
    const deadlineOf = (pac) =>
      Number(pac.match(/getTime\(\) > (\d+)/)[1]);
    const first = deadlineOf(a.state.proxyValue.pacScript.data);
    const setsBefore = a.state.proxySetCalls.length;
    await sleep(15);
    await a.runAsync("proxyWatchdogTick()");
    assert.ok(a.state.proxySetCalls.length > setsBefore,
              "watchdog did not re-apply the PAC after a healthy probe");
    const second = deadlineOf(a.state.proxyValue.pacScript.data);
    assert.ok(second > first,
              "health deadline did not move forward: " + first + " -> " + second);
    assert.strictEqual(a.run("proxyState.active"), true);
  });

  await test("v3.2.6 watchdog: 2 consecutive failed probes trip the " +
             "failsafe and clear the proxy", async () => {
    const a = load(BG);
    await sleep(30);
    const on = await a.command({ type: "proxy",
      params: { action: "on" } });
    assert.strictEqual(on.ok, true);
    assert.ok(a.state.proxyValue, "PAC not applied on activation");
    a.state.gatewayDown = true;
    await a.runAsync("proxyWatchdogTick()");
    // One failure is tolerated: the PAC deadline is the first line of
    // defence, the settings clear is the second.
    assert.ok(a.state.proxyValue, "proxy cleared after a single failure");
    assert.strictEqual(a.run("proxyState.probeFails"), 1);
    await a.runAsync("proxyWatchdogTick()");
    assert.strictEqual(a.state.proxyValue, null,
                       "proxy settings not cleared after 2 failed probes");
    assert.strictEqual(a.run("proxyState.active"), false);
    const stored = await a.state.storage.get(
      ["lastProxyFailsafe", "inspectoProxy"]);
    assert.ok(stored.lastProxyFailsafe, "failsafe event not recorded");
    assert.match(stored.lastProxyFailsafe.reason, /health probe failed/);
    assert.ok(stored.lastProxyFailsafe.at, "failsafe event has no timestamp");
    assert.strictEqual(stored.inspectoProxy.active, false);
    // sysinfo surfaces the same event to agents.
    const info = await a.command({ type: "sysinfo" });
    assert.strictEqual(info.result.proxy.lastProxyFailsafe.reason,
                       stored.lastProxyFailsafe.reason);
    // The watchdog stays quiet once off (no repeated trips).
    await a.runAsync("proxyWatchdogTick()");
    assert.strictEqual(a.state.proxyValue, null);
  });

  await test("v3.2.6 proxyOffInternal clears settings and deactivates",
    async () => {
      const a = load(BG);
      await sleep(30);
      const on = await a.command({ type: "proxy",
        params: { action: "on" } });
      assert.strictEqual(on.ok, true);
      await a.runAsync('proxyOffInternal("test kill")');
      assert.strictEqual(a.state.proxyValue, null);
      assert.strictEqual(a.run("proxyState.active"), false);
      const stored = await a.state.storage.get(["inspectoProxy"]);
      assert.strictEqual(stored.inspectoProxy.active, false);
    });


  /* ---------- v3.2.12: sidebar, proxy ON, eye injection, gate ---------- */
  const fs = require("fs");
  const ROOT = path.join(__dirname, "..", "..");

  await test("v3.2.12 manifest ships the sidebar (chrome + firefox)", () => {
    const m = JSON.parse(fs.readFileSync(
      path.join(ROOT, "extension", "manifest.json"), "utf8"));
    assert.ok(m.permissions.includes("sidePanel"), "sidePanel permission");
    assert.ok(m.permissions.includes("contextMenus"), "contextMenus permission");
    assert.strictEqual(m.side_panel.default_path, "sidebar.html");
    const mf = JSON.parse(fs.readFileSync(
      path.join(ROOT, "extension", "manifest.firefox.json"), "utf8"));
    assert.strictEqual(mf.sidebar_action.default_panel, "sidebar.html");
    assert.strictEqual(m.version, mf.version);
    for (const f of ["sidebar.html", "sidebar.js", "eye.js"]) {
      assert.ok(fs.existsSync(path.join(ROOT, "extension", f)), f + " exists");
    }
    const sb = fs.readFileSync(path.join(ROOT, "extension", "sidebar.js"), "utf8");
    assert.ok(!sb.includes("armedLabel"), "no store armed-tab concept");
    assert.ok(sb.includes("relayUrl"), "sidebar shows the relay instead");
  });

  await test("v3.2.12 dashboard gate always shows, token auto-filled", () => {
    const d = fs.readFileSync(path.join(ROOT, "relay", "dashboard.html"), "utf8");
    assert.ok(d.includes('showGate(tokenFromPopup ? "popup"'),
              "gate shows on load even with a fragment token");
    assert.ok(d.includes('id="btnChangeToken"'), "Change token button");
    assert.ok(d.includes('showGate("current")'), "gate reopens prefilled");
    assert.ok(d.includes("Auto-filled from the popup"), "gate explains the prefill");
    assert.ok(d.includes("if (!pollTimers)"), "intervals cannot stack");
    assert.ok(d.includes('id="addTokBtn"') && d.includes('id="newTokName"') &&
              d.includes('id="newTokValue"') && d.includes('id="tokList"'),
              "dashboard add-token section");
    assert.ok(d.includes('"/bridge/tokens"'), "dashboard calls tokens API");
    assert.ok(d.includes("Queued: ") && d.includes("Failed: "),
              "proxy buttons report queued/failed");
  });

  await test("v3.2.12 popup proxy ON goes through the worker probe",
    async () => {
      const a = load(BG);
      await sleep(30);
      assert.strictEqual(a.state.listeners.message.length, 1);
      const call = (msg) => new Promise((resolve) => {
        const keep = a.state.listeners.message[0](msg, {}, resolve);
        assert.strictEqual(keep, true, "async response channel kept open");
      });
      const okResp = await call({ type: "inspecto-proxy-on" });
      assert.strictEqual(okResp.ok, true);
      assert.strictEqual(a.run("proxyState.active"), true);
      assert.ok(a.state.proxyValue, "PAC applied after healthy probe");
    });

  await test("v3.2.12 proxy ON with gateway down stays OFF (fail-safe)",
    async () => {
      const a = load(BG, { gatewayDown: true });
      await sleep(30);
      const resp = await new Promise((resolve) => {
        a.state.listeners.message[0](
          { type: "inspecto-proxy-on" }, {}, resolve);
      });
      assert.strictEqual(resp.ok, false);
      assert.match(resp.error, /gateway/);
      assert.strictEqual(a.run("proxyState.active"), false);
      assert.strictEqual(a.state.proxyValue, null,
                         "no PAC may point at a dead gateway");
    });

  await test("v3.2.12 floating eye injected into already-open tabs",
    async () => {
      const a = load(BG);
      await sleep(50);
      const eyeInj = a.state.scriptInjections.filter(
        (i) => i.files && i.files.includes("floating.js"));
      const tabIds = eyeInj.map((i) => i.target.tabId).sort();
      assert.deepStrictEqual(tabIds, [1, 2],
        "http/https tabs injected, chrome:// tab skipped");
      // Toggle-off is respected: no injection while floatingEye=false.
      await a.state.storage.set({ floatingEye: false });
      const before = a.state.scriptInjections.length;
      const r = await a.runAsync("injectFloatingEyeIntoOpenTabs()");
      assert.strictEqual(r.injected, 0);
      assert.strictEqual(a.state.scriptInjections.length, before);
      // Toggle-on message re-injects immediately.
      await a.state.storage.set({ floatingEye: true });
      const resp = await new Promise((resolve) => {
        a.state.listeners.message[0](
          { type: "inspecto-inject-eye" }, {}, resolve);
      });
      assert.strictEqual(resp.ok, true);
      assert.strictEqual(resp.injected, 2);
    });

  await test("v3.2.12 context menu opens the sidebar", async () => {
    const a = load(BG);
    await sleep(30);
    for (const fn of a.state.listeners.installed) fn();
    assert.ok(a.state.contextMenusCreated.some(
      (m) => m.id === "inspecto-open-sidebar" &&
             m.title === "Open Inspecto sidebar"), "menu created on install");
    assert.strictEqual(a.state.listeners.contextClicked.length, 1);
    await a.state.listeners.contextClicked[0](
      { menuItemId: "inspecto-open-sidebar" }, { windowId: 7 });
    assert.strictEqual(JSON.stringify(a.state.sidePanelOpened),
      JSON.stringify([{ windowId: 7 }]));
  });

  await test("v3.2.12 lean popup: one proxy toggle, twin boxes", () => {
    const h = fs.readFileSync(path.join(ROOT, "extension", "popup.html"), "utf8");
    const j = fs.readFileSync(path.join(ROOT, "extension", "popup.js"), "utf8");
    assert.ok(h.includes('id="proxyToggle"'), "single proxy toggle");
    assert.ok(!h.includes('id="proxyOn"') && !h.includes('id="proxyOff"'),
              "no two proxy buttons");
    assert.ok(!j.includes('$("proxyOn")') && !j.includes('$("proxyOff")'),
              "popup.js drives the toggle only");
    assert.ok(j.includes('$("proxyToggle").addEventListener("change"'),
              "toggle change handler");
    assert.ok(j.includes("Gateway not answering at 127.0.0.1:18080"),
              "short gateway error line");
    assert.ok(h.includes('class="twin"') && h.includes('id="floatingEye"') &&
              h.includes('id="openSidebar"'), "twin Floating eye / Sidebar boxes");
    assert.ok(!h.includes("relayhint") && !h.includes("Status, pause and console on any page"),
              "lean: no hint paragraphs");
  });

  await test("v3.2.12 relay URL normalization strips /dashboard", async () => {
    const a = load(BG);
    const n = (u) => a.run("normalizeRelayUrl(" + JSON.stringify(u) + ")");
    assert.strictEqual(n("https://beacon.example.me/bridge/dashboard"),
      "https://beacon.example.me/bridge");
    assert.strictEqual(n("https://beacon.example.me/bridge/dashboard/dashboard/"),
      "https://beacon.example.me/bridge");
    assert.strictEqual(n("http://127.0.0.1:8791/"), "http://127.0.0.1:8791");
    assert.strictEqual(n("https://x.me/bridge"), "https://x.me/bridge");
    const j = fs.readFileSync(path.join(ROOT, "extension", "popup.js"), "utf8");
    assert.ok(j.includes("normalizeRelayUrl($(") &&
              j.includes("const base = normalizeRelayUrl(cfg.relayUrl)"),
              "popup save + dashLink normalize");
    const f = fs.readFileSync(path.join(ROOT, "extension", "floating.js"), "utf8");
    assert.ok(f.includes("dashboard)+"), "floating console normalizes");
  });

  await test("v3.2.12 floating eye dedupe + bubble + count badge", () => {
    const f = fs.readFileSync(path.join(ROOT, "extension", "floating.js"), "utf8");
    assert.ok(f.includes('document.getElementById("inspecto-floating-eye")'),
              "DOM guard dedupes across isolated worlds");
    assert.ok(f.includes('class="bubble"') && f.includes("bubbleSeenTs") &&
              f.includes('classList.add("show")'), "live bubble wired");
    assert.ok(f.includes('class="countbadge"') &&
              f.includes("els.badge.textContent = stats.count"),
              "count badge under eye");
    assert.ok(f.includes("pointer-events:none") , "bubble/badge never block clicks");
  });

  console.log("");
  console.log("EXT SUMMARY: passed=" + results.pass +
              " failed=" + results.fail +
              " xfail=" + results.xfail +
              " xpass=" + results.xpass);
  if (results.failures.length) {
    console.log("failures:");
    for (const f of results.failures) console.log("  - " + f);
  }
  // The worker's poll loop keeps timers alive forever; exit explicitly.
  process.exit(results.fail > 0 || results.xpass > 0 ? 1 : 0);
}

main().catch((e) => {
  console.error("harness error: " + (e && e.stack || e));
  process.exit(2);
});
