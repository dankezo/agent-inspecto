"use strict";
/* Test harness: loads extension/background.js into a Node vm context with
 * stubbed chrome.* APIs - just enough surface for the service worker to
 * load and for its command handlers to run against fakes.
 *
 * The stubs are behavioral fakes, not mocks of the code under test:
 * storage is a real async key/value store, tabs/debugger/cookies keep
 * observable call logs, and fetch is a tiny router that captures the
 * payloads the worker posts to the relay (/result) so tests can assert
 * on exactly what a real relay would have received.
 */
const fs = require("fs");
const vm = require("vm");

const MANIFEST_VERSION = "3.10.0";
const TEST_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0";

function makeStorage() {
  const map = new Map();
  return {
    _map: map,
    async get(keys) {
      if (keys === null || keys === undefined) {
        return Object.fromEntries(map);
      }
      if (typeof keys === "string") {
        return map.has(keys) ? { [keys]: map.get(keys) } : {};
      }
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) if (map.has(k)) out[k] = map.get(k);
        return out;
      }
      // object of defaults
      const out = {};
      for (const [k, dflt] of Object.entries(keys)) {
        out[k] = map.has(k) ? map.get(k) : dflt;
      }
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) map.set(k, v);
    },
    async remove(keys) {
      for (const k of [].concat(keys)) map.delete(k);
    },
    async clear() {
      map.clear();
    },
  };
}

function makeChrome(state) {
  const listeners = state.listeners;
  return {
    runtime: {
      id: "inspecto-test-extension-id",
      getURL: (p) => "chrome-extension://inspecto-test-extension-id/" + p,
      getManifest: () => ({ version: MANIFEST_VERSION, name: "Agent Inspecto" }),
      onInstalled: { addListener: (fn) => listeners.installed.push(fn) },
      onMessage: { addListener: (fn) => listeners.message.push(fn) },
      onStartup: { addListener: (fn) => listeners.startup.push(fn) },
      reload: () => { state.reloadCalls++; },
    },
    storage: { local: state.storage,
               onChanged: { addListener: (fn) => listeners.storageChanged.push(fn) } },
    idle: { queryState: async () => state.idleState || "active" },
    windows: { update: async (id, props) => { state.windowUpdates.push({ id, props }); } },
    alarms: {
      create: (name, info) => state.alarmsCreated.push({ name, info }),
      onAlarm: { addListener: (fn) => listeners.alarm.push(fn) },
    },
    tabs: {
      query: async () => state.tabs.slice(),
      get: async (id) => {
        const tab = state.tabs.find((t) => t.id === id);
        if (!tab) throw new Error("No tab with id: " + id);
        return tab;
      },
      create: async (props) => {
        // Behavioral fake: the created tab really joins the tab strip
        // (query/get see it) and the exact create properties are logged
        // in state.createdTabs for assertions.
        state.createdTabs.push({ ...props });
        const tab = {
          id: state.nextTabId++,
          url: props.url || "",
          title: "",
          active: Boolean(props.active),
          windowId: props.windowId !== undefined ? props.windowId : 1,
          lastAccessed: Date.now(),
        };
        state.tabs.push(tab);
        return tab;
      },
      remove: async (id) => {
        const i = state.tabs.findIndex((t) => t.id === id);
        if (i < 0) throw new Error("No tab with id: " + id);
        state.removedTabs.push(id);
        state.tabs.splice(i, 1);
      },
      update: async (id, props) => {
        const tab = state.tabs.find((t) => t.id === id);
        if (!tab) throw new Error("No tab with id: " + id);
        Object.assign(tab, props);
        if (props.active) {
          for (const t of state.tabs) {
            if (t.windowId === tab.windowId && t.id !== id) t.active = false;
          }
        }
        state.updatedTabs.push({ id, props });
        return tab;
      },
      reload: async (id) => {
        // Behavioral fake: reloading a discarded tab really wakes it
        // (discarded clears, load completes) and the call is logged.
        const tab = state.tabs.find((t) => t.id === id);
        if (!tab) throw new Error("No tab with id: " + id);
        state.reloadedTabs.push(id);
        tab.discarded = false;
        tab.status = "complete";
      },
      captureVisibleTab: async () => {
        throw new Error("captureVisibleTab not available in harness");
      },
    },
    debugger: {
      attach: async (target) => {
        state.dbgAttachCalls.push(target && target.tabId);
        if (state.dbgAttachError) throw new Error(state.dbgAttachError);
      },
      detach: async (target) => {
        state.dbgDetachCalls.push(target && target.tabId);
      },
      sendCommand: async (target, method, params) => {
        state.dbgCalls.push({ tabId: target && target.tabId, method, params });
        if (state.dbgResponder) return state.dbgResponder(method, params);
        if (method === "Runtime.evaluate" && state.evalResponder) {
          return { result: { value: state.evalResponder(params.expression) } };
        }
        if (method === "Page.captureScreenshot") {
          return { data: Buffer.from("fakepng").toString("base64") };
        }
        if (method === "Page.getLayoutMetrics") {
          return { cssContentSize: { width: 1280, height: 2000 } };
        }
        if (method === "Fetch.getResponseBody") {
          return {
            body: Buffer.from("original-body", "utf8").toString("base64"),
            base64Encoded: true,
          };
        }
        return {};
      },
      onEvent: { addListener: (fn) => listeners.dbgEvent.push(fn) },
      onDetach: { addListener: (fn) => listeners.dbgDetach.push(fn) },
    },
    scripting: {
      executeScript: async (injection) => [
        { result: state.scriptResult !== undefined ? state.scriptResult : {} },
      ],
    },
    cookies: {
      getAll: async (q) => state.cookies.filter((c) =>
        !q || !q.domain || c.domain === q.domain ||
        c.domain.endsWith("." + q.domain)),
      set: async (details) => ({ ...details }),
      remove: async (details) => ({ url: details.url, name: details.name }),
    },
    proxy: {
      settings: {
        // Behavioral fake: set/clear really move the effective config
        // (get reflects the last set value, or "direct" when nothing
        // is set - this fake machine has no system proxy), and every
        // call is logged so the v3.2.6 fail-safe tests can assert on
        // exactly what the browser would be told to do.
        get: async () => ({
          value: state.proxyValue
            ? JSON.parse(JSON.stringify(state.proxyValue))
            : { mode: "direct" },
          levelOfControl: "controllable_by_this_extension",
        }),
        set: async ({ value }) => {
          state.proxySetCalls.push(JSON.parse(JSON.stringify(value)));
          state.proxyValue = value;
        },
        clear: async () => {
          state.proxyClearCalls++;
          state.proxyValue = null;
        },
      },
    },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: {
          get: async () => ({ value: "default" }),
          set: async () => {},
          clear: async () => {},
        },
      },
    },
    webNavigation: {
      onCompleted: { addListener: (fn) => listeners.navCompleted.push(fn) },
    },
  };
}

function makeFetch(state) {
  return async function fakeFetch(url, options = {}) {
    const u = String(url);
    state.fetchCalls.push({ url: u, options });
    if (u.endsWith("/result")) {
      state.postedResults.push(JSON.parse(options.body));
      return { ok: true, status: 200, json: async () => ({}) };
    }
    if (u.endsWith("/ack")) {
      state.acks.push(JSON.parse(options.body));
      return { ok: true, status: 200,
               json: async () => ({ acked: true, cancelled: Boolean(state.ackCancelled) }) };
    }
    if (u.endsWith("/heartbeat")) {
      state.heartbeats.push(JSON.parse(options.body));
      return { ok: true, status: 200, json: async () => ({ stored: true }) };
    }
    if (u.endsWith("/notify")) {
      state.notifyPosts.push(JSON.parse(options.body));
      return { ok: true, status: 200,
               json: async () => ({ id: "n1", state: "pending",
                                    approveUrl: "https://relay.test/bridge/approve/tok?action=approve" }) };
    }
    if (u.includes("/notify/")) {
      return { ok: true, status: 200,
               json: async () => ({ id: "n1",
                                    state: state.notifyState || "pending" }) };
    }
    if (u.endsWith("/events")) {
      state.eventPosts.push(JSON.parse(options.body));
      return { ok: true, status: 200, json: async () => ({ stored: true }) };
    }
    if (u.endsWith("/egress-fetch")) {
      state.egressPosts.push(JSON.parse(options.body));
      if (state.egressDown) {
        return { ok: false, status: 502, json: async () => ({}) };
      }
      return { ok: true, status: 200,
               json: async () => ({ status: 200,
                                    headers: { "x-egress": "relay" },
                                    bodyBase64: Buffer.from("via-egress").toString("base64") }) };
    }
    if (state.fetchResponder) {
      const r = state.fetchResponder(u, options);
      if (r) return r;
    }
    // Relay command intake + result long-poll, as the extension's
    // proxy orchestration uses them to reach Wand. The fake Wand
    // (state.companionProxyMode: ok|fail|hang) really flips
    // gatewayDown, so gateway probes after a companion_proxy on/off
    // observe the process state the command claimed to create.
    if (u.endsWith("/cmd")) {
      const body = JSON.parse(options.body);
      state.relayCmds.push(body);
      const id = "relay-cmd-" + state.relayCmds.length;
      state.relayCmdById[id] = body;
      return { ok: true, status: 200, json: async () => ({ id }) };
    }
    if (u.endsWith("/cancel")) {
      state.relayCancels.push(JSON.parse(options.body));
      return { ok: true, status: 200,
               json: async () => ({ cancelled: true }) };
    }
    if (u.includes("/result/")) {
      const id = decodeURIComponent(
        u.split("/result/")[1].split("?")[0]);
      const cmd = state.relayCmdById[id];
      if (!cmd) {
        return { ok: false, status: 404,
                 json: async () => ({ error: "unknown command id" }) };
      }
      if (state.companionProxyMode === "hang") {
        return { ok: true, status: 200,
                 json: async () => ({ status: "pending", ok: null }) };
      }
      if (state.companionProxyMode === "fail") {
        return { ok: true, status: 200, json: async () => ({
          status: "done", ok: false,
          error: "gateway failed to start: sing-box.exe not found" }) };
      }
      const action = cmd.params && cmd.params.action;
      // "ok-but-down": Wand claims success but the gateway process
      // is not actually answering - the extension's own probe must
      // catch the lie and refuse the PAC.
      if (state.companionProxyMode !== "ok-but-down") {
        if (action === "on") state.gatewayDown = false;
        if (action === "off") state.gatewayDown = true;
      }
      return { ok: true, status: 200, json: async () => ({
        status: "done", ok: true,
        result: {
          action,
          running: action === "on",
          gatewayHealthy: action === "on",
          gateway: "127.0.0.1:18080",
          lane: (cmd.params && cmd.params.lane) || "exit-vm",
          exitIp: state.exitIp,
          started: action === "on",
          stopped: action === "off",
        } }) };
    }
    if (u.endsWith("/poll")) {
      return { ok: true, status: 200, json: async () => ({}) };
    }
    if (u.includes("api.ipify.org")) {
      // Proxy-aware egress: with a PAC applied the internet sees the
      // gateway exit IP, direct it sees the normal IP - exactly the
      // before/after the orchestration verifies.
      if (state.ipifyDown || (state.ipifyDownWhenProxy && state.proxyValue)) {
        return { ok: false, status: 503, json: async () => ({}) };
      }
      const ip = state.proxyValue ? state.exitIp : state.directIp;
      return { ok: true, status: 200, json: async () => ({ ip }) };
    }
    if (u.includes("ipapi.co")) {
      return {
        ok: true, status: 200,
        json: async () => ({
          ip: "203.0.113.7", country_name: "Testland",
          city: "Test City", org: "Test Org",
        }),
      };
    }
    if (u.includes("127.0.0.1:19090")) {
      // The gateway package (sing-box + Clash API) can be told to be
      // down: the v3.2.6 watchdog tests flip state.gatewayDown to make
      // every gateway probe fail.
      if (state.gatewayDown) {
        return { ok: false, status: 503, json: async () => ({}) };
      }
      return { ok: true, status: 200, json: async () => ({ now: "exit-vm" }) };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };
}

/* Load background.js from bgPath into a fresh vm context.
 * Returns handles to drive it: runInContext expressions, the captured
 * debugger-event listener, the posted /result payloads, call logs.
 */
function load(bgPath, opts = {}) {
  const state = {
    storage: makeStorage(),
    tabs: opts.tabs || [
      { id: 1, url: "https://app.allowed.example/dashboard", title: "App",
        active: true, windowId: 1, lastAccessed: 3000 },
      { id: 2, url: "https://other.example/page", title: "Other",
        active: false, windowId: 1, lastAccessed: 2000 },
      { id: 3, url: "chrome://extensions", title: "Extensions",
        active: false, windowId: 1, lastAccessed: 1000 },
    ],
    cookies: [],
    createdTabs: [],
    removedTabs: [],
    updatedTabs: [],
    reloadedTabs: [],
    dbgAttachCalls: [],
    dbgDetachCalls: [],
    dbgAttachError: opts.dbgAttachError || null,
    windowUpdates: [],
    acks: [],
    heartbeats: [],
    notifyPosts: [], eventPosts: [], egressPosts: [],
    notifyState: opts.notifyState || null,
    egressDown: Boolean(opts.egressDown),
    ackCancelled: Boolean(opts.ackCancelled),
    idleState: opts.idleState || "active",
    reloadCalls: 0,
    nextTabId: 100,
    proxyValue: opts.proxyValue || null,
    proxySetCalls: [],
    proxyClearCalls: 0,
    gatewayDown: Boolean(opts.gatewayDown),
    companionProxyMode: opts.companionProxyMode || "ok",
    relayCmds: [], relayCmdById: {}, relayCancels: [],
    directIp: opts.directIp || "203.0.113.7",
    exitIp: opts.exitIp || "198.51.100.23",
    ipifyDown: Boolean(opts.ipifyDown),
    ipifyDownWhenProxy: Boolean(opts.ipifyDownWhenProxy),
    scriptResult: opts.scriptResult,
    dbgResponder: opts.dbgResponder || null,
    evalResponder: opts.evalResponder || null,
    fetchResponder: opts.fetchResponder || null,
    dbgCalls: [],
    fetchCalls: [],
    postedResults: [],
    alarmsCreated: [],
    listeners: {
      installed: [], startup: [], alarm: [], storageChanged: [],
      message: [],
      dbgEvent: [], dbgDetach: [], navCompleted: [],
    },
  };
  state.storage._map.set("token", "test-token");
  state.storage._map.set("relayUrl", "http://relay.test");
  const sandbox = {
    chrome: makeChrome(state),
    fetch: makeFetch(state),
    navigator: { userAgent: TEST_UA, platform: "Win32", language: "en-US" },
    console,
    setTimeout, clearTimeout, setInterval, clearInterval,
    URL, URLSearchParams, AbortSignal, TextEncoder, TextDecoder,
    crypto: require("crypto").webcrypto,
    btoa: (s) => Buffer.from(s, "binary").toString("base64"),
    atob: (s) => Buffer.from(s, "base64").toString("binary"),
  };
  sandbox.self = sandbox;
  const ctx = vm.createContext(sandbox);
  const code = fs.readFileSync(bgPath, "utf8");
  vm.runInContext(code, ctx, { filename: "background.js" });

  const api = {
    state,
    ctx,
    // Evaluate an expression inside the worker's context (top-level
    // function declarations and consts are reachable from later scripts).
    run: (expr) => vm.runInContext(expr, ctx),
    runAsync: (expr) => vm.runInContext(expr, ctx),
    // Fire a chrome.debugger event exactly as the browser would.
    fireDebuggerEvent(tabId, method, params) {
      for (const fn of state.listeners.dbgEvent) {
        fn({ tabId }, method, params);
      }
    },
    // Run one relay command through handleCommand and return the payload
    // the worker posted back to the relay.
    async command(cmd) {
      const before = state.postedResults.length;
      const full = { id: "test-" + Math.random().toString(36).slice(2, 10),
                     timeout: 30, ...cmd };
      await vm.runInContext(
        `(async () => { await handleCommand({}, ${JSON.stringify(full)}); })()`,
        ctx);
      const posted = state.postedResults.slice(before);
      return posted[posted.length - 1] || null;
    },
    // Fire a chrome.runtime message exactly as an extension page (or,
    // with a web-page sender, a content script) would, and resolve
    // with the worker's sendResponse payload.
    sendMessage(msg, sender) {
      return new Promise((resolve) => {
        let settled = false;
        const respond = (r) => {
          if (!settled) { settled = true; resolve(r); }
        };
        for (const fn of state.listeners.message) {
          fn(msg, sender || {
            id: "inspecto-test-extension-id",
            url: "chrome-extension://inspecto-test-extension-id/vault.html",
          }, respond);
        }
        setTimeout(() => respond(undefined), 2000);
      });
    },
    dbgCallsFor(method) {
      return state.dbgCalls.filter((c) => c.method === method);
    },
    clearDbgCalls() {
      state.dbgCalls.length = 0;
    },
  };
  return api;
}

module.exports = { load, MANIFEST_VERSION };
