// Agent Inspecto - background service worker.
//
// Long-polls a token-protected relay for typed commands and executes
// them against the owner's open tabs:
//
//   eval          run JS in the page via chrome.debugger Runtime.evaluate
//                 (scripting MAIN-world fallback), as in v1
//   netlog_start  start Network + Runtime capture on a tab; the debugger
//                 session stays attached and events fill ring buffers
//   netlog_stop   stop capture, report counts, detach when idle
//   netlog        read captured HTTP entries and WebSocket frames
//   consolelog    read captured console calls and exceptions
//   intercept     one-shot Fetch-domain interception of the next matching
//                 request on a tab (modify / block / pass), then disarm
//   cookies       list cookies for a domain via chrome.cookies
//                 (metadata only unless the command passes reveal:true)
//   cookie_set    set one cookie (chrome.cookies.set)
//   cookie_delete delete one cookie (chrome.cookies.remove)
//   tabs          list all open tabs
//   tabs_create   (v3.2.5) open a NEW tab at a given http(s) URL via
//                 chrome.tabs.create and report the created tab - the
//                 fix for hunts stalling on sites with no tab open yet
//                 (window.open from eval is popup-blocked)
//   snapshot      title + URL + outerHTML (capped) + a screenshot when
//                 the target tab is the active tab of its window
//   storage       (v3) localStorage + sessionStorage + IndexedDB list +
//                 Cache Storage keys for the page origin, run in-page
//   har           (v3) HAR 1.2 export built from the capture buffer
//   sysinfo       (v3) detect the user's stack: browser family/engine,
//                 OS, version, language and which capabilities this
//                 browser actually exposes (CDP debugger, scripting,
//                 cookies) - Chromium (Chrome/Edge) is full, Firefox
//                 reports cdpDebugger=false and uses the scripting route
//
// Per the owner's decision there is NO per-site arm gate: any open
// http/https tab matching the target selector is a valid target. The
// owner keeps control through the relay tokens (the relay may scope a
// token to an origin allowlist) and a global PAUSE switch in the popup
// (storage key "paused").
//
// Capture state lives in this worker's memory only. If Chrome restarts
// the service worker, buffers are lost and capture must be restarted;
// debugger attachments owned by this extension can be re-adopted.
//
// Proxy state (v3.2.6) follows the same rule, as a safety property:
// the egress proxy is OFF by default, is cleared on every worker
// start, and a lane can only be activated by an explicit proxy
// command in the current worker lifetime. See the fail-safe egress
// section below for the full contract.

const VERSION = chrome.runtime.getManifest().version;
const RESULT_CAP = 200 * 1024;    // ~200 KB, general result cap (v1)
const SNAPSHOT_CAP = 500 * 1024;  // snapshots get a larger budget
const HAR_CAP = 2 * 1024 * 1024;   // HAR exports get a larger budget again
const NET_RING = 300;             // HTTP entries per tab
const WS_RING = 100;              // WebSocket frames per tab
const CONSOLE_RING = 200;         // console entries per tab
const BODY_CAP = 50 * 1024;       // per-request / per-response body cap
const HTML_CAP = 150 * 1024;      // snapshot outerHTML cap
const DEFAULT_RELAY_URL = "http://127.0.0.1:8791";
let polling = false;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function capStr(s, cap) {
  if (typeof s !== "string") return s;
  return s.length > cap ? s.slice(0, cap) : s;
}


function normalizeRelayUrl(u) {
  return String(u || "").trim()
    .replace(/([/]+dashboard)+[/]*$/i, "")
    .replace(/[/]+$/, "");
}

async function getConfig() {
  const cfg = await chrome.storage.local.get(
    ["relayUrl", "token", "paused", "inspectoInstance", "inspectoAutoCapture"]);
  return {
    relayUrl: normalizeRelayUrl(cfg.relayUrl) || DEFAULT_RELAY_URL,
    token: cfg.token || "",
    paused: Boolean(cfg.paused),
    instance: cfg.inspectoInstance || "main",
    autoCapture: Boolean(cfg.inspectoAutoCapture)
  };
}

async function setStatus(text) {
  await chrome.storage.local.set({ lastStatus: text, lastStatusAt: Date.now() });
}

async function setLastEvent(text) {
  await chrome.storage.local.set({ lastEvent: text, lastEventAt: Date.now() });
}

// ---------- side panel activity feed ----------
// The floating eye renders from storage: a capped log
// of command metadata plus running stats. Metadata only - type,
// target pattern, ok/error, latency. Payloads and results never land
// here, so the panel cannot leak page data.
const ACTIVITY_CAP = 50;

async function recordActivity(entry) {
  try {
    const cur = await chrome.storage.local.get(["activityLog", "activityStats"]);
    const log = Array.isArray(cur.activityLog) ? cur.activityLog : [];
    log.push(entry);
    while (log.length > ACTIVITY_CAP) log.shift();
    const prev = cur.activityStats || {};
    const count = (prev.count || 0) + 1;
    const errors = (prev.errors || 0) + (entry.ok ? 0 : 1);
    const totalMs = (prev.totalMs || 0) + entry.latencyMs;
    await chrome.storage.local.set({
      activityLog: log,
      activityStats: { count, errors, totalMs,
                       avgLatencyMs: Math.round(totalMs / count) }
    });
  } catch { /* the feed is best-effort, never block a command on it */ }
}

async function setAgentRunning(v) {
  try { await chrome.storage.local.set({ agentRunning: Boolean(v) }); } catch {}
}

function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ""; }
}

// ---------- per-tab debugger sessions and capture buffers ----------

const sessions = new Map(); // tabId -> session

function getSession(tabId) {
  let s = sessions.get(tabId);
  if (!s) {
    s = {
      attached: false,
      capturing: false,
      net: [],               // HTTP entries (ring, NET_RING)
      byRequest: new Map(),  // requestId -> entry object inside s.net
      ws: [],                // WebSocket frames (ring, WS_RING)
      wsUrls: new Map(),     // requestId -> WebSocket URL
      consoleLog: [],        // console + exception entries (ring)
      intercept: null        // {rule, resolve, timer} while armed
    };
    sessions.set(tabId, s);
  }
  return s;
}

function ringPush(arr, item, cap) {
  arr.push(item);
  while (arr.length > cap) arr.shift();
}

function dbg(tabId, method, params) {
  return chrome.debugger.sendCommand({ tabId }, method, params || {});
}

async function ensureAttached(tabId) {
  const s = getSession(tabId);
  if (s.attached) return s;
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (e) {
    if (/already attached/i.test(String((e && e.message) || e))) {
      // Either this extension attached before a worker restart, or
      // DevTools owns the target. Probe with a harmless command: if it
      // answers, the session is usable by us; if not, rethrow so the
      // caller can fall back (eval) or report the error (capture).
      try {
        await dbg(tabId, "Runtime.enable", {});
        s.attached = true;
        return s;
      } catch {
        throw e;
      }
    }
    throw e;
  }
  s.attached = true;
  return s;
}

async function maybeDetach(tabId) {
  const s = sessions.get(tabId);
  if (!s || !s.attached) return;
  if (s.capturing || s.intercept) return; // session still needed
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // already gone; nothing to do
  }
  s.attached = false;
}

async function startCapture(tabId) {
  const s = await ensureAttached(tabId);
  await dbg(tabId, "Network.enable", {});
  await dbg(tabId, "Runtime.enable", {});
  s.capturing = true;
  // Arm Fetch for persistent rules that already exist: attaching a tab
  // after rules were created must not silently leave them unenforced.
  await refreshFetch(tabId).catch(() => {});
  return s;
}

async function stopCapture(tabId) {
  const s = getSession(tabId);
  const counts = { http: s.net.length, ws: s.ws.length, console: s.consoleLog.length };
  s.capturing = false;
  if (s.attached) {
    try { await dbg(tabId, "Network.disable", {}); } catch { /* ignore */ }
    try { await dbg(tabId, "Runtime.disable", {}); } catch { /* ignore */ }
  }
  await maybeDetach(tabId);
  return counts;
}

// ---------- debugger event routing (network / ws / console / fetch) ----------

function isTextLike(mime) {
  if (!mime) return false;
  const m = String(mime).toLowerCase();
  return m.includes("json") || m.startsWith("text/") ||
    m.includes("javascript") || m.includes("xml") ||
    m.includes("x-www-form-urlencoded");
}

function routeEvent(tabId, s, method, params) {
  switch (method) {
    case "Network.requestWillBeSent": {
      const req = params.request || {};
      if (params.redirectResponse && s.byRequest.has(params.requestId)) {
        const e = s.byRequest.get(params.requestId);
        e.status = params.redirectResponse.status;
        e.responseHeaders = params.redirectResponse.headers || {};
        e.url = req.url;
        e.method = req.method;
        return;
      }
      const entry = {
        type: params.type === "WebSocket" ? "ws-handshake" : "http",
        requestId: params.requestId,
        url: req.url,
        method: req.method,
        requestHeaders: req.headers || {},
        timestamp: params.wallTime || null,
        status: null,
        responseHeaders: null,
        mimeType: null
      };
      if (req.postData) entry.postData = capStr(req.postData, BODY_CAP);
      if (params.type === "WebSocket") s.wsUrls.set(params.requestId, req.url);
      s.byRequest.set(params.requestId, entry);
      if (s.byRequest.size > 2000) {
        s.byRequest.delete(s.byRequest.keys().next().value);
      }
      ringPush(s.net, entry, NET_RING);
      return;
    }
    case "Network.responseReceived": {
      const e = s.byRequest.get(params.requestId);
      if (e && params.response) {
        e.status = params.response.status;
        e.responseHeaders = params.response.headers || {};
        e.mimeType = params.response.mimeType || null;
      }
      return;
    }
    case "Network.loadingFinished": {
      const e = s.byRequest.get(params.requestId);
      s.byRequest.delete(params.requestId);
      if (e) {
        e.encodedDataLength = params.encodedDataLength;
        if (s.capturing && isTextLike(e.mimeType)) {
          dbg(tabId, "Network.getResponseBody", { requestId: params.requestId })
            .then((r) => {
              if (r && !r.base64Encoded && typeof r.body === "string") {
                e.responseBody = capStr(r.body, BODY_CAP);
              }
            })
            .catch(() => { /* body already evicted etc. */ });
        }
      }
      return;
    }
    case "Network.loadingFailed": {
      const e = s.byRequest.get(params.requestId);
      s.byRequest.delete(params.requestId);
      if (e) {
        e.failed = true;
        e.error = params.errorText || "loading failed";
      }
      return;
    }
    case "Network.webSocketCreated": {
      s.wsUrls.set(params.requestId, params.url);
      return;
    }
    case "Network.webSocketFrameReceived":
    case "Network.webSocketFrameSent": {
      const resp = params.response || {};
      ringPush(s.ws, {
        type: "ws",
        direction: method.endsWith("Received") ? "received" : "sent",
        url: s.wsUrls.get(params.requestId) || null,
        opcode: resp.opcode,
        payload: capStr(String(resp.payloadData || ""), 500),
        timestamp: Date.now() / 1000
      }, WS_RING);
      return;
    }
    case "Runtime.consoleAPICalled": {
      const text = (params.args || []).map((a) => {
        if (a.value !== undefined) return String(a.value);
        return a.description || a.type || "";
      }).join(" ");
      ringPush(s.consoleLog, {
        level: params.type || "log",
        text: capStr(text, 2000),
        timestamp: params.timestamp || null
      }, CONSOLE_RING);
      return;
    }
    case "Runtime.exceptionThrown": {
      const d = params.exceptionDetails || {};
      const ex = d.exception || {};
      ringPush(s.consoleLog, {
        level: "exception",
        text: capStr(String(ex.description || ex.value || d.text || "exception"), 2000),
        timestamp: d.timestamp || null
      }, CONSOLE_RING);
      return;
    }
    case "Fetch.requestPaused": {
      handlePausedV2(tabId, s, params).catch(() => {});
      return;
    }
    default:
      return;
  }
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!source || source.tabId === undefined) return;
  const s = sessions.get(source.tabId);
  if (!s) return;
  try {
    routeEvent(source.tabId, s, method, params || {});
  } catch {
    // event routing must never throw into the browser
  }
});

chrome.debugger.onDetach.addListener((source, reason) => {
  if (!source || source.tabId === undefined) return;
  const s = sessions.get(source.tabId);
  if (!s) return;
  s.attached = false;
  s.capturing = false;
  if (s.intercept) {
    const it = s.intercept;
    s.intercept = null;
    clearTimeout(it.timer);
    it.resolve({
      status: "error",
      error: "debugger detached (" + reason + ") while an intercept was armed"
    });
  }
});

// ---------- Fetch-domain one-shot interception ----------

async function finishIntercept(tabId, outcome) {
  const s = sessions.get(tabId);
  if (!s || !s.intercept) return;
  const it = s.intercept;
  s.intercept = null;
  clearTimeout(it.timer);
  try { await refreshFetch(tabId); } catch { /* ignore */ }
  await maybeDetach(tabId);
  it.resolve(outcome);
}

async function handleInterceptPaused(tabId, s, params) {
  const requestId = params.requestId;
  if (!s.intercept) {
    // Not armed (stale pause): never leave a request hanging.
    try { await dbg(tabId, "Fetch.continueRequest", { requestId }); } catch { /* ignore */ }
    return;
  }
  const rule = s.intercept.rule;
  const req = params.request || {};
  const intercepted = {
    url: req.url,
    method: req.method,
    headers: req.headers || {},
    postDataPreview: req.postData ? capStr(req.postData, 2000) : null,
    resourceType: params.resourceType || null
  };
  try {
    if (rule.action === "block") {
      await dbg(tabId, "Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
    } else if (rule.action === "modify") {
      const cont = { requestId };
      if (rule.modifyHeaders) {
        const merged = { ...(req.headers || {}) };
        for (const name of Object.keys(rule.modifyHeaders)) {
          for (const existing of Object.keys(merged)) {
            if (existing.toLowerCase() === name.toLowerCase()) delete merged[existing];
          }
          const v = rule.modifyHeaders[name];
          if (v !== null && v !== undefined) merged[name] = String(v);
        }
        cont.headers = Object.entries(merged).map(([name, value]) => ({ name, value: String(value) }));
      }
      if (rule.modifyBody !== undefined && rule.modifyBody !== null) {
        cont.postData = btoa(unescape(encodeURIComponent(String(rule.modifyBody))));
      }
      await dbg(tabId, "Fetch.continueRequest", cont);
    } else {
      // "pass": observe and let it through untouched
      await dbg(tabId, "Fetch.continueRequest", { requestId });
    }
  } catch (e) {
    try { await dbg(tabId, "Fetch.continueRequest", { requestId }); } catch { /* ignore */ }
    await finishIntercept(tabId, {
      status: "error",
      error: String((e && e.message) || e),
      request: intercepted
    });
    return;
  }
  await finishIntercept(tabId, { status: "intercepted", action: rule.action, request: intercepted });
}

async function armIntercept(tabId, rule, timeoutMs) {
  const s = await ensureAttached(tabId);
  if (s.intercept) {
    throw new Error("an intercept is already armed on this tab");
  }
  const armed = new Promise((resolve) => {
    const timer = setTimeout(() => {
      finishIntercept(tabId, {
        status: "timeout",
        note: "no matching request within " + Math.round(timeoutMs / 1000) +
          "s; the rule has been disarmed"
      });
    }, timeoutMs);
    s.intercept = { rule, resolve, timer };
  });
  try {
    await refreshFetch(tabId);
  } catch (e) {
    clearTimeout(s.intercept.timer);
    s.intercept = null;
    throw e;
  }
  return await armed;
}

// ---------- v3.2: Clash lane helpers ----------

const CLASH_API = "http://127.0.0.1:19090";

async function clashSelected() {
  const res = await fetch(CLASH_API + "/proxies/lane", { signal: AbortSignal.timeout(1500) });
  if (!res.ok) throw new Error("clash API HTTP " + res.status);
  const d = await res.json();
  return d.now || null;
}

async function clashSwitch(lane) {
  const res = await fetch(CLASH_API + "/proxies/lane", {
    signal: AbortSignal.timeout(3000),
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: lane })
  });
  if (!res.ok) throw new Error("clash switch HTTP " + res.status);
  laneCache = { lane, at: Date.now() };
  return lane;
}

// ---------- v3.2: persistent intercept rules ----------

async function loadRules() {
  const d = await chrome.storage.local.get(["inspectoRules"]);
  return Array.isArray(d.inspectoRules) ? d.inspectoRules : [];
}

async function saveRules(rules) {
  await chrome.storage.local.set({ inspectoRules: rules });
}

function globToRegExp(glob) {
  const esc = String(glob).replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp("^" + esc + "$", "i");
}

function ruleMatches(rule, url) {
  if (!rule || !rule.enabled || !rule.pattern) return false;
  try {
    if (String(rule.pattern).includes("*")) return globToRegExp(rule.pattern).test(url);
    return String(url).includes(String(rule.pattern));
  } catch { return false; }
}

async function fetchPatterns() {
  const rules = await loadRules();
  const patterns = [];
  for (const r of rules) {
    if (!r.enabled) continue;
    let pat = r.pattern || "*";
    if (!pat.includes("*")) pat = "*" + pat + "*";
    if (r.stage === "response") patterns.push({ urlPattern: pat, requestStage: "Response" });
    else patterns.push({ urlPattern: pat, requestStage: "Request" });
  }
  return patterns;
}

async function refreshFetch(tabId) {
  const s = sessions.get(tabId);
  if (!s || !s.attached) return;
  const patterns = await fetchPatterns();
  if (s.intercept) {
    let pat = s.intercept.rule.urlPattern || "*";
    if (!pat.includes("*")) pat = "*" + pat + "*";
    patterns.push({ urlPattern: pat, requestStage: "Request" });
  }
  if (!patterns.length) {
    try { await dbg(tabId, "Fetch.disable", {}); } catch { /* ignore */ }
    return;
  }
  await dbg(tabId, "Fetch.enable", { patterns, handleAuthRequests: false });
}

async function refreshFetchAll() {
  for (const [tabId, s] of sessions.entries()) {
    if (s.attached) { try { await refreshFetch(tabId); } catch { /* ignore */ } }
  }
}

function mergeHeaders(orig, mods) {
  const merged = { ...(orig || {}) };
  for (const name of Object.keys(mods || {})) {
    for (const existing of Object.keys(merged)) {
      if (existing.toLowerCase() === name.toLowerCase()) delete merged[existing];
    }
    const v = mods[name];
    if (v !== null && v !== undefined) merged[name] = String(v);
  }
  return Object.entries(merged).map(([name, value]) => ({ name, value: String(value) }));
}

function b64encodeText(text) {
  return btoa(unescape(encodeURIComponent(String(text))));
}

async function handlePausedV2(tabId, s, params) {
  const requestId = params.requestId;
  const req = params.request || {};
  const isResponse = params.responseStatusCode !== undefined || Boolean(params.responseErrorReason);
  let rules = [];
  try {
    rules = await loadRules();
  } catch {
    try {
      if (isResponse) {
        await dbg(tabId, "Fetch.continueResponse", { requestId });
      } else {
        await dbg(tabId, "Fetch.continueRequest", { requestId });
      }
    } catch { /* tab gone */ }
    return;
  }
  const rule = rules.find((r) => ruleMatches(r, req.url) &&
    (isResponse ? r.stage === "response" : r.stage !== "response"));
  if (rule) {
    s.ruleHits = s.ruleHits || [];
    s.ruleHits.push({ ruleId: rule.id, name: rule.name || null, action: rule.action,
      stage: isResponse ? "response" : "request", url: req.url, at: Date.now() });
    if (s.ruleHits.length > 100) s.ruleHits.splice(0, s.ruleHits.length - 100);
    try {
      if (!isResponse && rule.action === "block") {
        await dbg(tabId, "Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
      } else if (!isResponse && rule.action === "mock") {
        await dbg(tabId, "Fetch.fulfillRequest", {
          requestId,
          responseCode: Number(rule.status) || 200,
          responseHeaders: Object.entries(rule.headers || {}).map(([name, value]) => ({ name, value: String(value) })),
          body: b64encodeText(rule.body !== undefined ? rule.body : "")
        });
      } else if (!isResponse && rule.action === "modify") {
        const cont = { requestId };
        if (rule.headers) cont.headers = mergeHeaders(req.headers, rule.headers);
        if (rule.body !== undefined && rule.body !== null) cont.postData = b64encodeText(rule.body);
        await dbg(tabId, "Fetch.continueRequest", cont);
      } else if (isResponse && rule.action === "modify-response") {
        const orig = await dbg(tabId, "Fetch.getResponseBody", { requestId }).catch(() => null);
        const bodyB64 = orig
          ? (orig.base64Encoded ? orig.body : b64encodeText(orig.body || ""))
          : b64encodeText("");
        await dbg(tabId, "Fetch.fulfillRequest", {
          requestId,
          responseCode: Number(rule.status) || params.responseStatusCode || 200,
          responseHeaders: mergeHeaders(params.responseHeaders, rule.headers),
          body: bodyB64
        });
      } else {
        // rule matched but action does not apply to this stage: pass through
        if (isResponse) await dbg(tabId, "Fetch.continueResponse", { requestId });
        else await dbg(tabId, "Fetch.continueRequest", { requestId });
      }
    } catch (e) {
      try {
        if (isResponse) await dbg(tabId, "Fetch.continueResponse", { requestId });
        else await dbg(tabId, "Fetch.continueRequest", { requestId });
      } catch { /* ignore */ }
    }
    return;
  }
  if (s.intercept && !isResponse) {
    await handleInterceptPaused(tabId, s, params);
    return;
  }
  try {
    if (isResponse) await dbg(tabId, "Fetch.continueResponse", { requestId });
    else await dbg(tabId, "Fetch.continueRequest", { requestId });
  } catch { /* ignore */ }
}


// ---------- tab selection ----------

function matchesPattern(url, pattern) {
  if (!pattern) return false;
  if (pattern.includes("://")) {
    return url.origin === pattern.replace(/\/$/, "");
  }
  const host = pattern.replace(/^\*\./, "");
  return url.hostname === host || url.hostname.endsWith("." + host);
}

function isHttpTab(tab) {
  return Boolean(tab && tab.url && /^https?:\/\//.test(tab.url));
}

// Target resolution order: explicit tabId, then urlSubstring, then the
// v1 originPattern rule (bare host matches host + subdomains, full
// origin matches exactly, most recently active tab wins).
async function resolveTab(cmd) {
  if (cmd.tabId !== undefined && cmd.tabId !== null && cmd.tabId !== "") {
    const tab = await chrome.tabs.get(Number(cmd.tabId)).catch(() => null);
    if (!tab) throw new Error("no tab with id " + cmd.tabId);
    if (!isHttpTab(tab)) {
      throw new Error("tab " + cmd.tabId + " is not an http/https tab");
    }
    return tab;
  }
  const tabs = await chrome.tabs.query({});
  const usable = tabs.filter((t) => t.id !== undefined && isHttpTab(t));
  let matches;
  if (cmd.urlSubstring) {
    matches = usable.filter((t) => t.url.includes(cmd.urlSubstring));
    if (!matches.length) {
      throw new Error("no open tab URL contains urlSubstring: " + cmd.urlSubstring);
    }
  } else if (cmd.originPattern) {
    matches = usable.filter((t) => {
      try {
        return matchesPattern(new URL(t.url), cmd.originPattern);
      } catch {
        return false;
      }
    });
    if (!matches.length) {
      throw new Error("no open tab matches originPattern: " + cmd.originPattern);
    }
  } else {
    throw new Error("command needs originPattern, urlSubstring, or tabId to select a tab");
  }
  matches.sort((a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0));
  return matches[0];
}

// ---------- evaluation (v1 behaviour, now on the shared session) ----------

async function evalViaDebugger(tabId, code) {
  await ensureAttached(tabId);
  try {
    const wrapped = "(async () => {\n" + code + "\n})()";
    const res = await dbg(tabId, "Runtime.evaluate", {
      expression: wrapped,
      awaitPromise: true,
      returnByValue: true
    });
    if (res.exceptionDetails) {
      const ex = res.exceptionDetails;
      const msg =
        (ex.exception && (ex.exception.description || ex.exception.value)) ||
        ex.text ||
        "evaluation error";
      throw new Error(String(msg));
    }
    return res.result ? res.result.value : undefined;
  } finally {
    await maybeDetach(tabId);
  }
}

async function evalViaScripting(tabId, code) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    world: "MAIN",
    func: async (src) => {
      const fn = new Function("return (async () => {\n" + src + "\n})();");
      return await fn();
    },
    args: [code]
  });
  if (results && results[0] && results[0].result !== undefined) {
    return results[0].result;
  }
  throw new Error("scripting fallback returned no result");
}

async function evaluateInTab(tabId, code) {
  try {
    return await evalViaDebugger(tabId, code);
  } catch (primaryError) {
    try {
      return await evalViaScripting(tabId, code);
    } catch (fallbackError) {
      throw new Error(
        "debugger route failed (" + primaryError.message +
        "); scripting fallback failed (" + fallbackError.message + ")"
      );
    }
  }
}

// ---------- result handling ----------

function capSerialize(value, cap) {
  const limit = cap || RESULT_CAP;
  let str;
  try {
    str = JSON.stringify(value);
  } catch {
    str = JSON.stringify(String(value));
  }
  if (str === undefined) str = JSON.stringify(String(value));
  if (str.length > limit) {
    return { truncated: true, fullLength: str.length, preview: str.slice(0, limit) };
  }
  try {
    return JSON.parse(str);
  } catch {
    return str;
  }
}

let laneCache = { lane: null, at: 0 };
async function currentLane() {
  if (Date.now() - laneCache.at < 10000) return laneCache.lane;
  const lane = await clashSelected().catch(() => null);
  laneCache = { lane, at: Date.now() };
  return lane;
}

async function postResult(cfg, payload) {
  try {
    const metaWork = (async () => {
      const st = await proxyStatus().catch(() => ({}));
      payload.meta = {
        instance: cfg.instance || "main",
        proxyMode: st.mode || null,
        lane: st.mode === "pac_script" ? await currentLane() : null,
        version: chrome.runtime.getManifest().version
      };
    })();
    await Promise.race([
      metaWork,
      new Promise((resolve) => setTimeout(resolve, 1900))
    ]);
    if (!payload.meta) {
      payload.meta = { instance: cfg.instance || "main",
        version: chrome.runtime.getManifest().version };
    }
  } catch { /* meta is best-effort */ }
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(cfg.relayUrl + "/result", {
        signal: AbortSignal.timeout(15000),
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bridge-Token": cfg.token
        },
        body: JSON.stringify(payload)
      });
      if (res.ok) return;
      lastError = new Error("relay HTTP " + res.status);
    } catch (e) {
      lastError = e;
    }
    await sleep(1000);
  }
  await setStatus("could not post result: " + (lastError ? lastError.message : "unknown"));
}

// ---------- command handlers ----------
// Each handler returns {value, tabInfo} or {value, tabInfo, raw: true}
// (raw = value is already serialized within its own size budget).

async function hEval(cmd) {
  const tab = await resolveTab(cmd);
  const value = await evaluateInTab(tab.id, cmd.code);
  return { value, tabInfo: { url: tab.url, title: tab.title || "" } };
}

async function hTabs() {
  const tabs = await chrome.tabs.query({});
  return {
    value: {
      tabs: tabs.map((t) => ({
        id: t.id,
        url: t.url || "",
        title: t.title || "",
        active: Boolean(t.active),
        windowId: t.windowId
      }))
    },
    tabInfo: null
  };
}

async function hTabsCreate(cmd) {
  const p = cmd.params || {};
  const url = String(p.url || "");
  // Only web pages: chrome.tabs.create would happily open chrome:// or
  // javascript: URLs, and a relay command must never become a route to
  // browser-internal pages.
  if (!/^https?:\/\//i.test(url)) {
    throw new Error("tabs_create requires params.url starting with http:// or https://");
  }
  const createProps = { url, active: p.active !== false };
  if (p.windowId !== undefined && p.windowId !== null) {
    createProps.windowId = Number(p.windowId);
  }
  const created = await chrome.tabs.create(createProps);
  // A freshly created tab often has no url yet; pendingUrl carries the
  // navigation target until the load commits.
  const createdUrl = created.pendingUrl || created.url || url;
  return {
    value: {
      id: created.id,
      url: createdUrl,
      title: created.title || "",
      active: Boolean(created.active),
      windowId: created.windowId
    },
    tabInfo: { url: createdUrl, title: created.title || "" }
  };
}

async function hCookies(cmd) {
  const p = cmd.params || {};
  const all = await chrome.cookies.getAll({ domain: p.domain });
  const reveal = p.reveal === true;
  return {
    value: {
      domain: p.domain,
      count: all.length,
      cookies: all.map((c) => {
        const out = {
          name: c.name,
          domain: c.domain,
          path: c.path,
          httpOnly: Boolean(c.httpOnly),
          secure: Boolean(c.secure),
          sameSite: c.sameSite || "unspecified",
          expirationDate: c.expirationDate || null,
          hostOnly: Boolean(c.hostOnly),
          session: Boolean(c.session)
        };
        if (reveal) out.value = c.value;
        return out;
      })
    },
    tabInfo: null
  };
}

async function hCookieSet(cmd) {
  const p = cmd.params || {};
  const details = { url: p.url, name: p.name, value: p.value };
  if (p.domain) details.domain = p.domain;
  if (p.path) details.path = p.path;
  if (p.secure !== undefined) details.secure = Boolean(p.secure);
  if (p.httpOnly !== undefined) details.httpOnly = Boolean(p.httpOnly);
  if (p.sameSite) details.sameSite = p.sameSite;
  if (p.expirationDate) details.expirationDate = Number(p.expirationDate);
  const cookie = await chrome.cookies.set(details);
  if (!cookie) {
    throw new Error("chrome.cookies.set rejected the cookie (returned null)");
  }
  return {
    value: { set: true, name: cookie.name, domain: cookie.domain, path: cookie.path },
    tabInfo: null
  };
}

async function hCookieDelete(cmd) {
  const p = cmd.params || {};
  const details = await chrome.cookies.remove({ url: p.url, name: p.name });
  return {
    value: { removed: Boolean(details), name: p.name, url: p.url },
    tabInfo: null
  };
}

async function hNetlogStart(cmd) {
  const tab = await resolveTab(cmd);
  await startCapture(tab.id);
  return {
    value: { capturing: true },
    tabInfo: { url: tab.url, title: tab.title || "" }
  };
}

async function hNetlogStop(cmd) {
  const tab = await resolveTab(cmd);
  const counts = await stopCapture(tab.id);
  return {
    value: { capturing: false, captured: counts },
    tabInfo: { url: tab.url, title: tab.title || "" }
  };
}

async function hNetlog(cmd) {
  const tab = await resolveTab(cmd);
  const p = cmd.params || {};
  const s = getSession(tab.id);
  let autoStarted = false;
  if (!s.capturing) {
    await startCapture(tab.id);
    autoStarted = true;
  }
  const limit = Math.min(Math.max(Number(p.limit) || 100, 1), NET_RING + WS_RING);
  let entries = [...s.net, ...s.ws];
  if (p.filter) {
    entries = entries.filter((e) => (e.url || "").includes(p.filter));
  }
  entries.sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
  entries = entries.slice(-limit);
  return {
    value: {
      autoStarted,
      counts: { http: s.net.length, ws: s.ws.length },
      entries
    },
    tabInfo: { url: tab.url, title: tab.title || "" }
  };
}

async function hConsolelog(cmd) {
  const tab = await resolveTab(cmd);
  const p = cmd.params || {};
  const s = getSession(tab.id);
  let autoStarted = false;
  if (!s.capturing) {
    await startCapture(tab.id);
    autoStarted = true;
  }
  const limit = Math.min(Math.max(Number(p.limit) || 100, 1), CONSOLE_RING);
  return {
    value: { autoStarted, entries: s.consoleLog.slice(-limit) },
    tabInfo: { url: tab.url, title: tab.title || "" }
  };
}

async function hSnapshot(cmd) {
  const tab = await resolveTab(cmd);
  const tabInfo = { url: tab.url, title: tab.title || "" };
  let html = await evaluateInTab(
    tab.id,
    "return document.documentElement ? document.documentElement.outerHTML : ''"
  );
  html = String(html || "");
  let htmlTruncated = false;
  if (html.length > HTML_CAP) {
    html = html.slice(0, HTML_CAP);
    htmlTruncated = true;
  }
  let screenshot = null;
  let screenshotNote = null;
  if (tab.active) {
    try {
      screenshot = await chrome.tabs.captureVisibleTab(tab.windowId, {
        format: "jpeg",
        quality: 60
      });
    } catch (e) {
      screenshotNote = "screenshot failed: " + String((e && e.message) || e);
    }
  } else {
    screenshotNote = "target tab is not the active tab of its window; screenshot skipped";
  }
  const value = {
    title: tab.title || "",
    url: tab.url,
    html,
    htmlTruncated,
    screenshot,
    screenshotNote
  };
  // Snapshots use the larger SNAPSHOT_CAP budget: drop the screenshot
  // first, then trim the HTML, rather than corrupting the base64.
  let str = JSON.stringify(value);
  if (str.length > SNAPSHOT_CAP && value.screenshot) {
    value.screenshot = null;
    value.screenshotNote = "screenshot dropped: snapshot exceeded the size cap";
    str = JSON.stringify(value);
  }
  if (str.length > SNAPSHOT_CAP) {
    const overhead = str.length - value.html.length;
    value.html = value.html.slice(0, Math.max(0, SNAPSHOT_CAP - overhead - 64));
    value.htmlTruncated = true;
  }
  return { value, tabInfo, raw: true };
}


// ---------- v3: stack detection (sysinfo) ----------

function detectStack() {
  const ua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
  let browser = "unknown", engine = "unknown";
  if (/Edg\//.test(ua)) { browser = "Microsoft Edge"; engine = "Blink"; }
  else if (/OPR\/|Opera/.test(ua)) { browser = "Opera"; engine = "Blink"; }
  else if (/Firefox\//.test(ua)) { browser = "Firefox"; engine = "Gecko"; }
  else if (/Chrome\//.test(ua)) { browser = "Chrome"; engine = "Blink"; }
  else if (/Safari\//.test(ua)) { browser = "Safari"; engine = "WebKit"; }
  let os = "unknown";
  if (/Windows NT/.test(ua)) os = "Windows";
  else if (/Android/.test(ua)) os = "Android";
  else if (/iPhone|iPad|iOS/.test(ua)) os = "iOS";
  else if (/Mac OS X/.test(ua)) os = "macOS";
  else if (/Linux/.test(ua)) os = "Linux";
  const m = ua.match(/(?:Chrome|Edg|Firefox|Version)\/([0-9.]+)/);
  const caps = {
    cdpDebugger: Boolean(typeof chrome !== "undefined" && chrome.debugger && engine === "Blink"),
    scripting: Boolean(typeof chrome !== "undefined" && chrome.scripting),
    cookies: Boolean(typeof chrome !== "undefined" && chrome.cookies),
    tabs: Boolean(typeof chrome !== "undefined" && chrome.tabs),
    alarms: Boolean(typeof chrome !== "undefined" && chrome.alarms),
    captureVisibleTab: Boolean(typeof chrome !== "undefined" && chrome.tabs && chrome.tabs.captureVisibleTab)
  };
  return {
    name: "Agent Inspecto",
    version: VERSION,
    browser, engine, os,
    browserVersion: m ? m[1] : null,
    userAgent: ua,
    platform: (typeof navigator !== "undefined" && navigator.platform) || null,
    language: (typeof navigator !== "undefined" && navigator.language) || null,
    capabilities: caps,
    note: caps.cdpDebugger
      ? "full DevTools surface (capture, intercept, HAR from CDP buffer)"
      : "scripting route: eval/storage/tabs/cookies work; CDP capture + intercept unavailable on this engine"
  };
}

async function hSysinfo() {
  const value = detectStack();
  // v3.2.6: sysinfo also carries the fail-safe proxy state, including
  // the last automatic failsafe trip (lastProxyFailsafe), so an agent
  // can see WHY the proxy is off without opening the popup.
  value.proxy = await proxyStatus().catch(() => null);
  return { value, tabInfo: null };
}

// ---------- v3: page storage inspection ----------

const STORAGE_CODE = `
const capV = (v) => (typeof v === "string" && v.length > 2000 ? v.slice(0, 2000) + "...[truncated]" : v);
const dump = (store) => {
  const out = {};
  try {
    for (let i = 0; i < store.length; i++) {
      const k = store.key(i);
      out[k] = capV(store.getItem(k));
    }
  } catch (e) { return { error: String(e) }; }
  return out;
};
const result = {
  origin: location.origin,
  href: location.href,
  localStorage: dump(window.localStorage),
  sessionStorage: dump(window.sessionStorage),
  indexedDB: null,
  caches: null
};
try {
  if (indexedDB.databases) {
    const dbs = await indexedDB.databases();
    result.indexedDB = dbs.map((d) => ({ name: d.name, version: d.version }));
  } else {
    result.indexedDB = { note: "indexedDB.databases() not supported in this browser" };
  }
} catch (e) { result.indexedDB = { error: String(e) }; }
try {
  if (window.caches) {
    const names = await caches.keys();
    const detail = {};
    for (const n of names) {
      const c = await caches.open(n);
      const keys = await c.keys();
      detail[n] = keys.length;
    }
    result.caches = detail;
  }
} catch (e) { result.caches = { error: String(e) }; }
return result;
`;

async function hStorage(cmd) {
  const tab = await resolveTab(cmd);
  const value = await evaluateInTab(tab.id, STORAGE_CODE);
  return { value, tabInfo: { url: tab.url, title: tab.title || "" } };
}

// ---------- v3: HAR export from the capture buffer ----------

function headersToHar(headers) {
  return Object.entries(headers || {}).map(([name, value]) => ({ name, value: String(value) }));
}

async function hHar(cmd) {
  const tab = await resolveTab(cmd);
  const p = cmd.params || {};
  const s = getSession(tab.id);
  let autoStarted = false;
  if (!s.capturing) {
    await startCapture(tab.id);
    autoStarted = true;
  }
  let entries = [...s.net];
  if (p.filter) entries = entries.filter((e) => (e.url || "").includes(p.filter));
  const harEntries = entries.map((e) => {
    const started = e.timestamp ? new Date(e.timestamp * 1000).toISOString() : new Date().toISOString();
    const reqBody = e.postData ? { mimeType: "application/x-www-form-urlencoded", text: e.postData } : undefined;
    const content = { size: e.responseBody ? e.responseBody.length : (e.encodedDataLength || 0), mimeType: e.mimeType || "" };
    if (e.responseBody) content.text = e.responseBody;
    return {
      startedDateTime: started,
      time: -1,
      request: { method: e.method || "GET", url: e.url || "", httpVersion: "HTTP/1.1", headers: headersToHar(e.requestHeaders), queryString: [], cookies: [], headersSize: -1, bodySize: e.postData ? e.postData.length : 0, ...(reqBody ? { postData: reqBody } : {}) },
      response: { status: e.status || 0, statusText: "", httpVersion: "HTTP/1.1", headers: headersToHar(e.responseHeaders), cookies: [], content, redirectURL: "", headersSize: -1, bodySize: e.encodedDataLength || -1 },
      cache: {},
      timings: { send: -1, wait: -1, receive: -1 }
    };
  });
  const value = {
    autoStarted,
    har: {
      log: {
        version: "1.2",
        creator: { name: "Agent Inspecto", version: VERSION },
        browser: { name: detectStack().browser, version: detectStack().browserVersion || "" },
        entries: harEntries
      }
    }
  };
  return { value, tabInfo: { url: tab.url, title: tab.title || "" }, raw: true };
}


// ---------- v3.2.6: fail-safe Egress control (proxy / egress) ----------
// The extension does not move traffic itself: while a lane is active it
// points the browser at the local gateway (sing-box mixed inbound on
// 127.0.0.1:18080, started by the Inspecto Gateway package) through a
// PAC script, and locks WebRTC to disable_non_proxied_udp so UDP cannot
// bypass the gateway and reveal the real address.
//
// SAFETY CONTRACT (written after the 2026-12-09 incident: the gateway
// process was stopped while a persisted PAC pointed every page at it,
// Edge showed ERR_PROXY_CONNECTION_FAILED for everything, and the
// browser stayed broken until the extension was disabled - the proxy
// must NEVER be able to hold the owner's browser hostage again):
//  1. Proxy is OFF by default, always. Worker startup clears whatever
//     proxy settings a previous lifetime left behind (proxyStartupReset,
//     bottom of this file) and never re-applies a stored config. A lane
//     exists only in this worker's memory (proxyState) and only after
//     an explicit proxy command activates it in this lifetime.
//  2. The PAC is fail-open: FindProxyForURL returns DIRECT for every
//     external host once the health deadline baked into the PAC text
//     passes. The deadline is (last successful gateway probe + 60s),
//     so even a dead worker cannot leave the browser pointing at a
//     dead gateway for more than a minute - relay host included.
//  3. A watchdog alarm probes the gateway every 30s while a lane is
//     active; 2 consecutive failures clear the proxy settings and trip
//     the failsafe, recorded as lastProxyFailsafe (popup + sysinfo).
// The gateway package is one process group (sing-box serves both the
// mixed inbound and the Clash API), so probing the Clash API is
// probing the gateway itself.

const GATEWAY = "127.0.0.1:18080";
const PROXY_HEALTH_WINDOW_MS = 60000;
const PROXY_FAILSAFE_AFTER = 2;
const PROXY_WATCHDOG_ALARM = "proxy-watchdog";

// Lane state for THIS worker lifetime only. Nothing here is persisted
// as a config to re-apply: a worker restart means proxy off (rule 1).
const proxyState = {
  active: false,
  lane: null,
  gatewayHealthyAt: 0,
  probeFails: 0,
  lastFailsafe: null
};

function buildPacData(healthyUntil) {
  return `function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || isInNet(host, "127.0.0.0", "255.0.0.0") ||
      isInNet(host, "10.0.0.0", "255.0.0.0") ||
      isInNet(host, "172.16.0.0", "255.240.0.0") ||
      isInNet(host, "192.168.0.0", "255.255.0.0")) {
    return "DIRECT";
  }
  if (new Date().getTime() > ${Math.floor(healthyUntil)}) return "DIRECT";
  return "PROXY ${GATEWAY}";
}`;
}

async function probeGateway() {
  try {
    await clashSelected();
    return true;
  } catch {
    return false;
  }
}

async function applyPac() {
  const healthyUntil = proxyState.gatewayHealthyAt + PROXY_HEALTH_WINDOW_MS;
  await chrome.proxy.settings.set({
    value: { mode: "pac_script",
             pacScript: { data: buildPacData(healthyUntil), mandatory: false } },
    scope: "regular"
  });
}

async function clearProxySettings() {
  try { await chrome.proxy.settings.clear({ scope: "regular" }); } catch { /* best effort */ }
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.clear({ scope: "regular" });
  } catch { /* not available everywhere */ }
}

async function persistProxySummary() {
  try {
    const summary = {
      inspectoProxy: {
        active: proxyState.active,
        lane: proxyState.lane,
        gatewayHealthy: proxyState.active &&
          (Date.now() - proxyState.gatewayHealthyAt <= PROXY_HEALTH_WINDOW_MS),
        updatedAt: Date.now()
      }
    };
    if (proxyState.lastFailsafe) {
      summary.lastProxyFailsafe = proxyState.lastFailsafe;
    }
    await chrome.storage.local.set(summary);
  } catch { /* the popup summary is best-effort */ }
}

async function proxyStartupReset() {
  // Safety rule 1: a fresh worker lifetime starts with the proxy OFF.
  // Clear whatever a previous lifetime left in the browser settings;
  // a lane is only ever (re)built by activateProxy() below.
  proxyState.active = false;
  proxyState.lane = null;
  proxyState.gatewayHealthyAt = 0;
  proxyState.probeFails = 0;
  await clearProxySettings();
  await persistProxySummary();
}

async function activateProxy(lane) {
  // Fail-safe: never point the browser at a gateway that has not just
  // answered a health probe in this worker lifetime.
  const healthy = await probeGateway();
  if (!healthy) {
    throw new Error("gateway health probe failed - proxy NOT enabled (fail-safe)");
  }
  proxyState.gatewayHealthyAt = Date.now();
  proxyState.probeFails = 0;
  proxyState.active = true;
  proxyState.lane = lane;
  await applyPac();
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.set(
      { value: "disable_non_proxied_udp", scope: "regular" });
  } catch { /* Firefox etc: surface via status */ }
  await persistProxySummary();
}

async function proxyOffInternal(reason) {
  proxyState.active = false;
  proxyState.lane = null;
  proxyState.gatewayHealthyAt = 0;
  proxyState.probeFails = 0;
  await clearProxySettings();
  await persistProxySummary();
  if (reason) await setLastEvent("proxy off: " + reason);
}

async function proxyFailsafeTrip(reason) {
  proxyState.lastFailsafe = { at: new Date().toISOString(), reason, version: VERSION };
  console.warn("Agent Inspecto proxy failsafe: " + reason);
  await proxyOffInternal("");
  await persistProxySummary();
  await setLastEvent("proxy failsafe tripped: " + reason);
}

async function proxyWatchdogTick() {
  if (!proxyState.active) return;
  const ok = await probeGateway();
  if (ok) {
    // Refresh the health deadline baked into the PAC (rule 2): the
    // browser may only use the gateway while probes keep succeeding.
    proxyState.gatewayHealthyAt = Date.now();
    proxyState.probeFails = 0;
    await applyPac();
    await persistProxySummary();
    return;
  }
  proxyState.probeFails += 1;
  if (proxyState.probeFails >= PROXY_FAILSAFE_AFTER) {
    await proxyFailsafeTrip("gateway health probe failed " +
      proxyState.probeFails + " times in a row");
  }
}

async function proxyStatus() {
  let setting = null, webrtc = null;
  try { setting = await chrome.proxy.settings.get({}); } catch (e) { setting = { error: String(e) }; }
  try { webrtc = await chrome.privacy.network.webRTCIPHandlingPolicy.get({}); } catch { /* not available */ }
  const mode = setting && setting.value ? (setting.value.mode || "unknown") : "unknown";
  let lastFailsafe = proxyState.lastFailsafe;
  if (!lastFailsafe) {
    try {
      const d = await chrome.storage.local.get(["lastProxyFailsafe"]);
      lastFailsafe = d.lastProxyFailsafe || null;
    } catch { /* best effort */ }
  }
  return {
    mode,
    gateway: mode === "pac_script" ? GATEWAY : null,
    levelOfControl: setting ? setting.levelOfControl : null,
    webrtcPolicy: webrtc && webrtc.value ? webrtc.value : null,
    proxyActive: proxyState.active,
    gatewayHealthy: proxyState.active &&
      (Date.now() - proxyState.gatewayHealthyAt <= PROXY_HEALTH_WINDOW_MS),
    lastProxyFailsafe: lastFailsafe
  };
}

async function hProxy(cmd) {
  const p = cmd.params || {};
  const action = p.action || "status";
  if (action === "on") {
    await activateProxy(null);
    return { value: { action, ...(await proxyStatus()) }, tabInfo: null };
  }
  if (action === "off") {
    await proxyOffInternal("relay command");
    return { value: { action, ...(await proxyStatus()) }, tabInfo: null };
  }
  if (action === "lane") {
    const lane = String(p.lane || "");
    if (!lane) throw new Error("proxy lane action requires params.lane");
    // Switch first, apply the PAC only after the gateway answers: a
    // failed switch must never leave a PAC pointing at the gateway.
    await clashSwitch(lane);
    await activateProxy(lane);
    return { value: { action, lane, ...(await proxyStatus()) }, tabInfo: null };
  }
  if (action === "status") {
    const st = await proxyStatus();
    if (st.mode === "pac_script") {
      st.lane = proxyState.lane || await clashSelected().catch(() => null);
    }
    return { value: { action, ...st }, tabInfo: null };
  }
  throw new Error("proxy action must be on, off, status or lane");
}

async function hEgress() {
  // Background fetches honour the browser proxy settings, so this
  // measures the egress the browser itself is using right now.
  const out = { ip: null, country: null, city: null, org: null, proxy: await proxyStatus() };
  try {
    const r = await fetch("https://api.ipify.org?format=json", { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    out.ip = j.ip || null;
  } catch (e) {
    out.error = "ipify failed: " + String((e && e.message) || e);
  }
  try {
    const r = await fetch("https://ipapi.co/json/", { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    out.ip = out.ip || j.ip || null;
    out.country = j.country_name || null;
    out.city = j.city || null;
    out.org = j.org || null;
  } catch { /* geo is best-effort */ }
  return { value: out, tabInfo: null };
}

// ---------- v3.2 handlers: rules / replay / pack / scan ----------

async function hRules(cmd) {
  const p = cmd.params || {};
  const action = p.action || "list";
  let rules = await loadRules();
  if (action === "list") {
    let hits = [];
    try {
      const tab = await resolveTab(cmd).catch(() => null);
      if (tab) { const ss = sessions.get(tab.id); if (ss && ss.ruleHits) hits = ss.ruleHits.slice(-20); }
    } catch { /* hits are optional */ }
    return { value: { rules, hits }, tabInfo: null };
  }
  if (action === "add") {
    const r = p.rule || {};
    if (!r.pattern) throw new Error("rule.pattern is required");
    const rule = {
      id: "r" + Date.now().toString(36) + Math.floor(Math.random() * 1e4).toString(36),
      name: r.name || null,
      pattern: String(r.pattern),
      stage: r.stage === "response" ? "response" : "request",
      action: ["modify", "block", "mock", "modify-response"].includes(r.action) ? r.action : "modify",
      headers: r.headers || null,
      body: r.body !== undefined ? r.body : null,
      status: r.status !== undefined ? Number(r.status) : null,
      enabled: r.enabled !== false
    };
    rules.push(rule);
    await saveRules(rules);
    await refreshFetchAll();
    return { value: { added: rule, total: rules.length }, tabInfo: null };
  }
  if (action === "remove") {
    const before = rules.length;
    rules = rules.filter((r) => r.id !== p.id);
    await saveRules(rules);
    await refreshFetchAll();
    return { value: { removed: before - rules.length, total: rules.length }, tabInfo: null };
  }
  if (action === "set_enabled") {
    const r = rules.find((x) => x.id === p.id);
    if (!r) throw new Error("no rule with id " + p.id);
    r.enabled = Boolean(p.enabled);
    await saveRules(rules);
    await refreshFetchAll();
    return { value: { rule: r }, tabInfo: null };
  }
  if (action === "clear") {
    await saveRules([]);
    await refreshFetchAll();
    return { value: { cleared: rules.length }, tabInfo: null };
  }
  throw new Error("rules action must be list, add, remove, set_enabled or clear");
}

async function hReplay(cmd) {
  const p = cmd.params || {};
  if (!p.url) throw new Error("replay requires params.url");
  const tab = await resolveTab(cmd);
  const spec = {
    url: String(p.url),
    method: (p.method || "GET").toUpperCase(),
    headers: p.headers || {},
    body: p.body !== undefined ? p.body : null
  };
  const results = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    world: "MAIN",
    args: [spec],
    func: async (spec) => {
      const init = { method: spec.method, headers: spec.headers, credentials: "include" };
      if (spec.body !== null && spec.method !== "GET" && spec.method !== "HEAD") init.body = spec.body;
      const started = Date.now();
      try {
        const r = await fetch(spec.url, init);
        const text = await r.text();
        const headers = {};
        r.headers.forEach((v, k) => { headers[k] = v; });
        return { status: r.status, statusText: r.statusText, headers,
          bodyPreview: text.slice(0, 20000), bodyBytes: text.length,
          ms: Date.now() - started, finalUrl: r.url };
      } catch (e) {
        return { error: String((e && e.message) || e), ms: Date.now() - started };
      }
    }
  });
  const value = (results && results[0] && results[0].result) || { error: "no result from page" };
  return { value, tabInfo: { url: tab.url, title: tab.title || "" } };
}

async function hPack(cmd) {
  const tab = await resolveTab(cmd);
  const tabInfo = { url: tab.url, title: tab.title || "" };
  const s = await startCapture(tab.id).catch(() => null);
  const netlog = await hNetlog(cmd).catch((e) => ({ value: { error: String(e.message || e) } }));
  const consolelog = await hConsolelog(cmd).catch(() => ({ value: { entries: [] } }));
  const storage = await hStorage(cmd).catch((e) => ({ value: { error: String(e.message || e) } }));
  const snapshot = await hSnapshot(cmd).catch((e) => ({ value: { error: String(e.message || e) } }));
  const egress = await hEgress(cmd).catch(() => ({ value: null }));
  const rules = await loadRules();
  let cookiesMeta = null;
  try {
    const host = new URL(tab.url).hostname;
    const list = await chrome.cookies.getAll({ domain: host });
    cookiesMeta = { count: list.length, cookies: list.map((c) => ({
      name: c.name, domain: c.domain, path: c.path, secure: c.secure,
      httpOnly: c.httpOnly, sameSite: c.sameSite, expirationDate: c.expirationDate || null })) };
  } catch { /* optional */ }
  return {
    raw: true,
    value: {
      kind: "inspecto-evidence-pack",
      version: chrome.runtime.getManifest().version,
      generatedAt: new Date().toISOString(),
      tab: tabInfo,
      egress: egress.value,
      netlog: netlog.value,
      console: consolelog.value,
      storage: storage.value,
      cookies: cookiesMeta,
      snapshot: snapshot.value,
      rules
    },
    tabInfo
  };
}

async function hScan(cmd) {
  const tab = await resolveTab(cmd);
  const tabInfo = { url: tab.url, title: tab.title || "" };
  const results = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    world: "MAIN",
    func: () => {
      const meta = {};
      document.querySelectorAll("meta").forEach((m) => {
        const k = m.getAttribute("name") || m.getAttribute("property");
        if (k && m.getAttribute("content")) meta[k] = m.getAttribute("content");
      });
      const hints = [];
      if (window.React || document.querySelector("[data-reactroot]")) hints.push("react");
      if (window.Vue) hints.push("vue");
      if (window.angular || document.querySelector("[ng-version]")) hints.push("angular");
      if (window.jQuery) hints.push("jquery");
      if (document.getElementById("__NEXT_DATA__")) hints.push("next.js");
      if (document.getElementById("__NUXT__") || window.__NUXT__) hints.push("nuxt");
      if (window.wp) hints.push("wordpress");
      const scriptHosts = [...new Set([...document.querySelectorAll("script[src]")]
        .map((sc) => { try { return new URL(sc.src).hostname; } catch { return null; } })
        .filter(Boolean))].slice(0, 20);
      let lsCount = 0, ssCount = 0;
      try { lsCount = localStorage.length; } catch { /* blocked */ }
      try { ssCount = sessionStorage.length; } catch { /* blocked */ }
      return {
        title: document.title, meta,
        generator: meta.generator || null,
        frameworkHints: hints, scriptHosts,
        localStorageKeys: lsCount, sessionStorageKeys: ssCount,
        forms: document.querySelectorAll("form").length,
        links: document.querySelectorAll("a").length
      };
    }
  });
  const page = (results && results[0] && results[0].result) || {};
  const s = sessions.get(tab.id);
  const counts = s ? { http: s.net.length, ws: s.ws.length, console: s.consoleLog.length, capturing: s.capturing }
    : { http: 0, ws: 0, console: 0, capturing: false };
  const egress = await hEgress(cmd).catch(() => ({ value: null }));
  return { value: { tab: tabInfo, page, capture: counts, egress: egress.value }, tabInfo };
}


const HANDLERS = {
  eval: hEval,
  tabs: hTabs,
  tabs_create: hTabsCreate,
  cookies: hCookies,
  cookie_set: hCookieSet,
  cookie_delete: hCookieDelete,
  netlog_start: hNetlogStart,
  netlog_stop: hNetlogStop,
  netlog: hNetlog,
  consolelog: hConsolelog,
  snapshot: hSnapshot,
  storage: hStorage,
  har: hHar,
  sysinfo: hSysinfo,
  egress: hEgress,
  proxy: hProxy,
  rules: hRules,
  replay: hReplay,
  pack: hPack,
  scan: hScan
};

async function handleCommand(cfg, cmd) {
  // Re-read the config at execution time: the poll loop's copy can be
  // up to one long-poll cycle old, and the PAUSE switch must bite
  // immediately, not whenever the current poll happens to end.
  cfg = await getConfig();
  const type = cmd.type || "eval";
  const startedAt = Date.now();
  await setAgentRunning(true);
  let tabInfo = null;
  const describe = (ok, extra) =>
    new Date().toLocaleTimeString() + " cmd " + String(cmd.id).slice(0, 8) +
    " type=" + type + " pattern=" + (cmd.originPattern || "-") + " ok=" + ok +
    (tabInfo ? " tab=" + tabInfo.url : "") + (extra ? " " + extra : "");
  try {
    if (cfg.paused) {
      throw new Error("paused by owner");
    }
    if (type === "intercept") {
      // Arming is quick, but the result arrives when the next matching
      // request fires (or the arm window times out). Post it then, and
      // keep the poll loop free for other commands meanwhile.
      const p = cmd.params || {};
      const action = p.action || "pass";
      if (!["modify", "block", "pass"].includes(action)) {
        throw new Error("intercept action must be modify, block or pass");
      }
      const tab = await resolveTab(cmd);
      tabInfo = { url: tab.url, title: tab.title || "" };
      const rule = {
        urlPattern: p.urlPattern || "*",
        action,
        modifyHeaders: p.modifyHeaders || null,
        modifyBody: p.modifyBody !== undefined ? p.modifyBody : null
      };
      const timeoutMs = Math.max(5, Number(cmd.timeout) || 60) * 1000;
      await setLastEvent(describe(true, "intercept armed"));
      armIntercept(tab.id, rule, timeoutMs)
        .then(async (outcome) => {
          const ok = outcome.status === "intercepted";
          await recordActivity({
            ts: Date.now(), action: type, params: cmd.originPattern || "",
            ok, latencyMs: Date.now() - startedAt,
            summary: ok ? "intercepted"
                        : (outcome.error || outcome.note || outcome.status || "no match")
          });
          await postResult(cfg, {
            id: cmd.id,
            ok,
            result: ok ? capSerialize({ ...outcome, tab: tabInfo }) : null,
            error: ok ? null : (outcome.error || outcome.note || outcome.status),
            tab: tabInfo
          });
        })
        .catch(async (e) => {
          await recordActivity({
            ts: Date.now(), action: type, params: cmd.originPattern || "",
            ok: false, latencyMs: Date.now() - startedAt,
            summary: String((e && e.message) || e).slice(0, 120)
          });
          await postResult(cfg, {
            id: cmd.id,
            ok: false,
            error: String((e && e.message) || e),
            tab: tabInfo
          });
        });
      return;
    }
    const handler = HANDLERS[type];
    if (!handler) {
      throw new Error("unknown command type: " + type);
    }
    const budgetMs = Math.max(10, Number(cmd.timeout) || 90) * 1000;
    const out = await Promise.race([
      handler(cmd),
      new Promise((_, reject) => setTimeout(
        () => reject(new Error("command exceeded its " +
          Math.round(budgetMs / 1000) + "s budget in the extension")), budgetMs))
    ]);
    tabInfo = out.tabInfo;
    const cap = (type === "har" || type === "pack") ? HAR_CAP : (out.raw ? SNAPSHOT_CAP : RESULT_CAP);
    const result = capSerialize(out.value, cap);
    await setLastEvent(describe(true));
    await recordActivity({
      ts: Date.now(), action: type, params: cmd.originPattern || "",
      ok: true, latencyMs: Date.now() - startedAt,
      summary: (tabInfo && hostOf(tabInfo.url)) || "done"
    });
    await postResult(cfg, { id: cmd.id, ok: true, result, tab: tabInfo });
  } catch (e) {
    const message = String((e && e.message) || e);
    await setLastEvent(describe(false, "error=" + message));
    await recordActivity({
      ts: Date.now(), action: type, params: cmd.originPattern || "",
      ok: false, latencyMs: Date.now() - startedAt,
      summary: message.slice(0, 120)
    });
    await postResult(cfg, { id: cmd.id, ok: false, error: message, tab: tabInfo });
  } finally {
    await setAgentRunning(false);
  }
}

// ---------- poll loop ----------

async function pollLoop() {
  if (polling) return;
  polling = true;
  try {
    while (true) {
      const cfg = await getConfig();
      if (!cfg.token) {
        await setStatus("not configured (set a token in the popup)");
        await sleep(3000);
        continue;
      }
      try {
        const res = await fetch(cfg.relayUrl + "/poll", {
          signal: AbortSignal.timeout(40000),
          headers: { "X-Bridge-Token": cfg.token, "X-Inspecto-Instance": cfg.instance || "main" }
        });
        if (!res.ok) {
          await setStatus("relay returned HTTP " + res.status);
          await sleep(3000);
          continue;
        }
        await setStatus(cfg.paused ? "connected to relay (PAUSED by owner)" : "connected to relay");
        const data = await res.json().catch(() => ({}));
        if (data && data.command) {
          await handleCommand(cfg, data.command);
        }
      } catch (e) {
        await setStatus("relay unreachable: " + e.message);
        await sleep(3000);
      }
    }
  } finally {
    polling = false;
  }
}

if (chrome.webNavigation && chrome.webNavigation.onCompleted) {
  chrome.webNavigation.onCompleted.addListener(async (details) => {
    try {
      if (details.frameId !== 0) return;
      const cfg = await getConfig();
      if (!cfg.autoCapture || cfg.paused) return;
      const tab = await chrome.tabs.get(details.tabId).catch(() => null);
      if (tab && /^https?:\/\//.test(tab.url || "")) {
        await startCapture(details.tabId);
        await refreshFetch(details.tabId);
      }
    } catch { /* auto-capture is best-effort */ }
  });
}

// ---------- sidebar + floating-eye injection (v3.2.12) ----------
// The sidebar is back next to the floating eye: right-click menu and
// the popup button open it. The floating eye content script only
// runs on page load, so tabs opened before install/update/reload
// (or before the owner toggled the eye on) never got it - inject
// floating.js into every existing http/https tab on install, on
// worker startup and on toggle-on. The script's own
// window.__inspectoFloatingEye guard prevents duplicates, and
// floatingEye=false means no injection at all. Browser-internal
// pages, the web store and the PDF viewer refuse injection by
// design; those failures are skipped silently.
async function injectFloatingEyeIntoOpenTabs() {
  let injected = 0;
  try {
    const cfg = await chrome.storage.local.get(["floatingEye"]);
    if (cfg.floatingEye === false) return { injected: 0, skipped: "off" };
    if (!chrome.scripting || !chrome.scripting.executeScript) {
      return { injected: 0, skipped: "no scripting API" };
    }
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab.id || !/^https?:\/\//.test(tab.url || "")) continue;
      try {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id }, files: ["floating.js"]
        });
        injected++;
      } catch { /* internal/store/PDF pages refuse - skip silently */ }
    }
  } catch { /* best effort, never block the worker */ }
  return { injected };
}

function setupContextMenu() {
  try {
    if (!chrome.contextMenus) return;
    chrome.contextMenus.removeAll(() => {
      try {
        chrome.contextMenus.create({
          id: "inspecto-open-sidebar",
          title: "Open Inspecto sidebar",
          contexts: ["all"]
        });
      } catch { /* menu is a convenience, never fatal */ }
    });
  } catch { /* not available everywhere */ }
}

if (chrome.contextMenus && chrome.contextMenus.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (!info || info.menuItemId !== "inspecto-open-sidebar") return;
    try {
      if (chrome.sidePanel && chrome.sidePanel.open) {
        await chrome.sidePanel.open({ windowId: tab && tab.windowId });
      } else if (typeof browser !== "undefined" && browser.sidebarAction) {
        await browser.sidebarAction.open();
      }
    } catch { /* popup button is the fallback door */ }
  });
}

// Popup requests: proxy ON (worker probes the gateway first - the
// fail-safe lives in activateProxy) and floating-eye injection.
if (chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || typeof msg.type !== "string") return;
    if (msg.type === "inspecto-proxy-on") {
      activateProxy(null).then(
        () => sendResponse({ ok: true }),
        (e) => sendResponse({ ok: false, error: String((e && e.message) || e) }));
      return true; // async response
    }
    if (msg.type === "inspecto-inject-eye") {
      injectFloatingEyeIntoOpenTabs().then(
        (r) => sendResponse({ ok: true, injected: r.injected }),
        () => sendResponse({ ok: false, injected: 0 }));
      return true;
    }
  });
}

chrome.runtime.onInstalled.addListener(() => {
  setupContextMenu();
  injectFloatingEyeIntoOpenTabs().catch(() => {});
  pollLoop();
});
chrome.runtime.onStartup.addListener(() => {
  setupContextMenu();
  injectFloatingEyeIntoOpenTabs().catch(() => {});
  pollLoop();
});
chrome.alarms.create("bridge-keepalive", { periodInMinutes: 0.5 });
chrome.alarms.create(PROXY_WATCHDOG_ALARM, { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener((alarm) => {
  pollLoop();
  if (alarm && alarm.name === PROXY_WATCHDOG_ALARM) {
    proxyWatchdogTick().catch(() => {});
  }
});

// Popup kill switch: the popup's "Turn proxy OFF" button clears the
// browser settings itself and stamps this storage key; the worker then
// stands down (proxyState off) so the watchdog cannot re-apply the PAC
// behind the owner's back.
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes) => {
    if (changes && changes.inspectoProxyOff) {
      proxyOffInternal("owner popup kill switch").catch(() => {});
    }
  });
}

// v3.2.6 safety rule 1, enforced on EVERY worker start (install,
// browser startup, service-worker wake): proxy off, leftover settings
// cleared, nothing re-applied. Runs before the poll loop starts.
proxyStartupReset().catch(() => {});
injectFloatingEyeIntoOpenTabs().catch(() => {});
pollLoop();
