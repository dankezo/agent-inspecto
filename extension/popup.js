// Agent Inspecto - popup logic.
// Config lives in chrome.storage.local; the background worker reads the
// same keys on every poll cycle, so changes take effect within seconds.
// Keys: relayUrl, token, paused (global owner pause switch).
// The production relay URL is the built-in default: the field is
// prefilled with it and the worker falls back to it, but it stays fully
// editable (Save stores whatever is in the field).

const DEFAULT_RELAY_URL = "http://127.0.0.1:8791";
const $ = (id) => document.getElementById(id);
// Relay base normalization: users paste the dashboard URL
// (.../bridge/dashboard) as the relay - strip trailing slashes and
// any trailing /dashboard segments so paths never double up
// (.../dashboard/dashboard -> bad token).
function normalizeRelayUrl(u) {
  return String(u || "").trim()
    .replace(/([/]+dashboard)+[/]*$/i, "")
    .replace(/[/]+$/, "");
}



/* Counter display cap: anything past 9999 reads "9999+" so a
   lifetime counter never blows out its cell. Display only - the
   stored number keeps counting. */
function fmtCount(n) {
  var v = Math.floor(Number(n));
  if (!isFinite(v) || v < 0) v = 0;
  return v > 9999 ? "9999+" : String(v);
}

/* Health-at-a-glance state (pure, unit-tested by extraction). */
function healthState(cfg) {
  const c = cfg || {};
  const relay = /connected/i.test(String(c.lastStatus || ""))
    ? "connected" : (c.lastStatus ? "unreachable" : "unknown");
  return {
    relay,
    wand: Boolean(c.inspectoWandAwake),
    proxy: Boolean(c.inspectoProxy && c.inspectoProxy.active),
    proxyLane: (c.inspectoProxy && c.inspectoProxy.lane) || null,
  };
}
const healthCfg = {};
function renderHealth() {
  const h = healthState(healthCfg);
  const set = (id, on, warn, text) => {
    const el = $(id);
    if (!el) return;
    el.classList.toggle("on", Boolean(on));
    el.classList.toggle("warn", Boolean(warn));
    el.querySelector("b").textContent = text;
  };
  set("hRelay", h.relay === "connected", h.relay === "unreachable",
      h.relay === "connected" ? "Connected"
        : h.relay === "unreachable" ? "Unreachable" : "Unknown");
  set("hWand", h.wand, false, h.wand ? "Awake" : "Absent");
  const ux = healthCfg.proxyUx;
  if (ux) {
    set("hProxy", ux.mode === "on", ux.mode === "error",
        ux.healthText);
  } else {
    set("hProxy", h.proxy, false,
        h.proxy ? "On" + (h.proxyLane ? " - " + h.proxyLane : "") : "Off - direct");
  }
}
function flashCopied(btn) {
  if (!btn) return;
  btn.classList.remove("copied-flash");
  void btn.offsetWidth;
  btn.classList.add("copied-flash");
  setTimeout(() => btn.classList.remove("copied-flash"), 550);
}

function renderCounters(stats) {
  var s = stats || {};
  $("popCount").textContent = fmtCount(s.count);
  $("popErrors").textContent = fmtCount(s.errors);
}

function renderPause(paused) {
  $("paused").checked = Boolean(paused);
  $("pauseState").textContent = paused ? "Paused - commands refused." : "Running.";
}

/* Proxy UX state (pure, unit-tested by extraction).
   summary: stored inspectoProxy {active, lane, phase, progress,
   directIp, exitIp, lastError}. One toggle only: flipping ON asks
   Wand (via the relay) to start the gateway, then the worker
   applies the PAC and verifies the exit IP changed; any failure
   rolls back to direct. No manual gateway steps anywhere. */
function proxyUxState(summary) {
  const s = summary || {};
  let phase = s.phase || (s.active ? "on" : "off");
  // A busy phase whose summary stopped updating (worker died
  // mid-flip) must not lock the toggle forever: stale busy = off.
  if ((phase === "starting" || phase === "verifying" ||
       phase === "stopping") && s.updatedAt &&
      Date.now() - s.updatedAt > 120000) {
    phase = s.active ? "on" : "off";
  }
  if (phase === "starting" || phase === "verifying") {
    return { mode: "starting", busy: true,
      headline: "Turning on...",
      statusText: s.progress || "Asking Wand to start the gateway...",
      healthText: "Starting" };
  }
  if (phase === "stopping") {
    return { mode: "stopping", busy: true,
      headline: "Off - direct",
      statusText: s.progress ||
        "Proxy off - direct. Asking Wand to stop the gateway...",
      healthText: "Off - direct" };
  }
  if (s.active) {
    return { mode: "on", busy: false,
      headline: "On" + (s.exitIp ? " - exit IP " + s.exitIp : "") +
        (s.lane ? " (" + s.lane + ")" : ""),
      statusText: s.progress ||
        "Sites see the exit IP" +
        (s.directIp ? " (your normal IP is " + s.directIp + ")" : "") +
        ". Flip off to go direct again.",
      healthText: "On" };
  }
  if (phase === "error" && s.lastError) {
    return { mode: "error", busy: false,
      headline: "Off - direct",
      statusText: s.lastError,
      healthText: "Off - direct" };
  }
  return { mode: "off", busy: false,
    headline: "Off - direct",
    statusText: "Sites see your normal IP. Flip on and Wand starts " +
      "the gateway, then the exit IP is verified for you.",
    healthText: "Off - direct" };
}

/* Before/after IP verdict (pure, unit-tested by extraction).
   tests: {direct:{ip}, gateway:{ip}} - either slot may be absent.
   Returns the lines the IP box shows, verdict last. */
function ipTestVerdict(tests) {
  const t = tests || {};
  const direct = t.direct && t.direct.ip;
  const gateway = t.gateway && t.gateway.ip;
  if (!direct && !gateway) {
    return { lines: [], verdict: "", tone: "" };
  }
  const lines = [];
  if (direct) lines.push("Proxy off (direct): " + direct);
  if (gateway) lines.push("Proxy on (via gateway): " + gateway);
  if (direct && gateway) {
    return direct !== gateway
      ? { lines, tone: "good",
          verdict: "IP changed - the proxy is doing its job." }
      : { lines, tone: "warn",
          verdict: "Same IP both ways - sites still see your normal " +
            "IP. Check the gateway lane is not set to direct." };
  }
  return { lines, tone: "",
    verdict: direct
      ? "Now flip Proxy on and test again - the IP should change."
      : "That is the exit IP sites see. Turn Proxy off and test " +
        "again to compare with your normal IP." };
}

// Last known proxy inputs, so the Test / toggle handlers can
// re-render without re-reading storage each time.
const proxyUi = { summary: null, failsafe: null, ipTests: null };

function renderIpTests() {
  const box = $("proxyIp");
  if (!box) return;
  const v = ipTestVerdict(proxyUi.ipTests);
  box.textContent = "";
  if (!v.lines.length) {
    box.textContent = "IP not tested yet. Flip Proxy on - the exit " +
      "IP is measured and shown here automatically.";
    return;
  }
  for (const line of v.lines) {
    const div = document.createElement("div");
    const split = line.lastIndexOf(": ");
    div.appendChild(document.createTextNode(line.slice(0, split + 2)));
    const num = document.createElement("span");
    num.className = "ipnum";
    num.textContent = line.slice(split + 2);
    div.appendChild(num);
    box.appendChild(div);
  }
  const verdict = document.createElement("div");
  verdict.className = v.tone === "good" ? "verdict-good"
    : v.tone === "warn" ? "verdict-warn" : "";
  verdict.textContent = v.verdict;
  box.appendChild(verdict);
}

function renderProxy(summary, failsafe) {
  const s = summary || {};
  proxyUi.summary = s;
  proxyUi.failsafe = failsafe || null;
  const ux = proxyUxState(s);
  const state = $("proxyState");
  state.textContent = ux.headline;
  state.classList.toggle("on", ux.mode === "on");
  state.classList.toggle("ready", ux.mode === "off");
  const tgl = $("proxyToggle");
  tgl.checked = Boolean(s.active) || ux.mode === "starting";
  tgl.disabled = ux.busy;
  $("proxyGatewayText").textContent = ux.statusText;
  const gw = $("proxyGateway");
  gw.classList.toggle("up", ux.mode === "on");
  gw.classList.toggle("down", ux.mode === "error");
  $("proxyCard").classList.toggle("warn", ux.mode === "error");
  $("proxyFailsafe").textContent = failsafe
    ? "Last auto-off: the gateway stopped answering, so the proxy " +
      "turned itself off and the browser went direct again. (" +
      (failsafe.reason || "") + ")"
    : "";
  healthCfg.inspectoProxy = s;
  healthCfg.proxyUx = ux;
  renderHealth();
  renderIpTests();
  return ux;
}

async function load() {
  const cfg = await chrome.storage.local.get([
    "relayUrl", "token", "paused", "lastStatus", "lastEvent",
    "inspectoInstance", "inspectoAutoCapture", "floatingEye",
    "inspectoProxy", "lastProxyFailsafe", "inspectoIpTests",
    "inspectoAutobuyKill", "inspectoAutobuy",
    "inspectoWandAwake", "inspectoWandIntroDismissed",
    "inspectoUpdateNotice", "activityStats"
  ]);
  $("instance").value = cfg.inspectoInstance || "main";
  $("autoCapture").checked = Boolean(cfg.inspectoAutoCapture);
  $("floatingEye").checked = cfg.floatingEye !== false;
  $("relayUrl").value = normalizeRelayUrl(cfg.relayUrl) || DEFAULT_RELAY_URL;
  $("token").value = cfg.token || "";
  $("statusText").textContent = "Relay: " + (cfg.lastStatus || "unknown");
  $("lastEvent").textContent = cfg.lastEvent || "None yet.";
  renderPause(cfg.paused);
  proxyUi.ipTests = cfg.inspectoIpTests || null;
  renderProxy(cfg.inspectoProxy, cfg.lastProxyFailsafe);
  renderAutobuy(cfg);
  healthCfg.lastStatus = cfg.lastStatus;
  renderWand(cfg.inspectoWandAwake, cfg.inspectoWandIntroDismissed);
  renderUpdateNotice(cfg.inspectoUpdateNotice);
  renderCounters(cfg.activityStats);
  renderHealth();
}

// One Save for everything in the compact popup: relay, token,
// instance label and auto-capture.
$("save").addEventListener("click", async () => {
  const relayUrl = normalizeRelayUrl($("relayUrl").value) || DEFAULT_RELAY_URL;
  $("relayUrl").value = relayUrl;
  await chrome.storage.local.set({
    relayUrl,
    token: $("token").value.trim(),
    inspectoInstance: $("instance").value.trim() || "main",
    inspectoAutoCapture: $("autoCapture").checked
  });
  $("statusText").textContent = "Saved.";
});

// Token flow, both directions. The user is an agent user: either the
// extension mints the token and they copy it into their agent's
// config, or the relay/agent minted it and they paste it above.
// Generate fills the field AND saves immediately, so Copy is the
// only step left. 32 random bytes as hex: relay tokens must not
// contain "@" or ",", hex always passes.
// Show/hide eye. Hidden by default; Generate re-hides after filling
// the field so a fresh secret never sits on screen.
function setTokenVisible(visible) {
  $("token").type = visible ? "text" : "password";
  const eye = $("toggleToken");
  eye.classList.toggle("shown", visible);
  eye.setAttribute("aria-pressed", String(visible));
  eye.setAttribute("aria-label", visible ? "Hide token" : "Show token");
  eye.setAttribute("data-tip", visible ? "Hide the token" : "Show the token");
}
$("toggleToken").addEventListener("click", () => {
  setTokenVisible($("token").type === "password");
});

$("genToken").addEventListener("click", async () => {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const token = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  $("token").value = token;
  setTokenVisible(false);
  await chrome.storage.local.set({
    relayUrl: normalizeRelayUrl($("relayUrl").value) || DEFAULT_RELAY_URL,
    token
  });
  $("statusText").textContent =
    "Token saved - Copy it into your agent.";
});

// Copy, hardened for real Edge popups. The value comes from the field
// variable, never from a selection (a password field's selection does
// not reliably yield its value). The synchronous textarea +
// execCommand path runs FIRST, inside the click gesture: awaiting
// navigator.clipboard first can spend the user activation / popup
// focus, after which the fallback silently copies nothing. The async
// Clipboard API is the second attempt. "Copied" is shown only when a
// path actually reported success.
function copyViaTextarea(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.cssText = "position:fixed;top:0;left:0;width:2em;height:2em;padding:0;border:none;outline:none;box-shadow:none;background:transparent;opacity:0.01;";
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  ta.remove();
  return ok;
}

$("copyToken").addEventListener("click", async () => {
  const token = $("token").value.trim();
  const btn = $("copyToken");
  if (!token) {
    $("statusText").textContent = "No token yet - Generate or paste one.";
    return;
  }
  let ok = copyViaTextarea(token);
  if (!ok && navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(token);
      ok = true;
    } catch { ok = false; }
  }
  if (ok) {
    flashCopied(btn);
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = "Copy"; }, 1600);
    $("statusText").textContent = "Token copied.";
  } else {
    // Last resort: reveal + select so Ctrl+C works in one step.
    setTokenVisible(true);
    $("token").focus();
    $("token").select();
    btn.textContent = "Copy";
    $("statusText").textContent = "Copy blocked - token shown, press Ctrl+C.";
  }
});


// Gen Prompt: one copy-ready prompt the owner pastes to ANY agent.
// It carries installation steps, the relay URL, the CURRENT token,
// instance names, a commands overview and the full-access note, so
// the receiving agent can set itself up and start working with no
// further questions. The same builder text ships in the relay
// dashboard and in Inspecto Wand (inspecto_setup.pyw) - keep the
// three copies identical; tests/ext/test_extension.js diffs the
// popup and dashboard outputs byte for byte.
//
// Freshness contract: the token/relay/instance are re-read from
// chrome.storage.local at click time, never from a value cached at
// popup load. A field the owner has edited since load (dirty) wins
// over storage - that edit is the owner's current intent - and the
// resolved values are saved back, so what the prompt carries is
// exactly what the extension will use. With no relay/token
// configured the prompt carries clearly-marked placeholders plus
// setup instructions instead of inventing values. The token is
// never logged.
function genPrompt(opts) {
  const o = opts || {};
  const relay = String(o.relayUrl || "").trim().replace(/[/]+$/, "");
  const token = String(o.token || "").trim();
  const instance = String(o.instance || "").trim() || "main";
  const wand = String(o.wandInstance || "").trim() || "companion-main";
  const when = String(o.generatedAt || "").trim();
  const relayShown = relay || "<PASTE_RELAY_URL>";
  const tokenShown = token || "<PASTE_TOKEN>";
  const lines = [
    "You now have full access to my browser and machine through Agent Inspecto + Inspecto Wand. Set yourself up end to end and start using it - do not ask me technical questions.",
    "",
    "FULL ACCESS - READ FIRST",
    "- The token below is full access: run JS in any open tab with my live signed-in sessions, read network traffic and cookies, intercept requests, and (via Wand) run commands and touch files on my machine inside its work folder. There is no per-site gate.",
    "- Treat the token as a password: never log it, commit it, or share it. If a command says the companion is locked by owner, stop and tell me - that is my Lock companion switch. An \"emergency stop\" error means I stopped that job once; it is not a lock, ask me before retrying.",
    "- Only touch tabs, sites and files the current task needs. Prefer read-only probes; restore anything you change.",
    "- Cookie jar rule: session cookies are bearer credentials that do not age like passwords - they replay my login until expiry or server-side revocation. Read cookie metadata by default; export values only when the task truly needs one (cookies reveal + confirmSessionExport), never collect the whole jar, never log or share a session value. Netlog/HAR/storage redact session material by default for the same reason.",
    "",
    "CONNECTION" + (when ? " (generated " + when + " - if setup fails with 401, ask me to press Gen Prompt again; the token may have rotated)" : ""),
    "Relay URL: " + relayShown,
    "Token: " + tokenShown,
    "Browser instance: " + instance,
    "Wand instance: " + wand,
    "Auth: header \"X-Bridge-Token: <token>\" on every relay request.",
    ""
  ];
  if (!relay || !token) {
    lines.push(
      "SETUP NEEDED - NO " + (!relay && !token ? "RELAY/TOKEN" : !relay ? "RELAY" : "TOKEN") + " CONFIGURED YET",
      "The <PASTE_...> placeholders above are not real values. Before anything else, help me create them:",
      "1. Token: open the Agent Inspecto popup and press Generate (or dashboard Tokens tab -> Add token). The same token must live in the extension, the relay and Wand.",
      "2. Relay: use my existing relay URL (check the popup Relay field), or self-host it: clone https://github.com/dankezo/agent-inspecto and run BRIDGE_TOKEN=<token> python3 relay/server.py - expose it over https if you are not on my machine.",
      "3. Then ask me to press Gen Prompt again so you get this prompt with the live values filled in. Do not invent a token or a relay URL.",
      ""
    );
  }
  lines.push(
    "INSTALLATION",
    "1. Relay: if nothing answers at the relay URL, clone https://github.com/dankezo/agent-inspecto and run: BRIDGE_TOKEN=" + tokenShown + " python3 relay/server.py (keep it running in the background). If it answers, skip this step.",
    "2. Extension: load Agent Inspecto in my Chrome/Edge (store build, or the unpacked extension/ folder from the repo with developer mode on), open its popup, paste the relay URL and token above, set Instance to " + instance + ", press Save, and confirm the popup says connected. If you cannot control my browser, give me exactly those clicks and nothing else.",
    "3. Wand (machine hands): install from https://github.com/dankezo/inspecto-wand (Setup-Inspecto-Wand.bat or InspectoWand.exe), paste the same relay URL and token, pick a work folder, press CONNECT. Skip if the dashboard already shows a companion instance awake.",
    "4. MCP (if your client supports it): register this server, then reload it:",
    "   {\"mcpServers\":{\"agent-inspecto\":{\"command\":\"npx\",\"args\":[\"-y\",\"-p\",\"agent-inspecto\",\"agent-inspecto-mcp\"],\"env\":{\"BRIDGE_URL\":\"" + relayShown + "\",\"BRIDGE_TOKEN\":\"" + tokenShown + "\"}}}}",
    "5. Verify: BRIDGE_URL=" + relayShown + " BRIDGE_TOKEN=" + tokenShown + " npx -y agent-inspecto tabs",
    "   (or POST " + relayShown + "/cmd with {\"type\":\"tabs\"}). Report one line: connected, how many tabs you see, and which instances. Fix failures yourself first; come back only with the exact error and the one click you need.",
    "",
    "COMMANDS OVERVIEW",
    "- REST: POST " + relayShown + "/cmd {\"type\":..., \"instance\":\"" + instance + "\", ...} returns {\"id\":...}; GET " + relayShown + "/result/<id>?wait=25 waits for the result. GET " + relayShown + "/sessions lists live instances.",
    "- Browser types: eval (async JS in the page, return a JSON value), tabs, tabs_create, snapshot, netlog_start/netlog_stop/netlog, consolelog, intercept, cookies/cookie_set/cookie_delete, storage, har, sysinfo. Target a tab by originPattern, tabId or urlSubstring.",
    "- Machine types (Wand - route with \"instance\":\"" + wand + "\"): companion_exec, companion_job, companion_file, companion_lab, companion_sysinfo, companion_proxy.",
    "- MCP tools mirror these: run_page_js, replay_via_fetch, netlog, consolelog, cookies, tabs, tabs_create, snapshot.",
    "- Full guide: AGENT_GUIDE.md in the agent-inspecto repo."
  );
  return lines.join("\n");
}

// Pure resolver for the freshness contract above (unit-tested).
// stored: fresh chrome.storage.local read at click time.
// fields: current popup field values. dirty: which fields the
// owner edited since load. Edited fields win; untouched fields
// take the fresh stored value, so a token rotated elsewhere while
// the popup sat open is the one the prompt carries.
function resolvePromptInputs(stored, fields, dirty) {
  const s = stored || {}, f = fields || {}, d = dirty || {};
  const pick = (key, storedVal) => d[key]
    ? String(f[key] || "").trim()
    : String(storedVal || "").trim();
  return {
    relayUrl: normalizeRelayUrl(pick("relayUrl", s.relayUrl)),
    token: pick("token", s.token),
    instance: pick("instance", s.inspectoInstance) || "main"
  };
}

// Dirty tracking for the freshness contract: a field edited since
// load is the owner's current intent and wins over storage.
const promptDirty = { relayUrl: false, token: false, instance: false };
for (const id of Object.keys(promptDirty)) {
  $(id).addEventListener("input", () => { promptDirty[id] = true; });
}

$("genPrompt").addEventListener("click", async () => {
  const btn = $("genPrompt");
  // Live re-read at click time - never the values from popup load.
  const stored = await chrome.storage.local.get(
    ["relayUrl", "token", "inspectoInstance"]);
  const resolved = resolvePromptInputs(stored, {
    relayUrl: $("relayUrl").value,
    token: $("token").value,
    instance: $("instance").value
  }, promptDirty);
  // Reflect + persist exactly what the prompt carries. An empty
  // relay stays empty (placeholder prompt), it is not silently
  // replaced with the built-in default.
  $("relayUrl").value = resolved.relayUrl;
  $("token").value = resolved.token;
  $("instance").value = resolved.instance;
  for (const id of Object.keys(promptDirty)) promptDirty[id] = false;
  await chrome.storage.local.set({
    relayUrl: resolved.relayUrl,
    token: resolved.token,
    inspectoInstance: resolved.instance
  });
  const prompt = genPrompt({
    relayUrl: resolved.relayUrl,
    token: resolved.token,
    instance: resolved.instance,
    generatedAt: new Date().toISOString()
  });
  let ok = copyViaTextarea(prompt);
  if (!ok && navigator.clipboard && navigator.clipboard.writeText) {
    try { await navigator.clipboard.writeText(prompt); ok = true; }
    catch { ok = false; }
  }
  if (ok) {
    flashCopied(btn);
    btn.textContent = "Copied - paste to your agent";
    setTimeout(() => { btn.textContent = "Gen Prompt"; }, 2200);
    $("statusText").textContent = resolved.relayUrl && resolved.token
      ? "Agent prompt copied - paste it to any agent."
      : "Prompt copied with setup placeholders - no " +
        (!resolved.token ? "token" : "relay") + " configured yet.";
  } else {
    $("statusText").textContent = "Copy blocked - try again.";
  }
});

$("floatingEye").addEventListener("change", async () => {
  const on = $("floatingEye").checked;
  await chrome.storage.local.set({ floatingEye: on });
  if (on) {
    // Tabs opened before install/reload never got the content script;
    // ask the worker to inject the eye into every open tab now.
    try {
      const r = await chrome.runtime.sendMessage({ type: "inspecto-inject-eye" });
      $("statusText").textContent = r && r.ok
        ? "Floating eye on (" + r.injected + " tabs)."
        : "Floating eye on.";
    } catch {
      $("statusText").textContent = "Floating eye on.";
    }
  } else {
    $("statusText").textContent = "Floating eye off.";
  }
});

$("openVault").addEventListener("click", async () => {
  try {
    await chrome.tabs.create(
      { url: chrome.runtime.getURL("vault.html") });
    window.close();
  } catch (e) {
    $("statusText").textContent = "Vault page could not open: " +
      String((e && e.message) || e);
  }
});

$("openSidebar").addEventListener("click", async () => {
  try {
    if (chrome.sidePanel && chrome.sidePanel.open) {
      const win = await chrome.windows.getCurrent();
      await chrome.sidePanel.open({ windowId: win.id });
      $("statusText").textContent = "Sidebar opened.";
    } else if (typeof browser !== "undefined" && browser.sidebarAction) {
      await browser.sidebarAction.open();
      $("statusText").textContent = "Sidebar opened.";
    } else {
      $("statusText").textContent =
        "No sidebar API in this browser.";
    }
  } catch (e) {
    $("statusText").textContent = "Sidebar could not open: " +
      String((e && e.message) || e) + " - right-click a page and pick Open Inspecto sidebar.";
  }
});

$("paused").addEventListener("change", async () => {
  await chrome.storage.local.set({ paused: $("paused").checked });
  renderPause($("paused").checked);
});

// One proxy toggle, no manual steps. ON: the worker orchestrates
// everything (Wand starts the gateway via the relay, PAC applied,
// exit IP verified changed) and paints progress into storage; any
// failure rolls back to direct and the one-line reason lands here.
// OFF: clear the browser proxy settings from the popup itself
// first (direct immediately, even if the worker is asleep), stamp
// the kill key so the worker stands down, then let the worker ask
// Wand to stop the gateway best-effort.
$("proxyToggle").addEventListener("change", async () => {
  const tgl = $("proxyToggle");
  if (!tgl.checked) {
    try { await chrome.proxy.settings.clear({ scope: "regular" }); } catch { /* best effort */ }
    try {
      await chrome.privacy.network.webRTCIPHandlingPolicy.clear({ scope: "regular" });
    } catch { /* not available everywhere */ }
    const offSummary = { active: false, lane: null, gatewayHealthy: false,
      phase: "stopping",
      progress: "Proxy off - direct. Asking Wand to stop the gateway...",
      updatedAt: Date.now() };
    await chrome.storage.local.set({
      inspectoProxyOff: Date.now(),
      inspectoProxy: offSummary
    });
    renderProxy(offSummary, proxyUi.failsafe);
    $("statusText").textContent =
      "Proxy off - browser direct, sites see your normal IP.";
    let resp = null;
    try { resp = await chrome.runtime.sendMessage({ type: "inspecto-proxy-off" }); }
    catch { resp = null; }
    const cfg = await chrome.storage.local.get(
      ["inspectoProxy", "lastProxyFailsafe"]);
    renderProxy(cfg.inspectoProxy || { active: false, phase: "off" },
                cfg.lastProxyFailsafe);
    if (resp && resp.ok && resp.companionOff === false) {
      $("statusText").textContent =
        "Proxy off - direct. (Gateway stop not confirmed: " +
        (resp.companionError || "Wand unreachable") + ")";
    }
    return;
  }
  tgl.disabled = true;
  $("proxyState").textContent = "Turning on...";
  $("proxyGatewayText").textContent = "Asking Wand to start the gateway...";
  let resp = null;
  try { resp = await chrome.runtime.sendMessage({ type: "inspecto-proxy-on" }); }
  catch { resp = null; }
  const cfg = await chrome.storage.local.get(
    ["inspectoProxy", "lastProxyFailsafe", "inspectoIpTests"]);
  proxyUi.ipTests = cfg.inspectoIpTests || proxyUi.ipTests;
  if (resp && resp.ok) {
    renderProxy(cfg.inspectoProxy ||
      { active: true, phase: "on", exitIp: resp.exitIp,
        directIp: resp.directIp, lane: resp.lane },
      cfg.lastProxyFailsafe);
    $("statusText").textContent = "Proxy on - exit IP " +
      (resp.exitIp || "measured") +
      (resp.directIp ? " (was " + resp.directIp + ")" : "") + ".";
  } else {
    const reason = (resp && resp.error) ||
      "the worker did not answer - reopen the popup and try again";
    renderProxy(cfg.inspectoProxy ||
      { active: false, phase: "error", lastError: reason },
      cfg.lastProxyFailsafe);
    tgl.checked = false;
    tgl.disabled = false;
    $("statusText").textContent = "Proxy stayed off - " + reason;
  }
});

// Test my IP: the worker measures it (its fetches honour the browser
// proxy settings, so this is the IP sites see for the whole browser).
// The result is filed under direct/gateway by the worker's own proxy
// state, and kept in storage so before/after survives closing the
// popup between flips.
$("testIp").addEventListener("click", async () => {
  const btn = $("testIp");
  btn.disabled = true;
  btn.textContent = "Testing...";
  let resp = null;
  try { resp = await chrome.runtime.sendMessage({ type: "inspecto-egress-ip" }); }
  catch { resp = null; }
  btn.disabled = false;
  btn.textContent = "Test my IP";
  const ip = resp && typeof resp.ip === "string" ? resp.ip.trim() : "";
  if (!resp || resp.ok !== true || !/^[0-9a-fA-F:.]+$/.test(ip)) {
    $("proxyIp").textContent = proxyUi.summary && proxyUi.summary.active
      ? "Could not measure the IP - the gateway or its exit may be " +
        "down. The safety net will turn the proxy off and go direct; " +
        "then test again."
      : "Could not measure the IP - check the internet connection " +
        "and test again.";
    return;
  }
  const slot = resp.proxyActive ? "gateway" : "direct";
  proxyUi.ipTests = { ...(proxyUi.ipTests || {}),
                      [slot]: { ip, at: Date.now() } };
  await chrome.storage.local.set({ inspectoIpTests: proxyUi.ipTests });
  renderIpTests();
  $("statusText").textContent = resp.proxyActive
    ? "Exit IP via gateway: " + ip
    : "Your normal IP (direct): " + ip;
});

// Live repaint while this popup is open: orchestration progress
// (inspectoProxyProgress), a failsafe trip, or an agent flipping
// the proxy all land in storage - never show a stale state.
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.inspectoProxyProgress && !changes.inspectoProxy) {
      const prog = changes.inspectoProxyProgress.newValue;
      if (prog && prog.text) {
        $("proxyGatewayText").textContent = prog.text;
        if (prog.phase === "starting" || prog.phase === "verifying") {
          $("proxyState").textContent = "Turning on...";
        }
      }
      return;
    }
    if (changes.inspectoProxy || changes.lastProxyFailsafe) {
      chrome.storage.local.get(
        ["inspectoProxy", "lastProxyFailsafe", "inspectoIpTests"],
        (cfg) => {
          proxyUi.ipTests = cfg.inspectoIpTests || proxyUi.ipTests;
          renderProxy(cfg.inspectoProxy, cfg.lastProxyFailsafe);
        });
    }
  });
}

load();

// v3: stack line + dashboard link
function detectStackLine() {
  const ua = navigator.userAgent || "";
  let browser = "unknown browser";
  if (/Edg\//.test(ua)) browser = "Edge";
  else if (/Firefox\//.test(ua)) browser = "Firefox";
  else if (/Chrome\//.test(ua)) browser = "Chrome";
  else if (/Safari\//.test(ua)) browser = "Safari";
  const engine = /Firefox\//.test(ua) ? "Gecko" : (/Safari\//.test(ua) && !/Chrome\//.test(ua) ? "WebKit" : "Blink");
  const cdp = Boolean(chrome.debugger) && engine === "Blink";
  return browser + " - " + engine + " - CDP " + (cdp ? "full" : "limited");
}
async function loadStack() {
  try { $("stackLine").textContent = detectStackLine(); } catch { $("stackLine").textContent = "unknown stack"; }
  const cfg = await chrome.storage.local.get(["relayUrl", "token"]);
  const base = normalizeRelayUrl(cfg.relayUrl) || DEFAULT_RELAY_URL;
  // Token rides in the URL fragment: browsers never send fragments
  // to a server, and the dashboard scrubs it from the address bar.
  $("dashLink").href = base + "/dashboard" +
    (cfg.token ? "#token=" + encodeURIComponent(cfg.token) : "");
  const st = await chrome.storage.local.get(["lastStatus"]);
  if (st.lastStatus && /connected/.test(st.lastStatus)) $("status").classList.add("on");
}
loadStack();

// ---- House additions on the baseline popup: auto-buy kill switch,
// Wand intro/status, galaxy iris while Wand is connected. ----
function renderAutobuy(cfg) {
  const kill = Boolean(cfg && cfg.inspectoAutobuyKill);
  const rules = (cfg && cfg.inspectoAutobuy) || [];
  const active = rules.filter((r) => r.enabled).length;
  $("autobuyKill").checked = kill;
  $("autobuyState").textContent = kill
    ? "Killed. No auto-buy rule can run."
    : "Armed. " + active + " of " + rules.length +
      " rule(s) enabled, inside their approved spec only.";
}
$("autobuyKill").addEventListener("change", async (e) => {
  await chrome.storage.local.set({ inspectoAutobuyKill: e.target.checked });
  renderAutobuy(await chrome.storage.local.get(
    ["inspectoAutobuyKill", "inspectoAutobuy"]));
});

// Wand intro row state: pitch only while Wand is absent and the owner
// has not dismissed it. Connected collapses the pitch to status and
// wakes the galaxy in the iris.
function wandIntroState(awake, dismissed) {
  if (awake) return "connected";
  if (dismissed) return "dismissed";
  return "pitch";
}
function renderWand(awake, dismissed) {
  document.body.classList.toggle("wand-awake", Boolean(awake));
  const galaxyImg = document.querySelector(".eye .galaxy");
  if (galaxyImg) {
    const reduced = window.matchMedia(
      "(prefers-reduced-motion: reduce)").matches;
    galaxyImg.setAttribute("href",
      reduced ? "galaxy-iris.png" : "galaxy-iris.gif");
  }
  healthCfg.inspectoWandAwake = Boolean(awake);
  renderHealth();
  const row = $("wandIntro");
  if (row) row.classList.toggle("show",
    wandIntroState(awake, dismissed) === "pitch");
  const st = $("wandStatus");
  if (st) st.classList.toggle("show", Boolean(awake));
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = { wandIntroState, healthState, genPrompt, resolvePromptInputs,
                     proxyUxState, ipTestVerdict };
}
const wandIntroX = $("wandIntroX");
if (wandIntroX) wandIntroX.addEventListener("click", async () => {
  await chrome.storage.local.set({ inspectoWandIntroDismissed: true });
  renderWand(false, true);
});
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.inspectoWandAwake || changes.inspectoWandIntroDismissed) {
      chrome.storage.local.get(
        ["inspectoWandAwake", "inspectoWandIntroDismissed"],
        (cfg) => renderWand(cfg.inspectoWandAwake,
                             cfg.inspectoWandIntroDismissed));
    }
  });
}

// Counter reset: the background worker zeroes activityStats inside
// its activity queue (no in-flight command can resurrect the old
// totals); sidebar + floating eye repaint from storage.onChanged.
const resetCountersBtn = $("resetCounters");
if (resetCountersBtn) resetCountersBtn.addEventListener("click", async () => {
  try {
    await chrome.runtime.sendMessage({ type: "inspecto-reset-counters" });
  } catch {
    await chrome.storage.local.set({ activityStats:
      { count: 0, errors: 0, totalMs: 0, avgLatencyMs: null } });
  }
  renderCounters(null);
  resetCountersBtn.textContent = "Reset done";
  setTimeout(() => { resetCountersBtn.textContent = "Reset"; }, 1600);
});
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.activityStats)
      renderCounters(changes.activityStats.newValue || null);
  });
}

// Update banner: shown only when version_check stored a notice
// (inspectoUpdateNotice). Text via textContent - notes come from the
// relay manifest, never injected as HTML. Download link only for
// https zip URLs.
function renderUpdateNotice(notice) {
  const banner = $("updateBanner");
  if (!banner) return;
  const show = Boolean(notice && notice.latest);
  banner.classList.toggle("show", show);
  if (!show) return;
  const txt = $("updateText");
  if (txt) {
    txt.textContent = "";
    const b = document.createElement("b");
    b.textContent = notice.belowMin
      ? "Update required: v" + notice.latest
      : "Update available: v" + notice.latest;
    txt.appendChild(b);
    txt.appendChild(document.createTextNode(
      " (you have v" + (notice.current || "?") + ")" +
      (notice.notes ? " - " + notice.notes : "")));
  }
  const link = $("updateLink");
  if (link) {
    const ok = /^https:\/\//i.test(String(notice.zipUrl || ""));
    link.style.display = ok ? "" : "none";
    if (ok) link.href = notice.zipUrl;
  }
}
if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.inspectoUpdateNotice) {
      renderUpdateNotice(changes.inspectoUpdateNotice.newValue || null);
    }
  });
}
