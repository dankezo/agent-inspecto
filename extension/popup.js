// Agent Inspecto - popup logic.
// Config lives in chrome.storage.local; the background worker reads the
// same keys on every poll cycle, so changes take effect within seconds.
// Keys: relayUrl, token, paused (global owner pause switch).
// The production relay URL is the built-in default: the field is
// prefilled with it and the worker falls back to it, but it stays fully
// editable (Save stores whatever is in the field).

const DEFAULT_RELAY_URL = "http://127.0.0.1:8791";
const $ = (id) => document.getElementById(id);

function renderPause(paused) {
  $("paused").checked = Boolean(paused);
  $("pauseState").textContent = paused
    ? "State: PAUSED. Commands will be refused with a paused by owner error."
    : "State: running. Any agent with a valid token can run code in any open tab.";
}

function renderProxy(summary, failsafe) {
  const s = summary || {};
  let text;
  if (!s.active) {
    text = "Proxy: OFF (browser is direct)";
  } else if (s.lane) {
    text = "Proxy: ON - lane " + s.lane + " - gateway " +
      (s.gatewayHealthy ? "healthy" : "health STALE (turning direct)");
  } else {
    text = "Proxy: ON - gateway " +
      (s.gatewayHealthy ? "healthy" : "health STALE (turning direct)");
  }
  $("proxyState").textContent = text;
  $("proxyFailsafe").textContent = failsafe
    ? "Auto-off " + (failsafe.at || "") + ": " + (failsafe.reason || "")
    : "";
}

async function load() {
  const cfg = await chrome.storage.local.get([
    "relayUrl", "token", "paused", "lastStatus", "lastEvent",
    "inspectoInstance", "inspectoAutoCapture",
    "inspectoProxy", "lastProxyFailsafe"
  ]);
  $("instance").value = cfg.inspectoInstance || "main";
  $("autoCapture").checked = Boolean(cfg.inspectoAutoCapture);
  $("relayUrl").value = cfg.relayUrl || DEFAULT_RELAY_URL;
  $("token").value = cfg.token || "";
  $("status").textContent = "Relay: " + (cfg.lastStatus || "unknown");
  $("lastEvent").textContent = cfg.lastEvent || "None yet.";
  renderPause(cfg.paused);
  renderProxy(cfg.inspectoProxy, cfg.lastProxyFailsafe);
}

$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({
    relayUrl: $("relayUrl").value.trim(),
    token: $("token").value.trim()
  });
  $("status").textContent = "Saved. The background worker picks this up within a few seconds.";
});

$("paused").addEventListener("change", async () => {
  await chrome.storage.local.set({ paused: $("paused").checked });
  renderPause($("paused").checked);
});

// v3.2.6: the owner's emergency brake. Clears the browser proxy
// settings from the popup itself (immediate, no worker round-trip),
// then stamps the kill key so the background worker stands down and
// its watchdog cannot re-apply the PAC.
$("proxyOff").addEventListener("click", async () => {
  try { await chrome.proxy.settings.clear({ scope: "regular" }); } catch { /* reported below */ }
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.clear({ scope: "regular" });
  } catch { /* not available everywhere */ }
  const offSummary = { active: false, lane: null, gatewayHealthy: false, updatedAt: Date.now() };
  await chrome.storage.local.set({
    inspectoProxyOff: Date.now(),
    inspectoProxy: offSummary
  });
  renderProxy(offSummary, null);
  $("status").textContent = "Proxy cleared. The browser is direct now.";
});

$("saveInstance").addEventListener("click", async () => {
  await chrome.storage.local.set({
    inspectoInstance: $("instance").value.trim() || "main",
    inspectoAutoCapture: $("autoCapture").checked
  });
  $("status").textContent = "Instance settings saved.";
});

load();

// v3: stack line + dashboard link
function detectStackLine() {
  const ua = navigator.userAgent || "";
  let browser = "unknown browser";
  if (/Edg\//.test(ua)) browser = "Microsoft Edge";
  else if (/Firefox\//.test(ua)) browser = "Firefox";
  else if (/Chrome\//.test(ua)) browser = "Chrome";
  else if (/Safari\//.test(ua)) browser = "Safari";
  const engine = /Firefox\//.test(ua) ? "Gecko" : (/Safari\//.test(ua) && !/Chrome\//.test(ua) ? "WebKit" : "Blink");
  const cdp = Boolean(chrome.debugger) && engine === "Blink";
  return "stack: " + browser + " - " + engine + " - CDP " + (cdp ? "full" : "limited (scripting route)");
}
async function loadStack() {
  try { $("stackLine").textContent = detectStackLine(); } catch { $("stackLine").textContent = "stack: unknown"; }
  const cfg = await chrome.storage.local.get(["relayUrl"]);
  const base = (cfg.relayUrl || DEFAULT_RELAY_URL).replace(/\/$/, "");
  $("dashLink").href = base + "/dashboard";
  const st = await chrome.storage.local.get(["lastStatus"]);
  if (st.lastStatus && /connected/.test(st.lastStatus)) $("status").classList.add("on");
}
loadStack();
