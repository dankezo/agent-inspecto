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
    ? "PAUSED. Commands are refused with a paused by owner error."
    : "Running. Any agent with a valid token can run code in any open tab.";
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
  $("statusText").textContent = "Relay: " + (cfg.lastStatus || "unknown");
  $("lastEvent").textContent = cfg.lastEvent || "None yet.";
  renderPause(cfg.paused);
  renderProxy(cfg.inspectoProxy, cfg.lastProxyFailsafe);
}

// One Save for everything in the compact popup: relay, token,
// instance label and auto-capture.
$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({
    relayUrl: $("relayUrl").value.trim(),
    token: $("token").value.trim(),
    inspectoInstance: $("instance").value.trim() || "main",
    inspectoAutoCapture: $("autoCapture").checked
  });
  $("statusText").textContent = "Saved. The background worker picks this up within a few seconds.";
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
    relayUrl: $("relayUrl").value.trim() || DEFAULT_RELAY_URL,
    token
  });
  $("statusText").textContent =
    "Token generated and saved. Copy it into your agent (BRIDGE_TOKEN) and start the relay with the same value.";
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
    $("statusText").textContent = "No token yet. Generate one, or paste the token your relay printed.";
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
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = "Copy"; }, 1600);
    $("statusText").textContent = "Token copied. Paste it into your agent config as BRIDGE_TOKEN.";
  } else {
    // Last resort: reveal + select so Ctrl+C works in one step.
    setTokenVisible(true);
    $("token").focus();
    $("token").select();
    btn.textContent = "Copy";
    $("statusText").textContent = "Copy was blocked. The token is shown and selected - press Ctrl+C.";
  }
});

// Main door to the side panel. chrome.sidePanel.open must run inside
// the click's user gesture; the official pattern resolves the active
// tab first, then opens. Firefox has no sidePanel API and uses
// sidebarAction instead. The right-click menu in background.js is
// only the side door.
$("openSidebar").addEventListener("click", async () => {
  try {
    if (chrome.sidePanel && chrome.sidePanel.open) {
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      await chrome.sidePanel.open(tab ? { tabId: tab.id } : {});
      window.close();
      return;
    }
    const sa = (globalThis.browser && globalThis.browser.sidebarAction) ||
               chrome.sidebarAction;
    if (sa && sa.open) {
      await sa.open();
      window.close();
      return;
    }
    $("statusText").textContent = "This browser has no side panel API. Use the Live Console instead.";
  } catch (e) {
    $("statusText").textContent = "Could not open the sidebar: " + ((e && e.message) || e);
  }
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
  $("statusText").textContent = "Proxy cleared. The browser is direct now.";
});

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
  const cfg = await chrome.storage.local.get(["relayUrl"]);
  const base = (cfg.relayUrl || DEFAULT_RELAY_URL).replace(/\/$/, "");
  $("dashLink").href = base + "/dashboard";
  const st = await chrome.storage.local.get(["lastStatus"]);
  if (st.lastStatus && /connected/.test(st.lastStatus)) $("status").classList.add("on");
}
loadStack();
if (!(chrome.sidePanel && chrome.sidePanel.open) &&
    !((globalThis.browser && globalThis.browser.sidebarAction) || chrome.sidebarAction)) {
  $("openSidebar").disabled = true;
  $("openSidebar").title = "This browser has no side panel API";
}
