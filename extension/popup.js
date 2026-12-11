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
    "inspectoInstance", "inspectoAutoCapture", "floatingEye",
    "inspectoProxy", "lastProxyFailsafe"
  ]);
  $("instance").value = cfg.inspectoInstance || "main";
  $("autoCapture").checked = Boolean(cfg.inspectoAutoCapture);
  $("floatingEye").checked = cfg.floatingEye !== false;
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


// Copy agent setup: one lean prompt the user pastes to any agent.
// It carries the current relay + token (minting one first if the
// field is empty) so the agent can do everything itself; the user
// never has to understand the plumbing.
function agentSetupPrompt(relayUrl, token) {
  return [
    "Set up Agent Inspecto for me, end to end. Do not ask me technical questions.",
    "",
    "Relay URL: " + relayUrl,
    "Token: " + token,
    "",
    "1. Relay: if nothing answers at the relay URL, get it from",
    "   https://github.com/dankezo/agent-inspecto (clone, or the relay zip",
    "   from Releases) and run:  BRIDGE_TOKEN=" + token + " python3 relay/server.py",
    "   Keep it running in the background.",
    "2. MCP: register this server in your own config, then reload it:",
    '   {"mcpServers":{"agent-inspecto":{"command":"npx","args":["-y","-p","agent-inspecto","agent-inspecto-mcp"],',
    '   "env":{"BRIDGE_URL":"' + relayUrl + '","BRIDGE_TOKEN":"' + token + '"}}}}',
    "3. Extension:",
    "   - If you have browser or computer-use control of my machine, do it",
    "     all yourself: open the browser extensions page, enable developer",
    "     mode, load the unpacked extension/ folder from the repo (or the",
    "     release zip), open the Inspecto popup, paste the relay URL and",
    "     token above, click Save, and confirm the popup says connected.",
    "     I should not have to touch anything.",
    "   - Only if you have no browser/computer use, tell me exactly these",
    "     2 steps and nothing else: (a) load the Inspecto extension from",
    "     the repo/release zip in my browser, (b) open its popup, paste",
    "     the relay URL and token above, click Save.",
    "4. Verify with the tabs tool (or: BRIDGE_URL=" + relayUrl +
      " BRIDGE_TOKEN=" + token + " npx -y agent-inspecto tabs).",
    "   When it lists my open tabs, report one line: connected, plus how",
    "   many tabs you can see. If it fails, fix it yourself first; only",
    "   come back to me with the exact error and the one click you need."
  ].join("\n");
}

$("copySetup").addEventListener("click", async () => {
  const btn = $("copySetup");
  const relayUrl = $("relayUrl").value.trim() || DEFAULT_RELAY_URL;
  let token = $("token").value.trim();
  if (!token) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    token = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    $("token").value = token;
    setTokenVisible(false);
  }
  await chrome.storage.local.set({ relayUrl, token });
  const prompt = agentSetupPrompt(relayUrl, token);
  let ok = copyViaTextarea(prompt);
  if (!ok && navigator.clipboard && navigator.clipboard.writeText) {
    try { await navigator.clipboard.writeText(prompt); ok = true; }
    catch { ok = false; }
  }
  if (ok) {
    btn.textContent = "Copied - paste to your agent";
    setTimeout(() => { btn.textContent = "Copy agent setup"; }, 2200);
    $("statusText").textContent =
      "Setup prompt copied with your relay and token. Paste it to any agent - it does the rest.";
  } else {
    $("statusText").textContent = "Copy was blocked. Try again, or copy the token and relay by hand.";
  }
});

$("floatingEye").addEventListener("change", async () => {
  await chrome.storage.local.set({ floatingEye: $("floatingEye").checked });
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
  const cfg = await chrome.storage.local.get(["relayUrl", "token"]);
  const base = (cfg.relayUrl || DEFAULT_RELAY_URL).replace(/\/$/, "");
  // Token rides in the URL fragment: browsers never send fragments
  // to a server, and the dashboard scrubs it from the address bar.
  $("dashLink").href = base + "/dashboard" +
    (cfg.token ? "#token=" + encodeURIComponent(cfg.token) : "");
  const st = await chrome.storage.local.get(["lastStatus"]);
  if (st.lastStatus && /connected/.test(st.lastStatus)) $("status").classList.add("on");
}
loadStack();
