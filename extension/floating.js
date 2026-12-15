// Floating eye: the living Inspecto eye pinned to the page corner.
// Click it for a status box (relay state, last command, stats,
// pause, Live Console). Drag to move, double-click to shrink.
// Runs in a shadow root so host page CSS cannot touch it and its
// CSS cannot leak out. State comes from chrome.storage.local - the
// same metadata feed the side panel renders; no page data is read.
(function () {
  "use strict";
  if (window.__inspectoFloatingEye) return;
  // Content script and scripting.executeScript run in different
  // isolated worlds, so the window flag alone cannot dedupe - the
  // DOM is shared, check for an existing host element too.
  if (document.getElementById("inspecto-floating-eye")) return;
  window.__inspectoFloatingEye = true;
  if (!/^https?:$/.test(location.protocol)) return;

  /* Counter display cap: anything past 9999 reads "9999+" so a
     lifetime counter never blows out its cell. Display only. */
  function fmtCount(n) {
    var v = Math.floor(Number(n));
    if (!isFinite(v) || v < 0) v = 0;
    return v > 9999 ? "9999+" : String(v);
  }
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var host = null, root = null, els = {};
  var state = {};
  var boxOpen = false;
  var bubbleSeenTs = 0, bubbleTimer = null;

  var CSS = [
    ":host{all:initial}",
    "*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,'Segoe UI',sans-serif}",
    ".wrap{position:fixed;z-index:2147483647;pointer-events:none}",
    ".eye{pointer-events:auto;position:relative;width:72px;height:45px;cursor:grab;",
    "  filter:drop-shadow(0 4px 14px rgba(0,0,0,.55));touch-action:none;user-select:none;",
    "  transition:width .25s cubic-bezier(.34,1.56,.64,1),height .25s cubic-bezier(.34,1.56,.64,1)}",
    ".eye:active{cursor:grabbing}",
    ".wrap.mini .eye{width:36px;height:23px}",
    ".eye.enter{animation:enter .5s cubic-bezier(.34,1.56,.64,1)}",
    "@keyframes enter{from{transform:scale(.4) translateY(14px);opacity:0}}",
    ".sclera{position:absolute;inset:0;overflow:hidden;",
    "  background:radial-gradient(60% 90% at 50% 42%,#f4fff7,#c9e7d2 78%,#9fc7ab);",
    "  border-radius:50%/62% 62% 38% 38%;",
    "  box-shadow:inset 0 0 0 2.5px #052e16,0 0 18px rgba(61,220,151,.35)}",
    ".iris{position:absolute;left:50%;top:50%;width:42%;aspect-ratio:1;border-radius:50%;",
    "  will-change:transform;transform:translate(-50%,-50%);",
    "  background:radial-gradient(circle at 38% 34%,#86efac 0 6%,#22c55e 28%,#15803d 58%,#052e16 100%)}",
    ".galaxy{position:absolute;inset:0;border-radius:50%;opacity:0;transition:opacity .6s ease;pointer-events:none;background-size:cover;background-position:center}",
    ".eye.wand .galaxy{opacity:1}",
    ".veins{position:absolute;inset:0;width:100%;height:100%;opacity:0;transition:opacity .8s ease;pointer-events:none}",
    ".eye.wand .veins{opacity:.5;animation:vein-glow 3.4s ease-in-out infinite}",
    "@keyframes vein-glow{0%,100%{opacity:.32;filter:drop-shadow(0 0 1px rgba(61,220,151,.45))}50%{opacity:.62;filter:drop-shadow(0 0 3px rgba(61,220,151,.9))}}",
    ".pupil{position:absolute;left:50%;top:50%;width:42%;aspect-ratio:1;border-radius:50%;",
    "  background:#020604;transform:translate(-50%,-50%)}",
    ".glint{position:absolute;left:30%;top:22%;width:20%;aspect-ratio:1;border-radius:50%;",
    "  background:rgba(255,255,255,.92)}",
    ".lid{position:absolute;left:-4%;right:-4%;top:-6%;height:112%;background:#04070a;",
    "  border-radius:50%;transform:translateY(-96%);pointer-events:none}",
    ".eye.blink .lid{transition:transform .09s ease-in;transform:translateY(0)}",
    ".eye.unblink .lid{transition:transform .16s ease-out;transform:translateY(-96%)}",
    ".eye.paused .lid{transform:translateY(-40%)}",
    ".eye.paused .iris{filter:grayscale(.6) brightness(.6)}",
    ".eye.offline .iris{filter:grayscale(.85) brightness(.55)}",
    ".eye.running .sclera{box-shadow:inset 0 0 0 2px #052e16,0 0 30px rgba(61,220,151,.75)}",
    ".ring{position:absolute;inset:-7px;border-radius:50%;border:2px solid rgba(61,220,151,.0);pointer-events:none}",
    ".eye.running .ring{animation:ring 1.1s ease-out infinite}",
    "@keyframes ring{0%{border-color:rgba(61,220,151,.65);transform:scale(.92)}",
    "  100%{border-color:rgba(61,220,151,0);transform:scale(1.18)}}",
    ".dot{position:absolute;right:-2px;bottom:-2px;width:13px;height:13px;border-radius:50%;",
    "  background:#3ddc97;border:2px solid #04070a;pointer-events:none}",
    ".eye.offline .dot{background:#e11d48}",
    ".eye.paused .dot{background:#d8a13a}",
    ".box{pointer-events:auto;position:absolute;bottom:calc(100% + 12px);right:0;width:264px;",
    "  background:#04070a;color:#d7e8dc;border:1px solid #1e3a2a;border-radius:10px;",
    "  padding:13px 14px 11px;box-shadow:0 14px 44px rgba(0,0,0,.65);",
    "  opacity:0;transform:translateY(10px) scale(.94);transform-origin:bottom right;",
    "  pointer-events:none;transition:opacity .22s ease,transform .3s cubic-bezier(.34,1.4,.64,1)}",
    ".wrap.flip .box{right:auto;left:0;transform-origin:bottom left}",
    ".wrap.below .box{bottom:auto;top:calc(100% + 12px);transform-origin:top right}",
    ".wrap.flip.below .box{transform-origin:top left}",
    ".box.open{opacity:1;transform:none;pointer-events:auto}",
    ".brand{font-size:10px;letter-spacing:.22em;text-transform:uppercase;color:#3ddc97;font-weight:700}",
    ".status{display:flex;align-items:center;gap:7px;margin-top:5px;font-size:13.5px;",
    "  color:#ecfdf5;font-weight:600;word-break:break-word}",
    ".sdot{flex:none;width:8px;height:8px;border-radius:50%;background:#3ddc97;",
    "  box-shadow:0 0 8px rgba(61,220,151,.8)}",
    ".sdot.off{background:#e11d48;box-shadow:none}",
    ".sdot.pause{background:#d8a13a;box-shadow:none}",
    ".last{margin-top:9px;padding:8px 9px;background:#070d09;border:1px solid #16301f;",
    "  border-radius:6px;font:12px/1.5 ui-monospace,Consolas,monospace;color:#a9cbb4;",
    "  word-break:break-word;max-height:64px;overflow:hidden}",
    ".last b{color:#3ddc97}",
    ".last .err{color:#fda4af}",
    ".stats{display:flex;gap:14px;margin-top:10px}",
    ".stat b{display:block;font-size:16px;color:#ecfdf5;font-weight:650}",
    ".stat span{font-size:9.5px;letter-spacing:.1em;text-transform:uppercase;color:#5f8a6c}",
    ".btns{display:flex;gap:7px;margin-top:12px}",
    "button{flex:1;padding:7px 6px;cursor:pointer;border-radius:6px;border:1px solid #1e3a2a;",
    "  background:#070d09;color:#d7e8dc;font:600 12.5px system-ui,sans-serif}",
    "button:hover{border-color:#3ddc97;color:#ecfdf5}",
    "button.primary{background:#3ddc97;border-color:#3ddc97;color:#04150b;font-weight:700}",
    "button.warn{border-color:#7f1d2d;color:#fda4af}",
    ".foot{display:flex;justify-content:space-between;margin-top:9px;font-size:11px;color:#5f8a6c}",
    ".foot button{flex:none;border:none;background:none;padding:0;color:#5f8a6c;",
    "  font:600 11px system-ui,sans-serif;cursor:pointer}",
    ".foot button:hover{color:#3ddc97}",
    ".bubble{position:absolute;bottom:calc(100% + 14px);right:0;max-width:240px;width:max-content;",
    "  background:rgba(4,10,7,.82);color:#d7e8dc;border:1px solid rgba(61,220,151,.35);",
    "  border-radius:9px;padding:7px 10px;font:12px/1.45 ui-monospace,Consolas,monospace;",
    "  word-break:break-word;pointer-events:none;opacity:0;transform:translateY(6px);",
    "  transition:opacity .3s ease,transform .3s ease;backdrop-filter:blur(3px)}",
    ".bubble b{color:#3ddc97}",
    ".bubble.show{opacity:1;transform:none}",
    ".wrap.flip .bubble{right:auto;left:0}",
    ".wrap.below .bubble{bottom:auto;top:calc(100% + 20px)}",
    ".countbadge{position:absolute;z-index:2;left:-3px;bottom:-3px;min-width:18px;height:16px;white-space:nowrap;",
    "  padding:0 4px;border-radius:0;background:#22c55e;color:#04150b;",
    "  border:2px solid #04070a;font:800 10px/12px system-ui,sans-serif;",
    "  text-align:center;pointer-events:none}",
    "@media (prefers-reduced-motion:reduce){",
    "  .eye,.box,.bubble{transition:none}.eye.enter,.eye.running .ring{animation:none}",
    "  .eye.wand .veins{animation:none;opacity:.35}}"
  ].join("\n");

  function build() {
    host = document.createElement("div");
    host.id = "inspecto-floating-eye";
    root = host.attachShadow({ mode: "closed" });
    var style = document.createElement("style");
    style.textContent = CSS;
    root.appendChild(style);
    var wrap = document.createElement("div");
    wrap.className = "wrap";
    wrap.innerHTML =
      '<div class="bubble" aria-hidden="true"></div>' +
      '<div class="box" role="dialog" aria-label="Agent Inspecto status">' +
      '  <p class="brand">Agent Inspecto</p>' +
      '  <p class="status"><span class="sdot"></span><span class="stext">waiting</span></p>' +
      '  <div class="last">No commands yet.</div>' +
      '  <div class="stats">' +
      '    <div class="stat"><b class="s-count">0</b><span>commands</span></div>' +
      '    <div class="stat"><b class="s-avg">-</b><span>avg latency</span></div>' +
      '    <div class="stat"><b class="s-err">0</b><span>errors</span></div>' +
      "  </div>" +
      '  <div class="btns">' +
      '    <button class="b-pause warn" type="button">Pause agent</button>' +
      '    <button class="b-console primary" type="button">Live Console</button>' +
      "  </div>" +
      '  <div class="foot"><button class="b-shrink" type="button">Shrink eye</button>' +
      '  <button class="b-reset" type="button" title="Reset the command and error counters to 0">Reset counters</button>' +
      '  <button class="b-hide" type="button">Hide eye</button></div>' +
      "</div>" +
      '<div class="eye enter" role="button" tabindex="0" aria-label="Agent Inspecto - click for status, drag to move">' +
      '  <div class="ring"></div><div class="countbadge">0</div><div class="sclera">' +
      '    <svg class="veins" viewBox="0 0 144 90" preserveAspectRatio="none" aria-hidden="true"><g fill="none" stroke="#16a34a" stroke-linecap="round"><path d="M3 50 C14 46 24 52 36 47 C44 44 50 44 56 45" stroke-width="2"/><path d="M20 48 C26 42 34 40 45 34" stroke-width="1.2"/><path d="M30 43 C35 38 41 36 48 35" stroke-width="0.9"/><path d="M24 49 C30 55 38 56 49 60" stroke-width="1.2"/><path d="M141 40 C130 44 120 38 108 43 C100 46 94 46 88 45" stroke-width="2"/><path d="M124 42 C118 48 110 50 99 56" stroke-width="1.2"/><path d="M114 47 C109 52 103 54 96 55" stroke-width="0.9"/><path d="M120 41 C114 35 106 34 95 30" stroke-width="1.2"/><path d="M61 4 C66 12 66 20 68 28" stroke-width="1.1"/><path d="M83 86 C78 78 78 70 76 62" stroke-width="1.1"/></g></svg>' +
      '    <div class="iris"><div class="galaxy"></div><div class="pupil"></div><div class="glint"></div></div>' +
      '    <div class="lid"></div>' +
      '  </div><div class="dot"></div>' +
      "</div>";
    root.appendChild(wrap);
    els = {
      wrap: wrap,
      eye: wrap.querySelector(".eye"),
      iris: wrap.querySelector(".iris"),
      galaxy: wrap.querySelector(".galaxy"),
      box: wrap.querySelector(".box"),
      sdot: wrap.querySelector(".sdot"),
      stext: wrap.querySelector(".stext"),
      last: wrap.querySelector(".last"),
      count: wrap.querySelector(".s-count"),
      avg: wrap.querySelector(".s-avg"),
      err: wrap.querySelector(".s-err"),
      bubble: wrap.querySelector(".bubble"),
      badge: wrap.querySelector(".countbadge"),
      pause: wrap.querySelector(".b-pause"),
      shrink: wrap.querySelector(".b-shrink")
    };
    (document.documentElement || document.body).appendChild(host);
    place();
    wire();
    render();
  }

  function teardown() {
    if (host) host.remove();
    host = null; root = null; els = {}; boxOpen = false;
  }

  // Position: stored as {x,y} top-left in px; default bottom-right.
  function place() {
    if (!els.wrap) return;
    var pos = state.floatingEyePos;
    var w = els.wrap.offsetWidth || 64, h = els.wrap.offsetHeight || 40;
    var x, y;
    if (pos && typeof pos.x === "number") { x = pos.x; y = pos.y; }
    else { x = window.innerWidth - w - 18; y = window.innerHeight - h - 34; }
    x = Math.max(4, Math.min(x, window.innerWidth - w - 4));
    y = Math.max(4, Math.min(y, window.innerHeight - h - 8));
    els.wrap.style.left = x + "px";
    els.wrap.style.top = y + "px";
    els.wrap.classList.toggle("flip", x < 280);
    els.wrap.classList.toggle("below", y < 320);
  }

  function eyeState() {
    if (state.paused) return "paused";
    var s = state.lastStatus || "";
    if (/unreachable|not configured|HTTP/.test(s)) return "offline";
    if (state.agentRunning) return "running";
    return "idle";
  }

  function render() {
    if (!els.eye) return;
    var st = eyeState();
    els.eye.classList.toggle("paused", st === "paused");
    els.eye.classList.toggle("offline", st === "offline");
    els.eye.classList.toggle("running", st === "running");
    var wandOn = Boolean(state.inspectoWandAwake);
    els.eye.classList.toggle("wand", wandOn);
    if (els.galaxy) {
      var gif = "";
      if (wandOn && typeof chrome !== "undefined" && chrome.runtime &&
          chrome.runtime.getURL) {
        gif = "url(" + chrome.runtime.getURL(
          reduced ? "galaxy-iris.png" : "galaxy-iris.gif") + ")";
      }
      if (els.galaxy.style.backgroundImage !== gif) {
        els.galaxy.style.backgroundImage = gif;
      }
    }
    els.wrap.classList.toggle("mini", Boolean(state.floatingEyeMini));
    els.shrink.textContent = state.floatingEyeMini ? "Grow eye" : "Shrink eye";
    els.sdot.className = "sdot" + (st === "offline" ? " off" : st === "paused" ? " pause" : "");
    els.stext.textContent =
      st === "paused" ? "Paused by you" :
      st === "running" ? "Agent working..." :
      st === "offline" ? "Relay unreachable" :
      /connected/.test(state.lastStatus || "") ? "Connected, watching" :
      "Relay: " + (state.lastStatus || "unknown");
    var log = Array.isArray(state.activityLog) ? state.activityLog : [];
    var last = log[log.length - 1];
    if (last) {
      els.last.innerHTML = "";
      var b = document.createElement("b");
      b.textContent = last.action || "command";
      els.last.appendChild(b);
      els.last.appendChild(document.createTextNode(
        " " + (last.params || "") + " - " + (last.latencyMs != null ? last.latencyMs + "ms" : "") + " "));
      var res = document.createElement("span");
      if (!last.ok) res.className = "err";
      res.textContent = (last.ok ? "" : "error: ") + (last.summary || (last.ok ? "done" : "failed"));
      els.last.appendChild(res);
    } else {
      els.last.textContent = state.lastEvent || "No commands yet.";
    }
    var stats = state.activityStats || {};
    els.count.textContent = fmtCount(stats.count);
    els.badge.textContent = fmtCount(stats.count);
    // Live bubble: newest command, updates in place while commands
    // keep coming, fades a few seconds after the last one.
    if (last && last.ts && bubbleSeenTs === 0 &&
        Date.now() - last.ts > 10000 && !state.agentRunning) {
      bubbleSeenTs = last.ts; // stale entry on page load: no bubble
    } else if (last && last.ts && last.ts !== bubbleSeenTs) {
      bubbleSeenTs = last.ts;
      var act = last.action || "command";
      var rest = (last.params ? " " + last.params : "") +
        (last.summary ? " - " + last.summary : "");
      if ((act + rest).length > 110) rest = rest.slice(0, 107 - act.length) + "...";
      els.bubble.innerHTML = "";
      var bb = document.createElement("b");
      bb.textContent = act;
      els.bubble.appendChild(bb);
      els.bubble.appendChild(document.createTextNode(rest));
      els.bubble.classList.add("show");
      if (bubbleTimer) clearTimeout(bubbleTimer);
      bubbleTimer = setTimeout(function () {
        if (!state.agentRunning) els.bubble.classList.remove("show");
      }, 4000);
    } else if (state.agentRunning && last) {
      els.bubble.classList.add("show");
    }
    els.avg.textContent = stats.avgLatencyMs != null ? stats.avgLatencyMs + "ms" : "-";
    els.err.textContent = fmtCount(stats.errors);
    els.pause.textContent = state.paused ? "Resume agent" : "Pause agent";
    els.pause.classList.toggle("warn", !state.paused);
    els.pause.classList.toggle("primary", Boolean(state.paused));
    els.box.classList.toggle("open", boxOpen);
  }

  function wire() {
    var eye = els.eye;
    // Glance after the cursor (same motion language as eye.js).
    var tx = 0, ty = 0, cx = 0, cy = 0, raf = false;
    function apply() {
      els.iris.style.transform = "translate(calc(-50% + " + cx.toFixed(1) +
        "px), calc(-50% + " + cy.toFixed(1) + "px))";
    }
    function tick() {
      cx += (tx - cx) * 0.16; cy += (ty - cy) * 0.16; apply();
      if (Math.abs(tx - cx) > 0.1 || Math.abs(ty - cy) > 0.1) requestAnimationFrame(tick);
      else raf = false;
    }
    document.addEventListener("mousemove", function (ev) {
      if (!els.eye) return;
      var r = eye.getBoundingClientRect();
      if (!r.width) return;
      var dx = ev.clientX - (r.left + r.width / 2);
      var dy = ev.clientY - (r.top + r.height / 2);
      var dist = Math.hypot(dx, dy) || 1;
      var reach = Math.min(1, dist / 420);
      tx = (dx / dist) * r.width * 0.16 * reach;
      ty = (dy / dist) * r.height * 0.16 * reach;
      if (reduced) { cx = tx; cy = ty; apply(); }
      else if (!raf) { raf = true; requestAnimationFrame(tick); }
    }, { passive: true });

    if (!reduced) {
      (function blink() {
        setTimeout(function () {
          if (els.eye && eyeState() !== "paused" && document.visibilityState === "visible") {
            eye.classList.add("blink");
            setTimeout(function () {
              eye.classList.remove("blink");
              eye.classList.add("unblink");
              setTimeout(function () { eye.classList.remove("unblink"); }, 180);
            }, 110);
          }
          blink();
        }, 2400 + Math.random() * 2800);
      })();
    }

    // Drag to move; a press without travel is a click that toggles
    // the box. Double-click shrinks/grows.
    var drag = null;
    eye.addEventListener("pointerdown", function (ev) {
      var r = els.wrap.getBoundingClientRect();
      drag = { sx: ev.clientX, sy: ev.clientY, ox: r.left, oy: r.top, moved: false };
      try { eye.setPointerCapture(ev.pointerId); } catch (e) {}
      ev.preventDefault();
    });
    eye.addEventListener("pointermove", function (ev) {
      if (!drag) return;
      var dx = ev.clientX - drag.sx, dy = ev.clientY - drag.sy;
      if (!drag.moved && Math.hypot(dx, dy) < 5) return;
      drag.moved = true;
      state.floatingEyePos = { x: drag.ox + dx, y: drag.oy + dy };
      place();
    });
    eye.addEventListener("pointerup", function () {
      if (!drag) return;
      if (drag.moved) {
        try { chrome.storage.local.set({ floatingEyePos: state.floatingEyePos }); } catch (e) {}
      } else {
        boxOpen = !boxOpen;
        render();
      }
      drag = null;
    });
    eye.addEventListener("dblclick", function () {
      var mini = !state.floatingEyeMini;
      state.floatingEyeMini = mini;
      try { chrome.storage.local.set({ floatingEyeMini: mini }); } catch (e) {}
      render(); place();
    });
    eye.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault(); boxOpen = !boxOpen; render();
      }
    });
    document.addEventListener("pointerdown", function (ev) {
      if (boxOpen && host && !ev.composedPath().includes(host)) {
        boxOpen = false; render();
      }
    }, true);
    window.addEventListener("resize", place);

    els.pause.addEventListener("click", function () {
      var next = !state.paused;
      state.paused = next;
      try { chrome.storage.local.set({ paused: next }); } catch (e) {}
      render();
    });
    els.wrap.querySelector(".b-console").addEventListener("click", function () {
      var base = (state.relayUrl || "http://127.0.0.1:8791").trim().replace(/([/]+dashboard)+[/]*$/i, "").replace(/[/]+$/, "");
      // Fragment handoff: never sent to the server, dashboard
      // scrubs it from the address bar on load.
      window.open(base + "/dashboard" +
        (state.token ? "#token=" + encodeURIComponent(state.token) : ""),
        "_blank", "noopener");
    });
    els.shrink.addEventListener("click", function () {
      var mini = !state.floatingEyeMini;
      state.floatingEyeMini = mini;
      try { chrome.storage.local.set({ floatingEyeMini: mini }); } catch (e) {}
      render(); place();
    });
    els.wrap.querySelector(".b-reset").addEventListener("click", function (ev) {
      var btn = ev.currentTarget;
      var done = function () {
        btn.textContent = "Reset done";
        setTimeout(function () { btn.textContent = "Reset counters"; }, 1600);
      };
      try {
        var p = chrome.runtime.sendMessage(
          { type: "inspecto-reset-counters" });
        if (p && p.then) p.then(done, function () {
          // Worker unreachable: zero the stored counters directly.
          try { chrome.storage.local.set({ activityStats:
            { count: 0, errors: 0, totalMs: 0, avgLatencyMs: null } }); }
          catch (e) {}
          done();
        }); else done();
      } catch (e) { done(); }
    });
    els.wrap.querySelector(".b-hide").addEventListener("click", function () {
      try { chrome.storage.local.set({ floatingEye: false }); } catch (e) {}
      teardown();
    });
  }

  var KEYS = ["floatingEye", "floatingEyePos", "floatingEyeMini", "paused",
              "lastStatus", "lastEvent", "activityLog", "activityStats",
              "agentRunning", "relayUrl", "token", "inspectoWandAwake"];
  function sync() {
    // Default ON: the eye is the product's face and the owner
    // installed a devtool on purpose. Popup toggle / Hide eye in
    // the box turn it off everywhere instantly.
    var enabled = state.floatingEye !== false;
    if (enabled && !host) build();
    else if (!enabled && host) teardown();
    else if (host) { render(); }
  }
  try {
    chrome.storage.local.get(KEYS, function (cfg) {
      state = cfg || {};
      sync();
    });
    chrome.storage.onChanged.addListener(function (changes, area) {
      if (area !== "local") return;
      var touched = false;
      KEYS.forEach(function (k) {
        if (changes[k]) { state[k] = changes[k].newValue; touched = true; }
      });
      if (touched) sync();
    });
  } catch (e) { /* storage unavailable: stay silent */ }
})();
