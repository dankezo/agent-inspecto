// Side panel page: living eye on top, real activity stream below.
// Data comes from chrome.storage.local, written by the background
// worker after every executed command - no invented numbers.
(function () {
  "use strict";
  var eyeCtl = window.InspectoEye.init(
    document.getElementById("eye"), document.getElementById("iris"));
  var statusEl = document.getElementById("status");
  var statusText = document.getElementById("statusText");
  var logEl = document.getElementById("log");
  var KEYS = ["activityLog", "activityStats", "paused", "agentRunning",
              "lastStatus", "relayUrl", "inspectoWandAwake"];


  /* Counter display cap: anything past 9999 reads "9999+" so a
     lifetime counter never blows out its cell. Display only. */
  function fmtCount(n) {
    var v = Math.floor(Number(n));
    if (!isFinite(v) || v < 0) v = 0;
    return v > 9999 ? "9999+" : String(v);
  }
  /* ---- Pure UI-state logic (unit-tested by extraction) ---- */
  function filterLog(log, mode) {
    var list = Array.isArray(log) ? log : [];
    if (mode === "errors") return list.filter(function (e) { return !e.ok; });
    return list.slice();
  }
  function throughputBuckets(log, now, count) {
    var buckets = new Array(count).fill(0);
    (Array.isArray(log) ? log : []).forEach(function (e) {
      var ageMin = Math.floor((now - Number(e.ts || 0)) / 60000);
      if (ageMin >= 0 && ageMin < count) buckets[count - 1 - ageMin]++;
    });
    return buckets;
  }
  function errorRate(stats) {
    var total = Number(stats && stats.count) || 0;
    var errors = Number(stats && stats.errors) || 0;
    return total > 0 ? errors / total : 0;
  }
  var logFilter = "all";
  var lastMaxTs = 0;
  var firstRender = true;
  var lastData = {};

  function render(data) {
    lastData = data || {};
    var log = data.activityLog || [];
    var stats = data.activityStats || {};
    document.getElementById("stCount").textContent = fmtCount(stats.count);
    document.getElementById("stAvg").textContent =
      stats.avgLatencyMs != null ? stats.avgLatencyMs + " ms" : "-";
    document.getElementById("stErrors").textContent = fmtCount(stats.errors);
    document.getElementById("relayLine").textContent =
      "Relay: " + (data.relayUrl || "http://127.0.0.1:8791") +
      (data.lastStatus ? " - " + data.lastStatus : "");
    document.getElementById("logCount").textContent =
      log.length ? fmtCount(log.length) + " shown" : "";

    var paused = Boolean(data.paused);
    var running = Boolean(data.agentRunning);
    eyeCtl.setState(paused ? "paused" : running ? "running" : "idle");
    document.getElementById("eye").classList.toggle("wand", Boolean(data.inspectoWandAwake));
    var galaxyEl = document.querySelector(".galaxy");
    if (galaxyEl) {
      var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      var gif = data.inspectoWandAwake
        ? "url(" + (reduced ? "galaxy-iris.png" : "galaxy-iris.gif") + ")" : "";
      if (galaxyEl.style.backgroundImage !== gif) {
        galaxyEl.style.backgroundImage = gif;
      }
    }
    document.getElementById("wandStatus").style.display = data.inspectoWandAwake ? "" : "none";
    statusEl.className = "status" + (paused ? " paused" : running ? " running" : "");
    statusText.textContent = paused ? "paused by you"
      : running ? "agent is working..."
      : (data.lastStatus || "waiting for agent");

    var relayOk = /connected/i.test(String(data.lastStatus || ""));
    setChip("hcRelay", relayOk, Boolean(data.lastStatus) && !relayOk,
            relayOk ? "Relay connected" : "Relay " + (data.lastStatus || "unknown"));
    setChip("hcWand", Boolean(data.inspectoWandAwake), false,
            data.inspectoWandAwake ? "Wand awake" : "Wand absent");
    setChip("hcState", running, paused,
            paused ? "Paused by you" : running ? "Agent working" : "Idle");
    var rate = errorRate(stats);
    var errBar = document.getElementById("errBar");
    if (errBar) {
      errBar.style.width = Math.min(100, rate * 100) + "%";
      errBar.className = rate > 0.2 ? "bad" : "";
    }
    document.querySelectorAll("[data-log-filter]").forEach(function (b) {
      var mode = b.getAttribute("data-log-filter");
      b.classList.toggle("on", mode === logFilter);
      b.innerHTML = (mode === "errors" ? "Errors" : "All") +
        '<span class="n">' + fmtCount(filterLog(log, mode).length) + "</span>";
    });

    drawSpark(log);
    drawThroughput(log);
    var view = filterLog(log, logFilter);
    var maxTs = log.reduce(function (m, e) {
      return Math.max(m, Number(e.ts) || 0); }, 0);
    logEl.textContent = "";
    if (!view.length) {
      var empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = log.length
        ? "No errors in this view. Clean run so far."
        : "No commands yet. Commands your agent runs will appear here live.";
      logEl.appendChild(empty);
      lastMaxTs = maxTs; firstRender = false;
      return;
    }
    var maxLat = Math.max.apply(null, view.map(function (e) {
      return Number(e.latencyMs) || 0; }).concat([1]));
    view.slice().reverse().forEach(function (e) {
      var box = document.createElement("div");
      var isNew = !firstRender && Number(e.ts) > lastMaxTs;
      box.className = "entry" + (e.ok ? "" : " err") + (isNew ? " new" : "");
      var top = document.createElement("div");
      top.className = "top";
      var cmd = document.createElement("p");
      cmd.className = "cmd";
      var act = document.createElement("span");
      act.className = "act";
      act.textContent = e.action;
      cmd.appendChild(act);
      cmd.appendChild(document.createTextNode(e.params ? " " + e.params : ""));
      var chip = document.createElement("span");
      chip.className = "chip " + (e.ok ? "ok" : "fail");
      chip.textContent = e.ok ? "DONE" : "FAILED";
      top.appendChild(cmd); top.appendChild(chip);
      var res = document.createElement("p");
      res.className = "res";
      res.textContent = (e.ok ? "-> " : "x ") + (e.summary || "");
      var meta = document.createElement("p");
      meta.className = "meta";
      meta.textContent = new Date(e.ts).toLocaleTimeString([], { hour12: false }) +
        " - " + e.latencyMs + " ms";
      var lbar = document.createElement("div");
      lbar.className = "lbar";
      var fill = document.createElement("i");
      fill.style.width = Math.max(3, Math.round(
        Math.log1p(Number(e.latencyMs) || 0) / Math.log1p(maxLat) * 100)) + "%";
      lbar.appendChild(fill);
      box.appendChild(top); box.appendChild(res); box.appendChild(meta);
      box.appendChild(lbar);
      logEl.appendChild(box);
    });
    lastMaxTs = maxTs; firstRender = false;
  }


  function setChip(id, on, warn, text) {
    var el = document.getElementById(id);
    if (!el) return;
    el.className = "hchip" + (on ? " on" : warn ? " warn" : "");
    el.innerHTML = '<span class="hd"></span>';
    el.appendChild(document.createTextNode(text));
  }

  function drawThroughput(log) {
    var cv = document.getElementById("tpBars");
    var label = document.getElementById("tpLabel");
    if (!cv) return;
    var ctx = cv.getContext("2d");
    ctx.clearRect(0, 0, cv.width, cv.height);
    var buckets = throughputBuckets(log, Date.now(), 15);
    var max = Math.max.apply(null, buckets.concat([1]));
    var bw = cv.width / buckets.length;
    buckets.forEach(function (v, i) {
      var h = v ? Math.max(5, (cv.height - 10) * Math.sqrt(v / max)) : 3;
      ctx.fillStyle = i === buckets.length - 1 ? "#22c55e"
        : v ? "rgba(34,197,94,.55)" : "#12241a";
      ctx.beginPath();
      ctx.roundRect(i * bw + 2, cv.height - h, bw - 4, h, 3);
      ctx.fill();
    });
    var total = buckets.reduce(function (a, b) { return a + b; }, 0);
    label.textContent = total
      ? "throughput, commands per minute, last 15 min - " + fmtCount(total) + " shown"
      : "";
  }

  function drawSpark(log) {
    var cv = document.getElementById("spark");
    var label = document.getElementById("sparkLabel");
    var ctx = cv.getContext("2d");
    ctx.clearRect(0, 0, cv.width, cv.height);
    var pts = log.slice(-40);
    if (pts.length < 2) { label.textContent = ""; return; }
    var max = Math.max.apply(null, pts.map(function (e) { return e.latencyMs; }));
    var min = Math.min.apply(null, pts.map(function (e) { return e.latencyMs; }));
    var span = Math.max(1, max - min);
    ctx.beginPath();
    pts.forEach(function (e, i) {
      var x = 4 + (cv.width - 8) * i / (pts.length - 1);
      var y = cv.height - 6 - (cv.height - 14) * (e.latencyMs - min) / span;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    var grad = ctx.createLinearGradient(0, 0, 0, cv.height);
    grad.addColorStop(0, "rgba(34,197,94,.30)");
    grad.addColorStop(1, "rgba(34,197,94,0)");
    ctx.save();
    ctx.lineTo(cv.width - 4, cv.height); ctx.lineTo(4, cv.height);
    ctx.closePath(); ctx.fillStyle = grad; ctx.fill(); ctx.restore();
    ctx.beginPath();
    pts.forEach(function (e, i) {
      var x = 4 + (cv.width - 8) * i / (pts.length - 1);
      var y = cv.height - 6 - (cv.height - 14) * (e.latencyMs - min) / span;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#22c55e"; ctx.lineWidth = 2; ctx.stroke();
    pts.forEach(function (e, i) {
      if (e.ok) return;
      var x = 4 + (cv.width - 8) * i / (pts.length - 1);
      var y = cv.height - 6 - (cv.height - 14) * (e.latencyMs - min) / span;
      ctx.beginPath(); ctx.arc(x, y, 3.5, 0, Math.PI * 2);
      ctx.fillStyle = "#fb7185"; ctx.fill();
    });
    var last = pts[pts.length - 1];
    label.textContent = "latency, last " + pts.length + " commands - now " +
      last.latencyMs + " ms, peak " + max + " ms";
  }

  var resetBtn = document.getElementById("resetCounters");
  if (resetBtn) resetBtn.addEventListener("click", function () {
    var done = function () {
      resetBtn.textContent = "Reset done";
      setTimeout(function () {
        resetBtn.textContent = "Reset counters"; }, 1600);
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
  document.querySelectorAll("[data-log-filter]").forEach(function (b) {
    b.addEventListener("click", function () {
      logFilter = b.getAttribute("data-log-filter");
      render(lastData);
    });
  });
  var dirtyWhileHidden = false;
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && dirtyWhileHidden) {
      dirtyWhileHidden = false;
      refresh();
    }
  });
  function refresh() {
    if (document.hidden) { dirtyWhileHidden = true; return; }
    chrome.storage.local.get(KEYS, function (data) { render(data || {}); });
  }
  chrome.storage.onChanged.addListener(function (changes, area) {
    if (area !== "local") return;
    for (var i = 0; i < KEYS.length; i++) {
      if (changes[KEYS[i]]) { refresh(); return; }
    }
  });
  var vaultBtn = document.getElementById("openVault");
  if (vaultBtn) {
    vaultBtn.addEventListener("click", function () {
      chrome.tabs.create({ url: chrome.runtime.getURL("vault.html") });
    });
  }
  refresh();
})();
