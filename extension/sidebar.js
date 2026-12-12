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
              "lastStatus", "relayUrl"];

  function render(data) {
    var log = data.activityLog || [];
    var stats = data.activityStats || {};
    document.getElementById("stCount").textContent = stats.count || 0;
    document.getElementById("stAvg").textContent =
      stats.avgLatencyMs != null ? stats.avgLatencyMs + " ms" : "-";
    document.getElementById("stErrors").textContent = stats.errors || 0;
    document.getElementById("relayLine").textContent =
      "Relay: " + (data.relayUrl || "http://127.0.0.1:8791") +
      (data.lastStatus ? " - " + data.lastStatus : "");
    document.getElementById("logCount").textContent =
      log.length ? log.length + " shown" : "";

    var paused = Boolean(data.paused);
    var running = Boolean(data.agentRunning);
    eyeCtl.setState(paused ? "paused" : running ? "running" : "idle");
    statusEl.className = "status" + (paused ? " paused" : running ? " running" : "");
    statusText.textContent = paused ? "paused by you"
      : running ? "agent is working..."
      : (data.lastStatus || "waiting for agent");

    drawSpark(log);
    logEl.textContent = "";
    if (!log.length) {
      var empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "No commands yet. Commands your agent runs will appear here live.";
      logEl.appendChild(empty);
      return;
    }
    log.slice().reverse().forEach(function (e) {
      var box = document.createElement("div");
      box.className = "entry" + (e.ok ? "" : " err");
      var cmd = document.createElement("p");
      cmd.className = "cmd";
      var act = document.createElement("span");
      act.className = "act";
      act.textContent = e.action;
      cmd.appendChild(act);
      cmd.appendChild(document.createTextNode(e.params ? " " + e.params : ""));
      var res = document.createElement("p");
      res.className = "res";
      res.textContent = (e.ok ? "-> " : "x ") + (e.summary || "");
      var meta = document.createElement("p");
      meta.className = "meta";
      meta.textContent = new Date(e.ts).toLocaleTimeString([], { hour12: false }) +
        " - " + e.latencyMs + " ms";
      box.appendChild(cmd); box.appendChild(res); box.appendChild(meta);
      logEl.appendChild(box);
    });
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
    ctx.strokeStyle = "#22c55e"; ctx.lineWidth = 2; ctx.stroke();
    var last = pts[pts.length - 1];
    label.textContent = "latency, last " + pts.length + " commands - now " +
      last.latencyMs + " ms, peak " + max + " ms";
  }

  function refresh() {
    chrome.storage.local.get(KEYS, function (data) { render(data || {}); });
  }
  chrome.storage.onChanged.addListener(function (changes, area) {
    if (area !== "local") return;
    for (var i = 0; i < KEYS.length; i++) {
      if (changes[KEYS[i]]) { refresh(); return; }
    }
  });
  refresh();
})();
