// Agent Inspecto - fast custom tooltips.
// Native title tooltips take about a second to appear; these show in
// 200ms. Any element with data-tip="..." gets one. The bubble is a
// single fixed div, clamped inside the viewport so it never overflows
// the popup, flipped above/below depending on room. Keyboard focus
// shows it too; click, scroll and mouse-leave hide it.
(function () {
  var DELAY_MS = 200;
  var tip = document.createElement("div");
  tip.id = "inspecto-tip";
  tip.setAttribute("role", "tooltip");
  tip.style.cssText =
    "position:fixed;z-index:9999;pointer-events:none;max-width:248px;" +
    "padding:6px 9px;border-radius:6px;background:#0a1f12;color:#d7e8dc;" +
    "border:1px solid #1e3a2a;box-shadow:0 6px 18px rgba(0,0,0,.55);" +
    "font:500 12px/1.35 system-ui,'Segoe UI',sans-serif;" +
    "opacity:0;transform:translateY(2px);transition:opacity .12s ease,transform .12s ease;";
  document.body.appendChild(tip);

  var timer = null;
  var current = null;

  function show(el) {
    var text = el.getAttribute("data-tip");
    if (!text) return;
    current = el;
    tip.textContent = text;
    tip.style.visibility = "hidden";
    tip.style.opacity = "0";
    var r = el.getBoundingClientRect();
    var tw = tip.offsetWidth;
    var th = tip.offsetHeight;
    var vw = document.documentElement.clientWidth;
    var vh = document.documentElement.clientHeight;
    var x = r.left + r.width / 2 - tw / 2;
    x = Math.max(6, Math.min(x, vw - tw - 6));
    var y = r.top - th - 8;
    if (y < 6) y = r.bottom + 8;
    if (y + th > vh - 6) y = Math.max(6, vh - th - 6);
    tip.style.left = x + "px";
    tip.style.top = y + "px";
    tip.style.visibility = "visible";
    requestAnimationFrame(function () {
      if (current === el) {
        tip.style.opacity = "1";
        tip.style.transform = "translateY(0)";
      }
    });
  }

  function hide() {
    clearTimeout(timer);
    timer = null;
    current = null;
    tip.style.opacity = "0";
    tip.style.transform = "translateY(2px)";
  }

  function arm(el) {
    clearTimeout(timer);
    timer = setTimeout(function () { show(el); }, DELAY_MS);
  }

  document.addEventListener("mouseover", function (e) {
    var el = e.target.closest && e.target.closest("[data-tip]");
    if (!el) return;
    if (el !== current) arm(el);
  });
  document.addEventListener("mouseout", function (e) {
    var el = e.target.closest && e.target.closest("[data-tip]");
    if (el && !(e.relatedTarget && el.contains(e.relatedTarget))) hide();
  });
  document.addEventListener("focusin", function (e) {
    var el = e.target.closest && e.target.closest("[data-tip]");
    if (el) arm(el);
  });
  document.addEventListener("focusout", hide);
  document.addEventListener("click", hide, true);
  document.addEventListener("scroll", hide, true);
})();
