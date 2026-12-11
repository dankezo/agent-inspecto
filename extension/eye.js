// The living eye: green iris that glances after the cursor inside
// its panel, blinks on its own, and reflects agent state (idle /
// running / paused) through CSS classes on the eye element.
// Shared by the side panel and the popup. No page access at all.
(function () {
  "use strict";
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  window.InspectoEye = {
    init: function (eye, iris) {
      var targetX = 0, targetY = 0, curX = 0, curY = 0, rafOn = false;
      function place(x, y) {
        iris.style.transform = "translate(calc(-50% + " + x.toFixed(1) +
          "px), calc(-50% + " + y.toFixed(1) + "px))";
      }
      function tick() {
        curX += (targetX - curX) * 0.14;
        curY += (targetY - curY) * 0.14;
        place(curX, curY);
        if (Math.abs(targetX - curX) > 0.1 || Math.abs(targetY - curY) > 0.1) {
          requestAnimationFrame(tick);
        } else { rafOn = false; }
      }
      document.addEventListener("mousemove", function (ev) {
        var r = eye.getBoundingClientRect();
        if (!r.width) return;
        var dx = ev.clientX - (r.left + r.width / 2);
        var dy = ev.clientY - (r.top + r.height / 2);
        var dist = Math.hypot(dx, dy) || 1;
        var reach = Math.min(1, dist / 380);
        var scale = r.width / 150; // iris travel scales with eye size
        targetX = (dx / dist) * 26 * reach * scale;
        targetY = (dy / dist) * 13 * reach * scale;
        if (reduced) { place(targetX, targetY); }
        else if (!rafOn) { rafOn = true; requestAnimationFrame(tick); }
      }, { passive: true });

      if (!reduced) {
        (function blinkLoop() {
          setTimeout(function () {
            if (!eye.classList.contains("paused") && document.visibilityState === "visible") {
              eye.classList.add("blink");
              setTimeout(function () {
                eye.classList.remove("blink");
                eye.classList.add("unblink");
                setTimeout(function () { eye.classList.remove("unblink"); }, 180);
              }, 110);
            }
            blinkLoop();
          }, 2400 + Math.random() * 2800);
        })();
      }

      return {
        setState: function (state) { // "idle" | "running" | "paused"
          eye.classList.toggle("paused", state === "paused");
          eye.classList.toggle("running", state === "running");
        }
      };
    }
  };
})();
