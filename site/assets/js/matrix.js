/* =============================================================================
   matrix.js - subtle ambient dot grid (zero ongoing CPU, redraws on resize/theme)
   ============================================================================= */
(function () {
  "use strict";

  var canvas = document.getElementById("ambient-canvas");
  if (!canvas) return;
  var ctx = canvas.getContext("2d", { alpha: true });

  var SPACING = 28;
  var DOT_R = 0.9;
  var dpr = 1;

  function dotColor() {
    var cs = getComputedStyle(document.documentElement);
    var v = cs.getPropertyValue("--grid-dot").trim();
    return v || "rgba(0,0,0,0.06)";
  }

  function draw() {
    var w = canvas.width / dpr;
    var h = canvas.height / dpr;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = dotColor();
    for (var y = SPACING / 2; y < h; y += SPACING) {
      for (var x = SPACING / 2; x < w; x += SPACING) {
        ctx.beginPath();
        ctx.arc(x, y, DOT_R, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    var w = window.innerWidth;
    var h = window.innerHeight;
    canvas.width = Math.floor(w * dpr);
    canvas.height = Math.floor(h * dpr);
    canvas.style.width = w + "px";
    canvas.style.height = h + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }

  var resizeTimer = null;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(resize, 120);
  });

  var observer = new MutationObserver(function (records) {
    for (var i = 0; i < records.length; i++) {
      if (records[i].type === "attributes" && records[i].attributeName === "data-theme") {
        draw();
      }
    }
  });
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

  resize();
})();
