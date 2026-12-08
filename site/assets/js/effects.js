/* =============================================================================
   effects.js - theme toggle (light/dark/system) + tab switchers + clipboard copy
   ============================================================================= */
(function () {
  "use strict";

  var THEME_KEY = "secvec:theme";
  var root = document.documentElement;

  function getSystem() {
    return (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches)
      ? "dark"
      : "light";
  }

  function applyTheme(pref) {
    var effective = pref === "system" ? getSystem() : pref;
    root.setAttribute("data-theme", effective);
    root.setAttribute("data-theme-pref", pref);
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      var labels = { light: "Theme: light", dark: "Theme: dark", system: "Theme: system (auto)" };
      btn.title = labels[pref] || labels.system;
      btn.setAttribute("aria-label", labels[pref] || labels.system);
    }
  }

  function getStored() {
    try { return localStorage.getItem(THEME_KEY) || "system"; } catch (e) { return "system"; }
  }

  function setStored(v) {
    try { localStorage.setItem(THEME_KEY, v); } catch (e) {}
  }

  function cycle() {
    var cur = getStored();
    var next = cur === "system" ? "light" : cur === "light" ? "dark" : "system";
    setStored(next);
    applyTheme(next);
    showToast("theme: " + next);
    return next;
  }

  var toastTimer = null;
  function showToast(msg) {
    var t = document.getElementById("toast");
    if (!t) return;
    t.textContent = msg;
    t.classList.add("toast-show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove("toast-show"); }, 1400);
  }

  function fallbackCopy(text) {
    try {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "absolute";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch (e) { return false; }
  }

  function copyText(text) {
    if (!text) return Promise.resolve(false);
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return fallbackCopy(text); });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function flashCopied(btn) {
    if (!btn) return;
    btn.setAttribute("data-copied", "1");
    setTimeout(function () { btn.removeAttribute("data-copied"); }, 1100);
  }

  function bindGlobalCopy() {
    document.addEventListener("click", function (e) {
      var btn = e.target.closest("[data-copy-target], [data-copy-text]");
      if (!btn) return;
      e.preventDefault();
      var text = btn.dataset.copyText;
      if (!text) {
        var sel = btn.dataset.copyTarget;
        var node = sel ? document.querySelector(sel) : null;
        if (node) text = node.innerText || node.textContent || "";
      }
      if (!text) return;
      copyText(text.trim()).then(function (ok) {
        if (ok) {
          flashCopied(btn);
          showToast("copied to clipboard");
        } else {
          showToast("copy failed");
        }
      });
    });
  }

  function bindTabGroups() {
    document.querySelectorAll("[data-tab-group]").forEach(function (group) {
      var groupName = group.getAttribute("data-tab-group");
      var tabs = group.querySelectorAll("[data-tab]");
      var panels = document.querySelectorAll('[data-panel-group="' + groupName + '"]');
      tabs.forEach(function (tab) {
        tab.addEventListener("click", function () {
          var target = tab.getAttribute("data-tab");
          tabs.forEach(function (t) { t.setAttribute("aria-selected", String(t === tab)); });
          panels.forEach(function (p) {
            var match = p.getAttribute("data-panel") === target;
            if (match) {
              p.removeAttribute("hidden");
              p.setAttribute("data-active", "true");
            } else {
              p.setAttribute("hidden", "");
              p.removeAttribute("data-active");
            }
          });
        });
      });
    });
  }

  applyTheme(getStored());

  if (window.matchMedia) {
    var mql = window.matchMedia("(prefers-color-scheme: dark)");
    var onChange = function () {
      if (getStored() === "system") applyTheme("system");
    };
    if (mql.addEventListener) mql.addEventListener("change", onChange);
    else if (mql.addListener) mql.addListener(onChange);
  }

  document.addEventListener("DOMContentLoaded", function () {
    var btn = document.getElementById("theme-toggle");
    if (btn) btn.addEventListener("click", cycle);
    bindGlobalCopy();
    bindTabGroups();
    var y = document.getElementById("foot-year");
    if (y) y.textContent = String(new Date().getFullYear());
  });

  window.SecVecFx = {
    showToast: showToast,
    copyText: copyText,
    cycleTheme: cycle
  };
})();
