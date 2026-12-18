/* ==========================================================================
   Multi-Auth login — client-side tab switching (no reload), password/PIN
   show-hide toggle, OTP resend countdown, and submit spinners.
   State comes from window.MA (injected by the FreeMarker template).
   ========================================================================== */
(function () {
  "use strict";

  var MA = window.MA || {};
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $all = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  // --- Tab switching (segmented control) -----------------------------------
  function selectTab(method) {
    $all(".ma-tab").forEach(function (tab) {
      tab.setAttribute("aria-selected", tab.getAttribute("data-method") === method ? "true" : "false");
    });
    $all(".ma-panel").forEach(function (panel) {
      panel.classList.toggle("ma-active", panel.getAttribute("data-method") === method);
    });
    var focusable = $('.ma-panel.ma-active input:not([type=hidden])');
    if (focusable) { try { focusable.focus(); } catch (e) {} }
  }

  $all(".ma-tab").forEach(function (tab) {
    tab.addEventListener("click", function () { selectTab(tab.getAttribute("data-method")); });
    tab.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectTab(tab.getAttribute("data-method")); }
    });
  });

  // --- Show / hide password (and PIN) --------------------------------------
  var EYE_OPEN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  var EYE_OFF = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

  $all(".ma-eye").forEach(function (btn) {
    btn.innerHTML = EYE_OPEN;
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.getAttribute("data-target"));
      if (!input) { return; }
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.innerHTML = show ? EYE_OFF : EYE_OPEN;
      btn.setAttribute("aria-label", show ? "Hide" : "Show");
      try { input.focus(); } catch (e) {}
    });
  });

  // --- Resend countdowns (OTP code, verification link) ---------------------
  function countdown(btn, seconds, fallbackLabel) {
    if (!btn) { return; }
    var remaining = parseInt(seconds, 10);
    if (isNaN(remaining) || remaining <= 0) { return; }
    var label = btn.getAttribute("data-label") || fallbackLabel;
    (function tick() {
      if (remaining > 0) {
        btn.disabled = true;
        btn.textContent = label + " (" + remaining + "s)";
        remaining -= 1;
        setTimeout(tick, 1000);
      } else {
        btn.disabled = false;
        btn.innerHTML = '<span class="ma-btn-text"></span>';
        btn.firstChild.textContent = label;
      }
    })();
  }

  countdown($("#ma-otp-resend"), MA.otpCooldown, "Resend code");
  countdown($("#ma-verify-send"), MA.verifyCooldown, "Resend verification link");

  // --- Submit spinners ------------------------------------------------------
  // IMPORTANT: never set button.disabled here. A submit button disabled during
  // the submit event is omitted from the POST body, which would drop its
  // name=value pair (authAction=verify) and make "Verify" behave like "Send".
  // We show a spinner and guard against double-submit with a form flag instead.
  $all(".ma-form").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (form.getAttribute("data-submitting") === "1") { e.preventDefault(); return; }
      form.setAttribute("data-submitting", "1");
      var btn = document.activeElement;
      if (!btn || btn.type !== "submit") { btn = form.querySelector('button[type="submit"]'); }
      if (btn) {
        var text = btn.querySelector(".ma-btn-text");
        if (text) { text.innerHTML = '<span class="ma-spinner"></span>'; }
      }
    });
  });

  // --- Initial tab ----------------------------------------------------------
  if (MA.activeMethod) { selectTab(MA.activeMethod); }
})();
