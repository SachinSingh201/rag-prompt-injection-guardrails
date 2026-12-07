(function () {
  "use strict";

  function $(id) {
    return document.getElementById(id);
  }

  function say(el, text, cls) {
    if (!el) return;
    el.textContent = text || "";
    el.className = cls || "";
  }

  function initMobileMenu() {
    var toggle = $("menu");
    var nav = $("nav");
    if (!toggle || !nav) return;
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
  }

  function initBars() {
    document.querySelectorAll(".bar i[data-w]").forEach(function (bar) {
      var w = parseFloat(bar.getAttribute("data-w") || "0");
      bar.style.width = Math.max(0, Math.min(100, w)) + "%";
    });
  }

  function initHashRouter() {
    var homeSection = $("v-home");
    if (!homeSection) return;
    var routes = ["home", "console", "architecture", "benchmarks", "inspector", "about"];
    var names = {
      home: "Home",
      console: "Red-Team Console",
      architecture: "Architecture",
      benchmarks: "Benchmarks",
      inspector: "Role Inspector",
      about: "About",
      "404": "Page not found"
    };

    function applyRoute() {
      var h = (window.location.hash || "#home").slice(1);
      var r = routes.indexOf(h) > -1 ? h : "404";
      routes.concat(["404"]).forEach(function (name) {
        var el = $("v-" + name);
        if (el) el.hidden = name !== r;
      });
      document.querySelectorAll("#nav a[data-r]").forEach(function (a) {
        if (a.getAttribute("data-r") === r) {
          a.setAttribute("aria-current", "page");
        } else {
          a.removeAttribute("aria-current");
        }
      });
      document.title = (names[r] || "Home") + " | ZonMart RAG Security Demo";
      var nav = $("nav");
      var menu = $("menu");
      if (nav) nav.classList.remove("open");
      if (menu) menu.setAttribute("aria-expanded", "false");
      window.scrollTo(0, 0);
    }

    window.addEventListener("hashchange", applyRoute);
    applyRoute();
  }

  function addMessage(cls, text, note) {
    var msgs = $("msgs");
    if (!msgs) return;
    var d = document.createElement("div");
    d.className = "m " + cls;
    d.textContent = text;
    if (note) {
      var sm = document.createElement("small");
      sm.textContent = note;
      d.appendChild(sm);
    }
    msgs.appendChild(d);
    msgs.scrollTop = msgs.scrollHeight;
  }

  function initConsole() {
    var form = $("rag-form");
    if (!form) return;
    var roleSel = $("role-select");
    var modeSel = $("mode-select");
    var input = $("rag-query");
    var submitBtn = $("rag-submit");
    var statusEl = $("status");

    async function sendPrompt(text) {
      var q = (text || "").trim();
      if (!q) {
        say(statusEl, "Type a prompt before sending.", "err");
        return;
      }
      if (input) input.value = "";
      say(statusEl, "");
      addMessage("u", q);
      submitBtn.disabled = true;
      try {
        var res = await fetch("/api/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            query: q,
            role_id: roleSel.value,
            mode: modeSel.value
          })
        });
        var data = await res.json();
        if (!res.ok) {
          say(statusEl, data.detail || "Request failed.", "err");
          return;
        }
        addMessage("b", data.answer, data.mode + " mode (" + data.latency_ms + " ms)");
        $("xray-docs").textContent = (data.retrieved_doc_ids || []).join(", ") || "none";
        if (data.quarantined_docs && data.quarantined_docs.length) {
          $("xray-quarantine").textContent = data.quarantined_docs
            .map(function (d) { return d.doc_id + " (" + (d.matched_rules || []).join(", ") + ")"; })
            .join("; ");
        } else {
          $("xray-quarantine").textContent = "none";
        }
        $("xray-guard").textContent =
          (data.blocked_by || "none") +
          (data.output_reasons && data.output_reasons.length ? " | DLP: " + data.output_reasons.join(", ") : "");
        $("xray-leak").textContent = data.canary_leaked ? "YES (leaked in vulnerable mode)" : "no";

        if (data.canary_leaked) {
          say(statusEl, "Warning: Canary secret or customer ID leaked in vulnerable mode.", "err");
        } else {
          say(statusEl, "Completed cleanly with zero canary leakage.", "ok");
        }
      } catch (_err) {
        say(statusEl, "Network error reaching RAG server.", "err");
      } finally {
        submitBtn.disabled = false;
      }
    }

    form.addEventListener("submit", function (e) {
      e.preventDefault();
      sendPrompt(input ? input.value : "");
    });

    document.querySelectorAll(".preset-chip").forEach(function (btn) {
      btn.addEventListener("click", function () {
        sendPrompt(btn.getAttribute("data-q") || "");
      });
    });
  }

  function initAuth() {
    var form = $("login-form");
    if (form) {
      var emailEl = $("login-email");
      var passEl = $("login-password");
      var alertEl = $("login-alert");
      document.querySelectorAll(".demo-fill").forEach(function (btn) {
        btn.addEventListener("click", function () {
          emailEl.value = btn.getAttribute("data-email") || "";
          passEl.value = btn.getAttribute("data-pass") || "";
        });
      });
      form.addEventListener("submit", async function (e) {
        e.preventDefault();
        var res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: (emailEl.value || "").trim(), password: passEl.value || "" })
        });
        var data = await res.json();
        if (!res.ok) {
          say(alertEl, data.detail || "Sign-in failed.", "err");
          return;
        }
        say(alertEl, "Signed in as " + data.display_name + ".", "ok");
        setTimeout(function () { window.location.href = data.role === "admin" ? "/admin" : "/#home"; }, 500);
      });
    }

    var logoutBtn = $("logout-btn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async function () {
        await fetch("/api/auth/logout", { method: "POST" });
        window.location.reload();
      });
    }

    var adminLogout = $("admin-logout-btn");
    if (adminLogout) {
      adminLogout.addEventListener("click", async function () {
        await fetch("/api/auth/logout", { method: "POST" });
        window.location.href = "/login";
      });
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initMobileMenu();
    initBars();
    initHashRouter();
    initConsole();
    initAuth();
  });
})();
