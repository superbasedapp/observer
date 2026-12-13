// /machines: a person's linked machines, read with their link code.
// The code comes from the form or from the URL fragment (#code=...), which a
// browser never sends to the server; it is then removed from the address bar
// and kept only in this tab (sessionStorage). Values are rendered with
// textContent only.
(function () {
  "use strict";
  var KEY = "sbo_link_code";
  var $ = function (id) { return document.getElementById(id); };
  var nf = new Intl.NumberFormat();

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text != null) e.textContent = String(text);
    if (cls) e.className = cls;
    return e;
  }
  function day(s) {
    if (!s) return "";
    var d = new Date(s);
    return isNaN(d) ? "" : d.toLocaleDateString();
  }
  function ago(s) {
    var d = new Date(s);
    if (isNaN(d)) return "";
    var m = Math.round((Date.now() - d.getTime()) / 60000);
    if (m < 2) return "just now";
    if (m < 60) return m + " min ago";
    var h = Math.round(m / 60);
    if (h < 48) return h + " h ago";
    return Math.round(h / 24) + " days ago";
  }
  function save(code) { try { sessionStorage.setItem(KEY, code); } catch (_) { /* tab only */ } }
  function saved() { try { return sessionStorage.getItem(KEY) || ""; } catch (_) { return ""; } }
  function forget() { try { sessionStorage.removeItem(KEY); } catch (_) { /* ignore */ } }

  function showEnter(msg) {
    $("app").hidden = true;
    $("forget").hidden = true;
    $("enter").hidden = false;
    $("enter-error").textContent = msg || "";
  }

  function render(v) {
    var ms = v.machines || [];
    $("enter").hidden = true;
    $("app").hidden = false;
    $("forget").hidden = false;
    $("title").textContent = "Last " + (v.days || 30) + " days";
    $("summary").textContent = ms.length === 1
      ? "One machine is linked. Paste this code into Observer on your other machines to add them."
      : ms.length + " machines are linked.";
    var tot = { active_days: 0, sessions: 0, session_hours: 0, tokens: 0, tool_calls: 0, prompt_cycles: 0 };
    ms.forEach(function (m) { Object.keys(tot).forEach(function (k) { tot[k] += Number(m[k] || 0); }); });
    var cards = $("totals");
    cards.textContent = "";
    [["Sessions", nf.format(tot.sessions)], ["Hours in sessions", nf.format(Math.round(tot.session_hours * 10) / 10)],
     ["Prompts", nf.format(tot.prompt_cycles)], ["Tool calls", nf.format(tot.tool_calls)],
     ["Tokens", nf.format(tot.tokens)], ["Active machine-days", nf.format(tot.active_days)]].forEach(function (c) {
      var d = el("div", null, "card");
      d.appendChild(el("div", c[0], "k"));
      d.appendChild(el("div", c[1], "v"));
      cards.appendChild(d);
    });
    var cols = [["Machine", null], ["System", null], ["Observer", null], ["Last seen", null],
      ["Active days", "num"], ["Sessions", "num"], ["Hours", "num"], ["Prompts", "num"],
      ["Tool calls", "num"], ["Tokens", "num"], ["Errors", "num"]];
    var thead = $("machines").tHead;
    thead.textContent = "";
    var hr = thead.insertRow();
    cols.forEach(function (c) { var th = el("th", c[0], c[1]); th.scope = "col"; hr.appendChild(th); });
    var tb = $("machines").tBodies[0];
    tb.textContent = "";
    ms.forEach(function (m) {
      var tr = tb.insertRow();
      var vals = [m.install_id, [m.os, m.arch].filter(Boolean).join("/") || "-", m.client_version || "-",
        ago(m.last_seen), nf.format(m.active_days), nf.format(m.sessions), nf.format(m.session_hours),
        nf.format(m.prompt_cycles), nf.format(m.tool_calls), nf.format(m.tokens), nf.format(m.errors)];
      vals.forEach(function (x, i) {
        var td = el("td", x, cols[i][1]);
        if (i === 0) td.title = "Linked " + day(m.joined_at) + ", first seen " + day(m.first_seen);
        tr.appendChild(td);
      });
    });
  }

  function load(code) {
    $("enter-error").textContent = "";
    fetch("/v1/link/view", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code }),
      credentials: "omit",
      cache: "no-store",
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (b) { return { ok: r.ok, status: r.status, b: b }; });
    }).then(function (res) {
      if (res.ok) { save(code); render(res.b); return; }
      forget();
      if (res.status === 429) showEnter("Too many tries from this network. Wait a minute and try again.");
      else showEnter(res.b && res.b.error ? res.b.error : "That code did not work.");
    }).catch(function () { showEnter("Could not reach the server. Try again."); });
  }

  $("code-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var c = $("code").value.trim();
    if (c) load(c);
  });
  $("forget").addEventListener("click", function () { forget(); $("code").value = ""; showEnter(""); });

  var m = /(?:^#|&)code=([^&]+)/.exec(location.hash || "");
  if (m) {
    var c = decodeURIComponent(m[1]);
    history.replaceState(null, "", location.pathname);
    load(c);
  } else if (saved()) {
    load(saved());
  }
})();
