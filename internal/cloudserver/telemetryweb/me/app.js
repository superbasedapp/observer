"use strict";
// My telemetry: a person's own usage telemetry over /v1/me/telemetry/*,
// signed in with a view token their own Observer made. The token lives in
// this tab's sessionStorage only and goes out as a bearer header. Observer
// may hand it over in the URL fragment (never sent to a server); it is moved
// to sessionStorage and the fragment is replaced before any request. Every
// value is written with textContent, never as HTML.

const KEY = "sbo_view_token";
const SVGNS = "http://www.w3.org/2000/svg";
const VIEWS = ["overview", "models", "errors", "events", "reports", "tokens"];
const $ = (id) => document.getElementById(id);

const state = { from: "", to: "", install: "", event: "", page: 1, bfrom: "", bto: "", machines: [], self: "" };

function token() {
  try { return sessionStorage.getItem(KEY) || ""; } catch { return ""; }
}
function setToken(t) {
  try { if (t) sessionStorage.setItem(KEY, t); else sessionStorage.removeItem(KEY); } catch { /* private mode */ }
}

// takeFragmentToken moves a token handed over in the fragment into the tab
// and removes it from the address bar and this history entry.
function takeFragmentToken() {
  const frag = new URLSearchParams(location.hash.replace(/^#/, ""));
  const t = frag.get("token");
  if (!t) return false;
  setToken(t.trim());
  history.replaceState(null, "", location.pathname + location.search + "#overview");
  return true;
}

function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) if (v !== "" && v != null) q.set(k, v);
  return q.toString() ? "?" + q : "";
}

async function call(method, path, params) {
  const res = await fetch(path + query(params), { method, headers: { Authorization: "Bearer " + token() }, cache: "no-store" });
  return res;
}

async function api(path, params, method) {
  const res = await call(method || "GET", path, params);
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) {
    const wait = res.headers.get("Retry-After");
    const err = new Error(((body && (body.error || body.detail)) || "HTTP " + res.status) + (wait ? " (retry in " + wait + " s)" : ""));
    err.status = res.status;
    throw err;
  }
  return body;
}

// Install ids are shown whole: two of your machines may share a prefix.
function short(id) { return id || ""; }
function machineName(id) { return short(id) + (id === state.self ? " (this one)" : ""); }
function fmt(n) { return Number(n || 0).toLocaleString("en-US"); }
function fixed(n, d) { return Number(n || 0).toLocaleString("en-US", { maximumFractionDigits: d, minimumFractionDigits: d }); }
function ms(n) { n = Number(n || 0); return n >= 1000 ? fixed(n / 1000, 1) + " s" : fmt(Math.round(n)) + " ms"; }
function size(n) {
  n = Number(n || 0);
  if (n >= 1e6) return fixed(n / 1e6, 1) + " M";
  if (n >= 1e3) return fixed(n / 1e3, 1) + " k";
  return fmt(Math.round(n));
}
function when(iso) { return iso ? iso.slice(0, 16).replace("T", " ") : ""; }
function day(iso) { return iso ? iso.slice(0, 10) : ""; }

function clear(id) { const t = $(id).tBodies[0]; t.replaceChildren(); return t; }
function row(tbody, cells) {
  const tr = document.createElement("tr");
  for (const c of cells) {
    const td = document.createElement("td");
    if (c && typeof c === "object" && c.node) { td.appendChild(c.node); if (c.cls) td.className = c.cls; }
    else if (c && typeof c === "object") { td.textContent = c.text == null ? "" : String(c.text); if (c.cls) td.className = c.cls; }
    else td.textContent = c == null ? "" : String(c);
    tr.appendChild(td);
  }
  tbody.appendChild(tr);
  return tr;
}
function num(v) { return { text: fmt(v), cls: "num" }; }
function empty(tbody, cols, text) {
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = cols; td.className = "muted"; td.textContent = text || "Nothing in this range.";
  tr.appendChild(td); tbody.appendChild(tr);
}

function bar(value, max) {
  const svg = document.createElementNS(SVGNS, "svg");
  svg.setAttribute("viewBox", "0 0 100 8");
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", "bar");
  const r = document.createElementNS(SVGNS, "rect");
  r.setAttribute("x", "0"); r.setAttribute("y", "0"); r.setAttribute("height", "8");
  r.setAttribute("width", String(max > 0 ? Math.max(1, (100 * value) / max) : 0));
  svg.appendChild(r);
  return { node: svg, cls: "barcol" };
}

function chart(id, days, series) {
  const box = $(id);
  box.replaceChildren();
  const n = days.length || 1;
  const max = Math.max(1, ...days.map((d) => Math.max(...series.map((s) => Number(d[s.key] || 0)))));
  const svg = document.createElementNS(SVGNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${n * 10} 100`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", series.map((s) => s.label).join(" and ") + " by day");
  days.forEach((d, i) => {
    series.forEach((s, j) => {
      const v = Number(d[s.key] || 0);
      const h = (v / max) * 96;
      const r = document.createElementNS(SVGNS, "rect");
      r.setAttribute("x", String(i * 10 + 1 + j * 4));
      r.setAttribute("width", String(series.length > 1 ? 4 : 8));
      r.setAttribute("y", String(100 - h));
      r.setAttribute("height", String(h));
      r.setAttribute("class", "s" + j);
      const t = document.createElementNS(SVGNS, "title");
      t.textContent = d.day + ": " + fmt(v) + " " + s.label;
      r.appendChild(t);
      svg.appendChild(r);
    });
  });
  box.appendChild(svg);
  const axis = document.createElement("div");
  axis.className = "axis";
  const a = document.createElement("span"); a.textContent = days.length ? days[0].day : "";
  const m = document.createElement("span"); m.className = "legend";
  series.forEach((s, j) => {
    const k = document.createElement("span"); k.className = "key s" + j; k.textContent = s.label;
    m.appendChild(k);
  });
  m.append(" · peak " + fmt(max));
  const b = document.createElement("span"); b.textContent = days.length ? days[days.length - 1].day : "";
  axis.append(a, m, b);
  box.appendChild(axis);
}

function tiles(id, items) {
  const box = $(id);
  box.replaceChildren();
  for (const [label, value, cls] of items) {
    const d = document.createElement("div");
    d.className = "tile" + (cls ? " " + cls : "");
    const v = document.createElement("div"); v.className = "v"; v.textContent = value;
    const l = document.createElement("div"); l.className = "l"; l.textContent = label;
    d.append(v, l);
    box.appendChild(d);
  }
}

function filterParams() { return { from: state.from, to: state.to, install: state.install }; }

function mix(id, list) {
  const t = clear(id);
  const max = Math.max(0, ...list.map((c) => c.count));
  for (const c of list) row(t, [c.key, num(c.count), bar(c.count, max)]);
  if (!list.length) empty(t, 3);
}

function eventOptions(id, list, keep) {
  const sel = $(id);
  sel.replaceChildren(new Option("All events", ""));
  for (const c of list) sel.appendChild(new Option(c.key + " (" + fmt(c.count) + ")", c.key));
  sel.value = keep || "";
}

async function loadOverview() {
  const o = await api("/v1/me/telemetry/overview", filterParams());
  const t = o.totals;
  tiles("ov-tiles", [
    ["machines", fmt(t.machines)],
    ["active days", fmt(t.active_days)],
    ["sessions", fmt(t.sessions)],
    ["prompt cycles", fmt(t.prompt_cycles)],
    ["tool calls", fmt(t.tool_calls)],
    ["tokens", fmt(t.tokens)],
    ["errors", fmt(t.errors), t.errors ? "warn" : ""],
    ["events", fmt(t.events)],
  ]);
  const tm = clear("ov-machines");
  for (const m of o.machines) {
    row(tm, [machineName(m.install_id), [m.client_version, m.os, m.arch].filter(Boolean).join(" · ") || "—", m.tier,
      day(m.first_seen), when(m.last_seen), num(m.active_days), num(m.events), num(m.batches)]);
  }
  if (!o.machines.length) empty(tm, 8);
  chart("ov-chart", o.daily, [{ key: "events", label: "events" }, { key: "batches", label: "batches" }]);
  const td = clear("ov-daily");
  for (const d of o.daily) row(td, [d.day, num(d.events), num(d.batches)]);
  mix("ov-mix", o.event_mix);
}

async function loadModels() {
  const m = await api("/v1/me/telemetry/models", filterParams());
  const tm = clear("md-models");
  for (const r of m.models) {
    row(tm, [r.model, r.provider, num(r.cycles), { text: ms(r.p50_ms), cls: "num" }, { text: ms(r.p95_ms), cls: "num" },
      { text: size(r.avg_input_size), cls: "num" }, { text: size(r.avg_output_size), cls: "num" },
      { text: fixed(r.avg_cache_pct, 0) + "%", cls: "num" }]);
  }
  if (!m.models.length) empty(tm, 8);
  const tt = clear("md-tokens");
  for (const r of m.tokens) row(tt, [r.model_tier, r.role, num(r.events), num(r.tokens_in), num(r.tokens_out), num(r.cache_read)]);
  if (!m.tokens.length) empty(tt, 6);
  const tl = clear("md-tools");
  const max = Math.max(0, ...m.tools.map((r) => r.calls));
  for (const r of m.tools) row(tl, [r.tool, num(r.calls), bar(r.calls, max)]);
  if (!m.tools.length) empty(tl, 3);
  const ta = clear("md-adapters");
  for (const r of m.adapters) row(ta, [r.adapter, r.launch || "—", num(r.sessions)]);
  if (!m.adapters.length) empty(ta, 3);
}

async function loadErrors() {
  const e = await api("/v1/me/telemetry/errors", filterParams());
  tiles("er-tiles", [
    ["errors", fmt(e.total), e.total ? "warn" : ""],
    ["class × surface pairs", fmt(e.rows.length)],
    ["days with errors", fmt(e.daily.filter((d) => d.total > 0).length)],
  ]);
  const tr = clear("er-rows");
  for (const r of e.rows) row(tr, [r.error_class, r.surface, num(r.count), when(r.first_seen), when(r.last_seen)]);
  if (!e.rows.length) empty(tr, 5, "No errors in this range.");
  chart("er-chart", e.daily, [{ key: "total", label: "errors" }]);
}

function pager(id, page, onPage) {
  const box = $(id);
  box.replaceChildren();
  const pages = Math.max(1, Math.ceil(page.total / page.per_page));
  const prev = document.createElement("button");
  prev.type = "button"; prev.textContent = "Newer"; prev.disabled = page.page <= 1;
  prev.addEventListener("click", () => onPage(page.page - 1));
  const next = document.createElement("button");
  next.type = "button"; next.textContent = "Older"; next.disabled = page.page >= pages;
  next.addEventListener("click", () => onPage(page.page + 1));
  const info = document.createElement("span");
  info.className = "muted";
  info.textContent = `page ${page.page} of ${pages} · ${fmt(page.total)} in range`;
  box.append(prev, info, next);
}

function fieldsText(f) {
  return Object.entries(f || {}).map(([k, v]) => k + "=" + v).join("  ");
}

async function loadEvents() {
  const v = await api("/v1/me/telemetry/events", { ...filterParams(), event: state.event, page: state.page });
  eventOptions("ev-event", v.event_names, state.event);
  const t = clear("ev-rows");
  for (const e of v.events) row(t, [when(e.event_ts), machineName(e.install_id), num(e.seq), e.event, { text: fieldsText(e.fields), cls: "fields" }]);
  if (!v.events.length) empty(t, 5);
  pager("ev-pager", v.page, (n) => { state.page = n; render(); });
}

function change(a, b) {
  a = Number(a || 0); b = Number(b || 0);
  if (!b) return { text: a ? "new" : "—", cls: "num" };
  const p = Math.round(((a - b) / b) * 100);
  return { text: (p > 0 ? "+" : "") + p + "%", cls: "num " + (p > 0 ? "up" : p < 0 ? "down" : "") };
}

async function loadReports() {
  const [c, ov] = await Promise.all([
    api("/v1/me/telemetry/compare", { a_from: state.from, a_to: state.to, b_from: state.bfrom, b_to: state.bto, install: state.install }),
    api("/v1/me/telemetry/overview", filterParams()),
  ]);
  $("b-from").value = c.b.filter.from; $("b-to").value = c.b.filter.to;
  $("cmp-a").textContent = "A " + c.a.filter.from + " – " + c.a.filter.to;
  $("cmp-b").textContent = "B " + c.b.filter.from + " – " + c.b.filter.to;
  const tt = clear("cmp-totals");
  for (const [label, k] of [["Active days", "active_days"], ["Sessions", "sessions"], ["Prompt cycles", "prompt_cycles"],
    ["Tool calls", "tool_calls"], ["Tokens", "tokens"], ["Errors", "errors"], ["Events", "events"], ["Batches", "batches"]]) {
    row(tt, [label, num(c.a.totals[k]), num(c.b.totals[k]), change(c.a.totals[k], c.b.totals[k])]);
  }
  const keys = new Map();
  for (const m of c.a.event_mix) keys.set(m.key, [m.count, 0]);
  for (const m of c.b.event_mix) keys.set(m.key, [(keys.get(m.key) || [0])[0], m.count]);
  const tm = clear("cmp-mix");
  for (const [k, [a, b]] of keys) row(tm, [k, num(a), num(b), change(a, b)]);
  if (!keys.size) empty(tm, 4);
  const models = new Map();
  const mk = (r) => r.model + " · " + r.provider;
  for (const r of c.a.models) models.set(mk(r), { a: r, b: null });
  for (const r of c.b.models) models.set(mk(r), { ...(models.get(mk(r)) || { a: null }), b: r });
  const tmd = clear("cmp-models");
  for (const [k, v] of models) {
    row(tmd, [k, num(v.a ? v.a.cycles : 0), num(v.b ? v.b.cycles : 0),
      { text: v.a ? ms(v.a.p95_ms) : "—", cls: "num" }, { text: v.b ? ms(v.b.p95_ms) : "—", cls: "num" }]);
  }
  if (!models.size) empty(tmd, 5);
  const tpm = clear("cmp-machines");
  for (const m of ov.machines) row(tpm, [machineName(m.install_id), num(m.active_days), num(m.events), num(m.batches)]);
  if (!ov.machines.length) empty(tpm, 4);
  eventOptions("ex-event", ov.event_mix, $("ex-event").value);
}

async function download(format) {
  $("ex-status").textContent = "preparing…";
  try {
    const res = await call("GET", "/v1/me/telemetry/export", { ...filterParams(), event: $("ex-event").value, format });
    if (!res.ok) {
      let body = null;
      try { body = await res.json(); } catch { /* non-JSON */ }
      throw Object.assign(new Error((body && body.error) || "HTTP " + res.status), { status: res.status });
    }
    const blob = await res.blob();
    const cd = res.headers.get("Content-Disposition") || "";
    const m = cd.match(/filename="([^"]+)"/);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = m ? m[1] : "telemetry." + format;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
    $("ex-status").textContent = "downloaded " + a.download;
  } catch (err) {
    $("ex-status").textContent = "";
    if (err.status === 401) { signedOut("This view token is no longer valid."); return; }
    $("load-error").textContent = err.message;
  }
}

async function loadTokens() {
  const v = await api("/v1/me/telemetry/tokens");
  const t = clear("tk-rows");
  for (const k of v.tokens) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Revoke and sign out";
    btn.disabled = k.status !== "live";
    btn.addEventListener("click", async () => {
      if (!confirm("Revoke view token " + k.id + " and sign out?")) return;
      try {
        await api("/v1/me/telemetry/token", null, "DELETE");
        signedOut("You revoked the token you were signed in with.");
      } catch (err) { $("load-error").textContent = err.message; }
    });
    row(t, [k.id + (k.current ? " (this tab)" : ""), k.scope === "group" ? "linked machines" : "this machine",
      { text: k.status, cls: "st-" + k.status }, when(k.created_at), when(k.expires_at), when(k.last_used_at) || "—",
      { node: btn }]);
  }
  if (!v.tokens.length) empty(t, 7, "No view token.");
}

function currentView() {
  const v = location.hash.replace(/^#/, "").split("?")[0];
  return VIEWS.includes(v) ? v : "overview";
}

function syncURL() {
  // Only the filter goes in the address bar; the token never does.
  const q = new URLSearchParams();
  for (const k of ["from", "to", "install"]) if (state[k]) q.set(k, state[k]);
  history.replaceState(null, "", location.pathname + (q.toString() ? "?" + q : "") + "#" + currentView());
}

async function render() {
  const view = currentView();
  for (const v of VIEWS) $("view-" + v).hidden = v !== view;
  for (const a of document.querySelectorAll("#nav a")) a.classList.toggle("on", a.dataset.view === view);
  $("load-error").textContent = "";
  $("status").textContent = "loading…";
  try {
    if (view === "overview") await loadOverview();
    else if (view === "models") await loadModels();
    else if (view === "errors") await loadErrors();
    else if (view === "events") await loadEvents();
    else if (view === "reports") await loadReports();
    else await loadTokens();
    $("status").textContent = state.install ? "one machine: " + machineName(state.install) : "all my machines";
  } catch (err) {
    $("status").textContent = "";
    if (err.status === 401) { signedOut("This view token is no longer valid (expired or revoked). Make a new one in Observer."); return; }
    $("load-error").textContent = err.message;
  }
}

function signedOut(msg) {
  setToken("");
  $("app").hidden = true; $("nav").hidden = true; $("signout").hidden = true; $("scope").hidden = true;
  $("signin").hidden = false;
  $("signin-error").textContent = msg || "";
}

async function signOut() {
  // Sign out revokes the token on the server, then forgets it here.
  if (token()) {
    try { await call("DELETE", "/v1/me/telemetry/token"); } catch { /* offline: still forget it */ }
  }
  signedOut("Signed out. The view token was revoked.");
}

async function start() {
  $("signin").hidden = true;
  $("app").hidden = false; $("nav").hidden = false; $("signout").hidden = false;
  let sc;
  try {
    sc = await api("/v1/me/telemetry/scope");
  } catch (err) {
    if (err.status === 401) { signedOut("That view token was not accepted (wrong, expired or revoked)."); return; }
    $("load-error").textContent = err.message;
    return;
  }
  state.self = sc.token.install_id;
  state.machines = sc.machines.map((m) => m.install_id);
  $("scope").textContent = (sc.token.scope === "group" ? "Your linked machines" : "This machine only") +
    " · token " + sc.token.token_id + " · expires " + when(sc.token.expires_at) + " UTC";
  $("scope").hidden = false;
  const sel = $("f-install");
  sel.replaceChildren(new Option("All my machines", ""));
  for (const m of sc.machines) sel.appendChild(new Option(machineName(m.install_id) + (m.os ? " · " + m.os : ""), m.install_id));
  if (state.install && !state.machines.includes(state.install)) state.install = "";
  sel.value = state.install;
  if (!state.to) state.to = new Date().toISOString().slice(0, 10);
  if (!state.from) {
    const d = new Date(state.to + "T00:00:00Z");
    d.setUTCDate(d.getUTCDate() - 29);
    state.from = d.toISOString().slice(0, 10);
  }
  $("f-from").value = state.from; $("f-to").value = state.to;
  syncURL();
  render();
}

document.addEventListener("DOMContentLoaded", () => {
  takeFragmentToken();
  const q = new URLSearchParams(location.search);
  state.from = q.get("from") || ""; state.to = q.get("to") || ""; state.install = q.get("install") || "";
  $("signin-form").addEventListener("submit", (e) => {
    e.preventDefault();
    setToken($("token").value.trim());
    $("token").value = "";
    start();
  });
  $("signout").addEventListener("click", () => { signOut(); });
  $("filter").addEventListener("submit", (e) => {
    e.preventDefault();
    state.from = $("f-from").value; state.to = $("f-to").value; state.install = $("f-install").value;
    state.page = 1;
    syncURL();
    render();
  });
  $("cmp-form").addEventListener("submit", (e) => {
    e.preventDefault();
    state.bfrom = $("b-from").value; state.bto = $("b-to").value;
    render();
  });
  $("ev-event").addEventListener("change", () => { state.event = $("ev-event").value; state.page = 1; render(); });
  $("ex-csv").addEventListener("click", () => download("csv"));
  $("ex-json").addEventListener("click", () => download("json"));
  window.addEventListener("hashchange", () => {
    // A token handed over into an open tab signs in afresh.
    if (takeFragmentToken()) { start(); return; }
    if (!token()) return;
    syncURL(); render();
  });
  if (token()) start(); else signedOut("");
});
