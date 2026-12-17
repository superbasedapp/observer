const express = require("express");
const app = express();

app.get("/login/done", (req, res) => {
  // ruleid: js.open-redirect
  res.redirect(req.query.next);
  // ruleid: js.open-redirect
  res.redirect(302, req.body.returnTo);
  // ruleid: js.open-redirect
  res.redirect("/" + req.query.path);
  // ok: js.open-redirect
  res.redirect("/login?next=" + encodeURIComponent(req.query.next));
  // ok: js.open-redirect
  res.redirect("/items/" + req.params.id);
  // ok: js.open-redirect
  res.redirect("https://accounts.example.com/" + req.query.page);
  // ok: js.open-redirect
  res.redirect("/");
});

app.get("/go", (req, res) => {
  // ruleid: js.open-redirect
  res.setHeader("Location", req.query.to);
  res.statusCode = 302;
  res.end();
});

function followReturn() {
  const params = new URLSearchParams(window.location.search);
  // ruleid: js.open-redirect
  window.location.href = params.get("returnTo");
  // ruleid: js.open-redirect
  location.assign(location.hash.slice(1));
  // ok: js.open-redirect
  window.location.href = "/dashboard";
}

// The program's own values, not request input.
function goTo(res, target) {
  // ok: js.open-redirect
  res.redirect(target);
}

// Targets whose host is fixed before the input: a template literal that
// starts with a path on this site, or the program's own base followed by a
// fixed path segment.
app.get("/teams/:slug", (req, res) => {
  // ok: js.open-redirect
  res.redirect(`/account/${req.params.slug}/settings`);
  // ok: js.open-redirect
  res.redirect(`${settings.basePath}/teams/${req.params.slug.toLowerCase()}`);
  // ruleid: js.open-redirect
  res.redirect(`${req.query.base}/teams/${req.params.slug}`);
  // ruleid: js.open-redirect
  res.redirect(`/${req.query.to}`);
});

// A query string serialized by URLSearchParams is form-encoded.
app.get("/legacy-search", (req, res) => {
  const qs = new URLSearchParams(req.query);
  // ok: js.open-redirect
  res.redirect(settings.searchUrl + "?" + qs.toString());
});

// A Location header on a 201 Created response names the new resource.
app.post("/uploads", (req, res) => {
  const stored = storeUpload(req.body.name);
  res.status(201);
  // ok: js.open-redirect
  res.set("Location", stored.url);
  res.json(stored);
});

app.get("/out", (req, res) => {
  res.status(302);
  // ruleid: js.open-redirect
  res.set("Location", req.query.to);
  res.end();
});

// The input picks one of the program's own targets from a constant table.
const MOVED_SECTIONS = {
  "#install": "/docs/setup.html#install",
  "#upgrade": "/docs/maintenance.html#upgrade",
};

function followMovedSection() {
  const target = MOVED_SECTIONS[window.location.hash];
  if (target) {
    // ok: js.open-redirect
    window.location.replace(target);
  }
}

// A URL builder filling a fixed path template from named parameters, and
// the page's own query string and fragment kept at the end.
function backToLogin() {
  const from = new URLSearchParams(window.location.search).get("from");
  // ok: js.open-redirect
  window.location = buildUrl("/login?return={here}", { here: from });
}

function reloadWithTab(tab) {
  // ok: js.open-redirect
  window.location.href = `${window.location.pathname}?tab=${tab}${window.location.hash}`;
}
