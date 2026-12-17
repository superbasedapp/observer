const express = require("express");
const app = express();

app.get("/hello", (req, res) => {
  const page = document.getElementById("greeting");
  // ruleid: js.xss-request-input
  page.innerHTML = "<b>Hello " + req.query.name + "</b>";
  // ok: js.xss-request-input
  page.textContent = "Hello " + req.query.name;
  // ok: js.xss-request-input
  page.innerHTML = DOMPurify.sanitize(req.query.bio);
  // ok: js.xss-request-input
  page.innerHTML = "<b>Hello</b>";
});

function showFragment() {
  const target = document.querySelector("#out");
  // ruleid: js.xss-request-input
  target.innerHTML = decodeURIComponent(location.hash.slice(1));
  const params = new URLSearchParams(window.location.search);
  // ruleid: js.xss-request-input
  document.write("<p>" + params.get("msg") + "</p>");
  // ruleid: js.xss-request-input
  target.insertAdjacentHTML("beforeend", document.referrer);
  // ok: js.xss-request-input
  target.innerHTML = "<span>" + escapeHtml(params.get("msg")) + "</span>";
  // ok: js.xss-request-input
  target.innerHTML = "<span>page " + parseInt(params.get("page"), 10) + "</span>";
}

// The program's own values, not request input.
function render(el, html) {
  // ok: js.xss-request-input
  el.innerHTML = html;
  // ok: js.xss-request-input
  document.write(html);
}

// Markup fetched from the app's own server: the page URL only chose what to
// ask for, and the response body is the server's reply.
async function loadTab() {
  const panel = document.querySelector("#panel");
  const tab = new URLSearchParams(location.search).get("tab");
  const response = await fetch("/panels?tab=" + tab);
  // ok: js.xss-request-input
  panel.innerHTML = await response.text();
  const cards = await (await fetch(`/api/cards${window.location.search}`)).json();
  // ok: js.xss-request-input
  panel.insertAdjacentHTML("beforeend", cards.html);
}

// Server responses: Express sends a string as text/html unless the handler
// set another type; Node's own response has none, so a browser sniffs it.
app.get("/search", (req, res) => {
  // ruleid: js.xss-request-input
  res.send("<h1>Results for " + req.query.q + "</h1>");
});

app.get("/greet/:name", (req, res) => {
  // ruleid: js.xss-request-input
  res.status(200).send(`<p>Hello ${req.params.name}</p>`);
});

app.get("/raw", (req, res) => {
  const msg = req.query.msg;
  // ruleid: js.xss-request-input
  res.write("<div>" + msg + "</div>");
  // ruleid: js.xss-request-input
  res.end(msg);
});

app.get("/html", (req, res) => {
  res.type("html");
  // ruleid: js.xss-request-input
  res.send(req.query.page);
});

app.get("/api", (req, res) => {
  // ok: js.xss-request-input
  res.send({ q: req.query.q });
  // ok: js.xss-request-input
  res.json({ q: req.query.q });
  // ok: js.xss-request-input
  res.send([req.query.q]);
});

app.get("/plain", (req, res) => {
  res.type("text/plain");
  // ok: js.xss-request-input
  res.send("You searched for " + req.query.q);
});

app.get("/plain2", (req, res) => {
  // ok: js.xss-request-input
  res.type("txt").send("You searched for " + req.query.q);
  // ok: js.xss-request-input
  res.status(400).type("json").send(JSON.stringify({ q: req.query.q }));
});

app.get("/plain3", (req, res) => {
  res.set("Content-Type", "application/json");
  // ok: js.xss-request-input
  res.send(JSON.stringify({ q: req.query.q }));
});

app.get("/escaped", (req, res) => {
  // ok: js.xss-request-input
  res.send("<h1>Results for " + escapeHtml(req.query.q) + "</h1>");
  // ok: js.xss-request-input
  res.send("<h1>Page " + parseInt(req.query.page, 10) + "</h1>");
  // ok: js.xss-request-input
  res.render("search", { q: req.query.q });
});

require("http").createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain" });
  // ok: js.xss-request-input
  res.end("echo " + req.query);
});

function own(res, html) {
  // ok: js.xss-request-input
  res.send(html);
}
