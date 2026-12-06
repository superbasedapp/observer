// The read and check verbs of superbased-sdk (v1.49.0 lane sdk; contract
// sdk/contract/cli-verbs.json, run by the Python SDK too): every case against
// a stub, the doctor screen, the flag table and the secrecy guard.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { runVerb, VERB_FLAGS, VERB_ERRORS, DOCTOR_CHECKS, parseVerbArgs, TAIL_LAG_S } from "../dist/esm/setup/verbs.js";
import { runSetup } from "../dist/esm/setup/run.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const CONTRACT = JSON.parse(readFileSync(join(here, "../../contract/cli-verbs.json"), "utf8"));

class NoAnswer extends Error {}

/** A stub http: a key "METHOD /path?query" matches the query too; "METHOD /path" any query. */
function stub(routes) {
  const used = new Set();
  const bodies = {};
  const http = async (req) => {
    const u = new URL(req.url);
    const full = `${req.method} ${u.pathname}${u.search}`;
    const bare = `${req.method} ${u.pathname}`;
    const key = full in routes ? full : bare in routes && !Object.keys(routes).some((k) => k.startsWith(bare + "?")) ? bare : null;
    if (!key) throw new NoAnswer(`no stub for ${full}`);
    used.add(key);
    bodies[key] = req.body;
    const r = routes[key];
    return { status: r.status, body: r.body ?? null, retryAfter: "", setCookie: "" };
  };
  return { http, used, bodies };
}

function deps(env, http) {
  const out = [];
  const err = [];
  return {
    d: {
      env,
      home: mkdtempSync(join(tmpdir(), "sbo-cli-")),
      platform: process.platform,
      stdout: { write: (s) => out.push(s) },
      stderr: { write: (s) => err.push(s) },
      http,
      clock: { now: () => Date.parse("2026-12-04T12:00:00Z"), sleep: async () => {} },
    },
    out,
    err,
  };
}

/** `want` is a subset of `got` (objects by key, arrays whole). */
function assertSubset(got, want, path) {
  if (want !== null && typeof want === "object" && !Array.isArray(want)) {
    assert.ok(got && typeof got === "object", `${path}: want an object, got ${JSON.stringify(got)}`);
    for (const [k, v] of Object.entries(want)) assertSubset(got[k], v, `${path}.${k}`);
    return;
  }
  assert.deepEqual(got, want, path);
}

for (const c of CONTRACT.cases) {
  test(`cli-verbs.json: ${c.name}`, async () => {
    const s = stub(c.http);
    const { d, out, err } = deps(c.env, s.http);
    const exit = await runVerb(c.argv, d);
    const text = out.join("");
    assert.equal(exit, c.exit, `${c.name}: exit (stdout ${text}, stderr ${err.join("")})`);
    const lines = text.trim().split("\n");
    assert.equal(lines.length, 1, `${c.name}: one JSON document on stdout`);
    const doc = JSON.parse(lines[0]);
    assert.deepEqual(Object.keys(doc), CONTRACT.envelope.keys, c.name);
    assert.equal(doc.api_version, CONTRACT.envelope.api_version);
    assert.equal(doc.ok, c.exit === 0);
    assert.equal(doc.exit, c.exit);
    if (c.error) {
      assert.equal(doc.error?.code, c.error, c.name);
      assert.deepEqual(Object.keys(doc.error), CONTRACT.envelope.error_keys, c.name);
      assert.equal(CONTRACT.error_codes[c.error].exit, c.exit, `${c.name}: the code's exit`);
    } else assert.equal(doc.error, null, c.name);
    if (c.result) assertSubset(doc.result, c.result, `${c.name}: result`);
    assert.deepEqual([...s.used].sort(), Object.keys(c.http).sort(), `${c.name}: every stubbed request is made`);
    for (const [k, want] of Object.entries(c.request_bodies ?? {})) assertSubset(s.bodies[k], want, `${c.name}: body of ${k}`);
    for (const [k, v] of Object.entries(c.env)) if (k.endsWith("_KEY")) assert.ok(!(text + err.join("")).includes(v.slice(v.indexOf(".") + 1)), `${c.name}: the key's secret is never written`);
    if (c.stdout_without_json) {
      const plain = deps(c.env, stub(c.http).http);
      await runVerb(c.argv.filter((a) => a !== "--json"), plain.d);
      assert.ok(plain.out.join("").includes(c.stdout_without_json), `${c.name}: ${plain.out.join("")}`);
    }
  });
}

/** A case's details_contain: each named check's detail holds the text. */
function detailsContain(checks, want) {
  for (const [id, text] of Object.entries(want ?? {})) {
    const c = checks.find((x) => x.id === id);
    assert.ok(c && c.detail.includes(text), `${id}: ${c ? c.detail : "no such check"} lacks ${JSON.stringify(text)}`);
  }
}

test("cli-verbs.json: doctor, one screen, never a secret", async () => {
  const dc = CONTRACT.doctor.case;
  const s = stub(dc.http);
  const { d, out, err } = deps(dc.env, s.http);
  const exit = await runVerb(["doctor", "--json"], d);
  assert.equal(exit, dc.exit, err.join(""));
  const doc = JSON.parse(out.join(""));
  assert.deepEqual(doc.result.checks.map((c) => c.id), CONTRACT.doctor.checks);
  assert.deepEqual(Object.fromEntries(doc.result.checks.map((c) => [c.id, c.status])), dc.statuses);
  detailsContain(doc.result.checks, dc.details_contain);
  const ca = doc.result.checks.find((c) => c.id === "customer_api");
  assert.ok(ca.next && ca.link, "the customer API check says how to turn it on");
  const plain = deps(dc.env, stub(dc.http).http);
  await runVerb(["doctor"], plain.d);
  for (const secret of dc.never_in_output) {
    assert.ok(!(out.join("") + err.join("") + plain.out.join("") + plain.err.join("")).includes(secret), "no secret");
  }
});

for (const dc of CONTRACT.doctor.more_cases) {
  test(`cli-verbs.json: doctor: ${dc.name}`, async () => {
    const s = stub(dc.http);
    const { d, out, err } = deps(dc.env, s.http);
    const exit = await runVerb(["doctor", "--json"], d);
    assert.equal(exit, dc.exit, out.join("") + err.join(""));
    const doc = JSON.parse(out.join(""));
    const got = Object.fromEntries(doc.result.checks.map((c) => [c.id, c.status]));
    if (dc.statuses) assert.deepEqual(got, dc.statuses);
    for (const [id, st] of Object.entries(dc.statuses_subset ?? {})) assert.equal(got[id], st, id);
    detailsContain(doc.result.checks, dc.details_contain);
    assert.deepEqual([...s.used].sort(), Object.keys(dc.http).sort(), "every stubbed request is made");
    for (const [k, v] of Object.entries(dc.env)) if (k.endsWith("_KEY")) assert.ok(!(out.join("") + err.join("")).includes(v.slice(v.indexOf(".") + 1)), "never the key's secret");
  });
}

test("the verb and flag tables are the contract's", () => {
  assert.deepEqual(VERB_FLAGS, CONTRACT.verbs);
  assert.deepEqual(DOCTOR_CHECKS, CONTRACT.doctor.checks);
  assert.deepEqual(VERB_ERRORS, Object.fromEntries(Object.entries(CONTRACT.error_codes).map(([k, v]) => [k, v.exit])));
  for (const [verb, spec] of Object.entries(CONTRACT.verbs)) {
    const argv = [...verb.split(" "), ...spec.args.map(() => "x")];
    for (const f of spec.flags) {
      const a = f === "--json" || f === "--dry-run" ? [f] : [f, "1"];
      const extra = verb === "admit" && f === "--replay" ? argv.slice(0, 1) : argv;
      assert.doesNotThrow(() => parseVerbArgs([...extra, ...a]), `${verb} ${f}`);
    }
  }
});

test("the command's help lists the verbs; setup --help keeps setup's", async () => {
  const { d, out } = deps({}, stub({}).http);
  assert.equal(await runSetup(["--help"], { ...d, cwd: d.home }), 0);
  assert.match(out.join(""), /whoami[\s\S]*doctor[\s\S]*traces list[\s\S]*prompts/);
  const s = deps({}, stub({}).http);
  assert.equal(await runSetup(["setup", "--help"], { ...s.d, cwd: s.d.home }), 0);
  assert.match(s.out.join(""), /--dry-run[\s\S]*stdout carries exactly one JSON document[\s\S]*Error codes/);
  assert.match(s.out.join(""), /--replace[\s\S]*REVOKED/);
});

test("traces tail prints new traces once each and stops at --count", async () => {
  let n = 0;
  const http = async (req) => {
    n += 1;
    const u = new URL(req.url);
    assert.equal(u.pathname, "/v1/sdk/traces");
    const traces = n === 1 ? [{ trace_id: "b" }, { trace_id: "a" }] : [{ trace_id: "c" }, { trace_id: "b" }, { trace_id: "a" }];
    return { status: 200, body: { traces }, retryAfter: "", setCookie: "" };
  };
  const { d, out } = deps({ SUPERBASED_API_KEY: "k.secretsecretsecret", SUPERBASED_ORG_URL: "https://acme.superbased.app" }, http);
  assert.equal(await runVerb(["traces", "tail", "--json", "--count", "3", "--interval", "1s"], d), 0);
  const docs = out.join("").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(docs.slice(0, 3).map((x) => x.trace.trace_id), ["a", "b", "c"]);
  assert.equal(docs[3].command, "traces tail");
  assert.equal(docs[3].result.shown, 3);
});

test("traces tail asks a duration back from the server's clock and follows every page", async () => {
  const urls = [];
  const http = async (req) => {
    const u = new URL(req.url);
    urls.push(u.searchParams);
    // One poll, two pages: the newest page, then the older one.
    const page = u.searchParams.get("cursor") === "p2" ? { traces: [{ trace_id: "b" }, { trace_id: "a" }] } : { traces: [{ trace_id: "d" }, { trace_id: "c" }], next_cursor: "p2" };
    return { status: 200, body: page, retryAfter: "", setCookie: "" };
  };
  const { d, out } = deps({ SUPERBASED_API_KEY: "k.secretsecretsecret", SUPERBASED_ORG_URL: "https://acme.superbased.app" }, http);
  assert.equal(await runVerb(["traces", "tail", "--json", "--count", "4"], d), 0);
  assert.equal(urls[0].get("since"), `${TAIL_LAG_S}s`, "the lag back from the server's own clock, never an instant from this machine's");
  assert.equal(urls[0].get("limit"), "200");
  assert.equal(urls[1].get("cursor"), "p2");
  assert.equal(urls[1].get("since"), `${TAIL_LAG_S}s`);
  const docs = out.join("").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(docs.slice(0, 4).map((x) => x.trace.trace_id), ["a", "b", "c", "d"], "a burst of two pages, oldest first");
});

test("traces tail with this machine's clock an hour ahead of the server's still shows new traces (round 4)", async () => {
  // The server reads since on its own clock, as the org server does
  // (sdkapi parseTraceTime): an RFC 3339 instant as is, a duration back from
  // its now. This machine's clock runs an hour ahead; each poll the server's
  // clock moves 7 s and the machine's 7 s too (the interval).
  const serverStart = Date.parse("2026-12-04T12:00:00Z");
  let clientNow = serverStart + 3_600_000;
  let polls = 0;
  const sinces = [];
  const traces = [
    { trace_id: "t1", started_at: "2026-12-04T11:58:00Z" },
    { trace_id: "t2", started_at: "2026-12-04T12:00:05Z" },
    { trace_id: "t3", started_at: "2026-12-04T12:00:10Z" },
  ];
  const http = async (req) => {
    const u = new URL(req.url);
    const serverNow = serverStart + polls * 7_000;
    polls += 1;
    // Bounded: a tail that sees nothing ends here, not forever.
    if (polls > 10) return { status: 503, body: { error: "unavailable", message: "stop" }, retryAfter: "", setCookie: "" };
    const raw = u.searchParams.get("since");
    sinces.push(raw);
    const m = /^(\d+)s$/.exec(raw);
    const since = m ? serverNow - Number(m[1]) * 1000 : Date.parse(raw);
    // A trace is listed once it has arrived (its start, on the server's clock) and is in the window.
    const listed = traces.filter((t) => Date.parse(t.started_at) <= serverNow && Date.parse(t.started_at) >= since).reverse();
    return { status: 200, body: { traces: listed }, retryAfter: "", setCookie: "" };
  };
  const { d, out } = deps({ SUPERBASED_API_KEY: "k.secretsecretsecret", SUPERBASED_ORG_URL: "https://acme.superbased.app" }, http);
  d.clock = { now: () => clientNow, sleep: async (ms) => { clientNow += ms; } };
  assert.equal(await runVerb(["traces", "tail", "--json", "--count", "3", "--interval", "7s"], d), 0);
  const docs = out.join("").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(docs.slice(0, 3).map((x) => x.trace.trace_id), ["t1", "t2", "t3"], "each trace once, in order");
  assert.deepEqual(sinces.slice(0, 3), ["300s", "307s", "307s"], "the time since the previous poll plus the lag, on no machine's clock");
});

test("traces tail forgets an id only once a whole poll no longer lists it, and never prints it twice", async () => {
  // Poll 1 lists a; poll 2 lists a and b; poll 3 lists b only (a left the
  // window); poll 4 lists a again (say, a server window that moved back a
  // rounding second). An id is kept one whole poll past the last poll that
  // listed it, so a is still known at poll 4 and not printed again.
  const answers = [["a"], ["b", "a"], ["b"], ["c", "a"]];
  let n = 0;
  const http = async () => ({ status: 200, body: { traces: (answers[n++] ?? []).map((id) => ({ trace_id: id })) }, retryAfter: "", setCookie: "" });
  const { d, out } = deps({ SUPERBASED_API_KEY: "k.secretsecretsecret", SUPERBASED_ORG_URL: "https://acme.superbased.app" }, http);
  assert.equal(await runVerb(["traces", "tail", "--json", "--count", "3", "--interval", "1s"], d), 0);
  const docs = out.join("").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(docs.slice(0, 3).map((x) => x.trace.trace_id), ["a", "b", "c"]);
});