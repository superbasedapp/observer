// App approvals (lane W3-APPROVALS, gap row C3): sdk/contract/approval-cases.json
// through admit()'s defer options and the approvals client. The defer
// fields go to the organization's admit route only; the 202 defer answer is
// a verdict; waitForApproval never rejects; a second consume is a verdict.
import { test, beforeEach, before, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";

import * as sb from "../dist/esm/index.js";
import { resetAdvertisedTimeouts } from "../dist/esm/admit.js";
import { reset, startStub } from "./helpers.mjs";

const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contract");
const FILE = join(contractDir, "approval-cases.json");
const C = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : null;
const skip = !C && "sdk/contract is not present";

/** The contract's admit options (wire names) as admit() options. */
function admitOpts(o) {
  return { tool: o.tool, args: o.args, runId: o.run_id, reviewer: o.reviewer, defer: o.defer };
}

/** The contract's call (wire names) as an ApprovalCall. */
function approvalCall(c) {
  return { tool: c.tool, args: c.args, service: c.service, runId: c.run_id, reviewer: c.reviewer };
}

/** The verdict's value for each wire name of the contract's verdict expectations. */
function verdictWire(v) {
  return {
    allowed: v.allowed,
    decision: v.decision,
    code: v.code,
    approval_id: v.approvalId,
    approval_status: v.approvalStatus,
    retry_after_ms: v.retryAfterMs,
    expires_at: v.expiresAt,
    reason: v.reason,
  };
}

function assertVerdict(v, expect, what) {
  const got = verdictWire(v);
  for (const [k, want] of Object.entries(expect)) assert.deepEqual(got[k], want, `${what}: ${k}`);
}

function assertApproval(a, expect, what) {
  assert.deepEqual(
    { id: a.id, status: a.status, expires_at: a.expiresAt, decided_at: a.decidedAt, retry_after_ms: a.retryAfterMs },
    expect,
    what,
  );
}

const POLL = C ? Object.fromEntries(C.poll.map((p) => [p.name, p])) : {};

let gw;
let machine;
before(async () => {
  gw = await startStub();
  machine = await startStub();
});
after(async () => {
  await gw.close();
  await machine.close();
});
beforeEach(async () => {
  await reset();
  resetAdvertisedTimeouts();
  for (const s of [gw, machine]) {
    s.requests.length = 0;
    s.queue.length = 0;
    s.handler = null;
    s.reply({});
  }
});

function online() {
  sb.init({ exporter: new InMemorySpanExporter(), destination: "online", orgUrl: gw.url, apiKey: "sk-org" });
}

// --- admit: the defer options and the additive verdict fields ----------------------------

test("defer_202: the deferred ask is a verdict carrying the approval", { skip }, async () => {
  const c = C.defer_202;
  gw.handler = () => ({ status: c.status, body: c.body, headers: c.headers });
  const v = await sb.admit("please refund o-1", { orgUrl: gw.url, apiKey: "sk-org", ...admitOpts(C.admit_request.options) });
  assertVerdict(v, c.expect, "defer_202");
  assert.equal(v.httpStatus, c.status);
  assert.equal(v.degraded, "");
  assert.equal(v.verdictId, c.body.verdict_id);
  const r = gw.requests.at(-1);
  assert.equal(r.path, "/v1/sdk/admit");
  assert.equal(r.headers.authorization, "Bearer sk-org");
  for (const [k, want] of Object.entries(C.admit_request.body_fields)) assert.deepEqual(r.body[k], want, `body ${k}`);
});

test("park_unavailable: the ask is answered as without defer", { skip }, async () => {
  const c = C.park_unavailable;
  gw.handler = () => ({ status: c.status, body: c.body });
  const v = await sb.admit("please refund o-1", { orgUrl: gw.url, apiKey: "sk-org", ...admitOpts(C.admit_request.options) });
  assertVerdict(v, c.expect, "park_unavailable");
  assert.equal(v.allowed, false, "never admits");
});

test("verdict_fields: every additive field, empty when the body lacks it", { skip }, async () => {
  gw.reply({ allowed: true, decision: "allow", mode: "enforce" });
  const v = await sb.admit("hi", { orgUrl: gw.url, apiKey: "sk-org" });
  for (const row of C.verdict_fields) {
    assert.ok(row.typescript in v, `${row.wire} -> ${row.typescript}`);
    assert.ok(v[row.typescript] === "" || v[row.typescript] === 0, `${row.typescript} is empty`);
  }
  // A degraded verdict carries them empty too.
  gw.reply("nope", 500);
  const d = await sb.admit("hi", { orgUrl: gw.url, apiKey: "sk-org" });
  for (const row of C.verdict_fields) assert.ok(d[row.typescript] === "" || d[row.typescript] === 0, `degraded ${row.typescript}`);
});

test("admit_request: a field the caller did not set is not sent", { skip }, async () => {
  gw.reply({ allowed: true, decision: "allow", mode: "enforce" });
  await sb.admit("hi", { orgUrl: gw.url, apiKey: "sk-org" });
  await sb.admit("hi", { orgUrl: gw.url, apiKey: "sk-org", defer: false, tool: "", runId: "" });
  for (const r of gw.requests) for (const k of C.admit_request.omitted_when_unset) assert.ok(!(k in r.body), `${k} omitted`);
  await sb.admit("hi", { orgUrl: gw.url, apiKey: "sk-org", tool: "refund" });
  assert.deepEqual(
    C.admit_request.omitted_when_unset.filter((k) => k in gw.requests.at(-1).body),
    ["tool"],
  );
});

test("admit_request: the defer fields never go to a machine's admission check", { skip }, async () => {
  machine.reply({ allowed: true, decision: "allow", mode: "enforce" });
  const opts = admitOpts(C.admit_request.options);
  // An explicit machine endpoint, the env's, and the local destination.
  await sb.admit("hi", { endpoint: machine.url + "/api/obs/admission/check", ...opts });
  process.env.SUPERBASED_ADMISSION_ENDPOINT = machine.url + "/api/obs/admission/check";
  await sb.admit("hi", opts);
  delete process.env.SUPERBASED_ADMISSION_ENDPOINT;
  sb.init({ exporter: new InMemorySpanExporter(), destination: "local", nodeUrl: machine.url });
  await sb.admit("hi", opts);
  const posts = machine.requests.filter((r) => r.method === "POST");
  assert.equal(posts.length, 3);
  for (const r of posts) {
    for (const k of C.admit_request.never_sent_to_machine_route) assert.ok(!(k in r.body), `${k} never sent to ${r.path}`);
    assert.equal(r.body.text, "hi");
  }
});

test("admit_request: an org answering mode off under both: the org got the fields, the machine none", { skip }, async () => {
  gw.reply({ allowed: true, decision: "allow", mode: "off" });
  machine.reply({ allowed: false, decision: "deny", mode: "enforce" });
  sb.init({ exporter: new InMemorySpanExporter(), destination: "both", orgUrl: gw.url, apiKey: "sk-org", nodeUrl: machine.url });
  const v = await sb.admit("hi", admitOpts(C.admit_request.options));
  assert.equal(v.decision, "deny", "the machine decided");
  const org = gw.requests.find((r) => r.path === "/v1/sdk/admit");
  assert.ok(org, "the org was asked first");
  for (const [k, want] of Object.entries(C.admit_request.body_fields)) assert.deepEqual(org.body[k], want, `org body ${k}`);
  const m = machine.requests.find((r) => r.method === "POST" && r.path.endsWith("/api/obs/admission/check"));
  assert.ok(m, "the machine was asked");
  for (const k of C.admit_request.never_sent_to_machine_route) assert.ok(!(k in m.body), `${k} never sent to the machine`);
  assert.equal(m.headers.authorization, undefined, "the key never goes to the machine");
});

test("admit_request: an explicit endpoint on the org's admit path gets the fields", { skip }, async () => {
  gw.reply({ allowed: true, decision: "allow", mode: "enforce" });
  await sb.admit("hi", { endpoint: gw.url + "/v1/sdk/admit", apiKey: "sk-org", ...admitOpts(C.admit_request.options) });
  for (const [k, want] of Object.entries(C.admit_request.body_fields)) assert.deepEqual(gw.requests.at(-1).body[k], want, k);
});

// --- the approvals client -----------------------------------------------------------------

test("request_approval: parks the call on the org with the key", { skip }, async () => {
  const c = C.request_approval;
  gw.handler = (r) => (r.method === "POST" && r.path === "/v1/sdk/approvals" ? { status: c.status, body: c.body } : undefined);
  online();
  const a = await sb.requestApproval(approvalCall(c.call));
  assertApproval(a, c.expect, "request_approval");
  const r = gw.requests.at(-1);
  assert.equal(r.path, "/v1/sdk/approvals");
  assert.equal(r.headers.authorization, "Bearer sk-org");
  assert.equal(r.headers["x-sbo-sdk-api-version"], "1");
  assert.deepEqual(r.body, c.call, "the call, by its wire names, and nothing else");
});

test("request_approval: the service defaults to admit()'s, trace_id is the caller's", async () => {
  online();
  gw.reply({ allowed: true, decision: "allow", mode: "enforce" });
  await sb.admit("hi");
  const service = gw.requests.at(-1).body.service;
  assert.ok(service);
  gw.reply({ id: "apr_3", status: "pending" }, 202);
  await sb.requestApproval({ tool: "refund", traceId: "0af7651916cd43dd8448eb211c80319c" });
  assert.deepEqual(gw.requests.at(-1).body, { tool: "refund", service, trace_id: "0af7651916cd43dd8448eb211c80319c" });
});

test("request_approval: a tool is required, checked before any call", async () => {
  online();
  await assert.rejects(sb.requestApproval({}), RangeError);
  await assert.rejects(sb.requestApproval({ tool: "  " }), RangeError);
  await assert.rejects(sb.getApproval(""), RangeError);
  await assert.rejects(sb.consumeApproval("", { tool: "x" }), RangeError);
  assert.equal(gw.requests.length, 0);
});

test("poll: every approval view", { skip }, async () => {
  online();
  for (const p of C.poll) {
    gw.handler = (r) => (r.method === "GET" && r.path === "/v1/sdk/approvals/apr_1" ? { status: p.status, body: p.body } : undefined);
    assertApproval(await sb.getApproval("apr_1"), p.expect, p.name);
  }
  assert.equal(gw.requests.at(-1).headers.authorization, "Bearer sk-org");
});

/** Answer each GET of apr_1 with the next named poll row (the last one repeats). */
function scriptPolls(names) {
  let i = 0;
  gw.handler = (r) => {
    if (r.method !== "GET" || r.path !== "/v1/sdk/approvals/apr_1") return undefined;
    const name = names[Math.min(i++, names.length - 1)];
    if (name === "not_found") return { status: 404, body: { error: "not_found", message: "no such approval", api_version: "v1" } };
    if (name === "error") return { status: 500, body: { error: "internal", message: "boom", api_version: "v1" } };
    return { status: POLL[name].status, body: POLL[name].body };
  };
}

/** A sleep that records what it was asked and waits only a few ms of it. */
function recordingSleep(log) {
  return (ms) => {
    log.push(ms);
    return new Promise((r) => setTimeout(r, Math.min(ms, 5)));
  };
}

for (const w of C ? C.wait : []) {
  test(`wait: ${w.name}`, async () => {
    online();
    scriptPolls(w.polls);
    const slept = [];
    const got = await sb.waitForApproval("apr_1", w.timeout_ms, { sleep: recordingSleep(slept) });
    assert.equal(got, w.expect);
    for (const ms of slept) assert.ok(ms > 0 && ms <= Math.min(5000, w.timeout_ms), `slept ${ms}ms within the deadline`);
    if (w.timeout_ms >= 5000) assert.ok(slept.every((ms) => ms === 5000), "retry_after_ms honoured");
  });
}

test("wait: retry_after_ms is honoured, 5000 when absent, and it never rejects", async () => {
  online();
  const answers = [
    { status: 200, body: { id: "apr_1", status: "pending", retry_after_ms: 1234 } },
    { status: 200, body: { id: "apr_1", status: "pending" } },
    { status: 200, body: { id: "apr_1", status: "approved" } },
  ];
  gw.handler = (r) => (r.path === "/v1/sdk/approvals/apr_1" ? answers.shift() : undefined);
  const slept = [];
  assert.equal(await sb.waitForApproval("apr_1", 60_000, { sleep: recordingSleep(slept) }), "approved");
  assert.deepEqual(slept, [1234, 5000]);
  // No online target, a bad id, a sleep that throws: still a status.
  await sb._resetForTests();
  assert.equal(await sb.waitForApproval("apr_1", 10, { orgUrl: "" }), "error");
  online();
  assert.equal(await sb.waitForApproval("", 10), "error");
  gw.handler = () => ({ status: 200, body: POLL.pending.body });
  assert.equal(await sb.waitForApproval("apr_1", 60_000, { sleep: () => Promise.reject(new Error("x")) }), "error");
});

for (const c of C ? C.consume : []) {
  test(`consume: ${c.name}`, async () => {
    online();
    gw.handler = (r) =>
      r.method === "POST" && r.path === "/v1/sdk/approvals/apr_1/consume" ? { status: c.status, body: c.body, headers: c.headers ?? {} } : undefined;
    const call = approvalCall(C.request_approval.call);
    delete call.reviewer;
    const v = await sb.consumeApproval("apr_1", call);
    assertVerdict(v, c.expect, c.name);
    assert.equal(v.httpStatus, c.status);
    const r = gw.requests.at(-1);
    assert.equal(r.headers.authorization, "Bearer sk-org");
    assert.deepEqual(r.body, { tool: "refund", args: { order: "o-1", amount: 10 }, service: "checkout", run_id: "run-1" });
  });
}

test("consume: a message-only admit approval presents the text", async () => {
  online();
  gw.reply(C ? C.consume[0].body : { allowed: true, decision: "allow" });
  await sb.consumeApproval("apr_1", { text: "please refund order o-1", service: "checkout" });
  assert.deepEqual(gw.requests.at(-1).body, { service: "checkout", text: "please refund order o-1" });
});

test("errors: not_found and bad_request reject like the other control calls", async () => {
  online();
  gw.reply({ error: "not_found", message: "app approvals are off for this organization", api_version: "v1" }, 404);
  // Each call starts when it is awaited: three started at once could reject
  // before the loop reaches them (an unhandled rejection, a timing flake).
  for (const call of [() => sb.requestApproval({ tool: "refund" }), () => sb.getApproval("apr_x"), () => sb.consumeApproval("apr_x", { tool: "refund" })]) {
    await assert.rejects(call(), (e) => e instanceof sb.ApprovalError && e.status === 404 && e.code === "not_found");
  }
  gw.reply({ error: "bad_request", message: "args has a duplicate member", api_version: "v1" }, 400);
  await assert.rejects(sb.requestApproval({ tool: "refund" }), (e) => e instanceof sb.ApprovalError && e.status === 400 && e.code === "bad_request");
  await assert.rejects(sb.consumeApproval("apr_1", { tool: "refund" }), (e) => e instanceof sb.ApprovalError && e.status === 400);
  // A 409 that is not a second use stays an error.
  gw.reply({ error: "conflict", message: "x" }, 409);
  await assert.rejects(sb.consumeApproval("apr_1", { tool: "refund" }), (e) => e instanceof sb.ApprovalError && e.status === 409);
  gw.reply("not json", 200);
  await assert.rejects(sb.getApproval("apr_1"), (e) => e instanceof sb.ApprovalError && e.code === "bad_response");
});

test("the key rides only to the org: no online target, no call", async () => {
  sb.init({ exporter: new InMemorySpanExporter(), destination: "local", nodeUrl: machine.url, apiKey: "sk-org" });
  await assert.rejects(sb.requestApproval({ tool: "refund" }), (e) => e instanceof sb.ApprovalError && e.code === "no_target");
  await assert.rejects(sb.getApproval("apr_1"), (e) => e instanceof sb.ApprovalError && e.code === "no_target");
  await assert.rejects(sb.consumeApproval("apr_1", { tool: "refund" }), (e) => e instanceof sb.ApprovalError && e.code === "no_target");
  assert.equal(await sb.waitForApproval("apr_1", 10), "error");
  assert.equal(machine.requests.length, 0);
});
