// Sandboxes for your app: every entry of sdk/contract/sandbox-cases.json
// (cases, node_checks, client_errors) through the sandbox client against a
// stub node, plus the token rules (only in the Authorization header, never
// in an error or a URL).
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";

import * as sb from "../dist/esm/index.js";
import { deadUrl, reset, startStub } from "./helpers.mjs";

const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contract");
const FILE = join(contractDir, "sandbox-cases.json");
const C = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : null;
const skip = !C && "sdk/contract is not present";
const BROWSER_HEADERS = ["origin", "referer", "sec-fetch-site", "sec-fetch-dest", "sec-fetch-user"];

let stub;
before(async () => {
  stub = await startStub();
});
after(async () => {
  await stub?.close();
});
beforeEach(async () => {
  await reset();
  stub.requests.length = 0;
  stub.queue.length = 0;
  stub.handler = null;
});

const limits = (l) => (l ? { wallMs: l.wall_ms, outputBytes: l.output_bytes } : undefined);
const files = (fs) => (fs ?? []).map((f) => (f.bytes_b64 !== undefined ? { path: f.path, content: new Uint8Array(Buffer.from(f.bytes_b64, "base64")) } : { path: f.path, content: f.content }));
const boxWire = (b) => ({
  id: b.id, profile: b.profile, isolation: b.isolation, network: b.network, expires_at: b.expiresAt,
  max_expires_at: b.maxExpiresAt, run_id: b.runId, backend: b.backend,
});
const runWire = (r) => ({
  exit_code: r.exitCode, outcome: r.outcome, stdout: r.stdout, stderr: r.stderr, stdout_truncated: r.stdoutTruncated,
  stderr_truncated: r.stderrTruncated, granted: r.granted, used: r.used, exec_id: r.execId, detail: r.detail,
});
const createOpts = (a) => {
  const o = {};
  if (a.profile !== undefined) o.profile = a.profile;
  if (a.minIsolation !== undefined) o.minIsolation = a.minIsolation;
  if (a.network !== undefined) o.network = a.network;
  if (a.ttl !== undefined) o.ttl = a.ttl;
  if (a.runId !== undefined) o.runId = a.runId;
  return o;
};

/** Runs one contract case's call; answers the result in wire names, or {error}, and the stream's events. */
async function perform(client, call) {
  const a = call.args ?? {};
  const o = call.options ?? {};
  try {
    switch (call.op) {
      case "status": {
        const r = await client.status();
        const out = {};
        for (const k of ["app_id", "status", "backend", "quota"]) out[k] = r[k];
        return { result: out };
      }
      case "create":
        return { result: boxWire((await client.create(createOpts(a))).info) };
      case "extend": {
        const box = client.box(call.box);
        const info = await box.extend(a.ttl !== undefined ? { ttl: a.ttl } : {});
        assert.deepEqual(box.info, info, "extend updates the box's info");
        return { result: boxWire(info) };
      }
      case "writeFiles":
        return { result: { written: await client.box(call.box).writeFiles(files(a.files)) } };
      case "readFile": {
        const r = await client.box(call.box).readFile(a.path, a.max);
        return { result: { content_b64: Buffer.from(r.bytes).toString("base64"), size: r.size } };
      }
      case "run": {
        const cmd = a.argv ?? { code: a.code, runtime: a.runtime };
        const ro = { limits: limits(o.limits), ...(o.env ? { env: o.env } : {}) };
        if (!o.stream) return { result: runWire(await client.box(call.box).run(cmd, ro)) };
        const st = client.box(call.box).run(cmd, { ...ro, stream: true });
        const events = [];
        for await (const ev of st) events.push({ type: ev.type, data: ev.data });
        return { events, result: runWire(await st.result) };
      }
      case "stop":
        return { result: { deleted: await client.box(call.box).stop() } };
      case "runCode": {
        const opts = { ...createOpts(a), runtime: a.runtime, files: a.files ? files(a.files) : undefined, limits: limits(a.limits) };
        return { result: runWire(await client.runCode(a.code, opts)) };
      }
    }
  } catch (e) {
    if (e instanceof sb.SandboxError) {
      assert.ok(!String(e).includes(C.token) && !e.message.includes(C.token) && !inspect(e).includes(C.token), "the token is never in an error");
      return { error: { code: e.code, status: e.status, message: e.message } };
    }
    throw e;
  }
  throw new Error(`unknown op ${call.op}`);
}

function answer(c) {
  if (c.response.ndjson) {
    return { status: c.response.status, body: c.response.ndjson.map((l) => JSON.stringify(l)).join("\n") + "\n", headers: { "Content-Type": "application/x-ndjson" } };
  }
  if (typeof c.response.body === "string") return { status: c.response.status, body: c.response.body, headers: { "Content-Type": "text/plain" } };
  return { status: c.response.status, body: c.response.body };
}

for (const c of C?.cases ?? []) {
  test(`sandbox contract case ${c.name}`, async () => {
    stub.queue.push(answer(c));
    const client = new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token });
    const got = await perform(client, c.call);
    assert.equal(stub.requests.length, 1, "one request");
    const req = stub.requests[0];
    assert.equal(req.method, c.request.method, "method");
    const u = new URL(req.path, "http://x");
    assert.equal(u.pathname, c.request.path, "path");
    if (c.request.query) assert.deepEqual(Object.fromEntries(u.searchParams), c.request.query, "query");
    else assert.equal(u.search, "", "no query");
    if (c.request.body !== undefined) assert.deepEqual(req.body, c.request.body, "body");
    else assert.ok(Buffer.isBuffer(req.body) && req.body.length === 0, "no body");
    assert.equal(req.headers.authorization, `Bearer ${C.token}`, "auth");
    // The token rides only in the Authorization header.
    assert.ok(!req.path.includes(C.token), "not in the URL");
    assert.ok(!JSON.stringify(Buffer.isBuffer(req.body) ? req.body.toString() : req.body).includes(C.token), "not in the body");
    for (const [k, v] of Object.entries(req.headers)) if (k !== "authorization") assert.ok(!String(v).includes(C.token), `not in ${k}`);
    for (const h of BROWSER_HEADERS) assert.equal(req.headers[h], undefined, `no ${h}`);
    if (c.expect.error) {
      assert.ok(got.error, `an error: ${JSON.stringify(got)}`);
      for (const [k, v] of Object.entries(c.expect.error)) assert.equal(got.error[k], v, `error ${k}`);
      if (c.expect.error.code === "sandbox_unsupported") assert.ok(got.error.message.includes(stub.url) && got.error.message.includes("apps.sandbox"));
    } else {
      assert.deepEqual(got.result, c.expect.result, "result");
    }
    if (c.expect.events) assert.deepEqual(got.events, c.expect.events, "events");
  });
}

for (const n of C?.node_checks ?? []) {
  test(`sandbox node check ${n.node}`, async () => {
    if (n.ok) {
      assert.ok(sb.sandboxCheckNode(n.node).startsWith(n.node.split("://")[0] + "://"));
      return;
    }
    assert.throws(() => sb.sandboxCheckNode(n.node), (e) => e instanceof sb.SandboxError && e.code === "node_not_loopback" && e.status === 0);
    // Through the client too: refused before any call, from the option and from the environment.
    await assert.rejects(new sb.SandboxClient({ nodeUrl: n.node, appToken: C.token }).status(), (e) => e.code === "node_not_loopback" && e.status === 0);
    process.env.SUPERBASED_NODE_URL = n.node;
    process.env[sb.SANDBOX_APP_TOKEN_ENV] = C.token;
    await assert.rejects(sb.sandbox.create(), (e) => e.code === "node_not_loopback" && !e.message.includes(C.token));
  });
}

for (const ce of C?.client_errors ?? []) {
  test(`sandbox client error ${ce.name}`, async () => {
    const client = new sb.SandboxClient({ nodeUrl: ce.node, appToken: ce.token });
    await assert.rejects(client.status(), (e) => {
      assert.ok(e instanceof sb.SandboxError);
      for (const [k, v] of Object.entries(ce.expect.error)) assert.equal(e[k], v, k);
      if (ce.token) assert.ok(!e.message.includes(ce.token) && !inspect(e).includes(ce.token));
      if (e.code === "node_unreachable") assert.ok(e.message.includes(ce.node) && e.message.includes("observer start"));
      return true;
    });
  });
}

test("sandbox: no token sends nothing", { skip }, async () => {
  await assert.rejects(new sb.SandboxClient({ nodeUrl: stub.url }).create(), (e) => e.code === "no_app_token" && e.status === 0 && e.message.includes("observer apps sandbox token mint"));
  assert.equal(stub.requests.length, 0);
});

test("sandbox: unreachable names the node, not the token", { skip }, async () => {
  const url = await deadUrl();
  await assert.rejects(new sb.SandboxClient({ nodeUrl: url, appToken: C.token }).create({ profile: "x" }), (e) => {
    assert.equal(e.code, "node_unreachable");
    assert.equal(e.status, 0);
    assert.ok(e.message.includes(url) && e.message.includes("`observer start`"));
    assert.ok(!inspect(e).includes(C.token));
    return true;
  });
});

test("sandbox: token and node from the environment", { skip }, async () => {
  process.env.SUPERBASED_NODE_URL = stub.url;
  process.env[sb.SANDBOX_APP_TOKEN_ENV] = C.token;
  stub.queue.push({ status: 201, body: { box: { id: "sbx-env", network: "none", backend: "sandhold" } } });
  const box = await sb.sandbox.create();
  assert.equal(box.id, "sbx-env");
  assert.equal(stub.requests[0].headers.authorization, `Bearer ${C.token}`);
});

test("sandbox: the default node", { skip }, () => {
  assert.equal(sb.SANDBOX_DEFAULT_NODE, C.auth.default_node);
  assert.equal(sb.SANDBOX_APP_TOKEN_ENV, C.auth.token_env);
  assert.equal(sb.SANDBOX_NODE_URL_ENV, C.auth.node_env);
  assert.equal(sb.SANDBOX_SCOPE, C.auth.scope);
  assert.equal(sb.SANDBOX_LOCAL_PREFIX, C.prefixes.local);
});

test("sandbox: never follows a redirect", { skip }, async () => {
  stub.queue.push({ status: 302, body: "", headers: { Location: stub.url + "/elsewhere" } });
  await assert.rejects(new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token }).status(), (e) => e.code === "http_302" && e.status === 302);
  assert.equal(stub.requests.length, 1);
});

test("sandbox: the token is never in an inspect or JSON of a client or box", { skip }, () => {
  const c = new sb.SandboxClient({ nodeUrl: "http://127.0.0.1:8081", appToken: C.token });
  assert.ok(!inspect(c, { depth: 5, showHidden: true }).includes(C.token));
  assert.ok(!JSON.stringify(c).includes(C.token));
  const box = c.box("sbx-1");
  assert.ok(!inspect(box, { depth: 5, showHidden: true }).includes(C.token));
  assert.ok(!JSON.stringify(box).includes(C.token));
});

test("sandbox: no app-token request in the SDK", () => {
  assert.equal(sb.requestAppToken, undefined);
  assert.equal(sb.sandbox.requestAppToken, undefined);
});

test("sandbox: a streamed run's result settles without iterating", { skip }, async () => {
  stub.queue.push({ status: 200, body: '{"type":"stdout","data":"a"}\n{"type":"exit","result":{"exit_code":3,"outcome":"error"}}\n', headers: { "Content-Type": "application/x-ndjson" } });
  const r = await new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token }).box("b").run(["ls"], { stream: true }).result;
  assert.equal(r.exitCode, 3);
  assert.equal(r.stdout, "a");
  assert.equal(stub.requests.length, 1);
});

test("sandbox: leaving a stream early cancels it and settles result", { skip }, async () => {
  stub.handler = () => undefined;
  // A node that streams one line and then holds the run open.
  const http = await import("node:http");
  let closed = false;
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/x-ndjson" });
    res.write('{"type":"stdout","data":"a"}\n');
    req.on("close", () => (closed = true));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const st = new sb.SandboxClient({ nodeUrl: `http://127.0.0.1:${srv.address().port}`, appToken: C.token }).box("b").run(["sleep", "60"], { stream: true });
    for await (const ev of st) {
      assert.equal(ev.data, "a");
      break;
    }
    await assert.rejects(st.result, (e) => e instanceof sb.SandboxError && e.code === "canceled");
    for (let i = 0; i < 50 && !closed; i++) await new Promise((r) => setTimeout(r, 10));
    assert.ok(closed, "the request was dropped");
  } finally {
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
  }
});

test("sandbox: a signal kept for many streamed runs keeps no listener", { skip }, async () => {
  const { getEventListeners } = await import("node:events");
  const ctl = new AbortController();
  const box = new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token }).box("b");
  for (let i = 0; i < 3; i++) {
    stub.queue.push({ status: 200, body: '{"type":"exit","result":{"exit_code":0,"outcome":"ok"}}\n', headers: { "Content-Type": "application/x-ndjson" } });
    const r = await box.run(["true"], { stream: true, signal: ctl.signal }).result;
    assert.equal(r.exitCode, 0);
  }
  // The pump's finally runs just after result settles.
  for (let i = 0; i < 50 && getEventListeners(ctl.signal, "abort").length; i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(getEventListeners(ctl.signal, "abort").length, 0);
});

test("sandbox: a signal cancels a call", { skip }, async () => {
  stub.delayMs = 1000;
  const ctl = new AbortController();
  setTimeout(() => ctl.abort(), 30);
  await assert.rejects(new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token }).create({ signal: ctl.signal }), (e) => e.code === "canceled" && e.status === 0);
  stub.delayMs = 0;
});

test("sandbox: the SDK's own timeout is timeout, not node_unreachable", { skip }, async () => {
  stub.delayMs = 1000;
  await assert.rejects(new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token, timeoutMs: 50 }).status(), (e) => e.code === "timeout" && e.status === 0);
  stub.delayMs = 0;
});

test("sandbox: the timeouts sit above the node's", () => {
  assert.equal(sb.SANDBOX_CREATE_TIMEOUT_MS, 360_000);
  assert.equal(sb.SANDBOX_RUN_MARGIN_MS, 60_000);
  assert.equal(sb.SANDBOX_DEFAULT_WALL_MS, 600_000);
});

test("sandbox: no exit status is -1", () => {
  assert.equal(sb.sandboxParseRunResult({ outcome: "error" }).exitCode, -1);
  assert.equal(sb.sandboxParseRunResult({ exit_code: 0 }).exitCode, 0);
});

test("sandbox: a bad env name is refused before any call", { skip }, async () => {
  const c = new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token });
  for (const e of [{ "": "x" }, { "A=B": "x" }]) {
    await assert.rejects(c.box("b").run(["ls"], { env: e }), (err) => err.code === "bad_request");
  }
  assert.equal(stub.requests.length, 0);
});

test("sandbox: a proxy in the environment is never used", { skip }, async () => {
  process.env.HTTP_PROXY = "http://127.0.0.1:1";
  process.env.http_proxy = "http://127.0.0.1:1";
  try {
    stub.queue.push({ status: 200, body: { app_id: "a" } });
    const st = await new sb.SandboxClient({ nodeUrl: stub.url, appToken: C.token }).status();
    assert.equal(st.app_id, "a");
  } finally {
    delete process.env.HTTP_PROXY;
    delete process.env.http_proxy;
  }
});

// The package root carries only prefixed sandbox names: a generic one
// (Box, APP_TOKEN_ENV and the like) would collide with an app's own.
test("sandbox root exports are prefixed", () => {
  for (const name of ["Box", "parseRunResult", "checkSandboxNode", "APP_TOKEN_ENV", "NODE_URL_ENV", "DEFAULT_SANDBOX_NODE"]) {
    assert.equal(name in sb, false, `${name} is still a root export`);
  }
  for (const name of ["SandboxBox", "sandboxParseRunResult", "sandboxCheckNode", "SANDBOX_APP_TOKEN_ENV", "SANDBOX_NODE_URL_ENV", "SANDBOX_DEFAULT_NODE"]) {
    assert.ok(name in sb, `${name} is not a root export`);
  }
});
