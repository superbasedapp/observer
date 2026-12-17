// The AI Apps seam fixtures (sdk/contract/verdict-cases.json,
// admission-route-cases.json, policy-verify-cases.json and
// fixtures/setup/sdk-credential-file-seam.json) and admit()'s route
// behaviour (docs/plans/ai-apps-seam-build-contract-2026-12-02.md).
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import * as sb from "../dist/esm/index.js";
import * as seam from "../dist/esm/seam.js";
import * as dest from "../dist/esm/destination.js";
import { degradedFix, _machineRecheckForTests, _setMachineRecheckMsForTests } from "../dist/esm/admit.js";
import { parseCredentialText } from "../dist/esm/credfile.js";
import { deadUrl, reset, startStub, NO_CREDENTIAL_FILE } from "./helpers.mjs";
import { dirname } from "node:path";
import { rmSync } from "node:fs";

// In-sdk tests write a policy replay floor beside the never-a-file credential path.
after(() => rmSync(dirname(NO_CREDENTIAL_FILE), { recursive: true, force: true }));

const contract = (name) => JSON.parse(readFileSync(fileURLToPath(new URL(`../../contract/${name}`, import.meta.url)), "utf8"));
const VERDICTS = contract("verdict-cases.json");
const ROUTES = contract("admission-route-cases.json");
const VERIFY = contract("policy-verify-cases.json");

test("advertised tokens and capability rows match the generated table", () => {
  assert.deepEqual([...seam.ADVERTISED].sort(), [...VERDICTS.sdk_capabilities].sort());
  const caps = contract("admission-sdk-capabilities.json");
  assert.deepEqual(seam.CAP_ROWS, caps.rows.map((r) => [r.token, r.when, r.fields ?? r.types ?? []]));
  assert.deepEqual([...seam.KNOWN_CRITERION_TYPES].sort(), caps.known_criterion_types);
});

for (const c of VERDICTS.cases) {
  test(`verdict case ${c.id}`, () => {
    const e = c.expect;
    const p = seam.planFor(JSON.stringify(c.policy));
    assert.equal(p.outcome === "local" ? "decided" : p.outcome, e.outcome);
    assert.deepEqual(p.missing, e.missing_capabilities);
    if (e.outcome === "refuse_policy") return assert.equal(p.rejectCode, e.reject_code);
    if (e.outcome !== "decided") return;
    const bucket = new seam.RateBucket(() => 1_800_000_000_000);
    const per = p.body.rate?.per_instance;
    for (let i = 0; i < c.request.prior_requests; i++) bucket.take(per.requests, per.window_seconds);
    const got = seam.evaluate(p.body, c.request, bucket);
    for (const k of ["allowed", "decision", "severity", "criterion", "reason", "degraded", "mode"]) assert.equal(got[k], e[k], k);
    assert.equal(got.retryAfterMs, e.retry_after_ms ?? 0);
  });
}

for (const c of ROUTES.cases) {
  test(`route case ${c.id}`, () => {
    const a = c.admission_route;
    const run = () => seam.resolveRoute(a.argument, a.env, a.sdk_file, c.destination, c.destination_source);
    if (c.expect.error) {
      assert.throws(run, (err) => err instanceof seam.RouteError && err.message.includes("superbased-sdk setup") && err.message.includes(seam.DOCS_ROUTE));
      return;
    }
    assert.deepEqual(run(), [c.expect.route, c.expect.route_source]);
  });
}

test("E2E-13: a call naming no model has its own allow.model reason", () => {
  const p = seam.planFor(JSON.stringify({ mode: "enforce", allow: { models: ["gpt-5-nano"] } }));
  const bucket = new seam.RateBucket(() => 1_800_000_000_000);
  const none = seam.evaluate(p.body, { text: "hi", model: " ", models: [""] }, bucket);
  const off = seam.evaluate(p.body, { text: "hi", model: "gpt-5" }, bucket);
  const on = seam.evaluate(p.body, { text: "hi", model: "gpt-5-nano" }, bucket);
  assert.equal(none.criterion, "allow.model");
  assert.equal(off.criterion, "allow.model");
  assert.equal(none.allowed, false);
  assert.match(none.reason, /named no model/);
  // The end user's reason names no developer step (the dashboard does).
  assert.doesNotMatch(none.reason, /admit\(\)/);
  assert.equal(off.reason, "This model is not allowed for this app.");
  assert.equal(on.allowed, true);
});

test("announce lines, route-none reason and span keys", () => {
  for (const ex of ROUTES.announce.examples) assert.equal(seam.announceLine(ex.route, ex.route_source, ex.version), ex.line);
  const st = ROUTES.announce.stale_example;
  assert.equal(seam.staleLine(st.applied, st.published), st.line);
  assert.equal(seam.ROUTE_NONE_REASON, ROUTES.route_none_verdict.reason);
  assert.deepEqual(ROUTES.span_attributes, [seam.ATTR_ROUTE, seam.ATTR_ROUTE_SOURCE, seam.ATTR_POLICY_VERSION]);
});

const held = (c) => ({ pin: c.pin, orgId: c.org_id, service: c.service, environmentId: c.environment_id });

for (const c of VERIFY.cases) {
  test(`policy verify case ${c.id}`, () => {
    const got = seam.verifyPolicy(c.response, held(c), c.last_accepted);
    const e = c.expect;
    assert.equal(got.status, e.status);
    assert.equal(got.rejectCode, e.reject_code ?? "");
    assert.deepEqual(got.missing, e.missing_capabilities);
    assert.equal(got.version, e.version);
    assert.equal(got.digest, e.digest ?? "");
    assert.equal(got.judged, e.judged);
    if (got.rejectCode) assert.ok(VERIFY.reject_codes.includes(got.rejectCode), got.rejectCode);
    if (got.status === "accepted") assert.equal(got.service, c.response.service);
  });
}

test("with no pin, org or bound service held, the pull is refused before anything is verified (L1a, P3)", () => {
  const c = VERIFY.cases[0];
  for (const h of [{ ...held(c), pin: "" }, { ...held(c), orgId: "" }, { ...held(c), service: "" }, { ...held(c), service: "  " }]) {
    const got = seam.verifyPolicy(c.response, h);
    assert.deepEqual([got.status, got.rejectCode], ["no_pin", "no_pin"]);
  }
});

test("the ed25519 edge vectors (finding L2) are the SDK's own verifier's outcomes, on every Node build", async () => {
  // The SDK verifies with its pure Go-exact verifier (src/ed25519go.ts), never
  // node:crypto, whose answers on these inputs changed in Node 24. The shared
  // vectors (generated from Go's crypto/ed25519.Verify) are the expected outcomes.
  const { ed25519VerifyGo } = await import("../dist/esm/ed25519go.js");
  const edges = VERIFY.cases.filter((c) => c.id.startsWith("ed25519-"));
  assert.ok(edges.length >= 8);
  const raw = (s) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  for (const c of edges) {
    const r = c.response.resource;
    const got = ed25519VerifyGo(raw(r.public_key), seam.signingMessage(r, r.binding ?? null), raw(r.signature));
    assert.equal(got ? "accepted" : "verify_failed", c.expect.status, c.id);
    assert.equal(seam.verifyPolicy(c.response, held(c)).status, c.expect.status, c.id);
  }
  // Ordinary signatures: what node:crypto signs verifies, and a changed
  // message, signature or key does not.
  const { generateKeyPairSync, sign } = await import("node:crypto");
  for (let i = 0; i < 4; i++) {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pub = publicKey.export({ format: "der", type: "spki" }).subarray(12);
    const msg = Buffer.from(`policy ${i}`);
    const sig = sign(null, msg, privateKey);
    assert.ok(ed25519VerifyGo(pub, msg, sig));
    assert.ok(!ed25519VerifyGo(pub, Buffer.from(`policy ${i}!`), sig));
    // One flipped bit in R (bytes 0-31), then one in S (bytes 32-63).
    for (const at of [5, 40]) {
      const bad = Buffer.from(sig);
      bad[at] ^= 1;
      assert.ok(!ed25519VerifyGo(pub, msg, bad), `byte ${at}`);
    }
    const otherPub = generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }).subarray(12);
    assert.ok(!ed25519VerifyGo(otherPub, msg, sig));
  }
});

test("M1: an in-SDK check matches applies_to.services against the bound service, not the app's service.name", async () => {
  const { startStub } = await import("./helpers.mjs");
  let ran = 0;
  for (const c of VERIFY.cases) {
    for (const p of c.admit ?? []) {
      await reset();
      const gw = await startStub();
      const info = console.info;
      console.info = () => {};
      try {
        gw.handler = (r) => {
          if (r.path.startsWith("/v1/sdk/policy/state")) return { status: 204, body: "" };
          if (r.path.startsWith("/v1/sdk/policy")) return { body: c.response };
          if (r.path === "/v1/sdk/lease") return { body: { leases: [], strict_caps: [], refused: [] } };
          return undefined;
        };
        process.env.SUPERBASED_ORG_ID = c.org_id;
        process.env.SUPERBASED_BOUND_SERVICE = c.service;
        sb.init({ admissionRoute: "in-sdk", policyKeyPin: c.pin, serviceName: p.app_service, destination: "online", orgUrl: gw.url, apiKey: "k1.s", discover: false, exporter: { export(_s, cb) { cb({ code: 0 }); }, shutdown: async () => {} } });
        const v = await sb.admit(p.text);
        assert.ok(!gw.requests.some((r) => r.path === "/v1/sdk/admit"), "checked in the SDK");
        for (const k of ["allowed", "decision", "severity", "criterion", "reason", "degraded", "mode"]) assert.equal(v[k], p.expect[k], `${c.id} ${p.app_service}: ${k}`);
        ran++;
      } finally {
        console.info = info;
        await sb.shutdown(500);
        await gw.close();
      }
    }
  }
  assert.ok(ran >= 4, `${ran} probes`);
});

test("L1c: the accepted version survives a restart; a corrupt floor is no floor; a write never lowers one", async () => {
  const { mkdtempSync, statSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const floor = await import("../dist/esm/policyfloor.js");
  const byId = Object.fromEntries(VERIFY.cases.map((c) => [c.id, c]));
  const newer = byId["judged-accepted"];
  const older = byId["accepted"];
  const path = floor.policyFloorPath(join(mkdtempSync(join(tmpdir(), "sbo-floor-")), "sub", "sdk-credential"));
  const client = (c) => new seam.PolicyClient("https://gw.example", "k1.s", held(c), async () => ({ status: 200, headers: {}, body: JSON.stringify(c.response) }), () => {}, path);
  const first = client(newer);
  assert.equal(await first.refresh(), "accepted");
  assert.equal(first.version, 9);
  if (process.platform !== "win32") assert.equal(statSync(path).mode & 0o777, 0o600);
  const restarted = client(older);
  assert.equal(await restarted.refresh(), "verify_failed");
  assert.equal(restarted.rejectCode, "version_replay");
  assert.equal(restarted.version, 0);
  const key = floor.policyFloorKey(older.org_id, seam.sdkAppSubject(older.service, older.environment_id));
  floor.writePolicyFloor(path, key, { version: 7, digest: older.expect.digest });
  assert.equal(floor.readPolicyFloor(path, key).version, 9);
  writeFileSync(path, "{not json");
  const fresh = client(older);
  assert.equal(await fresh.refresh(), "accepted");
  assert.equal(fresh.version, 7);
  assert.equal(floor.readPolicyFloor(path, key).version, 7);
  assert.equal(floor.readPolicyFloor(path, floor.policyFloorKey(older.org_id, seam.sdkAppSubject("billing", ""))), null);
  rmSync(dirname(dirname(path)), { recursive: true, force: true });
});

test("SUPERBASED_BOUND_SERVICE names the bound app as a pair with SUPERBASED_BOUND_ENVIRONMENT_ID", async () => {
  // The bound-to-other-environment vector is signed for checkout|env-a: held
  // as that pair it is accepted (checked in the SDK); held without the
  // environment id it is refused (binding) and the request goes to the org.
  const { startStub } = await import("./helpers.mjs");
  const c = VERIFY.cases.find((x) => x.id === "bound-to-other-environment");
  for (const [envId, local] of [["env-a", true], ["", false]]) {
    await reset();
    const gw = await startStub();
    const info = console.info;
    const warn = console.warn;
    console.info = () => {};
    console.warn = () => {};
    try {
      gw.handler = (r) => {
        if (r.path.startsWith("/v1/sdk/policy/state")) return { status: 204, body: "" };
        if (r.path.startsWith("/v1/sdk/policy")) return { body: c.response };
        if (r.path === "/v1/sdk/lease") return { body: { leases: [], strict_caps: [], refused: [] } };
        if (r.path === "/v1/sdk/admit") return { body: { allowed: true, decision: "allow", mode: "enforce" } };
        return undefined;
      };
      process.env.SUPERBASED_ORG_ID = c.org_id;
      process.env.SUPERBASED_BOUND_SERVICE = "Checkout";
      if (envId) process.env.SUPERBASED_BOUND_ENVIRONMENT_ID = envId;
      sb.init({ admissionRoute: "in-sdk", policyKeyPin: c.pin, destination: "online", orgUrl: gw.url, apiKey: "k1.s", discover: false, exporter: { export(_s, cb) { cb({ code: 0 }); }, shutdown: async () => {} } });
      const v = await sb.admit("x".repeat(100));
      assert.equal(gw.requests.some((r) => r.path === "/v1/sdk/admit"), !local, `env ${envId}`);
      if (local) assert.equal(v.criterion, "prefilter.length");
    } finally {
      console.info = info;
      console.warn = warn;
      await sb.shutdown(500);
      await gw.close();
    }
  }
});

test("credential file seam lines read and write", () => {
  const fx = contract("fixtures/setup/sdk-credential-file-seam.json");
  const read = parseCredentialText(fx.lines.join("\n") + "\n", "/tmp/f");
  assert.equal(read.record.admissionRoute, fx.expect.admission_route);
  assert.equal(read.record.policyKeyPin, fx.expect.policy_key_pin);
  assert.equal(read.record.orgId, fx.expect.org_id);
  assert.equal(read.record.service, fx.expect.service);
  assert.equal(read.record.environmentId, fx.expect.environment_id);
  assert.deepEqual(
    seam.seamCredentialLines(fx.expect.admission_route, fx.expect.policy_key_pin, fx.expect.org_id, fx.expect.service, fx.expect.environment_id),
    fx.seam_lines,
  );
  const raw = Buffer.from(fx.org_policy_public_key.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  assert.equal(createHash("sha256").update(raw).digest("hex"), fx.expect.policy_key_pin);
});

beforeEach(async () => {
  await reset();
  for (const k of ["SUPERBASED_ADMISSION_ROUTE", "SUPERBASED_ADMISSION_ENDPOINT", "SUPERBASED_ORG_URL"]) delete process.env[k];
});

test("admit with no route makes no call", async () => {
  const realFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    throw new Error("no call expected");
  };
  try {
    const v = await sb.admit("hello");
    assert.equal(calls, 0);
    assert.equal(v.allowed, true);
    assert.equal(v.degraded, "route_not_configured");
    assert.equal(v.reason, ROUTES.route_none_verdict.reason);
    const closed = await sb.admit("hello", { failClosed: true });
    assert.equal(closed.allowed, false);
    assert.equal(calls, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("admit with no route warns once and counts every call", async () => {
  // A check that did not run is easy to notice (review AE-6).
  const warn = console.warn;
  const lines = [];
  console.warn = (m) => lines.push(String(m));
  try {
    for (let i = 0; i < 3; i++) await sb.admit("hello");
  } finally {
    console.warn = warn;
  }
  const said = lines.filter((l) => l.includes("admit()"));
  assert.equal(said.length, 1, said.join("\n"));
  assert.ok(said[0].includes("route_not_configured") && said[0].includes("no admission route is set"), said[0]);
  const d = sb.diagnostics();
  assert.equal(d.admissionDegraded, 3);
  assert.ok(d.admissionLastError.includes("no admission route is set"), d.admissionLastError);
});

test("init rejects an invalid admission route", () => {
  assert.throws(() => sb.init({ admissionRoute: "anywhere", exporter: { export() {}, shutdown: async () => {} } }), seam.RouteError);
});

function leaseAnswer(spent, enforcement, expiresMs, extra = {}) {
  return {
    renew_every_ms: 10000, skew_ms: 2000,
    leases: [{ lease_id: "L1", slice_tokens: 100, spent_tokens: spent, expires_at: new Date(expiresMs).toISOString(), enforcement }],
    strict_caps: [], refused: [], ...extra,
  };
}

test("lease draw, renew and expiry hard deny", async () => {
  let now = 1_800_000_000_000;
  const sent = [];
  const answers = [leaseAnswer(0, "hard", now + 30_000)];
  const lc = new seam.LeaseClient(async (b) => { sent.push(b); return answers.shift() ?? null; }, "0123456789abcdef", () => now);
  assert.ok(await lc.acquire());
  assert.deepEqual(await lc.check(), ["local", "", ""]);
  lc.record(40);
  now += 11_000;
  answers.push(leaseAnswer(40, "hard", now + 30_000));
  assert.deepEqual(await lc.check(), ["local", "", ""]);
  assert.deepEqual(sent.at(-1), { op: "renew", instance_id: "0123456789abcdef", leases: [{ lease_id: "L1", spent_tokens: 40 }] });
  now += 40_000;
  assert.deepEqual(await lc.check(), ["deny", seam.LEASE_EXPIRED_REASON, ""]);
  const soft = new seam.LeaseClient(async () => (soft.n++ ? null : leaseAnswer(0, "soft", now + 1000)), "x", () => now);
  soft.n = 0;
  await soft.acquire();
  now += 5000;
  assert.deepEqual(await soft.check(), ["allow", "", "lease_unconfirmed"]);
  const strict = new seam.LeaseClient(async () => leaseAnswer(0, "hard", now + 60_000, { strict_caps: [{ why: "usd_only" }] }), "x", () => now);
  await strict.acquire();
  assert.equal((await strict.check())[0], "org");
  const ex = new seam.LeaseClient(async () => ({ leases: [], strict_caps: [], refused: [{ code: "cap_exhausted" }] }), "x", () => now);
  await ex.acquire();
  const [w, reason] = await ex.check();
  assert.equal(w, "deny");
  assert.match(reason, /Limits page/);
});

test("lease: an unanswered acquire sends every request to the org until confirmed (contract 2.3)", async () => {
  let now = 1_800_000_000_000;
  const sent = [];
  const answers = [];
  const lc = new seam.LeaseClient(async (b) => { sent.push(b); return answers.shift() ?? null; }, "0123456789abcdef", () => now);
  assert.equal(await lc.acquire(), false);
  assert.deepEqual(await lc.check(), ["org", "", ""]);
  assert.equal(sent.length, 1); // no retry inside the renew interval
  now += 11_000;
  answers.push({ leases: [], strict_caps: [], refused: [] });
  assert.deepEqual(await lc.check(), ["local", "", ""]);
  assert.equal(sent.length, 2);
  assert.equal(sent.at(-1).op, "acquire");
});

test("L1a: a credential file with no bound service refuses with the next step", () => {
  for (const svc of ["", "  "]) {
    const w = seam.seamCredentialWarning("ab".repeat(32), "org-1", svc);
    assert.equal(w, seam.NO_SERVICE_WARNING);
    assert.ok(w.includes("superbased-sdk setup") && w.includes(seam.DOCS_POLICY) && w.includes(seam.ENV_BOUND_SERVICE));
  }
});

test("P3: a credential file with no org_id refuses with the next step", () => {
  assert.equal(seam.seamCredentialWarning("", "org-1"), seam.NO_PIN_WARNING);
  const w = seam.seamCredentialWarning("ab".repeat(32), "");
  assert.equal(w, seam.NO_ORG_ID_WARNING);
  assert.ok(w.includes("superbased-sdk setup") && w.includes(seam.DOCS_POLICY));
  assert.equal(seam.seamCredentialWarning("ab".repeat(32), "org-1", "checkout"), "");
});

test("refusal message names the next step and the link", () => {
  const m = seam.refusalMessage("capability_mismatch", ["sdk.admission.pii"]);
  assert.match(m, /sdk\.admission\.pii/);
  assert.match(m, /Upgrade/);
  assert.ok(m.includes(seam.DOCS_POLICY));
});

test("init: an explicit in-sdk or org route with no gateway throws with the next step", () => {
  for (const route of ["in-sdk", "org"]) {
    assert.throws(
      () => sb.init({ admissionRoute: route, destination: "local", discover: false, exporter: { export() {}, shutdown: async () => {} } }),
      (err) => err instanceof seam.RouteError && err.message.includes("superbased-sdk setup") && err.message.includes(seam.DOCS_ROUTE),
    );
  }
});

test("in-sdk: an accepted policy is checked locally; a judged one goes to the org check", async () => {
  const { startStub } = await import("./helpers.mjs");
  const byId = Object.fromEntries(VERIFY.cases.map((c) => [c.id, c]));
  for (const [id, local] of [["accepted", true], ["judged-accepted", false]]) {
    await reset();
    const c = byId[id];
    const gw = await startStub();
    const info = console.info;
    const lines = [];
    console.info = (l) => lines.push(String(l));
    try {
      gw.handler = (r) => {
        if (r.path.startsWith("/v1/sdk/policy")) return { body: c.response, headers: { ETag: '"pr-x"' } };
        if (r.path === "/v1/sdk/lease") return { body: { leases: [], strict_caps: [], refused: [] } };
        if (r.path === "/v1/sdk/admit") return { body: { allowed: true, decision: "allow", mode: "enforce" } };
        return undefined;
      };
      process.env.SUPERBASED_ORG_ID = c.org_id;
      process.env.SUPERBASED_BOUND_SERVICE = c.service;
      sb.init({ admissionRoute: "in-sdk", policyKeyPin: c.pin, destination: "online", orgUrl: gw.url, apiKey: "k1.s", discover: false, exporter: { export(_s, cb) { cb({ code: 0 }); }, shutdown: async () => {} } });
      const v = await sb.admit("x".repeat(100));
      const asked = gw.requests.some((r) => r.path === "/v1/sdk/admit");
      assert.equal(asked, !local, id);
      if (local) {
        assert.equal(v.allowed, false);
        assert.equal(v.criterion, "prefilter.length");
        assert.ok(lines.includes(seam.announceLine("in-sdk", "argument", c.expect.version)), lines.join("\n"));
      }
      assert.ok(lines.includes(seam.announceLine("in-sdk", "argument")), lines.join("\n"));
    } finally {
      console.info = info;
      await sb.shutdown(500);
      await gw.close();
    }
  }
});

test("in-sdk: the state report is sent once per change; a finished LLM span draws from the slice", async () => {
  const { startStub } = await import("./helpers.mjs");
  const c = VERIFY.cases.find((x) => x.id === "accepted");
  const gw = await startStub();
  const info = console.info;
  console.info = () => {};
  try {
    gw.handler = (r) => {
      if (r.path.startsWith("/v1/sdk/policy/state")) return { status: 204, body: "" };
      if (r.path.startsWith("/v1/sdk/policy")) return { body: c.response, headers: { ETag: '"pr-x"' } };
      if (r.path === "/v1/sdk/lease") return { body: leaseAnswer(0, "hard", Date.now() + 30_000) };
      return undefined;
    };
    process.env.SUPERBASED_ORG_ID = c.org_id;
    process.env.SUPERBASED_BOUND_SERVICE = c.service;
    const mem = { spans: [], export(s, cb) { this.spans.push(...s); cb({ code: 0 }); }, shutdown: async () => {} };
    sb.init({ admissionRoute: "in-sdk", policyKeyPin: c.pin, destination: "online", orgUrl: gw.url, apiKey: "k1.s", discover: false, exporter: mem });
    await sb.admit("hi");
    await sb.admit("hi again");
    const deadline = Date.now() + 5000;
    while (!gw.requests.some((r) => r.path === "/v1/sdk/policy/state") && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
    const reports = gw.requests.filter((r) => r.path === "/v1/sdk/policy/state");
    assert.equal(reports.length, 1);
    assert.deepEqual(
      [reports[0].body.status, reports[0].body.route, reports[0].body.route_source, reports[0].body.sdk_lang, reports[0].body.applied_version],
      ["accepted", "in-sdk", "argument", "typescript", 7],
    );
    sb.withLlmSpan("chat", {}, (span) => sb.setUsage(span, { inputTokens: 30, outputTokens: 12 }));
    await sb.shutdown(500);
    const release = gw.requests.filter((r) => r.path === "/v1/sdk/lease" && r.body.op === "release").at(-1);
    assert.ok(release, "shutdown releases the slice");
    assert.equal(release.body.leases[0].spent_tokens, 42);
  } finally {
    console.info = info;
    await gw.close();
  }
});

test("the stale warning is logged once per published version", async () => {
  const byId = Object.fromEntries(VERIFY.cases.map((c) => [c.id, c]));
  const served = [byId["accepted"], byId["refused-token"], byId["refused-token"]];
  const logs = [];
  const acc = byId["accepted"];
  const pc = new seam.PolicyClient("https://gw.example", "k1.s", held(acc), async () => ({ status: 200, headers: {}, body: JSON.stringify(served.shift().response) }), (l) => logs.push(l));
  for (let i = 0; i < 3; i++) await pc.refresh();
  assert.equal(pc.version, 7);
  assert.equal(logs.filter((l) => l === seam.staleLine(7, 10)).length, 1);
});

// --- admission-route-cases.json machine_admission: where the edge route sends
// admit(), and that it calls nothing when no admission check answers on this
// machine (a node started with --no-dashboard).
const MACHINE = ROUTES.machine_admission;
const fill = (tmpl, vars) => Object.entries(vars).reduce((s, [k, v]) => s.replaceAll(`{${k}}`, v), tmpl);

test("machine admission strings match the contract", () => {
  assert.equal(dest.MACHINE_ADMISSION_PATH, MACHINE.path);
  assert.equal(sb.Degraded.UNAVAILABLE, MACHINE.degraded);
  assert.equal(dest.MACHINE_REFUSED_WHY, MACHINE.refused_why);
  assert.equal(dest.MACHINE_UNAVAILABLE_WHY, MACHINE.unavailable_why);
  assert.equal(dest.MACHINE_REASON, MACHINE.reason);
  assert.equal(dest.MACHINE_INIT_WARNING, MACHINE.init_warning);
  assert.equal(dest.MACHINE_ADMISSION_FIX, MACHINE.fix);
  for (const e of MACHINE.examples) {
    assert.equal(fill(MACHINE.reason, { why: e.why }), e.reason);
    assert.equal(fill(MACHINE.init_warning, { route: e.route, why: e.why }), e.init_warning);
  }
  assert.equal(degradedFix(sb.Degraded.UNAVAILABLE, 0, ""), MACHINE.fix);
  assert.equal(dest.MACHINE_RECHECK_SECONDS, MACHINE.recheck_seconds);
  assert.equal(dest.MACHINE_RECOVERED, MACHINE.recovered);
});

for (const c of MACHINE.cases) {
  test(`machine admission case ${c.id}`, () => {
    assert.ok(MACHINE.outcomes.includes(c.outcome));
    const found = c.outcome === "answered" ? dest.parseDiscovery({ api_version: 1, destination: "local", local: c.local }) : null;
    assert.deepEqual(dest.machineAdmission(c.node_url, c.outcome, found), { url: c.expect.url, why: c.expect.why });
  });
}

for (const c of MACHINE.init_cases) {
  test(`machine admission init case ${c.id}`, async () => {
    const node = await deadUrl();
    const warn = console.warn;
    const lines = [];
    console.warn = (m) => lines.push(String(m));
    try {
      // No exporter: with one, TypeScript never asks the machine.
      sb.init({ destination: c.destination, nodeUrl: node, discover: true });
      await sb.ready();
      const why = fill(MACHINE[c.expect.why], { node_url: node });
      const line = fill(MACHINE.init_warning, { route: c.expect.route, why });
      assert.equal(lines.filter((l) => l === line).length, c.expect.warned ? 1 : 0, lines.join("\n"));
      const realFetch = globalThis.fetch;
      let calls = 0;
      globalThis.fetch = async (...a) => {
        if (String(a[0]).includes(MACHINE.path)) calls++;
        return realFetch(...a);
      };
      try {
        for (let i = 0; i < 2; i++) {
          const v = await sb.admit("hi", { failClosed: c.fail_closed });
          assert.deepEqual([v.allowed, v.degraded, v.httpStatus], [c.expect.allowed, c.expect.degraded, c.expect.http_status]);
          assert.equal(v.reason, fill(MACHINE.reason, { why }));
          assert.equal(v.error, v.reason);
        }
      } finally {
        globalThis.fetch = realFetch;
      }
      assert.equal(calls, 0);
      assert.equal(lines.filter((l) => l === line).length, c.expect.warned ? 1 : 0);
      assert.equal(sb.diagnostics().admissionDegraded, 2);
    } finally {
      console.warn = warn;
      await sb.shutdown(2000);
    }
  });
}

// A machine that comes up after init is found by a background re-ask, and
// admit() then asks it.
test(`machine admission recheck case ${MACHINE.recheck_case.id}`, async () => {
  const c = MACHINE.recheck_case;
  const node = await deadUrl();
  const [info, warn] = [console.info, console.warn];
  const lines = [];
  console.info = (m) => lines.push(String(m));
  console.warn = (m) => lines.push(String(m));
  let machine;
  try {
    sb.init({ destination: c.destination, nodeUrl: node, discover: true });
    await sb.ready();
    // The machine comes up at the node URL.
    machine = await startStub(Number(new URL(node).port));
    const local = { admission_url: node + MACHINE.path };
    machine.handler = (r) =>
      r.path === dest.DISCOVERY_PATH ? { body: { api_version: 1, destination: "local", local } } : r.path === MACHINE.path ? { body: c.machine_answer } : undefined;
    _setMachineRecheckMsForTests(0);
    let v = await sb.admit("hi", { failClosed: c.fail_closed });
    assert.deepEqual([v.allowed, v.degraded], [c.expect.while_down.allowed, c.expect.while_down.degraded]);
    await _machineRecheckForTests();
    v = await sb.admit("hi", { failClosed: c.fail_closed });
    assert.deepEqual([v.allowed, v.degraded], [c.expect.after.allowed, c.expect.after.degraded]);
    assert.equal(machine.requests.filter((r) => r.path === MACHINE.path).length, 1);
    assert.equal(lines.filter((l) => l === fill(MACHINE.recovered, { url: node + MACHINE.path })).length, 1, lines.join("\n"));
  } finally {
    [console.info, console.warn] = [info, warn];
    _setMachineRecheckMsForTests(MACHINE.recheck_seconds * 1000);
    await sb.shutdown(2000);
    await machine?.close();
  }
});
