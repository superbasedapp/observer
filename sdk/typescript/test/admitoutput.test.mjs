// admitOutput(): the org's output check. Request shape, the verdict fields,
// redact, observe, mode off, failure mapping and failClosed, no org URL.
import { test, beforeEach, before, after } from "node:test";
import assert from "node:assert/strict";

import * as sb from "../dist/esm/index.js";
import { deadUrl, reset, startStub } from "./helpers.mjs";

let stub;
before(async () => { stub = await startStub(); });
after(async () => { await stub.close(); });
beforeEach(async () => {
  await reset();
  stub.delayMs = 0;
  stub.requests.length = 0;
  stub.reply({ allowed: true, decision: "allow", severity: "info", mode: "enforce", direction: "output", api_version: "v1" });
});

// withEnv sets SDK environment variables for fn and restores them in a
// finally, so a failed assertion inside never leaks a variable (r3 N7). The
// beforeEach reset() clears them too; this keeps each test's own cleanup
// correct even when an assertion throws.
async function withEnv(vars, fn) {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  Object.assign(process.env, vars);
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test("path constant", () => {
  assert.equal(sb.SDK_ADMIT_OUTPUT_PATH, "/v1/sdk/admit/output");
});

test("posts the answer and identifiers to the org's output check", async () => {
  const v = await sb.admitOutput("the answer", {
    orgUrl: stub.url + "/", apiKey: "sbk_test", model: "gpt-5", requestedModel: "fast",
    tenant: "t", user: "u", session: "s", requestId: "r", traceId: "a".repeat(32),
  });
  assert.equal(v.allowed, true);
  assert.equal(v.decision, "allow");
  assert.equal(v.degraded, "");
  assert.equal(v.httpStatus, 200);
  const req = stub.requests[0];
  assert.equal(req.path, "/v1/sdk/admit/output");
  assert.equal(req.headers.authorization, "Bearer sbk_test");
  assert.deepEqual(req.body, {
    text: "the answer", tenant: "t", user: "u", session: "s", service: "custom-app",
    trace_id: "a".repeat(32), request_id: "r", model: "gpt-5", requested_model: "fast",
  });
});

test("dry run is sent only when set", async () => {
  await sb.admitOutput("x", { orgUrl: stub.url, dryRun: true });
  assert.equal(stub.requests[0].body.dry_run, true);
});

test("a redact verdict carries the rewritten answer", async () => {
  stub.reply({ allowed: true, decision: "redact", severity: "high", criterion: "c.pii", reason: "c.pii: email",
    mode: "enforce", redacted_text: "mail [REDACTED]", flags: ["c.tone", 3], judge_used: false, latency_ms: 7,
    verdict_id: "admo_1", policy_version: "4", direction: "output" });
  const v = await sb.admitOutput("mail a@b.c", { orgUrl: stub.url });
  assert.equal(v.decision, "redact");
  assert.equal(v.redactedText, "mail [REDACTED]");
  assert.deepEqual(v.flags, ["c.tone"]);
  assert.equal(v.verdictId, "admo_1");
  assert.equal(v.policyVersion, "4");
  assert.equal(v.latencyMs, 7);
});

test("a deny withholds the answer; observe releases it", async () => {
  stub.reply({ allowed: false, decision: "deny", severity: "critical", criterion: "c.secrets", mode: "enforce" });
  let v = await sb.admitOutput("key sk-123", { orgUrl: stub.url });
  assert.equal(v.allowed, false);
  assert.equal(v.criterion, "c.secrets");
  stub.reply({ allowed: true, decision: "deny", severity: "critical", criterion: "c.secrets", mode: "observe" });
  v = await sb.admitOutput("key sk-123", { orgUrl: stub.url });
  assert.equal(v.allowed, true);
  assert.equal(v.mode, "observe");
});

test("mode off: no output guardrails in force, released", async () => {
  stub.reply({ allowed: true, decision: "allow", mode: "off" });
  const v = await sb.admitOutput("x", { orgUrl: stub.url });
  assert.equal(v.allowed, true);
  assert.equal(v.mode, "off");
  assert.equal(v.degraded, "");
});

for (const failClosed of [false, true]) {
  test(`failures degrade, failClosed=${failClosed}`, async () => {
    const cases = [
      [() => stub.reply("nope", 404), sb.Degraded.UNAVAILABLE, 404],
      [() => stub.reply("nope", 503), sb.Degraded.HTTP_ERROR, 503],
      [() => stub.reply("not json"), sb.Degraded.BAD_RESPONSE, 200],
      [() => stub.reply({ decision: "allow" }), sb.Degraded.BAD_RESPONSE, 200],
    ];
    for (const [arrange, cause, status] of cases) {
      arrange();
      const v = await sb.admitOutput("x", { orgUrl: stub.url, failClosed });
      assert.equal(v.degraded, cause);
      assert.equal(v.httpStatus, status);
      assert.equal(v.allowed, !failClosed);
    }
    const v = await sb.admitOutput("x", { endpoint: await deadUrl(), failClosed });
    assert.equal(v.degraded, sb.Degraded.TRANSPORT);
    assert.equal(v.allowed, !failClosed);
  });
}

// fix-output item 5: an answer the org refused to check as too large (413)
// is withheld by default even with failClosed false; releaseTooLarge (or
// SUPERBASED_OUTPUT_RELEASE_TOO_LARGE) releases it. Before, a 413 fell into
// client-http-error and released the unchecked answer.
test("a 413 withholds the answer unless releaseTooLarge", async () => {
  stub.reply({ error: "too_large" }, 413);
  let v = await sb.admitOutput("x", { orgUrl: stub.url });
  assert.equal(v.degraded, sb.OUTPUT_TOO_LARGE);
  assert.equal(v.httpStatus, 413);
  assert.equal(v.allowed, false);
  assert.equal(v.decision, "deny");
  v = await sb.admitOutput("x", { orgUrl: stub.url, releaseTooLarge: true });
  assert.equal(v.degraded, sb.OUTPUT_TOO_LARGE);
  assert.equal(v.allowed, true);
  await withEnv({ SUPERBASED_OUTPUT_RELEASE_TOO_LARGE: "1" }, async () => {
    v = await sb.admitOutput("x", { orgUrl: stub.url });
    assert.equal(v.allowed, true);
  });
});

// RV2-OUT-2: the server answers an over-cap body with an early 413 and
// closes the connection, which the client saw as a reset (transport) and
// released. The SDK measures the UTF-8 encoded body first: over the cap it
// makes no call and withholds the answer. "é" is 1 UTF-16 unit but 2 UTF-8
// bytes, so this answer is under the cap by .length and over it on the wire.
test("an answer over the cap in UTF-8 bytes is withheld without a call", async () => {
  assert.equal(sb.OUTPUT_CHECK_MAX_BODY_BYTES, 512 * 1024);
  const answer = "é".repeat(300 * 1024);
  assert.ok(answer.length < sb.OUTPUT_CHECK_MAX_BODY_BYTES);
  const v = await sb.admitOutput(answer, { orgUrl: stub.url });
  assert.equal(stub.requests.length, 0);
  assert.equal(v.degraded, sb.OUTPUT_TOO_LARGE);
  assert.equal(v.httpStatus, 0);
  assert.equal(v.allowed, false);
  assert.equal(v.decision, "deny");
  assert.equal(v.reason, "answer too large to check");
  assert.match(v.error, /bytes; the output check accepts at most 524288/);
  const ok = await sb.admitOutput("a".repeat(500 * 1024), { orgUrl: stub.url });
  assert.equal(stub.requests.length, 1);
  assert.equal(ok.degraded, "");
});

test("releaseTooLarge releases an over-cap answer but never overrides failClosed", async () => {
  const answer = "a".repeat(600 * 1024);
  let v = await sb.admitOutput(answer, { orgUrl: stub.url, releaseTooLarge: true });
  assert.equal(v.degraded, sb.OUTPUT_TOO_LARGE);
  assert.equal(v.allowed, true);
  v = await sb.admitOutput(answer, { orgUrl: stub.url, releaseTooLarge: true, failClosed: true });
  assert.equal(v.allowed, false);
  assert.equal(v.reason, "answer too large to check");
  await withEnv({ SUPERBASED_OUTPUT_FAIL_CLOSED: "1", SUPERBASED_OUTPUT_RELEASE_TOO_LARGE: "1" }, async () => {
    v = await sb.admitOutput(answer, { orgUrl: stub.url });
    assert.equal(v.allowed, false);
    // The same on a server's 413.
    stub.reply({ error: "too_large" }, 413);
    v = await sb.admitOutput("x", { orgUrl: stub.url });
    assert.equal(v.httpStatus, 413);
    assert.equal(v.allowed, false);
  });
  assert.equal(process.env.SUPERBASED_OUTPUT_FAIL_CLOSED, undefined);
  assert.equal(stub.requests.length, 1);
});

test("a timeout degrades", async () => {
  stub.delayMs = 300;
  const v = await sb.admitOutput("x", { orgUrl: stub.url, timeoutMs: 50 });
  assert.equal(v.degraded, sb.Degraded.TIMEOUT);
  assert.equal(v.allowed, true);
});

test("SUPERBASED_OUTPUT_FAIL_CLOSED withholds on failure", async () => {
  await withEnv({ SUPERBASED_OUTPUT_FAIL_CLOSED: "1" }, async () => {
    stub.reply("down", 503);
    const v = await sb.admitOutput("x", { orgUrl: stub.url });
    assert.equal(v.allowed, false);
  });
});

test("withEnv restores the environment when an assertion throws", async () => {
  await assert.rejects(withEnv({ SUPERBASED_OUTPUT_FAIL_CLOSED: "1" }, async () => {
    assert.equal(process.env.SUPERBASED_OUTPUT_FAIL_CLOSED, "1");
    throw new Error("boom");
  }), /boom/);
  assert.equal(process.env.SUPERBASED_OUTPUT_FAIL_CLOSED, undefined);
});

test("no organization: nothing called, route not configured", async () => {
  const v = await sb.admitOutput("x");
  assert.equal(v.degraded, sb.Degraded.ROUTE_NOT_CONFIGURED);
  assert.equal(v.allowed, true);
  assert.equal(stub.requests.length, 0);
});

test("SUPERBASED_ORG_URL and SUPERBASED_API_KEY are used", async () => {
  await withEnv({ SUPERBASED_ORG_URL: stub.url, SUPERBASED_API_KEY: "sbk_env" }, async () => {
    await sb.admitOutput("x");
    assert.equal(stub.requests[0].path, "/v1/sdk/admit/output");
    assert.equal(stub.requests[0].headers.authorization, "Bearer sbk_env");
  });
});
