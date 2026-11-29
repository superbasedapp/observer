// Runs, usage limits, tool guards and token counting (AI gateway wave 2,
// lane W2-RUN): the run_headers, run_start, usage_limits, tool_guard and
// token_count cases of sdk/contract/ai-gateway-cases.json (Python, Go and
// Java run the same file), and the run control calls against a stub gateway.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";

import * as sb from "../dist/esm/index.js";
import { reset, startStub } from "./helpers.mjs";

const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contract");
const FILE = join(contractDir, "ai-gateway-cases.json");
const CASES = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : null;
const skip = !CASES && "sdk/contract is not present";

beforeEach(reset);
after(reset);

/** The contract's snake_case limits as the SDK's input. */
function limitsInput(l) {
  return { iterations: l.iterations, toolCalls: l.tool_calls, usd: l.usd, tokens: l.tokens, wallClockSeconds: l.wall_clock_seconds };
}

function problemOf(fn) {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return null;
}

test("the run_headers contract cases", { skip }, () => {
  assert.ok(CASES.run_headers.length >= 10);
  for (const c of CASES.run_headers) {
    if (c.want.problem) {
      const e = problemOf(() => sb.runHeaders(c.run_id, c.parent_run_id));
      assert.ok(e instanceof sb.RunProblemError, c.name);
      assert.equal(e.problem, c.want.problem, c.name);
      continue;
    }
    assert.deepEqual(sb.runHeaders(c.run_id, c.parent_run_id), c.want.headers, c.name);
    // A limiter carrying the same ids gives the same headers.
    assert.deepEqual(new sb.RunLimits({}, { runId: c.run_id, parentRunId: c.parent_run_id }).headers(), c.want.headers, c.name);
  }
});

test("the run_start contract cases", { skip }, () => {
  assert.ok(CASES.run_start.length >= 5);
  for (const c of CASES.run_start) {
    let body;
    const e = problemOf(() => {
      body = new sb.RunLimits(limitsInput(c.limits), { runId: c.run_id, parentRunId: c.parent_run_id }).runStartBody(c.service);
    });
    if (c.want.problem) {
      assert.ok(e instanceof sb.RunProblemError, `${c.name}: ${e}`);
      assert.equal(e.problem, c.want.problem, c.name);
      continue;
    }
    assert.equal(e, null, `${c.name}: ${e}`);
    // Compared as parsed JSON values, not as text.
    assert.deepEqual(JSON.parse(JSON.stringify(body)), c.want.body, c.name);
  }
});

test("the usage_limits contract cases", { skip }, () => {
  assert.ok(CASES.usage_limits.length >= 8);
  for (const c of CASES.usage_limits) {
    let now = 1_000_000;
    let limiter;
    const e = problemOf(() => {
      limiter = new sb.RunLimits(limitsInput(c.limits), { clock: () => now });
    });
    if (c.want.problem) {
      assert.ok(e instanceof sb.RunProblemError, c.name);
      assert.equal(e.problem, c.want.problem, c.name);
      continue;
    }
    assert.equal(e, null, `${c.name}: ${e}`);
    const outcomes = c.ops.map((op) => {
      try {
        if (op.op === "request") limiter.checkRequest(op.estimated_tokens);
        else if (op.op === "record") limiter.record(op.tokens, op.usd);
        else if (op.op === "tool_call") limiter.checkToolCall();
        else if (op.op === "advance") now += op.seconds * 1000;
        else throw new Error(`unknown op ${op.op}`);
        return "ok";
      } catch (err) {
        assert.ok(err instanceof sb.UsageLimitExceededError, `${c.name}: ${err}`);
        assert.ok(err.message, c.name);
        return err.limit;
      }
    });
    assert.deepEqual(outcomes, c.want.outcomes, c.name);
  }
});

/** The contract's rule as the SDK's (max_retries is maxRetries). */
function rule(r) {
  const out = { ...r };
  if ("max_retries" in out) {
    out.maxRetries = out.max_retries;
    delete out.max_retries;
  }
  return out;
}

test("the tool_guard contract cases", { skip }, () => {
  assert.ok(CASES.tool_guard.length >= 10);
  for (const c of CASES.tool_guard) {
    let guard;
    const e = problemOf(() => {
      guard = new sb.ToolGuard(c.rules.map(rule));
    });
    if (c.want.problem) {
      assert.ok(e instanceof sb.ToolRuleError, c.name);
      assert.equal(e.problem, c.want.problem, c.name);
      continue;
    }
    assert.equal(e, null, `${c.name}: ${e}`);
    assert.deepEqual(
      c.calls.map((call) => guard.check(call.tool, call.args)),
      c.want.decisions,
      c.name,
    );
  }
});

test("ToolGuard.run acts on each decision", async () => {
  const guard = new sb.ToolGuard([
    { tool: "rm", action: "block", message: "no deleting" },
    { tool: "weather", action: "substitute", result: { temp_c: 21 } },
    { tool: "email", action: "defer", message: "ask first" },
    { tool: "sql", action: "retry", message: "add a LIMIT" },
  ]);
  let ran = 0;
  const fn = async () => {
    ran++;
    return "ran";
  };
  assert.equal(await guard.run("search", { q: "x" }, fn), "ran");
  assert.deepEqual(await guard.run("weather", {}, fn), { temp_c: 21 });
  await assert.rejects(guard.run("rm", {}, fn), (e) => e instanceof sb.ToolBlockedError && e.toolMessage === "no deleting" && e.message === "no deleting" && e.tool === "rm");
  await assert.rejects(guard.run("email", {}, fn), (e) => e instanceof sb.ToolDeferredError && e.toolMessage === "ask first" && e.action === "defer");
  await assert.rejects(guard.run("sql", {}, fn), (e) => e instanceof sb.ToolRetryError && e.toolMessage === "add a LIMIT");
  await assert.rejects(guard.run("sql", {}, fn), (e) => e instanceof sb.ToolBlockedError && e.toolMessage === sb.RETRY_LIMIT_MESSAGE);
  assert.equal(ran, 1, "only allow runs the tool");
  assert.ok(new sb.ToolBlockedError("t", "") instanceof sb.ToolGuardError);
});

test("JSON equality", () => {
  assert.ok(sb.jsonEqual({ a: [1, { b: null }], c: "x" }, { c: "x", a: [1, { b: null }] }));
  assert.ok(sb.jsonEqual(1, 1.0));
  assert.ok(!sb.jsonEqual("1", 1));
  assert.ok(!sb.jsonEqual([1, 2], [2, 1]));
  assert.ok(!sb.jsonEqual({ a: 1 }, { a: 1, b: 2 }));
  assert.ok(!sb.jsonEqual(null, {}));
  assert.ok(!sb.jsonEqual(true, 1));
});

test("the token_count table is the contract's", { skip }, () => {
  const tc = CASES.token_count;
  assert.deepEqual(
    sb.TOKEN_CLASSES.map((c) => ({ name: c.name, per_rune: c.perRune })),
    tc.classes,
  );
  assert.deepEqual(sb.TOKEN_RANGES, tc.ranges.flat());
  assert.deepEqual(tc.estimators, [sb.ESTIMATOR_BYTES4, sb.ESTIMATOR_SCRIPT]);
  assert.equal(tc.tolerance_tokens, 0);
});

test("the token_count contract cases, as text and as bytes", { skip }, () => {
  const cases = CASES.token_count.cases;
  assert.ok(cases.length >= 10);
  for (const c of cases) {
    const bytes = new TextEncoder().encode(c.text);
    for (const est of ["bytes4", "script"]) {
      assert.equal(sb.countTokens(c.text, est), c[est], `${c.name} ${est}`);
      assert.equal(sb.countBodyTokens(bytes, est), c[est], `${c.name} ${est} (bytes)`);
      assert.equal(sb.countBodyTokens(c.text, est), c[est], `${c.name} ${est} (string body)`);
    }
    assert.equal(sb.countTokens(c.text), c.bytes4, `${c.name} default`);
    assert.equal(sb.countTokens(c.text, "nonesuch"), c.bytes4, `${c.name} unknown estimator`);
  }
});

test("invalid UTF-8 bytes and lone surrogates count one each", () => {
  // 0xff and an encoded surrogate (ED A0 80: three invalid bytes) are invalid UTF-8.
  assert.equal(sb.countBodyTokens(new Uint8Array([0xff, 0xff, 0xff, 0xff]), "script"), 4);
  assert.equal(sb.countBodyTokens(new Uint8Array([0xed, 0xa0, 0x80]), "script"), 3);
  // A truncated sequence: each byte counts one.
  assert.equal(sb.countBodyTokens(new Uint8Array([0xe4, 0xbd]), "script"), 2);
  // "\ud800" is a lone surrogate: one; "a" adds 0.3, rounded up.
  assert.equal(sb.countTokens("\ud800\ud800a", "script"), 3);
  assert.equal(sb.countTokens("🚀", "script"), 3, "a surrogate pair is one emoji");
  assert.equal(sb.countTokens("\ud800aaaa", "bytes4"), 1, "seven bytes (U+FFFD on the wire)");
});

test("checkRequest counts the estimate against recorded usage, then gives the run headers", () => {
  const limits = new sb.RunLimits(new sb.UsageLimits({ tokens: 100, iterations: 3 }), { runId: "job-7", parentRunId: "parent-1" });
  limits.checkRequest(sb.countTokens("hello world", "script"));
  limits.record(90, 0.01);
  assert.throws(() => limits.checkRequest(20), (e) => e instanceof sb.UsageLimitExceededError && e.limit === "tokens");
  assert.equal(limits.requests, 1);
  assert.equal(limits.tokens, 90);
  assert.equal(limits.usd, 0.01);
  assert.deepEqual(limits.headers(), { "X-SBO-Run-Id": "job-7", "X-SBO-Parent-Run-Id": "parent-1" });
  assert.throws(() => new sb.UsageLimits({ usd: Number.NaN }), (e) => e.problem === "bad_limit");
  assert.throws(() => new sb.UsageLimits({ iterations: "3" }), (e) => e.problem === "bad_limit");
  assert.throws(() => new sb.RunLimits({}).runStartBody("svc"), (e) => e.problem === "bad_run_id");
});

const VIEW = {
  run_id: "job-7",
  parent_run_id: "parent-1",
  service: "checkout-api",
  depth: 1,
  caps: { requests: 20, usd: 0.5, tokens: null, wall_clock_seconds: 300 },
  used: { requests: 2, usd: 0.012, tokens: 840 },
  held: { usd: 0.001, tokens: 100 },
  started_at: "2026-11-26T10:00:00Z",
  deadline_at: "2026-11-26T10:05:00Z",
  killed_at: null,
  kill_reason: null,
  state: "open",
};

const PARSED = {
  runId: "job-7",
  parentRunId: "parent-1",
  service: "checkout-api",
  depth: 1,
  caps: { requests: 20, usd: 0.5, tokens: null, wallClockSeconds: 300 },
  used: { requests: 2, usd: 0.012, tokens: 840 },
  held: { usd: 0.001, tokens: 100 },
  startedAt: "2026-11-26T10:00:00Z",
  deadlineAt: "2026-11-26T10:05:00Z",
  killedAt: null,
  killReason: null,
  state: "open",
};

test("startRun, getRun and killRun over the SDK control API", async () => {
  const gw = await startStub();
  try {
    sb.init({ exporter: new InMemorySpanExporter(), orgUrl: gw.url, apiKey: "sk-test", destination: "online", discover: false });
    gw.handler = (r) => {
      if (r.method === "POST" && r.path === "/v1/sdk/runs") return { status: 201, body: { run: VIEW } };
      if (r.method === "GET" && r.path === "/v1/sdk/runs/job%3A7?service=checkout%20api%2Fv2") return { body: { run: { ...VIEW, run_id: "job:7" } } };
      if (r.method === "POST" && r.path === "/v1/sdk/runs/job-7/kill") return { body: { killed: ["job-7", "child-1"] } };
      return { status: 404, body: { error: "not_found", message: "no such route" } };
    };

    const limits = new sb.RunLimits({ iterations: 20, toolCalls: 9, usd: 0.5, wallClockSeconds: 299.5 }, { runId: "job-7", parentRunId: "parent-1" });
    assert.deepEqual(await sb.startRun(limits, "checkout-api"), PARSED);
    const start = gw.requests.at(-1);
    assert.equal(start.method, "POST");
    assert.equal(start.headers.authorization, "Bearer sk-test");
    assert.deepEqual(start.body, { service: "checkout-api", run_id: "job-7", parent_run_id: "parent-1", caps: { requests: 20, usd: 0.5, wall_clock_seconds: 300 } });

    const got = await sb.getRun("checkout api/v2", "job:7");
    assert.equal(got.runId, "job:7");
    assert.equal(gw.requests.at(-1).method, "GET");

    assert.deepEqual(await sb.killRun("checkout-api", "job-7", "runaway loop"), ["job-7", "child-1"]);
    const kill = gw.requests.at(-1);
    assert.equal(kill.method, "POST");
    assert.deepEqual(kill.body, { service: "checkout-api", reason: "runaway loop" });

    await assert.rejects(sb.getRun("checkout-api", "missing"), (e) => e instanceof sb.RunControlError && e.status === 404 && e.code === "not_found");
    await assert.rejects(sb.killRun("", "job-7"), (e) => e instanceof sb.RunProblemError && e.problem === "bad_service");
    await assert.rejects(sb.getRun("svc", "a/b"), (e) => e instanceof sb.RunProblemError && e.problem === "bad_run_id");
    const before = gw.requests.length;
    await assert.rejects(sb.startRun(new sb.RunLimits({}, { runId: "x" }), ""), (e) => e.problem === "bad_service");
    assert.equal(gw.requests.length, before, "no call for a bad input");
  } finally {
    await gw.close();
  }
});

test("run control needs the organization's address and key", async () => {
  await assert.rejects(sb.getRun("svc", "job-7", { orgUrl: "", apiKey: "" }), (e) => e instanceof sb.RunControlError && e.code === "no_target");
});
