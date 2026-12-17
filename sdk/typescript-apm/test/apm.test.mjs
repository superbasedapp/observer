// The add-on's own tests, below the seam: the add-on started by hand with a
// recording hub (no core rules), its exporter against a stub, its bridges,
// console capture and what importing it does (nothing). The contract runs
// end to end in test/collectors.test.mjs.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Writable } from "node:stream";

import pino from "pino";
import winston from "winston";

import { startStub, deadUrl } from "../../typescript/test/helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const listeners = () => ["uncaughtExceptionMonitor", "uncaughtException", "unhandledRejection", "exit"].map((n) => process.listenerCount(n));
const consoleBefore = Object.fromEntries(["log", "info", "warn", "error", "debug", "trace"].map((m) => [m, console[m]]));
const listenersBefore = listeners();

// Imported after the snapshots above: importing must change nothing.
const apm = await import("@superbased/sdk-apm");
const otlp = await import("../dist/esm/otlp.js");
const { shared } = await import("../dist/esm/seam.js");
// Before the first test(): node:test adds its own process listeners then.
const listenersAfter = listeners();
const consoleAfter = Object.fromEntries(Object.keys(consoleBefore).map((m) => [m, console[m]]));

test("importing the add-on installs nothing", () => {
  assert.deepEqual(listenersAfter, listenersBefore);
  for (const [m, fn] of Object.entries(consoleBefore)) assert.equal(consoleAfter[m], fn, `console.${m} was wrapped`);
  assert.equal(apm.uncaughtHooked(), false);
  assert.equal(apm.consoleCaptured(), false);
});

test("the add-on never loads the core at run time (one-way seam, no cycle)", () => {
  for (const dir of ["esm", "cjs"]) {
    for (const f of readdirSync(join(here, "..", "dist", dir)).filter((n) => n.endsWith(".js"))) {
      const src = readFileSync(join(here, "..", "dist", dir, f), "utf8");
      // Code only (the doc comments show an app importing the core).
      assert.doesNotMatch(src, /^(?:import|export)\b[^\n]*["']@superbased\/sdk["']|require\(\s*["']@superbased\/sdk["']\s*\)|import\(\s*["']@superbased\/sdk["']/m, `${dir}/${f} loads @superbased/sdk`);
    }
  }
});

/** A hub that keeps what it is handed (the core's rules are not under test here). */
function recordingHub({ consoleOn = false } = {}) {
  const hub = {
    got: [],
    uncaughts: [],
    emit(r) {
      hub.got.push(r);
    },
    uncaught(err, origin) {
      hub.uncaughts.push([err, origin]);
    },
    logsActive: () => true,
    consoleCapture: () => consoleOn,
    level: (logger, level) => [logger === "pino" ? Number(level) / 10 + 8 : 9, String(level)],
  };
  return hub;
}

let gw;
let handle;
beforeEach(async () => {
  await handle?.shutdown(2000);
  handle = undefined;
  await gw?.close();
  gw = await startStub();
});
after(async () => {
  await handle?.shutdown(2000);
  await gw?.close();
});

function seam(over = {}) {
  const reports = [];
  const s = {
    contract: 1,
    logs: { url: `${gw.url}/v1/logs`, headers: { Authorization: "Bearer sbk_test" }, timeoutMs: 2000, console: false, maxQueueSize: 4, maxExportBatchSize: 2, scheduledDelayMs: 50 },
    metrics: null,
    resource: { "service.name": "unit", "service.instance.id": "11111111-2222-4333-8444-555555555555" },
    hub: recordingHub(),
    reportExport: (signal, out) => reports.push([signal, out]),
    ...over,
  };
  return { s, reports };
}

const record = (body, extra = {}) => ({ time: Date.now(), scope: "unit", severity: 17, severityText: "ERROR", body, attributes: {}, ...extra });

test("start: a seam of another contract is refused", () => {
  assert.throws(() => apm.superbasedApm.start({ ...seam().s, contract: 2 }), /seam 1/);
});

test("logs: the queue is bounded, batches go out on the schedule, every answer is reported", async () => {
  const { s, reports } = seam();
  handle = apm.superbasedApm.start(s);
  const sink = handle.logSink;
  const accepted = [1, 2, 3, 4, 5].map((i) => sink.emit(record(`r${i}`)));
  assert.deepEqual(accepted, [true, true, true, true, false], "the fifth is refused (queue_full is the core's to count)");
  assert.equal(sink.pending(), 4);
  await new Promise((r) => setTimeout(r, 400)); // the scheduled delay, not a flush
  assert.equal(sink.pending(), 0);
  const posts = gw.requests.filter((r) => r.path === "/v1/logs");
  assert.equal(posts.length, 2, "batches of two");
  assert.equal(posts[0].headers.authorization, "Bearer sbk_test");
  assert.equal(posts[0].headers["content-type"], "application/json");
  assert.deepEqual(reports.map(([sig, o]) => [sig, o.ok, o.status, o.items]), [["logs", true, 200, 2], ["logs", true, 200, 2]]);
});

test("logs: stopLogs drops what is queued (a refused signal sends nothing more)", async () => {
  const { s } = seam({ logs: { ...seam().s.logs, scheduledDelayMs: 60_000 } });
  handle = apm.superbasedApm.start(s);
  handle.logSink.emit(record("queued"));
  await handle.stopLogs();
  assert.equal(gw.requests.filter((r) => r.path === "/v1/logs").length, 0);
  assert.equal(apm.uncaughtHooked(), false);
});

test("logs: shutdown sends what is queued", async () => {
  const { s } = seam({ logs: { ...seam().s.logs, scheduledDelayMs: 60_000 } });
  handle = apm.superbasedApm.start(s);
  handle.logSink.emit(record("queued"));
  assert.equal(await handle.shutdown(3000), true);
  handle = undefined;
  assert.equal(gw.requests.filter((r) => r.path === "/v1/logs").length, 1);
});

test("metrics: one export per interval, cumulative, to the metrics URL", async () => {
  const { s, reports } = seam({ logs: null, metrics: { url: `${gw.url}/v1/metrics`, headers: { Authorization: "Bearer sbk_test" }, timeoutMs: 2000, intervalMs: 200 } });
  handle = apm.superbasedApm.start(s);
  await new Promise((r) => setTimeout(r, 750));
  const posts = gw.requests.filter((r) => r.path === "/v1/metrics");
  assert.ok(posts.length >= 2 && posts.length <= 4, `${posts.length} exports in 750 ms at 200 ms`);
  assert.equal(handle.logSink, undefined);
  for (const [sig, o] of reports) assert.deepEqual([sig, o.ok], ["metrics", true]);
  const sum = posts[0].body.resourceMetrics[0].scopeMetrics.flatMap((sm) => sm.metrics).find((m) => m.name === "process.cpu.time").sum;
  assert.equal(sum.aggregationTemporality, 2);
  await handle.stopMetrics();
  const n = gw.requests.length;
  await new Promise((r) => setTimeout(r, 450));
  assert.equal(gw.requests.length, n, "stopped means stopped");
});

test("post: no redirect, a bounded answer, never a throw", async () => {
  const target = { url: `${gw.url}/v1/logs`, headers: {}, timeoutMs: 1000 };
  gw.queue.push({ status: 302, body: "{}", headers: { Location: "http://127.0.0.1:9/elsewhere" } });
  const moved = await otlp.post(target, new Uint8Array([123, 125]));
  assert.deepEqual([moved.ok, moved.status], [false, 302]);
  gw.queue.push({ status: 403, body: "x".repeat(200_000) });
  const big = await otlp.post(target, new Uint8Array([123, 125]));
  assert.equal(big.status, 403);
  assert.ok(big.body.length <= 64 * 1024, `read ${big.body.length} bytes of the answer`);
  const dead = await otlp.post({ url: `${await deadUrl()}/v1/logs`, headers: {}, timeoutMs: 500 }, new Uint8Array([1]));
  assert.deepEqual([dead.ok, dead.status], [false, 0]);
  assert.ok(dead.error);
  assert.equal(otlp.exportBudgetMs({ timeoutMs: 1000 }) >= 3000, true, "the budget covers every attempt");
});

test("post: the logs quota is not retried; a plain 429 or 503 is", async () => {
  const target = { url: `${gw.url}/v1/logs`, headers: {}, timeoutMs: 1000 };
  gw.queue.push({ status: 429, body: { error: "planea_logs_quota_exceeded" }, headers: { "Retry-After": "3600" } });
  const quota = await otlp.post(target, new Uint8Array([1]));
  assert.equal(quota.status, 429);
  assert.equal(quota.retryAfter, "3600");
  assert.equal(gw.requests.length, 1);
  gw.queue.push({ status: 503, body: {}, headers: { "Retry-After": "0" } });
  const again = await otlp.post(target, new Uint8Array([1]));
  assert.equal(again.status, 200);
  assert.equal(gw.requests.length, 3);
});

// --- the bridges, with a recording hub ------------------------------------------

function withHub(hub, fn) {
  const prev = shared().hub;
  shared().hub = hub;
  try {
    return fn();
  } finally {
    shared().hub = prev;
  }
}

test("pino: the scope, the level, the error, extras and the time", () => {
  const hub = recordingHub();
  withHub(hub, () => {
    const log = pino({ name: "billing", base: { pid: 1, hostname: "h" } }, apm.pinoStream({ name: "fallback" }));
    const err = new TypeError("bad card");
    log.error({ err, order: "o-1" }, "charge failed");
    pino({ base: null }, apm.pinoStream({ name: "fallback" })).warn("no name");
    apm.pinoStream().write("not json\n\n");
  });
  assert.equal(hub.got.length, 2);
  const [a, b] = hub.got;
  assert.equal(a.scope, "billing");
  assert.deepEqual([a.severity, a.severityText], [13, "50"]);
  assert.equal(a.message, "charge failed");
  assert.equal(a.error.name, "TypeError");
  assert.match(a.error.stack, /TypeError: bad card/);
  assert.deepEqual(a.extras, { order: "o-1" });
  assert.equal(typeof a.time, "number");
  assert.equal(b.scope, "fallback");
});

test("pino: the README's setup sends records (a multistream goes after the options)", () => {
  // The README's line, with a sink in place of process.stdout. pino reads a
  // lone multistream as its options (AE-3), so the options come first.
  const hub = recordingHub();
  const printed = [];
  const sink = new Writable({
    write(chunk, _enc, cb) {
      printed.push(String(chunk));
      cb();
    },
  });
  withHub(hub, () => {
    const log = pino({}, pino.multistream([{ stream: sink }, { stream: apm.pinoStream() }]));
    log.info("through a multistream");
    pino(apm.pinoStream()).info("the stream alone");
  });
  assert.deepEqual(hub.got.map((r) => r.message), ["through a multistream", "the stream alone"]);
  assert.equal(printed.length, 1);
  assert.match(printed[0], /through a multistream/);
  assert.equal(apm.pinoStream().writable, true);
});

test("winston: an Error in the metadata is the exception, the rest are extras", async () => {
  const hub = recordingHub();
  const prev = shared().hub;
  shared().hub = hub;
  try {
    const log = winston.createLogger({ level: "info", format: winston.format.combine(winston.format.errors({ stack: true }), winston.format.timestamp()), transports: [apm.winstonTransport({ name: "w" })] });
    log.error("charge failed", { cause: new RangeError("limit"), order: "o-2" });
    log.error(new Error("thrown"));
    log.debug("below the logger's level");
    await new Promise((r) => setImmediate(r));
  } finally {
    shared().hub = prev;
  }
  assert.equal(hub.got.length, 2);
  const [a, b] = hub.got;
  assert.equal(a.scope, "w");
  assert.equal(a.error.name, "RangeError");
  assert.deepEqual(a.extras, { order: "o-2" });
  assert.equal(typeof a.time, "number");
  assert.equal(b.message, "thrown");
  assert.match(b.error.stack, /Error: thrown/);
});

test("bridges and console do nothing (and never throw) with no hub", () => {
  withHub(null, () => {
    assert.equal(apm.pinoStream().write('{"level":50,"msg":"x"}\n'), true);
  });
});

test("console: the original runs first, one record per call, no loop", async () => {
  const hub = recordingHub({ consoleOn: true });
  const seen = [];
  const original = console.warn;
  console.warn = (...a) => seen.push(["original", a.join(" ")]);
  hub.emit = (r) => {
    seen.push(["record", r.message]);
    console.warn("inside the hub"); // a hub that logs must not loop
  };
  const prev = shared().hub;
  const base = seam().s;
  const h = apm.superbasedApm.start({ ...base, hub, logs: { ...base.logs, console: true } });
  try {
    assert.equal(apm.consoleCaptured(), true);
    console.warn("disk at %d%%", 91);
  } finally {
    await h.shutdown(1000);
    shared().hub = prev;
    console.warn = original;
  }
  assert.equal(apm.consoleCaptured(), false);
  assert.deepEqual(seen, [
    ["original", "disk at %d%% 91"],
    ["record", "disk at 91%"],
    ["original", "inside the hub"],
  ]);
});
