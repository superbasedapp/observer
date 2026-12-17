// sdk/contract/collector-cases.json, end to end: the real add-on (loaded by
// the core the way an app gets it), a stub gateway, OTLP JSON on the wire.
// The rules themselves (the options, the floors, the rate cap, the dedup
// window, the caps) run in sdk/typescript/test/collectors.test.mjs with a
// stand-in add-on; ../../typescript/test/collector-sections.mjs says which
// runner covers which section, and each runner fails on a TypeScript
// section it is meant to cover but does not.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";

import { context, trace } from "@opentelemetry/api";
import pino from "pino";
import winston from "winston";

import * as sb from "@superbased/sdk";
import * as apm from "@superbased/sdk-apm";
import { COLLECTOR_SECTIONS, typescriptSections } from "../../typescript/test/collector-sections.mjs";
import { reset, startStub } from "../../typescript/test/helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(here, "..", "..", "contract");
const FILE = join(contractDir, "collector-cases.json");
const CASES = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : null;
const skip = !CASES && "sdk/contract is not present";
const forTs = (c) => (!c.sdks || c.sdks.includes("typescript")) && (!c.sdk || c.sdk === "typescript");
const PKG = JSON.parse(readFileSync(join(here, "..", "package.json"), "utf8"));

// --- the stub gateway --------------------------------------------------------

/**
 * A gateway: whoami answers `whoami` (an object, "error" for a 500, null for
 * a 404); /v1/logs and /v1/metrics answer their reply (status, body,
 * headers); /v1/traces takes anything. Every request is kept.
 */
async function gateway() {
  const gw = await startStub();
  gw.whoami = { app: { can_send_logs: true, can_send_metrics: true }, org_signals: { traces: true, logs: true, metrics: true } };
  gw.replies = { "/v1/logs": null, "/v1/metrics": null };
  gw.handler = (r) => {
    if (r.path === "/v1/sdk/whoami") {
      if (gw.whoami === "error") return { status: 500, body: { error: "internal" } };
      if (gw.whoami === null) return { status: 404, body: { error: "not_found" } };
      return { status: 200, body: gw.whoami };
    }
    if (r.path in gw.replies) return gw.replies[r.path] ?? { status: 200, body: {} };
    if (r.path === "/v1/traces") return { status: 200, body: {} };
    return { status: 404, body: { error: "not_found" } };
  };
  gw.posts = (path) => gw.requests.filter((r) => r.method === "POST" && r.path === path);
  return gw;
}

let gw;
const others = [];
beforeEach(async () => {
  await reset();
  sb._setApmForTests(undefined); // the real loader, no stand-in
  if (gw) await gw.close();
  gw = await gateway();
});
after(async () => {
  await reset();
  await gw?.close();
  for (const s of others) await s.close();
});

/** init() online against the stub, and wait for whoami. */
async function online(opts = {}) {
  sb.init({ destination: "online", orgUrl: gw.url, apiKey: "sbk_test", discover: false, ...opts });
  await sb._collectorInternalsForTests().whoami;
}

// --- reading OTLP JSON -------------------------------------------------------

function value(v) {
  if (!v || typeof v !== "object") return v;
  if ("stringValue" in v) return v.stringValue;
  if ("intValue" in v) return Number(v.intValue);
  if ("doubleValue" in v) return v.doubleValue;
  if ("boolValue" in v) return v.boolValue;
  if ("arrayValue" in v) return (v.arrayValue.values ?? []).map(value);
  return undefined;
}
const attrs = (list = []) => Object.fromEntries(list.map((a) => [a.key, value(a.value)]));
const realId = (id) => typeof id === "string" && id !== "" && !/^0+$/.test(id);

/** Every log record the gateway was sent, flattened. */
function logRecords() {
  const out = [];
  for (const r of gw.posts("/v1/logs")) {
    for (const rl of r.body.resourceLogs ?? []) {
      for (const sl of rl.scopeLogs ?? []) {
        for (const lr of sl.logRecords ?? []) {
          out.push({
            auth: r.headers.authorization,
            resource: attrs(rl.resource?.attributes),
            scope: sl.scope?.name,
            severity: lr.severityNumber ?? 0,
            severityText: lr.severityText,
            // No body is an empty AnyValue in OTLP JSON.
            body: value(lr.body) ?? null,
            attrs: attrs(lr.attributes),
            traceId: lr.traceId,
            spanId: lr.spanId,
          });
        }
      }
    }
  }
  return out;
}

/** Every metric the gateway was sent: name -> {unit, kind, points, temporality, monotonic}, plus the resources. */
function metricsSent() {
  const out = new Map();
  const resources = [];
  for (const r of gw.posts("/v1/metrics")) {
    for (const rm of r.body.resourceMetrics ?? []) {
      resources.push(attrs(rm.resource?.attributes));
      for (const sm of rm.scopeMetrics ?? []) {
        for (const m of sm.metrics ?? []) {
          const kind = ["sum", "gauge", "histogram", "exponentialHistogram", "summary"].find((k) => m[k]);
          const data = m[kind];
          const got = out.get(m.name) ?? { unit: m.unit, kind, points: [], temporality: new Set(), monotonic: data.isMonotonic };
          for (const p of data.dataPoints ?? []) got.points.push({ attrs: attrs(p.attributes), p });
          if (data.aggregationTemporality !== undefined) got.temporality.add(data.aggregationTemporality);
          out.set(m.name, got);
        }
      }
    }
  }
  return { metrics: out, resources };
}

/** A context holding a span in the given state ("none", "sampled", "unsampled"). */
function spanCtx(state) {
  if (state === "none" || !state) return context.active();
  return trace.setSpanContext(context.active(), {
    traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
    spanId: "00f067aa0ba902b7",
    traceFlags: state === "sampled" ? 1 : 0,
  });
}

const flush = () => sb.flush(5000);
/** The notes the collectors add to diagnostics() (each names logs, runtime metrics or the add-on). */
const collectorNotes = (d) => d.notes.filter((n) => /logs and metrics|runtime metrics|@superbased\/sdk-apm/.test(n));
const internals = () => sb._collectorInternalsForTests();

// --- the sections ------------------------------------------------------------

test("every TypeScript section of the case file has a runner", { skip }, () => {
  const covered = new Set(Object.values(COLLECTOR_SECTIONS).flat());
  for (const name of typescriptSections(CASES)) assert.ok(covered.has(name), `section ${name} names typescript and no runner covers it`);
  for (const name of COLLECTOR_SECTIONS.apm) assert.ok(CASES[name], `section ${name} is not in the case file`);
});

test("addon: the core loads the installed add-on itself (no override), one copy of its state", { skip }, async () => {
  const row = CASES.addon.rows.typescript;
  assert.equal(PKG.name, row.package);
  assert.equal(sb.APM_PACKAGE, row.package);
  assert.equal(sb.APM_INSTALL, row.install);
  assert.equal(apm.VERSION, PKG.version, "VERSION follows package.json");
  assert.equal(apm.superbasedApm.contract, sb.APM_CONTRACT, "the add-on speaks the core's seam");
  assert.deepEqual(row.needed_for, ["logs", "exceptions", "metrics"]);
  for (const c of CASES.addon.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    await online(c.args);
    const d = sb.diagnostics();
    // Installed, so nothing is missing and nothing is said about installing it.
    if (c.args.logs) assert.equal(d.collectors.logs, "on", c.name);
    if (c.args.metrics) assert.equal(d.collectors.metrics, "on", c.name);
    if (!c.args.logs && !c.args.metrics) assert.deepEqual([d.collectors.logs, d.collectors.metrics], ["off", "off"], c.name);
    assert.equal(d.notes.filter((n) => n.includes(row.install)).length, 0, c.name);
  }
  // The core requires the add-on (CommonJS); this test imported its ES build.
  // Both see one state (a global slot), so neither installs a second hook.
  await reset();
  sb._setApmForTests(undefined);
  await online({ logs: "errors", logConsole: true });
  assert.equal(apm.uncaughtHooked(), true);
  assert.equal(apm.consoleCaptured(), true);
  assert.equal(process.listenerCount("uncaughtExceptionMonitor"), 1);
  await sb.shutdown(2000);
  assert.equal(apm.uncaughtHooked(), false, "shutdown removes the hook");
  assert.equal(apm.consoleCaptured(), false, "shutdown gives console back");
});

test("log_record: the record on the wire", { skip }, async () => {
  const sec = CASES.log_record;
  const allowed = new Set([...sec.allowed_attributes, ...sec.sdk_owned_attributes]);
  for (const c of sec.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    gw.requests.length = 0;
    await online({ logs: "errors", logAttributes: c.log_attributes });
    const r = c.record;
    sb.collectorHub().emit({ scope: r.logger, severity: r.severity, message: r.message, template: r.template, extras: r.extras, context: spanCtx(r.span) });
    await flush();
    const recs = logRecords();
    assert.equal(recs.length, 1, c.name);
    const got = recs[0];
    assert.equal(got.auth, "Bearer sbk_test", "the gateway's own Authorization");
    assert.equal(got.scope, c.want.scope_name, c.name);
    assert.equal(got.body, c.want.body, c.name);
    assert.equal(realId(got.traceId), c.want.has_trace_id, c.name);
    if (c.want.has_trace_id) assert.equal(got.traceId, "4bf92f3577b34da6a3ce929d0e0e4736");
    if (c.want.attribute_keys_subset_of) for (const k of Object.keys(got.attrs)) assert.ok(allowed.has(k), `${c.name}: ${k} is not an allowed attribute`);
    for (const k of c.want.absent_attributes ?? []) assert.equal(got.attrs[k], undefined, `${c.name}: ${k}`);
    for (const [k, v] of Object.entries(c.want.present_attributes ?? {})) assert.equal(got.attrs[k], v, `${c.name}: ${k}`);
    assert.ok(realId(got.resource["service.instance.id"]), "the resource names the instance");
  }
});

test("level_mapping: console, pino and winston through the real add-on", { skip }, async () => {
  const rows = CASES.level_mapping.rows.filter((r) => r.sdk === "typescript");
  assert.deepEqual([...new Set(rows.map((r) => r.logger))].sort(), ["console", "pino", "winston"]);
  await online({ logs: "all", logLevel: "TRACE", logConsole: true });
  const quiet = {};
  // The console wrapper calls the original first; keep the test output clean.
  for (const m of apm.CONSOLE_METHODS) {
    quiet[m] = console[m];
  }
  const p = pino({ name: "billing", level: "trace" }, apm.pinoStream());
  const w = winston.createLogger({ level: "silly", transports: [apm.winstonTransport({ name: "billing" })] });
  for (const r of rows) {
    const msg = `level ${r.logger} ${r.level}`;
    if (r.logger === "console") console[r.level](msg);
    else if (r.logger === "pino") p[r.level](msg);
    else w.log(r.level, msg);
  }
  await new Promise((res) => setImmediate(res)); // winston hands records over on the next tick
  await flush();
  const recs = logRecords();
  for (const r of rows) {
    const msg = `level ${r.logger} ${r.level}`;
    const got = recs.filter((x) => x.body === msg);
    assert.equal(got.length, 1, `${msg}: ${JSON.stringify(recs.map((x) => x.body))}`);
    assert.equal(got[0].severity, r.severity, msg);
    assert.equal(got[0].severityText, r.severity_text, msg);
    assert.equal(got[0].scope, r.logger === "console" ? "console" : "billing", msg);
  }
});

test("level_mapping: the winston transport honours its own level, and the logger's", { skip }, async () => {
  await online({ logs: "all", logLevel: "TRACE" });
  const w1 = winston.createLogger({ level: "silly", transports: [apm.winstonTransport({ name: "own", level: "warn" })] });
  const w2 = winston.createLogger({ level: "warn", transports: [apm.winstonTransport({ name: "parent" })] });
  for (const w of [w1, w2]) {
    w.info("too quiet");
    w.error("loud enough");
  }
  await new Promise((res) => setImmediate(res));
  await flush();
  const got = logRecords().map((r) => `${r.scope}:${r.body}`).sort();
  assert.deepEqual(got, ["own:loud enough", "parent:loud enough"]);
});

test("log_modes: the floor and the span state on the wire", { skip }, async () => {
  for (const c of CASES.log_modes.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    gw.requests.length = 0;
    await online({ logs: c.mode, ...(c.log_level ? { logLevel: c.log_level } : {}) });
    sb.collectorHub().emit({ scope: "app", severity: c.severity, message: "m", template: "m", context: spanCtx(c.span) });
    await flush();
    assert.equal(logRecords().length, c.want === "export" ? 1 : 0, JSON.stringify(c));
  }
});

test("ruling L-495 7: 20 traces in one minute each send the same line, through console, pino and winston", { skip }, async () => {
  await online({ logs: "trace", logConsole: true });
  const p = pino({ name: "pinoapp", level: "trace" }, apm.pinoStream());
  const w = winston.createLogger({ level: "silly", transports: [apm.winstonTransport({ name: "winstonapp" })] });
  // The console wrapper calls the original first; keep the test output clean.
  const quiet = { out: process.stdout.write, err: process.stderr.write };
  process.stdout.write = process.stderr.write = () => true;
  const tracer = trace.getTracer("l495");
  try {
    for (let i = 0; i < 20; i++) {
      tracer.startActiveSpan("question", (span) => {
        const err = new Error(`no row ${i}`);
        p.info("question received");
        p.error({ err }, "lookup failed");
        w.info("question received");
        w.error("lookup failed", err);
        console.info("question received");
        console.error("lookup failed", err);
        span.end();
      });
    }
  } finally {
    process.stdout.write = quiet.out;
    process.stderr.write = quiet.err;
  }
  await new Promise((res) => setImmediate(res)); // winston hands records over on the next tick
  await flush();
  const recs = logRecords();
  for (const scope of ["pinoapp", "winstonapp", "console"]) {
    for (const body of ["question received", "lookup failed"]) {
      const got = recs.filter((r) => r.scope === scope && String(r.body).startsWith(body));
      assert.equal(got.length, 20, `${scope} ${body}: ${got.length}`);
      assert.equal(new Set(got.map((r) => r.traceId)).size, 20, `${scope} ${body}: one record per trace`);
      assert.ok(got.every((r) => realId(r.traceId)), `${scope} ${body}: in its trace`);
    }
  }
  assert.equal(recs.filter((r) => r.scope === "superbased").length, 0, "no drop summary");
  const d = sb.diagnostics().logsDropped;
  assert.deepEqual([d.duplicate, d.rateCap], [0, 0]);
});

const MASKS = {
  drop: () => null,
  upper: (v) => String(v).toUpperCase(),
  raise: () => {
    throw new Error("mask failed");
  },
};
const maskOf = (spec) => {
  if (!spec) return undefined;
  const [kind, key] = spec.split(":");
  return (v, k) => (k === key ? MASKS[kind](v) : v);
};
const expand = (v) => (v && typeof v === "object" && "repeat" in v ? v.repeat.repeat(v.times) + (v.suffix ?? "") : v);
function extrasOf(spec) {
  if (!spec) return undefined;
  if (spec.generate) {
    const g = spec.generate;
    return Object.fromEntries(Array.from({ length: g.count }, (_v, i) => [`${g.key_prefix}${String(i).padStart(g.pad, "0")}`, "v"]));
  }
  const out = {};
  for (const [k, v] of Object.entries(spec)) {
    if (v && typeof v === "object" && v.key_repeat) out[v.key_repeat.repeat(v.key_times)] = v.value;
    else out[k] = expand(v);
  }
  return out;
}

test("content: what reaches the gateway", { skip }, async () => {
  for (const c of CASES.content.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    gw.requests.length = 0;
    const opts = { logs: "errors" };
    if (c.log_body_max_chars !== undefined) opts.logBodyMaxChars = c.log_body_max_chars;
    if (c.capture_content !== undefined) opts.captureContent = c.capture_content;
    if (c.log_attributes !== undefined) opts.logAttributes = c.log_attributes;
    if (c.mask) opts.mask = maskOf(c.mask);
    await online(opts);
    let error;
    if (c.exception) {
      const message = c.exception.message.replace("{frame_line}", c.frame_lines?.typescript ?? "");
      error = c.exception.cause ? new Error(message, { cause: new Error(c.exception.cause.message) }) : new Error(message);
      error.name = c.exception.type;
    }
    const body = expand(c.body ?? "m");
    sb.collectorHub().emit({ scope: "app", severity: 17, message: body, template: "t", extras: extrasOf(c.extras), ...(error ? { error } : {}) });
    await flush();
    const recs = logRecords();
    assert.equal(recs.length, 1, c.name);
    const got = recs[0];
    const w = c.want;
    for (const k of Object.keys(w)) assert.ok(CONTENT_WANT_KEYS.has(k), `${c.name}: unknown want key ${k}`);
    if ("body" in w) assert.equal(got.body, w.body === null ? null : expand(w.body), c.name);
    if ("exception.message" in w) assert.equal(got.attrs["exception.message"], w["exception.message"] ?? undefined, c.name);
    if ("exception.type" in w) assert.equal(got.attrs["exception.type"], w["exception.type"], c.name);
    if (w.stacktrace_kept) assert.ok(got.attrs["exception.stacktrace"]?.includes("at "), c.name);
    if (w.extra_keys) {
      const keys = Object.keys(got.attrs).filter((k) => k.startsWith("k")).sort();
      assert.deepEqual([keys.length, keys[0], keys.at(-1)], [w.extra_keys.count, w.extra_keys.first, w.extra_keys.last], c.name);
    }
    for (const [k, v] of Object.entries(w.present_attributes ?? {})) assert.equal(got.attrs[k], expand(v), `${c.name}: ${k}`);
    if (w.dropped_key_chars) assert.ok(!Object.keys(got.attrs).some((k) => [...k].length === w.dropped_key_chars), c.name);
    if ("mask_errors" in w) assert.equal(sb.diagnostics().maskErrors ?? 0, w.mask_errors, c.name);
    const st = got.attrs["exception.stacktrace"];
    if (w.stack_has_frame) assert.ok(hasV8Frame(st), `${c.name}: a frame the server reads`);
    if (w.stack_unchanged) assert.equal(st, error.stack, `${c.name}: V8's own rendering`);
    if (w.no_extras) for (const k of Object.keys(got.attrs)) assert.ok(sb.collectorRules.ALLOWED_ATTRIBUTES.includes(k), `${c.name}: extra ${k}`);
    if (w.absent_text) assertAbsent(got, w.absent_text, c.name);
  }
});

const CONTENT_WANT_KEYS = new Set([
  "body", "exception.message", "exception.type", "stacktrace_kept", "mask_errors", "extra_keys",
  "present_attributes", "dropped_key_chars", "no_extras", "stack_unchanged", "absent_text", "stack_has_frame",
]);
// obslog's V8 rules: a named frame or a bare (anonymous top level) one.
const V8_FRAME = [/^\s*at (?:async )?(.+?) \((.+?):(\d+):\d+\)\s*$/, /^\s*at (?:async )?([^\s()]+?):(\d+):\d+\s*$/];
const hasV8Frame = (stack) => typeof stack === "string" && stack.split("\n").some((l) => V8_FRAME.some((re) => re.test(l)));
function assertAbsent(rec, text, name) {
  assert.ok(!String(rec.body ?? "").includes(text), `${name}: body`);
  for (const [k, v] of Object.entries(rec.attrs)) assert.ok(!k.includes(text) && !String(v).includes(text), `${name}: ${k} = ${v}`);
}

test("content: capture_content off through pino and winston sends no message and no field", { skip }, async () => {
  const S = "SENTINEL-4242";
  const loggers = {
    "pino, a chained cause": (p) => p.error({ err: new Error(`card ${S} declined`, { cause: new Error(`gateway reset ${S}`) }), customer: `a@${S}.example` }, `charge failed ${S}`),
    "pino, a message that imitates a frame": (p) => p.error({ err: new Error(`card\n    at fake (/srv/app/${S}.js:1:1)\nend`) }, "charge failed"),
    "winston, text then the error": (_p, w) => w.error(`charge failed ${S}`, new Error(`card ${S} declined`)),
    "winston, the error alone, with a field": (_p, w) => w.error(Object.assign(new Error(`card\n${S}\nthird`), { customer: `a@${S}.example` })),
  };
  for (const [name, log] of Object.entries(loggers)) {
    await reset();
    sb._setApmForTests(undefined);
    gw.requests.length = 0;
    await online({ logs: "errors", captureContent: false, logAttributes: true });
    const p = pino({ name: "billing" }, apm.pinoStream());
    const w = winston.createLogger({ transports: [apm.winstonTransport({ name: "billing" })] });
    log(p, w);
    await new Promise((res) => setImmediate(res)); // winston hands records over on the next tick
    await flush();
    const recs = logRecords();
    assert.equal(recs.length, 1, name);
    const rec = recs[0];
    assert.equal(rec.body, null, name);
    assert.equal(rec.attrs["exception.type"], "Error", name);
    assert.equal(rec.attrs["exception.message"], undefined, name);
    for (const k of Object.keys(rec.attrs)) assert.ok(sb.collectorRules.ALLOWED_ATTRIBUTES.includes(k), `${name}: extra ${k}`);
    assertAbsent(rec, S, name);
    assert.ok(hasV8Frame(rec.attrs["exception.stacktrace"]), `${name}: the frames stay`);
    assert.ok(rec.attrs["exception.stacktrace"].startsWith("Error\n    at "), `${name}: ${rec.attrs["exception.stacktrace"]}`);
  }
});

test("destination: where logs and metrics go", { skip }, async () => {
  const local = await startStub();
  others.push(local);
  for (const c of CASES.destination.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    gw.requests.length = 0;
    local.requests.length = 0;
    gw.whoami = c.whoami;
    const opts = { destination: c.destination, discover: false, endpoint: `${local.url}/v1/traces`, logs: c.logs, metrics: c.metrics };
    if (c.destination !== "local") opts.orgUrl = gw.url;
    if (c.credential) opts.apiKey = "sbk_test";
    sb.init(opts);
    await internals().whoami;
    sb.collectorHub().emit({ scope: "app", severity: 17, message: "charge failed", template: "charge failed" });
    await flush();
    const d = sb.diagnostics();
    const w = c.want;
    assert.equal(d.collectors.logs, w.logs_state, `${c.name}: logs`);
    assert.equal(d.collectors.metrics, w.metrics_state, `${c.name}: metrics`);
    const sent = (u) => u.replace(c.gateway, gw.url);
    if (w.logs_url) {
      const path = new URL(sent(w.logs_url)).pathname;
      assert.ok(gw.posts(path).length >= 1, `${c.name}: nothing posted to ${path}`);
      assert.equal(gw.posts(path)[0].headers.authorization, "Bearer sbk_test");
    }
    if (w.metrics_url) assert.ok(gw.posts(new URL(sent(w.metrics_url)).pathname).length >= 1, `${c.name}: no metrics`);
    if (w.logs_state !== "on") assert.equal(gw.posts("/v1/logs").length, 0, `${c.name}: logs were sent`);
    if (w.metrics_state !== "on") assert.equal(gw.posts("/v1/metrics").length, 0, `${c.name}: metrics were sent`);
    // Never to the machine, whatever the destination.
    assert.equal(local.requests.filter((r) => r.path === "/v1/logs" || r.path === "/v1/metrics").length, 0, c.name);
    if ("local_log_exports" in w) assert.equal(local.requests.filter((r) => r.path === "/v1/logs").length, w.local_log_exports, c.name);
    if ("notes" in w) assert.equal(collectorNotes(d).length, w.notes, `${c.name}: ${JSON.stringify(d.notes)}`);
    if ("warnings" in w) assert.equal(internals().warnings.length, w.warnings, `${c.name}: ${JSON.stringify(internals().warnings)}`);
  }
});

test("export_refusals: 403 stops the signal, the logs quota pauses logs, traces flow on", { skip }, async () => {
  const sec = CASES.export_refusals;
  for (const c of sec.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    gw.requests.length = 0;
    let t = c.now ? Date.parse(c.now) : Date.parse("2026-12-14T12:00:00Z");
    sb._setCollectorClockForTests(() => t);
    gw.replies[`/v1/${c.signal}`] = { status: c.status, body: c.body, headers: c.headers };
    await online({ logs: "errors", metrics: "runtime" });
    sb.collectorHub().emit({ scope: "app", severity: 17, message: "first", template: "first" });
    await flush();
    gw.replies[`/v1/${c.signal}`] = null;
    const w = c.want;
    const state = () => sb.diagnostics().collectors[c.signal];
    assert.equal(state(), w.state === "on" ? "paused" : w.state, `${c.name}: state`);
    if ("warnings" in w) assert.equal(internals().warnings.length, w.warnings, `${c.name}: ${JSON.stringify(internals().warnings)}`);
    if ("paused_for_ms" in w) assert.equal(internals().pausedUntil - t, w.paused_for_ms, c.name);
    if (c.then_records_within_pause) {
      for (let i = 0; i < c.then_records_within_pause; i++) sb.collectorHub().emit({ scope: "app", severity: 17, message: `p${i}`, template: `p${i}` });
      assert.equal(sb.diagnostics().logsDropped.paused, w.paused, c.name);
      assert.equal(state(), "paused", c.name);
    }
    if (c.advance_ms) {
      t += c.advance_ms;
      assert.equal(state(), w.state, `${c.name}: after ${c.advance_ms} ms`);
      const before = gw.posts("/v1/logs").length;
      sb.collectorHub().emit({ scope: "app", severity: 17, message: "after the pause", template: "after the pause" });
      await flush();
      assert.equal(gw.posts("/v1/logs").length, before + 1, `${c.name}: logs flow again`);
    }
    if (w.traces_affected === false) {
      const before = gw.posts("/v1/traces").length;
      trace.getTracer("refusal").startActiveSpan("still traced", (s) => s.end());
      await flush();
      assert.ok(gw.posts("/v1/traces").length > before, `${c.name}: traces stopped`);
      assert.equal(sb.diagnostics().collectors[c.signal === "logs" ? "metrics" : "logs"], "on", `${c.name}: the other signal`);
    }
    if (w.state === "signal_refused") {
      // Stopped: nothing more is sent on that signal.
      const before = gw.posts(`/v1/${c.signal}`).length;
      sb.collectorHub().emit({ scope: "app", severity: 17, message: "later", template: "later" });
      await flush();
      assert.equal(gw.posts(`/v1/${c.signal}`).length, before, `${c.name}: still sending`);
    }
  }
});

test("export_refusals: a plain 429 is retried, not a pause", { skip }, async () => {
  let n = 0;
  const prev = gw.handler;
  gw.handler = (r) => (r.path === "/v1/logs" && n++ === 0 ? { status: 429, body: { error: "rate_limited" }, headers: { "Retry-After": "0" } } : prev(r));
  await online({ logs: "errors" });
  sb.collectorHub().emit({ scope: "app", severity: 17, message: "retried", template: "retried" });
  await flush();
  assert.equal(gw.posts("/v1/logs").length, 2, "one retry");
  assert.equal(sb.diagnostics().collectors.logs, "on");
  assert.equal(logRecords().filter((r) => r.body === "retried").length, 2, "the same batch twice");
});

test("export_refusals: a redirect is never followed (the key stays on the gateway)", { skip }, async () => {
  const elsewhere = await startStub();
  others.push(elsewhere);
  const prev = gw.handler;
  gw.handler = (r) => (r.path === "/v1/logs" ? { status: 307, body: {}, headers: { Location: `${elsewhere.url}/v1/logs` } } : prev(r));
  await online({ logs: "errors" });
  sb.collectorHub().emit({ scope: "app", severity: 17, message: "x", template: "x" });
  await flush();
  assert.equal(elsewhere.requests.length, 0);
  assert.ok(sb.diagnostics().logsFailedExports >= 1);
});

test("serverless: env metrics stay off on a function runtime", { skip }, async () => {
  const markers = CASES.serverless.env_markers;
  for (const c of CASES.serverless.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(undefined);
    const set = Object.keys(c.env);
    try {
      Object.assign(process.env, c.env);
      await online(c.args);
      const d = sb.diagnostics();
      const w = c.want;
      if ("metrics_state" in w) assert.equal(d.collectors.metrics, w.metrics_state, c.name);
      if ("logs_state" in w) assert.equal(d.collectors.logs, w.logs_state, c.name);
      if ("notes" in w) assert.equal(collectorNotes(d).filter((n) => markers.some((m) => n.includes(m))).length, w.notes, c.name);
    } finally {
      for (const k of set) delete process.env[k];
    }
  }
});

// --- uncaught exceptions (child processes: a crash ends the process) ---------

function child(env) {
  const script = join(here, "fixtures", "uncaught-child.mjs");
  return new Promise((resolve) => {
    execFile(process.execPath, [script], { env: { ...process.env, SBO_T_URL: gw.url, ...env }, timeout: 30_000 }, (err, stdout, stderr) => {
      const line = stdout.split("\n").find((l) => l.startsWith("SBO_RESULT "));
      resolve({ code: err ? err.code : 0, result: line ? JSON.parse(line.slice(11)) : null, stdout, stderr });
    });
  });
}

test("uncaught: the monitor hook, chained and never in the way", { skip }, async () => {
  const sec = CASES.uncaught;
  const hook = sec.hooks.typescript;
  assert.deepEqual(hook.map((h) => [h.hook, h.severity, h.severity_text, h.flush]), [["process.on('uncaughtExceptionMonitor')", 21, "FATAL", false]]);
  assert.deepEqual(sec.never.typescript, ["process.on('unhandledRejection')", "process.on('uncaughtException')"]);
  for (const c of sec.cases.filter(forTs)) {
    gw.requests.length = 0;
    const env = { SBO_T_MODE: c.mode, SBO_T_PREV: c.previous_hook ? "1" : "0", SBO_T_INITS: String(c.init_calls ?? 1) };
    if (c.log_rate) env.SBO_T_RATE = String(c.log_rate);
    if (c.prior_records_at_0) env.SBO_T_PRIOR = String(c.prior_records_at_0);
    const run = await child(env);
    const r = run.result;
    assert.ok(r, `${c.name}: no result line\n${run.stdout}\n${run.stderr}`);
    const w = c.want;
    // Never the listeners that would swallow the crash.
    assert.equal(r.after.uncaught, r.before.uncaught, `${c.name}: an uncaughtException listener was added`);
    assert.equal(r.after.rejection, r.before.rejection, `${c.name}: an unhandledRejection listener was added`);
    const installed = r.after.monitor - r.before.monitor;
    assert.equal(installed, w.hook_installed === false ? 0 : 1, `${c.name}: monitor listeners added`);
    assert.equal(r.hooked, w.hook_installed !== false, c.name);
    if ("previous_calls" in w) assert.equal(r.previousCalls, w.previous_calls, c.name);
    if (w.default_runs) {
      assert.equal(run.code, 1, `${c.name}: Node's default exit code`);
      assert.match(run.stderr, /TypeError: card reader offline/, `${c.name}: Node's default trace`);
    }
    // Records: what the process queued for the crash (a crash may end before
    // the export, which is the documented limit); when it lived on, what
    // the gateway got.
    assert.equal(r.queued - r.queuedBefore, w.records, `${c.name}: queued`);
    if (c.previous_hook) {
      const recs = logRecords().filter((x) => x.scope === "superbased.uncaught");
      assert.equal(recs.length, w.records, `${c.name}: sent`);
      for (const x of recs) {
        assert.deepEqual([x.severity, x.severityText], [hook[0].severity, hook[0].severity_text]);
        assert.equal(x.body, "TypeError: card reader offline");
        assert.equal(x.attrs["exception.type"], "TypeError");
        assert.match(x.attrs["exception.stacktrace"], /uncaught-child\.mjs/);
      }
    }
    if ("rate_cap" in w) assert.equal(r.logsDropped.rateCap, w.rate_cap, c.name);
  }
});

test("uncaught: an unhandled rejection reaches the monitor too, and Node still crashes", { skip }, async () => {
  const run = await child({ SBO_T_MODE: "errors", SBO_T_PREV: "0", SBO_T_KIND: "reject" });
  assert.ok(run.result, run.stderr);
  assert.equal(run.code, 1);
  assert.match(run.stderr, /RangeError: lost promise/);
  assert.equal(run.result.queued - run.result.queuedBefore, 1);
  assert.equal(run.result.after.rejection, run.result.before.rejection);
});

// --- runtime metrics ---------------------------------------------------------

test("runtime_metrics: the curated series, cumulative, and a clean resource", { skip }, async () => {
  const sec = CASES.runtime_metrics;
  const emits = sec.emits.typescript;
  assert.deepEqual([...apm.RUNTIME_METRICS].sort(), emits.map((e) => e.metric).sort());
  process.env.OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE = "delta";
  process.env.OTEL_RESOURCE_ATTRIBUTES = "process.command_line=node secret.js --key sk-123,process.owner=root,team=pay";
  await online({ metrics: "runtime" });
  // A major collection, so v8js.gc.duration has a "major" point.
  setFlagsFromString("--expose-gc");
  runInNewContext("gc")();
  await new Promise((r) => setTimeout(r, 50));
  await flush();
  await flush(); // a second collection: a counter must keep counting (cumulative)
  const { metrics, resources } = metricsSent();
  assert.deepEqual([...metrics.keys()].sort(), emits.map((e) => e.metric).sort(), "exactly the curated metrics");
  for (const e of emits) {
    const m = metrics.get(e.metric);
    assert.equal(m.unit, e.unit, e.metric);
    assert.equal(m.kind, e.instrument, e.metric);
    if (m.kind === "sum" || m.kind === "histogram") assert.deepEqual([...m.temporality], [2], `${e.metric}: cumulative`);
    for (const [k, v] of Object.entries(e.attributes)) {
      assert.ok(m.points.some((p) => p.attrs[k] === v), `${e.metric}: no point with ${k}=${v}: ${JSON.stringify(m.points.map((p) => p.attrs))}`);
    }
  }
  const cpu = metrics.get("process.cpu.time");
  assert.equal(cpu.monotonic, true, "cpu time is a counter");
  const users = cpu.points.filter((p) => p.attrs["cpu.mode"] === "user").map((p) => p.p.asDouble);
  assert.ok(users.length >= 2 && users.at(-1) >= users[0], "cumulative cpu time never goes down");
  for (const res of resources) {
    for (const k of sec.forbidden_resource_attributes) assert.equal(res[k], undefined, `resource carries ${k}`);
    assert.match(res[sec.instance_attribute], /^[0-9a-f-]{36}$/, "a random instance id");
    assert.equal(res.team, "pay", "the app's own resource attributes stay");
    assert.ok(!Object.keys(res).some((k) => k.startsWith("host.")), "no host attributes");
  }
  assert.ok(![...metrics.keys()].some((k) => k.startsWith("system.")), "no host-wide metric");
});
