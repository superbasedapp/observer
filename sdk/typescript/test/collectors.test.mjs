// sdk/contract/collector-cases.json: the sections the core owns (the rules,
// the options, the states and diagnostics). The core runs them with a
// stand-in add-on that keeps what it is handed; the end-to-end sections (the
// real add-on, a stub gateway, OTLP on the wire) run in
// sdk/typescript-apm/test/collectors.test.mjs. collector-sections.mjs says
// which runner covers which section.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { context, trace } from "@opentelemetry/api";
import { suppressTracing } from "@opentelemetry/core";

import * as sb from "../dist/esm/index.js";
import { COLLECTOR_SECTIONS, typescriptSections } from "./collector-sections.mjs";
import { deadUrl, reset } from "./helpers.mjs";

const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contract");
const FILE = join(contractDir, "collector-cases.json");
const CASES = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : null;
const skip = !CASES && "sdk/contract is not present";
const R = sb.collectorRules;

// The option names the case file spells in snake_case.
const CAMEL = {
  log_level: "logLevel",
  log_rate: "logRate",
  log_body_max_chars: "logBodyMaxChars",
  log_attributes: "logAttributes",
  log_console: "logConsole",
  metrics_interval_ms: "metricsIntervalMs",
  capture_content: "captureContent",
};
const camel = (o = {}) => Object.fromEntries(Object.entries(o).map(([k, v]) => [CAMEL[k] ?? k, v]));
const forTs = (c) => !c.sdks || c.sdks.includes("typescript");

/** A stand-in add-on: keeps every seam it is started with and every record it is handed. */
function standIn() {
  const rec = { seams: [], records: [], stops: [] };
  rec.mod = {
    contract: sb.APM_CONTRACT,
    start(seam) {
      rec.seams.push(seam);
      return {
        logSink: seam.logs
          ? {
              emit(r) {
                rec.records.push(r);
                return true;
              },
              pending: () => 0,
            }
          : undefined,
        stopLogs: async () => void rec.stops.push("logs"),
        stopMetrics: async () => void rec.stops.push("metrics"),
        flush: async () => true,
        shutdown: async () => true,
      };
    },
  };
  return rec;
}

let gateway = "";
/** init() online (a gateway nothing answers on: whoami fails quietly), with a stand-in add-on. */
async function startOnline(opts = {}, apm = standIn()) {
  gateway ||= await deadUrl();
  sb._setApmForTests(apm.mod);
  sb.init({ destination: "online", orgUrl: gateway, apiKey: "sbk_test", discover: false, ...opts });
  return apm;
}

let now = 0;
function fakeClock(t = 0) {
  now = t;
  sb._setCollectorClockForTests(() => now);
}

const ctxFor = (span) => {
  if (span === "none") return context.active();
  return trace.setSpanContext(context.active(), {
    traceId: "0af7651916cd43dd8448eb211c80319c",
    spanId: "b7ad6b7169203331",
    traceFlags: span === "sampled" ? 1 : 0,
  });
};

/** The contract's trace id for a span label: its UTF-8 bytes in hex, left-padded to 32 characters. */
const labelTraceId = (label) => Buffer.from(label, "utf8").toString("hex").padStart(32, "0");

/** The context of a volume record's span column: "trace:<label>" (sampled), "unsampled:<label>", or none. */
function spanCtx(spec) {
  if (!spec || spec === "none") return context.active();
  const i = spec.indexOf(":");
  return trace.setSpanContext(context.active(), {
    traceId: labelTraceId(spec.slice(i + 1)),
    spanId: "0000000000000051",
    traceFlags: spec.slice(0, i) === "trace" ? 1 : 0,
  });
}

/** A case's records, with its `fill` distinct records inserted. */
function caseRecords(c) {
  const recs = [...(c.records ?? [])];
  if (c.fill) {
    const f = c.fill;
    recs.splice(f.before, 0, ...Array.from({ length: f.count }, (_, i) => [f.at_ms, "app", 17, `fill-${i}`]));
  }
  return recs;
}

const expand = (v) => (typeof v === "string" ? v : v == null ? v : v.repeat.repeat(v.times) + (v.suffix ?? ""));

beforeEach(async () => {
  await reset();
  sb._setApmForTests(undefined);
  sb._setCollectorClockForTests(null);
});
after(async () => {
  await reset();
  sb._setApmForTests(undefined);
  sb._setCollectorClockForTests(null);
});

test("every section that names TypeScript has a runner", { skip }, () => {
  const covered = new Set([...COLLECTOR_SECTIONS.core, ...COLLECTOR_SECTIONS.apm, ...COLLECTOR_SECTIONS.weight]);
  const missing = typescriptSections(CASES).filter((s) => !covered.has(s));
  assert.deepEqual(missing, [], `sections with no TypeScript runner: ${missing.join(", ")}`);
});

// --- options -------------------------------------------------------------------

test("options: the table's defaults and names", { skip }, () => {
  const sec = CASES.options;
  const d = sb.resolveCollectorOptions({}, {});
  const byOption = { logs: d.logs, log_rate: d.logRate, log_body_max_chars: d.logBodyMaxChars, log_attributes: d.logAttributes, log_console: d.logConsole, metrics: d.metrics, metrics_interval_ms: d.metricsIntervalMs };
  for (const row of sec.table) {
    if (row.sdks && !row.sdks.includes("typescript")) continue;
    const name = CAMEL[row.option] ?? row.option;
    assert.ok(sb.COLLECTOR_OPTION_NAMES.includes(name), `option ${name}`);
    if (row.option in byOption) assert.equal(byOption[row.option], row.default, row.option);
    if (row.values) {
      const values = row.option === "logs" ? sb.LOG_MODES : sb.METRICS_MODES;
      assert.deepEqual([...values], row.values, row.option);
    }
  }
  assert.deepEqual({ ...sb.LEVEL_NAMES }, sec.level_names);
});

test("options: cases", { skip }, () => {
  for (const c of CASES.options.cases.filter(forTs)) {
    const args = camel(c.args);
    if (c.want.error) {
      assert.throws(() => sb.resolveCollectorOptions(args, c.env), RangeError, c.name);
      continue;
    }
    const got = sb.resolveCollectorOptions(args, c.env);
    const view = {
      logs: got.logs,
      logs_source: got.logsSource,
      metrics: got.metrics,
      metrics_source: got.metricsSource,
      log_rate: got.logRate,
      log_burst: got.logBurst,
      log_body_max_chars: got.logBodyMaxChars,
      log_attributes: got.logAttributes,
      metrics_interval_ms: got.metricsIntervalMs,
      log_floor: got.logFloor,
      warnings: got.warningNames,
    };
    for (const [k, v] of Object.entries(c.want)) assert.deepEqual(view[k], v, `${c.name}: ${k}`);
  }
});

test("options: init() throws a RangeError for an explicit invalid value and warns for an env one", { skip }, async () => {
  assert.throws(() => sb.init({ logs: "verbose", discover: false }), RangeError);
  assert.throws(() => sb.init({ logRate: 0, discover: false }), RangeError);
  await reset();
  process.env.SUPERBASED_LOGS = "verbose";
  const warned = [];
  const orig = console.warn;
  console.warn = (...a) => warned.push(a.join(" "));
  try {
    sb.init({ discover: false, destination: "local" });
  } finally {
    console.warn = orig;
  }
  assert.equal(warned.filter((w) => w.includes("SUPERBASED_LOGS")).length, 1);
  assert.equal(sb.diagnostics().logs, "off");
});

// --- the rules -----------------------------------------------------------------

test("log_modes: the rule", { skip }, () => {
  for (const c of CASES.log_modes.cases) {
    const floor = sb.resolveCollectorOptions({ logs: c.mode, ...(c.log_level ? { logLevel: c.log_level } : {}) }, {}).logFloor;
    assert.equal(R.selected(c.mode, floor, c.severity, c.span), c.want === "export", JSON.stringify(c));
  }
  for (const m of CASES.log_modes.modes) if (m.default_floor !== null) assert.equal(sb.DEFAULT_FLOORS[m.mode], m.default_floor);
});

test("log_modes: through the pipeline", { skip }, async () => {
  for (const c of CASES.log_modes.cases) {
    await reset();
    const apm = await startOnline({ logs: c.mode, ...(c.log_level ? { logLevel: c.log_level } : {}) });
    sb.collectorHub().emit({ scope: "app", severity: c.severity, message: "m", context: ctxFor(c.span) });
    assert.equal(apm.records.length, c.want === "export" ? 1 : 0, JSON.stringify(c));
  }
});

test("level_mapping: the TypeScript rows", { skip }, () => {
  const hub = sb.collectorHub();
  for (const row of CASES.level_mapping.rows.filter((r) => r.sdk === "typescript")) {
    assert.deepEqual(hub.level(row.logger, row.level), [row.severity, row.severity_text], `${row.logger} ${row.level}`);
  }
  // pino's numeric levels read the same as its labels.
  assert.deepEqual(hub.level("pino", 50), [17, "error"]);
  assert.deepEqual(hub.level("pino", 60), [21, "fatal"]);
});

async function volume(rate, offers, logs = "all") {
  fakeClock(0);
  const apm = await startOnline({ logs, logLevel: "TRACE", logRate: rate });
  const hub = sb.collectorHub();
  for (const [t, logger, severity, template, message, span] of offers) {
    now = t;
    hub.emit({ scope: logger, severity, template, message: message ?? template, context: spanCtx(span) });
  }
  const d = sb.diagnostics().logsDropped;
  return { kept: apm.records.length, rate_cap: d.rateCap, duplicate: d.duplicate, keptError: apm.records.filter((r) => r.severity >= 17).length };
}

/** A rate_cap case's records in time order (group order at the same time), every template distinct. */
function rateOffers(c) {
  const rows = [];
  c.groups.forEach((g, gi) => {
    for (let i = 0; i < g.count; i++) rows.push([g.at_ms + i * g.every_ms, gi, i, g.severity ?? 17]);
  });
  rows.sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]);
  return rows.map(([t, gi, i, sev]) => [t, "app", sev, `r${gi}-${i}`]);
}

test("rate_cap: cases (the bucket alone, then through the pipeline)", { skip }, async () => {
  assert.equal(R.UNITS_PER_TOKEN, CASES.rate_cap.units_per_token);
  assert.equal(R.RESERVE_DIVISOR, CASES.rate_cap.reserve_divisor);
  for (const row of CASES.rate_cap.reserve_cases) assert.equal(R.reserveTokens(row.log_rate), row.reserve, `reserve at ${row.log_rate}`);
  for (const c of CASES.rate_cap.cases) {
    const offers = rateOffers(c);
    const want = { kept: c.want.kept, rate_cap: c.want.rate_cap };
    const bucket = new R.RateCap(c.log_rate, 0);
    let kept = 0;
    let keptError = 0;
    for (const [t, , sev] of offers) {
      if (bucket.take(t, sev)) {
        kept++;
        if (sev >= 17) keptError++;
      }
    }
    assert.deepEqual({ kept, rate_cap: offers.length - kept }, want, `${c.name} (bucket)`);
    if (c.want.kept_error !== undefined) assert.equal(keptError, c.want.kept_error, `${c.name} (bucket) kept_error`);
    await reset();
    const got = await volume(c.log_rate, offers);
    assert.deepEqual({ kept: got.kept, rate_cap: got.rate_cap }, want, c.name);
    if (c.want.kept_error !== undefined) assert.equal(got.keptError, c.want.kept_error, `${c.name} kept_error`);
  }
});

test("dedup: cases", { skip }, async () => {
  assert.equal(R.DEDUP_WINDOW_MS, CASES.dedup.window_ms);
  assert.equal(R.DEDUP_MAX_KEYS, CASES.dedup.max_keys);
  for (const c of CASES.dedup.cases) {
    let recs = caseRecords(c);
    if (c.generate) {
      const g = c.generate;
      recs = [];
      for (let i = 0; i < g.distinct_keys; i++) recs.push([i * g.every_ms, "app", 17, `k${i}`]);
      recs.push([g.distinct_keys * g.every_ms, "app", 17, `k${g.then_repeat_key}`]);
    }
    await reset();
    const got = await volume(c.log_rate, recs, c.logs ?? "all");
    assert.deepEqual({ kept: got.kept, duplicate: got.duplicate, rate_cap: got.rate_cap }, c.want, c.name);
  }
});

test("drop_summary: cases", { skip }, async () => {
  const sec = CASES.drop_summary;
  assert.equal(R.SUMMARY_INTERVAL_MS, sec.interval_ms);
  const toTs = { rate_cap: "rateCap", duplicate: "duplicate", queue_full: "queueFull", paused: "paused" };
  assert.deepEqual(
    R.SUMMARY_REASONS.map((r) => [r.key, r.text(7, 100)]),
    sec.reasons.map((r) => [toTs[r.key], r.text.replace("{n}", "7").replace("{log_rate}", "100")]),
  );
  for (const c of sec.cases) {
    await reset();
    fakeClock(0);
    const apm = await startOnline({ logs: c.logs ?? "all", logLevel: "TRACE", logRate: c.log_rate });
    const hub = sb.collectorHub();
    const internals = sb._collectorInternalsForTests();
    const got = [];
    const records = caseRecords(c);
    let ri = 0;
    for (const tick of c.ticks) {
      while (ri < records.length && records[ri][0] < tick) {
        const [t, logger, severity, template, message, span] = records[ri++];
        now = t;
        hub.emit({ scope: logger, severity, template, message: message ?? template, context: spanCtx(span) });
      }
      now = tick;
      const before = apm.records.length;
      internals.tick();
      for (const r of apm.records.slice(before)) {
        assert.equal(r.scope, sec.scope_name);
        assert.equal(r.severity, sec.severity);
        assert.equal(r.severityText, sec.severity_text);
        assert.deepEqual(Object.keys(r.attributes).sort(), [...sec.attributes].sort());
        const n = (k) => r.attributes[`sbo.logs.dropped.${k}`];
        const entry = { at_ms: tick, total: n("rate_cap") + n("duplicate") + n("queue_full") + n("paused"), rate_cap: n("rate_cap"), duplicate: n("duplicate"), queue_full: n("queue_full"), paused: n("paused") };
        const reasons = sec.reasons
          .filter((x) => entry[x.key] > 0)
          .map((x) => x.text.replace("{n}", String(entry[x.key])).replace("{log_rate}", String(c.log_rate)));
        const body = sec.body_format.replace("{total}", String(entry.total)).replace("{reasons}", reasons.join(sec.reasons_separator));
        assert.equal(r.body, body);
        got.push(entry);
      }
    }
    assert.deepEqual(got, c.want, c.name);
  }
});

test("self_loop_guard: the TypeScript cases", { skip }, async () => {
  assert.deepEqual([...R.SELF_PREFIXES], CASES.self_loop_guard.rules.typescript.drop_message_prefixes);
  for (const c of CASES.self_loop_guard.cases.filter(forTs)) {
    await reset();
    const apm = await startOnline({ logs: "all" });
    const ctx = c.in_export ? suppressTracing(context.active()) : context.active();
    sb.collectorHub().emit({ scope: c.logger, severity: 13, message: c.message, context: ctx });
    const self = sb.diagnostics().logsDropped.self;
    assert.equal(c.want === "self" ? self : apm.records.length, 1, JSON.stringify(c));
    assert.equal(c.want === "self" ? apm.records.length : self, 0, JSON.stringify(c));
  }
});

// --- exceptions and stacks -----------------------------------------------------------

// The server's V8 frame rule (internal/orgserver/obslog/exception.go reV8Named, reV8Bare).
const V8_NAMED = /^\s*at (?:async )?(.+?) \((.+?):(\d+):\d+\)\s*$/;
const V8_BARE = /^\s*at (?:async )?([^\s()]+?):(\d+):\d+\s*$/;
function topFrame(stack) {
  for (const line of stack.split("\n")) {
    let m = V8_NAMED.exec(line);
    if (m) return { fn: m[1], file: basename(m[2]) };
    m = V8_BARE.exec(line);
    if (m) return { fn: "", file: basename(m[1]) };
  }
  return null;
}
function wantFrame(top) {
  const m = /^(?:(.+) \()?(.+):(\d+)\)?$/.exec(top);
  return { fn: m[1] ?? "", file: basename(m[2]) };
}

test("exceptions: our own rendering yields the samples' type and top frame", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "sbo-exc-"));
  try {
    writeFileSync(join(dir, "billing.js"), '"use strict";\nfunction chargeCard(order) {\n  return order.id;\n}\nexports.chargeCard = chargeCard;\n');
    writeFileSync(join(dir, "main.js"), '"use strict";\nexports.run = () => [0].map(() => {\n  throw new Error("boom");\n});\n');
    const req = createRequire(join(dir, "noop.js"));
    const thrown = {};
    try {
      // A plain call (no receiver), so V8 names the frame "chargeCard", not "Object.chargeCard".
      const { chargeCard } = req("./billing.js");
      chargeCard(undefined);
    } catch (err) {
      thrown.typescript = err;
    }
    try {
      req("./main.js").run();
    } catch (err) {
      thrown["typescript, anonymous top level"] = err;
    }
    const samples = CASES.exceptions.samples.filter((s) => s.sdk === "typescript");
    assert.equal(samples.length, 2);
    for (const s of samples) {
      const err = thrown[s.name];
      assert.ok(err, s.name);
      const facts = R.exceptionFacts(err);
      assert.equal(facts.type, s.want.type, s.name);
      assert.equal(facts.message, s.attributes["exception.message"], s.name);
      assert.equal(facts.stacktrace, err.stack, "the stack is V8's own rendering, unedited");
      assert.deepEqual(topFrame(facts.stacktrace), wantFrame(s.want.top_frame), s.name);
      // The sample's own envelope reads back unchanged.
      const back = R.exceptionFacts({ name: s.attributes["exception.type"], message: s.attributes["exception.message"], stack: s.attributes["exception.stacktrace"] });
      assert.deepEqual(back, { type: s.attributes["exception.type"], message: s.attributes["exception.message"], stacktrace: s.attributes["exception.stacktrace"] });
      assert.deepEqual(topFrame(s.attributes["exception.stacktrace"]), wantFrame(s.want.top_frame));
      // capture_content off: the sample's content_off stack, and our own throw keeps its top frame.
      assert.equal(R.stackWithoutMessages(s.attributes["exception.stacktrace"], s.attributes["exception.type"], s.attributes["exception.message"]), s.content_off["exception.stacktrace"], s.name);
      assert.equal(s.content_off["exception.message"], undefined, s.name);
      const off = R.stackWithoutMessages(facts.stacktrace, facts.type, facts.message);
      assert.equal(off.split("\n")[0], facts.type, s.name);
      assert.ok(!off.includes(facts.message), s.name);
      assert.deepEqual(topFrame(off), wantFrame(s.want.top_frame), s.name);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("exceptions: a value that is not an Error has no type", { skip }, () => {
  assert.deepEqual(R.exceptionFacts("card declined"), { message: "card declined" });
  assert.deepEqual(R.exceptionFacts(42), { message: "42" });
  class PaymentError extends Error {}
  const e = new PaymentError("x");
  assert.equal(R.exceptionFacts(e).type, "Error", "the error's name first");
  const unnamed = new PaymentError("y");
  unnamed.name = "";
  assert.equal(R.exceptionFacts(unnamed).type, "PaymentError", "else its constructor's name");
});

test("stacktrace_cap: the head is kept, the innermost frame first", { skip }, () => {
  const sec = CASES.stacktrace_cap;
  assert.ok(sec.innermost_first.includes("typescript"));
  assert.equal(R.STACK_MAX_LINES, sec.max_lines);
  assert.equal(R.STACK_MAX_CHARS, sec.max_chars);
  assert.equal(R.STACK_MARK_TAIL, sec.marker_tail);
  const reference = (stack) => {
    let cut = false;
    let lines = stack.split("\n");
    if (lines.length > sec.max_lines) {
      lines = lines.slice(0, sec.max_lines);
      cut = true;
    }
    let cps = [...lines.join("\n")];
    if (cps.length > sec.max_chars) {
      cps = cps.slice(0, sec.max_chars);
      cut = true;
    }
    return cut ? cps.join("") + sec.marker_tail : stack;
  };
  const long = (frames, pad) => {
    let s = "Error: x\n    at innermost (/srv/app/innermost.js:7:3)\n";
    for (let i = 0; i < frames; i++) s += `    at step${String(i).padStart(4, "0")} (/srv/app/${"x".repeat(pad)}layer${String(i).padStart(4, "0")}.js:${i + 1}:5)\n`;
    return s;
  };
  for (const [frames, pad] of [[10, 0], [500, 0], [100, 400], [500, 100], [298, 0], [299, 0]]) {
    const stack = long(frames, pad);
    const got = R.capStack(stack);
    assert.equal(got, reference(stack), `${frames} frames, pad ${pad}`);
    assert.deepEqual(topFrame(got), { fn: "innermost", file: "innermost.js" });
    if (got !== stack) {
      assert.ok(got.endsWith(sec.marker_tail));
      const body = got.slice(0, -sec.marker_tail.length);
      assert.ok(body.split("\n").length <= sec.max_lines);
      assert.ok([...body].length <= sec.max_chars);
    }
  }
  const astral = "Error: x\n    at innermost (/srv/app/innermost.js:7:3)\n" + "😀".repeat(20000);
  assert.equal(R.capStack(astral), reference(astral), "code points, not UTF-16 units");
});

// --- content -------------------------------------------------------------------

const MASKS = {
  drop: () => null,
  upper: (v) => String(v).toUpperCase(),
  raise: () => {
    throw new Error("mask failed");
  },
};
function maskOf(spec) {
  if (!spec) return undefined;
  const [kind, key] = spec.split(":");
  return (v, k) => (k === key ? MASKS[kind](v) : v);
}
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

test("content: cases", { skip }, async () => {
  const sec = CASES.content;
  assert.equal(R.MARK, sec.mark);
  assert.deepEqual(
    { max_keys: R.EXTRAS_MAX_KEYS, max_key_chars: R.EXTRAS_MAX_KEY_CHARS, max_value_chars: R.EXTRAS_MAX_VALUE_CHARS },
    sec.extras_limits,
  );
  for (const c of sec.cases.filter(forTs)) {
    await reset();
    const apm = await startOnline({
      logs: "errors",
      ...(c.log_body_max_chars ? { logBodyMaxChars: c.log_body_max_chars } : {}),
      ...(c.log_attributes !== undefined ? { logAttributes: c.log_attributes } : {}),
      ...(c.capture_content !== undefined ? { captureContent: c.capture_content } : {}),
      ...(c.mask ? { mask: maskOf(c.mask) } : {}),
    });
    let error;
    if (c.exception) {
      const message = c.exception.message.replace("{frame_line}", c.frame_lines?.typescript ?? "");
      error = c.exception.cause ? new Error(message, { cause: new Error(c.exception.cause.message) }) : new Error(message);
      error.name = c.exception.type; // before the first read of error.stack, which V8 renders then
    }
    sb.collectorHub().emit({
      scope: "app",
      severity: 17,
      template: "content case",
      message: expand(c.body ?? "content case"),
      ...(error ? { error } : {}),
      ...(c.extras ? { extras: extrasOf(c.extras) } : {}),
    });
    assert.equal(apm.records.length, 1, `${c.name}: the record is kept`);
    const r = apm.records[0];
    const w = c.want;
    for (const k of Object.keys(w)) assert.ok(CONTENT_WANT_KEYS.has(k), `${c.name}: unknown want key ${k}`);
    if ("body" in w) assert.equal(r.body, w.body === null ? undefined : expand(w.body), `${c.name}: body`);
    if ("exception.message" in w) assert.equal(r.attributes["exception.message"], w["exception.message"] ?? undefined, `${c.name}: exception.message`);
    if ("exception.type" in w) assert.equal(r.attributes["exception.type"], w["exception.type"], `${c.name}: exception.type`);
    if (w.stacktrace_kept) assert.ok(r.attributes["exception.stacktrace"], `${c.name}: the stack stays`);
    if ("mask_errors" in w) assert.equal(sb.diagnostics().maskErrors, w.mask_errors, `${c.name}: mask_errors`);
    if (w.extra_keys) {
      const keys = Object.keys(r.attributes).filter((k) => k.startsWith("k")).sort();
      assert.equal(keys.length, w.extra_keys.count, c.name);
      assert.equal(keys[0], w.extra_keys.first);
      assert.equal(keys.at(-1), w.extra_keys.last);
    }
    if (w.present_attributes) for (const [k, v] of Object.entries(w.present_attributes)) assert.equal(r.attributes[k], expand(v), `${c.name}: ${k}`);
    if (w.dropped_key_chars) assert.ok(!Object.keys(r.attributes).some((k) => [...k].length === w.dropped_key_chars), `${c.name}: the long key is dropped`);
    const st = r.attributes["exception.stacktrace"];
    if (w.stack_has_frame) assert.ok(topFrame(st), `${c.name}: a frame the server reads`);
    if (w.stack_unchanged) assert.equal(st, error.stack, `${c.name}: V8's own rendering`);
    if (w.no_extras) for (const k of Object.keys(r.attributes)) assert.ok(R.ALLOWED_ATTRIBUTES.includes(k), `${c.name}: extra ${k}`);
    if (w.absent_text) {
      assert.ok(!(r.body ?? "").includes(w.absent_text), `${c.name}: body`);
      for (const [k, v] of Object.entries(r.attributes)) assert.ok(!k.includes(w.absent_text) && !String(v).includes(w.absent_text), `${c.name}: ${k}`);
    }
  }
});

const CONTENT_WANT_KEYS = new Set([
  "body", "exception.message", "exception.type", "stacktrace_kept", "mask_errors", "extra_keys",
  "present_attributes", "dropped_key_chars", "no_extras", "stack_unchanged", "absent_text", "stack_has_frame",
]);

test("content: the stack without its messages", { skip }, () => {
  const S = "SENTINEL-4242";
  const at = "    at charge (/srv/app/billing.js:17:11)\n    at async handle (/srv/app/main.js:42:5)";
  const want = "ValueError\n" + at;
  const rows = [
    ["a one-line message", `ValueError: card ${S}\n${at}`, `card ${S}`, want],
    ["a multi-line message", `ValueError: card\n${S}\n  third\n${at}`, `card\n${S}\n  third`, want],
    ["a message that imitates a frame", `ValueError: card\n    at fake (/srv/app/${S}.js:1:1)\nend\n${at}`, `card\n    at fake (/srv/app/${S}.js:1:1)\nend`, want],
    ["a message that ends in an imitated frame", `ValueError: card\n    at fake (/srv/app/${S}.js:1:1)\n${at}`, `card\n    at fake (/srv/app/${S}.js:1:1)`, want],
    ["CRLF line ends", `ValueError: card\r\n${S}\r\n${at.replace(/\n/g, "\r\n")}`, `card\r\n${S}`, want],
    ["a code in the name", `ValueError [ERR_X]: card ${S}\n${at}`, `card ${S}`, want],
    ["an empty message", `ValueError\n${at}`, "", want],
    ["no frames", `ValueError: card ${S}`, `card ${S}`, "ValueError"],
    ["pino: causes joined with ': ' and a caused by part", `ValueError: outer ${S}\n${at}\ncaused by: Error: inner ${S}\n    at fake (/srv/app/${S}.js:1:1)`, `outer ${S}: inner ${S}`, want],
    ["winston: the logged text before the message", `ValueError: card ${S}\n${at}`, `charge failed card ${S}`, want],
    ["a message changed after the throw: the type alone", `ValueError: card ${S}\n${at}`, "something else", "ValueError"],
    ["no type", `card ${S}\n${at}`, `card ${S}`, at],
  ];
  for (const [name, stack, message, out] of rows) {
    const type = name === "no type" ? undefined : "ValueError";
    const got = R.stackWithoutMessages(stack, type, message);
    assert.equal(got, out, name);
    assert.ok(!got.includes(S), name);
  }
  // shaping: content off sends this stack, mask sees it, the cap runs last; content on is unchanged
  const raw = { exception: { type: "ValueError", message: `card ${S}`, stacktrace: `ValueError: card ${S}\n${at}` }, extras: { k: S } };
  let seen;
  const off = R.shapeContent(raw, { captureContent: false, bodyMaxChars: 4096, logAttributes: true, mask: (v, k) => (k === "exception.stacktrace" ? ((seen = v), String(v).toUpperCase()) : v) });
  assert.equal(seen, want);
  assert.deepEqual(off.attributes, { "exception.type": "ValueError", "exception.stacktrace": want.toUpperCase() });
  const on = R.shapeContent(raw, { captureContent: true, bodyMaxChars: 4096, logAttributes: true });
  assert.equal(on.attributes["exception.stacktrace"], raw.exception.stacktrace);
  assert.equal(on.attributes.k, S);
});

// --- the add-on ----------------------------------------------------------------

test("addon: cases without the add-on", { skip }, async () => {
  assert.equal(sb.APM_INSTALL, CASES.addon.rows.typescript.install);
  assert.equal(sb.APM_PACKAGE, CASES.addon.rows.typescript.package);
  for (const c of CASES.addon.cases.filter(forTs)) {
    await reset();
    sb._setApmForTests(c.addon_installed ? standIn().mod : null);
    let raised = false;
    const warned = console.warn;
    console.warn = () => {};
    try {
      sb.init({ discover: false, destination: "local", ...camel(c.args) });
    } catch {
      raised = true;
    } finally {
      console.warn = warned;
    }
    const d = sb.diagnostics();
    const w = c.want;
    if ("raised" in w) assert.equal(raised, w.raised, c.name);
    if (w.logs_state) assert.equal(d.collectors.logs, w.logs_state, `${c.name}: logs`);
    if (w.metrics_state) assert.equal(d.collectors.metrics, w.metrics_state, `${c.name}: metrics`);
    if ("notes_containing_install" in w) assert.equal(d.notes.filter((n) => n.includes(CASES.addon.rows.typescript.install)).length, w.notes_containing_install, `${c.name}: notes`);
  }
});

test("addon: exceptions need the add-on too, and follow logs", { skip }, async () => {
  assert.deepEqual(CASES.addon.rows.typescript.needed_for, ["logs", "exceptions", "metrics"]);
  sb._setApmForTests(null);
  const warned = console.warn;
  console.warn = () => {};
  try {
    sb.init({ discover: false, destination: "local", logs: "errors" });
  } finally {
    console.warn = warned;
  }
  assert.equal(sb.diagnostics().collectors.exceptions, "addon_missing");
});

// --- diagnostics ---------------------------------------------------------------

test("diagnostics: the keys, the drop keys, zero counts, a state each", { skip }, async () => {
  const sec = CASES.diagnostics;
  const toCamel = (s) => s.replace(/_(\w)/g, (_m, c) => c.toUpperCase());
  const before = sb.diagnostics();
  for (const k of sec.keys) assert.ok(toCamel(k) in before, `diagnostics().${toCamel(k)}`);
  assert.deepEqual(Object.keys(before.logsDropped).sort(), sec.logs_dropped_keys.map(toCamel).sort());
  for (const v of Object.values(before.logsDropped)) assert.equal(v, 0);
  for (const k of ["logsExported", "logsFailedExports", "metricsExports", "metricsFailedExports", "maskErrors"]) assert.equal(before[k], 0, k);
  assert.deepEqual(Object.keys(before.collectors).sort(), ["exceptions", "logs", "metrics"]);
  await startOnline({ logs: "trace", metrics: "runtime" });
  const d = sb.diagnostics();
  for (const s of Object.values(d.collectors)) assert.ok(sec.states.includes(s), s);
  assert.equal(d.logs, "trace");
  assert.equal(d.logsSource, "argument");
  assert.equal(d.logFloor, 9);
  assert.equal(d.metrics, "runtime");
  assert.deepEqual(d.collectors, { logs: "on", exceptions: "on", metrics: "on" });
});

// --- the hub's own rules (beyond the case file) --------------------------------------

test("the uncaught record: no rate token, any floor, the duplicate check, FATAL", { skip }, async () => {
  fakeClock(0);
  const apm = await startOnline({ logs: "errors", logLevel: "FATAL", logRate: 1 });
  const hub = sb.collectorHub();
  hub.emit({ scope: "app", severity: 21, message: "a", template: "a" });
  hub.emit({ scope: "app", severity: 21, message: "b", template: "b" });
  const err = new TypeError("no id");
  hub.uncaught(err, "uncaughtException");
  hub.uncaught(err, "uncaughtException");
  const unc = apm.records.filter((r) => r.scope === sb.UNCAUGHT_SCOPE);
  assert.equal(unc.length, 1, "the second is a duplicate");
  assert.equal(unc[0].severity, 21);
  assert.equal(unc[0].severityText, "FATAL");
  assert.equal(unc[0].body, "TypeError: no id");
  assert.equal(unc[0].attributes["exception.type"], "TypeError");
  assert.equal(sb.diagnostics().logsDropped.rateCap, 0);
  assert.equal(sb.diagnostics().logsDropped.duplicate, 1);
});

test("ruling L-495 7: 20 sampled traces in one minute each send the same line and the same error", { skip }, async () => {
  fakeClock(0);
  const apm = await startOnline({ logs: "trace" });
  const hub = sb.collectorHub();
  const internals = sb._collectorInternalsForTests();
  for (let i = 0; i < 20; i++) {
    now = i * 3000;
    const ctx = spanCtx(`trace:q${i}`);
    hub.emit({ scope: "app", severity: 9, severityText: "info", message: "question received", template: "question received", context: ctx });
    hub.emit({ scope: "app", severity: 17, severityText: "error", message: `lookup ${i} failed`, template: "lookup failed", error: new Error(`no row ${i}`), context: ctx });
  }
  assert.equal(apm.records.length, 40);
  assert.equal(new Set(apm.records.filter((r) => r.severity === 9).map((r) => trace.getSpanContext(r.context).traceId)).size, 20);
  assert.equal(new Set(apm.records.filter((r) => r.severity === 17).map((r) => trace.getSpanContext(r.context).traceId)).size, 20);
  const d = sb.diagnostics().logsDropped;
  assert.deepEqual([d.duplicate, d.rateCap], [0, 0]);
  now = 60_000;
  internals.tick();
  assert.equal(apm.records.length, 40, "no drop summary");
});

test("ruling L-495 7: an uncaught exception is kept once per trace", { skip }, async () => {
  fakeClock(0);
  const apm = await startOnline({ logs: "errors" });
  const hub = sb.collectorHub();
  const err = new TypeError("no id");
  for (const spec of ["trace:a", "trace:b", "trace:a", "none", "none"]) context.with(spanCtx(spec), () => hub.uncaught(err, "uncaughtException"));
  assert.equal(apm.records.filter((r) => r.scope === sb.UNCAUGHT_SCOPE).length, 3);
  assert.equal(sb.diagnostics().logsDropped.duplicate, 2);
});

test("the seam: online leg only, the gateway's paths, the resource has an instance id and no command line", { skip }, async () => {
  process.env.OTEL_RESOURCE_ATTRIBUTES = "process.command_line=node secret.js,team=pay";
  const apm = await startOnline({ logs: "errors", metrics: "runtime", logConsole: true });
  const seam = apm.seams[0];
  assert.equal(seam.logs.url, `${gateway}/v1/logs`);
  assert.equal(seam.metrics.url, `${gateway}/v1/metrics`);
  assert.equal(seam.logs.headers.Authorization, "Bearer sbk_test");
  assert.equal(seam.logs.console, true);
  assert.deepEqual([seam.logs.maxQueueSize, seam.logs.maxExportBatchSize, seam.logs.scheduledDelayMs], [2048, 512, 5000]);
  assert.match(String(seam.resource["service.instance.id"]), /^[0-9a-f-]{36}$/);
  assert.equal(seam.resource.team, "pay");
  for (const k of sb.FORBIDDEN_RESOURCE_ATTRIBUTES) assert.ok(!(k in seam.resource), k);
});

test("a second init with the same settings starts nothing new; shutdown stops the add-on", { skip }, async () => {
  const apm = standIn();
  await startOnline({ logs: "errors" }, apm);
  await startOnline({ logs: "errors" }, apm);
  assert.equal(apm.seams.length, 1);
  await startOnline({ logs: "all" }, apm);
  assert.equal(apm.seams.length, 2);
  assert.equal(await sb.shutdown(500), true);
});
