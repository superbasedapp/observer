// sdk/contract/span-content-cases.json: what leaves on an error span with
// captureContent off (SDKLOG-5). Python, Java and Go run the same file;
// tests/sdkcontract pins it to the server.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { SpanStatusCode, trace } from "@opentelemetry/api";
import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";

import * as sb from "../dist/esm/index.js";
import * as policy from "../dist/esm/policy.js";
import { reset, startStub } from "./helpers.mjs";

beforeEach(reset);

const LANG = "typescript";
const contractDir = process.env.SUPERBASED_CONTRACT_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contract");
const FILE = join(contractDir, "span-content-cases.json");
const DATA = existsSync(FILE) ? JSON.parse(readFileSync(FILE, "utf8")) : null;
const skip = !DATA && "sdk/contract is not present";
const EXC_TYPE = "exception.type";
const EXC_MESSAGE = "exception.message";
const EXC_STACK = "exception.stacktrace";

test("the word lists are the contract's", { skip }, () => {
  const w = DATA.error_text_keys;
  assert.deepEqual(policy.FREE_TEXT_WORDS.map(([word, suffix]) => ({ word, suffix })), w.free_text_words);
  assert.deepEqual([...policy.STACK_WORDS], w.stack_words);
  assert.deepEqual([...policy.ERROR_WORD_PREFIXES], w.error_word_prefixes);
  assert.deepEqual([...policy.ERROR_WORDS], w.error_words);
});

for (const c of DATA ? DATA.error_text_keys.cases : []) {
  test(`error text key: ${c.key}`, () => assert.equal(policy.isErrorTextKey(c.key), c.drop));
}

function makeError(c) {
  const message = (c.message ?? "").replaceAll("{frame_line}", DATA.frame_lines[LANG]);
  return c.cause ? new TypeError(message, { cause: new Error(c.cause) }) : new TypeError(message);
}

const statusText = (c, err) => (c.status_text ?? "").replaceAll("{type}", err?.name ?? "").replaceAll("{message}", err?.message ?? "");

async function run(c) {
  const mem = new InMemorySpanExporter();
  sb.init({ exporter: mem, captureContent: c.capture_content, ...(c.mask ? { mask: () => "MASKED" } : {}) });
  const err = c.source === "app_status" ? null : makeError(c);
  const decorate = (span) => {
    if (c.error_type) span.setAttribute("error.type", c.error_type);
    for (const [k, v] of Object.entries(c.attributes ?? {})) span.setAttribute(k, v);
    if (c.event) span.addEvent(c.event.name, c.event.attributes);
  };
  if (c.source === "sdk") {
    assert.throws(() =>
      sb.withSpan("case", sb.Kind.CHAIN, (span) => {
        decorate(span);
        throw err;
      }),
    );
  } else if (c.source === "instrumentation") {
    trace.getTracer("contract.instrumentation").startActiveSpan("case", (span) => {
      decorate(span);
      span.recordException(err);
      span.setStatus({ code: SpanStatusCode.ERROR, message: statusText(c, err) });
      span.end();
    });
  } else {
    sb.withSpan("case", sb.Kind.CHAIN, (span) => {
      decorate(span);
      span.setStatus({ code: SpanStatusCode.ERROR, message: statusText(c, null) });
    });
  }
  await sb.flush(5000);
  const got = mem.getFinishedSpans().filter((s) => s.name === "case");
  assert.equal(got.length, 1);
  return [got[0], err];
}

function texts(span) {
  const out = [span.name, span.status.message ?? ""];
  for (const [k, v] of Object.entries(span.attributes ?? {})) out.push(k, String(v));
  for (const ev of span.events ?? []) {
    out.push(ev.name);
    for (const [k, v] of Object.entries(ev.attributes ?? {})) out.push(k, String(v));
  }
  return out;
}

for (const c of DATA ? DATA.cases.list : []) {
  test(`span case: ${c.name}`, async () => {
    const want = c.want;
    const [span, err] = await run(c);
    const excEvents = (span.events ?? []).filter((e) => e.name === "exception");
    if (want.absent_text) assert.deepEqual(texts(span).filter((t) => t.includes(want.absent_text)), []);
    assert.equal(span.status.code, SpanStatusCode.ERROR);
    if (want.status === "exception_type") assert.equal(span.status.message, excEvents[0].attributes[EXC_TYPE]);
    else if (want.status === "error_type") assert.equal(span.status.message, c.error_type);
    else if (want.status === "absent") assert.ok(!span.status.message);
    else if (want.status === "as_set") assert.equal(span.status.message, c.source === "sdk" ? `${err.name}: ${err.message}` : statusText(c, err));
    if (want.exception_event) {
      assert.ok(excEvents.length);
      for (const e of excEvents) {
        assert.ok(e.attributes[EXC_TYPE]);
        assert.ok(!(EXC_MESSAGE in e.attributes));
        // text_rule: the type, then the frames under the head, nothing else.
        const stack = e.attributes[EXC_STACK];
        if (stack !== undefined) {
          const lines = stack.split("\n");
          assert.equal(lines[0], e.attributes[EXC_TYPE]);
          assert.ok(lines.slice(1).every((l) => /^\s+at \S/.test(l)), stack);
        }
      }
    }
    for (const k of want.dropped ?? []) assert.ok(!(k in span.attributes), k);
    for (const k of want.kept ?? []) assert.equal(span.attributes[k], k === "error.type" && !c.attributes?.[k] ? c.error_type : c.attributes[k], k);
    if (c.event) {
      const ev = span.events.find((e) => e.name === c.event.name);
      for (const k of want.event_dropped ?? []) assert.ok(!(k in ev.attributes), k);
      for (const k of want.event_kept ?? []) assert.equal(ev.attributes[k], c.event.attributes[k], k);
    }
    if (want.untouched) {
      const e = excEvents[0].attributes;
      assert.equal(e[EXC_MESSAGE], err.message);
      assert.ok(e[EXC_STACK].includes(err.message));
    }
  });
}

/** A finished-span stand-in from a sample: what the content rules read. */
function sampleSpan(s) {
  return {
    name: "sample",
    kind: 0,
    spanContext: () => ({ traceId: "0af7651916cd43dd8448eb211c80319c", spanId: "b7ad6b7169203331", traceFlags: 1 }),
    startTime: [0, 0],
    endTime: [0, 0],
    duration: [0, 0],
    ended: true,
    status: { code: SpanStatusCode[s.status.code], message: s.status.description },
    attributes: { ...s.attributes },
    links: [],
    events: s.events.map((e) => ({ name: e.name, attributes: { ...e.attributes }, time: [0, 0] })),
    resource: { attributes: {} },
    instrumentationScope: { name: "sample" },
    droppedAttributesCount: 0,
    droppedEventsCount: 0,
    droppedLinksCount: 0,
  };
}

test("the language sample", { skip }, () => {
  const s = DATA.samples[LANG];
  const out = policy.applyContentRules(sampleSpan(s.on), { captureContent: false, maxContentChars: 0 });
  assert.deepEqual(out.attributes, s.off.attributes);
  assert.deepEqual(
    out.events.map((e) => [e.name, e.attributes]),
    s.off.events.map((e) => [e.name, e.attributes]),
  );
  assert.equal(out.status.code, SpanStatusCode[s.off.status.code]);
  assert.equal(out.status.message, s.off.status.description);
  // Content on: the very same span.
  const on = sampleSpan(s.on);
  assert.equal(policy.applyContentRules(on, { captureContent: true, maxContentChars: 0 }), on);
});

test("a span the rules cannot process leaves with no error text and no status text", { skip }, () => {
  const span = sampleSpan(DATA.samples[LANG].on);
  // events that throw when read make the rules fail
  let reads = 0;
  Object.defineProperty(span, "events", {
    get() {
      if (reads++ === 0) throw new Error("boom");
      return DATA.samples[LANG].on.events.map((e) => ({ name: e.name, attributes: { ...e.attributes }, time: [0, 0] }));
    },
  });
  const out = policy.applyContentRules(span, { captureContent: false, maxContentChars: 0 });
  assert.equal(out.status.code, SpanStatusCode.ERROR);
  assert.ok(!out.status.message);
  assert.ok(!JSON.stringify([out.attributes, out.events]).includes(DATA.sentinel));
  assert.ok(!Object.keys(out.attributes).some((k) => policy.isErrorTextKey(k)));
});

test("an experiment posts the error's type alone and its span carries no message", { skip }, async () => {
  const gw = await startStub();
  const mem = new InMemorySpanExporter();
  const results = [];
  gw.handler = (r) => {
    const [path] = r.path.split("?");
    if (r.method === "GET" && path === "/v1/sdk/datasets") return { body: { api_version: "v1", datasets: [{ id: "ds_1", name: "golden" }] } };
    if (r.method === "POST" && path === "/v1/sdk/experiments") return { status: 201, body: { id: "run_9", dataset_id: "ds_1", snapshot_version: 4, item_count: 1, status: "running" } };
    if (r.method === "GET" && path === "/v1/sdk/datasets/ds_1/snapshots/4/items") return { body: { api_version: "v1", items: [{ item_id: "it_1", input: "x", has_content: true }], next_cursor: "" } };
    if (r.method === "POST" && path === "/v1/sdk/experiments/run_9/results") {
      results.push(...r.body.results);
      return { body: { accepted: r.body.results.length, rejected: [] } };
    }
    if (r.method === "POST" && path === "/v1/sdk/experiments/run_9/finish") return { body: { status: "done" } };
    if (r.method === "GET" && path === "/v1/sdk/experiments/run_9") return { body: { api_version: "v1", id: "run_9", status: "done" } };
    return { status: 404, body: { error: "not_found" } };
  };
  try {
    sb.init({ exporter: mem, orgUrl: gw.url, apiKey: "k", destination: "online", captureContent: false });
    const res = await sb.runExperiment({
      name: "e",
      dataset: "golden",
      task: () => {
        throw new TypeError(`card ${DATA.sentinel} declined`);
      },
    });
    assert.ok(res.items[0].error.includes(DATA.sentinel), "the caller's own result keeps the message");
    assert.equal(results.length, 1);
    assert.equal(results[0].error, "TypeError");
    await sb.flush(3000);
    const span = mem.getFinishedSpans().find((s) => s.name === "experiment e");
    assert.deepEqual(texts(span).filter((t) => t.includes(DATA.sentinel)), []);
    assert.equal(span.status.message, "TypeError");
  } finally {
    await gw.close();
  }
});
