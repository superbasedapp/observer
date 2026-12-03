// Decision L-455: a model call the SDK did not instrument is loud, never
// silent. The provider-host table, the init() report for installed but
// uninstrumented provider clients, and the call-seen watcher on the SDK's
// span processor (the incident: a Next.js app whose OpenAI Responses calls
// showed only as `fetch POST https://api.openai.com/v1/responses`).
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { SpanKind, trace, context } from "@opentelemetry/api";
import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";

import * as sb from "../dist/esm/index.js";
import {
  PROVIDERS,
  _resetMissedForTests,
  callFix,
  initNotes,
  isModelSpan,
  missedStats,
  noteInit,
  providerInstrumentReport,
  providerOfCall,
  providerOfHost,
  watchEnd,
  watchStart,
} from "../dist/esm/missedcalls.js";
import { reset } from "./helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const have = (pkg) => existsSync(join(here, "..", "node_modules", ...pkg.split("/"), "package.json"));

beforeEach(async () => {
  sb.uninstrument();
  await reset();
});
after(async () => {
  sb.uninstrument();
  await reset();
});

const opts = (extra = {}) => ({ exporter: new InMemorySpanExporter(), discover: false, destination: "local", ...extra });

/** Run fn with console.warn captured. */
function warnings(fn) {
  const lines = [];
  const orig = console.warn;
  console.warn = (...a) => lines.push(a.join(" "));
  try {
    fn();
  } finally {
    console.warn = orig;
  }
  return lines;
}

test("the provider-host table", () => {
  const cases = [
    ["api.openai.com", "openai"],
    ["API.OpenAI.com.", "openai"],
    ["api.openai.com:443", "openai"],
    ["api.anthropic.com", "anthropic"],
    ["generativelanguage.googleapis.com", "gcp.gemini"],
    ["bedrock-runtime.us-east-1.amazonaws.com", "aws.bedrock"],
    ["bedrock.us-east-1.amazonaws.com", null],
    ["api.openai.com.evil.example", null],
    ["", null],
  ];
  for (const [host, want] of cases) assert.equal(providerOfHost(host)?.provider ?? null, want, host);
  // Every row names a target with an instrumentation package.
  for (const r of PROVIDERS) assert.ok(sb.TARGETS.some((t) => t.name === r.target), r.provider);
});

test("a provider call is read from the URL attributes, else the span name", () => {
  const cases = [
    ["fetch POST https://api.openai.com/v1/responses", {}, "openai"],
    ["POST", { "url.full": "https://api.anthropic.com/v1/messages" }, "anthropic"],
    ["POST", { "http.url": "https://u:p@api.openai.com:443/v1/chat/completions?x=1" }, "openai"],
    ["HTTPS POST", { "net.peer.name": "bedrock-runtime.eu-west-1.amazonaws.com" }, "aws.bedrock"],
    ["POST", { "url.full": "https://proxy.local/v1", "server.address": "api.openai.com" }, "openai"],
    ["GET", { "url.full": "https://example.com/" }, null],
    ["chain step", {}, null],
  ];
  for (const [name, attrs, want] of cases) assert.equal(providerOfCall(name, attrs)?.provider ?? null, want, name);
});

test("model spans are recognised by every vocabulary", () => {
  assert.ok(isModelSpan({ "openinference.span.kind": "LLM" }));
  assert.ok(isModelSpan({ "openinference.span.kind": "embedding" }));
  assert.ok(isModelSpan({ "gen_ai.operation.name": "chat" }));
  assert.ok(isModelSpan({ "gen_ai.request.model": "gpt-5-nano" }));
  assert.ok(isModelSpan({ "llm.request.type": "chat" }));
  assert.ok(!isModelSpan({ "openinference.span.kind": "CHAIN" }));
  assert.ok(!isModelSpan({ "http.url": "https://api.openai.com/v1/responses" }));
});

test("init's report: a certain miss warns, a pending one is a note, an instrumented one is quiet", () => {
  const installed = (pkg) => pkg === "openai" || pkg === "@anthropic-ai/sdk" || pkg === "@google/genai";
  const r = providerInstrumentReport(
    { openai: sb.SKIPPED_NOT_INSTALLED, anthropic: sb.SKIPPED_HOST_PROVIDER, gemini: sb.PENDING, bedrock: sb.SKIPPED_NOT_INSTALLED },
    installed,
  );
  assert.equal(r.warnings.length, 2, r.warnings.join("\n"));
  assert.match(r.warnings[0], /^openai is installed but its calls are not recorded as model calls .*npm i @arizeai\/openinference-instrumentation-openai$/);
  assert.match(r.warnings[1], /@anthropic-ai\/sdk .*@vercel\/otel.*instrument\(\["anthropic"\]\)/);
  // Bedrock's client is not installed: nothing to say about it.
  assert.ok(!r.warnings.concat(r.notes).some((l) => l.includes("bedrock")));
  assert.equal(r.notes.length, 1);
  assert.match(r.notes[0], /@google\/genai is not instrumented yet \(pending\).*serverExternalPackages/);
  const quiet = providerInstrumentReport({ openai: sb.INSTRUMENTED, anthropic: sb.ALREADY, gemini: sb.AUTO_EXCLUDED }, () => true);
  assert.deepEqual(quiet, { warnings: [], notes: [] });
  assert.match(providerInstrumentReport({ openai: "error: TypeError: boom" }, () => true).warnings[0], /instrumenting it failed/);
});

test("the call fix follows the target's status", () => {
  const openai = PROVIDERS[0];
  assert.match(callFix(openai, sb.PENDING), /serverExternalPackages/);
  assert.match(callFix(openai, sb.INSTRUMENTED), /bundled copy under Next\.js/);
  assert.match(callFix(openai, sb.SKIPPED_HOST_PROVIDER), /registerOTel/);
  assert.match(callFix(openai, undefined), /init\(\{ instrument: \["openai"\] \}\)/);
  assert.match(callFix(openai, sb.SKIPPED_NOT_INSTALLED, false), /plain fetch.*withLlmSpan/);
});

test("a bare provider fetch span is counted and warned about once; one inside a model span is not", () => {
  sb.init(opts({ instrument: "off" }));
  const tracer = trace.getTracer("next.js");
  const lines = warnings(() => {
    for (let i = 0; i < 2; i++) {
      const s = tracer.startSpan("fetch POST https://api.openai.com/v1/responses", {
        kind: SpanKind.CLIENT,
        attributes: { "http.method": "POST", "http.url": "https://api.openai.com/v1/responses" },
      });
      s.end();
    }
    // An instrumented call: the HTTP span is a child of the model span.
    const llm = tracer.startSpan("OpenAI Responses", { attributes: { "openinference.span.kind": "LLM" } });
    context.with(trace.setSpan(context.active(), llm), () => {
      tracer.startSpan("POST", { kind: SpanKind.CLIENT, attributes: { "url.full": "https://api.openai.com/v1/responses" } }).end();
    });
    llm.end();
    // A server span's URL is its own route.
    tracer.startSpan("POST /v1/responses", { kind: SpanKind.SERVER, attributes: { "url.full": "https://api.openai.com/v1/responses" } }).end();
  });
  const d = sb.diagnostics();
  assert.deepEqual(d.uninstrumentedModelCalls, { openai: 2 });
  const ours = lines.filter((l) => l.includes("api.openai.com"));
  assert.equal(ours.length, 1, lines.join("\n"));
  assert.match(ours[0], /^@superbased\/sdk: a call to api\.openai\.com was seen with no model span/);
  assert.ok(d.notes.some((n) => n.startsWith("a call to api.openai.com was seen with no model span")), d.notes.join("\n"));
});

test("@vercel/otel's shape: the app's provider, openai installed: init() warns", { skip: !have("openai") && "openai is not installed" }, () => {
  new NodeTracerProvider({ spanProcessors: [sb.spanProcessor()] }).register();
  const lines = warnings(() => sb.init(opts()));
  assert.equal(sb.diagnostics().instrumented.openai, sb.SKIPPED_HOST_PROVIDER);
  const w = lines.find((l) => l.startsWith("@superbased/sdk: openai is installed"));
  assert.ok(w, lines.join("\n"));
  assert.match(w, /instrument\(\["openai"\]\) after registering it/);
  assert.ok(sb.diagnostics().notes.some((n) => n.startsWith("openai is installed")));
});

test("a pending provider is a note that clears once it is instrumented", { skip: !have("openai") && "openai is not installed" }, () => {
  const lines = warnings(() => sb.init(opts({ instrument: "auto" })));
  const st = sb.diagnostics().instrumented.openai;
  if (st !== sb.PENDING) return; // openai was already loaded by an earlier test in this process: nothing pending
  assert.ok(!lines.some((l) => l.includes("openai is")), "a pending target is not a console warning");
  assert.ok(sb.diagnostics().notes.some((n) => n.startsWith("openai is not instrumented yet (pending)")));
  assert.equal(sb.instrument(["openai"]).openai, sb.INSTRUMENTED);
  assert.ok(!sb.diagnostics().notes.some((n) => n.startsWith("openai is not instrumented yet")), sb.diagnostics().notes.join("\n"));
});

// --- the model-span table (one rule with the server: kind llm or embedding) ---

test("the model-span table follows the server's kind precedence", () => {
  const rows = [
    // [attributes, model span?]
    [{ "openinference.span.kind": "LLM" }, true],
    [{ "openinference.span.kind": " embedding " }, true],
    [{ "openinference.span.kind": "CHAIN", "llm.model_name": "gpt-5-nano" }, false], // an explicit kind wins over a model attribute
    [{ "openinference.span.kind": "TOOL", "gen_ai.request.model": "gpt-5-nano" }, false],
    [{ "openinference.span.kind": "SOMETHING", "gen_ai.request.model": "gpt-5-nano" }, true], // an unknown kind falls through
    [{ "gen_ai.operation.name": "chat" }, true],
    [{ "gen_ai.operation.name": "execute_tool", "gen_ai.request.model": "gpt-5-nano" }, false],
    [{ "langfuse.observation.type": "generation" }, true],
    [{ "langfuse.observation.type": "span", "model": "gpt-5-nano" }, true], // span names no kind
    [{ "traceloop.span.kind": "workflow", "gen_ai.request.model": "gpt-5-nano" }, false],
    [{ "llm.request.type": "chat" }, true],
    [{ "llm.request.type": "rerank" }, false], // an unknown request type is no model attribute
    [{ "gen_ai.request.model": "gpt-5-nano" }, true],
    [{ "embedding.model_name": "text-embedding-3-small" }, true],
    [{ "http.url": "https://api.openai.com/v1/responses" }, false],
  ];
  for (const [attrs, want] of rows) assert.equal(isModelSpan(attrs), want, JSON.stringify(attrs));
});

// --- the ancestor walk: only a walk that reaches a root counts a miss ---

/** A span the processor would see: id, parent id ("" for a root), attributes. */
function fakeSpan(id, parent, attributes = {}, name = "") {
  return { name, kind: 2, attributes, spanContext: () => ({ spanId: id }), parentSpanId: parent };
}
const fetchAttrs = { "http.url": "https://api.openai.com/v1/responses" };

function walk(build) {
  _resetMissedForTests();
  const lines = [];
  build((s) => watchStart(s), (s) => watchEnd(s, (l) => lines.push(l), () => true));
  return { calls: { ...missedStats.calls }, lines };
}

test("the walk: a root with no model span counts; a model ancestor, live or ended, covers", () => {
  // A route span (the root) with the bare fetch under it: a miss.
  let r = walk((start, end) => {
    const root = fakeSpan("r1", "");
    const f = fakeSpan("f1", "r1", fetchAttrs);
    start(root), start(f), end(f), end(root);
  });
  assert.deepEqual(r.calls, { openai: 1 });
  assert.equal(r.lines.length, 1);
  // A CHAIN span that carries a model attribute is not a model span: still a miss.
  r = walk((start, end) => {
    const chain = fakeSpan("c1", "", { "openinference.span.kind": "CHAIN", "llm.model_name": "gpt-5-nano" });
    const f = fakeSpan("f1", "c1", fetchAttrs);
    start(chain), start(f), end(f), end(chain);
  });
  assert.deepEqual(r.calls, { openai: 1 });
  // The model span is still live: covered.
  r = walk((start, end) => {
    const llm = fakeSpan("m1", "", { "openinference.span.kind": "LLM" });
    const f = fakeSpan("f1", "m1", fetchAttrs);
    start(llm), start(f), end(f), end(llm);
  });
  assert.deepEqual(r.calls, {});
  // The model span already ended (a streamed body read after the call returned): still covered.
  r = walk((start, end) => {
    const root = fakeSpan("r1", "");
    const llm = fakeSpan("m1", "r1", { "openinference.span.kind": "LLM" });
    const f = fakeSpan("f1", "m1", fetchAttrs);
    start(root), start(llm), start(f), end(llm), end(f), end(root);
  });
  assert.deepEqual(r.calls, {});
  assert.deepEqual(r.lines, []);
});

test("the walk: a parent it cannot see (evicted, ended non-model, remote) is never a miss", () => {
  // The model parent was evicted from the live map (MAX_LIVE spans started after it).
  let r = walk((start, end) => {
    start(fakeSpan("m1", "", { "openinference.span.kind": "LLM" }));
    for (let i = 0; i < 10_000; i++) start(fakeSpan(`x${i}`, ""));
    const f = fakeSpan("f1", "m1", fetchAttrs);
    start(f), end(f);
  });
  assert.deepEqual(r.calls, {});
  // A non-model parent that already ended: the walk cannot see above it.
  r = walk((start, end) => {
    const p = fakeSpan("p1", "");
    const f = fakeSpan("f1", "p1", fetchAttrs);
    start(p), start(f), end(p), end(f);
  });
  assert.deepEqual(r.calls, {});
  // A remote parent (started in another process).
  r = walk((start, end) => {
    const f = fakeSpan("f1", "remote-parent", fetchAttrs);
    start(f), end(f);
  });
  assert.deepEqual(r.calls, {});
  assert.deepEqual(r.lines, []);
});

// --- init(): a warning is logged and noted once, however often init() runs ---

test("noteInit: repeated init() calls neither log nor note a warning again", () => {
  _resetMissedForTests();
  const statuses = { openai: sb.SKIPPED_NOT_INSTALLED };
  const first = noteInit(statuses, (p) => p === "openai");
  assert.equal(first.length, 1);
  assert.deepEqual(noteInit(statuses, (p) => p === "openai"), [], "a second init logs nothing again");
  assert.deepEqual(
    initNotes().filter((n) => n.startsWith("openai is installed")),
    first,
    "the warning is in the notes once",
  );
  _resetMissedForTests();
});

test("init() twice: one console warning and one note", { skip: !have("openai") && "openai is not installed" }, () => {
  new NodeTracerProvider({ spanProcessors: [sb.spanProcessor()] }).register();
  const lines = warnings(() => {
    sb.init(opts());
    sb.init(opts({ serviceName: "again" }));
  });
  assert.equal(lines.filter((l) => l.startsWith("@superbased/sdk: openai is installed")).length, 1, lines.join("\n"));
  assert.equal(sb.diagnostics().notes.filter((n) => n.startsWith("openai is installed")).length, 1, sb.diagnostics().notes.join("\n"));
});
