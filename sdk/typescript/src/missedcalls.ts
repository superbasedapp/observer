/**
 * Model calls the SDK did not instrument, made loud (decision L-455).
 *
 * The SDK records a model call only through an instrumentation that patched
 * the provider client (instrument.ts). Every way that fails used to be
 * silent: the trace showed just the HTTP span of the request (Next.js's
 * `fetch POST https://api.openai.com/v1/responses`) and read "no model
 * calls", 0 tokens, model "-". This module says so instead, twice:
 *
 * - at `init()`: a provider package the app has installed whose
 *   instrumentation is not installed, skipped or failed is one warning line
 *   (console and `diagnostics().notes`); one still waiting for its first
 *   load is a note only, since it usually turns on later;
 * - while the app runs: an HTTP client span to a known provider host whose
 *   ancestors reach a root with no model span on the way is counted
 *   (`diagnostics().uninstrumentedModelCalls`) and warned about once per
 *   provider, with the fix for the target's instrument status. A parent the
 *   SDK cannot see (ended, evicted, remote) is never counted as a miss; a
 *   model span that already ended still covers its calls.
 *
 * It never records the call itself (our own provider instrumentation is
 * deferred past 1.48.0 by ruling) and never invents a model or tokens. One
 * table, {@link PROVIDERS}: the server's twin is internal/genaiattr's
 * providerHosts, the Python SDK's is superbased_sdk/_missedcalls.py.
 */

import { LOG_PREFIX } from "./config.js";
import {
  ALREADY,
  INSTRUMENTED,
  NOT_INSTALLED,
  PENDING,
  SKIPPED_HOST_PROVIDER,
  SKIPPED_NOT_INSTALLED,
  instrumentStatus,
  packageInstalled,
} from "./instrument.js";
import { TARGET_INFO, type InstrumentTarget } from "./targets.js";

/** One model provider: the client package, the instrument target that patches it, and its API host. */
export interface ProviderRow {
  /** The gen_ai.provider.name value (the server's provider_call). */
  provider: string;
  target: InstrumentTarget;
  /** The provider's client package (a dependency of the app). */
  package: string;
  /** The API host, exact, or by prefix and suffix (Bedrock's per-region hosts). */
  host: { exact: string } | { prefix: string; suffix: string };
  /** The host as written in a message. */
  hostText: string;
}

/** THE provider-host table, walked top-down. */
export const PROVIDERS: readonly ProviderRow[] = [
  { provider: "openai", target: "openai", package: "openai", host: { exact: "api.openai.com" }, hostText: "api.openai.com" },
  {
    provider: "anthropic",
    target: "anthropic",
    package: "@anthropic-ai/sdk",
    host: { exact: "api.anthropic.com" },
    hostText: "api.anthropic.com",
  },
  {
    provider: "gcp.gemini",
    target: "gemini",
    package: "@google/genai",
    host: { exact: "generativelanguage.googleapis.com" },
    hostText: "generativelanguage.googleapis.com",
  },
  {
    provider: "aws.bedrock",
    target: "bedrock",
    package: "@aws-sdk/client-bedrock-runtime",
    host: { prefix: "bedrock-runtime.", suffix: ".amazonaws.com" },
    hostText: "bedrock-runtime.<region>.amazonaws.com",
  },
];

/** The provider row a host belongs to (case-insensitive; a port or a trailing dot ignored), else null. */
export function providerOfHost(host: string): ProviderRow | null {
  let h = String(host ?? "").trim().toLowerCase().replace(/\.$/, "");
  const colon = h.lastIndexOf(":");
  if (colon >= 0 && !h.slice(colon).includes("]")) h = h.slice(0, colon);
  if (!h) return null;
  for (const r of PROVIDERS) {
    if ("exact" in r.host ? h === r.host.exact : h.startsWith(r.host.prefix) && h.endsWith(r.host.suffix)) return r;
  }
  return null;
}

/** The host of a URL or bare host value (scheme, userinfo, path, query and port stripped). */
export function hostOf(v: string): string {
  let s = String(v ?? "").trim();
  const i = s.indexOf("://");
  if (i >= 0) s = s.slice(i + 3);
  const cut = s.search(/[/?#]/);
  if (cut >= 0) s = s.slice(0, cut);
  const at = s.lastIndexOf("@");
  return at >= 0 ? s.slice(at + 1) : s;
}

/** The attributes an HTTP client span carries its target in, most specific first (the server reads the same). */
const URL_KEYS = ["url.full", "http.url", "server.address", "net.peer.name", "http.host", "url.domain"] as const;

/** The provider an HTTP client span called, from its URL or host attributes, else a URL in its name; null when none. */
export function providerOfCall(name: string, attrs: Record<string, unknown>): ProviderRow | null {
  for (const k of URL_KEYS) {
    const v = attrs[k];
    if (typeof v === "string" && v) {
      const r = providerOfHost(hostOf(v));
      if (r) return r;
    }
  }
  for (const f of String(name ?? "").split(/\s+/)) {
    if (f.includes("://")) return providerOfHost(hostOf(f));
  }
  return null;
}

/**
 * One explicit-kind rule of the model-span table: the attribute that carries
 * a kind, how its value is normalized, and whether each known value is a
 * model kind. A known value decides; an unknown one falls through.
 */
interface KindRule {
  key: string;
  norm: (v: string) => string;
  model: Readonly<Record<string, boolean>>;
}

const upper = (v: string): string => v.trim().toUpperCase();
const lower = (v: string): string => v.trim().toLowerCase();
const exact = (v: string): string => v;

/**
 * THE model-span table, walked top-down: the server's span-kind precedence
 * (internal/orgserver/gateway mapKind, the machine's internal/obs/ingest
 * mapKind), where a model span is one whose kind is llm or embedding
 * (genaiattr.IsModelKind). An explicit kind wins over a model attribute: a
 * CHAIN span that carries llm.model_name is not a model span. The Python
 * SDK's twin is superbased_sdk/_missedcalls.py's MODEL_SPAN_RULES.
 */
export const MODEL_SPAN_RULES: readonly KindRule[] = [
  {
    key: "openinference.span.kind",
    norm: upper,
    model: {
      LLM: true,
      EMBEDDING: true,
      TOOL: false,
      CHAIN: false,
      AGENT: false,
      GUARDRAIL: false,
      EVALUATOR: false,
      RETRIEVER: false,
      RERANKER: false,
    },
  },
  {
    key: "gen_ai.operation.name",
    norm: exact,
    model: {
      chat: true,
      text_completion: true,
      generate_content: true,
      embeddings: true,
      retrieval: false,
      invoke_agent: false,
      create_agent: false,
      execute_tool: false,
    },
  },
  {
    key: "langfuse.observation.type",
    norm: lower,
    model: {
      generation: true,
      embedding: true,
      agent: false,
      tool: false,
      chain: false,
      retriever: false,
      evaluator: false,
      guardrail: false,
    },
  },
  { key: "traceloop.span.kind", norm: lower, model: { agent: false, tool: false, workflow: false, task: false } },
  { key: "llm.request.type", norm: lower, model: { chat: true, completion: true, embedding: true } },
];

/** The model attributes that make a span with no explicit kind a model span (genaiattr's FieldModel keys). */
export const MODEL_KEYS = [
  "gen_ai.response.model",
  "gen_ai.request.model",
  "llm.model_name",
  "llm.response.model_name",
  "llm.request.model_name",
  "embedding.model_name",
  "langfuse.observation.model.name",
  "llm.model",
  "model",
] as const;

/** Whether a span's attributes make it a model span ({@link MODEL_SPAN_RULES}, then {@link MODEL_KEYS}). */
export function isModelSpan(attrs: Record<string, unknown>): boolean {
  for (const rule of MODEL_SPAN_RULES) {
    const v = attrs[rule.key];
    if (typeof v !== "string") continue;
    const k = rule.norm(v);
    if (Object.prototype.hasOwnProperty.call(rule.model, k)) return rule.model[k] as boolean;
  }
  return MODEL_KEYS.some((k) => typeof attrs[k] === "string" && attrs[k] !== "");
}

// --- init(): providers installed but not instrumented ----------------------------

/** The instrumentation package of a target (targets.ts's row). */
function instrumentationOf(target: InstrumentTarget): string {
  return TARGET_INFO.find((t) => t.name === target)?.package ?? "";
}

/**
 * The fix for a target in one instrument status, as a sentence; "" when the
 * status needs none. The status rule table: a status not listed (off, not
 * named, auto_excluded) has its own fallback in {@link callFix}.
 */
const STATUS_FIX: ReadonlyArray<{ match: (st: string) => boolean; fix: (r: ProviderRow) => string }> = [
  {
    match: (st) => st === NOT_INSTALLED || st === SKIPPED_NOT_INSTALLED,
    fix: (r) => `its instrumentation is not installed: npm i ${instrumentationOf(r.target)}`,
  },
  {
    match: (st) => st === SKIPPED_HOST_PROVIDER,
    fix: (r) =>
      `the app registered its own OpenTelemetry provider (for example @vercel/otel's registerOTel), so init() instrumented nothing: call instrument(["${r.target}"]) after registering it, or init({ instrument: ["${r.target}"] })`,
  },
  { match: (st) => st.startsWith("error:"), fix: () => "instrumenting it failed" },
  {
    match: (st) => st === PENDING,
    fix: (r) =>
      `its instrumentation waits for the first require("${r.package}"), which a bundler never makes (Next.js: add "${r.package}" to serverExternalPackages in next.config, or hand the module over: instrument(["${r.target}"], { modules: { ${JSON.stringify(r.target)}: await import("${r.package}") } }))`,
  },
  {
    match: (st) => st === INSTRUMENTED || st === ALREADY,
    fix: (r) =>
      `the call did not go through the copy of ${r.package} the instrumentation patched (a bundled copy under Next.js: add "${r.package}" to serverExternalPackages, or hand that module to instrument(["${r.target}"], { modules: ... }))`,
  },
];

/** The statuses whose miss is certain at init (pending usually turns on later: a note, not a warning). */
const WARN_AT_INIT = (st: string): boolean => st === NOT_INSTALLED || st === SKIPPED_NOT_INSTALLED || st === SKIPPED_HOST_PROVIDER || st.startsWith("error:");

/**
 * What init() reports for providers the app has installed but did not get
 * instrumented: `warnings` (console and notes) and `notes` (notes only).
 * Pure over its inputs: `statuses` is instrumentStatus(), `installed` says
 * whether a package is a dependency the app can load.
 */
export function providerInstrumentReport(
  statuses: Record<string, string>,
  installed: (pkg: string) => boolean,
): { warnings: string[]; notes: string[] } {
  const warnings: string[] = [];
  const notes: string[] = [];
  for (const r of PROVIDERS) {
    const st = statuses[r.target];
    if (!st || !installed(r.package)) continue;
    const row = STATUS_FIX.find((x) => x.match(st));
    if (!row || st === INSTRUMENTED || st === ALREADY) continue;
    const line = `${r.package} is installed but its calls are not recorded as model calls (no model, tokens or cost) because ${row.fix(r)}`;
    if (WARN_AT_INIT(st)) warnings.push(line);
    else notes.push(`${r.package} is not instrumented yet (${st}): if no ${r.target} spans appear, ${row.fix(r)}`);
  }
  return { warnings, notes };
}

/** The provider client packages installed when the last init() looked (its report's input). */
let installedAtInit = new Set<string>();
/** The last init()'s warnings (diagnostics notes): replaced by each init(), never appended to. */
let initWarnings: string[] = [];
/** Every init warning already logged: each is logged once per process (Python's _init_warned). */
const initWarned = new Set<string>();

/**
 * init()'s half: records this init's warnings (a certain miss) for
 * {@link initNotes} and returns the ones not logged before, which the caller
 * logs. Repeated init() calls neither log a warning again nor duplicate it
 * in the notes. It remembers which provider clients are installed so
 * {@link initNotes}' pending lines stay current.
 */
export function noteInit(statuses: Record<string, string>, installed: (pkg: string) => boolean = packageInstalled): string[] {
  installedAtInit = new Set(PROVIDERS.map((r) => r.package).filter((p) => installed(p)));
  initWarnings = providerInstrumentReport(statuses, (p) => installedAtInit.has(p)).warnings;
  const fresh = initWarnings.filter((w) => !initWarned.has(w));
  for (const w of fresh) initWarned.add(w);
  return fresh;
}

/**
 * The init report's diagnostics notes: the last init()'s warnings, then a
 * note for each provider client still waiting for its first load, from the
 * statuses now.
 */
export function initNotes(): string[] {
  return [...initWarnings, ...providerInstrumentReport(instrumentStatus(), (p) => installedAtInit.has(p)).notes];
}

// --- while the app runs: provider calls no model span encloses --------------------

/**
 * The fix sentence for a call seen to `r`'s host while its target is in
 * status `st`; `clientInstalled` false means the app has no provider client
 * at all, so it called the API directly (fetch), which no instrumentation
 * records.
 */
export function callFix(r: ProviderRow, st: string | undefined, clientInstalled = true): string {
  if (!clientInstalled) {
    return `the app calls the API without the ${r.package} client (a plain fetch), which no instrumentation records: use the client with its instrumentation, or wrap the call in withLlmSpan() and report its usage with setUsage()`;
  }
  if (st) {
    const row = STATUS_FIX.find((x) => x.match(st));
    if (row) return row.fix(r);
  }
  return `the ${r.target} instrumentation is not on (init's instrument setting is off or does not name it): init({ instrument: ["${r.target}"] }) or instrument(["${r.target}"])`;
}

interface LiveSpan {
  parent: string;
  /** The span object, so its attributes are read when a child ends (an instrumentation may set its kind after start). */
  span: { attributes?: Record<string, unknown> };
}

/** Spans started and not yet ended, by span id (bounded: an unended span must not grow it forever). */
const live = new Map<string, LiveSpan>();
const MAX_LIVE = 10_000;

/**
 * Model spans that already ended, by span id, oldest first (bounded). A
 * provider call that ends after its model span (a streamed body read after
 * the call returned) is still covered by it.
 */
const endedModel = new Set<string>();
const MAX_ENDED_MODEL = 1_000;

function rememberEndedModel(id: string): void {
  if (endedModel.size >= MAX_ENDED_MODEL) endedModel.delete(endedModel.values().next().value as string);
  endedModel.add(id);
}

/** Process-wide counters, read by diagnostics(). */
export const missedStats = {
  /** Provider calls no model span enclosed, by provider. */
  calls: {} as Record<string, number>,
  /** One line per provider, as warned (diagnostics notes). */
  notes: [] as string[],
};
const warned = new Set<string>();

interface SpanLike {
  name?: string;
  kind?: number;
  attributes?: Record<string, unknown>;
  spanContext(): { spanId: string };
  parentSpanContext?: { spanId?: string };
  parentSpanId?: string;
}

function parentOf(s: SpanLike): string {
  return s.parentSpanContext?.spanId ?? s.parentSpanId ?? "";
}

/** The span processor's onStart half: remember the live span. Never throws. */
export function watchStart(span: unknown): void {
  try {
    const s = span as SpanLike;
    const id = s.spanContext().spanId;
    if (live.size >= MAX_LIVE) live.delete(live.keys().next().value as string);
    live.set(id, { parent: parentOf(s), span: s });
  } catch {
    // never break span creation
  }
}

/** SpanKind.SERVER: a server span's URL is its own route, not a call it made. */
const SPAN_KIND_SERVER = 1;

/**
 * What the ancestor walk of a provider call found: a model span (covered), a
 * root span with no model span on the way (missed), or a parent it cannot
 * see (unknown: one that already ended, one evicted from the live map, or a
 * remote parent), which is never counted as a miss.
 */
export type Coverage = "covered" | "missed" | "unknown";

/** The ancestor walk from the parent of a provider call `id`. */
function coverageOf(id: string, parent: string): Coverage {
  const seen = new Set<string>([id]);
  for (let p = parent; ; ) {
    if (!p) return "missed"; // reached a root with no model span on the way
    if (seen.has(p)) return "unknown"; // a cycle
    seen.add(p);
    if (endedModel.has(p)) return "covered";
    const a = live.get(p);
    if (!a) return "unknown";
    if (isModelSpan(a.span.attributes ?? {})) return "covered"; // the instrumented call's own HTTP span
    p = a.parent;
  }
}

/**
 * The span processor's onEnd half: when a span that called a provider's host
 * ends and its ancestor walk reaches a root with no model span on the way,
 * count it and warn once per provider. A parent the walk cannot see is not a
 * miss. Never throws.
 */
export function watchEnd(
  span: unknown,
  warn: (line: string) => void = defaultWarn,
  installed: (pkg: string) => boolean = packageInstalled,
): void {
  try {
    const s = span as SpanLike;
    const id = s.spanContext().spanId;
    live.delete(id);
    const attrs = s.attributes ?? {};
    if (isModelSpan(attrs)) {
      rememberEndedModel(id);
      return;
    }
    if (s.kind === SPAN_KIND_SERVER) return;
    const r = providerOfCall(s.name ?? "", attrs);
    if (!r) return;
    if (coverageOf(id, parentOf(s)) !== "missed") return;
    missedStats.calls[r.provider] = (missedStats.calls[r.provider] ?? 0) + 1;
    if (warned.has(r.provider)) return;
    warned.add(r.provider);
    const st = instrumentStatus()[r.target];
    const line = `a call to ${r.hostText} was seen with no model span, so it is not recorded as a model call (no model, tokens or cost): ${callFix(r, st, installed(r.package))}`;
    missedStats.notes.push(line);
    warn(line);
  } catch {
    // never break span end
  }
}

function defaultWarn(line: string): void {
  try {
    console.warn(`${LOG_PREFIX}${line}`);
  } catch {
    // ignore
  }
}

/** Forget the watcher's state (tests only). */
export function _resetMissedForTests(): void {
  installedAtInit = new Set();
  initWarnings = [];
  initWarned.clear();
  live.clear();
  endedModel.clear();
  warned.clear();
  missedStats.calls = {};
  missedStats.notes = [];
}
