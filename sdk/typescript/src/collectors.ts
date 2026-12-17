// The collectors' hub: logs, uncaught exceptions and runtime metrics (plan
// docs/plans/sdk-on-demand-logs-and-apm-plan-2026-12-14.md section 4;
// contract docs/plans/plane-a-sdk-buildout/contracts/collectors.md).
//
// The core owns the decisions: the states, the pipeline's rules (logrules.ts),
// where records go, what a refusal means, and diagnostics. The add-on
// @superbased/sdk-apm owns what needs OpenTelemetry's log and metric SDKs:
// the exporters, the console capture, the pino and winston bridges, the
// uncaught-exception hook and the runtime metrics. The core never imports it
// at load time: init() loads it only when a collector is asked for, and
// talks to it through the seam below (types only; no runtime import either
// way, so an ESM app and a CommonJS load share one hub).

import { context as otelContext, trace, type Context } from "@opentelemetry/api";
import { isTracingSuppressed } from "@opentelemetry/core";

import { LOG_PREFIX, type Settings } from "./config.js";
import { serverlessMarker, type CollectorSettings, type LogMode, type MetricsMode, type OptionSource } from "./collectopts.js";
import {
  classifyRefusal,
  CONSOLE_LEVELS,
  Dedup,
  dedupKey,
  dropSummary,
  exceptionFacts,
  isSelf,
  pinoLevel,
  RateCap,
  selected,
  shapeContent,
  SUMMARY_INTERVAL_MS,
  SUMMARY_SCOPE,
  SUMMARY_SEVERITY,
  SUMMARY_SEVERITY_TEXT,
  winstonLevel,
  zeroDrops,
  type DropCounts,
  type ExceptionFacts,
  type SpanState,
} from "./logrules.js";
import { fetchBounded, startTimer } from "./http.js";
import { load } from "./instrument.js";
import { notePlanRefusal, parsePlanRefusal } from "./planrefusal.js";
import { hookError, type MaskFn } from "./policy.js";

/** The add-on's package name and its install command (contract addon, TypeScript row). */
export const APM_PACKAGE = "@superbased/sdk-apm";
export const APM_INSTALL = "npm i @superbased/sdk-apm";
/** The seam version the core speaks; the add-on says which it speaks. */
export const APM_CONTRACT = 1;

/** A collector's state (contract diagnostics states). */
export type CollectorState = "off" | "on" | "addon_missing" | "unavailable" | "not_online" | "signal_refused" | "paused" | "serverless_off";

/** The scope uncaught exceptions are recorded under. */
export const UNCAUGHT_SCOPE = "superbased.uncaught";

// --- the seam (types the add-on imports) -------------------------------------

/** One log record as a bridge hands it to the hub. */
export interface LogInput {
  /** The logger's name: `console`, a pino or winston logger's name, or `superbased.uncaught`. */
  scope: string;
  /** The OpenTelemetry severity number (0 = unset, read as INFO). */
  severity: number;
  severityText?: string;
  /** The formatted message (the body). */
  message?: string;
  /** The message before formatting (the duplicate key); defaults to the message. */
  template?: string;
  /** A thrown value or an Error the record carries. */
  error?: unknown;
  /** The logger's extra fields (sent only with logAttributes on). */
  extras?: Record<string, unknown>;
  /** Code location attributes (code.function.name, code.file.path, code.line.number). */
  code?: Record<string, string | number>;
  /** Event time, epoch ms (default: now). */
  time?: number;
  /** The context the record was written in (default: the active one). */
  context?: Context;
}

/** A shaped record, ready for an OpenTelemetry logger. */
export interface ShapedRecord {
  scope: string;
  severity: number;
  severityText: string;
  /** Absent when capture_content or mask dropped it. */
  body?: string;
  attributes: Record<string, string | number | boolean>;
  /** Event time and observed time, epoch ms. */
  time: number;
  observedTime: number;
  context: Context;
}

/** Where shaped records go (the add-on's queue). emit is false when the queue is full. */
export interface LogSink {
  emit(r: ShapedRecord): boolean;
  /** Records handed over and not yet exported. */
  pending(): number;
}

/** The hub as the add-on's bridges and hooks see it. */
export interface CollectorHub {
  /** Offer one record to the pipeline. Never throws. */
  emit(rec: LogInput): void;
  /** Record an uncaught exception (no rate token, any floor). Never throws. */
  uncaught(err: unknown, origin?: string): void;
  /** Whether logs are being collected now (on or paused). */
  logsActive(): boolean;
  /** Whether the console capture is asked for. */
  consoleCapture(): boolean;
  /** A logger's level as [severity number, severity text] (contract level_mapping). */
  level(logger: "console" | "pino" | "winston", level: unknown): [number, string];
}

/** One OTLP/HTTP target. */
export interface SignalTarget {
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
}

/** What an export's answer was, as the add-on's exporter reports it. */
export interface ExportOutcome {
  ok: boolean;
  /** Records or metric points it carried. */
  items: number;
  /** HTTP status (0 = transport failure or no answer). */
  status: number;
  body?: string;
  retryAfter?: string;
  error?: string;
}

/** What the core hands the add-on at start. */
export interface ApmSeam {
  contract: number;
  /** Null when logs are off (or not wanted). */
  logs: (SignalTarget & { console: boolean; maxQueueSize: number; maxExportBatchSize: number; scheduledDelayMs: number }) | null;
  /** Null when metrics are off. */
  metrics: (SignalTarget & { intervalMs: number }) | null;
  /** The resource for logs and metrics (no command line, executable path or owner). */
  resource: Record<string, string | number | boolean | string[]>;
  hub: CollectorHub;
  /** Report an export's outcome (the add-on calls this for every export). */
  reportExport(signal: "logs" | "metrics", outcome: ExportOutcome): void;
}

/** What the add-on returns from start(). */
export interface ApmHandle {
  /** The logs queue (absent when logs are not started). */
  logSink?: LogSink;
  /** Stop collecting logs because the signal was refused: what is queued is dropped, not sent; idempotent. */
  stopLogs(): Promise<void>;
  /** Stop the metrics reader because the signal was refused: the final collection is not sent; idempotent. */
  stopMetrics(): Promise<void>;
  /** Export what is queued, bounded. */
  flush(timeoutMs: number): Promise<boolean>;
  /** Flush and stop everything, bounded. */
  shutdown(timeoutMs: number): Promise<boolean>;
}

/** The add-on's module export `superbasedApm`. */
export interface ApmModule {
  contract: number;
  version?: string;
  start(seam: ApmSeam): ApmHandle;
}

// --- state -------------------------------------------------------------------

interface CollectorStats {
  logsExported: number;
  logsFailedExports: number;
  metricsExports: number;
  metricsFailedExports: number;
  dropped: DropCounts;
  /** Drops since the last summary. */
  window: DropCounts;
  /** Records handed to the queue (tests read it; never reported). */
  queued: number;
}

function zeroStats(): CollectorStats {
  return { logsExported: 0, logsFailedExports: 0, metricsExports: 0, metricsFailedExports: 0, dropped: zeroDrops(), window: zeroDrops(), queued: 0 };
}

interface Hub {
  gen: number;
  opts: CollectorSettings | null;
  logs: CollectorState;
  metrics: CollectorState;
  pausedUntil: number;
  notes: string[];
  warnings: string[];
  apm: ApmHandle | null;
  sink: LogSink | null;
  rate: RateCap | null;
  dedup: Dedup;
  captureContent: boolean;
  mask: MaskFn | undefined;
  summaryTimer: ReturnType<typeof setInterval> | null;
  whoami: Promise<void>;
  stats: CollectorStats;
}

const hub: Hub = {
  gen: 0,
  opts: null,
  logs: "off",
  metrics: "off",
  pausedUntil: 0,
  notes: [],
  warnings: [],
  apm: null,
  sink: null,
  rate: null,
  dedup: new Dedup(),
  captureContent: true,
  mask: undefined,
  summaryTimer: null,
  whoami: Promise.resolve(),
  stats: zeroStats(),
};

let clock: () => number = () => Date.now();
/** undefined: load the real add-on; null: act as if it is not installed; else this module. */
let apmOverride: ApmModule | null | undefined;
let missingWarned = false;

function now(): number {
  return clock();
}

function warn(line: string): void {
  hub.warnings.push(line);
  try {
    console.warn(`${LOG_PREFIX}${line}`);
  } catch {
    // a broken console must not break the host
  }
}

/** The add-on module, or null when it is not installed (or does not speak this seam). */
function loadApm(): ApmModule | null {
  if (apmOverride !== undefined) return apmOverride;
  try {
    const m = load(APM_PACKAGE) as { superbasedApm?: ApmModule; default?: { superbasedApm?: ApmModule } };
    const mod = m.superbasedApm ?? m.default?.superbasedApm;
    if (mod && mod.contract === APM_CONTRACT && typeof mod.start === "function") return mod;
    return null;
  } catch {
    return null;
  }
}

// --- the pipeline ------------------------------------------------------------

function spanState(ctx: Context): SpanState {
  const sc = trace.getSpanContext(ctx);
  if (!sc || !trace.isSpanContextValid(sc)) return "none";
  return (sc.traceFlags & 1) === 1 ? "sampled" : "unsampled";
}

/** The trace id the duplicate key carries: the active span's when it is sampled, else none. */
function sampledTraceId(ctx: Context): string | undefined {
  const sc = trace.getSpanContext(ctx);
  if (!sc || !trace.isSpanContextValid(sc) || (sc.traceFlags & 1) !== 1) return undefined;
  return sc.traceId;
}

/** Logs are paused now; a pause that has run out turns them back on. */
function paused(t: number): boolean {
  if (hub.logs !== "paused") return false;
  if (t < hub.pausedUntil) return true;
  hub.logs = "on";
  hub.pausedUntil = 0;
  return false;
}

function countDrop(k: keyof DropCounts): void {
  hub.stats.dropped[k] += 1;
  hub.stats.window[k] += 1;
}

function hand(rec: ShapedRecord): void {
  const sink = hub.sink;
  if (!sink) return;
  let ok = false;
  try {
    ok = sink.emit(rec);
  } catch {
    ok = false;
  }
  if (ok) hub.stats.queued += 1;
  else countDrop("queueFull");
}

function shapeAndHand(rec: LogInput, ex: ExceptionFacts | undefined, ctx: Context, t: number, uncaught: boolean): void {
  const o = hub.opts!;
  const shaped = shapeContent(
    { body: rec.message, exception: ex, code: rec.code, extras: rec.extras },
    {
      captureContent: hub.captureContent,
      bodyMaxChars: o.logBodyMaxChars,
      logAttributes: o.logAttributes,
      mask: hub.mask ? (v, k) => hub.mask!(v as never, k) : undefined,
      onMaskError: (key, err) => hookError("maskErrors", `mask(${key})`, err),
    },
  );
  hand({
    scope: rec.scope,
    severity: rec.severity,
    severityText: rec.severityText ?? (uncaught ? "FATAL" : ""),
    ...(shaped.body !== undefined ? { body: shaped.body } : {}),
    attributes: shaped.attributes,
    time: rec.time ?? t,
    observedTime: t,
    context: ctx,
  });
}

/** The pipeline, in the contract's order. */
function offer(rec: LogInput): void {
  if (!hub.opts || !hub.sink || (hub.logs !== "on" && hub.logs !== "paused")) return;
  const o = hub.opts;
  const ctx = rec.context ?? otelContext.active();
  const message = rec.message ?? "";
  // 1. self-loop guard
  if (isSelf(message, isTracingSuppressed(ctx))) {
    countDrop("self");
    return;
  }
  // 2. mode and floor
  if (!selected(o.logs as LogMode, o.logFloor, rec.severity, spanState(ctx))) return;
  const t = now();
  // a pause drops what was selected meanwhile
  if (paused(t)) {
    countDrop("paused");
    return;
  }
  // 3. duplicate check
  const ex = rec.error !== undefined ? exceptionFacts(rec.error) : undefined;
  if (hub.dedup.duplicate(dedupKey(rec.scope, rec.severity, rec.template ?? message, sampledTraceId(ctx)), t)) {
    countDrop("duplicate");
    return;
  }
  // 4. rate cap
  if (!hub.rate!.take(t, rec.severity)) {
    countDrop("rateCap");
    return;
  }
  // 5. shaping, 6. the queue
  shapeAndHand(rec, ex, ctx, t, false);
}

function offerUncaught(err: unknown): void {
  if (!hub.opts || !hub.sink || (hub.logs !== "on" && hub.logs !== "paused")) return;
  const t = now();
  if (paused(t)) {
    countDrop("paused");
    return;
  }
  const ex = exceptionFacts(err);
  const ctx = otelContext.active();
  if (hub.dedup.duplicate(dedupKey(UNCAUGHT_SCOPE, 21, ex.type ?? ex.message, sampledTraceId(ctx)), t)) {
    countDrop("duplicate");
    return;
  }
  // No rate token and any floor (contract uncaught).
  const message = ex.type ? `${ex.type}: ${ex.message}` : ex.message;
  shapeAndHand({ scope: UNCAUGHT_SCOPE, severity: 21, severityText: "FATAL", message }, ex, ctx, t, true);
}

const hubApi: CollectorHub = {
  emit(rec: LogInput): void {
    try {
      offer(rec);
    } catch {
      // a bridge must never break the app's logging call
    }
  },
  uncaught(err: unknown): void {
    try {
      offerUncaught(err);
    } catch {
      // the process is about to end; nothing to report it to
    }
  },
  logsActive: () => hub.logs === "on" || hub.logs === "paused",
  consoleCapture: () => !!hub.opts?.logConsole,
  level(logger, level) {
    if (logger === "pino") return pinoLevel(level);
    if (logger === "winston") return winstonLevel(level);
    const t = String(level);
    return [CONSOLE_LEVELS[t] ?? 9, t];
  },
};

/** Send the drop summary when anything was dropped since the last one (bypasses the rules). */
function summaryTick(): void {
  if (!hub.sink || (hub.logs !== "on" && hub.logs !== "paused")) return;
  const t = now();
  if (paused(t)) return; // it would be refused too; the counts carry over
  const s = dropSummary(hub.stats.window, hub.opts?.logRate ?? 0);
  if (!s) return;
  hub.stats.window = zeroDrops();
  hand({
    scope: SUMMARY_SCOPE,
    severity: SUMMARY_SEVERITY,
    severityText: SUMMARY_SEVERITY_TEXT,
    body: s.body,
    attributes: s.attributes,
    time: t,
    observedTime: t,
    context: otelContext.active(),
  });
}

// --- refusals ----------------------------------------------------------------

function reportExport(gen: number, signal: "logs" | "metrics", out: ExportOutcome): void {
  if (gen !== hub.gen) return;
  if (out.ok) {
    if (signal === "logs") hub.stats.logsExported += out.items;
    else hub.stats.metricsExports += 1;
    return;
  }
  if (signal === "logs") hub.stats.logsFailedExports += 1;
  else hub.stats.metricsFailedExports += 1;
  if (out.status !== 403 && out.status !== 429) return;
  const plan = parsePlanRefusal(out.status, out.body ?? "", out.retryAfter !== undefined ? { "retry-after": out.retryAfter } : undefined);
  if (plan) {
    notePlanRefusal(plan, `${signal} export`);
    return;
  }
  const t = now();
  const r = classifyRefusal(signal, out.status, out.body ?? "", out.retryAfter, t);
  if (r.kind === "refused") refuse(signal, "the gateway refused the export (403)");
  else if (r.kind === "paused" && signal === "logs" && (hub.logs === "on" || hub.logs === "paused")) {
    const until = t + r.pauseMs;
    const fresh = hub.logs !== "paused" || hub.pausedUntil <= t;
    hub.logs = "paused";
    hub.pausedUntil = Math.max(hub.pausedUntil, until);
    if (fresh) {
      warn(
        `logs paused until ${new Date(hub.pausedUntil).toISOString()}: this organization's logs used their share of its AI Apps allowance; ` +
          `records written meanwhile are dropped and counted, and traces keep flowing`,
      );
    }
  }
}

const SIGNAL_FIX = "use a key with the %s signal, or turn %s on in Telemetry Ingest > Signal acceptance";

/** A signal the key or the organization refuses: off for the life of this init. One warning. */
function refuse(signal: "logs" | "metrics", why: string): void {
  if (signal === "logs") {
    if (hub.logs !== "on" && hub.logs !== "paused") return;
    hub.logs = "signal_refused";
    void hub.apm?.stopLogs().catch(() => undefined);
  } else {
    if (hub.metrics !== "on") return;
    hub.metrics = "signal_refused";
    void hub.apm?.stopMetrics().catch(() => undefined);
  }
  warn(`${signal} are not accepted: ${why}; ${signal} stay off until the next init. To fix: ${SIGNAL_FIX.replace(/%s/g, signal)}`);
}

// --- whoami ------------------------------------------------------------------

async function askWhoami(gen: number, orgUrl: string, headers: Record<string, string>, timeoutMs: number): Promise<void> {
  const timer = startTimer(timeoutMs, true);
  try {
    const got = await fetchBounded(`${orgUrl}/v1/sdk/whoami`, { method: "GET", headers: { ...headers, "X-SBO-SDK-API-Version": "1", Accept: "application/json" } }, timer);
    if (!("resp" in got) || got.resp.status !== 200) return;
    const body = (await got.resp.json()) as { app?: { can_send_logs?: unknown; can_send_metrics?: unknown }; org_signals?: Record<string, unknown> };
    if (gen !== hub.gen || !body || typeof body !== "object") return;
    const app = body.app && typeof body.app === "object" ? body.app : {};
    const org = body.org_signals && typeof body.org_signals === "object" ? body.org_signals : {};
    if (app.can_send_logs === false) refuse("logs", "the SDK key does not carry the logs signal");
    else if (org.logs === false) refuse("logs", "the organization does not accept logs");
    if (app.can_send_metrics === false) refuse("metrics", "the SDK key does not carry the metrics signal");
    else if (org.metrics === false) refuse("metrics", "the organization does not accept metrics");
  } catch {
    // no answer leaves the collectors on; the export decides
  } finally {
    timer.clear();
  }
}

// --- start and stop ----------------------------------------------------------

/** Resource keys a command line or the process owner could ride in (never sent). */
export const FORBIDDEN_RESOURCE_ATTRIBUTES = ["process.command", "process.command_line", "process.command_args", "process.executable.path", "process.owner"] as const;

let instanceId = "";
/** This process's service.instance.id (a random UUID per process start). */
export function processInstanceId(): string {
  if (!instanceId) {
    try {
      instanceId = globalThis.crypto.randomUUID();
    } catch {
      instanceId = `${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`;
    }
  }
  return instanceId;
}

/** The logs and metrics resource: the trace resource plus service.instance.id, minus the forbidden keys. */
export function collectorResource(attrs: Record<string, unknown>): Record<string, string | number | boolean | string[]> {
  const out: Record<string, string | number | boolean | string[]> = {};
  for (const [k, v] of Object.entries(attrs)) {
    if ((FORBIDDEN_RESOURCE_ATTRIBUTES as readonly string[]).includes(k)) continue;
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") out[k] = v;
    else if (Array.isArray(v) && v.every((x) => typeof x === "string")) out[k] = v as string[];
  }
  if (!out["service.instance.id"]) out["service.instance.id"] = processInstanceId();
  return out;
}

/** What init() hands startCollectors once the destination is known. */
export interface CollectorStartInput {
  settings: Settings;
  /** The destination in force. */
  choice: string;
  /** Whether the online leg is usable (a gateway and a credential). */
  onlineHeaders: Record<string, string> | null;
  resource: Record<string, unknown>;
  mask?: MaskFn;
  env: Record<string, string | undefined>;
}

/** Update capture_content and mask (init() calls this every time, a no-op init included). */
export function setCollectorPolicy(captureContent: boolean, mask: MaskFn | undefined): void {
  hub.captureContent = captureContent;
  hub.mask = mask;
}

/** Stop whatever the last start began (bounded). */
export async function stopCollectors(timeoutMs = 2000): Promise<boolean> {
  hub.gen += 1;
  if (hub.summaryTimer) clearInterval(hub.summaryTimer);
  hub.summaryTimer = null;
  // one more summary at shutdown, then flush it out
  summaryTick();
  const apm = hub.apm;
  hub.apm = null;
  hub.sink = null;
  let ok = true;
  if (apm) {
    try {
      ok = await apm.shutdown(timeoutMs);
    } catch {
      ok = false;
    }
  }
  return ok;
}

/**
 * Start the collectors init() asked for, once the destination is known.
 * Never throws: a missing add-on, a local destination or a refusal is a
 * state, a note or one warning.
 */
export function startCollectors(o: CollectorSettings, inp: CollectorStartInput): void {
  // The previous start's exporters are stopped in the background.
  const old = hub.apm;
  if (hub.summaryTimer) clearInterval(hub.summaryTimer);
  hub.summaryTimer = null;
  if (old && hub.sink) summaryTick();
  if (old) void old.shutdown(inp.settings.shutdownTimeoutMs).catch(() => false);
  hub.apm = null;
  hub.sink = null;
  const gen = ++hub.gen;
  hub.opts = o;
  hub.notes = [];
  hub.warnings = [];
  hub.pausedUntil = 0;
  hub.stats.window = zeroDrops();
  hub.captureContent = inp.settings.captureContent;
  hub.mask = inp.mask;
  hub.dedup = new Dedup();
  hub.rate = new RateCap(o.logRate, now());
  for (const w of o.warnings) warn(w);

  let logs: CollectorState = o.logs === "off" ? "off" : "on";
  let metrics: CollectorState = o.metrics === "off" ? "off" : "on";
  // A periodic reader is waste in a serverless runtime: metrics from the env are turned off there.
  const marker = metrics === "on" && o.metricsSource === "env" ? serverlessMarker(inp.env) : "";
  if (marker) {
    metrics = "serverless_off";
    hub.notes.push(`runtime metrics are off in a serverless runtime (${marker} is set); pass metrics: "runtime" to init() to send them anyway`);
  }
  const wanted = (s: CollectorState) => s === "on";
  if (!wanted(logs) && !wanted(metrics)) {
    hub.logs = logs;
    hub.metrics = metrics;
    return;
  }
  const mod = loadApm();
  if (!mod) {
    const asked = [wanted(logs) ? "logs" : "", wanted(metrics) ? "runtime metrics" : ""].filter(Boolean).join(" and ");
    const line = `${asked} need the add-on ${APM_PACKAGE}, which is not installed; to send them run: ${APM_INSTALL}`;
    hub.notes.push(line);
    if (!missingWarned) {
      missingWarned = true;
      try {
        console.warn(`${LOG_PREFIX}${line}`);
      } catch {
        // ignore
      }
    }
    hub.logs = wanted(logs) ? "addon_missing" : logs;
    hub.metrics = wanted(metrics) ? "addon_missing" : metrics;
    return;
  }
  const s = inp.settings;
  if ((inp.choice !== "online" && inp.choice !== "both") || !inp.onlineHeaders || !s.orgUrl) {
    hub.notes.push(
      inp.choice === "online" || inp.choice === "both"
        ? "logs and metrics go only to the organization's gateway, which has no gateway URL or credential here, so none are sent"
        : "logs and metrics go only to the organization's gateway (destination online or both), so none are sent to this machine",
    );
    hub.logs = wanted(logs) ? "not_online" : logs;
    hub.metrics = wanted(metrics) ? "not_online" : metrics;
    return;
  }
  hub.logs = logs;
  hub.metrics = metrics;
  const headers = inp.onlineHeaders;
  const seam: ApmSeam = {
    contract: APM_CONTRACT,
    logs: wanted(logs)
      ? { url: `${s.orgUrl}/v1/logs`, headers, timeoutMs: s.exportTimeoutMs, console: o.logConsole, maxQueueSize: 2048, maxExportBatchSize: 512, scheduledDelayMs: 5000 }
      : null,
    metrics: wanted(metrics) ? { url: `${s.orgUrl}/v1/metrics`, headers, timeoutMs: s.exportTimeoutMs, intervalMs: o.metricsIntervalMs } : null,
    resource: collectorResource(inp.resource),
    hub: hubApi,
    reportExport: (signal, outcome) => reportExport(gen, signal, outcome),
  };
  try {
    const h = mod.start(seam);
    hub.apm = h;
    hub.sink = h.logSink ?? null;
  } catch (err) {
    const line = `${APM_PACKAGE} could not start: ${err instanceof Error ? err.message : String(err)}`;
    hub.notes.push(line);
    warn(line);
    hub.logs = wanted(logs) ? "unavailable" : logs;
    hub.metrics = wanted(metrics) ? "unavailable" : metrics;
    return;
  }
  if (wanted(logs)) {
    const timer = setInterval(summaryTick, SUMMARY_INTERVAL_MS);
    timer.unref?.();
    hub.summaryTimer = timer;
  }
  hub.whoami = askWhoami(gen, s.orgUrl, headers, s.apiTimeoutMs);
}

/** Export queued records now (bounded); true when there was nothing or it all went. */
export async function flushCollectors(timeoutMs: number): Promise<boolean> {
  const apm = hub.apm;
  if (!apm) return true;
  try {
    return await apm.flush(timeoutMs);
  } catch {
    return false;
  }
}

/** Records queued and not yet exported. */
export function pendingLogs(): number {
  try {
    return hub.sink?.pending() ?? 0;
  } catch {
    return 0;
  }
}

/** The collectors' notes (diagnostics().notes). */
export function collectorNotes(): string[] {
  return [...hub.notes];
}

/** The keys diagnostics() adds (contract diagnostics, camelCase). */
export interface CollectorDiagnostics {
  logs: LogMode;
  logsSource: OptionSource;
  logFloor: number;
  metrics: MetricsMode;
  metricsSource: OptionSource;
  collectors: { logs: CollectorState; exceptions: CollectorState; metrics: CollectorState };
  logsExported: number;
  logsDropped: DropCounts;
  logsFailedExports: number;
  metricsExports: number;
  metricsFailedExports: number;
}

/** The collectors' part of diagnostics(). Never a body, a message or a key. */
export function collectorDiagnostics(): CollectorDiagnostics {
  paused(now()); // a pause that ran out reads as on
  const o = hub.opts;
  return {
    logs: o?.logs ?? "off",
    logsSource: o?.logsSource ?? "default",
    logFloor: o?.logFloor ?? 0,
    metrics: o?.metrics ?? "off",
    metricsSource: o?.metricsSource ?? "default",
    collectors: { logs: hub.logs, exceptions: hub.logs, metrics: hub.metrics },
    logsExported: hub.stats.logsExported,
    logsDropped: { ...hub.stats.dropped },
    logsFailedExports: hub.stats.logsFailedExports,
    metricsExports: hub.stats.metricsExports,
    metricsFailedExports: hub.stats.metricsFailedExports,
  };
}

/** The hub as bridges see it (exported for the add-on's tests through the core's test hooks). */
export function collectorHub(): CollectorHub {
  return hubApi;
}

// --- test hooks --------------------------------------------------------------

/** Tests only: the clock the collectors read (epoch ms), or the real one. */
export function _setCollectorClockForTests(fn: (() => number) | null): void {
  clock = fn ?? (() => Date.now());
}

/** Tests only: the add-on to use (a module), none (null), or the installed one (undefined). */
export function _setApmForTests(mod: ApmModule | null | undefined): void {
  apmOverride = mod;
}

/** Tests only: the internals the contract runner checks. */
export function _collectorInternalsForTests(): {
  queued: number;
  warnings: string[];
  pausedUntil: number;
  whoami: Promise<void>;
  tick(): void;
  report(signal: "logs" | "metrics", out: ExportOutcome): void;
} {
  return {
    queued: hub.stats.queued,
    warnings: [...hub.warnings],
    pausedUntil: hub.pausedUntil,
    whoami: hub.whoami,
    tick: summaryTick,
    report: (signal, out) => reportExport(hub.gen, signal, out),
  };
}

/** Forget every collector state (tests only). */
export async function _resetCollectorsForTests(): Promise<void> {
  await stopCollectors(1000);
  Object.assign(hub, {
    opts: null,
    logs: "off",
    metrics: "off",
    pausedUntil: 0,
    notes: [],
    warnings: [],
    apm: null,
    sink: null,
    rate: null,
    dedup: new Dedup(),
    captureContent: true,
    mask: undefined,
    summaryTimer: null,
    whoami: Promise.resolve(),
    stats: zeroStats(),
  });
  missingWarned = false;
  clock = () => Date.now();
  apmOverride = undefined;
}
