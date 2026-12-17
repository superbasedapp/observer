// One OTLP/HTTP JSON POST to the organization's gateway, and the log and
// metric exporters built on it.
//
// The upstream OTLP exporters retry a 429 and drop its body, so they cannot
// tell a logs-quota pause from any other answer. This exporter reads every
// answer and reports it to the core, which decides (contract
// export_refusals): a 403 refuses the signal, a 429
// planea_logs_quota_exceeded pauses logs, anything else is a failed export
// after a bounded retry. A redirect is never followed: the key must not ride
// to a host it was not sent to.

import { context } from "@opentelemetry/api";
import { ExportResultCode, suppressTracing, type ExportResult } from "@opentelemetry/core";
import { JsonLogsSerializer, JsonMetricsSerializer } from "@opentelemetry/otlp-transformer";
import type { LogRecordExporter, ReadableLogRecord } from "@opentelemetry/sdk-logs";
import { AggregationTemporality, type PushMetricExporter, type ResourceMetrics } from "@opentelemetry/sdk-metrics";

import type { ExportOutcome, SignalTarget } from "./seam.js";

/** The most of an answer's body read (enough for any refusal). */
const MAX_BODY_BYTES = 64 * 1024;
/** Attempts for a retryable answer (429 other than the logs quota, 502, 503, 504, no answer). */
export const MAX_ATTEMPTS = 3;
const RETRYABLE = new Set([429, 502, 503, 504]);
const LOGS_QUOTA_CODE = "planea_logs_quota_exceeded";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

async function readBody(resp: Response): Promise<string> {
  try {
    const reader = resp.body?.getReader();
    if (!reader) return "";
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (size < MAX_BODY_BYTES) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      chunks.push(value);
      size += value.byteLength;
    }
    void reader.cancel().catch(() => undefined);
    const all = new Uint8Array(Math.min(size, MAX_BODY_BYTES));
    let off = 0;
    for (const c of chunks) {
      const take = Math.min(c.byteLength, all.byteLength - off);
      all.set(c.subarray(0, take), off);
      off += take;
      if (off >= all.byteLength) break;
    }
    return new TextDecoder().decode(all);
  } catch {
    return "";
  }
}

/** One POST, bounded by the target's timeout. Never throws. */
async function postOnce(target: SignalTarget, body: Uint8Array): Promise<Omit<ExportOutcome, "items">> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), target.timeoutMs);
  timer.unref?.();
  try {
    const resp = await fetch(target.url, {
      method: "POST",
      headers: { ...target.headers, "Content-Type": "application/json" },
      body: body as unknown as RequestInit["body"],
      signal: controller.signal,
      redirect: "manual",
    });
    const text = await readBody(resp);
    const ok = resp.status >= 200 && resp.status < 300;
    const out: Omit<ExportOutcome, "items"> = { ok, status: resp.status, body: text };
    const ra = resp.headers.get("retry-after");
    if (ra !== null) out.retryAfter = ra;
    if (!ok) out.error = `HTTP ${resp.status}`;
    return out;
  } catch (err) {
    const cause = (err as { cause?: { code?: string; message?: string } }).cause;
    return { ok: false, status: 0, error: controller.signal.aborted ? "timed out" : (cause?.code ?? cause?.message ?? String(err)) };
  } finally {
    clearTimeout(timer);
  }
}

function isLogsQuota(out: Omit<ExportOutcome, "items">): boolean {
  if (out.status !== 429 || !out.body) return false;
  try {
    const o = JSON.parse(out.body) as { error?: unknown };
    return !!o && o.error === LOGS_QUOTA_CODE;
  } catch {
    return false;
  }
}

/** Retry-After seconds as a wait, capped at 5 s (a longer wait is not worth holding the batch). */
function backoff(attempt: number, retryAfter: string | undefined): number {
  const ra = (retryAfter ?? "").trim();
  if (/^[0-9]+$/.test(ra)) return Math.min(5000, Number(ra) * 1000);
  return Math.min(5000, 1000 * 2 ** (attempt - 1));
}

/**
 * POST `body` with a bounded retry, outside any trace (so nothing the
 * export does is traced or captured as a log record). Never throws.
 */
export function post(target: SignalTarget, body: Uint8Array): Promise<Omit<ExportOutcome, "items">> {
  return context.with(suppressTracing(context.active()), async () => {
    let out: Omit<ExportOutcome, "items"> = { ok: false, status: 0, error: "not sent" };
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      out = await postOnce(target, body);
      if (out.ok || isLogsQuota(out)) return out;
      if (out.status !== 0 && !RETRYABLE.has(out.status)) return out;
      if (attempt < MAX_ATTEMPTS) await sleep(backoff(attempt, out.retryAfter));
    }
    return out;
  });
}

/** How long one export may take, every attempt and wait included. */
export function exportBudgetMs(target: SignalTarget): number {
  return MAX_ATTEMPTS * target.timeoutMs + 2 * 5000;
}

function result(out: Omit<ExportOutcome, "items">): ExportResult {
  return out.ok ? { code: ExportResultCode.SUCCESS } : { code: ExportResultCode.FAILED, error: new Error(out.error ?? `HTTP ${out.status}`) };
}

/** The log exporter: JSON OTLP to <gateway>/v1/logs, every answer reported. */
export class GatewayLogExporter implements LogRecordExporter {
  private stopped = false;

  constructor(
    private readonly target: SignalTarget,
    private readonly report: (o: ExportOutcome) => void,
    private readonly done: (n: number) => void,
  ) {}

  export(records: ReadableLogRecord[], resultCallback: (r: ExportResult) => void): void {
    const n = records.length;
    const finish = (out: Omit<ExportOutcome, "items">) => {
      try {
        this.report({ ...out, items: n });
      } catch {
        // the core's bookkeeping must not break the export
      }
      this.done(n);
      resultCallback(result(out));
    };
    if (this.stopped || n === 0) {
      this.done(n);
      resultCallback({ code: ExportResultCode.SUCCESS });
      return;
    }
    let body: Uint8Array | undefined;
    try {
      body = JsonLogsSerializer.serializeRequest(records);
    } catch (err) {
      finish({ ok: false, status: 0, error: `serialize: ${String(err)}` });
      return;
    }
    if (!body) {
      finish({ ok: false, status: 0, error: "serialize: empty" });
      return;
    }
    void post(this.target, body).then(finish, (err) => finish({ ok: false, status: 0, error: String(err) }));
  }

  /** Send nothing more: what is queued, and the final export at shutdown, are dropped (a refused signal). */
  drop(): void {
    this.stopped = true;
  }

  async forceFlush(): Promise<void> {}

  async shutdown(): Promise<void> {
    this.stopped = true;
  }
}

/** The metric exporter: JSON OTLP to <gateway>/v1/metrics, always cumulative. */
export class GatewayMetricExporter implements PushMetricExporter {
  private stopped = false;

  constructor(
    private readonly target: SignalTarget,
    private readonly report: (o: ExportOutcome) => void,
  ) {}

  export(metrics: ResourceMetrics, resultCallback: (r: ExportResult) => void): void {
    const points = metrics.scopeMetrics.reduce((n, s) => n + s.metrics.reduce((m, x) => m + x.dataPoints.length, 0), 0);
    const finish = (out: Omit<ExportOutcome, "items">) => {
      try {
        this.report({ ...out, items: points });
      } catch {
        // ignore
      }
      resultCallback(result(out));
    };
    if (this.stopped) {
      resultCallback({ code: ExportResultCode.SUCCESS });
      return;
    }
    let body: Uint8Array | undefined;
    try {
      body = JsonMetricsSerializer.serializeRequest(metrics);
    } catch (err) {
      finish({ ok: false, status: 0, error: `serialize: ${String(err)}` });
      return;
    }
    if (!body) {
      finish({ ok: false, status: 0, error: "serialize: empty" });
      return;
    }
    void post(this.target, body).then(finish, (err) => finish({ ok: false, status: 0, error: String(err) }));
  }

  /** Cumulative for every instrument: the server ignores delta points, whatever OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE says. */
  selectAggregationTemporality(): AggregationTemporality {
    return AggregationTemporality.CUMULATIVE;
  }

  /** Send nothing more: what is queued, and the final export at shutdown, are dropped (a refused signal). */
  drop(): void {
    this.stopped = true;
  }

  async forceFlush(): Promise<void> {}

  async shutdown(): Promise<void> {
    this.stopped = true;
  }
}
