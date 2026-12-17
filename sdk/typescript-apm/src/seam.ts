// The seam between @superbased/sdk (the core) and this add-on. The core
// declares the same shapes in sdk/typescript/src/collectors.ts; they are
// repeated here so the add-on builds without the core, and
// test/compat.ts checks that the two agree. Neither side imports the
// other at run time: the core loads this package with require() only when a
// collector is asked for, and hands it the seam.

import type { Context } from "@opentelemetry/api";

/** The seam version this add-on speaks. */
export const APM_CONTRACT = 1;

/** One log record as a bridge hands it to the core's pipeline. */
export interface LogInput {
  scope: string;
  severity: number;
  severityText?: string;
  message?: string;
  template?: string;
  error?: unknown;
  extras?: Record<string, unknown>;
  code?: Record<string, string | number>;
  time?: number;
  context?: Context;
}

/** A record the core shaped, ready for an OpenTelemetry logger. */
export interface ShapedRecord {
  scope: string;
  severity: number;
  severityText: string;
  body?: string;
  attributes: Record<string, string | number | boolean>;
  time: number;
  observedTime: number;
  context: Context;
}

/** Where shaped records go (this add-on's queue). */
export interface LogSink {
  emit(r: ShapedRecord): boolean;
  pending(): number;
}

/** The core's pipeline, as the bridges and the uncaught hook see it. */
export interface CollectorHub {
  emit(rec: LogInput): void;
  uncaught(err: unknown, origin?: string): void;
  logsActive(): boolean;
  consoleCapture(): boolean;
  level(logger: "console" | "pino" | "winston", level: unknown): [number, string];
}

/** One OTLP/HTTP target. */
export interface SignalTarget {
  url: string;
  headers: Record<string, string>;
  timeoutMs: number;
}

/** An export's outcome, reported to the core. */
export interface ExportOutcome {
  ok: boolean;
  items: number;
  status: number;
  body?: string;
  retryAfter?: string;
  error?: string;
}

/** What the core hands this add-on at start. */
export interface ApmSeam {
  contract: number;
  logs: (SignalTarget & { console: boolean; maxQueueSize: number; maxExportBatchSize: number; scheduledDelayMs: number }) | null;
  metrics: (SignalTarget & { intervalMs: number }) | null;
  resource: Record<string, string | number | boolean | string[]>;
  hub: CollectorHub;
  reportExport(signal: "logs" | "metrics", outcome: ExportOutcome): void;
}

/** What start() returns. */
export interface ApmHandle {
  logSink?: LogSink;
  /** Stop collecting logs because the signal was refused: what is queued is dropped, not sent. */
  stopLogs(): Promise<void>;
  /** Stop the metrics reader because the signal was refused: the final collection is not sent. */
  stopMetrics(): Promise<void>;
  flush(timeoutMs: number): Promise<boolean>;
  shutdown(timeoutMs: number): Promise<boolean>;
}

// --- the one process-wide state ----------------------------------------------

/**
 * State shared by every copy of this add-on in the process: the core loads
 * the CommonJS build, while an ESM app imports the ESM build for its pino or
 * winston bridge. Both find the running pipeline here.
 */
interface Shared {
  hub: CollectorHub | null;
}

const KEY = Symbol.for("@superbased/sdk-apm/shared");

export function shared(): Shared {
  const g = globalThis as unknown as Record<symbol, Shared | undefined>;
  let s = g[KEY];
  if (!s) {
    s = { hub: null };
    g[KEY] = s;
  }
  return s;
}
