// The logs queue: an OpenTelemetry LoggerProvider with a batch processor
// (2048 records, batches of 512, every 5 s) and the gateway exporter. The core
// shapes every record before it gets here; this only queues and sends.

import { defaultResource, resourceFromAttributes } from "@opentelemetry/resources";
import { BatchLogRecordProcessor, LoggerProvider } from "@opentelemetry/sdk-logs";

import { exportBudgetMs, GatewayLogExporter } from "./otlp.js";
import type { ApmSeam, LogSink, ShapedRecord } from "./seam.js";

export interface LogsPart {
  sink: LogSink;
  flush(timeoutMs: number): Promise<boolean>;
  /** Stop; with `drop`, what is still queued is not sent (the signal was refused). */
  shutdown(timeoutMs: number, drop?: boolean): Promise<boolean>;
}

/** Resolve within `ms` (true) or give up (false); never rejects. */
export function bounded(p: Promise<unknown>, ms: number): Promise<boolean> {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(false), ms);
    t.unref?.();
    p.then(
      () => {
        clearTimeout(t);
        resolve(true);
      },
      () => {
        clearTimeout(t);
        resolve(false);
      },
    );
  });
}

export function startLogs(seam: ApmSeam): LogsPart {
  const target = seam.logs!;
  const max = target.maxQueueSize;
  // Records handed over and not yet through an export: the queue's fill. At
  // the bound the record is refused (counted queue_full by the core) rather
  // than left for the batch processor to drop without a word.
  let pending = 0;
  let stopped = false;
  const exporter = new GatewayLogExporter(
    target,
    (o) => seam.reportExport("logs", o),
    (n) => {
      pending = Math.max(0, pending - n);
    },
  );
  const processor = new BatchLogRecordProcessor({
    exporter,
    maxQueueSize: max,
    maxExportBatchSize: target.maxExportBatchSize,
    scheduledDelayMillis: target.scheduledDelayMs,
    exportTimeoutMillis: exportBudgetMs(target),
  });
  const provider = new LoggerProvider({
    resource: defaultResource().merge(resourceFromAttributes(seam.resource)),
    processors: [processor],
  });

  const sink: LogSink = {
    emit(r: ShapedRecord): boolean {
      if (stopped || pending >= max) return false;
      pending += 1;
      provider.getLogger(r.scope).emit({
        timestamp: r.time,
        observedTimestamp: r.observedTime,
        severityNumber: r.severity,
        severityText: r.severityText,
        ...(r.body !== undefined ? { body: r.body } : {}),
        attributes: r.attributes,
        context: r.context,
      });
      return true;
    },
    pending: () => pending,
  };
  return {
    sink,
    flush: (ms) => bounded(provider.forceFlush(), ms),
    async shutdown(ms, drop = false) {
      if (stopped) return true;
      stopped = true;
      if (drop) exporter.drop();
      const ok = await bounded(provider.shutdown(), ms);
      pending = 0;
      return ok;
    },
  };
}
