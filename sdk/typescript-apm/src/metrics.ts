// Runtime metrics (metrics: "runtime"): the curated series the server charts
// (contract runtime_metrics, TypeScript rows), and nothing else.
//
// - @opentelemetry/instrumentation-runtime-node 0.36.1 measures the heap in
//   use per space, GC pauses and the event loop. It produces more than that;
//   a view drops every other metric.
// - This module's own small reader measures CPU time (process.cpuUsage), the
//   resident set (process.memoryUsage.rss) and the heap limit
//   (v8.getHeapStatistics().heap_size_limit).
//
// Every sum and histogram is cumulative (the exporter says so, whatever
// OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE says). The meter provider
// is private: the app's global one is never replaced.

import { getHeapStatistics } from "node:v8";

import { RuntimeNodeInstrumentation } from "@opentelemetry/instrumentation-runtime-node";
import { defaultResource, resourceFromAttributes } from "@opentelemetry/resources";
import { AggregationType, MeterProvider, PeriodicExportingMetricReader, type ViewOptions } from "@opentelemetry/sdk-metrics";

import { bounded } from "./logs.js";
import { exportBudgetMs, GatewayMetricExporter } from "./otlp.js";
import type { ApmSeam } from "./seam.js";

/** The metrics exported, and nothing else (contract runtime_metrics emits, TypeScript). */
export const RUNTIME_METRICS = [
  "process.cpu.time",
  "process.memory.usage",
  "v8js.memory.heap.used",
  "v8js.memory.heap.limit",
  "v8js.gc.duration",
  "nodejs.eventloop.delay.p99",
  "nodejs.eventloop.utilization",
] as const;

const SCOPE = "@superbased/sdk-apm";

/**
 * A view that keeps each curated metric, then one that drops everything else.
 * The order matters: sdk-metrics 2.x keeps the first stream registered for
 * an instrument, so the wildcard drop must come last.
 */
export function runtimeViews(): ViewOptions[] {
  return [...RUNTIME_METRICS.map((name) => ({ instrumentName: name })), { instrumentName: "*", aggregation: { type: AggregationType.DROP } }];
}

export interface MetricsPart {
  flush(timeoutMs: number): Promise<boolean>;
  /** Stop; with `drop`, the final collection is not sent (the signal was refused). */
  shutdown(timeoutMs: number, drop?: boolean): Promise<boolean>;
}

export function startMetrics(seam: ApmSeam): MetricsPart {
  const target = seam.metrics!;
  const exporter = new GatewayMetricExporter(target, (o) => seam.reportExport("metrics", o));
  const reader = new PeriodicExportingMetricReader({
    exporter,
    exportIntervalMillis: target.intervalMs,
    exportTimeoutMillis: Math.min(exportBudgetMs(target), target.intervalMs),
  });
  const provider = new MeterProvider({
    resource: defaultResource().merge(resourceFromAttributes(seam.resource)),
    readers: [reader],
    views: runtimeViews(),
  });

  // The add-on's own reader.
  const meter = provider.getMeter(SCOPE);
  const cpu = meter.createObservableCounter("process.cpu.time", { unit: "s", description: "CPU time the process used." });
  const rss = meter.createObservableUpDownCounter("process.memory.usage", { unit: "By", description: "The process's resident set size." });
  const limit = meter.createObservableUpDownCounter("v8js.memory.heap.limit", { unit: "By", description: "The V8 heap's size limit." });
  meter.addBatchObservableCallback(
    (r) => {
      try {
        const u = process.cpuUsage();
        r.observe(cpu, u.user / 1e6, { "cpu.mode": "user" });
        r.observe(cpu, u.system / 1e6, { "cpu.mode": "system" });
      } catch {
        // not measurable here: left out, never faked
      }
      try {
        r.observe(rss, process.memoryUsage.rss());
      } catch {
        // ignore
      }
      try {
        r.observe(limit, getHeapStatistics().heap_size_limit);
      } catch {
        // ignore
      }
    },
    [cpu, rss, limit],
  );

  // The upstream collectors (heap per space, GC, event loop). Never its
  // uncaught-exception capture: the add-on's own hook does that.
  const runtime = new RuntimeNodeInstrumentation({ captureUncaughtException: false });
  runtime.setMeterProvider(provider);

  let stopped = false;
  return {
    flush: (ms) => bounded(provider.forceFlush(), ms),
    async shutdown(ms, drop = false) {
      if (stopped) return true;
      stopped = true;
      if (drop) exporter.drop();
      try {
        runtime.disable();
      } catch {
        // ignore
      }
      return bounded(provider.shutdown(), ms);
    },
  };
}
