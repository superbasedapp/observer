/**
 * @superbased/sdk-apm: the add-on that sends an app's logs, uncaught
 * exceptions and runtime metrics to superbased over OpenTelemetry (OTLP).
 *
 * Install it beside @superbased/sdk and turn the collectors on in init():
 *
 * ```ts
 * import { init } from "@superbased/sdk";
 * init({ logs: "errors", metrics: "runtime" });
 * ```
 *
 * The core loads this package only when a collector is asked for; nothing
 * here runs on import. The core decides what is sent (the modes, the floor,
 * the duplicate check, the rate cap, the caps and the content rules); this
 * package holds what needs OpenTelemetry's log and metric SDKs.
 *
 * Logs and metrics go only to the organization's gateway
 * (`<gateway>/v1/logs`, `<gateway>/v1/metrics`), never to the machine.
 */

import { captureConsole, releaseConsole } from "./console.js";
import { startLogs, type LogsPart } from "./logs.js";
import { startMetrics, type MetricsPart } from "./metrics.js";
import { APM_CONTRACT, shared, type ApmHandle, type ApmSeam } from "./seam.js";
import { hookUncaught, unhookUncaught } from "./uncaught.js";

export { pinoStream, winstonTransport, type PinoDestination, type PinoStreamOptions, type WinstonTransport, type WinstonTransportOptions } from "./bridges.js";
export { RUNTIME_METRICS } from "./metrics.js";
export { CONSOLE_METHODS, consoleCaptured } from "./console.js";
export { uncaughtHooked } from "./uncaught.js";
export type { ApmHandle, ApmSeam, CollectorHub, ExportOutcome, LogInput, LogSink, ShapedRecord, SignalTarget } from "./seam.js";

/** This package's version (lockstep with @superbased/sdk). */
export const VERSION = "0.6.0";

/** Start the parts the seam asks for. The core calls this; an app never does. */
function start(seam: ApmSeam): ApmHandle {
  if (seam.contract !== APM_CONTRACT) throw new Error(`@superbased/sdk-apm speaks seam ${APM_CONTRACT}, the core asked for ${seam.contract}`);
  let logs: LogsPart | null = null;
  let metrics: MetricsPart | null = null;
  // drop: the signal was refused, so nothing still queued is sent.
  const stopLogs = (ms: number, drop = false): Promise<boolean> => {
    if (shared().hub === seam.hub) shared().hub = null;
    releaseConsole();
    unhookUncaught();
    const l = logs;
    logs = null;
    return l ? l.shutdown(ms, drop) : Promise.resolve(true);
  };
  const stopMetrics = (ms: number, drop = false): Promise<boolean> => {
    const m = metrics;
    metrics = null;
    return m ? m.shutdown(ms, drop) : Promise.resolve(true);
  };
  try {
    if (seam.logs) {
      logs = startLogs(seam);
      shared().hub = seam.hub;
      hookUncaught();
      if (seam.logs.console) captureConsole();
      else releaseConsole();
    }
    if (seam.metrics) metrics = startMetrics(seam);
  } catch (err) {
    void stopLogs(1000);
    void stopMetrics(1000);
    throw err;
  }
  return {
    logSink: logs?.sink,
    async stopLogs() {
      await stopLogs(2000, true);
    },
    async stopMetrics() {
      await stopMetrics(2000, true);
    },
    async flush(ms) {
      const parts = [logs?.flush(ms), metrics?.flush(ms)].filter((p): p is Promise<boolean> => !!p);
      return (await Promise.all(parts)).every(Boolean);
    },
    async shutdown(ms) {
      const done = await Promise.all([stopLogs(ms), stopMetrics(ms)]);
      return done.every(Boolean);
    },
  };
}

/** The seam object the core looks for (contract 1). */
export const superbasedApm = { contract: APM_CONTRACT, version: VERSION, start };
