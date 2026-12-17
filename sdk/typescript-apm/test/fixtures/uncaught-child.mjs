// A child process for the uncaught section of sdk/contract/collector-cases.json
// (run by test/collectors.test.mjs). It starts the SDK with the real add-on,
// optionally adds the app's own 'uncaughtException' listener first, then
// throws (or rejects) once. On exit it prints one JSON line with what it saw.
//
// Settings (env): SBO_T_URL the stub gateway, SBO_T_MODE the logs mode,
// SBO_T_PREV "1" to add the app's own listener, SBO_T_INITS how often to call
// init(), SBO_T_RATE the logRate, SBO_T_PRIOR records logged at time 0 first,
// SBO_T_KIND "throw" or "reject".
import * as sb from "@superbased/sdk";
import { uncaughtHooked } from "@superbased/sdk-apm";

const env = process.env;
const count = (name) => process.listenerCount(name);
const listeners = () => ({
  monitor: count("uncaughtExceptionMonitor"),
  uncaught: count("uncaughtException"),
  rejection: count("unhandledRejection"),
});

let previousCalls = 0;
const survive = env.SBO_T_PREV === "1";
if (survive) {
  process.on("uncaughtException", () => {
    previousCalls++;
    // The app handled it, so the process lives on: send what was queued.
    void sb.flush(3000).then(() => report(0));
  });
}

const before = listeners();
const opts = { destination: "online", orgUrl: env.SBO_T_URL, apiKey: "sbk_test", discover: false, logs: env.SBO_T_MODE || "errors" };
if (env.SBO_T_RATE) opts.logRate = Number(env.SBO_T_RATE);
const inits = Number(env.SBO_T_INITS || "1");
for (let i = 0; i < inits; i++) sb.init(opts);
await sb._collectorInternalsForTests().whoami;
const after = listeners();

// Records at time 0 before the crash (distinct templates: none is a duplicate).
sb._setCollectorClockForTests(() => 0);
const prior = Number(env.SBO_T_PRIOR || "0");
for (let i = 0; i < prior; i++) sb.collectorHub().emit({ scope: "app", severity: 17, message: `prior ${i}`, template: `prior ${i}` });
const queuedBefore = sb._collectorInternalsForTests().queued;

let reported = false;
function report(code) {
  if (reported) return;
  reported = true;
  const d = sb.diagnostics();
  const line = {
    code,
    before,
    after,
    hooked: uncaughtHooked(),
    previousCalls,
    queuedBefore,
    queued: sb._collectorInternalsForTests().queued,
    logsDropped: d.logsDropped,
    logs: d.collectors.logs,
  };
  process.stdout.write(`SBO_RESULT ${JSON.stringify(line)}\n`);
  if (survive) process.exit(0);
}
// With no listener of the app's, Node's default runs: it prints the error and
// exits 1. 'exit' handlers still run (synchronously), so the queue is visible.
process.on("exit", (code) => report(code));

if (env.SBO_T_KIND === "reject") {
  void Promise.reject(new RangeError("lost promise"));
} else {
  setTimeout(() => {
    throw new TypeError("card reader offline");
  }, 0);
}
