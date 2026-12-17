# Changelog

## Unreleased (ships with the next SDK release, at its version)

- The first version. `init({ logs, metrics })` in `@superbased/sdk` loads it
  when a collector is asked for.
- Logs: the OTLP log exporter to the organization's gateway
  (`<orgUrl>/v1/logs`), with a bounded queue (2,048 records, batches of 512,
  every 5 seconds).
- The `pino` bridge (`pinoStream()`) and the `winston` transport
  (`winstonTransport()`). Neither package is a dependency.
- `console` capture, only with `logConsole: true`.
- Uncaught exceptions and unhandled rejections from Node's
  `uncaughtExceptionMonitor` event. No `uncaughtException` or
  `unhandledRejection` listener is ever added.
- Runtime metrics (`metrics: "runtime"`) to `<orgUrl>/v1/metrics`: seven
  metrics that feed the gateway's runtime chart, always cumulative.
- A 403 stops the signal with one warning. The logs quota answer (429
  `planea_logs_quota_exceeded`) pauses logs until the time it gives. Other
  429s and 502, 503, 504 are retried twice. A redirect is never followed.
