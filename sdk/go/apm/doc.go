// Package apm is the superbased Go SDK's add-on for logs and runtime
// metrics (docs/sdk/logs-and-metrics.md).
//
// Import it once, beside the core:
//
//	import "github.com/superbasedapp/observer/sdk/go/apm"
//
//	settings, err := superbased.Init(ctx, superbased.Options{Logs: "errors", Metrics: "runtime"})
//	slog.SetDefault(slog.New(apm.Handler(slog.NewTextHandler(os.Stderr, nil))))
//
// Its init registers it with the core, so superbased.Init can start the
// collectors the options ask for. Without it the core sends traces only and
// reports the collectors as addon_missing.
//
// Logs: Handler wraps a slog.Handler. Records still go to the wrapped
// handler; the ones the log mode selects also go to the organization's
// gateway, as OTLP log records. An error attribute gives the record its
// exception type and message; the code location of the log call groups it.
// RecordPanic sends a panic the app recovered, with its stack; RecordPanics
// wraps an HTTP handler so a panic in it marks the request's span as an
// error and is sent before net/http recovers it.
//
// Runtime metrics: the curated Go runtime series (CPU time, resident
// memory, heap in use and its limit, goroutines, GC count and pause), sent
// every MetricsInterval with cumulative temporality.
//
// Both go only to the gateway (destination online or both), never to the
// machine. While logs are on, the add-on routes OpenTelemetry Go's global
// logger and error handler to the SDK's own log lines, so an export failure
// can never log, export and loop.
package apm
