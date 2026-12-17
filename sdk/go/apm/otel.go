package apm

import (
	"fmt"
	"log"
	"log/slog"
	"strings"
	"sync"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
)

// otelRoute is where OpenTelemetry Go's global logger and error handler
// write while logs are on: the SDK's own log lines ("superbased: otel: "),
// which the self-loop guard drops (contract self_loop_guard, Go rule).
// After logs stop they write to the standard log package, as
// OpenTelemetry's defaults do.
var otelRoute struct {
	once sync.Once
	mu   sync.RWMutex
	logf func(slog.Level, string, ...any)
}

// routeOTel points OpenTelemetry's global logger and error handler at the
// running pipeline's logger.
func routeOTel(p *logsPipe) {
	otelRoute.mu.Lock()
	otelRoute.logf = p.cfg.Logf
	otelRoute.mu.Unlock()
	otelRoute.once.Do(func() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { otelLine(slog.LevelWarn, "%v", err) }))
		otel.SetLogger(logr.New(otelSink{}))
	})
}

// otelLine writes one OpenTelemetry line.
func otelLine(level slog.Level, format string, args ...any) {
	otelRoute.mu.RLock()
	logf := otelRoute.logf
	otelRoute.mu.RUnlock()
	if logf != nil && current.Load() != nil {
		logf(level, "otel: "+format, args...)
		return
	}
	log.Printf("otel: "+format, args...)
}

// otelSink is the logr sink for OpenTelemetry Go's global logger: its
// warnings (V(1)) and errors.
type otelSink struct{ name string }

func (otelSink) Init(logr.RuntimeInfo) {}

func (otelSink) Enabled(level int) bool { return level <= 1 }

func (s otelSink) Info(_ int, msg string, kv ...any) {
	otelLine(slog.LevelWarn, "%s", s.line(msg, nil, kv))
}

func (s otelSink) Error(err error, msg string, kv ...any) {
	otelLine(slog.LevelError, "%s", s.line(msg, err, kv))
}

func (s otelSink) WithValues(...any) logr.LogSink { return s }

func (s otelSink) WithName(name string) logr.LogSink {
	if s.name != "" {
		name = s.name + "/" + name
	}
	return otelSink{name: name}
}

func (s otelSink) line(msg string, err error, kv []any) string {
	var b strings.Builder
	if s.name != "" {
		b.WriteString(s.name + ": ")
	}
	b.WriteString(msg)
	if err != nil {
		fmt.Fprintf(&b, ": %v", err)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&b, " %v=%v", kv[i], kv[i+1])
	}
	return b.String()
}
