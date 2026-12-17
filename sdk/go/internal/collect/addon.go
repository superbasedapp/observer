package collect

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

// The add-on's module, and the command that installs it (contract addon).
const (
	AddonModule  = "github.com/superbasedapp/observer/sdk/go/apm"
	AddonInstall = "go get github.com/superbasedapp/observer/sdk/go/apm"
)

// Config is what the core hands the add-on when a collector starts.
type Config struct {
	// Logs and Metrics say which collectors start.
	Logs, Metrics bool
	// LogsURL and MetricsURL are the gateway's OTLP addresses; Headers
	// carry the credential and go only there.
	LogsURL, MetricsURL string
	Headers             map[string]string
	// Resource is the trace resource's attributes (the add-on adds
	// service.instance.id and drops the forbidden process attributes).
	Resource    []attribute.KeyValue
	ServiceName string
	// ExportTimeout bounds one export; ShutdownTimeout bounds a flush.
	ExportTimeout   time.Duration
	ShutdownTimeout time.Duration
	MetricsInterval time.Duration
	// Engine decides what the log collector sends; Status takes the
	// states and counters.
	Engine *Engine
	Status *Status
	// Logf writes one of the SDK's own lines ("superbased: " is added).
	Logf func(level slog.Level, format string, args ...any)
	// NotePlanRefusal handles a refusal the plan-refusal parser reads as
	// it is handled for traces (what names the refused call). False when
	// the answer is not one.
	NotePlanRefusal func(what string, status int, body []byte, header http.Header) bool
}

// Running is a started add-on.
type Running interface {
	// Flush exports what is queued.
	Flush(ctx context.Context) error
	// Shutdown sends the last drop summary, flushes and stops.
	Shutdown(ctx context.Context) error
}

// Addon is the apm add-on's entry point.
type Addon interface {
	Start(ctx context.Context, cfg Config) (Running, error)
}

type addonBox struct{ a Addon }

var registered atomic.Pointer[addonBox]

// Register is called by the add-on's init: the core starts collectors only
// through a registered add-on.
func Register(a Addon) {
	if a == nil {
		registered.Store(nil)
		return
	}
	registered.Store(&addonBox{a})
}

// Registered is the registered add-on, nil when the app does not import it.
func Registered() Addon {
	if b := registered.Load(); b != nil {
		return b.a
	}
	return nil
}
