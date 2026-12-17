package collect

import (
	"fmt"
	"log/slog"
	"sync"
)

// The collectors' states (contract diagnostics states).
const (
	StateOff           = "off"
	StateOn            = "on"
	StateAddonMissing  = "addon_missing"
	StateUnavailable   = "unavailable"
	StateNotOnline     = "not_online"
	StateSignalRefused = "signal_refused"
	StatePaused        = "paused"
	StateServerlessOff = "serverless_off"
)

// The drop reasons (contract diagnostics logs_dropped_keys).
const (
	DropRateCap   = "rate_cap"
	DropDuplicate = "duplicate"
	DropQueueFull = "queue_full"
	DropPaused    = "paused"
	DropSelf      = "self"
)

// DropReasons are the drop reasons, in the contract's order.
var DropReasons = []string{DropRateCap, DropDuplicate, DropQueueFull, DropPaused, DropSelf}

// The signals a collector sends.
const (
	SignalLogs    = "logs"
	SignalMetrics = "metrics"
)

// RefusedWarning is the one warning for a key or organization that refuses
// signal (whoami, or a 403 on an export).
func RefusedWarning(signal string) string {
	where := "Organization > Configure > Telemetry Ingest > Signal acceptance"
	return fmt.Sprintf("%s: this key or organization does not accept %s, so none are sent. Use a key with the %s signal (Settings > Apps & SDKs), or turn %s on in %s",
		signal, signal, signal, signal, where)
}

// Status is the collectors' states and counters for one Init. The core reads
// it for Diagnostics; the add-on and the core's whoami check write it.
type Status struct {
	mu                   sync.Mutex
	logs, metrics        string
	logsExported         int64
	logsFailedExports    int64
	metricsExports       int64
	metricsFailedExports int64
	maskErrors           int64
	dropped              map[string]int64
	warnings, notes      []string
	logf                 func(level slog.Level, format string, args ...any)
}

// NewStatus is a status with both collectors in the given states. logf
// writes the SDK's own log lines (nil: none).
func NewStatus(logs, metrics string, logf func(slog.Level, string, ...any)) *Status {
	return &Status{logs: logs, metrics: metrics, dropped: map[string]int64{}, logf: logf}
}

// State is a signal's collector state.
func (s *Status) State(signal string) string {
	if s == nil {
		return StateOff
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if signal == SignalMetrics {
		return s.metrics
	}
	return s.logs
}

// SetState sets a signal's collector state.
func (s *Status) SetState(signal, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if signal == SignalMetrics {
		s.metrics = state
	} else {
		s.logs = state
	}
}

// Refuse puts a signal in signal_refused for the life of this Init and writes
// one warning, the first time only. True when it changed the state.
func (s *Status) Refuse(signal, warning string) bool {
	s.mu.Lock()
	cur := &s.logs
	if signal == SignalMetrics {
		cur = &s.metrics
	}
	if *cur == StateSignalRefused || *cur == StateOff {
		s.mu.Unlock()
		return false
	}
	*cur = StateSignalRefused
	s.mu.Unlock()
	s.Warn(warning)
	return true
}

// Warn records and writes one warning.
func (s *Status) Warn(msg string) {
	s.mu.Lock()
	s.warnings = append(s.warnings, msg)
	logf := s.logf
	s.mu.Unlock()
	if logf != nil {
		logf(slog.LevelWarn, "%s", msg)
	}
}

// Note records and writes one note.
func (s *Status) Note(msg string) {
	s.mu.Lock()
	s.notes = append(s.notes, msg)
	logf := s.logf
	s.mu.Unlock()
	if logf != nil {
		logf(slog.LevelInfo, "%s", msg)
	}
}

// Drop counts n records dropped for reason.
func (s *Status) Drop(reason string, n int64) {
	s.mu.Lock()
	s.dropped[reason] += n
	s.mu.Unlock()
}

// LogsExported counts n log records the gateway took.
func (s *Status) LogsExported(n int64) {
	s.mu.Lock()
	s.logsExported += n
	s.mu.Unlock()
}

// LogsFailedExport counts one failed log export.
func (s *Status) LogsFailedExport() {
	s.mu.Lock()
	s.logsFailedExports++
	s.mu.Unlock()
}

// MetricsExport counts one metrics export, failed or not.
func (s *Status) MetricsExport(ok bool) {
	s.mu.Lock()
	if ok {
		s.metricsExports++
	} else {
		s.metricsFailedExports++
	}
	s.mu.Unlock()
}

// MaskError counts one log value a mask hook failed on.
func (s *Status) MaskError() {
	s.mu.Lock()
	s.maskErrors++
	s.mu.Unlock()
}

// Snapshot is a copy of a Status.
type Snapshot struct {
	Logs, Metrics        string
	LogsExported         int64
	LogsDropped          map[string]int64
	LogsFailedExports    int64
	MetricsExports       int64
	MetricsFailedExports int64
	MaskErrors           int64
	Warnings, Notes      []string
}

// Snapshot copies the states and counters. A nil Status reads as both
// collectors off.
func (s *Status) Snapshot() Snapshot {
	out := Snapshot{Logs: StateOff, Metrics: StateOff, LogsDropped: map[string]int64{}, Warnings: []string{}, Notes: []string{}}
	for _, r := range DropReasons {
		out.LogsDropped[r] = 0
	}
	if s == nil {
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out.Logs, out.Metrics = s.logs, s.metrics
	for k, v := range s.dropped {
		out.LogsDropped[k] = v
	}
	out.LogsExported, out.LogsFailedExports = s.logsExported, s.logsFailedExports
	out.MetricsExports, out.MetricsFailedExports = s.metricsExports, s.metricsFailedExports
	out.MaskErrors = s.maskErrors
	out.Warnings = append(out.Warnings, s.warnings...)
	out.Notes = append(out.Notes, s.notes...)
	return out
}
