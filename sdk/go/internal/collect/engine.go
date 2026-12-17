package collect

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// The log pipeline's queue and summary constants (contract log_record queue
// and drop_summary).
const (
	MaxQueueSize       = 2048
	MaxExportBatchSize = 512
	ScheduleDelay      = 5 * time.Second
	SummaryInterval    = 60 * time.Second
	SummaryScope       = "superbased"
	UncaughtScope      = "superbased.uncaught"
)

// SummaryBodyFormat is the drop summary's body (contract drop_summary
// body_format): the total, then SummaryReasons' sentences.
const SummaryBodyFormat = "superbased: %d log records dropped in the last 60 s. %s"

// SummaryReason is one drop reason's sentence in the drop summary.
type SummaryReason struct {
	// Key is the drop reason (DropRateCap, ...).
	Key string
	// Text is the sentence: the count with %[1]d and, for the rate cap,
	// the configured rate with %[2]d.
	Text string
}

// SummaryReasons are the drop summary's sentences, in order: one for each
// reason that dropped something, saying what to do (contract drop_summary
// reasons).
var SummaryReasons = []SummaryReason{
	{DropRateCap, "Over the rate cap of %[2]d a minute: %[1]d (raise SUPERBASED_LOG_RATE to keep more)."},
	{DropDuplicate, "Repeats of a line already sent: %[1]d (a line is kept once a minute, or once per trace inside a sampled trace)."},
	{DropQueueFull, "Send queue full: %[1]d (the gateway answered too slowly or not at all)."},
	{DropPaused, "Logs paused by the plan's logs cap: %[1]d (they resume when the cap resets)."},
}

// SummaryBody is the drop summary's body for the counts and the
// configured rate.
func SummaryBody(counts map[string]int64, rate int) string {
	var total int64
	reasons := make([]string, 0, len(SummaryReasons))
	for _, r := range SummaryReasons {
		n := counts[r.Key]
		total += n
		if n > 0 {
			reasons = append(reasons, fmt.Sprintf(r.Text, n, rate))
		}
	}
	return fmt.Sprintf(SummaryBodyFormat, total, strings.Join(reasons, " "))
}

// GoSelfMessagePrefixes are the Go SDK's self-loop rule: the SDK's own lines
// (and the OpenTelemetry lines the apm add-on routes to it) start with this.
var GoSelfMessagePrefixes = []string{"superbased: "}

// Record is one log record as a logger wrote it.
type Record struct {
	Scope        string
	Severity     int
	SeverityText string
	// Template is the message before formatting: the duplicate check's
	// key. For a panic it is the exception type.
	Template string
	Body     string
	HasBody  bool
	Time     time.Time
	Span     Span
	// TraceID is the active span's trace id (hex) when it is sampled, else
	// empty: inside a sampled trace the duplicate check keys on it, so the
	// same line is kept once per trace (ruling L-495, 7).
	TraceID string
	// Exception is the error the record carries, nil when none.
	Exception *Exception
	// Code is where the record was written, nil when unknown.
	Code   *Code
	Extras []Extra
	// Uncaught marks a panic record: sent at any level, it takes no
	// rate-cap token (it still passes the duplicate check).
	Uncaught bool
}

// dedupTrace is the trace id the duplicate key carries: the record's, inside
// a sampled span only.
func (r Record) dedupTrace() string {
	if r.Span != SpanSampled {
		return ""
	}
	return r.TraceID
}

// Out is a record shaped for export.
type Out struct {
	Scope        string
	Severity     int
	SeverityText string
	Time         time.Time
	Body         *string // nil: no body
	Attrs        []Attr
}

// EngineConfig are an Engine's settings.
type EngineConfig struct {
	Mode           string
	Floor          int
	Rate           int
	BodyMaxChars   int
	Attributes     bool
	CaptureContent bool
	Mask           MaskFunc
	// SelfMessagePrefixes drop a record whose message starts with one.
	SelfMessagePrefixes []string
	// InnermostLast: the runtime prints the innermost frame last.
	InnermostLast bool
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// Engine decides, record by record, what the log collector sends: the
// self-loop guard, a pause, the mode and floor, the duplicate check, the
// rate cap and the content rules, in that order. It counts every drop and
// makes the drop summary. Safe for concurrent use.
type Engine struct {
	cfg    EngineConfig
	status *Status
	shaper shaper
	start  time.Time

	mu      sync.Mutex
	vol     *Volume
	pending map[string]int64 // drops since the last summary
	until   time.Time        // paused until; zero when not paused
}

// NewEngine is an engine reporting to status. Its clock starts now.
func NewEngine(cfg EngineConfig, status *Status) *Engine {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rate <= 0 {
		cfg.Rate = DefaultLogRate
	}
	if cfg.BodyMaxChars <= 0 {
		cfg.BodyMaxChars = DefaultBodyMaxChars
	}
	e := &Engine{cfg: cfg, status: status, start: cfg.Now(), vol: NewVolume(cfg.Rate), pending: map[string]int64{}}
	e.shaper = shaper{
		captureContent: cfg.CaptureContent, bodyMax: cfg.BodyMaxChars, attributes: cfg.Attributes,
		innermostLast: cfg.InnermostLast, mask: cfg.Mask, maskError: status.MaskError,
	}
	return e
}

// Status is the engine's status.
func (e *Engine) Status() *Status { return e.status }

// Mode and Floor are the engine's mode and floor.
func (e *Engine) Mode() string { return e.cfg.Mode }

// Floor is the lowest severity the mode sends.
func (e *Engine) Floor() int { return e.cfg.Floor }

func (e *Engine) ms(now time.Time) int64 { return now.Sub(e.start).Milliseconds() }

// active reports whether the collector sends at all (on or paused).
func (e *Engine) active() bool {
	st := e.status.State(SignalLogs)
	return st == StateOn || st == StatePaused
}

// Wants reports whether a record of severity written with span would be
// selected: the cheap check a logger's Enabled can make.
func (e *Engine) Wants(severity int, span Span) bool {
	return e.active() && Select(e.cfg.Mode, e.cfg.Floor, severity, span)
}

func (e *Engine) self(r Record) bool {
	for _, p := range e.cfg.SelfMessagePrefixes {
		if strings.HasPrefix(r.Body, p) || strings.HasPrefix(r.Template, p) {
			return true
		}
	}
	return false
}

// drop counts one drop; it joins the next summary unless it is self.
func (e *Engine) dropLocked(reason string) {
	if reason != DropSelf {
		e.pending[reason]++
	}
	e.status.Drop(reason, 1)
}

// pausedLocked reports whether logs are paused at now, resuming them once
// the pause is over.
func (e *Engine) pausedLocked(now time.Time) bool {
	if e.until.IsZero() {
		return false
	}
	if !now.Before(e.until) {
		e.until = time.Time{}
		if e.status.State(SignalLogs) == StatePaused {
			e.status.SetState(SignalLogs, StateOn)
		}
		return false
	}
	return true
}

// Offer runs one record through the pipeline: the shaped record and true
// when it is to be sent.
func (e *Engine) Offer(r Record) (Out, bool) {
	if !e.active() {
		return Out{}, false
	}
	if e.self(r) {
		e.mu.Lock()
		e.dropLocked(DropSelf)
		e.mu.Unlock()
		return Out{}, false
	}
	if !r.Uncaught && !Select(e.cfg.Mode, e.cfg.Floor, r.Severity, r.Span) {
		return Out{}, false
	}
	now := e.cfg.Now()
	t := e.ms(now)
	e.mu.Lock()
	switch {
	case e.pausedLocked(now):
		e.dropLocked(DropPaused)
	case e.vol.Duplicate(t, DedupKey(r.Scope, r.Severity, r.Template, r.dedupTrace())):
		e.dropLocked(DropDuplicate)
	case !r.Uncaught && !e.vol.Take(t, r.Severity):
		e.dropLocked(DropRateCap)
	default:
		e.mu.Unlock()
		body, attrs := e.shaper.shape(r)
		ts := r.Time
		if ts.IsZero() {
			ts = now
		}
		return Out{Scope: r.Scope, Severity: r.Severity, SeverityText: r.SeverityText, Time: ts, Body: body, Attrs: attrs}, true
	}
	e.mu.Unlock()
	return Out{}, false
}

// Now is the engine's clock.
func (e *Engine) Now() time.Time { return e.cfg.Now() }

// DropQueued counts n queued records dropped for reason before export (a
// batch that met a pause).
func (e *Engine) DropQueued(reason string, n int) {
	if n <= 0 {
		return
	}
	e.mu.Lock()
	if reason != DropSelf {
		e.pending[reason] += int64(n)
	}
	e.mu.Unlock()
	e.status.Drop(reason, int64(n))
}

// QueueFull counts one record the add-on's full queue dropped.
func (e *Engine) QueueFull() {
	e.mu.Lock()
	e.dropLocked(DropQueueFull)
	e.mu.Unlock()
}

// Summary is the drop summary record when anything was dropped since the
// last one (and resets the counts). While logs are paused the counts wait.
func (e *Engine) Summary() (Out, bool) {
	now := e.cfg.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.active() || e.pausedLocked(now) {
		return Out{}, false
	}
	p := e.pending
	total := p[DropRateCap] + p[DropDuplicate] + p[DropQueueFull] + p[DropPaused]
	if total == 0 {
		return Out{}, false
	}
	body := SummaryBody(p, e.cfg.Rate)
	attrs := make([]Attr, 0, 4)
	for i, k := range []string{DropRateCap, DropDuplicate, DropQueueFull, DropPaused} {
		attrs = append(attrs, Attr{Key: SDKOwnedAttributes[i], Int: p[k], IsInt: true})
	}
	e.pending = map[string]int64{}
	return Out{Scope: SummaryScope, Severity: SeverityWarn, SeverityText: "WARN", Time: now, Body: &body, Attrs: attrs}, true
}

// SummaryCounts are the drops waiting for the next summary.
func (e *Engine) SummaryCounts() map[string]int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]int64{}
	for k, v := range e.pending {
		out[k] = v
	}
	return out
}

// Pause pauses logs for d from now (the logs share refusal): state paused,
// one warning per pause. True when logs were not paused already.
func (e *Engine) Pause(d time.Duration) bool {
	now := e.cfg.Now()
	until := now.Add(d)
	e.mu.Lock()
	already := e.pausedLocked(now)
	if !already || until.After(e.until) {
		e.until = until
	}
	e.mu.Unlock()
	if already {
		return false
	}
	if st := e.status.State(SignalLogs); st != StateOn {
		return false
	}
	e.status.SetState(SignalLogs, StatePaused)
	e.status.Warn(fmt.Sprintf("logs paused until %s: this organization's logs used their share of its AI Apps allowance this month; traces and metrics keep flowing", until.UTC().Format(time.RFC3339)))
	return true
}

// Paused reports whether logs are paused now (resuming them when the pause
// is over).
func (e *Engine) Paused() bool {
	now := e.cfg.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pausedLocked(now)
}

// PausedUntil is the end of the current pause (zero when not paused).
func (e *Engine) PausedUntil() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.until
}
