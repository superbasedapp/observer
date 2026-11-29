package superbased

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sync"
	"time"
)

// Runs: an agent run's requests name their run with two headers, and an app
// can cap a run in process (UsageLimiter) and declare the same caps to the
// AI gateway (StartRun), which only ever lowers the org's or service's
// default run caps with them.

// The headers a model request names its run with.
const (
	HeaderRunID       = "X-SBO-Run-Id"
	HeaderParentRunID = "X-SBO-Parent-Run-Id"
)

// Why a run argument was refused (RunProblemError.Problem).
const (
	RunProblemBadRunID   = "bad_run_id"
	RunProblemBadLimit   = "bad_limit"
	RunProblemBadService = "bad_service"
	RunProblemBadRule    = "bad_rule"
)

// The limit names a UsageLimitError carries.
const (
	LimitIterations = "iterations"
	LimitToolCalls  = "tool_calls"
	LimitTokens     = "tokens"
	LimitUSD        = "usd"
	LimitWallClock  = "wall_clock"
)

// ErrUsageLimitExceeded matches every *UsageLimitError (errors.Is).
var ErrUsageLimitExceeded = errors.New("superbased: a run's usage limit was reached")

// RunProblemError is a run id, limit, service or tool rule the SDK refused
// before anything was sent. Problem is one of the RunProblem* values. It
// matches ErrInvalidArgument (errors.Is).
type RunProblemError struct {
	Problem string
	Message string
}

// Error is the problem and why.
func (e *RunProblemError) Error() string {
	return fmt.Sprintf("superbased: %s: %s", e.Problem, e.Message)
}

// Is matches ErrInvalidArgument.
func (e *RunProblemError) Is(target error) bool { return target == ErrInvalidArgument }

func runProblem(problem, format string, a ...any) error {
	return &RunProblemError{Problem: problem, Message: fmt.Sprintf(format, a...)}
}

var runIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// String is a pointer to v, for the optional string arguments (RunHeaders).
func String(v string) *string { return &v }

// checkRunIDs validates a run id and its parent (nil: not named).
func checkRunIDs(runID, parentRunID *string) error {
	if runID == nil {
		if parentRunID != nil {
			return runProblem(RunProblemBadRunID, "a parent run id needs a run id")
		}
		return nil
	}
	if !runIDPattern.MatchString(*runID) {
		return runProblem(RunProblemBadRunID, "run id %q must match %s", *runID, runIDPattern)
	}
	if parentRunID != nil {
		if !runIDPattern.MatchString(*parentRunID) {
			return runProblem(RunProblemBadRunID, "parent run id %q must match %s", *parentRunID, runIDPattern)
		}
		if *parentRunID == *runID {
			return runProblem(RunProblemBadRunID, "run %q cannot be its own parent", *runID)
		}
	}
	return nil
}

// RunHeaders is the headers a model request names its run with: X-SBO-Run-Id,
// and X-SBO-Parent-Run-Id when a parent is named; empty when neither is. nil
// is not named. Each id matches ^[A-Za-z0-9._:-]{1,128}$, a parent needs a
// run and a run is never its own parent; anything else is a
// *RunProblemError (bad_run_id). A header names a run, never a cap.
func RunHeaders(runID, parentRunID *string) (map[string]string, error) {
	if err := checkRunIDs(runID, parentRunID); err != nil {
		return nil, err
	}
	h := map[string]string{}
	if runID != nil {
		h[HeaderRunID] = *runID
	}
	if parentRunID != nil {
		h[HeaderParentRunID] = *parentRunID
	}
	return h, nil
}

// optional is "" -> nil, the convention of the struct fields below.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// UsageLimits caps one run, counted in process by a UsageLimiter. A nil
// field is unlimited; a set one must be positive.
type UsageLimits struct {
	// Iterations caps the model requests (sent to the gateway as the run's
	// requests cap).
	Iterations *int64 `json:"iterations,omitempty"`
	// ToolCalls caps tool calls; it is counted in process only, never sent.
	ToolCalls *int64 `json:"tool_calls,omitempty"`
	// USD caps the recorded spend.
	USD *float64 `json:"usd,omitempty"`
	// Tokens caps recorded tokens plus the next request's estimate.
	Tokens *int64 `json:"tokens,omitempty"`
	// WallClockSeconds caps the run's elapsed time (sent rounded up to whole
	// seconds).
	WallClockSeconds *float64 `json:"wall_clock_seconds,omitempty"`
}

// Int64 is a pointer to v, for UsageLimits' whole-number fields.
func Int64(v int64) *int64 { return &v }

// Validate is nil, or a *RunProblemError (bad_limit) naming the first set
// limit that is not positive (or not finite).
func (l UsageLimits) Validate() error {
	ints := []struct {
		name string
		v    *int64
	}{{"iterations", l.Iterations}, {"tool_calls", l.ToolCalls}, {"tokens", l.Tokens}}
	for _, f := range ints {
		if f.v != nil && *f.v <= 0 {
			return runProblem(RunProblemBadLimit, "%s must be a positive whole number, got %d", f.name, *f.v)
		}
	}
	floats := []struct {
		name string
		v    *float64
	}{{"usd", l.USD}, {"wall_clock_seconds", l.WallClockSeconds}}
	for _, f := range floats {
		if f.v != nil && (!(*f.v > 0) || math.IsInf(*f.v, 0)) {
			return runProblem(RunProblemBadLimit, "%s must be a positive number, got %v", f.name, *f.v)
		}
	}
	return nil
}

// ParseUsageLimits reads UsageLimits from a JSON object (a config file, a
// request): null or absent is unlimited; iterations, tool_calls and tokens
// must be whole; every set limit must be positive. A bad value is a
// *RunProblemError (bad_limit). Unknown keys are ignored.
func ParseUsageLimits(raw []byte) (UsageLimits, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return UsageLimits{}, runProblem(RunProblemBadLimit, "the limits are not a JSON object: %v", err)
	}
	var l UsageLimits
	whole := func(name string, dst **int64) error {
		v, ok := m[name]
		if !ok || v == nil {
			return nil
		}
		f, isNum := v.(float64)
		if !isNum || f != math.Trunc(f) || f <= 0 || f > math.MaxInt64/2 {
			return runProblem(RunProblemBadLimit, "%s must be a positive whole number, got %v", name, v)
		}
		*dst = Int64(int64(f))
		return nil
	}
	num := func(name string, dst **float64) error {
		v, ok := m[name]
		if !ok || v == nil {
			return nil
		}
		f, isNum := v.(float64)
		if !isNum || !(f > 0) {
			return runProblem(RunProblemBadLimit, "%s must be a positive number, got %v", name, v)
		}
		*dst = Float(f)
		return nil
	}
	for _, step := range []func() error{
		func() error { return whole("iterations", &l.Iterations) },
		func() error { return whole("tool_calls", &l.ToolCalls) },
		func() error { return num("usd", &l.USD) },
		func() error { return whole("tokens", &l.Tokens) },
		func() error { return num("wall_clock_seconds", &l.WallClockSeconds) },
	} {
		if err := step(); err != nil {
			return UsageLimits{}, err
		}
	}
	return l, l.Validate()
}

// UsageLimitError is a UsageLimiter refusing a model request or a tool call.
// Limit is one of the Limit* names. It matches ErrUsageLimitExceeded.
type UsageLimitError struct {
	Limit string
}

// Error names the limit.
func (e *UsageLimitError) Error() string {
	return fmt.Sprintf("superbased: the run's %s limit was reached", e.Limit)
}

// Is matches ErrUsageLimitExceeded.
func (e *UsageLimitError) Is(target error) bool { return target == ErrUsageLimitExceeded }

// LimiterOptions are a UsageLimiter's optional settings.
type LimiterOptions struct {
	// RunID and ParentRunID ("" none) name the run the limiter counts; its
	// Headers and StartBody carry them.
	RunID       string
	ParentRunID string
	// Clock is the time source (default time.Now). The wall clock starts
	// when the limiter is created.
	Clock func() time.Time
}

// UsageLimiter counts one run's usage in process against its UsageLimits.
// Call CheckRequest before each model request, Record after each response
// and CheckToolCall before each tool call. It is safe for concurrent use.
type UsageLimiter struct {
	limits      UsageLimits
	runID       string
	parentRunID string
	clock       func() time.Time
	start       time.Time

	mu        sync.Mutex
	requests  int64
	toolCalls int64
	tokens    int64
	usd       float64
}

// NewUsageLimiter is a limiter for limits (validated: a *RunProblemError
// bad_limit, or bad_run_id for a bad run id in opts). The clock starts now.
func NewUsageLimiter(limits UsageLimits, opts LimiterOptions) (*UsageLimiter, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := checkRunIDs(optional(opts.RunID), optional(opts.ParentRunID)); err != nil {
		return nil, err
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	return &UsageLimiter{limits: limits, runID: opts.RunID, parentRunID: opts.ParentRunID, clock: clock, start: clock()}, nil
}

// Limits is the limiter's UsageLimits.
func (u *UsageLimiter) Limits() UsageLimits { return u.limits }

func (u *UsageLimiter) wallClockPassed() bool {
	w := u.limits.WallClockSeconds
	return w != nil && u.clock().Sub(u.start).Seconds() >= *w
}

// CheckRequest is nil when a model request estimated at estimatedTokens
// (CountTokens) may be sent, and counts it; else a *UsageLimitError naming
// the first limit reached, checked wall_clock, iterations, tokens (recorded
// plus the estimate), usd (recorded spend at the cap), and the request is
// not counted.
func (u *UsageLimiter) CheckRequest(estimatedTokens int64) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	l := u.limits
	switch {
	case u.wallClockPassed():
		return &UsageLimitError{Limit: LimitWallClock}
	case l.Iterations != nil && u.requests+1 > *l.Iterations:
		return &UsageLimitError{Limit: LimitIterations}
	case l.Tokens != nil && u.tokens+estimatedTokens > *l.Tokens:
		return &UsageLimitError{Limit: LimitTokens}
	case l.USD != nil && u.usd >= *l.USD:
		return &UsageLimitError{Limit: LimitUSD}
	}
	u.requests++
	return nil
}

// Record adds a response's usage (tokens and dollars).
func (u *UsageLimiter) Record(tokens int64, usd float64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.tokens += tokens
	u.usd += usd
}

// CheckToolCall is nil when a tool call may run, and counts it; else a
// *UsageLimitError (wall_clock, then tool_calls).
func (u *UsageLimiter) CheckToolCall() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.wallClockPassed():
		return &UsageLimitError{Limit: LimitWallClock}
	case u.limits.ToolCalls != nil && u.toolCalls+1 > *u.limits.ToolCalls:
		return &UsageLimitError{Limit: LimitToolCalls}
	}
	u.toolCalls++
	return nil
}

// Usage is what the limiter has counted: requests, tool calls, tokens and
// dollars.
func (u *UsageLimiter) Usage() (requests, toolCalls, tokens int64, usd float64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.requests, u.toolCalls, u.tokens, u.usd
}

// Headers is the run headers for the limiter's run (empty when it names
// none).
func (u *UsageLimiter) Headers() map[string]string {
	h, _ := RunHeaders(optional(u.runID), optional(u.parentRunID)) // validated at construction
	return h
}

// StartBody is the StartRun body for the limiter's run under service.
func (u *UsageLimiter) StartBody(service string) (RunStart, error) {
	return RunStartBody(service, u.runID, u.parentRunID, u.limits)
}

// RunCaps are the caps a run declares to the gateway. A nil field is not
// declared (the server's default holds).
type RunCaps struct {
	Requests         *int64   `json:"requests,omitempty"`
	USD              *float64 `json:"usd,omitempty"`
	Tokens           *int64   `json:"tokens,omitempty"`
	WallClockSeconds *int64   `json:"wall_clock_seconds,omitempty"`
}

// RunStart is the body of POST /v1/sdk/runs.
type RunStart struct {
	Service     string  `json:"service"`
	RunID       string  `json:"run_id"`
	ParentRunID string  `json:"parent_run_id,omitempty"`
	Caps        RunCaps `json:"caps"`
}

// RunStartBody is the body that starts run runID (parentRunID "" none) for
// service (the SDK key's service) with the caps limits declares: requests
// from Iterations, USD, Tokens and WallClockSeconds rounded up to whole
// seconds, each only when set; ToolCalls is never sent. A *RunProblemError
// is bad_service, bad_run_id or bad_limit.
func RunStartBody(service, runID, parentRunID string, limits UsageLimits) (RunStart, error) {
	if service == "" {
		return RunStart{}, runProblem(RunProblemBadService, "a run needs the service it belongs to")
	}
	if err := checkRunIDs(&runID, optional(parentRunID)); err != nil {
		return RunStart{}, err
	}
	if err := limits.Validate(); err != nil {
		return RunStart{}, err
	}
	caps := RunCaps{Requests: limits.Iterations, USD: limits.USD, Tokens: limits.Tokens}
	if limits.WallClockSeconds != nil {
		caps.WallClockSeconds = Int64(int64(math.Ceil(*limits.WallClockSeconds)))
	}
	return RunStart{Service: service, RunID: runID, ParentRunID: parentRunID, Caps: caps}, nil
}
