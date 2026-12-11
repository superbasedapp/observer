package sandboxexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// ErrExecutor is returned by Service.Execute when the executor itself failed
// (it could not start or account for the execution). Unlike the errors in
// sandboxexec.go the execution was booked: its Finish ran with outcome
// error, and the returned Execution carries what was measured.
var ErrExecutor = errors.New("sandboxexec: the executor failed")

// ToolCallLimitCode is the tool error a nested call past max_tool_calls
// answers; nothing is forwarded.
const ToolCallLimitCode = "tool_call_limit"

// ToolsUnavailableCode is the tool error a nested call answers when the
// execution was started without a tool callback.
const ToolsUnavailableCode = "unavailable"

// Service runs executions under contract XL-1. Build it with New; it is safe
// for concurrent use.
type Service struct {
	avail        Availability
	executor     Executor
	rec          Recorder
	caps         map[string]int64
	runtimes     map[string]string
	maxToolCalls int
	maxCodeBytes int
}

// New builds the Service (never nil). rec nil means NopRecorder. An
// unavailable plan yields a Service whose Execute answers ErrUnavailable.
func New(s Settings, backends []BackendFacts, executors map[string]Executor, rec Recorder) *Service {
	if rec == nil {
		rec = NopRecorder{}
	}
	a := Plan(s, backends, executors)
	svc := &Service{
		avail:        a,
		rec:          rec,
		caps:         EffectiveCaps(s.Caps),
		runtimes:     map[string]string{},
		maxToolCalls: s.MaxToolCalls,
		maxCodeBytes: s.MaxCodeBytes,
	}
	for k, v := range s.Runtimes {
		if v != "" {
			svc.runtimes[k] = v
		}
	}
	if a.Available {
		svc.executor = executors[a.Backend]
	}
	return svc
}

// Availability returns the availability table's answer for this Service.
func (s *Service) Availability() Availability {
	a := s.avail
	a.Runtimes = append([]string(nil), s.avail.Runtimes...)
	return a
}

// Available is the PDP / front check: (true, "") or (false, reason). org is
// accepted for a future per-org row and ignored now.
func (s *Service) Available(org string) (bool, string) {
	_ = org
	if !s.avail.Available || s.executor == nil {
		return false, s.avail.Reason
	}
	return true, ""
}

// Caps returns a copy of the caps that apply: every C3-4 limit, its
// configured value or, for a cap of 0, its backend default.
func (s *Service) Caps() map[string]int64 { return copyMap(s.caps) }

// MaxCodeBytes returns the configured cap on one execution's code.
func (s *Service) MaxCodeBytes() int { return s.maxCodeBytes }

// MaxToolCalls returns the configured cap on one execution's nested calls.
func (s *Service) MaxToolCalls() int { return s.maxToolCalls }

// validate checks a request and resolves its runtime. A non-empty reason
// refuses it.
func (s *Service) validate(req Request) (string, string) {
	if len(req.Argv) > 0 {
		if len(req.Code) > 0 {
			return "", "a request runs either code or a command, not both"
		}
		n := 0
		for _, a := range req.Argv {
			n += len(a) + 1
		}
		if n > s.maxCodeBytes {
			return "", fmt.Sprintf("the command is %d bytes, over the max_code_bytes cap of %d", n, s.maxCodeBytes)
		}
		if bad := s.badLimit(req.Limits); bad != "" {
			return "", bad
		}
		return "", ""
	}
	if len(req.Code) > s.maxCodeBytes {
		return "", fmt.Sprintf("the code is %d bytes, over the max_code_bytes cap of %d", len(req.Code), s.maxCodeBytes)
	}
	rt := req.Runtime
	if rt == "" {
		rt = DefaultRuntime
	}
	if s.runtimes[rt] == "" {
		return "", fmt.Sprintf("the runtime %q is not configured", rt)
	}
	if bad := s.badLimit(req.Limits); bad != "" {
		return "", bad
	}
	return rt, ""
}

// badLimit is why a request's limits are refused ("" when they are not): a
// name outside C3-4 or a negative value.
func (s *Service) badLimit(limits map[string]int64) string {
	for k, v := range limits {
		if !IsLimitName(k) {
			return fmt.Sprintf("%q is not a limit name (want one of wall_ms, cpu_ms, memory_bytes, output_bytes, pids)", k)
		}
		if v < 0 {
			return fmt.Sprintf("the limit %s is negative", k)
		}
	}
	return ""
}

// want returns the caps, each lowered by the request when it asks lower. A
// limit the request omits (or sets to 0) keeps the cap; every C3-4 limit has
// one (a configured 0 is the backend default), so want holds them all.
func (s *Service) want(limits map[string]int64) map[string]int64 {
	out := copyMap(s.caps)
	for k, limit := range out {
		if v, ok := limits[k]; ok && v > 0 && v < limit {
			out[k] = v
		}
	}
	return out
}

// clampGranted returns want lowered by what the Recorder granted: a key
// outside the limit vocabulary is dropped, a value above want is clamped to
// it (a recorder may lower, never raise), a key the recorder left out keeps
// want's value, and a key want does not hold is kept (it lowers an
// unbounded limit). zero names a granted limit of 0 or less, which runs
// nothing.
func clampGranted(want, granted map[string]int64) (out map[string]int64, zero string) {
	out = copyMap(want)
	if out == nil {
		out = map[string]int64{}
	}
	for _, k := range limitNames {
		v, ok := granted[k]
		if !ok {
			continue
		}
		if v <= 0 {
			return nil, k
		}
		if w, ok := out[k]; !ok || v < w {
			out[k] = v
		}
	}
	return out, ""
}

// Execute runs one request under XL-1:
//
//  1. unavailable: ErrUnavailable (nothing runs, no Begin);
//  2. an invalid request (code over max_code_bytes, a runtime not
//     configured, a limit name outside C3-4 or a negative limit):
//     ErrInvalidRequest wrapped with the reason (nothing runs, no Begin);
//  3. Recorder.Begin with want (the caps lowered by the request): an error is
//     ErrRecorder (fail closed: nothing runs, no Finish); a refusal is an
//     Execution with Refusal set and Outcome refused, and a nil error
//     (nothing runs, no Finish: nothing was booked);
//  4. granted is clamped to want; a granted limit of 0 runs nothing and is
//     settled as refused (Refusal exec_limit_invalid);
//  5. the executor runs, with a Tools wrapper that enforces max_tool_calls
//     (past it a call answers tool_call_limit and is not forwarded);
//     Result.ToolCalls is set to the calls forwarded to tools;
//  6. Recorder.Finish, always once Begin succeeded, on a context that is not
//     cancelled with the caller's, with what was measured and the outcome (a
//     Result outcome outside the five, or an executor error, is error). A
//     Finish failure is Execution.FinishErr; an executor error is returned
//     as ErrExecutor with the Execution filled.
func (s *Service) Execute(ctx context.Context, req Request, tools Tools) (Execution, error) {
	if !s.avail.Available || s.executor == nil {
		return Execution{ExecID: req.ExecID}, ErrUnavailable
	}
	rt, bad := s.validate(req)
	if bad != "" {
		return Execution{ExecID: req.ExecID}, fmt.Errorf("%w: %s", ErrInvalidRequest, bad)
	}
	backend := s.avail.Backend
	want := s.want(req.Limits)
	granted, refusal, err := s.rec.Begin(ctx, req.Org, req.ExecID, req.RunID, backend, copyMap(want))
	if err != nil {
		return Execution{ExecID: req.ExecID, Backend: backend}, fmt.Errorf("%w: %w", ErrRecorder, err)
	}
	if refusal != "" {
		return Execution{
			ExecID: req.ExecID, Backend: backend, Refusal: refusal, Outcome: OutcomeRefused,
			Result: Result{Outcome: OutcomeRefused, Detail: "the execution recorder refused the execution (" + refusal + ")"},
		}, nil
	}
	final, zero := clampGranted(want, granted)
	if zero != "" {
		res := Result{Outcome: OutcomeRefused, Detail: "the execution recorder granted no " + zero + ", so nothing ran"}
		exec := Execution{ExecID: req.ExecID, Backend: backend, Refusal: RefusalLimitInvalid, Outcome: OutcomeRefused, Result: res}
		exec.FinishErr = s.rec.Finish(context.WithoutCancel(ctx), req.Org, req.ExecID, map[string]int64{}, OutcomeRefused)
		return exec, nil
	}
	job := Job{
		Org: req.Org, ExecID: req.ExecID, RunID: req.RunID, Backend: backend, Runtime: rt,
		Code: req.Code, Granted: copyMap(final), MaxToolCalls: s.maxToolCalls,
		Box: req.Box, Argv: append([]string(nil), req.Argv...), Stream: req.Stream,
	}
	ct := &countingTools{inner: tools, max: s.maxToolCalls}
	res, runErr := s.executor.Run(ctx, job, ct)
	res.ToolCalls = ct.forwarded()
	outcome := res.Outcome
	if runErr != nil || !IsOutcome(outcome) {
		outcome = OutcomeError
	}
	res.Outcome = outcome
	used := onlyUsage(res.Used)
	res.Used = copyMap(used)
	exec := Execution{ExecID: req.ExecID, Backend: backend, Outcome: outcome, Result: res, Granted: final}
	exec.FinishErr = s.rec.Finish(context.WithoutCancel(ctx), req.Org, req.ExecID, used, outcome)
	if runErr != nil {
		return exec, fmt.Errorf("%w: %w", ErrExecutor, runErr)
	}
	return exec, nil
}

// countingTools is the Tools wrapper Execute hands the executor: it forwards
// at most max calls and counts them.
type countingTools struct {
	inner Tools
	max   int

	mu    sync.Mutex
	calls int
}

// Call forwards one call while the cap allows it.
func (c *countingTools) Call(ctx context.Context, name string, args json.RawMessage) ToolResult {
	if c.inner == nil {
		return ToolResult{ErrorCode: ToolsUnavailableCode, Error: "no tools are available to this execution"}
	}
	c.mu.Lock()
	if c.calls >= c.max {
		c.mu.Unlock()
		return ToolResult{ErrorCode: ToolCallLimitCode, Error: fmt.Sprintf("this execution may make at most %d tool calls", c.max)}
	}
	c.calls++
	c.mu.Unlock()
	return c.inner.Call(ctx, name, args)
}

// Search forwards a search (not counted: it reads the execution's tool
// index, it calls no tool).
func (c *countingTools) Search(ctx context.Context, query string, k int) json.RawMessage {
	if c.inner == nil {
		return json.RawMessage("[]")
	}
	return c.inner.Search(ctx, query, k)
}

// forwarded returns how many calls were forwarded.
func (c *countingTools) forwarded() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// noTools is the Tools of a readiness run: no call is forwarded.
type noTools struct{}

// Call answers unavailable.
func (noTools) Call(context.Context, string, json.RawMessage) ToolResult {
	return ToolResult{ErrorCode: ToolsUnavailableCode, Error: "a readiness run has no tools"}
}

// Search answers an empty list.
func (noTools) Search(context.Context, string, int) json.RawMessage { return json.RawMessage("[]") }
