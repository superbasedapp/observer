package sandboxexec

import (
	"context"
	"encoding/json"
	"errors"
)

// XL-1 resource names (contract C3-4, a closed vocabulary). A key absent from
// a usage map means "not measured", never 0.
const (
	// Limits (the want / granted maps).
	LimitWallMS      = "wall_ms"
	LimitCPUMS       = "cpu_ms"
	LimitMemoryBytes = "memory_bytes"
	LimitOutputBytes = "output_bytes"
	LimitPids        = "pids"

	// Usage (the used map).
	UsageWallMS          = "wall_ms"
	UsageCPUMS           = "cpu_ms"
	UsageMemoryPeakBytes = "memory_peak_bytes"
	UsageOutputBytes     = "output_bytes"
	UsageEgressBytes     = "egress_bytes"
	UsageStartupMS       = "startup_ms"
)

// XL-1 outcomes (contract C3-3).
const (
	OutcomeOK      = "ok"
	OutcomeError   = "error"
	OutcomeTimeout = "timeout"
	OutcomeKilled  = "killed"
	OutcomeRefused = "refused"
)

// XL-1 refusal strings a Recorder may answer (contract C3-6).
const (
	RefusalLimitInvalid   = "exec_limit_invalid"
	RefusalBackendUnknown = "exec_backend_unknown"
)

// CodeUnavailable is the refusal code of an execute_code call no allowed
// backend can run (contract C3-6: HTTP 503 with Retry-After).
const CodeUnavailable = "code_mode_unavailable"

// Recorder is contract XL-1 (C3-3), the execution recorder. W3-EXECLEDGER's
// *execledger.Recorder has exactly this method set.
//
// Begin books an execution before it runs: a refusal is (nil, "<code>", nil)
// and nothing runs; err is a store failure and nothing runs either (fail
// closed). granted is want, possibly lowered.
//
// Finish settles it. It is idempotent on execID. outcome is one of the
// Outcome* constants; used holds only measured keys.
type Recorder interface {
	Begin(ctx context.Context, org, execID, runID, backend string, want map[string]int64) (granted map[string]int64, refusal string, err error)
	Finish(ctx context.Context, org, execID string, used map[string]int64, outcome string) error
}

// NopRecorder is the Recorder used while no execution ledger is wired: it
// grants want unchanged, refuses nothing, and its Finish returns nil.
type NopRecorder struct{}

var _ Recorder = NopRecorder{}

// Begin implements Recorder: want, granted unchanged.
func (NopRecorder) Begin(_ context.Context, _, _, _, _ string, want map[string]int64) (map[string]int64, string, error) {
	out := make(map[string]int64, len(want))
	for k, v := range want {
		out[k] = v
	}
	return out, "", nil
}

// Finish implements Recorder: nothing to settle.
func (NopRecorder) Finish(context.Context, string, string, map[string]int64, string) error {
	return nil
}

// ToolResult is the answer of one nested tool call as the code sees it:
// the tools/call result object, or a tool error (a code such as
// "denied", "approval_required_in_code_mode", "unavailable" and a message).
type ToolResult struct {
	Result    json.RawMessage `json:"result,omitempty"`
	ErrorCode string          `json:"error_code,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// Tools is the nested-call callback an execution reaches through its one
// channel. Call is a governed tools/call decided by the PDP and audited
// before the hop (the MCP policy front implements it); Search answers the
// execution's tool index (descriptors only, computed when the execution
// started).
type Tools interface {
	Call(ctx context.Context, name string, args json.RawMessage) ToolResult
	Search(ctx context.Context, query string, k int) json.RawMessage
}

// Request is one execute_code call as the front hands it over.
type Request struct {
	// Org is the vserver's org; ExecID a fresh UUIDv7 minted by the front;
	// RunID the principal's sbo_run claim VERBATIM ("" = no run).
	Org, ExecID, RunID string
	// Runtime is the runtime row ("" = the default runtime).
	Runtime string
	// Code is the source to run (bounded by the configured max_code_bytes).
	Code []byte
	// Limits is the call's optional lowering of the configured caps (C3-4
	// limit names). A larger value than the cap is lowered to the cap.
	Limits map[string]int64
	// Box names an existing box the execution runs in ("" = the executor's
	// own one-shot box). Only an executor over a box backend reads it.
	Box string
	// Argv is a command to run instead of Code (Code must then be empty,
	// and Runtime is not read). Bounded like Code: its bytes count against
	// max_code_bytes.
	Argv []string
	// Stream, when set, receives the output as it arrives ("stdout" or
	// "stderr" and the bytes); Result still carries the output, capped.
	Stream func(stream string, chunk []byte)
}

// Job is what an Executor runs: the request plus the backend and the limits
// the Recorder granted. Granted holds every C3-4 limit (Service.Execute
// clamps it to want, which holds them all); an executor still gives a limit
// absent from it, or of 0, the backend default (DefaultCaps), never none.
type Job struct {
	Org, ExecID, RunID string
	Backend            string
	Runtime            string
	Code               []byte
	Granted            map[string]int64
	MaxToolCalls       int
	// Box, Argv and Stream are the request's (see Request).
	Box    string
	Argv   []string
	Stream func(stream string, chunk []byte)
}

// Result is what an Executor reports about one execution.
type Result struct {
	// Outcome is one of the Outcome* constants.
	Outcome  string
	ExitCode int
	Stdout   []byte
	Stderr   []byte
	// StdoutTruncated / StderrTruncated mark output past the cap.
	StdoutTruncated bool
	StderrTruncated bool
	// ToolCalls is how many nested calls the code made.
	ToolCalls int
	// Used is the measured usage (C3-4 usage names; absent = not measured).
	Used map[string]int64
	// Detail is one plain sentence for an error or a refusal (never code or
	// output content).
	Detail string
}

// Executor runs one Job. It returns an error only when it could not start or
// account for the execution at all; a program that ran and failed is a
// Result with Outcome error / timeout / killed.
type Executor interface {
	Run(ctx context.Context, job Job, tools Tools) (Result, error)
}

// Execution is what Service.Execute answers for one request.
type Execution struct {
	ExecID  string
	Backend string
	// Refusal is the XL-1 refusal code when the Recorder refused ("" = the
	// execution was admitted). Nothing ran.
	Refusal string
	// Outcome is the XL-1 outcome passed to Finish.
	Outcome string
	Result  Result
	// Granted are the limits the execution ran under: want, as clamped from
	// what the Recorder granted (nil when nothing was granted).
	Granted map[string]int64
	// FinishErr is the Recorder's Finish failure, when it failed (the
	// execution ran or was settled; the ledger may not hold its usage).
	FinishErr error
}

// Errors Service.Execute returns. Each one means nothing ran.
var (
	// ErrUnavailable: code mode is unavailable here (the availability table
	// names why); the front answers 503 code_mode_unavailable.
	ErrUnavailable = errors.New("sandboxexec: code mode unavailable")
	// ErrRecorder: the Recorder's Begin failed (a store failure); fail
	// closed.
	ErrRecorder = errors.New("sandboxexec: execution recorder unavailable")
	// ErrInvalidRequest: the request itself is refused (code too large, an
	// unknown runtime, a limit name outside C3-4 or a negative limit).
	ErrInvalidRequest = errors.New("sandboxexec: invalid execution request")
)
