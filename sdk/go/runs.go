package superbased

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
)

// The run states (RunView.State).
const (
	RunStateOpen    = "open"
	RunStateKilled  = "killed"
	RunStateExpired = "expired"
)

// ErrRunControl matches every *RunControlError (errors.Is).
var ErrRunControl = errors.New("superbased: the run control call failed")

// RunUsage is a run's counted usage.
type RunUsage struct {
	Requests int64   `json:"requests"`
	USD      float64 `json:"usd"`
	Tokens   int64   `json:"tokens"`
}

// RunHeld is what a run's calls in flight hold.
type RunHeld struct {
	USD    float64 `json:"usd"`
	Tokens int64   `json:"tokens"`
}

// RunView is a run as the organization's AI gateway holds it. Caps are the
// effective caps (the server's defaults lowered by what the app declared);
// a nil cap is unlimited. Times are RFC 3339 text ("" when unset).
type RunView struct {
	RunID       string   `json:"run_id"`
	ParentRunID string   `json:"parent_run_id"`
	Service     string   `json:"service"`
	Depth       int      `json:"depth"`
	Caps        RunCaps  `json:"caps"`
	Used        RunUsage `json:"used"`
	Held        RunHeld  `json:"held"`
	StartedAt   string   `json:"started_at"`
	DeadlineAt  string   `json:"deadline_at"`
	KilledAt    string   `json:"killed_at"`
	KillReason  string   `json:"kill_reason"`
	State       string   `json:"state"`
}

// RunControlError is a run control call that did not succeed: no
// organization destination, no answer, or a refusal. Status is 0 when
// there was no HTTP answer; Code the control API's error code. PlanRefusal
// is set when the org's plan refused the call (errors.As finds it).
type RunControlError struct {
	Op          string
	Status      int
	Code        string
	Message     string
	PlanRefusal *PlanRefusalError
}

// Error is the operation and why it failed.
func (e *RunControlError) Error() string {
	return fmt.Sprintf("superbased: %s: %s", e.Op, e.Message)
}

// Is matches ErrRunControl.
func (e *RunControlError) Is(target error) bool { return target == ErrRunControl }

// Unwrap is the plan refusal, when there is one.
func (e *RunControlError) Unwrap() error {
	if e.PlanRefusal == nil {
		return nil
	}
	return e.PlanRefusal
}

// onlineSide is the organization's control API: runs live on the org's AI
// gateway only, never on the machine.
func onlineSide(op string) (side, error) {
	p := currentPlan()
	for _, s := range sides(p) {
		if s.name == DestinationOnline {
			return s, nil
		}
	}
	return side{}, &RunControlError{Op: op, Message: "runs need the organization destination: " + unavailableReason(p)}
}

// runCall makes one run control call and decodes key of the answer into out.
func runCall(ctx context.Context, op, method, path string, query []queryParam, body any, key string, out any) error {
	s, err := onlineSide(op)
	if err != nil {
		return err
	}
	h := map[string]string{}
	for k, v := range s.headers {
		h[k] = v
	}
	resp := doRequest(ctx, method, joinURL(s.base, path, query), body, h, s.timeout)
	if !resp.ok() {
		e := &RunControlError{Op: op, Status: resp.status, Code: resp.errorCode(), Message: resp.describe()}
		if r := resp.planRefusal(); r != nil {
			notePlanRefusal(r, "")
			e.PlanRefusal = r
		}
		return e
	}
	obj := resp.obj()
	v, ok := obj[key]
	if !ok {
		return &RunControlError{Op: op, Status: resp.status, Message: fmt.Sprintf("the answer has no %q", key)}
	}
	raw, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(raw, out)
	}
	if err != nil {
		return &RunControlError{Op: op, Status: resp.status, Message: fmt.Sprintf("the answer's %q is not readable: %v", key, err)}
	}
	return nil
}

// StartRun starts a run on the organization's AI gateway with the caps the
// app declares (POST /v1/sdk/runs, the SDK key, scope sdk:write). Build
// start with RunStartBody or UsageLimiter.StartBody. Declared caps only
// lower the server's defaults.
func StartRun(ctx context.Context, start RunStart) (*RunView, error) {
	if _, err := RunStartBody(start.Service, start.RunID, start.ParentRunID, UsageLimits{}); err != nil {
		return nil, err
	}
	var out RunView
	if err := runCall(ctx, "start run", "POST", "/v1/sdk/runs", nil, start, "run", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// KillRun kills run runID of service and every run below it; later requests
// naming any of them are refused (409 run_killed). It returns the killed
// run ids.
func KillRun(ctx context.Context, service, runID, reason string) ([]string, error) {
	if service == "" {
		return nil, runProblem(RunProblemBadService, "a run needs the service it belongs to")
	}
	if err := checkRunIDs(&runID, nil); err != nil {
		return nil, err
	}
	var out []string
	body := map[string]string{"service": service, "reason": reason}
	if err := runCall(ctx, "kill run", "POST", "/v1/sdk/runs/"+url.PathEscape(runID)+"/kill", nil, body, "killed", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRun is run runID of service as the gateway holds it.
func GetRun(ctx context.Context, service, runID string) (*RunView, error) {
	if service == "" {
		return nil, runProblem(RunProblemBadService, "a run needs the service it belongs to")
	}
	if err := checkRunIDs(&runID, nil); err != nil {
		return nil, err
	}
	var out RunView
	q := []queryParam{{"service", service}}
	if err := runCall(ctx, "get run", "GET", "/v1/sdk/runs/"+url.PathEscape(runID), q, nil, "run", &out); err != nil {
		return nil, err
	}
	return &out, nil
}
