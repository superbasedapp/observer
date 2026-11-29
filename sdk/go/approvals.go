package superbased

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// approvals.go: app approvals (AI gateway competitive build-out, wave 3, lane
// W3-APPROVALS; gap row C3): park a tool call for a named person to approve,
// wait for the decision, and redeem it once, bound to the exact call.
//
//   - RequestApproval parks any tool call (POST /v1/sdk/approvals); no
//     admission verdict is needed.
//   - Admit with AdmitOptions.Defer parks an ask the organization routes to a
//     person (Verdict.Code ApprovalRequired).
//   - GetApproval reads its state; WaitForApproval polls until it is decided
//     or the time is up, and never fails.
//   - ConsumeApproval presents the call again and returns a Verdict: Allowed
//     exactly once, for exactly that call.
//
// Online only: the organization's /v1/sdk/approvals with the SDK key, which
// never goes anywhere else. The organization's app approvals are off by
// default; until an admin turns them on every call returns an
// *ApprovalError whose Code is "not_found".

// Approval codes and defaults.
const (
	// ApprovalRequired is the code of a deferred ask (HTTP 202).
	ApprovalRequired = "approval_required"
	// ApprovalAlreadyUsed is the code of a second use of one approval
	// (HTTP 409); ConsumeApproval returns it as a verdict, not an error.
	ApprovalAlreadyUsed = "approval_already_used"
	// DefaultApprovalPoll is how long WaitForApproval waits between polls
	// when the answer names no retry_after_ms.
	DefaultApprovalPoll = 5 * time.Second
)

// What WaitForApproval returns besides an approval status.
const (
	// WaitTimeout: still pending at the deadline.
	WaitTimeout = "timeout"
	// WaitNotFound: the organization answered 404 (an unknown id, or app
	// approvals off).
	WaitNotFound = "not_found"
	// WaitError: any other failure.
	WaitError = "error"
)

const approvalsPath = "/v1/sdk/approvals"

// ErrApproval matches every *ApprovalError (errors.Is).
var ErrApproval = errors.New("superbased: the approvals call failed")

// Approval is an approval's state as the organization answers it (never
// content). Status is pending, approved, denied, expired, consumed or
// invalidated; times are RFC 3339 text ("" when unset); RetryAfterMS is how
// long to wait before polling again while pending (0 otherwise).
type Approval struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	ExpiresAt    string `json:"expires_at"`
	DecidedAt    string `json:"decided_at"`
	RetryAfterMS int64  `json:"retry_after_ms"`
}

// ApprovalCall is a tool call, as parked or presented again. The decision
// is bound to Tool, Args, Service and RunID, so redeem with the same values.
type ApprovalCall struct {
	// Tool is the tool's name: required to park; empty for a message-only
	// admit approval.
	Tool string
	// Args are the call's arguments (a JSON object); nil is not sent.
	Args map[string]any
	// Service is the app's service; default the service name Admit sends.
	Service string
	// RunID is the run the call belongs to.
	RunID string
	// Reviewer (park only) is the member (id or email) who should decide;
	// they must be on the organization's reviewer list.
	Reviewer string
	// TraceID (park only) is the trace the call belongs to; default the
	// span in ctx.
	TraceID string
	// Text (consume only) is the message of a message-only admit approval
	// (hashed by the organization, never stored).
	Text string
}

// ApprovalError is an approvals call that did not succeed: no organization
// destination, no answer, or a refusal (not_found while the org's app
// approvals are off or for an unknown id; bad_request for a malformed call
// or a reviewer not on the org's list). Status is 0 when there was no HTTP
// answer; Code the control API's error code or a client reason. PlanRefusal
// is set when the org's plan refused the call (errors.As finds it).
type ApprovalError struct {
	Op          string
	Status      int
	Code        string
	Message     string
	PlanRefusal *PlanRefusalError
}

// Error is the operation and why it failed.
func (e *ApprovalError) Error() string {
	return fmt.Sprintf("superbased: %s: %s", e.Op, e.Message)
}

// Is matches ErrApproval.
func (e *ApprovalError) Is(target error) bool { return target == ErrApproval }

// Unwrap is the plan refusal, when there is one.
func (e *ApprovalError) Unwrap() error {
	if e.PlanRefusal == nil {
		return nil
	}
	return e.PlanRefusal
}

// approvalSleep waits d or until ctx is done (tests replace it).
var approvalSleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// approvalBody is the wire body of a call: only the fields set, the service
// defaulted to the one Admit sends.
func approvalBody(ctx context.Context, c ApprovalCall, park bool) map[string]any {
	out := map[string]any{}
	if c.Tool != "" {
		out["tool"] = c.Tool
	}
	if c.Args != nil {
		out["args"] = c.Args
	}
	out["service"] = c.Service
	if c.Service == "" {
		out["service"] = admitServiceName()
	}
	if c.RunID != "" {
		out["run_id"] = c.RunID
	}
	if park {
		if c.Reviewer != "" {
			out["reviewer"] = c.Reviewer
		}
		trace := c.TraceID
		if trace == "" {
			trace = CurrentTraceID(ctx)
		}
		if trace != "" {
			out["trace_id"] = trace
		}
	} else if c.Text != "" {
		out["text"] = c.Text
	}
	return out
}

// approvalCall makes one approvals call to the organization.
func approvalCall(ctx context.Context, op, method, path string, body any) (*response, error) {
	p := currentPlan()
	var online *side
	for _, s := range sides(p) {
		if s.name == DestinationOnline {
			online = &s
			break
		}
	}
	if online == nil {
		return nil, &ApprovalError{Op: op, Code: "no_target", Message: "app approvals live on the organization: " + unavailableReason(p)}
	}
	h := map[string]string{}
	for k, v := range online.headers {
		h[k] = v
	}
	resp := doRequest(ctx, method, joinURL(online.base, path, nil), body, h, online.timeout)
	if r := resp.planRefusal(); r != nil {
		notePlanRefusal(r, "")
	}
	return resp, nil
}

func approvalErr(op string, resp *response) *ApprovalError {
	code := resp.errorCode()
	if code == "" {
		code = "transport"
		if resp.status != 0 {
			code = fmt.Sprintf("http_%d", resp.status)
		}
	}
	return &ApprovalError{Op: op, Status: resp.status, Code: code, Message: resp.describe(), PlanRefusal: resp.planRefusal()}
}

// approvalOf reads an approval view; nil when the answer is not one.
func approvalOf(m map[string]any) *Approval {
	id, _ := m["id"].(string)
	status, isStr := m["status"].(string)
	if id == "" || !isStr {
		return nil
	}
	a := &Approval{ID: id, Status: status, ExpiresAt: jsonStr(m, "expires_at"), DecidedAt: jsonStr(m, "decided_at")}
	if n, ok := jsonFloat(m["retry_after_ms"]); ok {
		a.RetryAfterMS = int64(n)
	}
	return a
}

func approvalAnswer(op string, resp *response) (*Approval, error) {
	if !resp.ok() {
		return nil, approvalErr(op, resp)
	}
	a := approvalOf(resp.obj())
	if a == nil {
		return nil, &ApprovalError{Op: op, Status: resp.status, Code: "bad_response", Message: "the answer is not an approval"}
	}
	return a, nil
}

func checkApprovalID(id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%w: name the approval (its id)", ErrInvalidArgument)
	}
	return nil
}

// RequestApproval parks a tool call for a person to approve (POST
// /v1/sdk/approvals), with no admission verdict needed. It returns the
// approval (pending); parking the same call again while it is open returns
// the same approval. A call without a Tool is an error wrapping
// ErrInvalidArgument, made before any request; any other failure is an
// *ApprovalError.
func RequestApproval(ctx context.Context, call ApprovalCall) (*Approval, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(call.Tool) == "" {
		return nil, fmt.Errorf("%w: RequestApproval names the tool", ErrInvalidArgument)
	}
	const op = "request approval"
	resp, err := approvalCall(ctx, op, "POST", approvalsPath, approvalBody(ctx, call, true))
	if err != nil {
		return nil, err
	}
	return approvalAnswer(op, resp)
}

// GetApproval reads an approval's state (GET /v1/sdk/approvals/{id}); an
// unknown id is an *ApprovalError with Status 404 and Code not_found.
func GetApproval(ctx context.Context, id string) (*Approval, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := checkApprovalID(id); err != nil {
		return nil, err
	}
	const op = "get approval"
	resp, err := approvalCall(ctx, op, "GET", approvalsPath+"/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	return approvalAnswer(op, resp)
}

// WaitForApproval polls an approval until a person decided it or timeout
// passed (or ctx is done). Between polls it waits the answer's
// retry_after_ms (default DefaultApprovalPoll), never past the deadline. It
// never fails: it returns the final status (approved, denied, expired, ...),
// WaitTimeout while still pending at the deadline, WaitNotFound for an
// unknown id (or approvals off), or WaitError for any other failure.
func WaitForApproval(ctx context.Context, id string, timeout time.Duration) (result string) {
	defer func() {
		if r := recover(); r != nil {
			result = WaitError
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout < 0 {
		timeout = 0
	}
	deadline := time.Now().Add(timeout)
	for {
		a, err := GetApproval(ctx, id)
		if err != nil {
			var ae *ApprovalError
			if errors.As(err, &ae) && ae.Status == 404 {
				return WaitNotFound
			}
			return WaitError
		}
		if a.Status != "pending" {
			return a.Status
		}
		left := time.Until(deadline)
		if left <= 0 {
			return WaitTimeout
		}
		wait := DefaultApprovalPoll
		if a.RetryAfterMS > 0 {
			wait = time.Duration(a.RetryAfterMS) * time.Millisecond
		}
		if wait > left {
			wait = left
		}
		if err := approvalSleep(ctx, wait); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return WaitTimeout
			}
			return WaitError
		}
	}
}

// ConsumeApproval presents the call again to redeem an approval (POST
// /v1/sdk/approvals/{id}/consume) and returns the organization's verdict:
// Allowed exactly once for the approved call; otherwise Allowed false with
// ApprovalStatus pending (still waiting, or a changed argument parked as a
// new approval with a new ApprovalID), denied (the reviewer's note in
// Reason), expired or invalidated (the policy changed). A second use is a
// verdict too: Decision deny, Code ApprovalAlreadyUsed, ApprovalStatus
// consumed. An unknown id, a malformed call or no answer is an
// *ApprovalError.
func ConsumeApproval(ctx context.Context, id string, call ApprovalCall) (Verdict, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := checkApprovalID(id); err != nil {
		return Verdict{}, err
	}
	const op = "consume approval"
	resp, err := approvalCall(ctx, op, "POST", approvalsPath+"/"+url.PathEscape(id)+"/consume", approvalBody(ctx, call, false))
	if err != nil {
		return Verdict{}, err
	}
	if resp.status == 409 && resp.errorCode() == ApprovalAlreadyUsed {
		msg, _ := resp.obj()["message"].(string)
		return Verdict{
			Allowed:        false,
			Decision:       "deny",
			Reason:         msg,
			HTTPStatus:     resp.status,
			Code:           ApprovalAlreadyUsed,
			ApprovalID:     id,
			ApprovalStatus: "consumed",
		}, nil
	}
	if !resp.ok() {
		return Verdict{}, approvalErr(op, resp)
	}
	m := resp.obj()
	if _, isBool := m["allowed"].(bool); !isBool {
		return Verdict{}, &ApprovalError{Op: op, Status: resp.status, Code: "bad_response", Message: "the answer is not a verdict"}
	}
	v := verdictFrom(m)
	v.HTTPStatus = resp.status
	return v, nil
}
