package superbased

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// App approvals (lane W3-APPROVALS, gap row C3): sdk/contract/approval-cases.json
// through Admit's defer options and the approvals client. The defer fields
// go to the organization's admit route only; the 202 defer answer is a
// verdict; WaitForApproval never fails; a second consume is a verdict.

type approvalCases struct {
	AdmitRequest struct {
		Options                 map[string]any `json:"options"`
		BodyFields              map[string]any `json:"body_fields"`
		OmittedWhenUnset        []string       `json:"omitted_when_unset"`
		NeverSentToMachineRoute []string       `json:"never_sent_to_machine_route"`
	} `json:"admit_request"`
	Defer202        answerCase `json:"defer_202"`
	ParkUnavailable answerCase `json:"park_unavailable"`
	VerdictFields   []struct {
		Wire string `json:"wire"`
		Go   string `json:"go"`
	} `json:"verdict_fields"`
	RequestApproval struct {
		Call   map[string]any `json:"call"`
		Status int            `json:"status"`
		Body   map[string]any `json:"body"`
		Expect map[string]any `json:"expect"`
	} `json:"request_approval"`
	Poll []answerCase `json:"poll"`
	Wait []struct {
		Name      string   `json:"name"`
		Polls     []string `json:"polls"`
		TimeoutMS int64    `json:"timeout_ms"`
		Expect    string   `json:"expect"`
	} `json:"wait"`
	Consume []answerCase `json:"consume"`
}

type answerCase struct {
	Name    string            `json:"name"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    map[string]any    `json:"body"`
	Expect  map[string]any    `json:"expect"`
}

func loadApprovalCases(t *testing.T) approvalCases {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(contractDir(), "approval-cases.json"))
	if err != nil {
		t.Skipf("sdk/contract is not present: %v", err)
	}
	var c approvalCases
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("approval-cases.json: %v", err)
	}
	return c
}

// admitOptionsOf maps the contract's admit options (wire names) onto AdmitOptions.
func admitOptionsOf(o map[string]any, base AdmitOptions) AdmitOptions {
	base.Tool, _ = o["tool"].(string)
	base.Args, _ = o["args"].(map[string]any)
	base.RunID, _ = o["run_id"].(string)
	base.Reviewer, _ = o["reviewer"].(string)
	base.Defer, _ = o["defer"].(bool)
	return base
}

// callOf maps the contract's call (wire names) onto an ApprovalCall.
func callOf(c map[string]any) ApprovalCall {
	var out ApprovalCall
	out.Tool, _ = c["tool"].(string)
	out.Args, _ = c["args"].(map[string]any)
	out.Service, _ = c["service"].(string)
	out.RunID, _ = c["run_id"].(string)
	out.Reviewer, _ = c["reviewer"].(string)
	return out
}

// verdictWire is the verdict by the contract's wire names.
func verdictWire(v Verdict) map[string]any {
	return map[string]any{
		"allowed": v.Allowed, "decision": v.Decision, "code": v.Code, "approval_id": v.ApprovalID,
		"approval_status": v.ApprovalStatus, "retry_after_ms": float64(v.RetryAfterMS), "expires_at": v.ExpiresAt, "reason": v.Reason,
	}
}

func assertVerdictWire(t *testing.T, what string, v Verdict, expect map[string]any) {
	t.Helper()
	got := verdictWire(v)
	for k, want := range expect {
		if !reflect.DeepEqual(got[k], want) {
			t.Errorf("%s: %s = %#v, want %#v", what, k, got[k], want)
		}
	}
}

func assertApprovalWire(t *testing.T, what string, a *Approval, expect map[string]any) {
	t.Helper()
	got := map[string]any{"id": a.ID, "status": a.Status, "expires_at": a.ExpiresAt, "decided_at": a.DecidedAt, "retry_after_ms": float64(a.RetryAfterMS)}
	if !reflect.DeepEqual(got, expect) {
		t.Errorf("%s: approval = %#v, want %#v", what, got, expect)
	}
}

// sameJSON compares two values by their JSON encoding (numbers by value).
func sameJSON(a, b any) bool {
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	var x, y any
	_ = json.Unmarshal(ra, &x)
	_ = json.Unmarshal(rb, &y)
	return reflect.DeepEqual(x, y)
}

func onlineInit(t *testing.T, gw *stub) {
	t.Helper()
	memInit(t, Options{Destination: DestinationOnline, OrgURL: gw.URL, APIKey: "ik_1.s"})
}

func answer(c answerCase) stubAnswer {
	return func(stubReq) (int, any, map[string]string) { return c.Status, c.Body, c.Headers }
}

// --- Admit: the defer options and the additive verdict fields ---------------------------

func TestApprovalDefer202IsAVerdict(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	gw.route("POST", "/v1/sdk/admit", answer(c.Defer202))
	v := Admit(context.Background(), "please refund o-1", admitOptionsOf(c.AdmitRequest.Options, AdmitOptions{OrgURL: gw.URL, APIKey: "ik_1.s"}))
	assertVerdictWire(t, "defer_202", v, c.Defer202.Expect)
	if v.HTTPStatus != c.Defer202.Status || v.Degraded != "" || v.VerdictID != c.Defer202.Body["verdict_id"] {
		t.Fatalf("verdict %+v", v)
	}
	r := gw.seen("/v1/sdk/admit")[0]
	if r.Headers.Get("Authorization") != "Bearer ik_1.s" {
		t.Fatalf("key = %q", r.Headers.Get("Authorization"))
	}
	for k, want := range c.AdmitRequest.BodyFields {
		if !sameJSON(r.Body[k], want) {
			t.Errorf("body %s = %#v, want %#v", k, r.Body[k], want)
		}
	}
	// P7: the org admit carries this process's instance id.
	if id, _ := r.Body["instance_id"].(string); id != seamInstanceID() || len(id) != 16 {
		t.Errorf("instance_id = %#v, want this process's 16-hex id", r.Body["instance_id"])
	}
}

func TestApprovalParkUnavailableIsTheAsk(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	gw.route("POST", "/v1/sdk/admit", answer(c.ParkUnavailable))
	v := Admit(context.Background(), "please refund o-1", admitOptionsOf(c.AdmitRequest.Options, AdmitOptions{OrgURL: gw.URL, APIKey: "ik_1.s"}))
	assertVerdictWire(t, "park_unavailable", v, c.ParkUnavailable.Expect)
	if v.Allowed {
		t.Fatal("park_unavailable admitted")
	}
}

func TestApprovalVerdictFieldsEmptyWhenAbsent(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	gw.reply(map[string]any{"allowed": true, "decision": "allow", "mode": "enforce"}, 200, nil)
	v := Admit(context.Background(), "hi", AdmitOptions{OrgURL: gw.URL, APIKey: "ik_1.s"})
	gw.reply("nope", 500, nil)
	d := Admit(context.Background(), "hi", AdmitOptions{OrgURL: gw.URL, APIKey: "ik_1.s"})
	for _, row := range c.VerdictFields {
		f, ok := reflect.TypeOf(Verdict{}).FieldByName(row.Go)
		if !ok {
			t.Fatalf("Verdict has no field %s (%s)", row.Go, row.Wire)
		}
		if tag := strings.Split(f.Tag.Get("json"), ",")[0]; tag != row.Wire {
			t.Errorf("%s json tag %q, want %q", row.Go, tag, row.Wire)
		}
		for _, x := range []Verdict{v, d} {
			if !reflect.ValueOf(x).FieldByName(row.Go).IsZero() {
				t.Errorf("%s is not empty: %+v", row.Go, x)
			}
		}
	}
	// The verdict's JSON is unchanged when the answer carries none of them.
	raw, _ := json.Marshal(v)
	for _, row := range c.VerdictFields {
		if strings.Contains(string(raw), `"`+row.Wire+`"`) {
			t.Errorf("%s in %s", row.Wire, raw)
		}
	}
}

func TestAdmitDeferFieldsOmittedWhenUnset(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	gw.reply(map[string]any{"allowed": true, "decision": "allow", "mode": "enforce"}, 200, nil)
	Admit(context.Background(), "hi", AdmitOptions{OrgURL: gw.URL, APIKey: "ik_1.s"})
	for _, k := range c.AdmitRequest.OmittedWhenUnset {
		if _, ok := gw.seen("/v1/sdk/admit")[0].Body[k]; ok {
			t.Errorf("%s sent unset", k)
		}
	}
	Admit(context.Background(), "hi", AdmitOptions{OrgURL: gw.URL, APIKey: "ik_1.s", Tool: "refund"})
	var sent []string
	for _, k := range c.AdmitRequest.OmittedWhenUnset {
		if _, ok := gw.seen("/v1/sdk/admit")[1].Body[k]; ok {
			sent = append(sent, k)
		}
	}
	if !reflect.DeepEqual(sent, []string{"tool"}) {
		t.Fatalf("sent %v, want [tool]", sent)
	}
	// An explicit endpoint on the org's admit path is the org's route.
	Admit(context.Background(), "hi", admitOptionsOf(c.AdmitRequest.Options, AdmitOptions{Endpoint: gw.URL + "/v1/sdk/admit", APIKey: "ik_1.s"}))
	for k, want := range c.AdmitRequest.BodyFields {
		if !sameJSON(gw.seen("/v1/sdk/admit")[2].Body[k], want) {
			t.Errorf("explicit org endpoint: %s not sent", k)
		}
	}
}

func TestAdmitDeferFieldsNeverGoToTheMachine(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	machine := newStub(t)
	machine.reply(map[string]any{"allowed": true, "decision": "allow", "mode": "enforce"}, 200, nil)
	opts := admitOptionsOf(c.AdmitRequest.Options, AdmitOptions{})
	ep := opts
	ep.Endpoint = machine.URL + admissionPath
	Admit(context.Background(), "hi", ep)
	t.Setenv("SUPERBASED_ADMISSION_ENDPOINT", machine.URL+admissionPath)
	Admit(context.Background(), "hi", opts)
	os.Unsetenv("SUPERBASED_ADMISSION_ENDPOINT")
	memInit(t, Options{Destination: DestinationLocal, NodeURL: machine.URL})
	Admit(context.Background(), "hi", opts)
	posts := 0
	for _, r := range machine.seen(admissionPath) {
		if r.Method != "POST" {
			continue
		}
		posts++
		for _, k := range c.AdmitRequest.NeverSentToMachineRoute {
			if _, ok := r.Body[k]; ok {
				t.Errorf("%s sent to the machine", k)
			}
		}
	}
	if posts != 3 {
		t.Fatalf("machine saw %d checks, want 3", posts)
	}
}

func TestAdmitDeferOrgModeOffUnderBoth(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw, machine := newStub(t), newStub(t)
	gw.reply(map[string]any{"allowed": true, "decision": "allow", "mode": "off"}, 200, nil)
	machine.reply(map[string]any{"allowed": false, "decision": "deny", "mode": "enforce"}, 200, nil)
	memInit(t, Options{Destination: DestinationBoth, OrgURL: gw.URL, APIKey: "ik_1.s", NodeURL: machine.URL})
	v := Admit(context.Background(), "hi", admitOptionsOf(c.AdmitRequest.Options, AdmitOptions{}))
	if v.Decision != "deny" {
		t.Fatalf("the machine did not decide: %+v", v)
	}
	org := gw.seen("/v1/sdk/admit")
	if len(org) == 0 {
		t.Fatal("the org was not asked")
	}
	for k, want := range c.AdmitRequest.BodyFields {
		if !sameJSON(org[0].Body[k], want) {
			t.Errorf("org body %s = %#v", k, org[0].Body[k])
		}
	}
	m := machine.seen(admissionPath)
	if len(m) == 0 {
		t.Fatal("the machine was not asked")
	}
	for _, k := range c.AdmitRequest.NeverSentToMachineRoute {
		if _, ok := m[0].Body[k]; ok {
			t.Errorf("%s sent to the machine", k)
		}
	}
	if m[0].Headers.Get("Authorization") != "" {
		t.Fatal("the key went to the machine")
	}
}

// --- the approvals client ---------------------------------------------------------------

func TestApprovalRequest(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	gw.route("POST", "/v1/sdk/approvals", func(stubReq) (int, any, map[string]string) {
		return c.RequestApproval.Status, c.RequestApproval.Body, nil
	})
	onlineInit(t, gw)
	a, err := RequestApproval(context.Background(), callOf(c.RequestApproval.Call))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovalWire(t, "request_approval", a, c.RequestApproval.Expect)
	r := gw.seen("/v1/sdk/approvals")[0]
	if r.Headers.Get("Authorization") != "Bearer ik_1.s" || r.Headers.Get(apiVersionHeader) != "1" {
		t.Fatalf("headers %v", r.Headers)
	}
	if !sameJSON(r.Body, c.RequestApproval.Call) {
		t.Fatalf("body %s, want the call %v", r.Raw, c.RequestApproval.Call)
	}
}

func TestApprovalRequestDefaultsTheServiceToAdmits(t *testing.T) {
	setup(t)
	gw := newStub(t)
	onlineInit(t, gw)
	gw.reply(map[string]any{"allowed": true, "decision": "allow", "mode": "enforce"}, 200, nil)
	Admit(context.Background(), "hi", AdmitOptions{})
	service, _ := gw.seen("/v1/sdk/admit")[0].Body["service"].(string)
	if service == "" {
		t.Fatal("admit sent no service")
	}
	gw.reply(map[string]any{"id": "apr_3", "status": "pending"}, 202, nil)
	if _, err := RequestApproval(context.Background(), ApprovalCall{Tool: "refund", TraceID: "0af7651916cd43dd8448eb211c80319c"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"tool": "refund", "service": service, "trace_id": "0af7651916cd43dd8448eb211c80319c"}
	if got := gw.seen("/v1/sdk/approvals")[0].Body; !sameJSON(got, want) {
		t.Fatalf("body %v, want %v", got, want)
	}
}

func TestApprovalArgumentsCheckedBeforeAnyCall(t *testing.T) {
	setup(t)
	gw := newStub(t)
	onlineInit(t, gw)
	if _, err := RequestApproval(context.Background(), ApprovalCall{Tool: " "}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("no tool: %v", err)
	}
	if _, err := GetApproval(context.Background(), ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("no id: %v", err)
	}
	if _, err := ConsumeApproval(context.Background(), "", ApprovalCall{Tool: "x"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("consume no id: %v", err)
	}
	if n := len(gw.seen("")); n != 0 {
		t.Fatalf("%d calls made", n)
	}
}

func TestApprovalPoll(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	onlineInit(t, gw)
	for _, p := range c.Poll {
		gw.route("GET", "/v1/sdk/approvals/apr_1", answer(p))
		a, err := GetApproval(context.Background(), "apr_1")
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		assertApprovalWire(t, p.Name, a, p.Expect)
	}
	if r := gw.seen("/v1/sdk/approvals/apr_1"); r[len(r)-1].Headers.Get("Authorization") != "Bearer ik_1.s" {
		t.Fatal("no key")
	}
}

// scriptPolls answers each GET of apr_1 with the next named poll row (the
// last one repeats).
func scriptPolls(gw *stub, c approvalCases, names []string) {
	polls := map[string]answerCase{}
	for _, p := range c.Poll {
		polls[p.Name] = p
	}
	var mu sync.Mutex
	i := 0
	gw.route("GET", "/v1/sdk/approvals/apr_1", func(stubReq) (int, any, map[string]string) {
		mu.Lock()
		name := names[min(i, len(names)-1)]
		i++
		mu.Unlock()
		switch name {
		case "not_found":
			return 404, map[string]any{"error": "not_found", "message": "no such approval", "api_version": "v1"}, nil
		case "error":
			return 500, map[string]any{"error": "internal", "message": "boom", "api_version": "v1"}, nil
		}
		return polls[name].Status, polls[name].Body, nil
	})
}

// recordSleeps replaces approvalSleep with one that records what it was
// asked and waits only a few ms of it.
func recordSleeps(t *testing.T) *[]time.Duration {
	t.Helper()
	var mu sync.Mutex
	var log []time.Duration
	prev := approvalSleep
	approvalSleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		log = append(log, d)
		mu.Unlock()
		time.Sleep(min(d, 5*time.Millisecond))
		return nil
	}
	t.Cleanup(func() { approvalSleep = prev })
	return &log
}

func TestApprovalWait(t *testing.T) {
	c := loadApprovalCases(t)
	for _, w := range c.Wait {
		t.Run(w.Name, func(t *testing.T) {
			setup(t)
			gw := newStub(t)
			onlineInit(t, gw)
			scriptPolls(gw, c, w.Polls)
			slept := recordSleeps(t)
			timeout := time.Duration(w.TimeoutMS) * time.Millisecond
			if got := WaitForApproval(context.Background(), "apr_1", timeout); got != w.Expect {
				t.Fatalf("WaitForApproval = %q, want %q", got, w.Expect)
			}
			for _, d := range *slept {
				if d <= 0 || d > min(DefaultApprovalPoll, timeout) {
					t.Errorf("slept %v past the deadline", d)
				}
				if timeout >= DefaultApprovalPoll && d != 5*time.Second {
					t.Errorf("slept %v, want retry_after_ms 5000", d)
				}
			}
		})
	}
}

func TestApprovalWaitHonoursRetryAfterAndNeverFails(t *testing.T) {
	c := loadApprovalCases(t)
	setup(t)
	gw := newStub(t)
	onlineInit(t, gw)
	var mu sync.Mutex
	answers := []map[string]any{
		{"id": "apr_1", "status": "pending", "retry_after_ms": 1234},
		{"id": "apr_1", "status": "pending"},
		{"id": "apr_1", "status": "approved"},
	}
	gw.route("GET", "/v1/sdk/approvals/apr_1", func(stubReq) (int, any, map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		a := answers[0]
		answers = answers[1:]
		return 200, a, nil
	})
	slept := recordSleeps(t)
	if got := WaitForApproval(context.Background(), "apr_1", time.Minute); got != "approved" {
		t.Fatalf("got %q", got)
	}
	if want := []time.Duration{1234 * time.Millisecond, 5 * time.Second}; !reflect.DeepEqual(*slept, want) {
		t.Fatalf("slept %v, want %v", *slept, want)
	}
	if got := WaitForApproval(context.Background(), "", time.Millisecond); got != WaitError {
		t.Fatalf("no id: %q", got)
	}
	// A context that ends while it waits.
	gw.route("GET", "/v1/sdk/approvals/apr_1", answer(c.Poll[0]))
	approvalSleep = func(ctx context.Context, d time.Duration) error { return context.DeadlineExceeded }
	if got := WaitForApproval(context.Background(), "apr_1", time.Minute); got != WaitTimeout {
		t.Fatalf("ctx deadline: %q", got)
	}
	approvalSleep = func(ctx context.Context, d time.Duration) error { return context.Canceled }
	if got := WaitForApproval(context.Background(), "apr_1", time.Minute); got != WaitError {
		t.Fatalf("ctx canceled: %q", got)
	}
}

func TestApprovalConsume(t *testing.T) {
	c := loadApprovalCases(t)
	for _, cc := range c.Consume {
		t.Run(cc.Name, func(t *testing.T) {
			setup(t)
			gw := newStub(t)
			onlineInit(t, gw)
			gw.route("POST", "/v1/sdk/approvals/apr_1/consume", answer(cc))
			call := callOf(c.RequestApproval.Call)
			call.Reviewer = ""
			v, err := ConsumeApproval(context.Background(), "apr_1", call)
			if err != nil {
				t.Fatal(err)
			}
			assertVerdictWire(t, cc.Name, v, cc.Expect)
			if v.HTTPStatus != cc.Status {
				t.Fatalf("status %d", v.HTTPStatus)
			}
			r := gw.seen("/v1/sdk/approvals/apr_1/consume")[0]
			if r.Headers.Get("Authorization") != "Bearer ik_1.s" {
				t.Fatal("no key")
			}
			want := map[string]any{"tool": "refund", "args": map[string]any{"order": "o-1", "amount": 10}, "service": "checkout", "run_id": "run-1"}
			if !sameJSON(r.Body, want) {
				t.Fatalf("body %s", r.Raw)
			}
		})
	}
}

func TestApprovalConsumeMessageOnly(t *testing.T) {
	setup(t)
	gw := newStub(t)
	onlineInit(t, gw)
	gw.reply(map[string]any{"allowed": true, "decision": "allow", "approval_id": "apr_1", "approval_status": "consumed"}, 200, nil)
	v, err := ConsumeApproval(context.Background(), "apr_1", ApprovalCall{Text: "please refund order o-1", Service: "checkout"})
	if err != nil || !v.Allowed {
		t.Fatalf("%+v, %v", v, err)
	}
	if got := gw.seen("/v1/sdk/approvals/apr_1/consume")[0].Body; !sameJSON(got, map[string]any{"service": "checkout", "text": "please refund order o-1"}) {
		t.Fatalf("body %v", got)
	}
}

func TestApprovalErrors(t *testing.T) {
	setup(t)
	gw := newStub(t)
	onlineInit(t, gw)
	gw.reply(map[string]any{"error": "not_found", "message": "app approvals are off for this organization", "api_version": "v1"}, 404, nil)
	calls := []func() error{
		func() error {
			_, err := RequestApproval(context.Background(), ApprovalCall{Tool: "refund"})
			return err
		},
		func() error { _, err := GetApproval(context.Background(), "apr_x"); return err },
		func() error {
			_, err := ConsumeApproval(context.Background(), "apr_x", ApprovalCall{Tool: "refund"})
			return err
		},
	}
	for i, call := range calls {
		var ae *ApprovalError
		if err := call(); !errors.As(err, &ae) || !errors.Is(err, ErrApproval) || ae.Status != 404 || ae.Code != "not_found" {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	gw.reply(map[string]any{"error": "bad_request", "message": "args has a duplicate member", "api_version": "v1"}, 400, nil)
	var ae *ApprovalError
	if _, err := RequestApproval(context.Background(), ApprovalCall{Tool: "refund"}); !errors.As(err, &ae) || ae.Status != 400 || ae.Code != "bad_request" {
		t.Fatalf("400: %v", err)
	}
	gw.reply(map[string]any{"error": "conflict", "message": "x"}, 409, nil)
	if _, err := ConsumeApproval(context.Background(), "apr_1", ApprovalCall{Tool: "refund"}); !errors.As(err, &ae) || ae.Status != 409 {
		t.Fatalf("other 409: %v", err)
	}
	gw.reply([]byte("not json"), 200, nil)
	if _, err := GetApproval(context.Background(), "apr_1"); !errors.As(err, &ae) || ae.Code != "bad_response" {
		t.Fatalf("bad answer: %v", err)
	}
}

func TestApprovalKeyOnlyToTheOrg(t *testing.T) {
	setup(t)
	machine := newStub(t)
	memInit(t, Options{Destination: DestinationLocal, NodeURL: machine.URL, APIKey: "ik_1.s"})
	var ae *ApprovalError
	if _, err := RequestApproval(context.Background(), ApprovalCall{Tool: "refund"}); !errors.As(err, &ae) || ae.Code != "no_target" {
		t.Fatalf("request: %v", err)
	}
	if _, err := GetApproval(context.Background(), "apr_1"); !errors.As(err, &ae) || ae.Code != "no_target" {
		t.Fatalf("get: %v", err)
	}
	if _, err := ConsumeApproval(context.Background(), "apr_1", ApprovalCall{Tool: "refund"}); !errors.As(err, &ae) || ae.Code != "no_target" {
		t.Fatalf("consume: %v", err)
	}
	if got := WaitForApproval(context.Background(), "apr_1", time.Millisecond); got != WaitError {
		t.Fatalf("wait: %q", got)
	}
	for _, r := range machine.seen("") {
		if strings.Contains(r.Path, "approvals") {
			t.Fatalf("the machine got %s", r.Path)
		}
	}
}
