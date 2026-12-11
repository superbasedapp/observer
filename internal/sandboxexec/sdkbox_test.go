package sandboxexec

import (
	"context"
	"errors"
	"testing"
)

// TestD14ConsentedHosted: a vendor-hosted connection is allowed only when
// its data-leaves consent is recorded (owner decision 2026-12-02, the SDK
// sandbox); an org connection stays org compute; a planned row still
// refuses first.
func TestD14ConsentedHosted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		facts BackendFacts
		allow bool
		rule  string
	}{
		{"key connection without consent refuses", BackendFacts{ID: "sandhold", VendorHosted: true}, false, D14RuleVendorHosted},
		{"key connection with consent allows", BackendFacts{ID: "sandhold", VendorHosted: true, DataLeavesConsented: true}, true, D14RuleConsentedHosted},
		{"org connection is org compute", BackendFacts{ID: "sandhold", OrgCompute: true}, true, D14RuleOrgCompute},
		{"a planned row refuses even with consent", BackendFacts{ID: "sandhold", Planned: true, VendorHosted: true, DataLeavesConsented: true}, false, D14RulePlanned},
		{"consent alone on a local row reads local", BackendFacts{ID: "bwrap", Local: true, DataLeavesConsented: true}, true, D14RuleLocal},
	}
	for _, tc := range cases {
		allow, rule := AllowedByD14(tc.facts)
		if allow != tc.allow || rule != tc.rule {
			t.Errorf("%s: got (%v, %s), want (%v, %s)", tc.name, allow, rule, tc.allow, tc.rule)
		}
	}
}

// TestExecuteArgvInABox: a command in a named box reaches the executor with
// the box, the argv and the stream; the runtime is not read; code and a
// command together, or a command over max_code_bytes, are refused before
// Begin.
func TestExecuteArgvInABox(t *testing.T) {
	t.Parallel()
	ex := &fakeExecutor{}
	rec := &fakeRecorder{}
	svc := newSvc(t, ex, rec)
	var streamed []string
	r := Request{
		Org: "local", ExecID: "e-argv", Box: "box-1", Argv: []string{"ls", "-la"}, Runtime: "no-such-runtime",
		Stream: func(s string, b []byte) { streamed = append(streamed, s+":"+string(b)) },
	}
	exec, err := svc.Execute(context.Background(), r, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if exec.Outcome != OutcomeOK {
		t.Fatalf("outcome %q", exec.Outcome)
	}
	job := ex.jobs[0]
	if job.Box != "box-1" || len(job.Argv) != 2 || job.Argv[0] != "ls" || job.Stream == nil || len(job.Code) != 0 {
		t.Fatalf("job %+v", job)
	}
	job.Stream("stdout", []byte("x"))
	if len(streamed) != 1 || streamed[0] != "stdout:x" {
		t.Fatalf("stream %v", streamed)
	}
	if got := rec.methods(); len(got) != 2 {
		t.Fatalf("recorder calls %v, want Begin and Finish", got)
	}

	both := Request{Org: "local", ExecID: "e-both", Argv: []string{"ls"}, Code: []byte("print(1)")}
	if _, err := svc.Execute(context.Background(), both, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("code and argv: err %v", err)
	}
	big := make([]byte, 70000)
	long := Request{Org: "local", ExecID: "e-long", Argv: []string{string(big)}}
	if _, err := svc.Execute(context.Background(), long, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("long argv: err %v", err)
	}
	badLimit := Request{Org: "local", ExecID: "e-lim", Argv: []string{"ls"}, Limits: map[string]int64{"gpu": 1}}
	if _, err := svc.Execute(context.Background(), badLimit, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("bad limit: err %v", err)
	}
	if ex.calls() != 1 {
		t.Fatalf("executor ran %d times, want 1", ex.calls())
	}
}
