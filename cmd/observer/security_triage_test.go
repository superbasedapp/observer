//go:build !sbo_omit_security

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dataauthority"
	"github.com/marmutapp/superbased-observer/internal/guardposture"
	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/sectriage"
	"github.com/marmutapp/superbased-observer/internal/sectriage/triageconsent"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// acceptedTriageEnv is a security directory where sorting is turned on
// for judge.
func acceptedTriageEnv(t *testing.T, judge *securityExplainJudge) triageEnv {
	t.Helper()
	e := triageEnv{dir: filepath.Join(t.TempDir(), "security"), judge: judge}
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := guardposture.LoadOrCreateKeyBeforePosture(e.keyPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := triageconsent.Record(e.dir, "cli", "test", judge.model, judge.baseURL, time.Now(), key); err != nil {
		t.Fatal(err)
	}
	if !e.accepted() {
		t.Fatal("the recorded accept does not read back")
	}
	return e
}

// fakeTriageStore serves fixed findings and a fixed code authority.
type fakeTriageStore struct {
	fs   []secfinding.Finding
	auth dataauthority.Authority
}

func (f fakeTriageStore) ListSecFindings(_ context.Context, q store.SecFindingFilter) ([]secfinding.Finding, error) {
	if q.Offset > 0 {
		return nil, nil
	}
	return f.fs, nil
}

func (f fakeTriageStore) ProjectCodeAuthority(context.Context, string) dataauthority.Authority {
	return f.auth
}

// TestTriageSendsNoSecretAndNoOrgCodeRemotely: a run asks the model about
// the code finding only, never carries the secret's value, and code an
// organization owns (or whose owner is not known) is not sent to a model
// that is not on this machine.
func TestTriageSendsNoSecretAndNoOrgCodeRemotely(t *testing.T) {
	root := t.TempDir()
	token := "ghp_" + strings.Repeat("Q7r8S9t0U1", 4)[:36]
	src := "import os\nTOKEN = \"" + token + "\"\nrun(input())\n"
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	finding := func(id, cat string, line int) secfinding.Finding {
		f := secfinding.Finding{ID: id, Category: secfinding.Category(cat), Severity: secfinding.Severity("high")}
		f.Location.RelPath, f.Location.StartLine = "a.py", line
		f.Rule.ID = "r." + cat
		return f
	}
	fs := []secfinding.Finding{finding("s1", "secret", 2), finding("c1", "code_vuln", 3)}
	var prompts []string
	judge := func(baseURL string) *securityExplainJudge {
		return &securityExplainJudge{baseURL: baseURL, model: "m", hosting: "x", complete: func(_ context.Context, p string) (string, error) {
			prompts = append(prompts, p)
			return `{"verdict":"likely_real","line":3,"reason":"It reaches the call."}`, nil
		}}
	}

	for _, c := range []struct {
		name    string
		auth    dataauthority.Authority
		baseURL string
		asked   int
	}{
		{"personal code, remote model", dataauthority.AuthorityPersonal, "https://models.example.com/v1", 1},
		{"org code, remote model", dataauthority.AuthorityOrg, "https://models.example.com/v1", 0},
		{"unknown owner, remote model", "", "https://models.example.com/v1", 0},
		{"org code, model on this machine", dataauthority.AuthorityOrg, "http://127.0.0.1:11434/v1", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			prompts = nil
			e := acceptedTriageEnv(t, judge(c.baseURL))
			r := &sectriage.Run{}
			runTriage(context.Background(), fakeTriageStore{fs: fs, auth: c.auth}, e, root, r, nil, nil)
			if len(prompts) != c.asked {
				t.Fatalf("the model was asked %d times, want %d", len(prompts), c.asked)
			}
			for _, p := range prompts {
				if strings.Contains(p, token) {
					t.Fatalf("a prompt carries the secret:\n%s", p)
				}
			}
			if len(r.Sorted)+len(r.NotSorted) != len(fs) {
				t.Fatalf("a finding was dropped: %d sorted, %d not sorted", len(r.Sorted), len(r.NotSorted))
			}
		})
	}
}

// TestTriageAppliesTheUsersSecretPatterns: a code window sent to the judge,
// and the preview of it, is redacted with the user's [observer.secrets]
// extra_patterns as well as the built-in patterns (v1.50.0 review NODE-3):
// the judge built from the config carries them.
func TestTriageAppliesTheUsersSecretPatterns(t *testing.T) {
	token := "ACMEKEY-" + "Q7R8S9T0U1V2W3X4"
	src := "import os\nconnect(\"" + token + "\")\nrun(input())\n"
	if !strings.Contains(scrub.New().String(src), token) {
		t.Fatal("the built-in patterns already catch the test token; pick another")
	}
	var cfg config.Config
	cfg.Observability.Judge.Model = "m"
	cfg.Observability.Judge.BaseURL = "http://127.0.0.1:11434/v1"
	cfg.Observer.Secrets.ExtraPatterns = []string{`ACMEKEY-[0-9A-Z]{16}`}
	built := securityExplainJudgeFor(cfg)
	if built == nil {
		t.Skip("this build has no judge client")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f := secfinding.Finding{ID: "c1", Category: secfinding.Category("code_vuln"), Severity: secfinding.Severity("high")}
	f.Location.RelPath, f.Location.StartLine = "a.py", 3
	f.Rule.ID = "r.code_vuln"
	st := fakeTriageStore{fs: []secfinding.Finding{f}, auth: dataauthority.AuthorityPersonal}
	var prompts []string
	judge := &securityExplainJudge{baseURL: built.baseURL, model: built.model, hosting: built.hosting, scrub: built.scrub,
		complete: func(_ context.Context, p string) (string, error) {
			prompts = append(prompts, p)
			return `{"verdict":"likely_real","line":3,"reason":"It reaches the call."}`, nil
		}}
	e := acceptedTriageEnv(t, judge)

	p, err := triagePreview(context.Background(), st, e, root)
	if err != nil {
		t.Fatal(err)
	}
	if p.Example == nil || !strings.Contains(p.Example.Prompt, "run(input())") {
		t.Fatalf("the preview shows no window: %+v", p)
	}
	if strings.Contains(p.Example.Prompt, token) {
		t.Fatalf("the preview carries the token:\n%s", p.Example.Prompt)
	}
	runTriage(context.Background(), st, e, root, &sectriage.Run{}, nil, nil)
	if len(prompts) != 1 {
		t.Fatalf("the model was asked %d times, want 1", len(prompts))
	}
	if strings.Contains(prompts[0], token) {
		t.Fatalf("a prompt carries the token:\n%s", prompts[0])
	}
}

// TestTriageSendsNothingAfterRevoke: once sorting is turned off, no further
// finding goes to the model, whether it was turned off elsewhere (the
// accept is read again before each send) or here while an answer was in
// flight (that answer is cut off and is not recorded as a model failure).
// The answers already in are kept and the rest are listed as not sorted.
func TestTriageSendsNothingAfterRevoke(t *testing.T) {
	root := t.TempDir()
	src := strings.Repeat("run(input())\n", 10)
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	var fs []secfinding.Finding
	for n := 1; n <= 5; n++ {
		f := secfinding.Finding{ID: fmt.Sprintf("c%d", n), Category: "code_vuln", Severity: "high"}
		f.Location.RelPath, f.Location.StartLine = "a.py", n
		f.Rule.ID = "r.code"
		fs = append(fs, f)
	}
	st := fakeTriageStore{fs: fs, auth: dataauthority.AuthorityPersonal}
	answer := func(line int) string {
		return fmt.Sprintf(`{"verdict":"likely_real","line":%d,"reason":"It reaches the call."}`, line)
	}
	check := func(t *testing.T, run *sectriage.Run, calls int64, wantDone, wantCutOff int) {
		t.Helper()
		if calls != 2 {
			t.Fatalf("the model was asked %d times, want 2 (nothing after the turn-off)", calls)
		}
		if run.State != sectriage.RunStopped || run.StopCause != sectriage.StopTurnedOff {
			t.Fatalf("run state %q cause %q, want stopped by turn-off", run.State, run.StopCause)
		}
		if run.Done != wantDone || len(run.Sorted) != wantDone || len(run.Sorted)+len(run.NotSorted) != len(fs) {
			t.Fatalf("done %d, %d sorted, %d not sorted; want %d sorted of %d", run.Done, len(run.Sorted), len(run.NotSorted), wantDone, len(fs))
		}
		cutOff := 0
		for _, r := range run.NotSorted {
			switch r.Why {
			case sectriage.NotSortedStopped:
			case sectriage.NotSortedCutOff:
				cutOff++
			default:
				t.Fatalf("finding %s is not sorted for %q, want a stopped reason", r.FindingID, r.Why)
			}
		}
		if cutOff != wantCutOff {
			t.Fatalf("%d findings cut off mid-answer, want %d", cutOff, wantCutOff)
		}
	}

	t.Run("turned off elsewhere", func(t *testing.T) {
		var calls atomic.Int64
		var e triageEnv
		e = acceptedTriageEnv(t, &securityExplainJudge{baseURL: "http://127.0.0.1:1/v1", model: "m", complete: func(_ context.Context, _ string) (string, error) {
			n := calls.Add(1)
			if n == 2 {
				if err := triageconsent.Revoke(e.dir); err != nil {
					t.Error(err)
				}
			}
			return answer(int(n)), nil
		}})
		run := &sectriage.Run{}
		runTriage(context.Background(), st, e, root, run, nil, nil)
		check(t, run, calls.Load(), 2, 0)
	})

	t.Run("turned off here mid-answer", func(t *testing.T) {
		var calls atomic.Int64
		inFlight := make(chan struct{})
		e := acceptedTriageEnv(t, &securityExplainJudge{baseURL: "http://127.0.0.1:1/v1", model: "m", complete: func(ctx context.Context, _ string) (string, error) {
			n := calls.Add(1)
			if n == 2 {
				close(inFlight)
				<-ctx.Done()
				return "", ctx.Err()
			}
			return answer(int(n)), nil
		}})
		if err := triageRT.start(st, e, root); err != nil {
			t.Fatal(err)
		}
		select {
		case <-inFlight:
		case <-time.After(10 * time.Second):
			t.Fatal("the second question was never sent")
		}
		// What the Revoke seam does.
		if err := triageconsent.Revoke(e.dir); err != nil {
			t.Fatal(err)
		}
		if !triageRT.stop(sectriage.StopTurnedOff, 10*time.Second) {
			t.Fatal("no run was in progress")
		}
		if triageRT.running() != nil {
			t.Fatal("the run is still in progress after the turn-off returned")
		}
		run, err := loadTriageRun(e.dir, root)
		if err != nil || run == nil {
			t.Fatalf("no record of the stopped run: %v", err)
		}
		check(t, run, calls.Load(), 1, 1)
	})
}
