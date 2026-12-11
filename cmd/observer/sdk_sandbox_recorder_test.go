//go:build !sbo_omit_apps_sandbox && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxexec"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sdksandbox"
)

// sdkFakeRecorder is a sandboxexec.Recorder that answers what the test sets
// and keeps what it was asked.
type sdkFakeRecorder struct {
	mu       sync.Mutex
	grant    func(want map[string]int64) map[string]int64
	refusal  string
	err      error
	begun    []sdkFakeBegin
	finished []sdkFakeFinish
}

type sdkFakeBegin struct {
	org, execID, runID, backend string
	want                        map[string]int64
}

type sdkFakeFinish struct {
	org, execID, outcome string
	used                 map[string]int64
}

var _ sandboxexec.Recorder = (*sdkFakeRecorder)(nil)

func (r *sdkFakeRecorder) Begin(_ context.Context, org, execID, runID, backend string, want map[string]int64) (map[string]int64, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.begun = append(r.begun, sdkFakeBegin{org, execID, runID, backend, want})
	if r.err != nil {
		return nil, "", r.err
	}
	if r.refusal != "" {
		return nil, r.refusal, nil
	}
	if r.grant != nil {
		return r.grant(want), "", nil
	}
	return want, "", nil
}

func (r *sdkFakeRecorder) Finish(_ context.Context, org, execID string, used map[string]int64, outcome string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finished = append(r.finished, sdkFakeFinish{org, execID, outcome, used})
	return nil
}

// TestSDKSandboxRecorder (SANDHOLD-CLI-8): every SDK run is booked before
// it runs and after it ends; the run is held to the granted limits, never
// above what the app asked; a recorder that refuses or fails runs nothing.
func TestSDKSandboxRecorder(t *testing.T) {
	run := func(t *testing.T, rec *sdkFakeRecorder, limits map[string]int64) (*sdkTestEnv, int, map[string]any, int) {
		t.Helper()
		e := newSDKTestEnv(t)
		e.s.recorder = rec
		var mu sync.Mutex
		execs := 0
		e.client.exec = func(sandboxremote.ExecSpec) (string, string, int) {
			mu.Lock()
			execs++
			mu.Unlock()
			return "hi\n", "", 0
		}
		tok, _ := e.mint("ledger")
		body := map[string]any{"code": "print('hi')", "runtime": "python"}
		if limits != nil {
			body["limits"] = limits
		}
		code, out := e.do("POST", "/api/sdk/sandbox/run", tok, body)
		mu.Lock()
		defer mu.Unlock()
		return e, code, out, execs
	}

	t.Run("granted below asked", func(t *testing.T) {
		rec := &sdkFakeRecorder{grant: func(want map[string]int64) map[string]int64 {
			return map[string]int64{sdksandbox.LimitWallMS: 1500, sdksandbox.LimitOutputBytes: want[sdksandbox.LimitOutputBytes] * 2}
		}}
		_, code, out, execs := run(t, rec, map[string]int64{sdksandbox.LimitWallMS: 5000, sdksandbox.LimitOutputBytes: 4096})
		if code != 200 || execs != 1 {
			t.Fatalf("run: %d %v (execs %d)", code, out, execs)
		}
		res := out["result"].(map[string]any)
		g := res["granted"].(map[string]any)
		// The lower wall time is taken; a grant above what was asked is not.
		if g[sdksandbox.LimitWallMS] != float64(1500) || g[sdksandbox.LimitOutputBytes] != float64(4096) {
			t.Errorf("granted: %v", g)
		}
		if len(rec.begun) != 1 || len(rec.finished) != 1 {
			t.Fatalf("begun %+v finished %+v", rec.begun, rec.finished)
		}
		b, f := rec.begun[0], rec.finished[0]
		if b.org != sdkSandboxOrg || b.runID != "" || b.backend != sdkTestTarget.Backend || b.execID != res["exec_id"] {
			t.Errorf("begin: %+v (exec id %v)", b, res["exec_id"])
		}
		if b.want[sdksandbox.LimitWallMS] != 5000 || b.want[sdksandbox.LimitOutputBytes] != 4096 || len(b.want) != 2 {
			t.Errorf("want: %v", b.want)
		}
		if f.org != sdkSandboxOrg || f.execID != b.execID || f.outcome != sdkOutcomeOK || f.used[sdksandbox.LimitOutputBytes] != 3 {
			t.Errorf("finish: %+v", f)
		}
	})

	t.Run("the defaults are asked when the app sets none", func(t *testing.T) {
		rec := &sdkFakeRecorder{}
		_, code, out, _ := run(t, rec, nil)
		if code != 200 || len(rec.begun) != 1 {
			t.Fatalf("run: %d %v", code, out)
		}
		if w := rec.begun[0].want; w[sdksandbox.LimitWallMS] != sdksandbox.DefaultWallMS || w[sdksandbox.LimitOutputBytes] != sdksandbox.DefaultOutput {
			t.Errorf("want: %v", w)
		}
	})

	t.Run("refused", func(t *testing.T) {
		rec := &sdkFakeRecorder{refusal: "run_limit_exceeded"}
		_, code, out, execs := run(t, rec, nil)
		wantRefusal(t, "refused", code, out, 429, sdksandbox.CodeExecRefused)
		if execs != 0 || len(rec.finished) != 0 {
			t.Errorf("ran %d, finished %+v", execs, rec.finished)
		}
	})

	// Round 2, nit 2: the refusals the contract names are permanent, so
	// they are no 429; a code this node does not know stays 429.
	t.Run("a permanent refusal is no 429", func(t *testing.T) {
		for refusal, status := range map[string]int{
			sandboxexec.RefusalLimitInvalid:   400,
			sandboxexec.RefusalBackendUnknown: 409,
			"run_limit_exceeded":              429,
		} {
			rec := &sdkFakeRecorder{refusal: refusal}
			_, code, out, execs := run(t, rec, nil)
			wantRefusal(t, refusal, code, out, status, sdksandbox.CodeExecRefused)
			if execs != 0 {
				t.Errorf("%s: ran %d", refusal, execs)
			}
		}
	})

	// Round 2, nit 2: a run the ledger refused never ran, so it spends no
	// slot of the app's runs per minute.
	t.Run("a refused run spends no rate slot", func(t *testing.T) {
		e := newSDKTestEnv(t)
		rec := &sdkFakeRecorder{refusal: sandboxexec.RefusalBackendUnknown}
		e.s.recorder = rec
		e.cfg.Terminal.Sandbox.Apps.RunsPerMinute = 1
		tok, _ := e.mint("ratefree")
		id := e.createBox(tok, map[string]any{})
		for i := 0; i < 2; i++ {
			code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
			wantRefusal(t, "refused run", code, out, 409, sdksandbox.CodeExecRefused)
		}
		rec.mu.Lock()
		rec.refusal = ""
		rec.mu.Unlock()
		if code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}}); code != 200 {
			t.Fatalf("the first run the ledger allows: %d %v", code, out)
		}
		code, out := e.do("POST", "/api/sdk/sandbox/boxes/"+id+"/exec", tok, map[string]any{"argv": []string{"true"}})
		wantRefusal(t, "runs a minute", code, out, 429, sdksandbox.CodeQuotaExceeded)
	})

	t.Run("ledger down", func(t *testing.T) {
		rec := &sdkFakeRecorder{err: errors.New("disk full")}
		_, code, out, execs := run(t, rec, nil)
		wantRefusal(t, "ledger down", code, out, 503, sdksandbox.CodeExecRefused)
		if execs != 0 || len(rec.finished) != 0 {
			t.Errorf("ran %d, finished %+v", execs, rec.finished)
		}
		if msg, _ := out["message"].(string); msg == "" || strings.Contains(msg, "disk full") {
			t.Errorf("message %q: the store's error stays off the app's answer", msg)
		}
	})
}
