package proxy

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

// recordingOutputs is a refusal sink with the AppLaneOutputSink capability:
// it keeps every refusal and every output record.
type recordingOutputs struct {
	recordingRefusals
	mu      sync.Mutex
	outputs []AppLaneOutputRecord
}

func (r *recordingOutputs) RecordAppLaneOutput(_ context.Context, rec AppLaneOutputRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outputs = append(r.outputs, rec)
}

func (r *recordingOutputs) records() []AppLaneOutputRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]AppLaneOutputRecord(nil), r.outputs...)
}

// waitRecords waits (bounded) for n output records: the record is handed
// over after the response is written, so the client can finish first.
func (r *recordingOutputs) waitRecords(n int) []AppLaneOutputRecord {
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := r.records()
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// findingsOutputGuard is a fakeOutputGuard that reports findings
// (OutputGuardFindingsReporter).
type findingsOutputGuard struct {
	*fakeOutputGuard
	findings OutputGuardFindings
}

func (g *findingsOutputGuard) Findings() OutputGuardFindings { return g.findings }

// TestUpLaneOutputDecisionsAreRecorded (tracker W2M-65 F3): a guarded lane
// response's output decisions reach the lane's sink through the optional
// AppLaneOutputSink capability: observe-mode flags and an unenforced check
// on a released response, the firing criterion of an abort (with whether it
// came before any byte), the guard_error of a factory that failed and the
// guard_encoded_refused of an encoded body. A clean pass records nothing.
func TestUpLaneOutputDecisionsAreRecorded(t *testing.T) {
	encoded := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte(laneAnthropicOK))
	}
	cases := []struct {
		name     string
		upstream http.HandlerFunc
		guard    OutputGuard
		err      error
		status   int
		want     *AppLaneOutputRecord // nil: no record
	}{
		{
			name: "observe flags on a released response", upstream: anthropicSSE,
			guard:  &findingsOutputGuard{fakeOutputGuard: &fakeOutputGuard{mode: OutputGuardPass}, findings: OutputGuardFindings{Flags: []string{"pii"}, NotEnforced: true}},
			status: 200, want: &AppLaneOutputRecord{Mode: OutputGuardPass, Flags: []string{"pii"}, NotEnforced: true},
		},
		{
			name: "hold mode abort before any byte", upstream: anthropicSSE,
			guard:  &fakeOutputGuard{mode: OutputGuardPartComplete, blockAtClose: true},
			status: 403, want: &AppLaneOutputRecord{Mode: OutputGuardPartComplete, Criterion: "pii", Blocked: true},
		},
		{
			name: "abort after a release", upstream: slowSSE,
			guard:  &fakeOutputGuard{mode: OutputGuardPass, blockOn: "4111"},
			status: 200, want: &AppLaneOutputRecord{Mode: OutputGuardPass, Criterion: "secrets"},
		},
		{
			name: "factory error", upstream: anthropicSSE, err: errors.New("policy unreadable"),
			status: 403, want: &AppLaneOutputRecord{Criterion: outputGuardCriterionError, Blocked: true},
		},
		{
			name: "encoded body", upstream: encoded,
			guard:  &fakeOutputGuard{mode: OutputGuardBufferAll},
			status: 403, want: &AppLaneOutputRecord{Mode: OutputGuardBufferAll, Criterion: appLaneCodeEncoded, Blocked: true},
		},
		{
			name: "clean pass records nothing", upstream: anthropicSSE,
			guard:  &fakeOutputGuard{mode: OutputGuardBufferAll},
			status: 200,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sink := &recordingOutputs{}
			h := newLaneHarness(t, c.upstream, func(o *Options) {
				o.AppLanes.Refusals = sink
				o.AppLanes.OutputGuards = func(context.Context, OutputGuardMeta) (OutputGuard, error) {
					if c.err != nil {
						return nil, c.err
					}
					return c.guard, nil
				}
			})
			defer h.close()
			resp, body := h.post(t, "/up/hostedapp/v1/messages", laneBody, map[string]string{"X-Superbased-Service": "bot"})
			if resp.StatusCode != c.status {
				t.Fatalf("status = %d, want %d (body %s)", resp.StatusCode, c.status, body)
			}
			if c.want == nil {
				time.Sleep(50 * time.Millisecond)
				if got := sink.records(); len(got) != 0 {
					t.Fatalf("records = %+v, want none", got)
				}
				return
			}
			got := sink.waitRecords(1)
			if len(got) != 1 {
				t.Fatalf("records = %+v, want one", got)
			}
			r := got[0]
			if r.Lane != "hostedapp" || r.Service != "bot" || r.Model != "claude-haiku-5-5" || r.RequestID == "" {
				t.Fatalf("record identity = %+v", r)
			}
			if r.Mode != c.want.Mode || r.Criterion != c.want.Criterion || r.Blocked != c.want.Blocked ||
				!slices.Equal(r.Flags, c.want.Flags) || r.NotEnforced != c.want.NotEnforced {
				t.Fatalf("record = %+v, want %+v", r, *c.want)
			}
		})
	}
}

// TestUpLaneOutputRecordNeedsTheCapability: a refusal sink without the
// AppLaneOutputSink capability records refusals as before and no output
// record is attempted (nothing panics, the response is unchanged).
func TestUpLaneOutputRecordNeedsTheCapability(t *testing.T) {
	sink := &recordingRefusals{}
	h := newLaneHarness(t, anthropicSSE, func(o *Options) {
		o.AppLanes.Refusals = sink
		o.AppLanes.OutputGuards = (&fakeOutputFactory{guard: &fakeOutputGuard{mode: OutputGuardPartComplete, blockAtClose: true}}).open
	})
	defer h.close()
	resp, body := h.post(t, "/up/hostedapp/v1/messages", laneBody, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d (body %s)", resp.StatusCode, body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(sink.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := sink.all(); len(got) != 1 || got[0].Code != appLaneCodeOutputBlocked {
		t.Fatalf("refusals = %+v, want the one output_blocked refusal", got)
	}
}
