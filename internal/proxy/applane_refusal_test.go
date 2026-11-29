package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/applane"
)

// recordingRefusals is an AppLaneRefusalSink that keeps every refusal.
type recordingRefusals struct {
	mu  sync.Mutex
	got []AppLaneRefusal
}

func (r *recordingRefusals) RecordAppLaneRefusal(_ context.Context, rf AppLaneRefusal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, rf)
}

func (r *recordingRefusals) all() []AppLaneRefusal {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]AppLaneRefusal(nil), r.got...)
}

// TestAppLaneRefusalsReachTheSink (W1-UPKEEP): every lane refusal the proxy
// writes (model list, budget) is handed to the refusal sink with its lane,
// code, status and the app's identity; a call that is served is not.
func TestAppLaneRefusalsReachTheSink(t *testing.T) {
	sink := &recordingRefusals{}
	gate := &fakeAppLaneGate{refuse: true}
	h := newLaneHarness(t, anthropicOK, func(o *Options) {
		o.AppLanes.Models = map[string][]string{"hostedapp": {"claude-haiku-*"}}
		o.AppLanes.Gate = gate
		o.AppLanes.Refusals = sink
		o.AdmissionUserHeader = "X-Superbased-User"
	})
	defer h.close()
	hdr := map[string]string{applane.HeaderService: "bot", "X-Superbased-User": "u1", applane.HeaderRequestID: "req-abcdefgh"}
	if resp, _ := h.post(t, "/up/hostedapp/v1/messages", strings.Replace(laneBody, "claude-haiku-5-5", "claude-opus-5-5", 1), hdr); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("model refusal = %d", resp.StatusCode)
	}
	if resp, _ := h.post(t, "/up/hostedapp/v1/messages", laneBody, hdr); resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("budget refusal = %d", resp.StatusCode)
	}
	got := sink.all()
	if len(got) != 2 {
		t.Fatalf("refusals = %+v, want 2", got)
	}
	want := []AppLaneRefusal{
		{Lane: "hostedapp", Provider: got[0].Provider, Model: "claude-opus-5-5", User: "u1", Service: "bot", RequestID: "req-abcdefgh", Status: http.StatusForbidden, Code: appLaneCodeModel},
		{Lane: "hostedapp", Provider: got[1].Provider, Model: "claude-haiku-5-5", User: "u1", Service: "bot", RequestID: "req-abcdefgh", Status: http.StatusPaymentRequired, Code: appLaneCodeBudget},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("refusal %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if got[0].Provider == "" {
		t.Error("a refusal carries no provider")
	}
}

// TestSetAppLaneModelsSwapsLive (W1-UPKEEP): the model list is swapped whole
// while the proxy serves; the caller's map is copied, so a later change to it
// does not leak into the live list.
func TestSetAppLaneModelsSwapsLive(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(anthropicOK))
	defer up.Close()
	p, err := New(Options{
		AnthropicUpstream: up.URL, OpenAIUpstream: up.URL,
		Upstreams:    map[string]string{"hostedapp": up.URL},
		Sink:         &fakeSink{},
		CostComputer: &fakeCostComputer{rate: 0.001},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	post := func() int {
		body := strings.Replace(laneBody, "claude-haiku-5-5", "claude-opus-5-5", 1)
		resp, err := http.Post(ts.URL+"/up/hostedapp/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(); code != http.StatusOK {
		t.Fatalf("no list: %d, want 200", code)
	}
	list := map[string][]string{"hostedapp": {"claude-haiku-*"}}
	p.SetAppLaneModels(list)
	list["hostedapp"][0] = "*"
	if code := post(); code != http.StatusForbidden {
		t.Fatalf("after the swap: %d, want 403", code)
	}
	if got := p.AppLaneModels(); len(got["hostedapp"]) != 1 || got["hostedapp"][0] != "claude-haiku-*" {
		t.Fatalf("live list = %v", got)
	}
	p.SetAppLaneModels(nil)
	if code := post(); code != http.StatusOK {
		t.Fatalf("list cleared: %d, want 200", code)
	}
}
