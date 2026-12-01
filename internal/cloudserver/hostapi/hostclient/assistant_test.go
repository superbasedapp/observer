package hostclient_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudserver/hostapi"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/hostapi/hostclient"
	"github.com/marmutapp/superbased-observer/internal/cloudserver/store"
	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

// memAssistant is an in-memory AssistantStore.
type memAssistant struct {
	mu       sync.Mutex
	provider string
	model    string
	reports  map[string]store.AssistantHostReport
	probes   map[string]pc.AssistantProbeResponse
	// kept is the host list the last ForgetAssistantHosts call kept.
	kept []string
}

func (m *memAssistant) ForgetAssistantHosts(_ context.Context, keep []string, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kept = append([]string(nil), keep...)
	n := 0
	for id, r := range m.reports {
		if !slices.Contains(keep, id) && r.ReportedAt.Before(before) {
			delete(m.reports, id)
			n++
		}
	}
	return n, nil
}

func (m *memAssistant) RecordAssistantHostReport(_ context.Context, r store.AssistantHostReport) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reports[r.HostID] = r
	return nil
}

func (m *memAssistant) RecordAssistantHostProbe(_ context.Context, hostID string, p pc.AssistantProbeResponse, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probes[hostID] = p
	return nil
}

func (m *memAssistant) StagedAssistantPair(context.Context) (string, string, bool, error) {
	return m.provider, m.model, m.provider != "" || m.model != "", nil
}

func assistantReport() pc.AssistantReport {
	return pc.AssistantReport{
		EnvelopeVersion: 3, ConfigEnabled: true, InForceUsable: true,
		InForce:   pc.AssistantChoice{Enabled: true, Provider: "anthropic", Model: "claude-haiku-5-5", Effort: "high", Harness: "pi"},
		Providers: []pc.AssistantProviderStatus{{ID: "anthropic", Kind: "anthropic", Usable: true}, {ID: "groq", Kind: "openai_compatible", Reason: pc.ReasonNoKey}},
		Harnesses: []pc.AssistantHarnessStatus{{ID: "pi", Usable: true}, {ID: "codex", Reason: pc.ReasonNotServed}},
	}
}

// TestReconcilePullsTheAssistant: every listed host is asked for its report
// whether or not an org is placed on it; a verified report is stored with
// the digest of its body; the staged pair is probed on each host that
// answered; a host whose answer is unverified is counted, not stored, and
// never probed.
func TestReconcilePullsTheAssistant(t *testing.T) {
	t.Parallel()
	ms := newMemStore()
	as := &memAssistant{
		provider: "groq", model: "llama-3.3-70b-versatile",
		reports: map[string]store.AssistantHostReport{}, probes: map[string]pc.AssistantProbeResponse{},
	}
	h2 := hostclient.Host{ID: "host-2", BaseURL: "https://10.0.0.2:8443", ResponseKeys: map[string]ed25519.PublicKey{"host-r1": pub(responseKey)}}
	tr := &scripted{answer: func(h hostclient.Host, r hostapi.Request) hostapi.Answer {
		if h.ID == "host-2" {
			return hostapi.Answer{Kind: hostapi.AnswerUnverified, Reason: "signature"}
		}
		switch r.Path {
		case pc.PathAssistant:
			return answerJSON(t, assistantReport())
		case pc.PathAssistantProbe:
			return answerJSON(t, pc.AssistantProbeResponse{Provider: "groq", Model: "llama-3.3-70b-versatile", Reason: pc.ReasonNoKey})
		}
		return hostapi.Answer{Kind: hostapi.AnswerUnverified}
	}}
	r, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{
		Store: ms, Transport: tr, Hosts: directory(t, hostAt("https://10.0.0.1:8443"), h2), Now: fixedNow, Assistant: as,
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.ReconcileOnce(context.Background())
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if st.Assistant != (hostclient.AssistantStats{Hosts: 2, Reports: 1, Unanswered: 1, Probes: 1}) {
		t.Fatalf("stats %+v", st.Assistant)
	}
	got, ok := as.reports["host-1"]
	if !ok || got.Report.InForce.Model != "claude-haiku-5-5" || len(got.Digest) != 64 || !got.ReportedAt.Equal(testNow) {
		t.Fatalf("report %+v", got)
	}
	if _, ok := as.reports["host-2"]; ok {
		t.Fatal("an unverified report was stored")
	}
	if p := as.probes["host-1"]; p.Provider != "groq" || p.Served || p.Reason != pc.ReasonNoKey {
		t.Fatalf("probe %+v", p)
	}
	if _, ok := as.probes["host-2"]; ok {
		t.Fatal("a host that did not answer was probed")
	}
}

// TestReconcileProbesTheEffectivePair: review item 6. A staged model alone
// is probed on each host with that host's in-force provider.
func TestReconcileProbesTheEffectivePair(t *testing.T) {
	t.Parallel()
	as := &memAssistant{model: "claude-opus-5-5", reports: map[string]store.AssistantHostReport{}, probes: map[string]pc.AssistantProbeResponse{}}
	var asked pc.AssistantProbeRequest
	tr := &scripted{answer: func(_ hostclient.Host, r hostapi.Request) hostapi.Answer {
		switch r.Path {
		case pc.PathAssistant:
			return answerJSON(t, assistantReport())
		case pc.PathAssistantProbe:
			if err := json.Unmarshal(r.Body, &asked); err != nil {
				t.Error(err)
			}
			return answerJSON(t, pc.AssistantProbeResponse{Provider: asked.Provider, Model: asked.Model, Served: true})
		}
		return hostapi.Answer{Kind: hostapi.AnswerUnverified}
	}}
	r, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{
		Store: newMemStore(), Transport: tr, Hosts: directory(t, hostAt("https://10.0.0.1:8443")), Now: fixedNow, Assistant: as,
	})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := r.ReconcileOnce(context.Background()); err != nil || st.Assistant.Probes != 1 {
		t.Fatalf("stats %+v: %v", st.Assistant, err)
	}
	if asked.Provider != "anthropic" || asked.Model != "claude-opus-5-5" {
		t.Fatalf("probed %+v, want the in-force provider with the staged model", asked)
	}
	if p := as.probes["host-1"]; p.Provider != "anthropic" || !p.Served {
		t.Fatalf("probe %+v", p)
	}
}

// TestReconcileForgetsHostsRemovedFromTheDirectory: fix-verification 3. A
// stale host stays a problem on the staff console until staff remove it
// from the host directory; the next pass then forgets its report, and keeps
// every listed host's, answered or not.
func TestReconcileForgetsHostsRemovedFromTheDirectory(t *testing.T) {
	t.Parallel()
	as := &memAssistant{
		reports: map[string]store.AssistantHostReport{
			"host-gone": {HostID: "host-gone"},
			"host-2":    {HostID: "host-2"},
		},
		probes: map[string]pc.AssistantProbeResponse{},
	}
	h2 := hostclient.Host{ID: "host-2", BaseURL: "https://10.0.0.2:8443", ResponseKeys: map[string]ed25519.PublicKey{"host-r1": pub(responseKey)}}
	tr := &scripted{answer: func(h hostclient.Host, r hostapi.Request) hostapi.Answer {
		if h.ID == "host-2" {
			return hostapi.Answer{Kind: hostapi.AnswerUnverified, Reason: "down"}
		}
		return answerJSON(t, assistantReport())
	}}
	r, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{
		Store: newMemStore(), Transport: tr, Hosts: directory(t, hostAt("https://10.0.0.1:8443"), h2), Now: fixedNow, Assistant: as,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Two passes: a host is forgotten only once it has been absent from two
	// in a row (round-3 review 4a).
	for i := 0; i < 2; i++ {
		if _, err := r.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := as.reports["host-gone"]; ok {
		t.Fatal("the report of a host no longer in the directory was kept")
	}
	if _, ok := as.reports["host-2"]; !ok {
		t.Fatal("a listed host that did not answer lost its report: it must stay named as stale")
	}
}

// TestReconcileAssistantWithNothingStaged: no staged pair, no probe.
func TestReconcileAssistantWithNothingStaged(t *testing.T) {
	t.Parallel()
	as := &memAssistant{reports: map[string]store.AssistantHostReport{}, probes: map[string]pc.AssistantProbeResponse{}}
	tr := &scripted{answer: func(_ hostclient.Host, r hostapi.Request) hostapi.Answer {
		if r.Path == pc.PathAssistant {
			return answerJSON(t, assistantReport())
		}
		t.Errorf("unexpected request %s", r.Path)
		return hostapi.Answer{}
	}}
	r, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{
		Store: newMemStore(), Transport: tr, Hosts: directory(t, hostAt("https://10.0.0.1:8443")), Now: fixedNow, Assistant: as,
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.ReconcileOnce(context.Background())
	if err != nil || st.Assistant.Reports != 1 || st.Assistant.Probes != 0 {
		t.Fatalf("stats %+v: %v", st.Assistant, err)
	}
}

// flipDirectory is a host directory whose listing a test changes between
// passes (a directory read during an edit, or a second worker's older copy).
type flipDirectory struct {
	mu    sync.Mutex
	hosts map[string]hostclient.Host
	ids   []string
}

func (d *flipDirectory) set(ids ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ids = append([]string(nil), ids...)
}

func (d *flipDirectory) Host(id string) (hostclient.Host, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Contains(d.ids, id) {
		return hostclient.Host{}, false
	}
	h, ok := d.hosts[id]
	return h, ok
}

func (d *flipDirectory) Place(context.Context, string) (string, error) { return "host-1", nil }

func (d *flipDirectory) HostIDs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.ids...)
}

// TestReconcileForgetsOnlyAHostAbsentForTwoPasses: round-3 review 4a.
// Nothing makes the reconciler a single worker (the dispatcher's lease
// expects a second one), so one pass whose directory lacks a host is not
// proof that staff removed it: its report is forgotten only once the host
// has been absent from two passes in a row.
func TestReconcileForgetsOnlyAHostAbsentForTwoPasses(t *testing.T) {
	t.Parallel()
	as := &memAssistant{
		reports: map[string]store.AssistantHostReport{"host-blip": {HostID: "host-blip"}},
		probes:  map[string]pc.AssistantProbeResponse{},
	}
	dir := &flipDirectory{hosts: map[string]hostclient.Host{
		"host-1":    hostAt("https://10.0.0.1:8443"),
		"host-blip": {ID: "host-blip", BaseURL: "https://10.0.0.9:8443", ResponseKeys: map[string]ed25519.PublicKey{"host-r1": pub(responseKey)}},
	}}
	tr := &scripted{answer: func(h hostclient.Host, r hostapi.Request) hostapi.Answer {
		if h.ID == "host-blip" {
			return hostapi.Answer{Kind: hostapi.AnswerUnverified, Reason: "down"}
		}
		return answerJSON(t, assistantReport())
	}}
	r, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{
		Store: newMemStore(), Transport: tr, Hosts: dir, Now: fixedNow, Assistant: as,
	})
	if err != nil {
		t.Fatal(err)
	}
	pass := func(ids ...string) bool {
		t.Helper()
		dir.set(ids...)
		if _, err := r.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		as.mu.Lock()
		defer as.mu.Unlock()
		_, ok := as.reports["host-blip"]
		return ok
	}
	if !pass("host-1", "host-blip") {
		t.Fatal("a listed host lost its report")
	}
	if !pass("host-1") {
		t.Fatal("a host absent from one pass lost its report: one directory read is not a removal")
	}
	if !pass("host-1", "host-blip") {
		t.Fatal("a host back in the directory lost its report")
	}
	if !pass("host-1") {
		t.Fatal("the absence count did not restart when the host came back")
	}
	if pass("host-1") {
		t.Fatal("a host absent from two passes in a row kept its report")
	}
}

// TestReconcileNeverForgetsAReportAnotherWorkerRefreshes: round-3 review 4a.
// Worker A runs with an older directory that lacks host-new; worker B lists
// it and refreshes its report every pass. However many passes A runs, the
// report stays: A forgets only a report no worker has refreshed since A's
// previous pass began. Once B stops refreshing it (staff removed the host),
// A forgets it.
func TestReconcileNeverForgetsAReportAnotherWorkerRefreshes(t *testing.T) {
	t.Parallel()
	as := &memAssistant{reports: map[string]store.AssistantHostReport{}, probes: map[string]pc.AssistantProbeResponse{}}
	var mu sync.Mutex
	clock := testNow
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(time.Minute)
		return clock
	}
	h1 := hostAt("https://10.0.0.1:8443")
	hNew := hostclient.Host{ID: "host-new", BaseURL: "https://10.0.0.7:8443", ResponseKeys: map[string]ed25519.PublicKey{"host-r1": pub(responseKey)}}
	tr := &scripted{answer: func(hostclient.Host, hostapi.Request) hostapi.Answer { return answerJSON(t, assistantReport()) }}
	workerA, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{Store: newMemStore(), Transport: tr, Hosts: directory(t, h1), Now: now, Assistant: as})
	if err != nil {
		t.Fatal(err)
	}
	workerB, err := hostclient.NewReconciler(hostclient.ReconcilerConfig{Store: newMemStore(), Transport: tr, Hosts: directory(t, h1, hNew), Now: now, Assistant: as})
	if err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		as.mu.Lock()
		defer as.mu.Unlock()
		_, ok := as.reports["host-new"]
		return ok
	}
	for i := 0; i < 4; i++ {
		if _, err := workerB.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := workerA.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !has() {
			t.Fatalf("pass %d: worker A forgot a report worker B refreshes", i+1)
		}
	}
	// Worker B stops (the host left its directory too): two passes of A
	// later, the report is gone.
	for i := 0; i < 2; i++ {
		if _, err := workerA.ReconcileOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if has() {
		t.Fatal("a report no worker refreshes any more was kept")
	}
}
