package autoroute

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/load"
	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

type standInRig struct {
	si    *httptest.Server
	mocks map[string]*httptest.Server
	tr    *Tracker
	seq   int
}

func newRig(t *testing.T, delays map[string]time.Duration, fault map[string]float64, cfg StandInConfig) *standInRig {
	t.Helper()
	r := &standInRig{mocks: map[string]*httptest.Server{}}
	cfg.Upstreams = map[string]string{}
	var ms []Mock
	for name, d := range delays {
		mc := mock.Defaults()
		mc.FirstByteDelay, mc.Rate5xx, mc.Chunks = d, fault[name], 2
		s := httptest.NewServer(mock.New(mc))
		t.Cleanup(s.Close)
		r.mocks[name] = s
		cfg.Upstreams[name] = s.URL
		ms = append(ms, Mock{Name: name, URL: s.URL})
	}
	si, err := NewStandIn(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.si = httptest.NewServer(si)
	t.Cleanup(r.si.Close)
	if r.tr, err = NewTracker(context.Background(), NewClient(4), ms); err != nil {
		t.Fatal(err)
	}
	return r
}

// send streams one request for model and returns the reply and the mock
// that served it.
func (r *standInRig) send(t *testing.T, model, prompt string) (Reply, string) {
	t.Helper()
	r.seq++
	id := load.RequestID(7, r.seq)
	b, err := load.NewBody(timeline.OpenAIChat, model, prompt, 16, true)
	if err != nil {
		t.Fatal(err)
	}
	rep := Do(context.Background(), NewClient(4), Call{URL: r.si.URL + "/v1/chat/completions", Dialect: timeline.OpenAIChat, Body: b.For(id), TimingHeader: "Server-Timing", TimingMetric: "route"})
	if err := r.tr.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rep, r.tr.Served(id)
}

func TestStandInLatencyObjectiveMovesOff(t *testing.T) {
	r := newRig(t, map[string]time.Duration{"a": 5 * time.Millisecond, "b": 40 * time.Millisecond}, nil, StandInConfig{
		Routes: map[string]StandInRoute{"auto-l": {Kind: "auto", Objective: "latency", Members: []StandInMember{{"b", "mb"}, {"a", "ma"}}}},
	})
	// Unsampled members first, in list order: b, then a, then the faster (a).
	var served []string
	for i := 0; i < 6; i++ {
		rep, s := r.send(t, "auto-l@r1", "hello")
		if !rep.OK || !rep.StandIn || !rep.HasDecision {
			t.Fatalf("reply %+v", rep)
		}
		served = append(served, s)
	}
	if served[0] != "b" || served[1] != "a" || served[5] != "a" {
		t.Fatalf("served %v", served)
	}
	// Raise a far above b: one slow sample moves it off (300 vs 40 at 0.2).
	if err := (Mock{Name: "a", URL: r.mocks["a"].URL}).SetFirstByteDelay(context.Background(), NewClient(2), 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	served = served[:0]
	for i := 0; i < 6; i++ {
		_, s := r.send(t, "auto-l@r1", "hello")
		served = append(served, s)
	}
	n, to, ok := SwitchAfter(served, "a", 3)
	if !ok || to != "b" || n != 1 {
		t.Fatalf("after raise: %v (n=%d to=%s ok=%v)", served, n, to, ok)
	}
	// A fresh suffix is a fresh pool: it explores b first again.
	if _, s := r.send(t, "auto-l@r2", "hello"); s != "b" {
		t.Fatalf("fresh pool served %s first", s)
	}
}

func TestStandInGroupCategoryRetryAndRefusals(t *testing.T) {
	r := newRig(t, map[string]time.Duration{"a": 0, "f": 0}, map[string]float64{"f": 1}, StandInConfig{
		Routes: map[string]StandInRoute{
			"direct-a": {Kind: "direct", Members: []StandInMember{{"a", "m1"}}},
			"direct-f": {Kind: "direct", Members: []StandInMember{{"f", "m1"}}},
			"cat":      {Kind: "auto", Objective: "category", Members: []StandInMember{{"a", "small"}, {"a", "big"}}, Category: map[string]int{"hard": 1}},
			"retry":    {Kind: "auto", Objective: "category", Members: []StandInMember{{"f", "small"}, {"a", "big"}}},
			"empty":    {Kind: "auto", Objective: "latency"},
		},
		Families: []StandInFamily{{Prefix: "grp-", Kind: "group", Sizes: []int{3}, Upstream: "a", ModelPrefix: "g"}},
	})
	// Group: round robin over the family's members.
	var models []string
	for i := 0; i < 4; i++ {
		rep, _ := r.send(t, "grp-3", "x")
		models = append(models, rep.Model)
	}
	if models[0] != "g1" || models[1] != "g2" || models[2] != "g3" || models[3] != "g1" {
		t.Fatalf("group models %v", models)
	}
	// Category: hard goes to member 1, anything else to member 0.
	if rep, _ := r.send(t, "cat", "task (category hard): x"); rep.Model != "big" {
		t.Fatalf("hard -> %s", rep.Model)
	}
	if rep, _ := r.send(t, "cat", "task (category easy): x"); rep.Model != "small" {
		t.Fatalf("easy -> %s", rep.Model)
	}
	// Retry: f always answers 500, so the stand-in tries a next; the mock
	// logs show both attempts.
	rep, served := r.send(t, "retry", "x")
	if !rep.OK || rep.Model != "big" || served != "a" {
		t.Fatalf("retry %+v %s", rep, served)
	}
	at := AttemptsFromMock(r.tr.Entries(load.RequestID(7, r.seq)), nil)
	if len(at) != 2 || at[0].Billed || at[0].Status != 500 || !at[1].Final {
		t.Fatalf("attempts %+v", at)
	}
	// A direct route never retries: the 500 reaches the client.
	if rep, _ := r.send(t, "direct-f", "x"); rep.OK || rep.Status != 500 {
		t.Fatalf("direct-f %+v", rep)
	}
	if rep, _ := r.send(t, "nope", "x"); rep.Status != 404 || !rep.StandIn {
		t.Fatalf("unknown %+v", rep)
	}
	if rep, _ := r.send(t, "empty", "x"); rep.Status != 503 {
		t.Fatalf("empty pool %+v", rep)
	}
}

// The committed dry-run fixtures stay loadable: the stand-in config (every
// D4 pool size, the D5 pair, the T16 pair) and the synthetic price file.
func TestDryRunFixturesLoad(t *testing.T) {
	b, err := os.ReadFile("testdata/standin-dryrun.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg StandInConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	si, err := NewStandIn(cfg)
	if err != nil {
		t.Fatal(err)
	}
	routes := strings.Join(si.Routes(), ",")
	for _, r := range []string{"direct-c", "group-2", "group-16", "auto-2", "auto-16", "auto-ttft", "direct-a", "direct-b", "direct-frontier", "auto-task"} {
		if !strings.Contains(","+routes+",", ","+r+",") {
			t.Errorf("route %s missing from %s", r, routes)
		}
	}
	f, err := os.Open("testdata/prices-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pt, err := LoadPrices(f)
	if err != nil || pt["mock-frontier"].OutPerMTok == 0 || pt["mock-small"].OutPerMTok == 0 {
		t.Fatalf("%+v %v", pt, err)
	}
}

func TestNewStandInRefusesBadConfig(t *testing.T) {
	for name, cfg := range map[string]StandInConfig{
		"kind":      {Upstreams: map[string]string{"a": "http://x"}, Routes: map[string]StandInRoute{"r": {Kind: "weird"}}},
		"objective": {Upstreams: map[string]string{"a": "http://x"}, Routes: map[string]StandInRoute{"r": {Kind: "auto", Objective: "cost"}}},
		"upstream":  {Upstreams: map[string]string{"a": "http://x"}, Routes: map[string]StandInRoute{"r": {Kind: "direct", Members: []StandInMember{{"b", "m"}}}}},
	} {
		if _, err := NewStandIn(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
