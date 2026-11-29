package main

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/autoroute"
	"github.com/marmutapp/superbased-observer/tools/gwbench/mock"
	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// The acceptance smoke row: `gwbench mock` plus `gwbench load` against the
// mock directly, twice, interleaved, then `gwbench report`: the "added"
// latency of the second direct path over the first is about zero.
func TestSmokeMockLoadReportAddedIsAboutZero(t *testing.T) {
	srv := httptest.NewServer(mock.New(mock.Defaults()))
	defer srv.Close()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	args := []string{
		"load", "-out", dir, "-cell", "SMOKE", "-prompt", "1k", "-rates", "200", "-warmup", "200ms", "-duration", "1s", "-repeats", "3",
		"-target", "name=direct,url=" + srv.URL + "/v1/chat/completions,model=m",
		"-target", "name=again,url=" + srv.URL + "/v1/chat/completions,model=m",
	}
	if err := dispatch(args, &out, &errb); err != nil {
		t.Fatalf("load: %v\n%s", err, errb.String())
	}
	rep := filepath.Join(dir, "report")
	if err := dispatch([]string{"report", "-in", dir, "-out", rep}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(rep, "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc report.Doc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cells) != 1 || len(doc.Cells[0].Targets) != 2 {
		t.Fatalf("cells %+v", doc.Cells)
	}
	for _, tc := range doc.Cells[0].Targets {
		if tc.Target != "again" {
			continue
		}
		if tc.Repeats != 3 || tc.SuccessRate.Point != 1 {
			t.Fatalf("again: %+v", tc)
		}
		if a := tc.AddedTotalMs["p50"].Point; math.Abs(a) > 1 {
			t.Fatalf("added p50 %.3f ms between two direct paths, want about 0", a)
		}
	}
	md, _ := os.ReadFile(filepath.Join(rep, "summary.md"))
	if !strings.Contains(string(md), "NOT PUBLISHABLE") || !strings.Contains(string(md), "run 1s < 5m") {
		t.Fatalf("summary lacks the banner or the deviation:\n%s", md)
	}
}

func TestParseTargetKeepsKeysOutOfTheSpec(t *testing.T) {
	env := map[string]string{"K": "a, b"}
	ts, err := parseTarget("name=x,url=http://h/v1/chat/completions,key-env=K,hosts=o1|o2|o3,header=x-p:openai,key-header=apikey,container=c1|c2", func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if len(ts.Identities) != 3 || ts.Identities[2].Key != "a" || ts.Identities[2].Host != "o3" || ts.Headers["x-p"] != "openai" || ts.KeyHeader != "apikey" || ts.Container != "c1|c2" {
		t.Fatalf("%+v", ts)
	}
	raw, _ := json.Marshal(ts.Target)
	if strings.Contains(string(raw), `"a"`) {
		t.Fatalf("a key reached the JSON form: %s", raw)
	}
	for _, bad := range []string{"name=x", "url=y", "name=x,url=y,bogus=1", "name=x,url=y,key-env=EMPTY", "novalue"} {
		if _, err := parseTarget(bad, func(string) string { return "" }); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestDispatchUnknown(t *testing.T) {
	var out, errb bytes.Buffer
	if err := dispatch([]string{"nope"}, &out, &errb); err == nil {
		t.Fatal("unknown subcommand")
	}
	if err := dispatch(nil, &out, &errb); err != nil || !strings.Contains(errb.String(), "mock") {
		t.Fatalf("usage: %v %s", err, errb.String())
	}
}

// TestAutorouteSubcommandDryRun runs every `gwbench autoroute` verb end to
// end against in-process mocks and the stand-in gateway: the plumbing of
// cells D4, D5 and the T16 / D2 harness. Every output must be labelled a
// plumbing run.
func TestAutorouteSubcommandDryRun(t *testing.T) {
	newMock := func(d time.Duration, rate5xx float64) *httptest.Server {
		c := mock.Defaults()
		c.FirstByteDelay, c.Rate5xx, c.Chunks, c.OutputTokens = d, rate5xx, 4, 32
		s := httptest.NewServer(mock.New(c))
		t.Cleanup(s.Close)
		return s
	}
	ma, mb, mc, mdx := newMock(5*time.Millisecond, 0), newMock(30*time.Millisecond, 0), newMock(0, 0), newMock(0, 0.5)
	m := func(up, model string) autoroute.StandInMember {
		return autoroute.StandInMember{Upstream: up, Model: model}
	}
	si, err := autoroute.NewStandIn(autoroute.StandInConfig{
		Upstreams: map[string]string{"a": ma.URL, "b": mb.URL, "c": mc.URL, "d": mdx.URL},
		Routes: map[string]autoroute.StandInRoute{
			"direct-a":        {Kind: "direct", Members: []autoroute.StandInMember{m("a", "mock-a")}},
			"direct-b":        {Kind: "direct", Members: []autoroute.StandInMember{m("b", "mock-b")}},
			"direct-c":        {Kind: "direct", Members: []autoroute.StandInMember{m("c", "mock-c-1")}},
			"auto-ttft":       {Kind: "auto", Objective: "latency", Members: []autoroute.StandInMember{m("b", "mock-b"), m("a", "mock-a")}},
			"direct-frontier": {Kind: "direct", Members: []autoroute.StandInMember{m("c", "mock-frontier")}},
			"auto-task":       {Kind: "auto", Objective: "category", Members: []autoroute.StandInMember{m("d", "mock-small"), m("c", "mock-frontier")}, Category: map[string]int{"hard": 1}},
		},
		Families: []autoroute.StandInFamily{
			{Prefix: "group-", Kind: "group", Sizes: []int{2}, Upstream: "c", ModelPrefix: "mock-c-"},
			{Prefix: "auto-", Kind: "auto", Objective: "latency", Sizes: []int{2}, Upstream: "c", ModelPrefix: "mock-c-"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(si)
	defer gw.Close()
	url := gw.URL + "/v1/chat/completions"
	root := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if err := dispatch(args, &out, &errb); err != nil {
			t.Fatalf("%v: %v\n%s\n%s", args, err, out.String(), errb.String())
		}
		return out.String()
	}
	read := func(dir, name string, v any) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Meta   autoroute.RunMeta `json:"meta"`
			Result json.RawMessage   `json:"result"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if !doc.Meta.Plumbing {
			t.Errorf("%s: not labelled plumbing", name)
		}
		if err := json.Unmarshal(doc.Result, v); err != nil {
			t.Fatal(err)
		}
		md, err := os.ReadFile(filepath.Join(dir, name+".md"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(md), autoroute.PlumbingBanner) {
			t.Errorf("%s.md lacks the plumbing banner", name)
		}
		return string(md)
	}

	if out := run("autoroute", "cells"); !strings.Contains(out, "| D4 |") || !strings.Contains(out, "| T16 |") {
		t.Fatalf("cells:\n%s", out)
	}

	// D4: three arms, one pool size, two short repeats.
	d4dir := filepath.Join(root, "d4")
	run("autoroute", "overhead", "-gateway", url, "-out", d4dir, "-n", "2", "-repeats", "2", "-rate", "40",
		"-warmup", "100ms", "-duration", "300ms", "-prompt", "200", "-decision-header", "Server-Timing", "-decision-samples", "5",
		"-arm", "name=direct,model=direct-c", "-arm", "name=group,model=group-{n}", "-arm", "name=auto,model=auto-{n}")
	var d4 []autoroute.OverheadResult
	md := read(d4dir, "autoroute-D4", &d4)
	if len(d4) != 1 || len(d4[0].Arms) != 3 || !d4[0].DecisionExposed || d4[0].Arms[2].AddedP50Ms == nil || d4[0].Arms[2].DecisionP50Ms == nil {
		t.Fatalf("D4: %+v", d4)
	}
	if !strings.Contains(md, autoroute.FirstToPublish) || !strings.Contains(md, "repeats 2 < 5") {
		t.Fatalf("D4 md:\n%s", md)
	}
	// The repeat files are in load's format: `gwbench report` joins them.
	if out := run("report", "-in", d4dir, "-out", filepath.Join(d4dir, "report")); !strings.Contains(out, "1 cells") {
		t.Fatalf("report: %s", out)
	}

	// D5: auto over a (5 ms) and b (30 ms); a is raised to 150 ms, so one
	// slow sample (0.2*150 + 0.8*5 = 34 > 30) moves auto to b.
	d5dir := filepath.Join(root, "d5")
	run("autoroute", "ttft", "-gateway", url, "-out", d5dir, "-auto-model", "auto-ttft@r{rep}",
		"-mock", "name=a,url="+ma.URL+",delay=5ms", "-mock", "name=b,url="+mb.URL+",delay=30ms",
		"-direct", "a=direct-a", "-direct", "b=direct-b", "-repeats", "2", "-warm", "4", "-samples", "3",
		"-raise-to", "150ms", "-settle-k", "3", "-max-shift", "20", "-ewma-alpha", "0.2", "-max-tokens", "16")
	var d5 autoroute.TTFTResult
	md = read(d5dir, "autoroute-D5", &d5)
	if len(d5.Shifts) != 2 || d5.Switched != 2 || d5.AddedP50Ms == nil {
		t.Fatalf("D5: %+v", d5)
	}
	for _, s := range d5.Shifts {
		if s.From != "a" || s.To != "b" || s.Reference == nil || *s.Reference != 1 || s.SwitchAfter < 1 || s.SwitchAfter > 2 {
			t.Fatalf("D5 shift %+v", s)
		}
	}
	if !strings.Contains(md, autoroute.FirstToPublish) {
		t.Fatalf("D5 md:\n%s", md)
	}

	// T16 / D2 harness: synthetic tasks, scripted judge, the mocks' logs as
	// the cost source; d answers half its calls 500, so auto retries.
	t16dir := filepath.Join(root, "t16")
	if err := os.MkdirAll(t16dir, 0o755); err != nil {
		t.Fatal(err)
	}
	prices := filepath.Join(t16dir, "prices.json")
	if err := os.WriteFile(prices, []byte(`{"mock-frontier":{"in_per_mtok":5,"out_per_mtok":25},"mock-small":{"in_per_mtok":0.25,"out_per_mtok":1.25}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := run("autoroute", "task", "-gateway", url, "-out", t16dir, "-frontier", "direct-frontier", "-auto", "auto-task",
		"-tasks", "20", "-repeats", "2", "-judge-skill", "mock-frontier=0.9,mock-small=0.6", "-prices", prices,
		"-mock", "name=c,url="+mc.URL, "-mock", "name=d,url="+mdx.URL, "-max-tokens", "16")
	if !strings.Contains(out, "t16=false") {
		t.Fatalf("task: %s", out)
	}
	var tr autoroute.TaskResult
	md = read(t16dir, "autoroute-D2", &tr)
	f, a := tr.Frontier, tr.Auto
	if f.Tasks != 40 || a.Tasks != 40 || tr.Verdict.T16 || !tr.Verdict.Complete || f.Cost.Retries != 0 {
		t.Fatalf("T16: %+v", tr)
	}
	if a.Cost.Retries == 0 || a.Cost.BilledRetries != 0 || a.Cost.Attempts != a.Tasks+a.Cost.Retries {
		t.Fatalf("retry accounting: %+v", a.Cost)
	}
	if f.Passes != a.Passes || a.Cost.TotalUSD >= f.Cost.TotalUSD {
		t.Fatalf("plumbing expectation: frontier %d $%v, auto %d $%v", f.Passes, f.Cost.TotalUSD, a.Passes, a.Cost.TotalUSD)
	}
	if !strings.Contains(md, autoroute.T16Scope) {
		t.Fatalf("T16 md:\n%s", md)
	}

	// No RouterArena adapter, no download.
	var o, e bytes.Buffer
	if err := dispatch([]string{"autoroute", "task", "-gateway", url, "-frontier", "x", "-auto", "y", "-prices", prices, "-taskset", "routerarena"}, &o, &e); err == nil || !strings.Contains(err.Error(), "D-24") {
		t.Fatalf("routerarena: %v", err)
	}
}
