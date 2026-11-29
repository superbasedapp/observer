package autoroute

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
	"github.com/marmutapp/superbased-observer/tools/gwbench/stats"
)

// forbidden is the comparative wording no output of this mode may carry
// (benchmark plan rules 15 and 17; lane brief "Claims").
var forbidden = regexp.MustCompile(`(?i)\b(faster|beats?|better than|smarter than|outperform\w*)\b|bifrost|openrouter|litellm|portkey|kong`)

func checkWording(t *testing.T, name, out string) {
	t.Helper()
	if m := forbidden.FindString(out); m != "" {
		t.Errorf("%s carries %q:\n%s", name, m, out)
	}
	if !strings.Contains(out, report.Banner) || !strings.Contains(out, NoSpend) {
		t.Errorf("%s lacks the cloud banner or the spend line", name)
	}
}

func TestWriteCellTable(t *testing.T) {
	var b bytes.Buffer
	WriteCellTable(&b, Cells())
	out := b.String()
	for _, id := range []string{"| D4 |", "| D5 |", "| D2 |", "| T16 |", FirstToPublish, "D-22", "D-24", "RouterArena"} {
		if !strings.Contains(out, id) {
			t.Errorf("cell table lacks %q", id)
		}
	}
	if m := forbidden.FindString(out); m != "" {
		t.Errorf("cell table carries %q", m)
	}
	for _, c := range Cells() {
		if (c.ID == "D4" || c.ID == "D5") && c.Label != FirstToPublish {
			t.Errorf("%s label %q", c.ID, c.Label)
		}
	}
}

func TestWriteOverhead(t *testing.T) {
	sub := Mark(stats.Interval{Point: 0.3, Lo: 0.2, Hi: 0.5, N: 5})
	res := []OverheadResult{{
		Cell: "D4-n2", N: 2, Baseline: "direct", Measured: MeasuredText(false, ""), Deviations: []string{"run 5s < 5m"},
		Arms: []ArmOverhead{
			{Arm: "direct", Repeats: 5, ValidRepeats: 5, P50Ms: Mark(stats.Interval{Point: 2, N: 5}), P99Ms: Mark(stats.Interval{Point: 4, N: 5})},
			{Arm: "auto", Repeats: 5, ValidRepeats: 4, Invalid: []string{"skew", "skew"}, P50Ms: Mark(stats.Interval{Point: 2.3, N: 5}), P99Ms: Mark(stats.Interval{Point: 5, N: 5}), AddedP50Ms: &sub, AddedP99Ms: &sub},
		},
	}}
	var b bytes.Buffer
	WriteOverhead(&b, "t", res, RunMeta{Plumbing: true, Gateway: "http://127.0.0.1:1", Notes: []string{"Profile: x"}})
	out := b.String()
	checkWording(t, "overhead", out)
	for _, want := range []string{PlumbingBanner, FirstToPublish, "0.3000 [0.2000, 0.5000] †", "2.30", Rule16Note, "does not expose", "run 5s < 5m", "auto invalid repeats: skew\n\n", "Profile: x"} {
		if !strings.Contains(out, want) {
			t.Errorf("overhead lacks %q:\n%s", want, out)
		}
	}
	// No sub-ms value, no plumbing: neither note.
	res[0].Arms = res[0].Arms[:1]
	b.Reset()
	WriteOverhead(&b, "t", res, RunMeta{})
	if out := b.String(); strings.Contains(out, Rule16Note) || strings.Contains(out, PlumbingBanner) {
		t.Errorf("notes without cause:\n%s", out)
	}
}

func TestWriteTTFT(t *testing.T) {
	ref := 4
	r := ComputeTTFT("D5", "auto", "direct", 5,
		[]ArmRepeat{NewSampleRepeat("auto", 1, []float64{25}, 1), NewSampleRepeat("direct", 1, []float64{24.5}, 1)},
		[]ShiftRepeat{
			{Repeat: 1, From: "a", BaseDelayMs: 20, RaisedDelayMs: 100, SwitchAfter: 4, To: "b", Switched: true, Reference: &ref, Served: []string{"a", "a", "a", "a", "b"}},
			{Repeat: 2, From: "b", BaseDelayMs: 60, RaisedDelayMs: 100, SwitchAfter: 3, Served: []string{"b", "b", "b"}},
		})
	var b bytes.Buffer
	WriteTTFT(&b, "t", r, RunMeta{Plumbing: true})
	out := b.String()
	checkWording(t, "ttft", out)
	for _, want := range []string{FirstToPublish, "| 1 | a | 20 -> 100 | 4 | b | 4 |", "| 2 | b | 60 -> 100 | not within 3 |  | - |", "Switched in 1 of 2", "0.5000 †", "| direct (plan to the chosen upstream) |"} {
		if !strings.Contains(out, want) {
			t.Errorf("ttft lacks %q:\n%s", want, out)
		}
	}
}

func TestWriteTask(t *testing.T) {
	f := Totals("always-frontier", rows("always-frontier", 1, 10, 8, 1, "frontier"))
	a := Totals("auto", rows("auto", 1, 10, 8, 0.5, "small"))
	res := TaskResult{
		Cell: "D2", TaskSet: "synthetic", Licence: "generated", Judge: "scripted", Tasks: 10, Repeats: 1, CostSource: "mock-log",
		Frontier: f, Auto: a, Verdict: PassRule("synthetic", f, a), Deviations: []string{RepeatDeviation(1)},
	}
	var b bytes.Buffer
	WriteTask(&b, "t", res, RunMeta{Plumbing: true})
	out := b.String()
	checkWording(t, "task", out)
	for _, want := range []string{PlumbingBanner, T16Scope, "D2 / plumbing check, not T16", "PASS", "inference $", "cache $", "retry $", "classifier $", "gateway $", "small x10", "| auto | easy | 5 |"} {
		if !strings.Contains(out, want) {
			t.Errorf("task lacks %q:\n%s", want, out)
		}
	}
	res.TaskSet, res.Verdict = RouterArenaName, PassRule(RouterArenaName, f, a)
	b.Reset()
	WriteTask(&b, "t", res, RunMeta{})
	if out := b.String(); !strings.Contains(out, "T16 on RouterArena") || !strings.Contains(out, "**Pass rule (T16):** PASS") {
		t.Errorf("routerarena rendering:\n%s", out)
	}
}
