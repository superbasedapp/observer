package evalcore

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The W2 merge fixes (tracker W2M-42 D1, W2M-43 D3/D4): a scorer error is
// marked, a clipped trajectory is never scored as the whole run, and a tool
// call whose arguments the host could not read is not a miss.

// TestRunMarksErroredResults: a failed judge call is recorded fail closed and
// marked Errored, so a host keeping a sample's history can tell it from a real
// failing score; a scored or declined result is never marked.
func TestRunMarksErroredResults(t *testing.T) {
	broken := &scriptedJudge{err: errors.New("upstream 503")}
	ok := &scriptedJudge{replies: []string{`{"score": 0.1, "rationale": "off topic"}`}}
	scorers := []Scorer{
		mustBuild(t, "relevance", nil, broken),
		mustBuild(t, "faithfulness", nil, ok),
		mustBuild(t, "trajectory", nil, nil), // no expected sequence: not scored
	}
	res := Run(context.Background(), []Sample{{Input: "q", Output: "a"}}, scorers)
	if len(res) != 3 {
		t.Fatalf("results %d", len(res))
	}
	if e := res[0].Score; !e.Errored || e.Passed || e.Score != 0 || e.NotScored != "" || !strings.Contains(e.Rationale, "upstream 503") {
		t.Fatalf("judge error = %+v, want an errored fail-closed result", e)
	}
	if s := res[1].Score; s.Errored || s.Passed || s.Score != 0.1 {
		t.Fatalf("a real failing score = %+v, must not be marked errored", s)
	}
	if n := res[2].Score; n.Errored || n.NotScored != NotScoredNoReference {
		t.Fatalf("a declined result = %+v, must not be marked errored", n)
	}
	// Summarize keeps the dataset contract: an errored result is a failure.
	if sum := Summarize(res); sum.Total != 2 || sum.Passed != 0 || sum.NotScored != 1 {
		t.Fatalf("summary %+v", sum)
	}
}

// TestTrajectoryClippedIsNotScored (W2M-43 D3): a sample whose tool calls the
// host read clipped declines every scorer that reads the trajectory, and only
// those; clipped text declines the text scorers and leaves the trajectory
// scorers alone.
func TestTrajectoryClippedIsNotScored(t *testing.T) {
	j := &scriptedJudge{replies: []string{`{"score": 1}`}}
	scorers := []Scorer{
		mustBuild(t, "trajectory", map[string]string{"expected": "search"}, nil),
		mustBuild(t, "tool_call", map[string]string{"name": "search"}, nil),
		mustBuild(t, "agent_judge", nil, j),
		mustBuild(t, "non_empty", nil, nil),
		mustBuild(t, "status_ok", nil, nil),
	}
	base := Sample{Input: "q", Output: "a", Facts: SpanFacts{Status: "ok"}, Trajectory: []ToolCall{{Name: "search"}}}

	traj := base
	traj.TrajectoryClipped = true
	res := Run(context.Background(), []Sample{traj}, scorers)
	want := []string{NotScoredInputTooLarge, NotScoredInputTooLarge, NotScoredInputTooLarge, "", ""}
	for i, w := range want {
		if res[i].Score.NotScored != w {
			t.Fatalf("trajectory clipped: %s not_scored %q, want %q", res[i].Score.Scorer, res[i].Score.NotScored, w)
		}
	}
	if !strings.Contains(res[0].Score.Rationale, "tool calls") {
		t.Fatalf("rationale %q does not say why", res[0].Score.Rationale)
	}

	text := base
	text.Clipped = true
	res = Run(context.Background(), []Sample{text}, scorers)
	want = []string{"", "", NotScoredInputTooLarge, NotScoredInputTooLarge, ""}
	for i, w := range want {
		if res[i].Score.NotScored != w {
			t.Fatalf("text clipped: %s not_scored %q, want %q", res[i].Score.Scorer, res[i].Score.NotScored, w)
		}
	}
	if len(j.prompts) != 0 {
		t.Fatal("a clipped sample reached the judge")
	}
	if !ReadsTrajectory("tool_call") || !ReadsTrajectory("agent_judge") || ReadsTrajectory("non_empty") || ReadsTrajectory("nope") {
		t.Fatal("ReadsTrajectory")
	}
}

// TestToolCallUnreadArgumentsNotScored (W2M-43 D4): arguments the host could
// not read (over its bound, or not stored) are not compared as a miss: the
// sample is not scored with the host's reason, unless a readable call already
// passes or the arguments do not matter.
func TestToolCallUnreadArgumentsNotScored(t *testing.T) {
	big := ToolCall{Name: "write", ArgsNotRead: NotScoredInputTooLarge}
	none := ToolCall{Name: "write", ArgsNotRead: NotScoredNoContent}
	cases := []struct {
		name   string
		params map[string]string
		traj   []ToolCall
		want   float64
		passed bool
		not    string
	}{
		{"over the bound", map[string]string{"name": "write", "args": `{"path":"a"}`}, []ToolCall{big}, 0, false, NotScoredInputTooLarge},
		{"not stored", map[string]string{"name": "write", "args": `{"path":"a"}`}, []ToolCall{none}, 0, false, NotScoredNoContent},
		{"strict needs the arguments too", map[string]string{"name": "write", "strict": "true"}, []ToolCall{none}, 0, false, NotScoredNoContent},
		{
			"a readable call that misses does not settle it",
			map[string]string{"name": "write", "args": `{"path":"a"}`},
			[]ToolCall{{Name: "write", Args: `{"path":"b"}`}, big},
			0, false, NotScoredInputTooLarge,
		},
		{
			"a readable call that passes settles it",
			map[string]string{"name": "write", "args": `{"path":"a"}`},
			[]ToolCall{big, {Name: "write", Args: `{"path":"a"}`}},
			1, true, "",
		},
		{"name only ignores the arguments", map[string]string{"name": "write"}, []ToolCall{none}, 1, true, ""},
		{
			"another tool's unread arguments do not matter",
			map[string]string{"name": "read", "args": `{"path":"a"}`},
			[]ToolCall{none, {Name: "read", Args: `{"path":"a"}`}},
			1, true, "",
		},
		{
			"a call with no arguments is a miss, not unread",
			map[string]string{"name": "write", "args": `{"path":"a"}`},
			[]ToolCall{{Name: "write"}},
			0, false, "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := scoreOne(t, mustBuild(t, "tool_call", c.params, nil), Sample{Trajectory: c.traj})
			if got.NotScored != c.not || got.Passed != c.passed || got.Score != c.want {
				t.Fatalf("%+v, want score %v passed %v not %q", got, c.want, c.passed, c.not)
			}
		})
	}
}

// TestJudgeSeesUnreadArguments: a judge reading the trajectory is told a
// call's arguments were not available, never shown a call that had none.
func TestJudgeSeesUnreadArguments(t *testing.T) {
	got := renderTrajectory([]ToolCall{{Name: "search", Args: `{"q":"x"}`}, {Name: "write", ArgsNotRead: NotScoredInputTooLarge}, {Name: "done"}})
	want := "1. search {\"q\":\"x\"}\n2. write (arguments not available)\n3. done\n"
	if got != want {
		t.Fatalf("render %q, want %q", got, want)
	}
}

// TestNotScoredReasonsListsEveryCode: the reasons the catalog route returns
// name every code a scorer or host can record.
func TestNotScoredReasonsListsEveryCode(t *testing.T) {
	got := map[string]bool{}
	for _, r := range NotScoredReasons() {
		got[r] = true
	}
	for _, c := range []string{NotScoredInputTooLarge, NotScoredWindowLimit, NotScoredNoReference, NotScoredNoContent, NotScoredTimeLimit} {
		if !got[c] {
			t.Fatalf("NotScoredReasons misses %q", c)
		}
	}
	if len(got) != 5 {
		t.Fatalf("NotScoredReasons = %v", NotScoredReasons())
	}
}
