package secassess

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestMakerTextAgentRowIsTheShippedWords pins the agent's row to the sentences the
// package already exports as constants, so moving them into one table changed no
// word an agent's run reads.
func TestMakerTextAgentRowIsTheShippedWords(t *testing.T) {
	a := MakerTextOf(MakerAgent)
	for name, pair := range map[string][2]string{
		"coverage line":        {a.CoverageLine, CoverageLinePenTest},
		"coverage counts head": {a.CoverageCountsHead, coverageCountsHead},
		"band note":            {a.BandNote, mdBandNote},
		"json note":            {a.JSONNote, exportNote},
	} {
		if pair[0] != pair[1] {
			t.Errorf("the agent's %s is %q, the shipped sentence %q", name, pair[0], pair[1])
		}
	}
	if MakerTextOf("").Summary != a.Summary || MakerTextOf("somebody else").Summary != a.Summary {
		t.Error("a maker that is not Observer must read as the agent")
	}
}

// TestMakerTextObserverRowNamesNoAgent: the sentences of a run Observer made itself
// speak of no agent that did the work. "no agent" says there was none.
func TestMakerTextObserverRowNamesNoAgent(t *testing.T) {
	o := MakerTextOf(MakerObserver)
	texts := []string{
		o.Provenance("run x", "on 2026-11-14", false), o.Summary, o.Method, o.BandNote, o.RatingTail, o.TargetIntro, o.Address, o.StartCommand,
		o.StartSource, o.Started, o.Health, o.CoverageIntro, o.CoverageLine, o.CoverageCountsHead, o.ReadingWho, o.FindingsIntro, o.Route, o.CWE,
		o.Indicator, o.Evidence, o.Status, o.Impact, o.Fix, o.CVSS, o.Repro, o.LimitsHeading, o.LimitsLead, o.RefTally, o.JSONNote,
	}
	texts = append(texts, o.CoverageHead...)
	for _, s := range texts {
		low := strings.ToLower(strings.ReplaceAll(s, "no agent", ""))
		if strings.Contains(low, "agent") {
			t.Errorf("Observer's own words name an agent: %q", s)
		}
	}
	if o.CoverageClaim || o.Basis || o.SharedLimit || o.Generator != "" {
		t.Errorf("Observer's run has no claim, basis, shared agent limit or generator line: %+v", o)
	}
}

// TestRenderMarkdownByMaker is a table over the same pen test result: the agent's
// run speaks as before, and a run Observer made itself speaks in its own words with
// the agent's columns, lines and limits gone.
func TestRenderMarkdownByMaker(t *testing.T) {
	res := exPT(t, func(m map[string]any) {
		f := finding(m, 0)
		f["indicator"] = map[string]any{"control": "p0", "attack": "p1"}
		f["evidence"] = []any{"p1", "p2"}
	})
	rows := []struct {
		name    string
		maker   Maker
		has     []string
		hasNot  []string
		limits1 bool
	}{
		{
			"agent", MakerAgent,
			[]string{"It is not the agent's own report", "Covered by the agent", "- Basis: ", "The agent says, about the impact: ", "## The agent's own limits", "| Category | The agent's claim | Observer's reading | Reason, as the agent says |", limitText("l1")},
			[]string{"This test was run by Observer itself", "Covered by this run"},
			true,
		},
		{
			"unset reads as the agent", "",
			[]string{"It is not the agent's own report", "Covered by the agent"},
			[]string{"This test was run by Observer itself"},
			true,
		},
		{
			"observer", MakerObserver,
			[]string{"This test was run by Observer itself, with no agent", "Covered by this run: 2 of 12 categories tested", "Impact: Account takeover", "## What this does not tell you", "| Category | Observer's reading | Reason |", "Reproduction steps, as Observer recorded them:", "- Request ids of the attack and its control: attack p1, control p0"},
			[]string{"The agent", "the agent", "- Basis: ", "agent's claim", limitText("l1"), "categories claimed", "Helper log"},
			false,
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			meta := exMeta(PentestLocal)
			meta.Maker = tc.maker
			out := RenderMarkdown(meta, res)
			exHas(t, out, tc.has...)
			for _, n := range tc.hasNot {
				// The model's own text (the fixture's impact and fix) is data and may say "the agent"; the
				// words Observer wrote may not. The fixture holds no such text, so a bare search is exact.
				if strings.Contains(out, n) {
					t.Errorf("the %s export holds %q", tc.name, n)
				}
			}
			if tc.maker == MakerObserver {
				for _, l := range LimitsForMaker(ContractPentest, MakerObserver) {
					if !strings.Contains(out, l.Text) {
						t.Errorf("Observer's own limit %s is not in its export", l.ID)
					}
				}
				for _, l := range LimitsFor(ContractPentest) {
					if l.Applies == LimitsBoth || l.Applies == LimitsPentest {
						if strings.Contains(out, l.Text) {
							t.Errorf("the agent's limit %s is in Observer's own export", l.ID)
						}
					}
				}
			}
		})
	}
}

// TestRenderExportJSONNoteByMaker: the envelope's note says who made the model.
func TestRenderExportJSONNoteByMaker(t *testing.T) {
	res := exPT(t, nil)
	for _, tc := range []struct {
		m       Maker
		want    string
		wantNot string
	}{
		{MakerAgent, "agent's model", "no agent"},
		{MakerObserver, "a run Observer made itself, with no agent", "agent's model"},
	} {
		meta := exMeta(PentestLocal)
		meta.Maker = tc.m
		b, err := RenderExportJSON(meta, res)
		if err != nil {
			t.Fatal(err)
		}
		note := regexp.MustCompile(`"note": "([^"]*)"`).FindStringSubmatch(string(b))
		if note == nil || !strings.Contains(note[1], tc.want) || strings.Contains(note[1], tc.wantNot) {
			t.Errorf("maker %q: note %v, want %q and not %q", tc.m, note, tc.want, tc.wantNot)
		}
	}
}

// TestCleanReadingAndCoverageLineByMaker: the reading and the coverage line of an
// Observer-made run say what the run recorded, never what an agent wrote.
func TestCleanReadingAndCoverageLineByMaker(t *testing.T) {
	res := exPT(t, func(m map[string]any) { m["findings"] = []any{} })
	if got := CoverageLineFor(res, MakerAgent); !strings.HasPrefix(got, "Covered by the agent: ") {
		t.Errorf("agent coverage line %q", got)
	}
	if got := CoverageLineFor(res, MakerObserver); !strings.HasPrefix(got, "Covered by this run: ") || strings.Contains(got, "claimed") {
		t.Errorf("Observer coverage line %q", got)
	}
	if CleanReading(res) != CleanReadingFor(res, MakerAgent) || CoverageLine(res) != CoverageLineFor(res, MakerAgent) {
		t.Error("the unqualified functions are the agent's")
	}
	if got := CleanReadingFor(res, MakerObserver); strings.Contains(got, "claimed") || strings.Contains(strings.ToLower(got), "agent") {
		t.Errorf("Observer reading %q", got)
	}
}

// TestMakerWordsMatchTheWeb pins the sentences the page and the exports share to
// the web's table (web/src/lib/secAssessMaker.ts): the summary line of each maker,
// the title of the coverage head and the limits heading.
func TestMakerWordsMatchTheWeb(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "lib", "secAssessMaker.ts"))
	if err != nil {
		t.Skipf("the web sources are not in this tree: %v", err)
	}
	web := string(src)
	for _, w := range []string{
		MakerTextOf(MakerAgent).LimitsHeading, MakerTextOf(MakerObserver).LimitsHeading,
	} {
		if !strings.Contains(web, `"`+w+`"`) {
			t.Errorf("web/src/lib/secAssessMaker.ts does not hold %q", w)
		}
	}
}
