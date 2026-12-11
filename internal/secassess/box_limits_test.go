package secassess

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// TestBoxScanLimitsSayWhatTheCopyNeverHeld: the sentences every box report and plan carry about what a
// static scan does not show include that git history is not scanned, that files left out of the copy
// are not scanned and that files in a language the rules do not cover are copied but not looked at.
// Each names its subject plainly, and none reads as a clearance.
func TestBoxScanLimitsSayWhatTheCopyNeverHeld(t *testing.T) {
	if !slices.Contains(BoxScanLimits, BoxLimitHistory) || !slices.Contains(BoxScanLimits, BoxLimitLeftOut) || !slices.Contains(BoxScanLimits, BoxLimitNoRules) {
		t.Fatalf("BoxScanLimits lacks the history, the left-out or the no-rules sentence:\n%s", strings.Join(BoxScanLimits, "\n"))
	}
	for _, c := range []struct {
		name, line string
		must       []string
	}{
		{"git history", BoxLimitHistory, []string{"Git history is not scanned", "earlier commit"}},
		{"left-out files", BoxLimitLeftOut, []string{"left out of the copy are not scanned", "ignore rules", "links", "size limit", "hold secrets"}},
		{"files in a language the rules do not cover", BoxLimitNoRules, []string{"language the rules do not cover", "copied but not looked at"}},
	} {
		for _, want := range c.must {
			if !strings.Contains(c.line, want) {
				t.Errorf("%s sentence %q lacks %q", c.name, c.line, want)
			}
		}
	}
	// The older sentences stay, and the closing one (a finding is a flag) is still last.
	if got := BoxScanLimits[len(BoxScanLimits)-1]; !strings.HasPrefix(got, "Every finding is a flag") {
		t.Errorf("the last sentence is %q", got)
	}
	if BoxScanLimits[0] == "" || len(BoxScanLimits) != 7 {
		t.Errorf("BoxScanLimits has %d sentences, want the 4 older ones and the 3 about what the copy never held or the rules never looked at", len(BoxScanLimits))
	}
	if BoxLimitNoRules != "Files in a language the rules do not cover are copied but not looked at." {
		t.Errorf("the no-rules sentence is %q", BoxLimitNoRules)
	}
	// No clearance word (the shared list), the same screen the rest of the box words pass.
	banned := rdBannedPattern(t)
	for _, l := range BoxScanLimits {
		if m := banned.FindString(l); m != "" {
			t.Errorf("%q reads as a clearance (%q)", l, m)
		}
	}
}

// TestBoxReportCarriesTheScanLimits: report.md lists every sentence of BoxScanLimits under "What this
// does not show", for a run that found something and for one that reported nothing.
func TestBoxReportCarriesTheScanLimits(t *testing.T) {
	now := time.Now()
	for _, steps := range [][]BoxStepResult{
		{{Step: BoxSecrets, Status: BoxStatusNoneReported}},
		{{Step: BoxSAST, Status: BoxStatusFound, Findings: []BoxFinding{boxTestFinding(1)}}},
	} {
		md := BoxReportMarkdown(BoxDoc{RunID: "run", Project: "demo", Files: 3, Bytes: 1024, Started: now, Ended: now, BoxesDeleted: true, Steps: steps}, nil)
		_, tail, ok := strings.Cut(md, "## What this does not show\n")
		if !ok {
			t.Fatalf("the report has no \"What this does not show\" section:\n%s", md)
		}
		for _, l := range BoxScanLimits {
			if !strings.Contains(tail, "- "+l+"\n") {
				t.Errorf("the report's limits section lacks %q:\n%s", l, tail)
			}
		}
	}
}
