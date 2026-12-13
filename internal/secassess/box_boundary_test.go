package secassess

import (
	"fmt"
	"strings"
	"testing"
)

// boxBoundaryAllText is the box kind's own words the plan dialog and the card show
// before a person ticks the files leave: the summary, the note and the boundary lines.
func boxBoundaryAllText(t *testing.T) (summary, note, boundary string) {
	t.Helper()
	k, ok := KindByID(string(BoxAssessment))
	if !ok {
		t.Fatal("the box kind is missing")
	}
	return k.Summary, k.Note, strings.Join(k.BoundaryLines(), "\n")
}

// boxStepDisclosure is what the boundary must say about a step the plan offers, beyond
// the table-derived words the test builds for every step: a step added to the table with
// no row here fails TestBoxBoundaryCoversEveryOfferedStep, so a new step cannot ship with
// words that never heard of it.
var boxStepDisclosure = map[BoxStep][]string{
	BoxSAST:    {"code rules"},
	BoxSCA:     {"dependency check", "vulnerability data"},
	BoxIaC:     {"infrastructure code check"},
	BoxSecrets: {"secret detectors", "this machine"},
	BoxTests:   {"tests", "run the project's own code"},
	BoxDAST:    {"app scan", "scanned from inside"},
	BoxReview:  {"model review", "the provider you pick", "placeholder", "opinion"},
}

// boxWherePhrase is the phrase the boundary uses for each place a step can run.
var boxWherePhrase = map[BoxWhere]string{
	BoxInScanBox:   "scan box",
	BoxInRunBox:    "run box",
	BoxInReviewBox: "review box",
	BoxOnDaemon:    "this machine",
}

// TestBoxBoundaryCoversEveryOfferedStep: the boundary the plan dialog lists says, for
// every step the plan offers, what that step does with the project's files. It is built
// from the live step table, the extra host table and the review limits, so a new step, a
// new host or a changed limit fails here until the words are written (the old words said
// only "a box with no network ... the scanner never runs your code", true of two steps
// out of seven).
func TestBoxBoundaryCoversEveryOfferedStep(t *testing.T) {
	_, _, boundary := boxBoundaryAllText(t)
	low := strings.ToLower(boundary)
	for _, s := range BoxSteps() {
		needs, ok := boxStepDisclosure[s.ID]
		if !ok {
			t.Errorf("step %q is offered but the boundary words have no row for it: add what it does with the files to boxBoundary and to boxStepDisclosure", s.ID)
			continue
		}
		where, ok := boxWherePhrase[s.Where]
		if !ok {
			t.Errorf("step %q runs in %q, a place the boundary has no phrase for", s.ID, s.Where)
			continue
		}
		needs = append([]string{where}, needs...)
		if s.Engine != "" {
			needs = append(needs, s.Engine)
		}
		for _, want := range needs {
			if !strings.Contains(low, strings.ToLower(want)) {
				t.Errorf("the boundary says nothing of %q for step %q:\n%s", want, s.ID, boundary)
			}
		}
		// A step that runs the project's code says so in as many words.
		if s.RunsCode() && !strings.Contains(low, "run the project's own code") {
			t.Errorf("step %q runs the project's code and the boundary does not say so", s.ID)
		}
	}
	if len(boxStepDisclosure) != len(BoxSteps()) {
		t.Errorf("boxStepDisclosure has %d rows for %d steps", len(boxStepDisclosure), len(BoxSteps()))
	}
}

// TestBoxBoundaryNamesEveryHostAndLimit: every extra host, every git host and the review's
// limits are in the boundary as the tables hold them.
func TestBoxBoundaryNamesEveryHostAndLimit(t *testing.T) {
	_, _, boundary := boxBoundaryAllText(t)
	for _, h := range BoxExtraHosts() {
		if !strings.Contains(boundary, h.Host) {
			t.Errorf("the boundary does not name the extra host %s", h.Host)
		}
	}
	for _, h := range BoxGitHosts {
		if !strings.Contains(boundary, h) {
			t.Errorf("the boundary does not name the git host %s", h)
		}
	}
	for _, want := range []string{
		fmt.Sprintf("at most %d files", BoxReviewMaxFiles),
		fmt.Sprintf("%d KiB of text", BoxReviewMaxBytes>>10),
	} {
		if !strings.Contains(boundary, want) {
			t.Errorf("the boundary does not carry the review limit %q", want)
		}
	}
	// A repository run's fetch box and the leftover list are part of what is said.
	for _, want := range []string{"fetch box", "leftover list", "read back", "deleted"} {
		if !strings.Contains(boundary, want) {
			t.Errorf("the boundary lacks %q", want)
		}
	}
}

// TestBoxWordsSayNoNetworkOfTheScanBoxOnly: the only box with no network is the scan box.
// Every sentence of the box kind's own words that says "no network" names the scan box in
// that sentence, so a reader of one line is never told that a run, fetch or review box
// has none; and no sentence claims the whole run reaches no network.
func TestBoxWordsSayNoNetworkOfTheScanBoxOnly(t *testing.T) {
	summary, note, boundary := boxBoundaryAllText(t)
	for name, text := range map[string]string{"summary": summary, "note": note, "boundary": boundary} {
		for _, sentence := range strings.FieldsFunc(text, func(r rune) bool { return r == '.' || r == '\n' }) {
			low := strings.ToLower(sentence)
			if strings.Contains(low, "no network") && !strings.Contains(low, "scan box") {
				t.Errorf("%s: %q says no network without naming the scan box", name, strings.TrimSpace(sentence))
			}
		}
	}
	if !strings.Contains(boundary, "The scan box has no network") {
		t.Errorf("the boundary does not say the scan box has no network:\n%s", boundary)
	}
}

// TestBoxWordsNameNoBackend: the kind's words are the same for every sandbox row (the
// backend is named by the plan, not here).
func TestBoxWordsNameNoBackend(t *testing.T) {
	summary, note, boundary := boxBoundaryAllText(t)
	low := strings.ToLower(summary + note + boundary)
	for _, banned := range []string{"sandhold", "modal", "daytona", "e2b", "docker sandbox"} {
		if strings.Contains(low, banned) {
			t.Errorf("the kind's words name a backend: %q", banned)
		}
	}
}
