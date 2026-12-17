package secupgrade

import "fmt"

// Result codes and the exact words each is shown with.
const (
	ResultSame           = "same"
	ResultAlreadyFailing = "already_failing"
	ResultBroke          = "broke"
	ResultNoTests        = "no_tests"
	ResultCouldNotRun    = "could_not_run"
)

// ResultWords are the words a result is shown with, and nothing else:
// never "safe".
var ResultWords = map[string]string{
	ResultSame:           "Build and tests gave the same result",
	ResultAlreadyFailing: "already failing before",
	ResultBroke:          "broke",
	ResultNoTests:        "nothing was proved: no tests",
	ResultCouldNotRun:    "could not run",
}

// Outcome is how one step ran.
type Outcome struct {
	Phase string `json:"phase"`
	Kind  string `json:"kind"`
	// Ran is false for a step that never started (an earlier step stopped
	// the trial, or the sandbox could not start it).
	Ran      bool `json:"ran"`
	ExitCode int  `json:"exit_code"`
	TimedOut bool `json:"timed_out,omitempty"`
	// Rerun says a failing test step was run a second time; RerunPassed
	// that the second run passed.
	Rerun       bool `json:"rerun,omitempty"`
	RerunPassed bool `json:"rerun_passed,omitempty"`
}

// Passed reports whether the step counts as passed: it ran and exited 0,
// or it was a test that failed once and passed when rerun.
func (o Outcome) Passed() bool {
	return o.Ran && !o.TimedOut && (o.ExitCode == 0 || (o.Rerun && o.RerunPassed))
}

// Verdict is a trial's result.
type Verdict struct {
	Code  string `json:"code"`
	Words string `json:"words"`
	// Reason is one plain sentence: which step decided it.
	Reason string `json:"reason"`
	// Rerun says a test step was rerun after it failed once.
	Rerun bool `json:"rerun,omitempty"`
	// FailedStep is the step whose output explains a broke or an already
	// failing result ("" otherwise).
	FailedPhase string `json:"failed_phase,omitempty"`
	FailedKind  string `json:"failed_kind,omitempty"`
}

// verdictRows are the results, walked top-down over the step outcomes: the
// first row that applies decides. setupErr is the reason the sandbox could
// not run the steps at all ("" when it could).
var verdictRows = []struct {
	code    string
	applies func(v *view) (string, *Outcome, bool)
}{
	{ResultCouldNotRun, func(v *view) (string, *Outcome, bool) {
		if v.setupErr != "" {
			return v.setupErr, nil, true
		}
		if o := v.get(PhaseBefore, KindInstall); o == nil || !o.Passed() {
			return "The project did not install before the upgrade" + failWhy(o) + ", so nothing could be compared.", o, true
		}
		for _, k := range []string{KindReset, KindApply} {
			if o := v.get(PhaseApply, k); o == nil || !o.Passed() {
				return "The new version could not be applied with the project's package manager" + failWhy(o) + ".", o, true
			}
		}
		// A commit that fails after a passing change most often means the
		// change left the files as they were: nothing was tried.
		if o := v.get(PhaseCommit, KindCommit); o != nil && o.Ran && !o.Passed() {
			return "The change could not be committed in the copy" + failWhy(o) + "; it may have left the project's files as they were.", o, true
		}
		return "", nil, false
	}},
	{ResultAlreadyFailing, func(v *view) (string, *Outcome, bool) {
		for _, k := range []string{KindBuild, KindTest} {
			if o := v.get(PhaseBefore, k); o != nil && !o.Passed() {
				return "The " + k + " step failed before the upgrade" + failWhy(o) + ", so the upgrade could not be judged by it.", o, true
			}
		}
		return "", nil, false
	}},
	{ResultBroke, func(v *view) (string, *Outcome, bool) {
		for _, k := range []string{KindInstall, KindBuild, KindTest} {
			if o := v.get(PhaseAfter, k); o != nil && !o.Passed() {
				return "The " + k + " step passed before the upgrade and failed after it" + failWhy(o) + ".", o, true
			}
		}
		return "", nil, false
	}},
	{ResultNoTests, func(v *view) (string, *Outcome, bool) {
		if v.get(PhaseBefore, KindTest) == nil {
			return "The project installed and built the same before and after the upgrade, but it has no test step, so nothing was proved about its behaviour.", nil, true
		}
		return "", nil, false
	}},
	{ResultSame, func(v *view) (string, *Outcome, bool) {
		return "The install, build and test steps passed before and after the upgrade.", nil, true
	}},
}

// failWhy names how a step failed, for a reason sentence.
func failWhy(o *Outcome) string {
	switch {
	case o == nil:
		return ""
	case !o.Ran:
		return " (it did not run)"
	case o.TimedOut:
		return " (it timed out)"
	case o.Rerun:
		return fmt.Sprintf(" (exit code %d, and again when rerun)", o.ExitCode)
	default:
		return fmt.Sprintf(" (exit code %d)", o.ExitCode)
	}
}

type view struct {
	setupErr string
	steps    []Outcome
}

func (v *view) get(phase, kind string) *Outcome {
	for i := range v.steps {
		if v.steps[i].Phase == phase && v.steps[i].Kind == kind {
			return &v.steps[i]
		}
	}
	return nil
}

// Classify reads a trial's step outcomes into its result. setupErr is the
// reason the steps could not be run at all ("" when they ran); a step left
// out of the plan (an empty build or test) is absent from steps.
func Classify(setupErr string, steps []Outcome) Verdict {
	v := &view{setupErr: setupErr, steps: steps}
	rerun := false
	for _, o := range steps {
		rerun = rerun || o.Rerun
	}
	for _, row := range verdictRows {
		reason, o, ok := row.applies(v)
		if !ok {
			continue
		}
		out := Verdict{Code: row.code, Words: ResultWords[row.code], Reason: reason, Rerun: rerun}
		if o != nil && (row.code == ResultBroke || row.code == ResultAlreadyFailing || row.code == ResultCouldNotRun) {
			out.FailedPhase, out.FailedKind = o.Phase, o.Kind
		}
		if rerun && row.code != ResultCouldNotRun && (o == nil || !o.Rerun) {
			out.Reason += " A test step failed once and was run a second time."
		}
		return out
	}
	return Verdict{Code: ResultCouldNotRun, Words: ResultWords[ResultCouldNotRun], Reason: "No result could be read."}
}

// ShouldRerun says a step's failure gets one more run: a test step that ran
// to the end and failed (not a timeout), so a flaky test does not read as a
// change.
func ShouldRerun(kind string, ran, timedOut bool, exitCode int) bool {
	return kind == KindTest && ran && !timedOut && exitCode != 0
}
