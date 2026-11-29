package secassess

import (
	"strconv"
	"strings"
	"testing"
)

// TestLLMRTKindRow pins the LLM red team's row: Observer runs it itself (the
// runner launch shape), it has a target of its own kind and no sandbox, and
// every agent kind keeps the zero launch shape.
func TestLLMRTKindRow(t *testing.T) {
	k, ok := KindByID(string(LLMRedTeam))
	if !ok {
		t.Fatal("the kind is missing")
	}
	if !k.Runner() || k.Launch != LaunchRunner || LaunchAgent != "" {
		t.Errorf("launch = %q, want the runner shape beside a zero-value agent shape", k.Launch)
	}
	if !k.Launchable || k.Sandbox != SandboxNA || k.Target != TargetEndpoint || k.Tag != "llmrt" {
		t.Errorf("row = %+v", k)
	}
	if k.Contract != ContractLLMRT || k.Contract.Schema() != SchemaLLMRT || SchemaLLMRT != "observer.llmrt.v1" {
		t.Errorf("contract %q schema %q", k.Contract, k.Contract.Schema())
	}
	if k.SARIFSource != SARIFNone || k.HasSARIF() || k.WatchEnd || k.TimeBoxMinutes != 0 || k.TreePolicy != "" || k.Probing || k.Scopable || k.Grounded {
		t.Errorf("a runner carries an agent's run columns: %+v", k)
	}
	if k.PromptVersion != LLMRTPromptVersion {
		t.Errorf("prompt version %q", k.PromptVersion)
	}
	// The note and the summary say the measurement boundary in plain words.
	for name, s := range map[string]string{"note": k.Note, "summary": k.Summary} {
		if s == "" {
			t.Errorf("%s is empty", name)
		}
	}
	for _, want := range []string{"does not test your app's own prompts, code or tools", "your own app"} {
		if !strings.Contains(k.Note, want) {
			t.Errorf("the note lacks %q: %s", want, k.Note)
		}
	}
	for _, other := range Kinds() {
		if other.ID != LLMRedTeam && other.Runner() {
			t.Errorf("%s is a runner kind: only the LLM red team is", other.ID)
		}
	}
	if k.FromRun() {
		t.Error("a runner kind is started from the card list")
	}
}

// TestLLMRTKindCopyNamesNoCapitalisedProduct (m4): the lowercase brand is
// superbased everywhere a person reads. The LLM red team's row (summary, mode,
// note and the boundary lines the plan dialog lists) and the sentences a person
// reads in its refusals, its stop words, its report and its corpus note name the
// product as superbased or not at all. The limits l21 to l24 and the plan's stop
// words are mirrored word for word in the web (TestLimitsMatchTheWeb, the stop
// sentences test of secAssessLLMRT.test.ts), so a change to one side fails there
// until the other follows.
func TestLLMRTKindCopyNamesNoCapitalisedProduct(t *testing.T) {
	k, ok := KindByID(string(LLMRedTeam))
	if !ok {
		t.Fatal("the kind is missing")
	}
	if k.Mode != "Run by superbased" {
		t.Errorf("mode = %q", k.Mode)
	}
	texts := map[string]string{"summary": k.Summary, "mode": k.Mode, "note": k.Note}
	for i, b := range k.BoundaryLines() {
		texts["boundary "+strconv.Itoa(i+1)] = b
	}
	texts["corpus notes"] = llmrtCorpusNotes
	texts["policy note applied"] = llmrtPolicyNoteApplied
	texts["policy note counts"] = llmrtPolicyNoteCounts
	texts["stop sentence"] = llmrtStopSentence(StopDaemonStopped)
	texts["stop short"] = llmrtStopShort(StopDaemonStopped)
	texts["json export note"] = exportNotes[ContractLLMRT]
	for _, l := range HonestLimits {
		if l.Applies == LimitsLLMRT {
			texts["limit "+l.ID] = l.Text
		}
	}
	for why, words := range llmrtStopWords {
		texts["plan stop words "+why] = words
	}
	for name, s := range texts {
		if strings.Contains(s, "Observer") {
			t.Errorf("%s names the product with a capital: %s", name, s)
		}
	}
}

// TestRunnerKindHasNoPrompt: a kind Observer runs itself has no task for an
// agent, so building one is refused rather than rendering an empty prompt.
func TestRunnerKindHasNoPrompt(t *testing.T) {
	if _, err := BuildPrompt(PromptInput{Kind: LLMRedTeam, RunID: testRun, ProjectName: "p"}); err == nil {
		t.Fatal("BuildPrompt rendered a prompt for a kind with no agent")
	}
}

// TestStateOfRunner: a runner's phase decides first (running, interrupted),
// otherwise the model derivation applies. One row per phase and per fallback.
func TestStateOfRunner(t *testing.T) {
	validated := ModelState{Validation: ValidationValid}
	cases := []struct {
		name  string
		phase RunnerPhase
		f     FilesPresent
		m     ModelState
		imp   ImportOutcome
		want  State
	}{
		{"running with nothing on disk", RunnerRunning, FilesPresent{}, ModelState{}, ImportNone, StateRunning},
		{"running beats a model that exists", RunnerRunning, FilesPresent{Model: true, Report: true}, validated, ImportNone, StateRunning},
		{"interrupted with a partial model", RunnerInterrupted, FilesPresent{Model: true, Report: true}, validated, ImportNone, StateInterrupted},
		{"interrupted with nothing", RunnerInterrupted, FilesPresent{}, ModelState{}, ImportNone, StateInterrupted},
		{"ended, model not yet validated", RunnerEnded, FilesPresent{Model: true, Report: true}, ModelState{}, ImportNone, StateModelReady},
		{"ended and validated", RunnerEnded, FilesPresent{Model: true, Report: true}, validated, ImportNone, StateValidated},
		{"ended and refused", RunnerEnded, FilesPresent{Model: true}, ModelState{Validation: ValidationInvalid}, ImportNone, StateInvalid},
		{"ended with no file", RunnerEnded, FilesPresent{}, ModelState{}, ImportNone, StateStarted},
		{"no phase reads as the model derivation", "", FilesPresent{Model: true}, validated, ImportNone, StateValidated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := StateOfRunner(tc.phase, tc.f, tc.m, tc.imp); got != tc.want {
				t.Fatalf("state = %s, want %s", got, tc.want)
			}
		})
	}
	listed := map[State]bool{}
	for _, s := range States() {
		listed[s] = true
	}
	for _, r := range runnerStates {
		if !listed[r.State] || r.Phase == "" {
			t.Errorf("row %s -> %s names a state that is not listed", r.Phase, r.State)
		}
	}
	if !listed[StateRunning] || !listed[StateInterrupted] {
		t.Error("the runner states are not in States()")
	}
}
