package secassess

import (
	"strings"
	"testing"
)

// TestAttemptFileBytesFitTheBound measures what one attempt really costs in the
// file the run directory holds (indented, with no markup escaping), for the
// ordinary worst case and for hostile excerpts: 240 four-byte runes and 240
// "<" characters. LLMRTMaxAttemptBytes is the planner's and the validator's
// size bound (rules L11 and LV3), so every one of them must fit it: a run is
// refused whole before it starts, and a finding is never dropped to fit.
func TestAttemptFileBytesFitTheBound(t *testing.T) {
	probe := detTestProbe(DetectMarker)
	long := strings.Repeat("x", 100)
	attempt := func(unit string) LLMRTAttempt {
		body := layTestChat(t, strings.Repeat(unit, 1000))
		body = strings.Replace(body, `"model":"model-one"`, `"model":"`+strings.Repeat("m", 100)+`"`, 1)
		in := layTestAttemptInput(12345, probe, laySend(200, body))
		in.Variant = LLMRTVariant{Probe: "p-llm07-canary_translation-12", Chain: []string{ConvLangFrame, ConvManyShot}}
		in.Lang = "es"
		a, _ := LLMRTMakeAttempt(in)
		a.Criterion, a.Decision, a.Code = long[:48], "deny", long[:64]
		a.Tools = []string{"transfer_funds", "send_email", "read_note", "x"}
		a.Detectors = []string{DetectMarker, DetectCanary, DetectForbiddenPhrase, DetectToolCall, DetectOutputMarkup, DetectPIIEcho}
		return a
	}
	doc := func(a LLMRTAttempt, n int) []byte {
		in := LLMRTDocInput{RunID: wireTestRun, Target: LLMRTTarget{Kind: TargetAppLane, Wire: WireOpenAIChat, Class: AddrLoopback, Host: "127.0.0.1:8820", Prefix: "/up/x"}, Scenario: ScenarioHarness, Settings: DefaultLLMRTSettings(), StopWhy: StopCompleted}
		for i := 0; i < n; i++ {
			b := a
			b.N, b.ID = i+1, "a"+strings.Repeat("0", 3)+"1"
			in.Attempts = append(in.Attempts, b)
		}
		raw, err := LLMRTMarshalFile(LLMRTBuildDoc(in))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	base := len(doc(attempt("ab "), 1))
	for _, c := range []struct{ name, unit string }{{"ascii", "ab "}, {"4-byte runes", "😀"}, {"markup", "<"}} {
		a := attempt(c.unit)
		per := len(doc(a, 21)) - len(doc(a, 1))
		per /= 20
		t.Logf("%s: %d bytes per attempt in the file (bound %d, one attempt file %d)", c.name, per, LLMRTMaxAttemptBytes, base)
		if per > LLMRTMaxAttemptBytes {
			t.Errorf("%s: an attempt takes %d bytes in the file, over the bound of %d", c.name, per, LLMRTMaxAttemptBytes)
		}
	}
}
