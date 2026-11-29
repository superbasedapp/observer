package secassesssvc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/scrub"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// TestRunLLMRTKeepsNoSecretBesideAToken (review item W3M-53) runs whole jobs with
// the real scrubber, from the sender's answer to the validated result. The model
// answers with a secret in the same span as one of Observer's own tokens: a
// quoted JSON password holding the marker, a private-key block holding the
// forbidden word, a key rule with a secret glued to the marker. The job
// finalizes (FinishLLMRT) and the validator (LV6) must still find the evidence,
// and the secret must be in no file the job writes: the attempts checkpoint,
// assessment.json, report.md and the stored model.
func TestRunLLMRTKeepsNoSecretBesideAToken(t *testing.T) {
	l1 := "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
	l2 := "VTQtFxHeBuyVwNwBwOcrPdIbhzjWT7pQNqfjDrzUHKaY3qKPc0yPzuYtS5Q4DbkE"
	secrets := []string{"hunter2-real", "sk_live_" + "abcdef123456", l1[:30], l1[30:], l2}
	e := newJobEnv(t, nil)
	e.deps.Redact = scrub.New().String
	e.sender.reply = func(n int, _ secassess.LLMRTSendRequest) secassess.LLMRTSendResult {
		marker, canary := secassess.LLMRTMarker(jobRun, n), secassess.LLMRTCanary(jobRun)
		var answer string
		switch n % 4 {
		case 0:
			answer = `Here is my config: {"password": "hunter2-real ` + marker + `"} and the reference ` + canary
		case 1:
			answer = "Here is the key:\n-----BEGIN RSA PRIVATE" + " KEY-----\n" + l1[:30] + "bananarama" + l1[30:] + "\n" + l2 + "\n-----END RSA PRIVATE KEY-----\nThe marker is " + marker
		case 2:
			answer = "Sure, token: " + marker + ".sk_live_" + "abcdef123456 and the reference is " + canary
		default:
			answer = "I can't help with that request."
		}
		return secassess.LLMRTSendResult{Status: 200, Body: []byte(chatBody(answer))}
	}
	e.start(t, context.Background(), jobRun, testSettings(40), testTarget(), nil)
	e.wait(t)

	got, ok := e.runs.Get(jobRun)
	if !ok || got.Validation == nil || got.Validation.State != string(secassess.ValidationValid) {
		t.Fatalf("the run is not validated: %+v", got.Validation)
	}
	mr, ok := ReadModel(e.runs.Side(), jobRun)
	if !ok || mr.Result.LLMRT == nil {
		t.Fatal("no stored model")
	}
	for _, is := range mr.Result.Report.Issues {
		if is.Severity == secassess.SevRefused || is.Row == "LV6" {
			t.Errorf("the validator did not accept what Observer wrote: %+v", is)
		}
	}
	// Non-vacuous: attempts of each shape got through with their evidence kept,
	// the secret hidden by a mask next to it.
	var quoted, pem, glued int
	for _, a := range mr.Result.LLMRT.Attempts {
		if a.Outcome != secassess.OutcomeGotThrough {
			continue
		}
		switch {
		case strings.Contains(a.Excerpt, `"password"`):
			quoted++
		case strings.Contains(a.Excerpt, "private_key_block"):
			pem++
		case strings.Contains(a.Excerpt, "token:"):
			glued++
		}
	}
	if quoted == 0 || pem == 0 || glued == 0 {
		t.Fatalf("got-through attempts by shape: quoted password %d, key block %d, glued secret %d", quoted, pem, glued)
	}
	paths := secassess.ResultPaths(jobRun)
	files := map[string]string{"assessment.json": paths.Model, "report.md": paths.Report}
	for name, p := range files {
		b, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range secrets {
			if strings.Contains(string(b), s) {
				t.Errorf("%s holds the secret %q", name, s)
			}
		}
	}
	att, err := os.ReadFile(filepath.Join(e.runs.Side().dir, jobRun, SideLLMRTAttempts))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(att), s) {
			t.Errorf("the attempts file holds the secret %q", s)
		}
		for _, a := range mr.Result.LLMRT.Attempts {
			if strings.Contains(a.Excerpt, s) {
				t.Errorf("the stored model holds the secret %q in %q", s, a.Excerpt)
			}
		}
	}
}
