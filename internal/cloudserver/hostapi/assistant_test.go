package hostapi

import (
	"encoding/json"
	"testing"

	pc "github.com/marmutapp/superbased-observer/internal/platformcontract"
)

func verifiedJSON(t *testing.T, v any) Answer {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Answer{Kind: AnswerVerified, Body: b}
}

// TestReadAssistant: only a verified, well-formed report is read, with the
// digest of its exact body.
func TestReadAssistant(t *testing.T) {
	t.Parallel()
	good := pc.AssistantReport{
		EnvelopeVersion: 1, ConfigEnabled: true, InForceUsable: true,
		InForce: pc.AssistantChoice{Enabled: true, Provider: "anthropic", Model: "claude-haiku-5-5", Effort: "high", Harness: "pi"},
	}
	r, ok := ReadAssistant(verifiedJSON(t, good))
	if !ok || r.Report.InForce.Model != "claude-haiku-5-5" || len(r.Digest) != 64 {
		t.Fatalf("read %+v %v", r, ok)
	}
	bad := good
	bad.InForceReason = pc.ReasonNoKey // usable with a reason breaks the contract
	for name, a := range map[string]Answer{
		"unverified":          {Kind: AnswerUnverified, Body: verifiedJSON(t, good).Body},
		"breaks the contract": verifiedJSON(t, bad),
		"not json":            {Kind: AnswerVerified, Body: []byte(`nope`)},
	} {
		if _, ok := ReadAssistant(a); ok {
			t.Errorf("%s: read", name)
		}
	}
	if req := AssistantPull(); req.Method != methodGet || req.Path != pc.PathAssistant {
		t.Fatalf("pull %+v", req)
	}
}

// TestReadAssistantProbe: the answer must name exactly the asked pair.
func TestReadAssistantProbe(t *testing.T) {
	t.Parallel()
	req, err := AssistantProbe("groq", "llama-3.3-70b-versatile")
	if err != nil || req.Method != methodPost || req.Path != pc.PathAssistantProbe {
		t.Fatalf("probe %+v: %v", req, err)
	}
	if _, err := AssistantProbe("Bad Id", "m"); err == nil {
		t.Fatal("a bad provider id was asked")
	}
	ans := pc.AssistantProbeResponse{Provider: "groq", Model: "llama-3.3-70b-versatile", Served: true}
	if p, ok := ReadAssistantProbe(verifiedJSON(t, ans), "groq", "llama-3.3-70b-versatile"); !ok || !p.Served {
		t.Fatalf("read %+v %v", p, ok)
	}
	if _, ok := ReadAssistantProbe(verifiedJSON(t, ans), "groq", "other"); ok {
		t.Fatal("an answer for another model was read")
	}
	if _, ok := ReadAssistantProbe(Answer{Kind: AnswerUnverified, Body: verifiedJSON(t, ans).Body}, "groq", "llama-3.3-70b-versatile"); ok {
		t.Fatal("an unverified answer was read")
	}
}
