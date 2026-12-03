package admission

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// wave2BodyV1 is a GOLDEN COPY of the admission.input wire body as wave 2
// left it, before the apps-seam D1 fields. Never update it to the current
// shape.
type wave2BodyV1 struct {
	Mode                   string            `json:"mode"`
	Strict                 bool              `json:"strict,omitempty"`
	Scope                  string            `json:"scope,omitempty"`
	SecretRemoteJudge      string            `json:"secret_remote_judge,omitempty"`
	JudgeChunkBytes        int               `json:"judge_chunk_bytes,omitempty"`
	JudgeChunkOverlapBytes int               `json:"judge_chunk_overlap_bytes,omitempty"`
	Prefilter              PrefilterBodyV1   `json:"prefilter,omitempty"`
	Criteria               []CriterionBodyV1 `json:"criteria,omitempty"`
	Normalize              bool              `json:"normalize,omitempty"`
	ScanToolResults        bool              `json:"scan_tool_results,omitempty"`
	AppliesTo              *SelectorBodyV1   `json:"applies_to,omitempty"`
	Heuristics             string            `json:"heuristics,omitempty"`
	Order                  []string          `json:"order,omitempty"`
	Chain                  bool              `json:"chain,omitempty"`
}

// allowlistRateUses is one body per D1 row, each using exactly that field.
var allowlistRateUses = map[string]string{
	"allow": `{"mode":"enforce","allow":{"models":["gpt-5*"],"providers":["openai"]}}`,
	"rate":  `{"mode":"enforce","rate":{"per_instance":{"requests":10,"window_seconds":60}}}`,
}

// TestAllowlistRateFieldsHaveAgentVersionRows proves every D1 wire key (by
// reflection against the wave-2 golden copy) has a row under
// AllowlistRateAgentVersion, each row fires on its sample body, and that
// body compiles and passes the publish gate.
func TestAllowlistRateFieldsHaveAgentVersionRows(t *testing.T) {
	rows := map[string]bool{}
	for _, r := range allowlistRateAgentVersionRows {
		if r.version != AllowlistRateAgentVersion {
			t.Errorf("row %s at %s, want %s", r.name, r.version, AllowlistRateAgentVersion)
		}
		rows[r.name] = true
	}
	keys := jsonKeysAdded(reflect.TypeOf(BodyV1{}), reflect.TypeOf(wave2BodyV1{}))
	sort.Strings(keys)
	if len(keys) == 0 {
		t.Fatal("no D1 wire keys found: the golden copy drifted")
	}
	for _, k := range keys {
		if !rows[k] {
			t.Errorf("D1 key %q has no row in allowlistRateAgentVersionRows", k)
		}
	}
	if len(rows) != len(allowlistRateUses) {
		t.Errorf("%d rows, %d sample bodies", len(rows), len(allowlistRateUses))
	}
	for name, raw := range allowlistRateUses {
		b, err := DecodeBody([]byte(raw), 1<<16)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := CompileBody([]byte(raw), 1<<16); err != nil {
			t.Fatalf("%s: does not compile: %v", name, err)
		}
		if err := PublishProblem([]byte(raw), 1<<16); err != nil {
			t.Errorf("%s: publish gate: %v", name, err)
		}
		if got := RequiredAgentVersion(b); got != AllowlistRateAgentVersion {
			t.Errorf("%s: RequiredAgentVersion = %q, want %s", name, got, AllowlistRateAgentVersion)
		}
		if uses := RequiredAgentVersionUses(b); !containsStr(uses, name) {
			t.Errorf("%s: uses = %v", name, uses)
		}
	}
}

// TestAllowRateBodyRoundTrip pins the wire <-> PolicyInput mapping and that
// Compile carries the fields into the spec.
func TestAllowRateBodyRoundTrip(t *testing.T) {
	raw := `{"mode":"enforce","allow":{"models":["gpt-5*","claude-opus-5-5"],"providers":["openai","anthropic"]},"rate":{"per_instance":{"requests":5,"window_seconds":30}}}`
	b, err := DecodeBody([]byte(raw), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if back := BodyV1FromPolicyInput(b.ToPolicyInput()); !reflect.DeepEqual(back, b) {
		t.Fatalf("round trip = %+v, want %+v", back, b)
	}
	canon, err := CanonicalJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"mode":"enforce","prefilter":{},` + raw[len(`{"mode":"enforce",`):]; string(canon) != want {
		t.Errorf("canonical = %s", canon)
	}
	spec, _, err := CompileBody([]byte(raw), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Allow == nil || len(spec.Allow.Models) != 2 || len(spec.Allow.Providers) != 2 {
		t.Errorf("spec.Allow = %+v", spec.Allow)
	}
	if spec.RatePerInstance == nil || *spec.RatePerInstance != (InstanceRate{Requests: 5, WindowSeconds: 30}) {
		t.Errorf("spec.RatePerInstance = %+v", spec.RatePerInstance)
	}
}

// TestAllowRateHashOnlyWhenSet proves a body without the D1 fields hashes as
// before and that each field changes the hash.
func TestAllowRateHashOnlyWhenSet(t *testing.T) {
	base := PolicyInput{Mode: "enforce", Prefilter: PrefilterInput{MaxMessageBytes: 10}}
	withAllow := base
	withAllow.Allow = &AllowList{Models: []string{"m"}}
	withRate := base
	withRate.RatePerInstance = &InstanceRate{Requests: 1, WindowSeconds: 1}
	h := map[string]string{"base": hashPolicy(base), "allow": hashPolicy(withAllow), "rate": hashPolicy(withRate)}
	if h["base"] == h["allow"] || h["base"] == h["rate"] || h["allow"] == h["rate"] {
		t.Errorf("hashes not distinct: %v", h)
	}
	empty := base
	empty.Allow, empty.RatePerInstance = nil, nil
	if hashPolicy(empty) != h["base"] {
		t.Error("nil D1 fields changed the hash")
	}
}

// TestAllowRatePublishGate is the D1 validation table.
func TestAllowRatePublishGate(t *testing.T) {
	cases := []struct {
		name, body string
		wantErr    string // "" = accepted
	}{
		{"models glob", `{"mode":"enforce","allow":{"models":["gpt-5*"]}}`, ""},
		{"star alone", `{"mode":"enforce","allow":{"providers":["*"]}}`, ""},
		{"empty allow is advisory", `{"mode":"enforce","allow":{}}`, ""},
		{"blank model", `{"mode":"enforce","allow":{"models":[" "]}}`, "allow.models: empty entry"},
		{"inner star model", `{"mode":"enforce","allow":{"models":["gpt-*-mini"]}}`, "allow.models: entry"},
		{"inner star provider", `{"mode":"enforce","allow":{"providers":["*ai"]}}`, "allow.providers: entry"},
		{"rate ok", `{"mode":"enforce","rate":{"per_instance":{"requests":1,"window_seconds":86400}}}`, ""},
		{"rate zero requests", `{"mode":"enforce","rate":{"per_instance":{"requests":0,"window_seconds":60}}}`, "requests must be at least 1"},
		{"rate zero window", `{"mode":"enforce","rate":{"per_instance":{"requests":1,"window_seconds":0}}}`, "window_seconds must be"},
		{"rate window too long", `{"mode":"enforce","rate":{"per_instance":{"requests":1,"window_seconds":86401}}}`, "window_seconds must be"},
		{"rate without per_instance", `{"mode":"enforce","rate":{}}`, "rate has no per_instance"},
		{"unknown rate key", `{"mode":"enforce","rate":{"global":{"requests":1}}}`, "unknown field"},
		{"unknown allow key", `{"mode":"enforce","allow":{"tools":["x"]}}`, "unknown field"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := PublishProblem([]byte(c.body), 1<<16)
			switch {
			case c.wantErr == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
				t.Errorf("err = %v, want containing %q", err, c.wantErr)
			}
		})
	}
}
