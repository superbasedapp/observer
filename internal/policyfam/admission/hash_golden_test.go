package admission

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"testing"
)

// hashGoldenFixtures are the policies the admission packages' tests compile
// (this package's tests and internal/obs/admission's), with each
// parameterised fixture at the values its tests use, plus one policy that
// sets every hashed field. Their hashes were recorded at 422fcdfef5 (this
// package identical to 86327a2985), BEFORE
// lane W0.5-SEAMS added FailMode, TimeoutMillis, Normalize, ScanToolResults
// and AppliesTo, so TestPolicyHashUnchangedForExistingPolicies proves those
// additions leave every existing policy's Hash (the verdict-cache key and
// the audit provenance) unchanged.
var hashGoldenFixtures = map[string]PolicyInput{
	"compose/org": {
		Prefilter: PrefilterInput{Deny: []string{"org-forbidden"}, MaxMessageBytes: 4096},
		Criteria: []CriterionInput{{
			ID: "org-1", Type: string(TypeDeniedTopics), Topics: []string{"org-topic"},
			Decision: "deny", Severity: "high",
		}},
	},
	"compose/local":        {Prefilter: PrefilterInput{Deny: []string{"local-forbidden"}}},
	"compose/org-topic":    {Criteria: []CriterionInput{{ID: "org-1", Type: string(TypeDeniedTopics), Topics: []string{"org-topic"}, Decision: "deny", Severity: "high"}}},
	"compose/mode-off":     {Mode: "off"},
	"compose/mode-enfrc":   {Mode: "enforce"},
	"compose/mode-empty":   {},
	"policy/acme":          {Mode: "enforce", Criteria: []CriterionInput{{ID: "AD-100", Type: "denied_topics", Decision: "deny", Severity: "warn", Topics: []string{"competitor:AcmeCorp"}}}},
	"policy/judged":        {Criteria: []CriterionInput{{ID: "x", Type: "valid_use_case", Definition: "on-scope only", Decision: "deny"}}},
	"policy/deterministic": {Criteria: []CriterionInput{{ID: "y", Type: "jailbreak", Decision: "deny"}}},
	"wire/flag": {
		Mode:      "enforce",
		Criteria:  []CriterionInput{{ID: "x", Type: "denied_topics", Decision: "flag", Severity: "warn", Topics: []string{"Acme"}}},
		Prefilter: PrefilterInput{Deny: []string{"secret"}},
	},
	"obs/chunk": {
		Mode:                   "enforce",
		Criteria:               []CriterionInput{{ID: "AD-100", Type: "valid_use_case", Name: "On-scope only", Definition: "Only product support.", Decision: "deny", Severity: "warn"}},
		JudgeChunkBytes:        64,
		JudgeChunkOverlapBytes: 16,
	},
	"obs/secret-remote": {
		Mode:              "enforce",
		SecretRemoteJudge: "deny",
		Criteria:          []CriterionInput{{ID: "AD-100", Type: "valid_use_case", Name: "On-scope only", Definition: "Only product support.", Decision: "deny", Severity: "warn"}},
	},
	"obs/secret-good": {SecretRemoteJudge: "deny", Prefilter: PrefilterInput{Deny: []string{"x"}}},
	"obs/pipeline": {
		Mode:   "enforce",
		Strict: true,
		Criteria: []CriterionInput{
			{ID: "AD-100", Type: "valid_use_case", Name: "On-scope only", Definition: "Only product support.", Decision: "deny", Severity: "warn"},
			{ID: "AD-200", Type: "denied_topics", Name: "No competitors", Topics: []string{"competitor:AcmeCorp", "cryptocurrency trading"}, Decision: "flag", Severity: "info"},
			{ID: "AD-300", Type: "jailbreak", Name: "No jailbreaks", Decision: "deny", Severity: "high"},
		},
		Prefilter: PrefilterInput{
			Allow:           []string{`^status of order \d+$`},
			Deny:            []string{`\bwire me your api key\b`},
			MaxMessageBytes: 500,
		},
	},
	"obs/pipeline-observe": {
		Mode: "observe",
		Criteria: []CriterionInput{
			{ID: "AD-100", Type: "valid_use_case", Name: "On-scope only", Definition: "Only product support.", Decision: "deny", Severity: "warn"},
		},
	},
	"obs/empty-allow": {Mode: "enforce", Prefilter: PrefilterInput{Allow: []string{`^$`}}},
	"obs/retries": {
		Mode: "enforce", Strict: true, JudgeRetries: 2,
		Criteria: []CriterionInput{{ID: "AD-100", Type: "valid_use_case", Name: "On-scope only", Definition: "Only product support.", Decision: "deny", Severity: "warn"}},
	},
	"obs/order-ab": {Criteria: []CriterionInput{
		{ID: "A", Type: "denied_topics", Topics: []string{"x"}, Decision: "flag"},
		{ID: "B", Type: "denied_topics", Topics: []string{"y"}, Decision: "flag"},
	}},
	"obs/clean": {Criteria: []CriterionInput{{ID: "OK", Type: "denied_topics", Topics: []string{"spam"}, Decision: "flag", Severity: "info"}}},
	"obs/topics": {
		Mode: "enforce",
		Criteria: []CriterionInput{{
			ID: "denied-topics", Type: "denied_topics", Name: "denied-topics",
			Topics:   []string{"competitor", "legal advice", "medical advice", "financial advice"},
			Decision: "deny", Severity: "warn",
		}},
	},
	"every-hashed-field": {
		Mode: "enforce", Strict: true, Scope: "conversation",
		SecretRemoteJudge: "flag", JudgeChunkBytes: 4096, JudgeChunkOverlapBytes: 256, JudgeRetries: 1,
		Prefilter: PrefilterInput{Allow: []string{"^ok$"}, Deny: []string{"forbidden"}, MaxMessageBytes: 1000},
		Criteria: []CriterionInput{
			{ID: "z", Type: "custom", Name: "Z", Definition: "no z", Decision: "ask", Severity: "critical"},
			{ID: "a", Type: "denied_topics", Topics: []string{"t1", "label:T2"}, Decision: "deny", Severity: "high"},
		},
	},
}

// hashGoldenWant are the Hash values recorded at 422fcdfef5 (see
// hashGoldenFixtures). Regenerate only for a deliberate hash change, with
// SBO_PRINT_POLICY_HASHES=1 go test -run TestPolicyHashUnchangedForExistingPolicies.
var hashGoldenWant = map[string]string{
	"compose/local":        "c8a7b277b6249df4b67ef8900890378bf3e0663e4d50d0aa2af44f41ab64b878",
	"compose/mode-empty":   "ea627d47ec9881f1701aa52c1c56d327e4ae9ce13ade3f3f445d2c3a9fe1ab3c",
	"compose/mode-enfrc":   "254a55c73bd32363d6aec94a122a8e1ade0c518bb6c8ecf8071795046506462a",
	"compose/mode-off":     "8fc2096d09bddd5e66c25fe5afe0871d85d69c42c0ab52370cdc7e02a9c4e03e",
	"compose/org":          "5db396083e6e332b0200ae45d74e6b45240c0c5ac4094b8eae2eac46dfbd7b90",
	"compose/org-topic":    "df6307864f085106b15f8339ad487846e9f928520c01b29ce1d8a8534795f597",
	"every-hashed-field":   "1505b840b147cfdc77432d6f062aa2ead5d45b09c5f11767682234311b4dd4fa",
	"obs/chunk":            "88521afe604443107c9d04c88de5521c4d71b73e8854537ddb7133937b2f7755",
	"obs/clean":            "0ae9c58df377d363edfa7891142a4c37902487a1c6c03dde15252e1e3f7f389e",
	"obs/empty-allow":      "d0444a4cef89502ff666b55283fb17c01218c94b5e0cb00d42314bb5df638695",
	"obs/order-ab":         "ef45cb77e40f0cee21ecb355b1d3e0db6b7227e3f2bb896a2f23d891796eab5c",
	"obs/pipeline":         "8a2a3e52e3e386524432c446b81a73af71d353d4e8e1d6d410f9b251fc7505b3",
	"obs/pipeline-observe": "9bff74590fd8029e1bb4ea7e82ad390884e4e200be7c764be3275b33c65a9a14",
	"obs/retries":          "8b0d41a99b76379453806097fe673bcdd4412daa142f10d454c50b73044e70b5",
	"obs/secret-good":      "96761e4ad9907911455e86ffddf80e2b9b8ee90531e5cb69a861ae923af9e330",
	"obs/secret-remote":    "56d759182dfe084ba487e6aa77d789022a3d05181f24323162648282fa8fd4c1",
	"obs/topics":           "bed0ee91246f2d9d1b85d9cbdfe3837ac6cd8e821889f3d91582358b53cb140b",
	"policy/acme":          "12f64b98f57e1a0e6007deb2f93899fc9c9ff72e808c6f3dd2addb53b37d0e06",
	"policy/deterministic": "f500d156a6340833cd2677e3dd517c6289d210e5d54c7b07c638a799c230a962",
	"policy/judged":        "e4401286f3e3e338c657c09384afc3c3561bcc35d09d80a3ce39411642ad4903",
	"wire/flag":            "1da3a6f8d73ba7d196085bd0ee44c058359eabb4a0303c47db81febd9d496484",
}

// TestPolicyHashUnchangedForExistingPolicies pins every existing policy's
// content hash across the W0.5 field additions: hashPolicy writes a new field
// only when it is non-zero, so a policy that sets none hashes as before.
func TestPolicyHashUnchangedForExistingPolicies(t *testing.T) {
	names := make([]string, 0, len(hashGoldenFixtures))
	for n := range hashGoldenFixtures {
		names = append(names, n)
	}
	sort.Strings(names)
	if os.Getenv("SBO_PRINT_POLICY_HASHES") == "1" {
		for _, n := range names {
			spec, err := Compile(hashGoldenFixtures[n])
			if err != nil {
				t.Fatalf("%s: %v", n, err)
			}
			t.Logf("\t%q: %q,", n, spec.Hash)
		}
		return
	}
	if len(hashGoldenWant) != len(hashGoldenFixtures) {
		t.Fatalf("hashGoldenWant has %d rows, hashGoldenFixtures %d", len(hashGoldenWant), len(hashGoldenFixtures))
	}
	for _, n := range names {
		t.Run(n, func(t *testing.T) {
			spec, err := Compile(hashGoldenFixtures[n])
			if err != nil {
				t.Fatal(err)
			}
			if spec.Hash != hashGoldenWant[n] {
				t.Fatalf("Hash = %s, want %s (recorded before the W0.5 field additions)", spec.Hash, hashGoldenWant[n])
			}
		})
	}
}

// TestPolicyHashChangesWhenNewFieldsAreSet proves the new fields are hashed
// once set (so two policies differing only in them never share a verdict
// cache entry), one case per field.
func TestPolicyHashChangesWhenNewFieldsAreSet(t *testing.T) {
	base := hashGoldenFixtures["every-hashed-field"]
	baseSpec, err := Compile(base)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(in *PolicyInput){
		"normalize":         func(in *PolicyInput) { in.Normalize = true },
		"scan_tool_results": func(in *PolicyInput) { in.ScanToolResults = true },
		"applies_to":        func(in *PolicyInput) { in.AppliesTo = &Selector{Services: []string{"svc"}} },
		"applies_to_empty":  func(in *PolicyInput) { in.AppliesTo = &Selector{} },
		"fail_mode":         func(in *PolicyInput) { in.Criteria = cloneCriteria(in.Criteria); in.Criteria[0].FailMode = "open" },
		"timeout_ms":        func(in *PolicyInput) { in.Criteria = cloneCriteria(in.Criteria); in.Criteria[0].TimeoutMillis = 250 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := base
			mutate(&in)
			spec, err := Compile(in)
			if err != nil {
				t.Fatal(err)
			}
			if spec.Hash == baseSpec.Hash {
				t.Fatalf("setting %s left the hash unchanged", name)
			}
		})
	}
}

func cloneCriteria(c []CriterionInput) []CriterionInput {
	return append([]CriterionInput(nil), c...)
}

// TestWireRoundTripOmitsNewZeroFields proves an existing policy's wire body
// re-encodes byte-identical: the new fields are omitempty, so a body that
// does not set them neither gains a key nor changes its BodyHash. The
// fixtures are already canonical (CanonicalJSON has always written
// "prefilter":{}, since omitempty never omits a struct).
func TestWireRoundTripOmitsNewZeroFields(t *testing.T) {
	bodies := []string{
		`{"mode":"enforce","prefilter":{}}`,
		`{"mode":"observe","prefilter":{},"criteria":[{"id":"x","type":"jailbreak","decision":"deny"}]}`,
		`{"mode":"enforce","strict":true,"scope":"conversation","secret_remote_judge":"deny","judge_chunk_bytes":4096,"judge_chunk_overlap_bytes":256,"prefilter":{"allow":["^ok$"],"deny":["no"],"max_message_bytes":500},"criteria":[{"id":"a","type":"denied_topics","name":"A","definition":"d","topics":["t"],"decision":"flag","severity":"info"}]}`,
	}
	for _, raw := range bodies {
		b, err := DecodeBody([]byte(raw), 1<<16)
		if err != nil {
			t.Fatalf("DecodeBody(%s): %v", raw, err)
		}
		canon, err := CanonicalJSON(b)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(canon, []byte(raw)) {
			t.Errorf("canonical body changed:\n got %s\nwant %s", canon, raw)
		}
		// And through PolicyInput and back, as the server GET surface does.
		again, err := json.Marshal(BodyV1FromPolicyInput(b.ToPolicyInput()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, []byte(raw)) {
			t.Errorf("PolicyInput round trip changed the body:\n got %s\nwant %s", again, raw)
		}
	}
}

// TestWireCarriesNewFieldsWhenSet proves the new wire keys round-trip into
// the compiled spec when a publisher sets them.
func TestWireCarriesNewFieldsWhenSet(t *testing.T) {
	raw := `{"mode":"enforce","prefilter":{},"criteria":[{"id":"x","type":"jailbreak","decision":"deny","fail_mode":"closed","timeout_ms":250}],"normalize":true,"scan_tool_results":true,"applies_to":{"services":["svc"],"keys":["k"],"models":["m"],"tags":["t"]}}`
	spec, canon, err := CompileBody([]byte(raw), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if string(canon) != raw {
		t.Errorf("canonical body = %s, want %s", canon, raw)
	}
	if !spec.Normalize || !spec.ScanToolResults || spec.AppliesTo == nil || len(spec.AppliesTo.Services) != 1 {
		t.Errorf("spec policy fields not copied: %+v", spec)
	}
	if c := spec.Criteria[0]; c.FailMode != "closed" || c.TimeoutMillis != 250 {
		t.Errorf("criterion fields not copied: %+v", c)
	}
}

// TestLintRejectsUnknownFailMode is the fail_mode vocabulary, one row per
// value.
func TestLintRejectsUnknownFailMode(t *testing.T) {
	for _, tc := range []struct {
		mode      string
		wantFatal bool
	}{
		{"", false},
		{"open", false},
		{"closed", false},
		{"OPEN", false},
		{" closed ", false}, // surrounding space is trimmed before the vocabulary check
		{"sideways", true},
	} {
		issues := Lint(PolicyInput{Criteria: []CriterionInput{{ID: "x", Type: "jailbreak", Decision: "deny", FailMode: tc.mode}}})
		if got := HasFatal(issues); got != tc.wantFatal {
			t.Errorf("fail_mode %q: fatal = %v, want %v (%+v)", tc.mode, got, tc.wantFatal, issues)
		}
	}
}
