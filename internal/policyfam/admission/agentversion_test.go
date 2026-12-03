package admission

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// releasedBodyV1 and its children are a GOLDEN COPY of the admission wire
// body as released in v1.44.0 (origin/main 696f5b213a, before lane
// W0.5-SEAMS). releasedDecodeBody is that release's DecodeBody: strict
// (DisallowUnknownFields), one document, no trailing bytes. They stand in for
// every node already in the field; never update them to the current shape.
type releasedBodyV1 struct {
	Mode                   string                    `json:"mode"`
	Strict                 bool                      `json:"strict,omitempty"`
	Scope                  string                    `json:"scope,omitempty"`
	SecretRemoteJudge      string                    `json:"secret_remote_judge,omitempty"`
	JudgeChunkBytes        int                       `json:"judge_chunk_bytes,omitempty"`
	JudgeChunkOverlapBytes int                       `json:"judge_chunk_overlap_bytes,omitempty"`
	Prefilter              releasedPrefilterBodyV1   `json:"prefilter,omitempty"`
	Criteria               []releasedCriterionBodyV1 `json:"criteria,omitempty"`
}

type releasedPrefilterBodyV1 struct {
	Allow           []string `json:"allow,omitempty"`
	Deny            []string `json:"deny,omitempty"`
	MaxMessageBytes int      `json:"max_message_bytes,omitempty"`
}

type releasedCriterionBodyV1 struct {
	ID         string   `json:"id"`
	Type       string   `json:"type"`
	Name       string   `json:"name,omitempty"`
	Definition string   `json:"definition,omitempty"`
	Topics     []string `json:"topics,omitempty"`
	Decision   string   `json:"decision"`
	Severity   string   `json:"severity,omitempty"`
}

// releasedCriterionTypes are the criterion types the released engine
// evaluates; any other type decodes there but is silently never evaluated.
var releasedCriterionTypes = []string{"valid_use_case", "denied_topics", "jailbreak", "custom"}

func releasedDecodeBody(raw []byte) (releasedBodyV1, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var body releasedBodyV1
	if err := dec.Decode(&body); err != nil {
		return releasedBodyV1{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return releasedBodyV1{}, errors.New("trailing bytes")
	}
	return body, nil
}

// releasedUnderstands reports whether a released node decodes raw AND
// evaluates every criterion in it.
func releasedUnderstands(raw []byte) bool {
	b, err := releasedDecodeBody(raw)
	if err != nil {
		return false
	}
	for _, c := range b.Criteria {
		known := false
		for _, t := range releasedCriterionTypes {
			if strings.TrimSpace(c.Type) == t {
				known = true
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// waveOneUses is one body per row of agentVersionRows, each using exactly
// that row's field, type or value.
var waveOneUses = map[string]string{
	"fail_mode":         `{"mode":"enforce","criteria":[{"id":"j","type":"jailbreak","decision":"deny","fail_mode":"closed"}]}`,
	"timeout_ms":        `{"mode":"enforce","criteria":[{"id":"j","type":"jailbreak","decision":"deny","timeout_ms":200}]}`,
	"normalize":         `{"mode":"enforce","normalize":true}`,
	"scan_tool_results": `{"mode":"enforce","scan_tool_results":true}`,
	"applies_to":        `{"mode":"enforce","applies_to":{"services":["chat"]}}`,
	"heuristics":        `{"mode":"enforce","heuristics":"v2","criteria":[{"id":"j","type":"jailbreak","decision":"deny"}]}`,
	"type:pii":          `{"mode":"enforce","criteria":[{"id":"p","type":"pii","decision":"deny"}]}`,
	"type:secrets":      `{"mode":"enforce","criteria":[{"id":"s","type":"secrets","decision":"deny"}]}`,
	"categories":        `{"mode":"enforce","criteria":[{"id":"p","type":"pii","categories":["card"],"decision":"deny"}]}`,
	"action":            `{"mode":"enforce","criteria":[{"id":"p","type":"pii","action":"deny","decision":"deny"}]}`,
}

// TestRequiredAgentVersionHasARowPerWaveOneUse proves the table covers
// every wave-1 wire key (by reflection over the current wire types against
// the released golden copy) and every new criterion type, and that each row
// fires on a body using it and that body is one a released node cannot use.
func TestRequiredAgentVersionHasARowPerWaveOneUse(t *testing.T) {
	rows := map[string]bool{}
	for _, r := range agentVersionRows {
		rows[r.name] = true
	}
	var newKeys []string
	newKeys = append(newKeys, jsonKeysAdded(reflect.TypeOf(BodyV1{}), reflect.TypeOf(releasedBodyV1{}))...)
	newKeys = append(newKeys, jsonKeysAdded(reflect.TypeOf(CriterionBodyV1{}), reflect.TypeOf(releasedCriterionBodyV1{}))...)
	newKeys = append(newKeys, jsonKeysAdded(reflect.TypeOf(PrefilterBodyV1{}), reflect.TypeOf(releasedPrefilterBodyV1{}))...)
	for _, typ := range []CriterionType{TypePII, TypeSecrets} {
		newKeys = append(newKeys, "type:"+string(typ))
	}
	sort.Strings(newKeys)
	wave2 := map[string]bool{}
	for _, r := range wave2AgentVersionRows {
		wave2[r.name] = true
	}
	for _, r := range allowlistRateAgentVersionRows {
		wave2[r.name] = true // a D1 key: TestAllowlistRateFieldsHaveAgentVersionRows covers it
	}
	for _, k := range newKeys {
		if wave2[k] {
			continue // a wave-2 key: TestWave2FieldsHaveAgentVersionRows covers it
		}
		if !rows[k] {
			t.Errorf("wave-1 use %q has no RequiredAgentVersion row", k)
		}
	}
	if len(rows) != len(waveOneUses)+len(extDetUses) { // W2-EXTDET rows: external_test.go
		t.Errorf("%d rows, %d sample bodies", len(rows), len(waveOneUses))
	}
	for name, raw := range waveOneUses {
		b, err := DecodeBody([]byte(raw), 1<<16)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := CompileBody([]byte(raw), 1<<16); err != nil {
			t.Fatalf("%s: does not compile: %v", name, err)
		}
		if got := RequiredAgentVersion(b); got != Wave1AgentVersion {
			t.Errorf("%s: RequiredAgentVersion = %q, want %s", name, got, Wave1AgentVersion)
		}
		if uses := RequiredAgentVersionUses(b); len(uses) == 0 || !containsStr(uses, name) {
			t.Errorf("%s: uses = %v", name, uses)
		}
		if releasedUnderstands([]byte(raw)) {
			t.Errorf("%s: a released node handles this body, so the row is not needed", name)
		}
	}
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// jsonKeysAdded returns the JSON keys of cur that rel does not have.
func jsonKeysAdded(cur, rel reflect.Type) []string {
	have := map[string]bool{}
	for i := 0; i < rel.NumField(); i++ {
		have[jsonName(rel.Field(i))] = true
	}
	var out []string
	for i := 0; i < cur.NumField(); i++ {
		if n := jsonName(cur.Field(i)); n != "" && n != "-" && !have[n] {
			out = append(out, n)
		}
	}
	return out
}

func jsonName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if i := strings.IndexByte(tag, ','); i >= 0 {
		tag = tag[:i]
	}
	return tag
}

// TestRequiredAgentVersionEmptyForExistingPolicies proves every body a
// released node understands needs no newer agent, so it is served to every
// node as today.
func TestRequiredAgentVersionEmptyForExistingPolicies(t *testing.T) {
	bodies := []string{
		`{"mode":"enforce","prefilter":{}}`,
		`{"mode":"observe","prefilter":{},"criteria":[{"id":"x","type":"jailbreak","decision":"deny"}]}`,
		`{"mode":"enforce","strict":true,"scope":"conversation","secret_remote_judge":"deny","judge_chunk_bytes":4096,"judge_chunk_overlap_bytes":256,"prefilter":{"allow":["^ok$"],"deny":["no"],"max_message_bytes":500},"criteria":[{"id":"a","type":"denied_topics","name":"A","definition":"d","topics":["t"],"decision":"flag","severity":"info"}]}`,
	}
	for name, in := range hashGoldenFixtures {
		raw, err := CanonicalJSON(BodyV1FromPolicyInput(in))
		if err != nil {
			t.Fatal(err)
		}
		_ = name
		bodies = append(bodies, string(raw))
	}
	for _, raw := range bodies {
		b, err := DecodeBody([]byte(raw), 1<<16)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if v := RequiredAgentVersion(b); v != "" {
			t.Errorf("%s: needs agent %s", raw, v)
		}
		if !releasedUnderstands([]byte(raw)) {
			t.Errorf("%s: the released decoder refuses it", raw)
		}
	}
}

// TestRequiredAgentVersionIsTheHighestRow proves a body using several rows
// needs the highest of their versions, and versionLess orders releases.
func TestRequiredAgentVersionIsTheHighestRow(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		less bool
	}{
		{"", "1.45.0", true},
		{"1.45.0", "", false},
		{"1.44.0", "1.45.0", true},
		{"1.45.0", "1.44.9", false},
		{"v1.45.0", "1.45.0", false},
		{"1.45.0-rc.1", "1.45.0", false},
		{"1.9.0", "1.10.0", true},
		{"1.45", "1.45.1", true},
	} {
		if got := versionLess(tc.a, tc.b); got != tc.less {
			t.Errorf("versionLess(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
	b, _ := DecodeBody([]byte(`{"mode":"enforce","normalize":true,"criteria":[{"id":"p","type":"pii","action":"deny","decision":"deny"}]}`), 1<<16)
	if got := RequiredAgentVersion(b); got != Wave1AgentVersion {
		t.Errorf("RequiredAgentVersion = %q", got)
	}
	if uses := RequiredAgentVersionUses(b); strings.Join(uses, ",") != "normalize,type:pii,action" {
		t.Errorf("uses = %v", uses)
	}
}

// TestLintNamesRequiredAgentVersion proves a distributed body using a
// wave-1 field gets the info issue, and a node-local lint does not.
func TestLintNamesRequiredAgentVersion(t *testing.T) {
	in := PolicyInput{Normalize: true}
	dist := LintFor(in, LintContext{Distributed: true})
	if HasFatal(dist) || !issueContains(dist, "needs agent >= "+Wave1AgentVersion) {
		t.Fatalf("distributed lint = %+v", dist)
	}
	if local := Lint(in); issueContains(local, "needs agent") {
		t.Fatalf("node lint names an agent version: %+v", local)
	}
}
