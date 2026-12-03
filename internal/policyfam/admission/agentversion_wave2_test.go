package admission

import (
	"reflect"
	"sort"
	"testing"
)

// wave1BodyV1 and wave1CriterionBodyV1 are a GOLDEN COPY of the admission
// wire body as wave 1 left it (lane W1-DETECT-VOCAB): every key a wave-1
// node decodes. Never update them to the current shape.
type wave1BodyV1 struct {
	Mode                   string                 `json:"mode"`
	Strict                 bool                   `json:"strict,omitempty"`
	Scope                  string                 `json:"scope,omitempty"`
	SecretRemoteJudge      string                 `json:"secret_remote_judge,omitempty"`
	JudgeChunkBytes        int                    `json:"judge_chunk_bytes,omitempty"`
	JudgeChunkOverlapBytes int                    `json:"judge_chunk_overlap_bytes,omitempty"`
	Prefilter              PrefilterBodyV1        `json:"prefilter,omitempty"`
	Criteria               []wave1CriterionBodyV1 `json:"criteria,omitempty"`
	Normalize              bool                   `json:"normalize,omitempty"`
	ScanToolResults        bool                   `json:"scan_tool_results,omitempty"`
	AppliesTo              *SelectorBodyV1        `json:"applies_to,omitempty"`
	Heuristics             string                 `json:"heuristics,omitempty"`
}

type wave1CriterionBodyV1 struct {
	ID            string   `json:"id"`
	Type          string   `json:"type"`
	Name          string   `json:"name,omitempty"`
	Definition    string   `json:"definition,omitempty"`
	Topics        []string `json:"topics,omitempty"`
	Decision      string   `json:"decision"`
	Severity      string   `json:"severity,omitempty"`
	FailMode      string   `json:"fail_mode,omitempty"`
	TimeoutMillis int      `json:"timeout_ms,omitempty"`
	Categories    []string `json:"categories,omitempty"`
	Action        string   `json:"action,omitempty"`
}

// waveTwoUses is one body per wave-2 row, each using exactly that field.
var waveTwoUses = map[string]string{
	"order": `{"mode":"enforce","order":["b","a"],"criteria":[{"id":"a","type":"jailbreak","decision":"deny"},{"id":"b","type":"denied_topics","topics":["acme"],"decision":"deny"}]}`,
	"chain": `{"mode":"enforce","chain":true,"criteria":[{"id":"p","type":"pii","action":"redact","decision":"flag"}]}`,
}

// TestWave2FieldsHaveAgentVersionRows proves every wave-2 admission.input
// wire key (by reflection against the wave-1 golden copy) has a row under
// Wave2AgentVersion, that each row fires on a body using it, and that a
// wave-1 body needs nothing newer than wave 1.
func TestWave2FieldsHaveAgentVersionRows(t *testing.T) {
	rows := map[string]agentVersionRow{}
	for _, r := range wave2AgentVersionRows {
		if r.version != Wave2AgentVersion {
			t.Errorf("row %s is at %s, want Wave2AgentVersion %s", r.name, r.version, Wave2AgentVersion)
		}
		rows[r.name] = r
	}
	var keys []string
	keys = append(keys, jsonKeysAdded(reflect.TypeOf(BodyV1{}), reflect.TypeOf(wave1BodyV1{}))...)
	keys = append(keys, jsonKeysAdded(reflect.TypeOf(CriterionBodyV1{}), reflect.TypeOf(wave1CriterionBodyV1{}))...)
	sort.Strings(keys)
	if len(keys) == 0 {
		t.Fatal("no wave-2 wire keys found: the golden copy drifted")
	}
	d1 := map[string]bool{}
	for _, r := range allowlistRateAgentVersionRows {
		d1[r.name] = true
	}
	for _, k := range keys {
		if d1[k] {
			continue // a D1 key: TestAllowlistRateFieldsHaveAgentVersionRows covers it
		}
		if _, ok := rows[k]; !ok {
			t.Errorf("wave-2 key %q has no row in wave2AgentVersionRows", k)
		}
	}
	if len(rows) != len(waveTwoUses) {
		t.Errorf("%d rows, %d sample bodies", len(rows), len(waveTwoUses))
	}
	for name, raw := range waveTwoUses {
		b, err := DecodeBody([]byte(raw), 1<<16)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := CompileBody([]byte(raw), 1<<16); err != nil {
			t.Fatalf("%s: does not compile: %v", name, err)
		}
		if got := RequiredAgentVersion(b); versionLess(got, Wave2AgentVersion) {
			t.Errorf("%s: RequiredAgentVersion = %q, want at least %s", name, got, Wave2AgentVersion)
		}
		if uses := RequiredAgentVersionUses(b); !containsStr(uses, name) {
			t.Errorf("%s: uses = %v", name, uses)
		}
	}
	for name, raw := range waveOneUses {
		b, _ := DecodeBody([]byte(raw), 1<<16)
		for _, u := range RequiredAgentVersionUses(b) {
			if _, ok := rows[u]; ok {
				t.Errorf("wave-1 body %s fires wave-2 row %s", name, u)
			}
		}
	}
}

// wave1OutputBodyV1 is a GOLDEN COPY of the admission.output body as wave 1
// left it. Never update it to the current shape.
type wave1OutputBodyV1 struct {
	Mode      string                  `json:"mode"`
	Strict    bool                    `json:"strict,omitempty"`
	AppliesTo *SelectorBodyV1         `json:"applies_to,omitempty"`
	Criteria  []OutputCriterionBodyV1 `json:"criteria,omitempty"`
}

// waveTwoOutputUses is one admission.output body per wave-2 output row.
var waveTwoOutputUses = map[string]string{
	"hold":                   `{"mode":"enforce","hold":"buffer_all","criteria":[{"id":"p","type":"pii","decision":"deny"}]}`,
	"hold_chars":             `{"mode":"enforce","hold":"hold_chars","hold_chars":8,"criteria":[{"id":"p","type":"pii","decision":"deny"}]}`,
	"check_timeout_ms":       `{"mode":"enforce","check_timeout_ms":500,"criteria":[{"id":"p","type":"pii","decision":"deny"}]}`,
	"order":                  `{"mode":"enforce","order":["p"],"criteria":[{"id":"p","type":"pii","decision":"deny"}]}`,
	"chain":                  `{"mode":"enforce","chain":true,"criteria":[{"id":"p","type":"pii","action":"redact","decision":"flag"}]}`,
	"schema":                 `{"mode":"enforce","hold":"buffer_all","schema":{"json":{"type":"object"}}}`,
	"type:dangerous_actions": `{"mode":"enforce","criteria":[{"id":"d","type":"dangerous_actions","decision":"deny"}]}`,
}

// TestWave2OutputFieldsHaveAgentVersionRows is the admission.output half of
// the version table: every wave-2 output key and the new type has a row, a
// wave-1 output body needs Wave1AgentVersion (the family's own gate), and a
// body using a row needs Wave2AgentVersion.
func TestWave2OutputFieldsHaveAgentVersionRows(t *testing.T) {
	rows := map[string]bool{}
	for _, r := range outputAgentVersionRows {
		rows[r.name] = true
	}
	keys := jsonKeysAdded(reflect.TypeOf(OutputBodyV1{}), reflect.TypeOf(wave1OutputBodyV1{}))
	keys = append(keys, "type:"+string(TypeDangerousActions))
	for _, k := range keys {
		if !rows[k] {
			t.Errorf("wave-2 output key %q has no row", k)
		}
	}
	if len(rows) != len(waveTwoOutputUses) {
		t.Errorf("%d rows, %d sample bodies", len(rows), len(waveTwoOutputUses))
	}
	for name, raw := range waveTwoOutputUses {
		if _, _, err := CompileOutputBody([]byte(raw), 1<<16); err != nil {
			t.Fatalf("%s: does not compile: %v", name, err)
		}
		b, _ := DecodeOutputBody([]byte(raw), 1<<16)
		if got := RequiredOutputAgentVersion(b); versionLess(got, Wave2AgentVersion) {
			t.Errorf("%s: RequiredOutputAgentVersion = %s", name, got)
		}
		if !containsStr(RequiredOutputAgentVersionUses(b), name) {
			t.Errorf("%s: uses = %v", name, RequiredOutputAgentVersionUses(b))
		}
	}
	w1, _ := DecodeOutputBody([]byte(`{"mode":"observe","criteria":[{"id":"x","type":"pii","decision":"flag"}]}`), 1<<16)
	if got := RequiredOutputAgentVersion(w1); got != Wave1AgentVersion || len(RequiredOutputAgentVersionUses(w1)) != 0 {
		t.Fatalf("wave-1 output body: %s %v", got, RequiredOutputAgentVersionUses(w1))
	}
}
