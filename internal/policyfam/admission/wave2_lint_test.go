package admission

import (
	"strings"
	"testing"
	"time"
)

// TestOrderLintRefusesUnknownID is the order lint (gap row B15) on both
// families: an id no criterion has, an id named twice and an empty entry are
// fatal; a full or partial order of real ids is accepted; chain with nothing
// to chain is advisory.
func TestOrderLintRefusesUnknownID(t *testing.T) {
	crit := []CriterionInput{
		{ID: "a", Type: "jailbreak", Decision: "deny"},
		{ID: "b", Type: "pii", Action: "redact", Decision: "flag"},
	}
	cases := []struct {
		name  string
		order []string
		want  string // "" = no fatal finding
	}{
		{"full order", []string{"b", "a"}, ""},
		{"partial order", []string{"b"}, ""},
		{"unknown id", []string{"b", "zz"}, `order names "zz", which is not a criterion id`},
		{"duplicate id", []string{"a", "a"}, `order names "a" twice`},
		{"empty entry", []string{" "}, "order has an empty entry"},
	}
	for _, c := range cases {
		t.Run("input/"+c.name, func(t *testing.T) {
			issues := Lint(PolicyInput{Mode: "enforce", Criteria: crit, Order: c.order})
			checkFatal(t, issues, c.want)
		})
		t.Run("output/"+c.name, func(t *testing.T) {
			body := OutputBodyV1{Mode: "enforce", Order: c.order, Criteria: []OutputCriterionBodyV1{
				{ID: "a", Type: "pii", Decision: "deny"},
				{ID: "b", Type: "secrets", Action: "redact", Decision: "flag"},
			}}
			checkFatal(t, LintOutput(body), c.want)
		})
	}
	// chain with no rewriting criterion: advisory only.
	issues := Lint(PolicyInput{Mode: "enforce", Chain: true, Criteria: crit[:1]})
	if HasFatal(issues) || !issueContains(issues, chainNote) {
		t.Fatalf("chain without a rewrite: %+v", issues)
	}
	// Order and chain compile through and hash only when set.
	plain, err := Compile(PolicyInput{Mode: "enforce", Criteria: crit})
	if err != nil {
		t.Fatal(err)
	}
	ordered, err := Compile(PolicyInput{Mode: "enforce", Criteria: crit, Order: []string{" b ", "a"}, Chain: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ordered.Order, ",") != "b,a" || !ordered.Chain || ordered.Hash == plain.Hash {
		t.Fatalf("ordered spec = %+v (plain hash %s)", ordered, plain.Hash)
	}
	if got := OrderedIndexes([]string{"a", "b", "c"}, []string{"c", "zz", "a", "c"}); !equalInts(got, []int{2, 0, 1}) {
		t.Fatalf("OrderedIndexes = %v", got)
	}
}

func checkFatal(t *testing.T, issues []Issue, want string) {
	t.Helper()
	if want == "" {
		if HasFatal(issues) {
			t.Fatalf("unexpected fatal: %+v", issues)
		}
		return
	}
	for _, i := range issues {
		if i.Fatal && strings.Contains(i.Message, want) {
			return
		}
	}
	t.Fatalf("issues = %+v, want a fatal %q", issues, want)
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestSchemaValidationBufferAllOnly is the lint and compile half of N4: a
// schema is refused unless hold is buffer_all ("only buffer_all can check a
// whole body before release"), its JSON must be in the supported subset, and
// on_invalid is refuse or flag. The engine half is in internal/obs/admission.
func TestSchemaValidationBufferAllOnly(t *testing.T) {
	const schema = `{"type":"object","required":["answer"],"properties":{"answer":{"type":"string","maxLength":5}},"additionalProperties":false}`
	for _, hold := range []string{"", "pass", "hold_chars", "part_complete"} {
		body := `{"mode":"enforce","hold":"` + hold + `"` + map[bool]string{true: `,"hold_chars":8`}[hold == "hold_chars"] +
			`,"schema":{"json":` + schema + `},"criteria":[{"id":"p","type":"pii","decision":"deny"}]}`
		if _, _, err := CompileOutputBody([]byte(body), 1<<16); err == nil || !strings.Contains(err.Error(), "only buffer_all can check a whole body before release") {
			t.Errorf("hold %q: compile = %v, want the buffer_all refusal", hold, err)
		}
	}
	good := `{"mode":"enforce","hold":"buffer_all","schema":{"json":` + schema + `,"on_invalid":"flag"},"criteria":[{"id":"p","type":"pii","decision":"deny"}]}`
	spec, _, err := CompileOutputBody([]byte(good), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Hold != OutputHoldBufferAll || spec.Schema == nil || spec.Schema.OnInvalid != OutputSchemaFlag || len(spec.Schema.JSON) == 0 {
		t.Fatalf("spec = %+v", spec)
	}
	bad := map[string]string{
		"unsupported keyword": `{"type":"string","pattern":"^a"}`,
		"$ref":                `{"$ref":"#/defs/x"}`,
		"bad type":            `{"type":"text"}`,
		"negative count":      `{"type":"string","maxLength":-1}`,
		"empty enum":          `{"enum":[]}`,
		"not an object":       `[1,2]`,
	}
	for name, js := range bad {
		body := `{"mode":"enforce","hold":"buffer_all","schema":{"json":` + js + `}}`
		if _, _, err := CompileOutputBody([]byte(body), 1<<16); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	if _, _, err := CompileOutputBody([]byte(`{"mode":"enforce","hold":"buffer_all","schema":{"json":{},"on_invalid":"retry"}}`), 1<<16); err == nil {
		t.Error("unknown on_invalid compiled")
	}
	// The validator over the subset.
	s, err := CompileOutputJSONSchema([]byte(schema))
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]bool{
		`{"answer":"yes"}`:            true,
		` {"answer":"no"} `:           true,
		`{"answer":"too long"}`:       false,
		`{}`:                          false,
		`{"answer":"ok","extra":1}`:   false,
		`{"answer":3}`:                false,
		`not json`:                    false,
		`{"answer":"ok"} {"again":1}`: false,
	} {
		ok, problem := s.Validate(body)
		if ok != want {
			t.Errorf("Validate(%s) = %v %q, want %v", body, ok, problem, want)
		}
		if !ok && (strings.Contains(problem, "too long") || strings.Contains(problem, "extra")) {
			t.Errorf("problem %q carries response content", problem)
		}
	}
	if got := strings.Join(OutputSchemaKeywords(), ","); !strings.Contains(got, "additionalProperties") || strings.Contains(got, "pattern") {
		t.Fatalf("keywords = %s", got)
	}
}

// TestOutputGuardFieldsLint is the lint table of the wave-2 output guard
// fields (hold, hold_chars, check_timeout_ms) and their compiled defaults.
func TestOutputGuardFieldsLint(t *testing.T) {
	crit := `,"criteria":[{"id":"t","type":"dangerous_actions","decision":"deny"}]}`
	bad := map[string]string{
		"unknown hold":           `{"mode":"enforce","hold":"some"` + crit,
		"hold_chars missing N":   `{"mode":"enforce","hold":"hold_chars"` + crit,
		"hold_chars too large":   `{"mode":"enforce","hold":"hold_chars","hold_chars":70000` + crit,
		"N without hold_chars":   `{"mode":"enforce","hold":"part_complete","hold_chars":4` + crit,
		"timeout too large":      `{"mode":"enforce","check_timeout_ms":30001` + crit,
		"negative timeout":       `{"mode":"enforce","check_timeout_ms":-1` + crit,
		"dangerous_actions text": `{"mode":"enforce","criteria":[{"id":"t","type":"dangerous_actions","target":"text","decision":"deny"}]}`,
	}
	for name, raw := range bad {
		if _, _, err := CompileOutputBody([]byte(raw), 1<<16); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	spec, _, err := CompileOutputBody([]byte(`{"mode":"enforce"`+crit), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Hold != OutputHoldPartComplete || spec.CheckTimeout != DefaultOutputCheckTimeout || spec.HoldChars != 0 ||
		spec.Criteria[0].Target != OutputTargetToolCalls {
		t.Fatalf("defaults = %+v", spec)
	}
	spec, _, err = CompileOutputBody([]byte(`{"mode":"enforce","hold":"hold_chars","hold_chars":12,"check_timeout_ms":500`+crit), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Hold != OutputHoldChars || spec.HoldChars != 12 || spec.CheckTimeout != 500*time.Millisecond {
		t.Fatalf("set = %+v", spec)
	}
	body, _ := DecodeOutputBody([]byte(`{"mode":"enforce","hold":"pass"`+crit), 1<<16)
	if issues := LintOutput(body); HasFatal(issues) || !issueContains(issues, "may already have reached the app") {
		t.Fatalf("hold pass lint = %+v", issues)
	}
	// An existing wave-1 body keeps its canonical bytes and hash.
	const w1 = `{"mode":"observe","criteria":[{"id":"x","type":"pii","decision":"flag"}]}`
	_, canon, err := CompileOutputBody([]byte(w1), 1<<16)
	if err != nil || string(canon) != w1 {
		t.Fatalf("wave-1 canonical = %s, %v", canon, err)
	}
}
