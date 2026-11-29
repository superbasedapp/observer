package mcpaccess

import (
	"encoding/json"
	"strings"
	"testing"
)

func f64(v float64) *float64 { return &v }

// TestArgsPredicateKinds is one table row per operator (gap row C2): each
// operator holds on a matching argument and fails on a non-matching one.
func TestArgsPredicateKinds(t *testing.T) {
	args := json.RawMessage(`{"repo":{"owner":"acme","name":"web"},"branch":"release/1.2","count":7,"labels":["a","b","c"],"flag":true,"files":["x.go","y.go"]}`)
	cases := []struct {
		name string
		pred ArgPredicate
		want bool
	}{
		{"eq string holds", ArgPredicate{Path: "repo.owner", Op: ArgEquals, Value: json.RawMessage(`"acme"`)}, true},
		{"eq string differs", ArgPredicate{Path: "repo.owner", Op: ArgEquals, Value: json.RawMessage(`"evil"`)}, false},
		{"eq number is numeric", ArgPredicate{Path: "count", Op: ArgEquals, Value: json.RawMessage(`7.0`)}, true},
		{"eq object is canonical", ArgPredicate{Path: "repo", Op: ArgEquals, Value: json.RawMessage(`{"name":"web", "owner":"acme"}`)}, true},
		{"eq bool", ArgPredicate{Path: "flag", Op: ArgEquals, Value: json.RawMessage(`true`)}, true},
		{"in holds", ArgPredicate{Path: "repo.name", Op: ArgIn, Values: []json.RawMessage{json.RawMessage(`"api"`), json.RawMessage(`"web"`)}}, true},
		{"in misses", ArgPredicate{Path: "repo.name", Op: ArgIn, Values: []json.RawMessage{json.RawMessage(`"api"`)}}, false},
		{"prefix holds", ArgPredicate{Path: "branch", Op: ArgPrefix, Prefix: "release/"}, true},
		{"prefix misses", ArgPredicate{Path: "branch", Op: ArgPrefix, Prefix: "main"}, false},
		{"prefix on a number is false", ArgPredicate{Path: "count", Op: ArgPrefix, Prefix: "7"}, false},
		{"regex is anchored and holds", ArgPredicate{Path: "branch", Op: ArgRegex, Pattern: `release/[0-9]+\.[0-9]+`}, true},
		{"regex is anchored (no partial match)", ArgPredicate{Path: "branch", Op: ArgRegex, Pattern: `release`}, false},
		{"array index path", ArgPredicate{Path: "files.1", Op: ArgEquals, Value: json.RawMessage(`"y.go"`)}, true},
		{"range holds", ArgPredicate{Path: "count", Op: ArgRange, Min: f64(1), Max: f64(10)}, true},
		{"range above max", ArgPredicate{Path: "count", Op: ArgRange, Max: f64(5)}, false},
		{"range below min", ArgPredicate{Path: "count", Op: ArgRange, Min: f64(8)}, false},
		{"range on a string is false", ArgPredicate{Path: "branch", Op: ArgRange, Min: f64(0)}, false},
		{"size of an array", ArgPredicate{Path: "labels", Op: ArgSize, Max: f64(3)}, true},
		{"size of an array over max", ArgPredicate{Path: "labels", Op: ArgSize, Max: f64(2)}, false},
		{"size of a string (bytes)", ArgPredicate{Path: "branch", Op: ArgSize, Min: f64(11), Max: f64(11)}, true},
		{"size of an object (keys)", ArgPredicate{Path: "repo", Op: ArgSize, Max: f64(2)}, true},
		{"size of a number is false", ArgPredicate{Path: "count", Op: ArgSize, Max: f64(100)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := ValidateArgPredicate(c.pred); err != nil {
				t.Fatalf("predicate does not validate: %v", err)
			}
			got, why := ArgsHold([]ArgPredicate{c.pred}, args)
			if got != c.want {
				t.Fatalf("ArgsHold = %v (%s), want %v", got, why, c.want)
			}
		})
	}
	seen := map[ArgOp]bool{}
	for _, c := range cases {
		seen[c.pred.Op] = true
	}
	for _, op := range ArgOps {
		if !seen[op] {
			t.Errorf("operator %s has no case", op)
		}
	}
}

// TestMissingArgumentIsFalse: a predicate over an argument the call does
// not carry, or arguments that are absent, malformed or oversize, is
// FALSE - never an error that allows.
func TestMissingArgumentIsFalse(t *testing.T) {
	pred := []ArgPredicate{{Path: "repo.owner", Op: ArgEquals, Value: json.RawMessage(`"acme"`)}}
	inputs := map[string]json.RawMessage{
		"absent key":          json.RawMessage(`{"repo":{"name":"web"}}`),
		"scalar mid-path":     json.RawMessage(`{"repo":"acme"}`),
		"no arguments":        nil,
		"null arguments":      json.RawMessage(`null`),
		"malformed":           json.RawMessage(`{"repo":`),
		"array at the root":   json.RawMessage(`[{"repo":{"owner":"acme"}}]`),
		"oversize arguments":  json.RawMessage(`{"repo":{"owner":"acme"},"pad":"` + strings.Repeat("x", maxArgArgumentsBytes) + `"}`),
		"index out of range":  json.RawMessage(`{"repo":{"owner":"acme"}}`),
		"leading-zero index":  json.RawMessage(`{"repo":{"owner":"acme"}}`),
		"negated size absent": json.RawMessage(`{}`),
	}
	paths := map[string][]ArgPredicate{
		"index out of range":  {{Path: "files.3", Op: ArgEquals, Value: json.RawMessage(`"x"`)}},
		"leading-zero index":  {{Path: "files.01", Op: ArgEquals, Value: json.RawMessage(`"x"`)}},
		"negated size absent": {{Path: "labels", Op: ArgSize, Max: f64(0)}},
	}
	for name, raw := range inputs {
		p := pred
		if alt, ok := paths[name]; ok {
			p = alt
		}
		if ok, why := ArgsHold(p, raw); ok {
			t.Errorf("%s: ArgsHold = true (%s), want false", name, why)
		}
	}
	// An invalid predicate that slipped past lint is false too.
	if ok, _ := ArgsHold([]ArgPredicate{{Path: "a", Op: "nope"}}, json.RawMessage(`{"a":1}`)); ok {
		t.Error("an unknown op held")
	}
}

// TestArgPatternLimits pins the regex safety rules to the AI gateway alias
// linter's values (internal/aigateway/gwroute MaxPatternLen 256,
// MaxAlternation 32, MaxRepeatCount 100) and refuses its catastrophic shapes.
func TestArgPatternLimits(t *testing.T) {
	if MaxArgPatternLen != 256 || MaxArgAlternation != 32 || MaxArgRepeatCount != 100 {
		t.Fatalf("regex limits drifted from the alias linter: %d %d %d", MaxArgPatternLen, MaxArgAlternation, MaxArgRepeatCount)
	}
	bad := []string{"", "(a+)+", "(a*){2,9}", "a{101}", strings.Repeat("a|", 32) + "a", strings.Repeat("x", 257), "("}
	for _, p := range bad {
		if LintArgPattern(p) == nil {
			t.Errorf("pattern %q was accepted", p)
		}
	}
	for _, p := range []string{"(ab)+", "(a+)?", "release/[0-9]+", "a{100}"} {
		if err := LintArgPattern(p); err != nil {
			t.Errorf("pattern %q refused: %v", p, err)
		}
	}
}
