package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// scriptedChecker answers every check with one decision (or error).
type scriptedChecker struct {
	d   Decision
	err error
}

func (s scriptedChecker) CheckText(context.Context, PartRef, string) (Decision, error) {
	return s.d, s.err
}

func (s scriptedChecker) CheckToolCall(context.Context, string, []byte) (Decision, error) {
	return s.d, s.err
}

// TestGuardFindings (tracker W2M-65 F3): what a guard records without
// acting on it, one case per source of a finding, in a pass and a holding
// mode. The record never changes what is released.
func TestGuardFindings(t *testing.T) {
	body := fixture(t, "anthropic_stream.sse")
	cases := []struct {
		name    string
		cfg     Config
		checker Checker
		want    Findings
		aborted bool
	}{
		{"clean pass records nothing", Config{Mode: ModePass}, scriptedChecker{d: Decision{Action: ActionPass}}, Findings{}, false},
		{"flag decision", Config{Mode: ModePartComplete}, scriptedChecker{d: Decision{Action: ActionPass, Flags: []string{"pii", "pii", "topic"}}}, Findings{Flags: []string{"pii", "topic"}}, false},
		{"observe pass keeps its criterion", Config{Mode: ModePass, FailMode: FailOpen}, scriptedChecker{d: Decision{Action: ActionPass, Criterion: "secrets"}}, Findings{Flags: []string{"secrets"}}, false},
		{"not enforced by the checker", Config{Mode: ModePass, FailMode: FailOpen}, scriptedChecker{d: Decision{Action: ActionPass, NotEnforced: true}}, Findings{NotEnforced: true}, false},
		{"a check failing open", Config{Mode: ModePartComplete, FailMode: FailOpen}, scriptedChecker{err: errors.New("judge down")}, Findings{NotEnforced: true}, false},
		{"an abort keeps the flags it carried", Config{Mode: ModePartComplete}, scriptedChecker{d: Decision{Action: ActionAbort, Criterion: "deny", Flags: []string{"pii"}}}, Findings{Flags: []string{"pii"}}, true},
		{"an applied redaction", Config{Mode: ModeBufferAll}, &markerChecker{protected: "nightjar", redact: "[bird]"}, Findings{Flags: []string{"marker"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newGuard(t, c.cfg, c.checker, sse)
			_, v, _ := run(g, [][]byte{body})
			if (v.Action == VerdictAbort) != c.aborted {
				t.Fatalf("verdict %+v, aborted want %v", v, c.aborted)
			}
			fr, ok := g.(FindingsReporter)
			if !ok {
				t.Fatal("the engine's guard has no Findings")
			}
			got := fr.Findings()
			if len(got.Flags) == 0 {
				got.Flags = nil
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("findings %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestGuardFindingsBounded: the flags are kept once each, in first-seen
// order, at most MaxFindingsFlags; a copy is returned.
func TestGuardFindingsBounded(t *testing.T) {
	var many []string
	for i := 0; i < MaxFindingsFlags+5; i++ {
		many = append(many, fmt.Sprintf("c%d", i))
	}
	g := newGuard(t, Config{Mode: ModePass}, scriptedChecker{d: Decision{Action: ActionPass, Flags: many}}, sse)
	_, _, _ = run(g, [][]byte{fixture(t, "anthropic_stream.sse")})
	f := g.(FindingsReporter).Findings()
	if len(f.Flags) != MaxFindingsFlags || f.Flags[0] != "c0" || f.Flags[MaxFindingsFlags-1] != fmt.Sprintf("c%d", MaxFindingsFlags-1) {
		t.Fatalf("flags %v", f.Flags)
	}
	f.Flags[0] = "changed"
	if g.(FindingsReporter).Findings().Flags[0] != "c0" {
		t.Fatal("Findings returned the guard's own slice")
	}
}

// TestGuardFindingsUndecodedPass: a body the guard does not decode passes
// unchecked in pass mode, and says so.
func TestGuardFindingsUndecodedPass(t *testing.T) {
	g := newGuard(t, Config{Mode: ModePass}, scriptedChecker{d: Decision{Action: ActionPass}}, "application/octet-stream")
	out, v, err := run(g, [][]byte{[]byte("opaque")})
	if err != nil || v.Action != VerdictPass || string(out) != "opaque" {
		t.Fatalf("out %q verdict %+v err %v", out, v, err)
	}
	if !g.(FindingsReporter).Findings().NotEnforced {
		t.Fatal("an unchecked body was not recorded as not enforced")
	}
}
