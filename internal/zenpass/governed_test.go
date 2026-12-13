package zenpass

import "testing"

// TestPass walks passRules one row at a time (operator ruling ZEN-3): an
// organization that enforces egress or admission, or a policy the node
// cannot read, refuses the pass-through whatever the switch says; otherwise
// the node's own switch and lane decide, as before.
func TestPass(t *testing.T) {
	t.Parallel()
	on := PassFacts{Switch: true, Lane: true}
	for _, tc := range []struct {
		name        string
		facts       PassFacts
		wantRule    string
		wantOn      bool
		wantRefused bool
	}{
		{"individual or managed without the authorities: switch on", on, "on", true, false},
		{"switch off", PassFacts{Lane: true}, "switch_off", false, false},
		{"no lane", PassFacts{Switch: true}, "no_lane", false, false},
		{"managed, egress enforced", PassFacts{Switch: true, Lane: true, EgressEnforced: true}, "org_egress", false, true},
		{"managed, admission enforced", PassFacts{Switch: true, Lane: true, AdmissionEnforced: true}, "org_admission", false, true},
		{"managed, both enforced", PassFacts{Switch: true, Lane: true, EgressEnforced: true, AdmissionEnforced: true}, "org_egress", false, true},
		{"egress enforced with the switch off still refuses", PassFacts{EgressEnforced: true}, "org_egress", false, true},
		{"admission enforced with no lane still refuses", PassFacts{Switch: true, AdmissionEnforced: true}, "org_admission", false, true},
		{"unreadable policy fails closed", PassFacts{Switch: true, Lane: true, PolicyUnread: true}, "policy_unread", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Pass(tc.facts)
			if got.Rule != tc.wantRule || got.On != tc.wantOn || got.Refused != tc.wantRefused {
				t.Fatalf("Pass(%+v) = %+v, want rule %q on=%v refused=%v", tc.facts, got, tc.wantRule, tc.wantOn, tc.wantRefused)
			}
			if got.On != (got.Reason == "") {
				t.Fatalf("reason %q does not match on=%v", got.Reason, got.On)
			}
		})
	}
}

// TestAfterReadError walks readErrorRules one row at a time (operator
// ruling, v1.49.2 FU-S2): a store error fails closed only where the last
// good reading had enforce.egress or enforce.admission in force; any other
// node keeps its last good reading, or the default when it has none.
func TestAfterReadError(t *testing.T) {
	t.Parallel()
	on := PassFacts{Switch: true, Lane: true}
	for _, tc := range []struct {
		name        string
		last        PassFacts
		ok          bool
		wantRule    string
		wantRefused bool
		wantPass    string
	}{
		{"managed, egress enforced: fails closed", PassFacts{EgressEnforced: true}, true, "enforced_fails_closed", true, "policy_unread"},
		{"managed, admission enforced: fails closed", PassFacts{AdmissionEnforced: true}, true, "enforced_fails_closed", true, "policy_unread"},
		{"managed, both enforced: fails closed", PassFacts{EgressEnforced: true, AdmissionEnforced: true}, true, "enforced_fails_closed", true, "policy_unread"},
		{"individual or managed without the authorities: keeps the last good reading", PassFacts{}, true, "keep_last_good", false, "on"},
		{"the switch and lane of the last reading are not carried", on, true, "keep_last_good", false, "on"},
		{"no good reading yet: the default", PassFacts{}, false, "default", false, "on"},
		{"no good reading yet, stale facts ignored", PassFacts{EgressEnforced: true}, false, "default", false, "on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, rule := AfterReadError(tc.last, tc.ok)
			if rule != tc.wantRule {
				t.Fatalf("AfterReadError(%+v, %v) rule = %q, want %q", tc.last, tc.ok, rule, tc.wantRule)
			}
			if f.Switch || f.Lane {
				t.Fatalf("AfterReadError(%+v, %v) = %+v: carried the node's own half", tc.last, tc.ok, f)
			}
			f.Switch, f.Lane = true, true
			v := Pass(f)
			if v.Refused != tc.wantRefused || v.Rule != tc.wantPass {
				t.Fatalf("Pass(%+v) = %+v, want rule %q refused=%v", f, v, tc.wantPass, tc.wantRefused)
			}
		})
	}
}
