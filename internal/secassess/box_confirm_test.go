package secassess

import "testing"

// TestBoxLaunchConfirmIsNeverSkipped: rule B10 compares the launch's confirmation with the plan's own
// scope key and the comparison is unconditional. An empty confirmation is refused, a wrong one is
// refused, and a plan with no scope key to compare against refuses every launch (an empty confirmation
// does not match the empty key; it is refused as a missing one). Only the plan's own key starts a run.
// The refusal is the same closed code in every row (box_stale_scope, rule B10), and a plan, which has no
// confirmation to give, is not affected.
func TestBoxLaunchConfirmIsNeverSkipped(t *testing.T) {
	cases := []struct {
		name     string
		scopeKey string
		confirm  string
		launch   bool
		ok       bool
	}{
		{"the plan's own key starts the run", "scope-1", "scope-1", true, true},
		{"an empty confirmation is refused", "scope-1", "", true, false},
		{"a wrong confirmation is refused", "scope-1", "scope-0", true, false},
		{"a confirmation that only starts like the key is refused", "scope-1", "scope-", true, false},
		{"an empty scope key with an empty confirmation is refused", "", "", true, false},
		{"an empty scope key refuses whatever is confirmed", "", "scope-1", true, false},
		{"a plan has no confirmation to give and is not refused for it", "scope-1", "", false, true},
		{"a plan with an empty scope key is not refused for it either", "", "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := boxFacts()
			f.ScopeKey = tc.scopeKey
			g := BoxEligible(f, BoxRequest{Consent: true, Confirm: tc.confirm}, tc.launch)
			if g.OK != tc.ok {
				t.Fatalf("OK = %v (rule %q, code %q), want %v", g.OK, g.Rule, g.Code, tc.ok)
			}
			if tc.ok {
				return
			}
			if g.Rule != "B10" || g.Code != BoxRefusalStaleScope || g.Reason == "" {
				t.Fatalf("refusal = rule %q code %q reason %q, want B10 %s with a reason", g.Rule, g.Code, g.Reason, BoxRefusalStaleScope)
			}
		})
	}
}

// TestBoxLaunchConsentIsReadBeforeTheConfirmation: the order of B9 and B10 is unchanged: a launch with
// neither is refused for the missing consent first.
func TestBoxLaunchConsentIsReadBeforeTheConfirmation(t *testing.T) {
	g := BoxEligible(boxFacts(), BoxRequest{}, true)
	if g.OK || g.Rule != "B9" || g.Code != BoxRefusalNeedsConsent {
		t.Fatalf("got rule %q code %q ok %v, want B9 %s", g.Rule, g.Code, g.OK, BoxRefusalNeedsConsent)
	}
}
