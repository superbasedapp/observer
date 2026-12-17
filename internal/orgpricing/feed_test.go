package orgpricing

import "testing"

// TestFeedAppliesTable pins feedRules one case per row, in table order, plus
// the cases the rows' order decides.
func TestFeedAppliesTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		rule string
		node FeedNode
		want bool
	}{
		{"a standalone machine takes the public price list", FeedNode{}, true},
		{"a managed machine takes prices from its organization only", FeedNode{Enrolled: true, Managed: true, FromOrg: true}, false},
		{"an individual machine that takes its organization's prices takes those only", FeedNode{Enrolled: true, FromOrg: true}, false},
		{"an individual machine that declined its organization's prices takes the public price list", FeedNode{Enrolled: true}, true},
	}
	if len(cases) != len(feedRules) {
		t.Fatalf("%d cases for %d rules: every rule needs its own case", len(cases), len(feedRules))
	}
	for i, tc := range cases {
		if feedRules[i].name != tc.rule {
			t.Errorf("rule %d is %q, want %q", i, feedRules[i].name, tc.rule)
		}
		if got := FeedApplies(tc.node); got != tc.want {
			t.Errorf("%s: FeedApplies(%+v) = %v, want %v", tc.rule, tc.node, got, tc.want)
		}
	}
	// Order: a managed machine that declined its organization's prices still
	// keeps one source, so it never falls through to the public list.
	if FeedApplies(FeedNode{Enrolled: true, Managed: true}) {
		t.Error("a managed machine with from_org off must not take the public price list")
	}
}
