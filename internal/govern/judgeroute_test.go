package govern

import "testing"

// TestAdmissionJudgeRoute is the judge-route table (judgeroute.go), one case
// per judgeRouteRules row in order, plus the grant edges: every refused-grant
// state, a managed node without extract.managed, and a managed node whose org
// lowered full_content (review F2: the relay sends prompt content, so it
// rides only where enterprise content is in force).
func TestAdmissionJudgeRoute(t *testing.T) {
	granted := []string{AuthorityExtractManaged}
	lowered := map[string]any{"full_content": false}
	local := func(s JudgeRouteSource) JudgeRouteVerdict { return JudgeRouteVerdict{JudgeRouteLocal, s} }
	relay := JudgeRouteVerdict{JudgeRouteOrgRelay, JudgeRouteSourceManagedDefault}
	type row struct {
		name  string
		eff   Effective
		local bool
		want  JudgeRouteVerdict
	}
	cases := []row{
		// Rule 1: not managed.
		{"individual node, no judge", Effective{Managed: false, Authority: granted}, false, local(JudgeRouteSourceNotManaged)},
		{"individual node, own judge", Effective{Managed: false}, true, local(JudgeRouteSourceNotManaged)},
		// Rule 2: the machine's own judge wins.
		{"managed, own judge wins", Effective{Managed: true, Authority: granted}, true, local(JudgeRouteSourceLocalConfig)},
		{"managed without content grant, own judge", Effective{Managed: true}, true, local(JudgeRouteSourceLocalConfig)},
		// Rule 3: managed, but enterprise content is not in force.
		{"managed without extract.managed", Effective{Managed: true, Authority: []string{AuthorityEnforceAdmission}}, false, local(JudgeRouteSourceNoContentGrant)},
		{"managed, full_content lowered by the org", Effective{Managed: true, Authority: granted, Share: lowered}, false, local(JudgeRouteSourceNoContentGrant)},
		// Rule 4: the managed default.
		{"managed with content grant, no judge: org relay", Effective{Managed: true, Authority: granted}, false, relay},
		{"managed with content grant and enforce.admission", Effective{Managed: true, Authority: []string{AuthorityExtractManaged, AuthorityEnforceAdmission}}, false, relay},
	}
	// Every refused-grant state keeps the machine's own config, even with
	// the content grant written on the posture for display.
	if n := len(refusedGrantStates); n != 5 {
		t.Fatalf("refusedGrantStates has %d states; this table was written for 5, review the new ones", n)
	}
	for st := range refusedGrantStates {
		cases = append(cases, row{"refused grant " + string(st), Effective{State: st, Managed: true, Authority: granted}, false, local(JudgeRouteSourceNotManaged)})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.eff.AdmissionJudgeRoute(tc.local); got != tc.want {
				t.Fatalf("AdmissionJudgeRoute(%v) = %+v, want %+v", tc.local, got, tc.want)
			}
		})
	}
}
