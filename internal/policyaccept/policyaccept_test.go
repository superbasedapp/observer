package policyaccept

import "testing"

// TestClassify has one case per classRules row, plus the cases that pin the
// POLICY-OWNER-1 fix: the unsigned owner statement alone never makes an
// owner (an older server, or a forged envelope / push field), and an
// explicit unsigned false lowers a signed owner grant to a team.
func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		in   ClassFacts
		want NodeClass
	}{
		{"not enrolled", ClassFacts{}, ClassUnenrolled},
		{"not enrolled ignores other facts", ClassFacts{Managed: true, ConsentedGrant: true, SignedOwnerManaged: true, OwnerStatement: true}, ClassUnenrolled},
		{"individual tenancy", ClassFacts{Enrolled: true}, ClassIndividual},
		{"individual tenancy even with owner flags", ClassFacts{Enrolled: true, SignedOwnerManaged: true, OwnerStatement: true, ConsentedGrant: true}, ClassIndividual},
		{"managed without accepted grant", ClassFacts{Enrolled: true, Managed: true, SignedOwnerManaged: true, OwnerStatement: true}, ClassManagedNoConsent},
		{"organization of one (signed and stated)", ClassFacts{Enrolled: true, Managed: true, ConsentedGrant: true, SignedOwnerManaged: true, OwnerStatement: true}, ClassOwner},
		{"team: only the unsigned statement says owner", ClassFacts{Enrolled: true, Managed: true, ConsentedGrant: true, OwnerStatement: true}, ClassTeam},
		{"team: the latest unsigned statement lowers a signed owner grant", ClassFacts{Enrolled: true, Managed: true, ConsentedGrant: true, SignedOwnerManaged: true}, ClassTeam},
		{"team (no owner signal from an older server)", ClassFacts{Enrolled: true, Managed: true, ConsentedGrant: true}, ClassTeam},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.in); got != tc.want {
				t.Fatalf("Classify(%+v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestDecide has one case per familyRules row, in row order, and checks the
// row name so a reordered table fails loudly.
func TestDecide(t *testing.T) {
	owner := FamilyFacts{Class: ClassOwner, Linked: true, Published: true, OwnerAcknowledged: true, GrantGoverns: true}
	team := FamilyFacts{Class: ClassTeam, Linked: true, Published: true, GrantGoverns: true}
	with := func(f FamilyFacts, mut func(*FamilyFacts)) FamilyFacts { mut(&f); return f }
	cases := []struct {
		in       FamilyFacts
		wantRule string
		want     Action
	}{
		{FamilyFacts{Class: ClassUnenrolled, Linked: true, Published: true}, "not enrolled", ActionNone},
		{FamilyFacts{Class: ClassIndividual, Linked: true, Published: true}, "individual tenancy", ActionNone},
		{FamilyFacts{Class: ClassManagedNoConsent, Linked: true, Published: true}, "no accepted managed grant", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Linked = false }), "family not linked in this build", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Published = false }), "organization does not publish it", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Recorded = DecisionDeclined }), "declined", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Accepted, f.Recorded = true, DecisionAccepted }), "operator decision recorded", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Recorded, f.RecordedAuto = DecisionAcceptedEnforce, true }), "automatic accept removed by hand", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Accepted, f.Preauthorized = true, true }), "already accepted with enforcement", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.Team = TeamDeclined }), "automatic accept declined", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.OwnerAcknowledged = false }), "organization of one, not yet disclosed", ActionAsk},
		{with(owner, func(f *FamilyFacts) { f.GrantGoverns, f.Accepted = false, true }), "accepted as far as the grant authorizes", ActionNone},
		{with(owner, func(f *FamilyFacts) { f.GrantGoverns = false }), "automatic accept, enforcement not authorized by the grant", ActionAccept},
		{owner, "organization of one", ActionAcceptEnforce},
		{with(team, func(f *FamilyFacts) { f.Team = TeamAcceptPublished }), "team accepted once", ActionAcceptEnforce},
		{with(team, func(f *FamilyFacts) { f.Accepted = true }), "team family accepted by hand", ActionNone},
		{team, "team undecided", ActionAsk},
	}
	if len(cases) != len(RuleNames()) {
		t.Fatalf("one case per row: %d cases, %d rows", len(cases), len(RuleNames()))
	}
	for i, tc := range cases {
		t.Run(tc.wantRule, func(t *testing.T) {
			if RuleNames()[i] != tc.wantRule {
				t.Fatalf("row %d is %q, want %q", i, RuleNames()[i], tc.wantRule)
			}
			got := Decide(tc.in)
			if got.Rule != tc.wantRule || got.Action != tc.want {
				t.Fatalf("Decide(%+v) = %+v, want rule %q action %q", tc.in, got, tc.wantRule, tc.want)
			}
		})
	}
}

// TestDecideEnforceOnlyWhereTheGrantGoverns is the defence-in-depth rule:
// neither an owner nor a team's one-time yes pre-authorizes enforcement for
// a family the verified grant's authority does not govern.
func TestDecideEnforceOnlyWhereTheGrantGoverns(t *testing.T) {
	for _, f := range []FamilyFacts{
		{Class: ClassOwner, Linked: true, Published: true, OwnerAcknowledged: true},
		{Class: ClassTeam, Team: TeamAcceptPublished, Linked: true, Published: true},
	} {
		if got := Decide(f); got.Action != ActionAccept {
			t.Errorf("%s without governing authority: got %+v, want accept (no enforce)", f.Class, got)
		}
		f.GrantGoverns = true
		if got := Decide(f); got.Action != ActionAcceptEnforce {
			t.Errorf("%s with governing authority: got %+v, want accept_enforce", f.Class, got)
		}
	}
}

// TestDecideOwnerAddsEnforceToAcceptedFamily: an organization of one whose
// family is accepted without pre-authorization (and no decision recorded)
// gains the pre-authorization when the grant governs it.
func TestDecideOwnerAddsEnforceToAcceptedFamily(t *testing.T) {
	got := Decide(FamilyFacts{Class: ClassOwner, Linked: true, Published: true, Accepted: true, OwnerAcknowledged: true, GrantGoverns: true})
	if got.Action != ActionAcceptEnforce {
		t.Fatalf("got %+v, want accept_enforce", got)
	}
}

// TestDecideRaisesAnAutomaticAcceptTheGrantNowGoverns: an automatic accept
// made without enforcement (the grant did not govern the family) is raised
// once a grant does; an operator's own accept without enforcement is not.
func TestDecideRaisesAnAutomaticAcceptTheGrantNowGoverns(t *testing.T) {
	auto := FamilyFacts{
		Class: ClassOwner, Linked: true, Published: true, Accepted: true, OwnerAcknowledged: true,
		GrantGoverns: true, Recorded: DecisionAccepted, RecordedAuto: true,
	}
	if got := Decide(auto); got.Action != ActionAcceptEnforce {
		t.Fatalf("automatic accept: got %+v, want accept_enforce", got)
	}
	auto.RecordedAuto = false
	if got := Decide(auto); got.Action != ActionNone {
		t.Fatalf("operator accept: got %+v, want none", got)
	}
}

// TestDecideLeftoverFamilyIsAskedAgain: a team family the lists carry from
// an earlier enrolment is passed as not accepted by the boundary, so the
// team is asked about it again rather than it counting as accepted.
func TestDecideLeftoverFamilyIsAskedAgain(t *testing.T) {
	got := Decide(FamilyFacts{Class: ClassTeam, Linked: true, Published: true, Accepted: false})
	if got.Action != ActionAsk {
		t.Fatalf("got %+v, want ask", got)
	}
}

func TestStateOf(t *testing.T) {
	cases := []struct {
		acc, pre bool
		rec      Decision
		want     State
	}{
		{true, true, DecisionNone, StateEnforced},
		{true, false, DecisionNone, StateAccepted},
		{true, false, DecisionDeclined, StateAccepted}, // config is the truth
		{false, false, DecisionDeclined, StateDeclined},
		{false, false, DecisionNone, StateNotAccepted},
		{false, false, DecisionAcceptedEnforce, StateNotAccepted}, // removed by hand
	}
	for _, tc := range cases {
		if got := StateOf(tc.acc, tc.pre, tc.rec); got != tc.want {
			t.Errorf("StateOf(%v,%v,%q) = %q, want %q", tc.acc, tc.pre, tc.rec, got, tc.want)
		}
	}
}

func TestValidVocabularies(t *testing.T) {
	for _, c := range []TeamChoice{TeamUndecided, TeamAcceptPublished, TeamDeclined} {
		if !ValidTeamChoice(c) {
			t.Errorf("ValidTeamChoice(%q) = false", c)
		}
	}
	if ValidTeamChoice("yes") {
		t.Error("ValidTeamChoice accepted an unknown value")
	}
	for _, d := range []Decision{DecisionNone, DecisionAccepted, DecisionAcceptedEnforce, DecisionDeclined} {
		if !ValidDecision(d) {
			t.Errorf("ValidDecision(%q) = false", d)
		}
	}
	if ValidDecision("maybe") {
		t.Error("ValidDecision accepted an unknown value")
	}
}
