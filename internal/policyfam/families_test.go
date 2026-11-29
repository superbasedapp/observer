package policyfam

import (
	"errors"
	"testing"
)

// TestSupportedFamiliesDriveDispatch is the registry contract test: every
// family listed in SupportedFamilies must compile a minimal valid body
// through CompileFamilyBody and then answer SpecRequestsEnforceMode without
// panicking. A family added to SupportedFamilies without a matching case in
// either dispatch function fails this test loudly instead of panicking at
// runtime on a live publish.
func TestSupportedFamiliesDriveDispatch(t *testing.T) {
	minimalBody := map[string]string{
		FamilyAdmissionInput:   `{"mode":"enforce"}`,
		FamilyEgressGuardrail:  `{"mode":"enforce"}`,
		FamilyGatewayProviders: `{"upstreams":{"main":{"base_url":"https://example.com"}}}`,
		// node.governance's minimal body is a bare schema declaration: an
		// EMPTY governance policy is valid and meaningful ("you are managed,
		// with no restriction"), so this is the smallest real body, not a
		// degenerate one.
		FamilyNodeGovernance: `{"schema":1}`,
		// node.features' minimal body is the empty object: a policy that
		// governs none of the four features (every seam stays fail-open)
		// is valid and meaningful, mirroring node.governance's minimal
		// body above.
		FamilyNodeFeatures:    `{}`,
		FamilyPlaneBAdmission: `{"admission":{"mode":"enforce"}}`,
		// tools.mcp_access's minimal body: a registry with one vserver and
		// no grant compiles to the invariants + deny-all sentinel (a valid,
		// meaningful "nothing is granted yet" policy).
		FamilyMCPAccess: `{"mode":"enforce","registry":{"issuer":"https://auth.acme.superbased.app","org":"acme","gateway_base_uri":"https://mcp-gw.acme.superbased.app","policy_gen":1,"vservers":[{"id":"vs","slug":"gh","sender_constraint":"bearer"}]},"grants":[]}`,
		// node.components' minimal body is the empty object: a strict
		// policy that allows nothing, so every non-core component is inert
		// (unlisted: inert, operator ruling Q5).
		FamilyNodeComponents: `{}`,
		// The two module families (roadmap F0-9): security.scanning has no
		// compiler yet (its body NACKs with ErrFamilyNotLinked);
		// terminals.isolation's empty body is a valid "no floor" (lane
		// SBX-P1B).
		FamilySecurityScanning:   `{}`,
		FamilyTerminalsIsolation: `{}`,
		// admission.output (lane W1-DETECT-VOCAB): enforce with no
		// criteria compiles (its lint says it checks nothing).
		FamilyAdmissionOutput: `{"mode":"enforce"}`,
	}

	if len(minimalBody) != len(SupportedFamilies) {
		t.Fatalf("this test's minimalBody table has %d entries but SupportedFamilies has %d — add a case for the new family", len(minimalBody), len(SupportedFamilies))
	}

	for _, family := range SupportedFamilies {
		t.Run(family, func(t *testing.T) {
			body, ok := minimalBody[family]
			if !ok {
				t.Fatalf("no minimal body registered for family %q in this test", family)
			}
			spec, canon, err := CompileFamilyBody(family, []byte(body), 4096)
			if family == FamilyMCPAccess && IsFamilyLinked(family) != mcpAccessInBuild {
				t.Fatalf("IsFamilyLinked(%q) = %v, want %v for this build", family, !mcpAccessInBuild, mcpAccessInBuild)
			}
			if family == FamilyMCPAccess && !mcpAccessInBuild {
				// The family's compiler belongs to a component this build
				// leaves out (linked.go): the dispatch answers the named
				// ErrFamilyNotLinked, never a silent compile (D-535).
				if !errors.Is(err, ErrFamilyNotLinked) {
					t.Fatalf("CompileFamilyBody(%q) in a build without its compiler: err = %v, want ErrFamilyNotLinked", family, err)
				}
				return
			}
			if family != FamilyMCPAccess && IsLinkedOnlyFamily(family) && !IsFamilyLinked(family) {
				if !errors.Is(err, ErrFamilyNotLinked) {
					t.Fatalf("CompileFamilyBody(%q) with no compiler linked: err = %v, want ErrFamilyNotLinked", family, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompileFamilyBody(%q): %v", family, err)
			}
			if len(canon) == 0 {
				t.Errorf("CompileFamilyBody(%q) returned empty canonical body", family)
			}

			var enforced bool
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("SpecRequestsEnforceMode(%q) panicked: %v", family, r)
					}
				}()
				enforced = SpecRequestsEnforceMode(family, spec)
			}()
			// gateway.providers always requires enforce; the other two
			// families' minimal bodies above are deliberately "enforce" mode
			// too, so every row here is expected true — this asserts the
			// dispatch actually ran, not a specific posture policy.
			if !enforced {
				t.Errorf("SpecRequestsEnforceMode(%q) = false, want true for this test's minimal body", family)
			}
		})
	}
}

// TestIsSupportedFamily checks the boolean predicate against the registry
// plus one deliberately-unknown family.
func TestIsSupportedFamily(t *testing.T) {
	for _, family := range SupportedFamilies {
		if !IsSupportedFamily(family) {
			t.Errorf("IsSupportedFamily(%q) = false, want true", family)
		}
	}
	if IsSupportedFamily("nonexistent.family") {
		t.Error("IsSupportedFamily(\"nonexistent.family\") = true, want false")
	}
}

// TestCompileFamilyBodyUnsupportedFamily checks the closed-set error path.
func TestCompileFamilyBodyUnsupportedFamily(t *testing.T) {
	if _, _, err := CompileFamilyBody("nonexistent.family", []byte(`{}`), 4096); err == nil {
		t.Fatal("expected an error for an unsupported family")
	}
}

// TestSpecRequestsEnforceModeUnsupportedFamilyPanics documents the caller
// contract: an unknown family is a caller bug, not a runtime condition.
func TestSpecRequestsEnforceModeUnsupportedFamilyPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected a panic for an unsupported family")
		}
	}()
	SpecRequestsEnforceMode("nonexistent.family", nil)
}
