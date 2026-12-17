package componentstate

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestBlockSelectsOnlyWhatTheBlockNames pins D-MU3: a block that adds one
// component selects only that component for the opt-in rules; a named
// distro selects its base set; no block selects nothing.
func TestBlockSelectsOnlyWhatTheBlockNames(t *testing.T) {
	var full []string
	for _, d := range components.Distros() {
		if d == "developer" {
			full = BaseSet(d)
		}
	}
	if len(full) == 0 {
		t.Fatal("no developer distro base set")
	}
	inBase := full[len(full)-1]
	cases := []struct {
		name string
		sec  config.ComponentsConfig
		id   string
		want bool
	}{
		{"no block", config.ComponentsConfig{}, "terminals.sandbox.seatbelt", false},
		{"add-only block, other id", config.ComponentsConfig{Add: []string{"integration.service"}}, "terminals.sandbox.seatbelt", false},
		{"add-only block, the added id", config.ComponentsConfig{Add: []string{"terminals.sandbox.seatbelt"}}, "terminals.sandbox.seatbelt", true},
		{"remove-only block", config.ComponentsConfig{Remove: []string{"integration.service"}}, "isolation.seal", false},
		{"named distro, id in its base", config.ComponentsConfig{Distro: "developer"}, inBase, true},
		{"unknown distro selects nothing", config.ComponentsConfig{Distro: "nope"}, inBase, false},
	}
	for _, tc := range cases {
		s := Resolve(tc.sec, nil)
		if got := s.BlockSelects(tc.id); got != tc.want {
			t.Errorf("%s: BlockSelects(%q) = %v, want %v", tc.name, tc.id, got, tc.want)
		}
	}
	managed := ResolveGoverned(config.ComponentsConfig{Add: []string{"integration.service"}}, nil, Governed{OrgManaged: true})
	if !managed.BlockSelects("terminals.sandbox.seatbelt") {
		t.Error("an org-managed node keeps the block-exists rule")
	}
}

// TestRetiredSoleSelectionKeepsTheManagedBlock pins why config-migrate
// step 7 keeps a retired id that is the [components] block's only
// selection (v1.49.2 D2-8, the lead's ruling, round 3): on an org-managed
// node that block is what lets the organization's opt-in modules run, and
// the empty block the strip would leave switches them off.
func TestRetiredSoleSelectionKeepsTheManagedBlock(t *testing.T) {
	managed := Governed{OrgManaged: true}
	optIn := []string{"terminals.sandbox.seatbelt", "terminals.sandbox.openshell-org", "isolation.seal"}
	for _, id := range components.RetiredIDs() {
		kept := ResolveGoverned(config.ComponentsConfig{Add: []string{id}}, nil, managed)
		stripped := ResolveGoverned(config.ComponentsConfig{}, nil, managed)
		if !kept.Configured || stripped.Configured {
			t.Fatalf("%s: Configured kept=%v stripped=%v, want true and false", id, kept.Configured, stripped.Configured)
		}
		for _, opt := range optIn {
			if !kept.BlockSelects(opt) {
				t.Errorf("%s: the kept block must select %s on a managed node", id, opt)
			}
			if stripped.BlockSelects(opt) {
				t.Errorf("%s: the stripped block must not select %s (that is the change the keep avoids)", id, opt)
			}
		}
	}
}

// TestOrgSelectsOptInWithoutABlock pins lane S1b: on a managed node with no
// [components] block, the organization's own choice (a verified grant, such
// as the security managed pull's drivers, or its own policy's require list)
// selects an opt-in id, while a legacy pin of every compiled component
// selects none.
func TestOrgSelectsOptInWithoutABlock(t *testing.T) {
	id := "security.scan.opengrep"
	legacy := &components.Governance{Policy: &components.PolicySets{Source: "legacy_pinned", Require: []string{id}}}
	cases := []struct {
		name string
		gov  Governed
		want bool
	}{
		{"verified grant under a legacy pin", Governed{OrgManaged: true, Governance: legacy, OrgSelected: []string{id}}, true},
		{"org policy requires it", Governed{OrgManaged: true, Governance: &components.Governance{Policy: &components.PolicySets{Source: "policy", Require: []string{id}}}}, true},
		{"legacy pin of everything", Governed{OrgManaged: true, Governance: legacy}, false},
		{"grant on an individual node", Governed{OrgSelected: []string{id}}, false},
	}
	for _, tc := range cases {
		s := ResolveGoverned(config.ComponentsConfig{}, nil, tc.gov)
		if got := s.BlockSelects(id); got != tc.want {
			t.Errorf("%s: BlockSelects = %v, want %v", tc.name, got, tc.want)
		}
	}
}
