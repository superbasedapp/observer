package sandboxselect

import (
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxbackend"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestNodeTiersMeetTheRequest: a node row (SandHold) whose node offers a
// tier at or above the person's min_isolation passes S5; one that does
// not, or with no tiers known, is dropped there as before.
func TestNodeTiersMeetTheRequest(t *testing.T) {
	row, ok := sandboxbackend.Get(sandboxbackend.BackendSandHold)
	if !ok {
		t.Fatal("no sandhold row")
	}
	s5 := func(tiers []NodeTier, want vocab.IsoClass) string {
		for _, r := range selectRules {
			if r.id != "S5" {
				continue
			}
			c := newCandidate(row, Input{Request: Request{Backend: row.ID, MinClass: want}, Probes: map[string]Probe{row.ID: {Tiers: tiers}}}, false)
			v, _ := r.drop(c)
			return v
		}
		t.Fatal("no S5")
		return ""
	}
	vault := []NodeTier{{Tier: "shielded", Class: string(vocab.ClassContainer)}, {Tier: "vault", Class: string(vocab.ClassHWVM)}}
	if v := s5(vault, vocab.ClassHWVM); v != "" {
		t.Errorf("hw_vm asked, vault offered: %q", v)
	}
	if v := s5(vault[:1], vocab.ClassHWVM); v != VerdictBelowRequestedClass {
		t.Errorf("hw_vm asked, shielded only: %q", v)
	}
	if v := s5(nil, vocab.ClassContainer); v != VerdictBelowRequestedClass {
		t.Errorf("no tiers known: %q", v)
	}
	if !NodeOffersClass(vault, vocab.ClassContainer) || NodeOffersClass([]NodeTier{{Tier: "x"}}, vocab.ClassProcess) {
		t.Error("NodeOffersClass")
	}
}
