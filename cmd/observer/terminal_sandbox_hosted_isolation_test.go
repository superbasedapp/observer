//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
)

func TestHostedIsolationFor(t *testing.T) {
	tiers := []sandboxselect.NodeTier{{Tier: "standard", Class: "container"}, {Tier: "microvm", Class: "hw_vm"}}
	cases := []struct {
		name    string
		ask     hostedIsolationAsk
		want    string
		wantErr string
	}{
		{"one isolation, no choice", hostedIsolationAsk{floor: "container"}, "", ""},
		{"several, no choice takes the floor", hostedIsolationAsk{floor: "container", several: true, tiers: tiers}, "container", ""},
		{"several, no choice, no floor", hostedIsolationAsk{several: true, tiers: tiers}, "", ""},
		{"one isolation refuses a choice", hostedIsolationAsk{asked: "hw_vm"}, "", "has one isolation"},
		{"unknown class", hostedIsolationAsk{asked: "microvm", several: true, tiers: tiers}, "", "not an isolation class"},
		{"below the floor", hostedIsolationAsk{asked: "container", floor: "hw_vm", several: true, tiers: tiers}, "", "below [terminal.sandbox].min_isolation"},
		{"not offered", hostedIsolationAsk{asked: "hw_vm", several: true, tiers: tiers[:1]}, "", "offers this machine no isolation"},
		{"asked and offered", hostedIsolationAsk{asked: " hw_vm ", floor: "container", several: true, tiers: tiers}, "hw_vm", ""},
		{"asked above a weaker floor", hostedIsolationAsk{asked: "container", floor: "process", several: true, tiers: tiers}, "container", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := hostedIsolationFor(c.ask)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, c.wantErr)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

// Every rule row is reached by a case above.
func TestHostedIsolationRulesAreAllReached(t *testing.T) {
	if len(hostedIsolationRules) != 6 {
		t.Fatalf("hostedIsolationRules has %d rows; add a case to TestHostedIsolationFor for the new one", len(hostedIsolationRules))
	}
}
