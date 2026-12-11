//go:build !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandboxselect"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// hostedIsolationAsk is what one launch's isolation choice is checked
// against: the class the launch asked for ("" for none), the
// [terminal.sandbox].min_isolation floor in force, whether the row's node
// offers several isolations (Vendor.SeveralIsolations) and the tiers the
// node offers this machine.
type hostedIsolationAsk struct {
	asked string
	floor string
	// floorFrom names where the floor came from when it is not
	// [terminal.sandbox].min_isolation ("" for that).
	floorFrom string
	several   bool
	tiers     []sandboxselect.NodeTier
}

// hostedStrongerFloor is the launch's isolation floor: the local one, or
// the row's policy floor when stronger, with where it came from.
func hostedStrongerFloor(local string, pol hostedBoxPolicy) (string, string) {
	if pol.MinIsolation != "" && vocab.IsoClass(pol.MinIsolation).Rank() > vocab.IsoClass(local).Rank() {
		return pol.MinIsolation, pol.FloorFrom
	}
	return local, ""
}

// hostedIsolationRules decide a launch's isolation class, walked top-down;
// the first row that matches answers. A refusal is returned as an error;
// an empty class lets the vendor place the box.
var hostedIsolationRules = []struct {
	name   string
	when   func(a hostedIsolationAsk) bool
	answer func(a hostedIsolationAsk) (string, error)
}{
	{
		"no choice takes the floor", func(a hostedIsolationAsk) bool { return a.asked == "" },
		func(a hostedIsolationAsk) (string, error) {
			if !a.several {
				return "", nil
			}
			return a.floor, nil
		},
	},
	{
		"one isolation", func(a hostedIsolationAsk) bool { return !a.several },
		func(a hostedIsolationAsk) (string, error) {
			return "", fmt.Errorf("this sandbox row has one isolation, so it takes no isolation choice (asked for %s)", a.asked)
		},
	},
	{
		"unknown class", func(a hostedIsolationAsk) bool { return !vocab.IsoClass(a.asked).Valid() },
		func(a hostedIsolationAsk) (string, error) {
			return "", fmt.Errorf("%q is not an isolation class (one of %v)", a.asked, vocab.Classes())
		},
	},
	{"below the floor", func(a hostedIsolationAsk) bool {
		return a.floor != "" && vocab.IsoClass(a.asked).Rank() < vocab.IsoClass(a.floor).Rank()
	}, func(a hostedIsolationAsk) (string, error) {
		from := "[terminal.sandbox].min_isolation"
		if a.floorFrom != "" {
			from = a.floorFrom
		}
		return "", fmt.Errorf("%s isolation is below %s = %s", a.asked, from, a.floor)
	}},
	{"not offered", func(a hostedIsolationAsk) bool {
		return !sandboxselect.NodeOffersClass(a.tiers, vocab.IsoClass(a.asked))
	}, func(a hostedIsolationAsk) (string, error) {
		return "", fmt.Errorf("the node offers this machine no isolation at or above %s (what it offers: Terminals > Sandboxes, the node card)", a.asked)
	}},
	{
		"asked", func(hostedIsolationAsk) bool { return true },
		func(a hostedIsolationAsk) (string, error) { return a.asked, nil },
	},
}

// hostedIsolationFor is the isolation class a hosted run asks its node
// for: the launch's own choice when the node offers it at or above the
// floor, else the floor; a choice that cannot be honoured refuses the
// launch, never runs it with less.
func hostedIsolationFor(a hostedIsolationAsk) (string, error) {
	a.asked = strings.TrimSpace(a.asked)
	for _, r := range hostedIsolationRules {
		if r.when(a) {
			return r.answer(a)
		}
	}
	return "", nil
}
