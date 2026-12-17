//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"strings"
	"testing"
)

// TestDepsOnlyNoteNamesOnlyThisBuildsScans: the closing note of `observer
// security scan` names the code rules' and the workflow checks' own verbs
// only in a build that has them (the developer edition has no actionlint),
// and the IaC scan, which every build with this command carries, always.
func TestDepsOnlyNoteNamesOnlyThisBuildsScans(t *testing.T) {
	note := depsOnlyNote()
	for _, c := range []struct {
		verb string
		in   bool
	}{
		{"`observer security code scan DIR`", securityCodeSubcommands() != nil},
		{"`observer security actionlint --project DIR`", securityActionlintSubcommands() != nil},
		{"`observer security iac scan --project DIR`", true},
	} {
		if got := strings.Contains(note, c.verb); got != c.in {
			t.Errorf("note names %s: %v, want %v (this build has it: %v)\n%s", c.verb, got, c.in, c.in, note)
		}
	}
	if !strings.HasSuffix(note, "or Scan on the Code security page runs every scanner that is on.") {
		t.Errorf("note lost its ending:\n%s", note)
	}
}
