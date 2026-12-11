package main

import "testing"

// TestRootHasNoAggregateCommand walks the assembled command tree: the opt-in
// aggregate rail (`observer aggregate`) was retired in v1.49.1 (decisions log
// L-476), so neither the verb nor an alias of it may come back.
// tests/invariant/aggregate_retired_test.go pins the same from the sources.
func TestRootHasNoAggregateCommand(t *testing.T) {
	root := newRootCmd()
	if len(root.Commands()) == 0 {
		t.Fatal("the root command has no subcommands; the check would be vacuous")
	}
	for _, c := range root.Commands() {
		names := append([]string{c.Name()}, c.Aliases...)
		for _, n := range names {
			if n == "aggregate" {
				t.Errorf("command %q (alias %q) is registered: the aggregate rail was retired in v1.49.1", c.Name(), n)
			}
		}
	}
	if c, _, err := root.Find([]string{"aggregate"}); err == nil && c != root {
		t.Errorf("`observer aggregate` resolves to %q: the verb was retired in v1.49.1", c.CommandPath())
	}
}
