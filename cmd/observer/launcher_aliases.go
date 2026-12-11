package main

import (
	"slices"

	"github.com/marmutapp/superbased-observer/internal/integration"
)

// launcherAliases returns the other names of the launcher verb sub, as the
// integration registry declares them (LaunchSpec.Aliases), for the verb's
// cobra command: the registry is their one owner, so the guard, which reads
// the registry, asks about each like the verb (R-168).
func launcherAliases(sub string) []string {
	for _, tool := range integration.Tools() {
		if c, ok := integration.For(tool); ok && c.Handoff.Launch != nil && c.Handoff.Launch.Subcommand == sub {
			return slices.Clone(c.Handoff.Launch.Aliases)
		}
	}
	return nil
}
